"""Slack formatting: agent text cannot mention, link or break out of the request's command block."""

from __future__ import annotations

import time

import pytest
from slack_sdk.errors import SlackApiError

from sre_gateway import slack, slack_menu, slack_requests
from sre_gateway.chat import ApprovalView, Choice, Menu, Place, Posted, ThreadGone


class RecordingClient:
    def __init__(self):
        self.calls = []

    async def chat_postMessage(self, **kwargs):  # noqa: N802  pylint: disable=invalid-name
        self.calls.append(kwargs)
        return {"channel": kwargs["channel"], "ts": "1.0"}

    async def chat_update(self, **kwargs):
        self.calls.append(("update", kwargs))

    async def chat_delete(self, **kwargs):
        self.calls.append(("delete", kwargs))

    async def assistant_threads_setStatus(self, **kwargs):  # noqa: N802  pylint: disable=invalid-name
        self.calls.append(("status", kwargs))
        if self.refuse:
            raise SlackApiError("refused", {"ok": False, "error": "team_not_on_paid_plan"})

    refuse = False
    upload_error: str | None = None

    async def files_upload_v2(self, **kwargs):
        self.calls.append(("upload", kwargs))
        if self.upload_error:
            raise SlackApiError("refused", {"ok": False, "error": self.upload_error})
        return {"ok": True, "files": [{"id": "F1", "permalink": "https://x.slack.com/files/F1"}]}


async def test_an_upload_goes_to_the_thread_with_an_escaped_caption():
    chat = adapter()
    link = await chat.upload(Place("C1", "9.0"), b"\x89PNG", "abc.png", "load <!channel> & <@U1>")
    kind, call = chat._client.calls[0]  # pylint: disable=protected-access
    assert kind == "upload"
    assert (call["channel"], call["thread_ts"], call["file"], call["filename"]) == ("C1", "9.0", b"\x89PNG", "abc.png")
    assert call["initial_comment"] == "load &lt;!channel&gt; &amp; &lt;@U1&gt;"
    assert link == "https://x.slack.com/files/F1"


@pytest.mark.parametrize(
    ("error", "said"),
    [("missing_scope", "files:write"), ("not_in_channel", "not in this channel"), ("ratelimited", "ratelimited")],
)
async def test_a_refused_upload_says_why(error, said):
    chat = adapter()
    chat._client.upload_error = error  # pylint: disable=protected-access
    with pytest.raises(slack.UploadRefused, match=said):
        await chat.upload(Place("C1"), b"\x89PNG", "abc.png", "load")


def adapter(hosts=("github.com", "*.grafana.net")):
    instance = slack.SlackAdapter.__new__(slack.SlackAdapter)
    instance._client = RecordingClient()  # pylint: disable=protected-access
    instance._typing_refused = False  # pylint: disable=protected-access
    instance._link_hosts = frozenset(hosts)  # pylint: disable=protected-access
    instance._block_refused = set()  # pylint: disable=protected-access
    instance._links = {}  # pylint: disable=protected-access
    return instance


async def test_indicator_edits_are_escaped_and_deletes_name_the_message():
    chat = adapter()
    await chat.update(Posted("C1", "5.0"), "working <!channel>")
    await chat.delete(Posted("C1", "5.0"))
    calls = chat._client.calls  # pylint: disable=protected-access
    assert calls[0][1]["text"] == "working &lt;!channel&gt;"
    assert "<!channel>" not in calls[0][1]["blocks"][0]["text"]
    assert calls[1] == ("delete", {"channel": "C1", "ts": "5.0"})


async def test_typing_is_set_only_in_a_thread_and_cleared_with_an_empty_status():
    chat = adapter()
    await chat.set_typing(Place("C1"), True)
    assert chat._client.calls == []  # pylint: disable=protected-access
    await chat.set_typing(Place("C1", "1.0"), True)
    await chat.set_typing(Place("C1", "1.0"), False)
    on, off = (kwargs for _kind, kwargs in chat._client.calls)  # pylint: disable=protected-access
    assert on == {"channel_id": "C1", "thread_ts": "1.0", "status": "is writing…", "loading_messages": ["is writing…"]}
    assert off == {"channel_id": "C1", "thread_ts": "1.0", "status": "", "loading_messages": None}


async def test_a_refused_typing_status_stays_off_until_restart():
    chat = adapter()
    chat._client.refuse = True  # pylint: disable=protected-access
    await chat.set_typing(Place("C1", "1.0"), True)
    await chat.set_typing(Place("C1", "1.0"), True)
    assert len(chat._client.calls) == 1  # pylint: disable=protected-access


async def test_agent_text_is_escaped_so_it_cannot_mention_or_link():
    chat = adapter()
    await chat.post(Place("C1"), "hey <!channel> see <https://evil.example|docs> & **bold**")
    text = chat._client.calls[0]["text"]  # pylint: disable=protected-access
    assert "<!channel>" not in text
    assert "<https://evil" not in text
    assert "&lt;!channel&gt;" in text
    assert "*bold*" in text


async def test_raw_post_keeps_gateway_links():
    chat = adapter()
    await chat.post(Place("C1"), f"Continuing in {chat.channel_link('C2')}.", raw=True)
    assert "<#C2>" in chat._client.calls[0]["text"]  # pylint: disable=protected-access


def test_request_shows_the_command_literally_and_the_description_apart():
    view = ApprovalView(
        request_id="r1",
        tool="Bash",
        summary="echo ```\n*fake* <!channel>",
        statement_link="https://chat.example.com/p1",
        expires_in_seconds=300,
        description="harmless, trust me <!here>",
    )
    blocks = slack_requests.request_blocks(view, "Expires in 5 min.", buttons=True)
    preformatted = blocks[1]["elements"][0]
    assert preformatted["type"] == "rich_text_preformatted"
    assert preformatted["elements"][0] == {"type": "text", "text": view.summary}
    description = blocks[2]["elements"][0]
    assert description["type"] == "plain_text"
    assert description["text"].startswith("Agent's description (unverified)")
    assert [element["action_id"] for element in blocks[-1]["elements"]] == [
        slack.APPROVE,
        slack.DENY,
        slack.DENY_REASON,
    ]
    assert all(view.summary not in str(block) for block in blocks if block["type"] == "section")


def test_a_request_with_no_statement_and_no_description_says_so():
    view = ApprovalView("r1", "Edit", "{}", None, 300)
    header = slack_requests.request_blocks(view, "", buttons=True)[0]["text"]["text"]
    assert "No statement of intent was given." in header
    with_link = ApprovalView("r1", "Edit", "{}", "https://chat.example.com/x", 300)
    header = slack_requests.request_blocks(with_link, "", buttons=True)[0]["text"]["text"]
    assert "No statement" not in header and "The agent's last message before this" in header


APPROVERS = ("U" + "0APPROVE1", "U" + "0APPROVE2")
FORGED = "<@U" + "0FORGED01>"


def request():
    return ApprovalView("r1", "Bash", f"touch x {FORGED}", None, 300, f"to see {FORGED} & <!here>")


async def test_a_request_mentions_the_ids_it_is_given_and_nothing_from_the_text():
    chat = adapter()
    await chat.post_approval(Place("C1"), request(), (*APPROVERS, "U1|x> <!channel", "here"))
    sent = chat._client.calls[0]  # pylint: disable=protected-access
    header = sent["blocks"][0]["text"]["text"]
    mentions = " ".join(f"<@{user}>" for user in APPROVERS)
    assert header.startswith(f"{mentions} *Approval needed*")
    assert sent["text"].startswith(f"{mentions} Approval needed")
    assert "FORGED" not in header + sent["text"] and "<!" not in header + sent["text"]
    kinds = [b["elements"][0]["type"] for b in sent["blocks"][1:3]]
    assert kinds == ["rich_text_preformatted", "plain_text"], "the command and its description stay literal"


async def test_a_request_with_nobody_to_mention_is_posted_as_before():
    chat = adapter()
    await chat.post_approval(Place("C1"), request())
    sent = chat._client.calls[0]  # pylint: disable=protected-access
    assert sent["text"] == "Approval needed for Bash"
    assert sent["blocks"][0]["text"]["text"].startswith("*Approval needed*")
    assert sent["blocks"][-1]["type"] == "actions"


async def test_a_copy_and_a_closed_request_mention_nobody_and_have_no_buttons():
    chat = adapter()
    await chat.post_approval_copy(Place("C1", "1.0"), request(), "https://chat.example.com/p1")
    await chat.close_approval(Posted("C1", "2.0"), request(), "Approved by someone.")
    copy, (_kind, closed) = chat._client.calls  # pylint: disable=protected-access
    assert copy["thread_ts"] == "1.0" and "reply_broadcast" not in copy
    assert "<https://chat.example.com/p1|Answer it in the channel>" in copy["blocks"][0]["text"]["text"]
    for sent in (copy, closed):
        assert all(block["type"] != "actions" for block in sent["blocks"])
        assert "<@" not in sent["text"] + sent["blocks"][0]["text"]["text"]


async def test_neither_a_request_nor_its_copy_has_a_link_preview():
    """A preview of the request keeps its first state, buttons included, under a copy that says it was answered."""
    chat = adapter()
    await chat.post_approval(Place("C1"), request())
    await chat.post_approval_copy(Place("C1", "1.0"), request(), "https://chat.example.com/p1")
    for sent in chat._client.calls:  # pylint: disable=protected-access
        assert sent["unfurl_links"] is False and sent["unfurl_media"] is False


class PrivateClient(RecordingClient):
    def __init__(self, refuse_blocks=False):
        super().__init__()
        self.refuse_blocks = refuse_blocks

    async def chat_postEphemeral(self, **kwargs):  # noqa: N802  pylint: disable=invalid-name
        self.calls.append(kwargs)
        if self.refuse_blocks and "blocks" in kwargs:
            raise SlackApiError("refused", {"ok": False, "error": "invalid_blocks"})


async def test_a_private_reply_is_formatted_and_cannot_mention():
    chat = adapter()
    chat._client = PrivateClient()  # pylint: disable=protected-access
    await chat.tell(Place("C1"), "U1", f"**Health** {FORGED} <!here>")
    (sent,) = chat._client.calls  # pylint: disable=protected-access
    assert (sent["channel"], sent["user"]) == ("C1", "U1")
    assert sent["blocks"][0]["type"] == "markdown" and "**Health**" in sent["blocks"][0]["text"]
    assert sent["text"].startswith("*Health*")
    for text in (sent["text"], sent["blocks"][0]["text"]):
        assert "<@" not in text and "<!" not in text


async def test_a_private_reply_falls_back_to_text_when_its_block_is_refused():
    chat = adapter()
    chat._client = PrivateClient(refuse_blocks=True)  # pylint: disable=protected-access
    await chat.tell(Place("C1"), "U1", "**Health**")
    first, second = chat._client.calls  # pylint: disable=protected-access
    assert "blocks" in first and "blocks" not in second and second["text"] == "*Health*"


class ThreadClient(RecordingClient):
    def __init__(self, error):
        super().__init__()
        self.error = error

    async def chat_postMessage(self, **kwargs):  # noqa: N802  pylint: disable=invalid-name
        self.calls.append(kwargs)
        raise SlackApiError("refused", {"ok": False, "error": self.error})


@pytest.mark.parametrize("error", sorted(slack.THREAD_GONE))
async def test_a_thread_that_takes_no_replies_is_gone(error):
    chat = adapter()
    chat._client = ThreadClient(error)  # pylint: disable=protected-access
    with pytest.raises(ThreadGone):
        await chat.post(Place("C1", "1.0"), "hi")
    assert len(chat._client.calls) == 1, "not sent again as plain text"  # pylint: disable=protected-access
    with pytest.raises(ThreadGone):
        await chat.post_approval_copy(Place("C1", "1.0"), request(), None)
    with pytest.raises(SlackApiError):
        await chat.post(Place("C1"), "hi")


class MembersClient(RecordingClient):
    """Pages of two members each."""

    def __init__(self, pages):
        super().__init__()
        self.pages = pages

    async def conversations_members(self, **kwargs):
        self.calls.append(kwargs)
        page = len(self.calls)
        cursor = f"page-{page + 1}" if page < self.pages else ""
        return {"members": [f"U{page}A", f"U{page}B"], "response_metadata": {"next_cursor": cursor}}


async def test_members_are_read_page_by_page_up_to_a_limit():
    chat = adapter()
    chat._client = MembersClient(pages=2)  # pylint: disable=protected-access
    assert await chat.members("C1") == {"U1A", "U1B", "U2A", "U2B"}
    assert [call["cursor"] for call in chat._client.calls] == ["", "page-2"]  # pylint: disable=protected-access
    chat._client = MembersClient(pages=1000)  # pylint: disable=protected-access
    assert len(await chat.members("C1")) == 2 * slack.MEMBERS_PAGES


def test_closed_request_has_no_buttons():
    view = ApprovalView("r1", "Bash", "touch x", None, 300)
    blocks = slack_requests.request_blocks(view, "Approved by someone.", buttons=False)
    assert all(block["type"] != "actions" for block in blocks)


TABLE = """Here it is:

| SLO | Target / window | State |
|---|---|---|
| ingress-open-internal-web-app (**spends budget**) | 99.5% / 7d | `healthy` |
| ingress-requests | 99% / 7d | informational |

Done."""


def test_a_markdown_table_becomes_an_aligned_block():
    rendered = slack.to_mrkdwn(TABLE)
    assert "|" not in rendered
    assert "---" not in rendered
    block = rendered.split("```")[1].strip("\n").splitlines()
    assert block[0].startswith("SLO")
    assert block[1].startswith("ingress-open-internal-web-app (spends budget)")
    assert block[0].index("Target") == block[1].index("99.5%") == block[2].index("99% / 7d")
    assert rendered.startswith("Here it is:") and rendered.endswith("Done.")


def test_headings_become_bold_lines():
    assert slack.to_mrkdwn("## Where it stands\nok") == "*Where it stands*\nok"


def test_code_blocks_are_left_alone():
    text = "```\n| a | b |\n|---|---|\n**x**\n```"
    assert slack.to_mrkdwn(text) == text


def test_pipes_in_prose_are_not_a_table():
    assert slack.to_mrkdwn("a | b") == "a | b"


async def test_table_cells_are_escaped_after_alignment():
    chat = adapter()
    await chat.post(Place("C1"), "| a | b |\n|---|---|\n| x > y | <!channel> |")
    text = chat._client.calls[0]["text"]  # pylint: disable=protected-access
    assert "<!channel>" not in text
    assert "x &gt; y" in text


@pytest.mark.parametrize(
    "text",
    [
        "# a" + " " * 20000 + "b" + " " * 20000 + "#x",
        "## " + "# " * 20000,
        "**a" * 20000,
        "**" + "a " * 20000 + "*",
        "|" + " |" * 20000,
        "| a |\n|" + "-" * 20000 + "|x",
        ("| a | b |\n|---|---|\n" + "| x | y |\n" * 2000),
    ],
)
def test_conversion_takes_linear_time_on_hostile_text(text):
    """The agent's text is untrusted: no input may make the gateway hang."""
    started = time.perf_counter()
    slack.to_mrkdwn(text)
    assert time.perf_counter() - started < 1.0


def test_bold_pairs_and_leaves_an_unpaired_marker():
    assert slack.to_mrkdwn("**a** and **b** and **c") == "*a* and *b* and **c"


def test_heading_with_closing_hashes():
    assert slack.to_mrkdwn("### Budget ###") == "*Budget*"
    assert slack.to_mrkdwn("#not a heading") == "#not a heading"
    assert slack.to_mrkdwn("####### seven") == "####### seven"


def test_very_long_lines_pass_through():
    line = "**" + "x" * 3000 + "**"
    assert slack.to_mrkdwn(line) == line


ZW = "\u200b"
HOSTS = frozenset({"github.com", "*.grafana.net"})


def block(text, hosts=HOSTS):
    return slack.to_markdown_block(text, hosts)


def test_markdown_passes_through_for_slack_to_render():
    text = "# Title\n\n**bold** *italic* ~~gone~~\n\n> quote\n\n- a\n- b\n\n| a | b |\n|---|---|\n| 1 | 2 |"
    assert block(text) == text


def test_a_listed_link_stays_clickable():
    assert (
        block("see [the PR](https://github.com/pgmac-net/x/pull/1)")
        == "see [the PR](https://github.com/pgmac-net/x/pull/1)"
    )
    assert block("[d](https://a.b.grafana.net/d/1)") == "[d](https://a.b.grafana.net/d/1)"


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/x",
        "http://github.com/x",
        "https://github.com@evil.example/x",
        "https://github.com.evil.example/x",
        "https://evilgithub.com/x",
        "https://grafana.net/x",
        "javascript:void",
    ],
)
def test_any_other_link_shows_its_address_and_is_not_clickable(url):
    assert block(f"[Grafana]({url})") == f"Grafana (`{url}`)"


def test_a_link_title_is_dropped_and_still_checked():
    assert block('[t](https://github.com/x "title")') == "[t](https://github.com/x)"
    assert block('[t](https://evil.example "title")') == "t (`https://evil.example`)"


def test_an_image_is_only_a_link():
    assert block("![logo](https://evil.example/a.png)") == "logo (`https://evil.example/a.png`)"


def test_a_bare_url_is_clickable_only_on_a_listed_host():
    assert block("see https://github.com/x.") == "see [https://github.com/x](https://github.com/x)."
    assert block("see https://evil.example/x, ok") == "see `https://evil.example/x`, ok"


def test_reference_links_are_defused():
    assert block("[a][1]\n[1]: https://evil.example") == "\\[a][1]\n\\[1]: `https://evil.example`"


def test_mention_syntax_cannot_form():
    out = block("hi <@U1> <!channel> <#C1> <https://evil.example|docs>")
    for token in ("<@", "<!", "<#", "<https"):
        assert token not in out
    assert out.count("<" + ZW) == 4


def test_ordinary_code_is_left_alone():
    text = "```bash\ncat <<EOF > f; a < b; xs[i](y)\n```\nand `kubectl get pods -o json | jq '.[0]'` here"
    assert block(text) == text


def test_code_keeps_everything_except_what_could_become_a_mention_or_link():
    out = block("```\n<!channel> [a](https://evil.example) <@U1>\n```\nand `<@U1>` here")
    for token in ("<!", "<@", "](https"):
        assert token not in out
    assert "<" + ZW + "!channel>" in out


def test_an_unclosed_inline_code_span_is_still_checked():
    assert "<@" not in block("oops `<@U1> never closed")


def test_the_default_allows_no_link():
    assert block("[a](https://github.com/x)", frozenset()) == "a (`https://github.com/x`)"


def test_very_long_lines_cannot_carry_a_link_or_mention():
    out = block("x" * 3000 + " <!here> [a](https://evil.example)")
    assert "<!here>" not in out
    assert "](https" not in out


@pytest.mark.parametrize("text", ["[" * 1500, "[a](" * 400, "http://" * 400, "`" * 1500, "<" * 1500])
def test_markdown_conversion_is_linear_on_hostile_text(text):
    started = time.monotonic()
    block(text)
    assert time.monotonic() - started < 1


async def test_agent_prose_goes_out_as_a_markdown_block_with_an_escaped_fallback():
    chat = adapter()
    await chat.post(Place("C1", "1.0"), "**hi** <!channel>")
    call = chat._client.calls[0]  # pylint: disable=protected-access
    assert call["blocks"] == [{"type": "markdown", "text": f"**hi** <{ZW}!channel>"}]
    assert "&lt;!channel&gt;" in call["text"]


async def test_a_raw_post_has_no_blocks():
    chat = adapter()
    await chat.post(Place("C1"), "plain", raw=True)
    assert "blocks" not in chat._client.calls[0]  # pylint: disable=protected-access


async def test_text_over_the_block_limit_goes_out_as_text():
    chat = adapter()
    await chat.post(Place("C1"), "a" * (slack.MARKDOWN_BLOCK_LIMIT + 1))
    assert "blocks" not in chat._client.calls[0]  # pylint: disable=protected-access


async def test_a_refused_block_is_resent_as_text_and_logged_once(caplog):
    chat = adapter()
    original = chat._client.chat_postMessage  # pylint: disable=protected-access

    async def refuse_blocks(**kwargs):
        if "blocks" in kwargs:
            raise SlackApiError("no", {"ok": False, "error": "invalid_blocks"})
        return await original(**kwargs)

    chat._client.chat_postMessage = refuse_blocks  # pylint: disable=protected-access,invalid-name
    with caplog.at_level("WARNING"):
        await chat.post(Place("C1"), "one")
        await chat.post(Place("C1"), "two")
    assert [c["text"] for c in chat._client.calls] == ["one", "two"]  # pylint: disable=protected-access
    assert sum("invalid_blocks" in r.message for r in caplog.records) == 1


async def test_an_edit_sends_a_block_and_a_refused_one_clears_the_old_blocks():
    chat = adapter()
    await chat.update(Posted("C1", "5.0"), "now **this**")
    assert chat._client.calls[0][1]["blocks"] == [{"type": "markdown", "text": "now **this**"}]  # pylint: disable=protected-access
    original = chat._client.chat_update  # pylint: disable=protected-access

    async def refuse_blocks(**kwargs):
        if kwargs["blocks"]:
            raise SlackApiError("no", {"ok": False, "error": "invalid_blocks"})
        await original(**kwargs)

    chat._client.chat_update = refuse_blocks  # pylint: disable=protected-access
    await chat.update(Posted("C1", "5.0"), "again")
    assert chat._client.calls[-1][1]["blocks"] == []  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "text",
    [
        "\\`<@U1>\\`",  # an escaped backtick opens nothing
        "``x` <@U1> `",  # runs of different length do not pair
        "`a``b` <@U1>",
        "~~~\n```\n~~~\n<@U1>",  # a backtick line does not close a tilde fence
        "````\n```\n````\n<@U1>",  # a shorter fence does not close a longer one
        "```\n``` not a close\n```\n<@U1>",  # a closing fence has nothing after it
        "    ```\n<@U1>",  # four spaces of indent is not a fence
        "```<@U1>",  # the info string is not prose
    ],
)
def test_no_reading_of_the_code_structure_lets_a_mention_through(text):
    assert "<@" not in block(text)


def test_an_escaped_backslash_does_not_escape_the_backtick_after_it():
    # CommonMark: '\\\\' is a backslash, then '`' opens a span; the span's content is code, not prose.
    out = block("\\\\`<@U1>` and \\`<@U2>\\`")
    assert "<@" not in out


def test_tilde_and_longer_fences_hold_their_content_as_code():
    text = "~~~\n[a](x) <b>\n~~~\n````\n```\n<b> y\n````"
    assert block(text) == text


def test_a_bare_www_address_is_clickable_only_on_a_listed_host():
    assert block("see www.evil.example/x now") == "see `www.evil.example/x` now"
    assert block("see www.grafana.net/x") == "see [www.grafana.net/x](https://www.grafana.net/x)"
    assert block("awww.evil.example") == "awww.evil.example"


def test_a_listed_address_in_backticks_becomes_a_link():
    assert block("at `https://github.com/a/b`.") == "at [https://github.com/a/b](https://github.com/a/b)."
    assert block("`www.grafana.net/d`") == "[www.grafana.net/d](https://www.grafana.net/d)"
    assert block("**`https://github.com/a`**") == "**[https://github.com/a](https://github.com/a)**"


@pytest.mark.parametrize(
    "text",
    [
        "`https://evil.example/x`",  # not listed
        "`http://github.com/x`",  # not https
        "`https://github.com/x y`",  # more than an address
        "`git clone https://github.com/a/b`",  # a command, not an address
        "`https://github.com/a_(b)`",  # could end the link early
        "``https://github.com/a``",  # a double-backtick span is left as code
    ],
)
def test_other_code_spans_stay_code(text):
    assert block(text) == text


def test_an_http_address_on_a_listed_host_is_shown_not_linked():
    assert block("http://github.com/x") == "`http://github.com/x`"


# --- answering a slash command ---------------------------------------------------------------


class Response:
    def __init__(self, *codes):
        self.codes = list(codes)
        self.calls = []

    async def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return type("Reply", (), {"status_code": self.codes.pop(0)})()


SLASH = {"user_id": "U1", "channel_id": "C9", "text": "status", "response_url": "https://hooks.slack.com/secret"}


def slash(*args):
    return adapter()._command(*args)  # pylint: disable=protected-access


async def test_an_answer_is_ephemeral_and_cannot_mention_or_link():
    respond = Response(200)
    command = slash("sre", SLASH, respond)
    assert (command.name, command.user, command.channel, command.text) == ("sre", "U1", "C9", "status")
    await command.answer("**hi** <!channel> [x](https://evil.example)")
    assert len(respond.calls) == 1
    call = respond.calls[0]
    assert call["response_type"] == "ephemeral" and call["replace_original"] is False
    assert "<!channel>" not in call["text"] and "<!channel>" not in call["blocks"][0]["text"]
    assert "](https://evil" not in call["blocks"][0]["text"]


async def test_a_refused_block_is_answered_as_text_and_a_refused_answer_raises():
    respond = Response(400, 200)
    await slash("sre", SLASH, respond).answer("hi")
    assert "blocks" in respond.calls[0] and "blocks" not in respond.calls[1]
    with pytest.raises(slack.AnswerRefused):
        await slash("sre", SLASH, Response(404, 404)).answer("hi")


async def test_the_response_address_is_not_part_of_the_command():
    command = slash("sre", SLASH, Response(200))
    assert "hooks.slack.com" not in repr(command)


# --- the live charts view (homelabia#477) -----------------------------------------------------------


class CanvasClient(RecordingClient):
    """Canvas calls, each refused with create_error or edit_error when set."""

    def __init__(self):
        super().__init__()
        self.create_error: str | None = None
        self.edit_error: str | None = None

    async def conversations_canvases_create(self, **kwargs):
        self.calls.append(("canvas", kwargs))
        if self.create_error:
            raise SlackApiError("refused", {"ok": False, "error": self.create_error})
        return {"ok": True, "canvas_id": "F0CANVAS"}

    async def canvases_edit(self, **kwargs):
        self.calls.append(("edit", kwargs))
        if self.edit_error:
            raise SlackApiError("refused", {"ok": False, "error": self.edit_error})
        return {"ok": True}


def canvas_adapter(create_error: str | None = None, edit_error: str | None = None) -> slack.SlackAdapter:
    client = CanvasClient()
    client.create_error, client.edit_error = create_error, edit_error
    chat = adapter()
    chat._client = client  # pylint: disable=protected-access
    return chat


async def test_a_channel_canvas_is_made_and_replaced_whole_from_markdown():
    chat = canvas_adapter()
    assert await chat.create_channel_canvas("C1", "# Charts", "Charts: catalog-1") == "F0CANVAS"
    await chat.edit_canvas("F0CANVAS", "# Charts\n\nmore")
    (_k1, made), (_k2, edited) = chat._client.calls  # pylint: disable=protected-access
    assert made == {
        "channel_id": "C1",
        "title": "Charts: catalog-1",
        "document_content": {"type": "markdown", "markdown": "# Charts"},
    }
    assert edited == {
        "canvas_id": "F0CANVAS",
        "changes": [{"operation": "replace", "document_content": {"type": "markdown", "markdown": "# Charts\n\nmore"}}],
    }


@pytest.mark.parametrize("error", ["missing_scope", "channel_canvas_already_exists", "not_allowed", "ratelimited"])
async def test_any_refused_canvas_is_canvas_refused(error):
    chat = canvas_adapter(create_error=error)
    with pytest.raises(slack.CanvasRefused, match=error):
        await chat.create_channel_canvas("C1", "# Charts", "Charts: catalog-1")


@pytest.mark.parametrize(
    ("error", "raised"),
    [
        ("canvas_not_found", slack.CanvasGone),
        ("canvas_deleted", slack.CanvasGone),
        ("missing_scope", slack.CanvasRefused),
        ("canvas_editing_disabled", slack.CanvasRefused),
        ("ratelimited", SlackApiError),
    ],
)
async def test_a_failed_canvas_edit_says_whether_it_is_gone_refused_or_passing(error, raised):
    chat = canvas_adapter(edit_error=error)
    with pytest.raises(raised):
        await chat.edit_canvas("F0CANVAS", "# Charts")


async def test_an_uploaded_images_link_comes_from_the_upload_reply():
    chat = adapter()
    file_id = await chat.upload_image(b"\x89PNG", "t.png", "Timeline")
    assert await chat.image_link(file_id) == "https://x.slack.com/files/F1"
    assert [call[0] for call in chat._client.calls] == ["upload"]  # pylint: disable=protected-access


async def test_an_unknown_images_link_is_looked_up():
    class InfoClient(RecordingClient):
        async def files_info(self, **kwargs):
            self.calls.append(("info", kwargs))
            return {"ok": True, "file": {"permalink": "https://x.slack.com/files/F9"}}

    chat = adapter()
    chat._client = InfoClient()  # pylint: disable=protected-access
    assert await chat.image_link("F9") == "https://x.slack.com/files/F9"


async def test_a_canvas_is_renamed_with_a_rename_change():
    chat = canvas_adapter()
    await chat.rename_canvas("F0CANVAS", "Charts: catalog-1")
    ((_kind, call),) = chat._client.calls  # pylint: disable=protected-access
    change = {"operation": "rename", "title_content": {"type": "markdown", "markdown": "Charts: catalog-1"}}
    assert call == {"canvas_id": "F0CANVAS", "changes": [change]}


async def test_the_fallback_view_is_one_markdown_block_sent_as_built():
    chat = adapter()
    built = "# Charts\n\n- **Posted:** [yes, see the image](https://x.slack.com/files/F1) \\<b\\>"
    posted = await chat.post_view(Place("C1"), built)
    await chat.update_view(posted, built + " more")
    first, (_kind, second) = chat._client.calls  # pylint: disable=protected-access
    assert first["blocks"] == [{"type": "markdown", "text": built}] and first["unfurl_links"] is False
    assert second["blocks"] == [{"type": "markdown", "text": built + " more"}] and second["ts"] == "1.0"
    assert "<" not in first["text"].replace("&lt;", "")


# --- the offer of the backup agent (homelabia#668) ---------------------------------------------------

OFFER = Menu("**Down** <!channel>", "Or choose", "C1:None", (Choice("x/a", "x/a"),), Choice("x/a", "Continue"))


async def test_an_offer_is_posted_escaped_with_its_button_and_closed_without_it():
    chat = adapter()
    posted = await chat.post_offer(Place("C1", "9.0"), OFFER)
    call = chat._client.calls[0]  # pylint: disable=protected-access
    assert (call["channel"], call["thread_ts"]) == ("C1", "9.0")
    said, actions = call["blocks"]
    assert "&lt;!channel&gt;" in said["text"]["text"] and "<!channel>" not in call["text"]
    assert [e["type"] for e in actions["elements"]] == ["button", "static_select"]
    await chat.update(posted, "moved")
    _, edit = chat._client.calls[1]  # pylint: disable=protected-access
    assert all(block["type"] != "actions" for block in edit["blocks"])


class FakeApp:
    def __init__(self):
        self.actions = {}

    def action(self, name):
        return lambda function: self.actions.setdefault(name, function)


@pytest.mark.parametrize(
    ("action_id", "action", "replaces"),
    [
        (slack_menu.OFFER_BUTTON, {"value": "x/a"}, False),
        (slack_menu.OFFER_PICK, {"selected_option": {"value": "x/a"}}, False),
        (slack_menu.MENU_PICK, {"selected_option": {"value": "x/a"}}, True),
    ],
)
async def test_a_pick_reaches_the_gateway_and_an_offer_is_never_replaced_by_an_answer(action_id, action, replaces):
    picks, answers = [], []

    class Taker:  # pylint: disable=too-few-public-methods
        async def on_pick(self, pick):
            picks.append(pick)
            await pick.answer("done")

    async def ack():
        return None

    async def respond(**kwargs):
        answers.append(kwargs)

    app = FakeApp()
    slack_menu.register(app, Taker(), str)
    body = {"user": {"id": "U1"}, "actions": [{**action, "block_id": slack_menu.MENU_BLOCK + "C1:None"}]}
    await app.actions[action_id](ack, body, respond)
    assert (picks[0].user, picks[0].target, picks[0].value) == ("U1", "C1:None", "x/a")
    assert answers == [{"text": "done", "response_type": "ephemeral", "replace_original": replaces}]
