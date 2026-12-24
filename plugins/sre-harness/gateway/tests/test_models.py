"""Which models a conversation may run on, what fails over, and how usage is counted (homelabia#657)."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import aiohttp
import pytest
from aiohttp import web

from sre_gateway import __main__ as main
from sre_gateway.agent import SdkDriver
from sre_gateway.chat import Choice, Menu
from sre_gateway.config import model_list
from sre_gateway.models import (
    Limit,
    ModelChoice,
    ModelInfo,
    add_usage,
    canonical,
    model_failure,
    opencode_limits_reader,
    opencode_usage_url,
    parse_opencode_limits,
    parse_opencode_models,
    parse_pi_models,
)
from sre_gateway.pi import message_usage
from sre_gateway.slack_menu import MENU_BLOCK, MENU_PICK, menu_blocks


def test_model_lists_take_commas_or_spaces_in_order_without_repeats():
    assert model_list("opencode-go/b, c  d,b,,") == ("opencode-go/b", "c", "d", "b")
    assert model_list(" a a ") == ("a",)
    assert not model_list(None) and not model_list("")


def listing(*ids: str):
    async def listed():
        return [ModelInfo(i, price_in=1.0, price_out=2.0) for i in ids]

    return listed


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (503, "HTTP 503: upstream unavailable"),
        (404, "HTTP 404: model not found"),
        (None, "API error 529, overloaded_error"),
        (None, "the API timed out after 180s"),
        (400, "HTTP 400: model glm-9 is not supported"),
        (None, "Unknown model: foo/bar"),
        (429, "HTTP 429: The inference service is overloaded. Please try again later."),
        (None, "429 the inference service is overloaded"),
    ],
)
def test_a_models_fault_fails_over(status, text):
    assert model_failure(status, text)


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (429, "HTTP 429: too many requests, model overloaded"),
        (429, "HTTP 429: usage limit reached, service overloaded"),
        (429, "HTTP 429"),
        (None, "The agent hit its usage limit. It will continue when the limit resets"),
        (None, "rate_limit_error from 503 upstream"),
        (401, "HTTP 401: unauthorized"),
        (403, "HTTP 403: forbidden"),
        (None, "billing_error"),
        (None, "the agent stopped without finishing its turn"),
        (None, None),
    ],
)
def test_the_accounts_fault_never_fails_over(status, text):
    assert not model_failure(status, text)


def test_names_are_spelled_as_the_agent_takes_them():
    assert canonical("opencode-go", "opencode-go/glm-5.4") == "glm-5.4"
    assert canonical("opencode-go", "glm-5.4") == "glm-5.4"
    assert canonical("opencode-go", "openai/gpt-6") is None
    assert canonical("pi", "claude-bridge/claude-opus-5-5") == "claude-bridge/claude-opus-5-5"
    assert canonical("pi", "opus") is None
    assert canonical("claude-code", "sonnet") == "sonnet"
    for bad in ("", "  ", "two words", "x" * 200, None):
        assert canonical("claude-code", bad) is None


async def test_an_allow_list_bounds_the_choice_and_the_default_is_always_allowed():
    choice = ModelChoice("opencode-go", "opencode-go/a", ("b", "opencode-go/c"), (), listing("a", "b", "c", "d"))
    assert [info.id for info in await choice.options()] == ["a", "b", "c"]
    assert await choice.resolve("opencode-go/b") == "b"
    assert await choice.resolve("a") == "a"
    assert await choice.resolve("d") is None
    assert choice.still_allowed("c") and not choice.still_allowed("d")


async def test_without_an_allow_list_the_providers_list_is_the_choice():
    choice = ModelChoice("opencode-go", "a", (), (), listing("b", "c"))
    assert [info.id for info in await choice.options()] == ["a", "b", "c"]
    assert await choice.resolve("c") == "c"
    assert await choice.resolve("zz") is None
    assert choice.still_allowed("c") and not choice.still_allowed("zz")


async def test_an_unreadable_provider_list_keeps_the_last_one_and_allows_what_was_chosen():
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        raise OSError("down")

    choice = ModelChoice("opencode-go", "a", (), (), flaky)
    assert [info.id for info in await choice.options()] == ["a"]
    # Nothing was ever listed: a choice made earlier is not taken away.
    assert choice.still_allowed("b")


async def test_the_provider_list_is_cached():
    calls = {"n": 0}

    async def counted():
        calls["n"] += 1
        return [ModelInfo("a")]

    now = [0.0]
    choice = ModelChoice("opencode-go", "a", (), (), counted, clock=lambda: now[0])
    await choice.options()
    await choice.options()
    assert calls["n"] == 1
    now[0] = 10_000.0
    await choice.options()
    assert calls["n"] == 2


def test_failover_follows_the_order_and_skips_what_was_tried():
    choice = ModelChoice("opencode-go", "a", ("a", "b", "c", "d"), ("b", "c", "d"))
    assert choice.next_fallback(None, {"a"}) == "b"  # the default is not on the list: start at the top
    assert choice.next_fallback("b", {"a", "b"}) == "c"
    assert choice.next_fallback("d", {"d"}) == "b"  # wraps round
    assert choice.next_fallback("c", {"a", "b", "c", "d"}) is None
    assert ModelChoice("opencode-go", "a").next_fallback(None, set()) is None


def test_fallbacks_must_be_allowed():
    assert ModelChoice("opencode-go", "a", ("a", "b"), ("b", "z")).problems() == [
        "fallback models not in the allow-list: z"
    ]
    assert not ModelChoice("opencode-go", "a", (), ("z",)).problems()  # no list: the provider decides


def test_shown_names_the_provider_for_opencode():
    assert ModelChoice("opencode-go", "a").shown(None) == "opencode-go/a"
    assert ModelChoice("opencode-go", "a").shown("b") == "opencode-go/b"
    assert ModelChoice("claude-code", None).shown(None) == "the agent's default"


def test_opencode_models_that_cannot_call_tools_are_left_out():
    doc = {
        "data": [
            {
                "id": "glm-5.4",
                "name": "GLM",
                "capabilities": {"tools": {"supported": True}},
                "cost": {"text": {"input": {"price": 1.4}, "output": {"price": 4.4}}},
            },
            {"id": "text-embedding-3-small", "capabilities": {"tools": {"supported": False}}},
            {"id": "no-capabilities"},
            "junk",
        ]
    }
    found = parse_opencode_models(doc)
    assert found == [ModelInfo("glm-5.4", "GLM", 1.4, 4.4)]
    assert found[0].price() == "$1.4 in / $4.4 out per Mtok"
    assert parse_opencode_models({"data": "x"}) == [] and parse_opencode_models(None) == []


def test_pi_model_list_rows():
    text = (
        "[llama-cpp] failed to reach http://localhost/v1/models\n"
        "provider        model                       context  max-out\n"
        "claude-bridge   claude-haiku-5-5            1M       128K\n"
        "opencode-go     glm-5.4                     200K     64K\n"
    )
    assert [m.id for m in parse_pi_models(text)] == ["claude-bridge/claude-haiku-5-5", "opencode-go/glm-5.4"]


def test_usage_adds_up_by_model():
    usage: dict = {}
    add_usage(usage, "a", 10, 2, 0.5)
    add_usage(usage, "a", 5, None, None)
    add_usage(usage, "b", None, None, None)  # nothing reported: no entry, no turn
    assert usage == {"a": {"in": 15, "out": 2, "cost": 0.5, "turns": 2}}


def test_the_menu_fits_slacks_limits():
    choices = tuple(Choice(f"m{i}", "x" * 100, "y" * 100) for i in range(120)) + (Choice("v" * 151, "too long"),)
    blocks = menu_blocks(Menu("text", "Choose", "C1:None", choices))
    assert blocks is not None
    block = blocks[0]
    assert block["block_id"] == MENU_BLOCK + "C1:None"
    select = block["elements"][0]
    assert select["action_id"] == MENU_PICK
    assert len(select["options"]) == 100
    assert all(len(o["text"]["text"]) <= 75 and len(o["description"]["text"]) <= 75 for o in select["options"])
    assert menu_blocks(Menu("text", "Choose", "x" * 300, choices)) is None
    assert menu_blocks(Menu("text", "Choose", "t", ())) is None


# --- what the Claude and Pi drivers report ------------------------------------------------------------


def result(total, usage=None, error_status=None, is_error=False):
    return SimpleNamespace(
        session_id="s1",
        total_cost_usd=total,
        usage=usage,
        api_error_status=error_status,
        is_error=is_error,
        subtype="success",
        terminal_reason=None,
    )


def test_claude_turns_report_their_own_cost_not_the_running_total():
    driver = SdkDriver(lambda *_: None, None)
    usage = {"input_tokens": 10, "cache_read_input_tokens": 90, "output_tokens": 5}
    first = driver._turn_end(result(0.10, usage))  # pylint: disable=protected-access
    second = driver._turn_end(result(0.25, usage))  # pylint: disable=protected-access
    assert (first.cost_usd, second.cost_usd) == (pytest.approx(0.10), pytest.approx(0.15))
    assert (first.tokens_in, first.tokens_out) == (100, 5)
    assert not first.model_failed


def test_claude_marks_an_overloaded_model_but_not_a_rate_limit():
    driver = SdkDriver(lambda *_: None, None)
    overloaded = driver._turn_end(result(None, error_status=529, is_error=True))  # pylint: disable=protected-access
    limited = driver._turn_end(result(None, error_status=429, is_error=True))  # pylint: disable=protected-access
    assert overloaded.model_failed and not limited.model_failed
    assert overloaded.tokens_in is None


def test_pi_message_usage():
    record = {
        "message": {
            "role": "assistant",
            "usage": {"input": 10, "cacheRead": 5, "output": 3, "cost": {"total": 0.002}},
        }
    }
    assert message_usage(record) == (15, 3, 0.002)
    assert message_usage({"message": {"role": "user", "usage": {"input": 1}}}) is None
    assert message_usage({"message": {"role": "assistant"}}) is None


# --- the account's limits (homelabia#669) ----------------------------------------------------------------

KEY = "oc_sk_never_shown"
METER = {"status": "ok", "percent": 25, "resetsAt": "2026-12-28T00:00:00.000Z"}
RESET = 1_798_416_000


def test_opencode_limits_are_read_in_order():
    doc = {"usage": {"monthly": {**METER, "status": "rate-limited", "percent": 100}, "weekly": METER, "rolling": METER}}
    assert parse_opencode_limits(doc) == [
        Limit("5-hour", "ok", 0.25, RESET),
        Limit("weekly", "ok", 0.25, RESET),
        Limit("monthly", "rate-limited", 1.0, RESET),
    ]


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "ok",
        {},
        {**METER, "percent": None},
        {**METER, "percent": True},
        {**METER, "percent": "25"},
        {**METER, "percent": 101},
        {**METER, "percent": float("nan")},
        {**METER, "status": None},
        {**METER, "status": "<!channel> ok"},
    ],
)
def test_a_malformed_limit_is_left_out(bad):
    assert parse_opencode_limits({"usage": {"rolling": bad, "weekly": METER}}) == [Limit("weekly", "ok", 0.25, RESET)]


@pytest.mark.parametrize("when", [None, "soon", 5])
def test_a_limit_without_a_readable_reset_time_still_shows(when):
    assert parse_opencode_limits({"usage": {"weekly": {**METER, "resetsAt": when}}}) == [Limit("weekly", "ok", 0.25)]


@pytest.mark.parametrize("doc", [None, [], {}, {"usage": None}, {"usage": []}])
def test_an_answer_without_limits_gives_none(doc):
    assert not parse_opencode_limits(doc)


@pytest.mark.parametrize("base", ["https://h/inference/go/openai/v1", "https://h/inference/go/v1/"])
def test_the_usage_url_is_beside_the_configured_api(base):
    assert opencode_usage_url(base) == "https://h/inference/go/v1/usage"


@pytest.fixture(name="served")
async def _served():
    """Serves what the test sets at the usage path; returns (base URL, the answer to give, the requests seen)."""
    answer: dict = {}
    seen: list[tuple[str, str | None]] = []

    async def handle(request):
        seen.append((request.path, request.headers.get("Authorization")))
        return web.Response(status=answer.get("status", 200), text=answer["text"], headers=answer.get("headers"))

    app = web.Application()
    app.router.add_get("/{path:.*}", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    yield f"http://127.0.0.1:{port}/go/openai/v1", answer, seen
    await runner.cleanup()


def reading(base: str) -> ModelChoice:
    return ModelChoice("opencode-go", "a", limits_reader=opencode_limits_reader(base, KEY))


async def test_the_limits_are_asked_for_with_the_key(served):
    base, answer, seen = served
    answer["text"] = json.dumps({"usage": {"weekly": METER}})
    assert await reading(base).limits() == [Limit("weekly", "ok", 0.25, RESET)]
    assert seen == [("/go/v1/usage", f"Bearer {KEY}")]


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ({"status": 403, "text": f"no subscription for {KEY}"}, "HTTP 403"),
        ({"status": 302, "text": "", "headers": {"Location": "/elsewhere"}}, "HTTP 302"),
        ({"text": f"<html>{KEY}</html>"}, "JSONDecodeError"),
        ({"text": "{}"}, "no limits in the answer"),
    ],
)
async def test_unreadable_limits_are_logged_without_the_key(served, caplog, answer, reason):
    base, given, seen = served
    given.update(answer)
    assert await reading(base).limits() is None
    assert len(seen) == 1  # a redirect is not followed
    assert reason in caplog.text and KEY not in caplog.text


async def test_a_clients_error_is_logged_by_type_only(caplog):
    async def broken():
        raise aiohttp.ClientError(f"request with {KEY}")

    assert await ModelChoice("opencode-go", "a", limits_reader=broken).limits() is None
    assert "ClientError" in caplog.text and KEY not in caplog.text


async def test_a_slow_provider_does_not_hold_the_answer(monkeypatch, caplog):
    async def slow():
        await asyncio.sleep(30)

    monkeypatch.setattr("sre_gateway.models.USAGE_SECONDS", 0.01)
    assert await ModelChoice("opencode-go", "a", limits_reader=slow).limits() is None
    assert "TimeoutError" in caplog.text


@pytest.mark.parametrize(("agent", "reads"), [("opencode-go", True), ("pi", False), ("claude-code", False)])
def test_only_opencode_go_is_asked_for_its_limits(agent, reads, tmp_path):
    config = SimpleNamespace(
        agent=agent, model=None, models=(), fallback_models=(), pi="pi", pi_home=tmp_path,
        opencode_base_url="https://h/go/openai/v1", opencode_api_key=KEY,
    )  # fmt: skip
    assert main.model_choice(config).reads_limits is reads
