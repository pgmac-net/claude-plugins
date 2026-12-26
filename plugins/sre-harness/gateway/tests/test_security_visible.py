"""A running quiet security triage can be seen: its hub line, and `sre-gateway --busy` (homelabia#725)."""

from __future__ import annotations

import asyncio
import json
import time

import pytest

from fakes import FakeChat, settle
from sre_gateway import busy, heartbeat, security
from sre_gateway.agent import TurnEnd
from sre_gateway.chat import Command, Incoming
from sre_gateway.security import NO_CONVERSATION
from test_gateway import HUB, OWNER, TOKEN  # pylint: disable=wrong-import-order
from test_runner import only  # pylint: disable=wrong-import-order
from test_security import issue, make, poll, st  # pylint: disable=wrong-import-order


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def told(gateway):
    """What `sre-gateway --busy` would say of the file the gateway has written."""
    now = time.time()
    heartbeat.beat(gateway.settings.state_dir / heartbeat.FILE, now)
    return busy.check(gateway.settings.state_dir, now)


RUNNING = (3, "busy: 1 security triage running")
IDLE = (0, "idle: nothing in flight")


class HubChat(FakeChat):
    """A chat whose posts or edits can fail or hang."""

    fail_post = fail_edit = False
    hang_edit = None

    async def post(self, place, text, raw=False):
        if self.fail_post:
            raise RuntimeError("platform error")
        return await super().post(place, text, raw)

    async def update(self, posted, text):
        if self.hang_edit:
            await self.hang_edit.wait()
        if self.fail_edit:
            raise RuntimeError("platform error")
        await super().update(posted, text)


async def drill(gateway, desk, **fields):
    desk.feed.drills["example/site#3"] = issue(3, **fields)
    await gateway.on_command(Command("incident", OWNER, HUB, "drill security example/site#3"))
    await settle(40)


async def test_a_quiet_triage_is_busy_until_its_result_is_posted(state):
    gate, chat = asyncio.Event(), HubChat()
    gateway, _c, desk, *_ = make(state, [[("wait", gate)]], {}, [issue()], chat=chat)
    await poll(gateway)
    assert told(gateway) == RUNNING
    text = (gateway.settings.state_dir / busy.FILE).read_text(encoding="utf-8")
    assert set(json.loads(text)) == {"written", "turns", "approvals", "questions", "triages"}
    assert "host-a" not in text and "example" not in text and only(desk.running) not in text
    chat.hang_edit = asyncio.Event()
    gate.set()
    await settle(40)
    assert not desk.running and told(gateway) == RUNNING, "its result is not in the hub yet"
    chat.hang_edit.set()
    await settle(40)
    assert told(gateway) == IDLE and not desk.quiet and not desk.lines
    await gateway.shutdown()


async def test_a_triage_that_times_out_is_idle_after_and_posts_its_result(state, monkeypatch):
    monkeypatch.setattr(security, "QUIET_LIMIT_SECONDS", 0.05)
    gateway, chat, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue()])
    await poll(gateway)
    assert told(gateway) == RUNNING
    await asyncio.sleep(0.1)
    await settle(40)
    assert told(gateway) == IDLE
    assert any("It did not finish: stopped after" in text for text in chat.texts())
    assert chat.edits == [("1.000", "Security triage of host-a ended, see below.")]
    await gateway.shutdown()


async def test_a_triage_whose_agent_does_not_start_is_idle_after_and_posts_its_result(state):
    gateway, chat, *_ = make(state, [], {"fail_starts": 1}, [issue()])
    await poll(gateway)
    assert told(gateway) == IDLE
    assert any("It did not finish: RuntimeError" in text for text in chat.texts())
    assert chat.edits == [("1.000", "Security triage of host-a ended, see below.")]
    await gateway.shutdown()


async def test_a_triage_that_never_became_a_task_is_not_counted(state, monkeypatch):
    def refuse(_batch):
        raise OSError("disk full")

    monkeypatch.setattr(st, "write_batch", refuse)
    gateway, chat, *_ = make(state, [], {}, [issue()])
    gateway.busy_file.publish()
    with pytest.raises(OSError):
        await gateway.security_triage.poll_once()
    assert told(gateway) == IDLE and chat.texts() == []
    await gateway.shutdown()


@pytest.mark.parametrize("ran", [True, False])
async def test_a_cancelled_triage_is_idle_after_even_if_it_never_ran(state, ran):
    gateway, _chat, desk, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue()])
    await gateway.security_triage.poll_once()
    if ran:
        await settle(40)
    assert told(gateway) == RUNNING
    only(desk.quiet).cancel()
    await settle(40)
    assert told(gateway) == IDLE
    await gateway.shutdown()


@pytest.mark.parametrize("error", [None, "boom"])
@pytest.mark.parametrize("fails", ["fail_post", "fail_edit"])
async def test_a_result_the_chat_refuses_leaves_it_idle(state, fails, error):
    gate, chat = asyncio.Event(), HubChat()
    script = [[("wait", gate), TurnEnd("s", error)]]
    gateway, *_ = make(state, script, {}, [issue()], chat=chat)
    await poll(gateway)
    setattr(chat, fails, True)
    gate.set()
    await settle(40)
    assert told(gateway) == IDLE
    # Whichever way the chat still takes carries the result.
    said = chat.texts()[1:] + [text for _ts, text in chat.edits]
    assert any("0 of 1 issue(s) commented" in text for text in said)
    assert not any("see below" in text for text in said)
    await gateway.shutdown()


async def test_an_unexpected_error_while_reporting_leaves_it_idle(state, monkeypatch):
    async def explode(*_args):
        raise ValueError("bug")

    monkeypatch.setattr(security.QuietTriage, "report", explode)
    gateway, *_ = make(state, [[]], {}, [issue()])
    await poll(gateway)
    assert told(gateway) == IDLE
    await gateway.shutdown()


async def test_a_started_line_the_chat_refuses_does_not_stop_the_triage(state):
    gate, chat, log = asyncio.Event(), HubChat(), {}
    chat.fail_post = True
    gateway, *_ = make(state, [[("wait", gate)]], log, [issue()], chat=chat)
    await poll(gateway)
    assert log["policies"] == ["quiet"] and told(gateway) == RUNNING
    chat.fail_post = False
    gate.set()
    await settle(40)
    (text,) = chat.texts()
    assert "0 of 1 issue(s) commented" in text and chat.edits == []
    await gateway.shutdown()


async def test_a_drill_says_it_started_and_posts_its_result_anew(state):
    gate = asyncio.Event()
    gateway, chat, desk, *_ = make(state, [[("wait", gate)]], {}, [])
    await drill(gateway, desk)
    (text,) = chat.texts()
    assert text.startswith("Drill: security triage of host-a started: [example/tracker#3](")
    assert told(gateway) == RUNNING
    gate.set()
    await settle(40)
    assert len(chat.texts()) == 2 and "0 of 1 issue(s) commented" in chat.texts()[1]
    assert chat.edits == [("1.000", "Drill: security triage of host-a ended, see below.")]
    assert told(gateway) == IDLE
    await gateway.shutdown()


async def test_the_started_line_and_its_edit_are_scrubbed(state):
    gateway, chat, *_ = make(state, [[]], {}, [issue(project=f"host-{TOKEN}")])
    await poll(gateway)
    said = [*chat.texts(), *(text for _ts, text in chat.edits)]
    assert len(said) == 2 and all("host-[REDACTED]" in text and TOKEN not in text for text in said)
    await gateway.shutdown()


async def test_a_reply_under_the_started_line_is_not_a_conversation(state):
    gateway, chat, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue()])
    await poll(gateway)
    await gateway.on_message(Incoming(HUB, OWNER, "how far?", "9.0", thread="1.000"))
    assert chat.told == [(OWNER, NO_CONVERSATION)] and gateway.sessions == {}
    await gateway.shutdown()


async def test_an_urgent_triage_counts_as_a_turn_and_only_once(state):
    gateway, _chat, desk, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue(priority="urgent")])
    await poll(gateway)
    code, line = told(gateway)
    assert code == 3 and line.startswith("busy: 1 agent turn running") and "triage" not in line
    assert not desk.quiet
    await gateway.shutdown()


async def test_a_stopping_gateway_is_idle_and_says_the_triage_was_cut_off(state):
    gateway, chat, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue(project=f"host-{TOKEN}")])
    await poll(gateway)
    assert told(gateway) == RUNNING
    await gateway.shutdown()
    assert told(gateway) == IDLE
    ((posted, text),) = chat.edits
    assert posted == "1.000" and text.endswith("Cut off: the gateway stopped.") and TOKEN not in text
    await settle(40)
    assert told(gateway) == IDLE and len(chat.texts()) == 1


async def test_a_chat_that_does_not_answer_holds_a_stop_up_only_briefly(state, monkeypatch):
    monkeypatch.setattr(security, "CUT_OFF_SECONDS", 0.05)
    chat = HubChat()
    gateway, *_ = make(state, [[("wait", asyncio.Event())]], {}, [issue()], chat=chat)
    await poll(gateway)
    chat.hang_edit = asyncio.Event()
    async with asyncio.timeout(2):
        await gateway.shutdown()
    assert told(gateway) == IDLE
