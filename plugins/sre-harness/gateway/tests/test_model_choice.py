"""'/incident model', '/incident usage', the model menu and failover, through the gateway (homelabia#657)."""

from __future__ import annotations

import asyncio
import time

import pytest

from fakes import settle
from sre_gateway import harness
from sre_gateway import models as models_module
from sre_gateway.agent import Limit, Text, TurnEnd
from sre_gateway.chat import Command, Incoming, Menu, Pick
from sre_gateway.models import ModelChoice, ModelInfo
from sre_gateway.store import Store
from test_gateway import HUB, OTHER, OWNER, STRANGER, make, open_events, write_incident  # pylint: disable=wrong-import-order

ELSEWHERE = "C" + "0ELSEWHE1"


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def choice(fallbacks=(), allowed=("a", "b", "c")):
    async def listed():
        return [ModelInfo(m, price_in=1.0, price_out=2.0) for m in ("a", "b", "c", "d")]

    return ModelChoice("opencode-go", "a", allowed, fallbacks, listed)


class Asker:
    """Runs slash commands as one user, in one channel; keeps answers and menus."""

    def __init__(self, gateway, user=OWNER):
        self.gateway, self.user = gateway, user
        self.said: list[str] = []
        self.menus: list[Menu] = []

    async def __call__(self, text, channel=ELSEWHERE, name="incident"):
        async def answer(reply):
            self.said.append(reply)

        async def choose(menu):
            self.menus.append(menu)

        before = len(self.said)
        await self.gateway.on_command(Command(name, self.user, channel, text, answer=answer, choose=choose))
        await settle()
        return "\n".join(self.said[before:])


async def opened(state, script, number=7, **kwargs):
    """A gateway whose agent has opened an incident in a channel of its own; (gateway, chat, log, channel)."""
    log: dict = {}
    incident = write_incident(state, number)
    gateway, chat, _t, records = make(
        state, [open_events(incident), *script], log, models=kwargs.pop("models", choice()), **kwargs
    )
    await gateway.on_message(Incoming(HUB, OWNER, "web is down", f"{number}.5", mentions_bot=True))
    await settle()
    session = next(s for s in gateway.sessions.values() if s.conv.incident == incident["id"])
    return gateway, chat, log, session, records


async def say(gateway, session, text, user=OWNER, ts="9.1"):
    await gateway.on_message(Incoming(session.conv.channel, user, text, ts))
    await settle()


# --- the command ------------------------------------------------------------------------------


async def test_model_alone_in_the_channel_offers_the_menu(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    ask = Asker(gateway)
    await ask("model", channel=session.conv.channel)
    menu = ask.menus[-1]
    assert menu.target == session.conv.key
    assert [c.value for c in menu.choices] == ["a", "b", "c"]
    assert "(current, default)" in menu.choices[0].label
    assert "opencode-go/a" in menu.text and "$1 in / $2 out per Mtok" in menu.text
    await gateway.shutdown()


async def test_switching_takes_effect_on_the_next_start_and_is_kept(state):
    gateway, chat, log, session, _r = await opened(state, [[Text("ok")]])
    ask = Asker(gateway)
    said = await ask("model opencode-go/b", channel=session.conv.channel)
    assert "now runs on `opencode-go/b`" in said
    assert "name-" + OWNER + " switched the model to opencode-go/b." in chat.texts()
    assert session.conv.model == "b" and session.conv.model_agent == "claude-code"
    assert session.driver is None  # the idle agent was stopped; the next message starts it on b
    await say(gateway, session, "carry on")
    assert log["models"][-1] == "b" and session.driver_model == "b"
    assert any(c.model == "b" for c in Store(state / "gateway" / "conversations.json").load())
    await gateway.shutdown()


async def test_default_goes_back(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    ask = Asker(gateway)
    await ask("model b", channel=session.conv.channel)
    assert "now runs on `opencode-go/a`" in await ask("model default", channel=session.conv.channel)
    assert session.conv.model is None
    assert "already runs on" in await ask("model a", channel=session.conv.channel)
    await gateway.shutdown()


async def test_a_model_off_the_list_shows_the_menu_instead(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    ask = Asker(gateway)
    await ask("model d", channel=session.conv.channel)
    assert "`d` is not one of the allow-list" in ask.menus[-1].text
    assert session.conv.model is None
    await gateway.shutdown()


async def test_another_incident_is_untouched(state):
    gateway, _chat, log, session, _r = await opened(state, [[Text("one")], [Text("two")]])
    log["models"].clear()
    # A second conversation, still in the hub thread.
    await gateway.on_message(Incoming(HUB, OWNER, "dns is down", "8.5", mentions_bot=True))
    await settle()
    second = next(s for s in gateway.sessions.values() if s is not session)
    await Asker(gateway)("model c", channel=session.conv.channel)
    assert second.conv.model is None and session.conv.model == "c"
    assert second.driver_model is None
    await gateway.shutdown()


async def test_elsewhere_the_incident_is_named(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    ask = Asker(gateway)
    assert "now runs on `opencode-go/b`" in await ask("model incidents-7 b")
    await ask("model incidents-7")
    assert ask.menus[-1].target == session.conv.key
    assert "No conversation has the id" in await ask("model nope")
    assert "not an incident's" in await ask("model")
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["model train is down", "model of the cluster is wrong", "usage of disk is high"])
async def test_longer_text_still_starts_an_incident(state, text):
    log: dict = {}
    gateway, _chat, _t, _r = make(state, [[]], log, models=choice())
    await Asker(gateway)(text, channel=HUB)
    assert f"started an incident: {text}" in log["messages"][0]
    await gateway.shutdown()


async def test_only_a_responder_sees_or_changes_the_model(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    ask = Asker(gateway, STRANGER)
    assert "Only listed responders" in await ask("model b", channel=session.conv.channel)
    assert "Only listed responders" in await ask("usage", channel=session.conv.channel)
    assert session.conv.model is None
    await gateway.shutdown()


async def test_a_switch_is_on_the_audit_record(state):
    changes = []
    gateway, _chat, _log, session, _r = await opened(state, [], record_model=changes.append)
    await Asker(gateway)("model b", channel=session.conv.channel)
    change = changes[-1]
    assert (change.incident, change.old, change.new, change.cause) == ("incidents-7", None, "b", "responder")
    assert OWNER in change.by
    await gateway.shutdown()


async def test_without_a_model_choice_the_gateway_says_so(state):
    gateway, _chat, _log, session, _r = await opened(state, [], models=None)
    assert "no model choice configured" in await Asker(gateway)("model b", channel=session.conv.channel)
    await gateway.shutdown()


# --- the menu ---------------------------------------------------------------------------------------


async def test_a_pick_is_checked_again(state):
    gateway, _chat, _log, session, _r = await opened(state, [])
    answers: list[str] = []

    async def answer(text):
        answers.append(text)

    await gateway.on_pick(Pick(STRANGER, session.conv.key, "b", answer))
    await gateway.on_pick(Pick(OWNER, "C404:None", "b", answer))
    await gateway.on_pick(Pick(OWNER, session.conv.key, "d", answer))
    assert session.conv.model is None
    await gateway.on_pick(Pick(OTHER, session.conv.key, "c", answer))
    await settle()
    assert session.conv.model == "c"
    assert "Only listed responders" in answers[0]
    assert "no longer open" in answers[1]
    assert "no longer allowed" in answers[2]
    assert "now runs on `opencode-go/c`" in answers[3]
    await gateway.shutdown()


# --- a choice that may no longer run ----------------------------------------------------------------


async def test_a_stale_choice_falls_back_to_the_default_with_a_notice(state):
    gateway, chat, log, session, _r = await opened(state, [[Text("ok")]])
    await Asker(gateway)("model b", channel=session.conv.channel)
    gateway.agents.models = choice(allowed=("a", "c"))
    await say(gateway, session, "carry on")
    assert log["models"][-1] is None and session.conv.model is None
    assert any("(b) is no longer allowed here" in text for text in chat.texts())
    await gateway.shutdown()


# --- failover -----------------------------------------------------------------------------------------


async def test_a_failed_model_fails_over_and_the_message_is_sent_again(state):
    failing = [TurnEnd("s", "HTTP 503: unavailable", model_failed=True)]
    gateway, chat, log, session, _r = await opened(state, [failing, [Text("on b")]], models=choice(("b", "c")))
    await say(gateway, session, "check the disk")
    assert log["models"][-2:] == [None, "b"]
    assert session.conv.model == "b"
    assert log["messages"][-1].endswith("check the disk") and "[gateway]" in log["messages"][-1]
    assert any("switched to opencode-go/b" in text for text in chat.texts())
    assert "on b" in chat.texts()
    await gateway.shutdown()


async def test_failover_stops_when_every_fallback_failed_and_keeps_the_message(state):
    failing = [TurnEnd("s", "HTTP 503: unavailable", model_failed=True)]
    gateway, chat, _log, session, _r = await opened(state, [failing, failing, failing], models=choice(("b", "c")))
    await say(gateway, session, "check the disk")
    assert any("Every fallback model failed" in text for text in chat.texts())
    assert session.held == ["[chat] name-" + OWNER + ": check the disk"]
    await gateway.shutdown()


async def test_a_usage_limit_never_fails_over(state):
    limited = [TurnEnd("s", "The agent hit its usage limit.", model_failed=False)]
    gateway, _chat, log, session, _r = await opened(state, [limited], models=choice(("b", "c")))
    await say(gateway, session, "check the disk")
    assert session.conv.model is None and "b" not in log["models"]
    await gateway.shutdown()


async def test_a_failover_is_on_the_audit_record(state):
    changes = []
    failing = [TurnEnd("s", "HTTP 503: unavailable", model_failed=True)]
    gateway, _chat, _log, session, _r = await opened(
        state, [failing, [Text("ok")]], models=choice(("b",)), record_model=changes.append
    )
    await say(gateway, session, "check")
    change = changes[-1]
    assert (change.cause, change.by, change.new) == ("failover", None, "b")
    assert "503" in change.reason
    await gateway.shutdown()


# --- usage and status ------------------------------------------------------------------------------------


async def test_usage_is_counted_by_model_and_reported(state):
    script = [[TurnEnd("s", None, 0.01, 100, 20)], [TurnEnd("s", None, 0.02, 50, 10)]]
    gateway, _chat, _log, session, _r = await opened(state, script, agent="opencode-go")
    await say(gateway, session, "one", ts="9.1")
    await Asker(gateway)("model b", channel=session.conv.channel)
    await say(gateway, session, "two", ts="9.2")
    said = await Asker(gateway)("usage", channel=session.conv.channel)
    assert "`opencode-go/a`: 100 in / 20 out tokens, $0.0100, 1 turn(s)" in said
    assert "`opencode-go/b`: 50 in / 10 out tokens, $0.0200, 1 turn(s)" in said
    assert "total: 150 in / 30 out tokens, $0.0300" in said
    assert "cost is at list price" in said
    assert "the provider does not report it" in said
    assert "Usage of incidents-7" in await Asker(gateway)("usage incidents-7")
    await gateway.shutdown()


async def test_usage_shows_the_accounts_limits_when_reported(state):
    script = [[Limit("five_hour", "allowed_warning", 0.82, 4_000_000_000), TurnEnd("s")]]
    gateway, _chat, _log, session, _r = await opened(state, script)
    await say(gateway, session, "one")
    said = await Asker(gateway)("usage", channel=session.conv.channel)
    assert "five hour: 82% used, allowed_warning, resets 2096-10-02 07:06 UTC" in said
    await gateway.shutdown()


async def test_usage_asks_the_provider_for_its_limits_each_time(state):
    now = {"limits": [Limit("5-hour", "ok", 0.0), Limit("weekly", "ok", 0.29, 4_000_000_000)]}

    async def limits():
        if now["limits"] is None:
            raise RuntimeError("down")
        return now["limits"]

    models = ModelChoice("opencode-go", "a", limits_reader=limits)
    gateway, _chat, _log, session, _r = await opened(state, [[TurnEnd("s", None, 0.01, 100, 20)]], models=models)
    await say(gateway, session, "one")
    said = await Asker(gateway)("usage", channel=session.conv.channel)
    assert "- 5-hour: 0% used, ok\n- weekly: 29% used, ok, resets 2096-10-02 07:06 UTC" in said
    now["limits"] = None
    said = await Asker(gateway)("usage", channel=session.conv.channel)
    assert "100 in / 20 out tokens, $0.0100" in said
    assert "the limits could not be read just now" in said
    await gateway.shutdown()


async def test_status_names_the_model(state):
    gateway, chat, _log, session, _r = await opened(state, [])
    await say(gateway, session, "status")
    assert any("Model: opencode-go/a" in text for text in chat.texts())
    said = await Asker(gateway)("status", name="sre")
    assert "`incidents-7` incident: idle" in said and "on `opencode-go/a`" in said
    await gateway.shutdown()


async def test_status_tells_the_default_from_a_conversations_own_model_running_or_stopped(state):
    gateway, _chat, log, session, _r = await opened(state, [], models=choice(("c",)))
    ask = Asker(gateway)
    said = await ask("status", name="sre")
    assert "Default: `opencode-go/a` (Claude Code), for questions" in said and "Not on the default" not in said
    assert "Failover order: `opencode-go/c`" in said
    await ask("model b", channel=session.conv.channel)  # its idle agent is stopped by this
    assert session.driver is None
    before = len(log["messages"])
    said = await ask("status", name="sre")
    assert "- `incidents-7`: `opencode-go/b`, stopped" in said and len(log["messages"]) == before
    session.conv.ended = True  # closed, with no agent: nothing runs on that model any more
    assert "Not on the default" not in await ask("status", name="sre")
    await gateway.shutdown()


async def test_status_names_the_model_a_turn_runs_on_until_it_ends(state):
    gate = asyncio.Event()
    gateway, chat, _log, session, _r = await opened(state, [[("wait", gate)]])
    ask = Asker(gateway)
    await say(gateway, session, "long job")
    await ask("model b", channel=session.conv.channel)
    both = "`opencode-go/a` now, `opencode-go/b` from its next turn"
    said = await ask("status", name="sre")
    assert f"on {both}" in said and f"- `incidents-7`: {both}, working" in said
    await say(gateway, session, "status", ts="9.2")
    assert any(f"Model: {both}" in text for text in chat.texts())
    gate.set()
    await settle()
    said = await ask("status", name="sre")
    assert "from its next turn" not in said and "- `incidents-7`: `opencode-go/b`, idle" in said
    await gateway.shutdown()


async def test_status_lists_a_conversation_that_failed_over(state):
    failing = [TurnEnd("s", "HTTP 503", model_failed=True)]
    gateway, _chat, _log, session, _r = await opened(state, [failing, [Text("ok")]], models=choice(("b",)))
    await say(gateway, session, "go")
    assert "- `incidents-7`: `opencode-go/b`, idle" in await Asker(gateway)("status", name="sre")
    await gateway.shutdown()


async def test_a_question_is_never_listed_as_on_another_model(state):
    gateway, _chat, _log, _session, _r = await opened(state, [[Text("fine")]], max_sessions=3)
    ask = Asker(gateway)
    await ask("how is ingress?", name="sre")
    said = await ask("status", name="sre")
    assert "question: idle" in said and "Not on the default" not in said
    await gateway.shutdown()


async def test_status_shows_what_remains_and_never_the_cost(state):
    async def limits():
        return [Limit("weekly", "ok", 0.29, 4_000_000_000)]

    models = ModelChoice("opencode-go", "a", limits_reader=limits)
    script = [[TurnEnd("s", None, 0.0123, 4321, 20)]]
    gateway, chat, _log, session, _r = await opened(state, script, models=models, agent="opencode-go")
    await say(gateway, session, "one")
    ask = Asker(gateway)
    said = await ask("status", name="sre")
    assert "What remains of OpenCode Go's usage:\n- weekly: 29% used, ok, resets 2096-10-02 07:06 UTC" in said
    assert "4,321" not in said and "0.0123" not in said
    chat.posts.clear()
    await ask("status share", name="sre")
    assert "weekly: 29% used" in "\n".join(text for _place, text in chat.posts)
    await gateway.shutdown()


@pytest.mark.parametrize("slow", [False, True])
async def test_limits_that_cannot_be_read_hide_nothing_else(state, monkeypatch, slow):
    monkeypatch.setattr(models_module, "USAGE_SECONDS", 0.05)

    async def limits():
        if slow:
            await asyncio.sleep(60)
        raise RuntimeError("down at secret.example")

    models = ModelChoice("opencode-go", "a", limits_reader=limits)
    gateway, _chat, _log, _session, _r = await opened(state, [], models=models, agent="opencode-go")
    said: list[str] = []

    async def answer(reply):
        said.append(reply)

    began = time.monotonic()
    await gateway.on_command(Command("sre", OWNER, ELSEWHERE, "status", answer=answer))
    assert time.monotonic() - began < 5
    assert "OpenCode Go's usage: the limits could not be read just now." in said[0]
    assert "### Models" in said[0] and "### Health" in said[0] and "secret" not in said[0]
    await gateway.shutdown()


@pytest.mark.parametrize(
    ("agent", "expected"),
    [("claude-code", "not reported since the gateway started"), ("pi", "the provider does not report it")],
)
async def test_an_account_nobody_can_ask_says_why(state, agent, expected):
    models = ModelChoice(agent, None)
    gateway, _chat, _log, session, _r = await opened(state, [], models=models, agent=agent)
    assert expected in await Asker(gateway)("status", name="sre")
    assert f"the account's usage: {expected}" in await Asker(gateway)("usage", channel=session.conv.channel)
    await gateway.shutdown()


async def test_a_window_that_has_reset_no_longer_shows_its_old_share(state):
    old = Limit("five_hour", "allowed_warning", 0.82, int(time.time()) - 60)
    gateway, _chat, _log, session, _r = await opened(state, [[old, TurnEnd("s")]])
    await say(gateway, session, "one")
    for said in (
        await Asker(gateway)("usage", channel=session.conv.channel),
        await Asker(gateway)("status", name="sre"),
    ):
        assert "five hour: has reset since it was last reported" in said and "82%" not in said
    await gateway.shutdown()


def test_the_audit_record_names_who_and_why(monkeypatch):
    written = []
    monkeypatch.setattr(harness.audit_hook, "is_closed", lambda _incident: False)
    monkeypatch.setattr(harness.audit_hook, "credential_names", lambda _incident: [])
    monkeypatch.setattr(harness.audit_hook, "append", lambda incident, record: written.append(record))
    change = harness.gateway_audit.ModelChange
    harness.gateway_audit.record_model_change(change("incidents-7", "s1", None, "b", "responder", "Owner (U1)"))
    harness.gateway_audit.record_model_change(change("incidents-7", "s1", "b", "c", "failover", None, "HTTP 503"))
    assert [(r["event"], r["cause"], r["to"]) for r in written] == [
        ("model_change", "responder", "b"),
        ("model_change", "failover", "c"),
    ]
    with pytest.raises(ValueError, match="names them"):
        harness.gateway_audit.record_model_change(change("incidents-7", "s1", None, "b", "responder", None))
    with pytest.raises(ValueError, match="names no one"):
        harness.gateway_audit.record_model_change(change("incidents-7", "s1", None, "b", "failover", "Owner"))
    with pytest.raises(ValueError, match="cause"):
        harness.gateway_audit.record_model_change(change("incidents-7", "s1", None, "b", "whim", None))
