"""Moving an incident to the backup agent: the offer, the move and the takeover (homelabia#668, ADR 0043)."""

from __future__ import annotations

import asyncio
import json
import os

import pytest

from fakes import driver_factory, settle
from sre_gateway import config as config_module
from sre_gateway import harness
from sre_gateway.__main__ import agent_options, build_backup, main
from sre_gateway.agent import Limit, SdkDriver, Text, TurnEnd
from sre_gateway.agent_backup import Backup, backup_models
from sre_gateway.chat import Incoming, Pick
from sre_gateway.models import provider_failure
from sre_gateway.slack_menu import OFFER_BUTTON, OFFER_PICK, menu_blocks
from sre_gateway.store import Store
from test_config_and_driver import env_for, site  # noqa: F401  # pylint: disable=unused-import,wrong-import-order
from test_gateway import HUB, OTHER, OWNER, STRANGER, make, open_events, write_incident  # pylint: disable=wrong-import-order
from test_model_choice import Asker, choice, say  # pylint: disable=wrong-import-order

DOWN = [TurnEnd("s", "OpenCode Go API error: the request failed", provider_failed=True)]
OUTAGE = [TurnEnd("s", "HTTP 503", model_failed=True, provider_failed=True)]
SONNET, OPUS = "claude-code/sonnet", "claude-code/opus"


@pytest.fixture(name="state")
def _state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


def claude(script=(), problem=None):
    """A backup agent playing a script of its own; (backup, its log)."""
    log: dict = {}
    models = backup_models("claude-code", "sonnet", ())
    return Backup("claude-code", models, driver_factory(list(script), log), problem), log


async def opened(state, script, backup, **kwargs):
    """A gateway on OpenCode Go whose agent has opened incidents-7 in a channel of its own."""
    log: dict = {}
    incident = write_incident(state, 7)
    models = kwargs.pop("models", choice())
    gateway, chat, _t, _r = make(
        state, [open_events(incident), *script], log, models=models, backup=backup, agent="opencode-go", **kwargs
    )
    await gateway.on_message(Incoming(HUB, OWNER, "web is down", "7.5", mentions_bot=True))
    await settle()
    session = next(s for s in gateway.sessions.values() if s.conv.incident == incident["id"])
    return gateway, chat, log, session


class Clicker:
    """Clicks an offer's button, or picks from its select, as one user; keeps the answers."""

    def __init__(self, gateway, user=OWNER):
        self.gateway, self.user = gateway, user
        self.said: list[str] = []

    async def __call__(self, menu, value=None):
        async def answer(text):
            self.said.append(text)

        await self.gateway.on_pick(Pick(self.user, menu.target, value or menu.button.value, answer))
        await settle()
        return self.said[-1]


# --- which failures are the provider's ------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "text", "expected"),
    [
        (401, "HTTP 401", True),
        (402, "HTTP 402", True),
        (403, "HTTP 403", True),
        (429, "HTTP 429", True),
        (503, "HTTP 503", True),
        (400, "HTTP 400: monthly usage limit reached", True),
        (400, "HTTP 400: messages.3 is invalid", False),
        (400, "HTTP 400: the billing service pod is down", False),  # the request, quoted back
        (None, "The agent hit its usage limit.", True),
        (None, "error_max_turns", False),
        (None, None, False),
    ],
)
def test_provider_failures(status, text, expected):
    assert provider_failure(status, text) is expected


# --- the offer ------------------------------------------------------------------------------------


async def test_a_provider_failure_offers_the_backup_and_moves_nothing(state):
    backup, claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    assert len(chat.offers) == 1
    place, menu, posted = chat.offers[0]
    assert place == session.place and session.conv.offer == [posted.channel, posted.ts]
    assert "OpenCode Go could not answer" in menu.text and "another account" in menu.text
    assert menu.button.value == SONNET and menu.button.label == "Continue on Claude Code (sonnet)"
    assert [c.value for c in menu.choices] == [SONNET, OPUS, "claude-code/haiku"]
    assert session.held == ["[chat] name-" + OWNER + ": check the disk"]
    assert gateway.agents.agent_of(session) == "opencode-go" and not claude_log
    await gateway.shutdown()


async def test_the_button_moves_it_and_the_kept_message_follows(state):
    backup, claude_log = claude([[Text("on claude")]])
    changes = []
    gateway, chat, _log, session = await opened(state, [DOWN], backup, record_model=changes.append)
    await say(gateway, session, "check the disk")
    reply = await Clicker(gateway, OTHER)(chat.offers[0][1])
    assert "now runs on `claude-code/sonnet`" in reply and "The kept message goes to it now." in reply
    assert "on claude" in chat.texts() and not session.held
    assert claude_log["starts"] == [None] and claude_log["models"] == ["sonnet"]
    (message,) = claude_log["messages"]
    assert message.startswith("[gateway] You are taking over") and message.endswith("check the disk")
    for script in ("incident.py status", "timeline.py list", "audit.py show"):
        assert f"{script} --incident incidents-7" in message
    assert (session.conv.agent, session.conv.session_agent) == ("claude-code", "claude-code")
    assert chat.edits[-1] == (chat.offers[0][2].ts, f"name-{OTHER} moved this to claude-code/sonnet.")
    assert not session.conv.offer
    assert len(changes) == 1
    change = changes[0]
    assert (change.old_agent, change.new_agent) == ("opencode-go", "claude-code")
    assert (change.old, change.new, change.cause) == (None, "sonnet", "responder") and OTHER in change.by
    await gateway.shutdown()


async def test_the_takeover_is_said_once(state):
    backup, claude_log = claude([[Text("one")], [Text("two")]])
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    await Clicker(gateway)(chat.offers[0][1])
    await say(gateway, session, "and now?", ts="9.2")
    assert "taking over" in claude_log["messages"][0] and "taking over" not in claude_log["messages"][1]
    await gateway.shutdown()


async def test_another_model_can_be_picked_from_the_offer(state):
    backup, claude_log = claude([[Text("ok")]])
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    await Clicker(gateway)(chat.offers[0][1], OPUS)
    assert claude_log["models"] == ["opus"] and session.conv.model == "opus"
    await gateway.shutdown()


async def test_only_a_responder_may_click(state):
    backup, claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    assert "Only listed responders" in await Clicker(gateway, STRANGER)(chat.offers[0][1])
    assert not claude_log and session.conv.offer and session.held
    await gateway.shutdown()


async def test_a_message_instead_tries_the_main_agent_again_and_closes_the_offer(state):
    backup, claude_log = claude()
    gateway, chat, log, session = await opened(state, [DOWN, [Text("back")]], backup)
    await say(gateway, session, "check the disk")
    await say(gateway, session, "anything?", ts="9.2")
    assert "check the disk" in log["messages"][-1] and "anything?" in log["messages"][-1]
    assert chat.edits[-1] == (chat.offers[0][2].ts, "OpenCode Go answered again.")
    assert not session.conv.offer and not claude_log
    await gateway.shutdown()


async def test_a_second_failure_replaces_the_offer(state):
    backup, _claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN, DOWN], backup)
    await say(gateway, session, "check the disk")
    await say(gateway, session, "anything?", ts="9.2")
    assert len(chat.offers) == 2 and "newer offer" in chat.edits[-1][1]
    assert session.conv.offer == [chat.offers[1][2].channel, chat.offers[1][2].ts]
    await gateway.shutdown()


async def test_the_agents_own_fallback_models_go_first(state):
    backup, _claude_log = claude()
    gateway, chat, log, session = await opened(state, [OUTAGE, OUTAGE], backup, models=choice(("b",)))
    await say(gateway, session, "check the disk")
    assert log["models"][-1] == "b" and len(chat.offers) == 1
    assert len(session.held) == 1 and not any("Every fallback model" in t for t in chat.texts())
    await gateway.shutdown()


async def test_a_failure_that_would_follow_the_agent_is_not_offered(state):
    backup, _claude_log = claude()
    gateway, chat, _log, session = await opened(state, [[TurnEnd("s", "HTTP 400: bad request")]], backup)
    await say(gateway, session, "check the disk")
    assert not chat.offers and not session.held
    await gateway.shutdown()


@pytest.mark.parametrize("spoil", ["no backup", "no credential", "closed", "security"])
async def test_when_nothing_is_offered(state, spoil):
    backup = None if spoil == "no backup" else claude(problem="no token" if spoil == "no credential" else None)[0]
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    if spoil == "closed":
        session.conv.ended = True
    if spoil == "security":  # an urgent security triage that has not opened its incident
        session.conv.origin, session.conv.incident = "security", None
    await say(gateway, session, "check the disk")
    assert not chat.offers and not session.held
    await gateway.shutdown()


async def test_a_refused_offer_becomes_words(state):
    backup, _claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    chat.refuse_offer = True
    await say(gateway, session, "check the disk")
    assert any("`/incident model claude-code/sonnet`" in text for text in chat.texts())
    assert session.held and not session.conv.offer
    await gateway.shutdown()


async def test_a_question_is_never_offered_nor_moved(state):
    backup, claude_log = claude()
    gateway, chat, *_ = make(state, [DOWN], {}, models=choice(), backup=backup, agent="opencode-go")
    await Asker(gateway)("how full is the disk?", channel=HUB, name="sre")
    assert not chat.offers and not claude_log
    await gateway.shutdown()


# --- the move, at any time ------------------------------------------------------------------------


async def test_the_menu_lists_both_agents(state):
    backup, _claude_log = claude()
    gateway, _chat, _log, session = await opened(state, [], backup)
    ask = Asker(gateway)
    await ask("model", channel=session.conv.channel)
    assert [c.value for c in ask.menus[-1].choices] == ["a", "b", "c", SONNET, OPUS, "claude-code/haiku"]
    assert "Or move to Claude Code, which starts without this conversation" in ask.menus[-1].text
    await ask(f"model {SONNET}", channel=session.conv.channel)
    await ask("model", channel=session.conv.channel)
    menu = ask.menus[-1]
    assert [c.value for c in menu.choices][:4] == [SONNET, OPUS, "claude-code/haiku", "opencode-go/a"]
    assert menu.choices[0].label == f"{SONNET} (current)"
    await gateway.shutdown()


async def test_there_and_back_starts_afresh_each_way(state):
    backup, claude_log = claude([[Text("on claude")]])
    gateway, _chat, log, session = await opened(state, [[Text("home")]], backup)
    ask = Asker(gateway)
    assert "catches up from the incident's record" in await ask(f"model {SONNET}", channel=session.conv.channel)
    assert session.driver is None
    await say(gateway, session, "carry on")
    assert claude_log["starts"] == [None]
    said = await ask("model default", channel=session.conv.channel)
    assert "now runs on `opencode-go/a`" in said
    assert (session.conv.agent, session.conv.model) == ("", None)
    await say(gateway, session, "welcome back", ts="9.2")
    assert log["starts"][-1] is None and "taking over" in log["messages"][-1]
    await gateway.shutdown()


async def test_back_before_the_other_agent_started_resumes_the_conversation(state):
    backup, claude_log = claude()
    gateway, _chat, log, session = await opened(state, [[Text("home")]], backup)
    ask = Asker(gateway)
    await ask(f"model {SONNET}", channel=session.conv.channel)
    assert "picks up its own conversation" in await ask("model default", channel=session.conv.channel)
    await say(gateway, session, "carry on")
    assert log["starts"][-1] == "session-1" and "taking over" not in log["messages"][-1] and not claude_log
    await gateway.shutdown()


async def test_on_the_backup_a_bare_name_is_its_own_and_moves_need_the_agents_name(state):
    backup, _claude_log = claude()
    gateway, _chat, _log, session = await opened(state, [], backup)
    ask, channel = Asker(gateway), session.conv.channel
    await ask("model sonnet", channel=channel)  # not one of OpenCode Go's: the menu, not a move
    assert "`sonnet` is not one of" in ask.menus[-1].text and gateway.agents.agent_of(session) == "opencode-go"
    await ask(f"model {SONNET}", channel=channel)
    assert "now runs on `claude-code/opus`" in await ask("model opus", channel=channel)
    assert gateway.agents.agent_of(session) == "claude-code"
    await ask("model b", channel=channel)
    assert "`b` is not one of" in ask.menus[-1].text
    assert "now runs on `opencode-go/b`" in await ask("model opencode-go/b", channel=channel)
    assert (session.conv.agent, session.conv.model, session.conv.model_agent) == ("", "b", "opencode-go")
    await gateway.shutdown()


async def test_a_move_waits_for_the_turn_under_way(state):
    gate = asyncio.Event()
    backup, claude_log = claude([[Text("on claude")]])
    gateway, chat, _log, session = await opened(state, [[("wait", gate), Text("done")]], backup)
    await say(gateway, session, "long job")
    assert "when the agent's turn ends" in await Asker(gateway)(f"model {SONNET}", channel=session.conv.channel)
    assert session.busy and not claude_log
    gate.set()
    await settle()
    assert "done" in chat.texts() and session.conv.session_agent == "opencode-go"  # recorded as its own
    await say(gateway, session, "next", ts="9.2")
    assert len(claude_log["messages"]) == 1
    await gateway.shutdown()


@pytest.mark.parametrize("fallbacks", [(), ("b",)])
async def test_moved_while_a_failing_turn_ran_the_message_goes_to_the_new_agent(state, fallbacks):
    gate = asyncio.Event()
    backup, claude_log = claude([[Text("on claude")]])
    gateway, chat, log, session = await opened(state, [[("wait", gate), *OUTAGE]], backup, models=choice(fallbacks))
    await say(gateway, session, "check the disk")
    await Asker(gateway)(f"model {SONNET}", channel=session.conv.channel)
    gate.set()
    await settle(40)
    assert claude_log["messages"][0].endswith("check the disk") and not chat.offers
    assert "b" not in log["models"] and session.conv.model == "sonnet"
    await gateway.shutdown()


async def test_a_closed_incident_cannot_be_moved(state):
    backup, _claude_log = claude()
    gateway, _chat, _log, session = await opened(state, [], backup)
    session.conv.ended = True
    assert "is closed" in await Asker(gateway)(f"model {SONNET}", channel=session.conv.channel)
    assert gateway.agents.agent_of(session) == "opencode-go"
    await gateway.shutdown()


async def test_the_backup_failing_says_how_to_go_back(state):
    backup, _claude_log = claude([DOWN])
    gateway, chat, log, session = await opened(state, [[Text("home")]], backup)
    ask = Asker(gateway)
    await ask(f"model {SONNET}", channel=session.conv.channel)
    await say(gateway, session, "check the disk")
    assert any("Claude Code could not answer" in t and "/incident model default" in t for t in chat.texts())
    assert "The kept message goes to it now" in await ask("model default", channel=session.conv.channel)
    assert log["messages"][-1].endswith("check the disk") and not chat.offers
    await gateway.shutdown()


async def test_an_unattended_triage_stays_triage_only(state):
    backup, claude_log = claude([[Text("ok")]])
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    session.conv.policy, session.conv.triage_token = "triage-only", "tok"
    session.queue.put_nowait("an alert")
    await settle()
    await Clicker(gateway)(chat.offers[0][1])
    assert claude_log["triage"] == ["tok"] and claude_log["policies"] == ["triage-only"]
    assert session.conv.policy == "triage-only"
    await gateway.shutdown()


# --- restarts and settings that changed -----------------------------------------------------------


async def restarted(state, backup, script=()):
    log: dict = {}
    gateway, chat, *_ = make(state, list(script), log, models=choice(), backup=backup, agent="opencode-go")
    gateway.load()
    await settle()
    return gateway, chat, log, next(iter(gateway.sessions.values()))


async def test_a_move_survives_a_restart_and_so_does_the_takeover(state):
    backup, _claude_log = claude()
    gateway, _chat, _log, session = await opened(state, [], backup)
    await Asker(gateway)(f"model {OPUS}", channel=session.conv.channel)
    await gateway.shutdown()
    backup, claude_log = claude([[Text("ok")]])
    gateway, _chat, _log, session = await restarted(state, backup)
    await say(gateway, session, "carry on")
    assert claude_log["models"] == ["opus"] and "taking over" in claude_log["messages"][0]
    await gateway.shutdown()


@pytest.mark.parametrize("gone", [True, False])
async def test_a_backup_that_went_away_returns_the_incident(state, gone):
    backup, _claude_log = claude([[Text("ok")]])
    gateway, _chat, _log, session = await opened(state, [], backup)
    await Asker(gateway)(f"model {SONNET}", channel=session.conv.channel)
    await say(gateway, session, "one")
    await gateway.shutdown()
    left = None if gone else claude(problem="no token")[0]
    gateway, chat, log, session = await restarted(state, left, [[Text("home")]])
    await say(gateway, session, "carry on")
    assert "home" in chat.texts() and log["starts"] == [None] and log["models"] == [None]
    assert any("(sonnet) is no longer allowed here" in text for text in chat.texts())
    assert session.conv.agent == ""
    await gateway.shutdown()


async def test_an_old_button_after_a_restart_still_works(state):
    backup, _claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    menu = chat.offers[0][1]
    await gateway.shutdown()
    assert Store(state / "gateway" / "conversations.json").load()[0].offer
    gateway, _chat, _log, session = await restarted(state, claude()[0])
    reply = await Clicker(gateway)(menu)
    assert "now runs on `claude-code/sonnet`" in reply and "kept message" not in reply
    await gateway.shutdown()


# --- usage, limits and status ---------------------------------------------------------------------


async def test_usage_and_limits_are_each_agents_own(state):
    mine = Limit("five_hour", "allowed", 0.4)
    script = [[mine, TurnEnd("s", cost_usd=0.5, tokens_in=10, tokens_out=2)]]
    backup, _claude_log = claude(script)
    gateway, _chat, _log, session = await opened(state, [], backup)
    ask = Asker(gateway)
    await ask(f"model {SONNET}", channel=session.conv.channel)
    await say(gateway, session, "carry on")
    said = await ask("usage", channel=session.conv.channel)
    assert "`claude-code/sonnet`: 10 in / 2 out tokens, $0.5000" in said and "five hour: 40% used" in said
    assert "not billed" in said
    assert backup.limits and not gateway.agents.limits
    await gateway.shutdown()


async def test_a_limit_warning_names_the_agent_it_is_about(state):
    backup, _claude_log = claude([[Limit("five_hour", "allowed", 0.96), TurnEnd("s")]])
    gateway, chat, _log, session = await opened(state, [], backup)
    await Asker(gateway)(f"model {SONNET}", channel=session.conv.channel)
    await say(gateway, session, "carry on")
    assert any("Claude Code's five hour limit is 96% used" in text for text in chat.texts())
    assert not any("OpenCode Go's" in text for text in chat.texts())
    await gateway.shutdown()


async def test_status_shows_a_conversation_on_the_backup_and_both_accounts(state):
    backup, claude_log = claude([[Limit("five_hour", "allowed", 0.4), TurnEnd("s")]])
    gateway, _chat, _log, session = await opened(state, [], backup)
    ask = Asker(gateway)
    assert "Claude Code's usage: not reported since" in await ask("status", name="sre")
    assert not claude_log  # asking starts neither agent
    await ask(f"model {SONNET}", channel=session.conv.channel)
    await say(gateway, session, "carry on")
    said = await ask("status", name="sre")
    assert f"- `incidents-7`: `{SONNET}`, idle" in said
    assert "What remains of OpenCode Go's usage" in said and "- five hour: 40% used, allowed" in said
    await gateway.shutdown()


async def test_the_usage_of_a_backup_that_cannot_be_used_is_left_out(state):
    backup, _claude_log = claude(problem="no credential")
    gateway, _chat, _log, _session = await opened(state, [], backup)
    assert "Claude Code's usage" not in await Asker(gateway)("status", name="sre")
    await gateway.shutdown()


async def test_status_says_whether_the_backup_is_ready(state):
    backup, _claude_log = claude()
    gateway, _chat, _log, session = await opened(state, [], backup)
    ask = Asker(gateway)
    assert "Backup agent: claude-code/sonnet, ready" in await ask("status", name="sre")
    backup.problem = "no Claude credential"
    assert "Backup agent: claude-code/sonnet, unavailable: no Claude credential" in await ask("status", name="sre")
    await ask("model", channel=session.conv.channel)
    assert "is unavailable: no Claude credential" in ask.menus[-1].text and len(ask.menus[-1].choices) == 3
    gateway.agents.backup = None
    assert "Backup agent" not in await ask("status", name="sre")
    await gateway.shutdown()


# --- the audit record -----------------------------------------------------------------------------


def test_the_audit_record_names_the_agents_only_on_a_move(monkeypatch):
    kept = []
    monkeypatch.setattr(harness.gateway_audit.audit_hook, "append", lambda _incident, record: kept.append(record))
    monkeypatch.setattr(harness.gateway_audit.audit_hook, "is_closed", lambda _incident: False)
    monkeypatch.setattr(harness.gateway_audit.audit_hook, "credential_names", lambda _incident: set())
    change = harness.gateway_audit.ModelChange
    record = harness.gateway_audit.record_model_change
    record(change("i-7", None, None, "sonnet", "responder", "me", None, "opencode-go", "claude-code"))
    record(change("i-7", None, None, "b", "responder", "me"))
    assert (kept[0]["from_agent"], kept[0]["to_agent"]) == ("opencode-go", "claude-code")
    assert "from_agent" not in kept[1] and "to_agent" not in kept[1]


# --- settings and the credential ------------------------------------------------------------------

TOKEN = "fake-claude-" + "credential-0123456789"
GO = {"SRE_GATEWAY_AGENT": "opencode-go", "SRE_GATEWAY_MODEL": "a", "OPENCODE_API_KEY": "fake-key"}


def test_the_backup_is_off_unless_set(site):  # noqa: F811  # pylint: disable=redefined-outer-name
    config = config_module.load(env_for(site, **GO, CLAUDE_CODE_OAUTH_TOKEN=TOKEN), take_tokens=False)
    assert build_backup(config) is None and not config.claude_token


def test_the_backups_settings(site):  # noqa: F811  # pylint: disable=redefined-outer-name
    env = env_for(
        site, **GO, SRE_GATEWAY_BACKUP=SONNET, SRE_GATEWAY_BACKUP_MODELS="opus", CLAUDE_CODE_OAUTH_TOKEN=TOKEN
    )
    backup = build_backup(config_module.load(env, take_tokens=False))
    assert backup.problem is None and backup.models.allowed == ("sonnet", "opus")
    env.pop("CLAUDE_CODE_OAUTH_TOKEN")
    backup = build_backup(config_module.load(env, take_tokens=False))
    assert backup.state() == "claude-code/sonnet, unavailable: no Claude credential (CLAUDE_CODE_OAUTH_TOKEN)"


@pytest.mark.parametrize("named", ["pi/x", "sonnet", "claude-code/", "opencode-go/b"])
def test_other_backups_are_refused(site, named):  # noqa: F811  # pylint: disable=redefined-outer-name
    with pytest.raises(config_module.ConfigError, match="must be claude-code/<model>"):
        config_module.load(env_for(site, **GO, SRE_GATEWAY_BACKUP=named), take_tokens=False)


def test_claude_code_cannot_have_a_backup(site):  # noqa: F811  # pylint: disable=redefined-outer-name
    with pytest.raises(config_module.ConfigError, match="needs SRE_GATEWAY_AGENT=opencode-go"):
        config_module.load(env_for(site, SRE_GATEWAY_BACKUP=SONNET), take_tokens=False)


def test_the_token_leaves_the_environment_and_reaches_only_the_backup(site, monkeypatch):  # noqa: F811  # pylint: disable=redefined-outer-name
    env = env_for(site, **GO, SRE_GATEWAY_BACKUP=SONNET, CLAUDE_CODE_OAUTH_TOKEN=TOKEN)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config = config_module.load()
    # What the main agent's commands and MCP servers inherit.
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in os.environ and TOKEN not in json.dumps(dict(os.environ))
    assert TOKEN not in repr(config)
    assert agent_options(config, None, None).env["CLAUDE_CODE_OAUTH_TOKEN"] == TOKEN
    driver = build_backup(config).driver_factory(None, None)
    assert isinstance(driver, SdkDriver)
    options = driver._options_for(None, None)  # pylint: disable=protected-access
    assert options.model == "sonnet"  # not the main agent's model


@pytest.mark.parametrize(("token", "said"), [(TOKEN, "sonnet, ready"), ("", "sonnet, unavailable: no Claude")])
def test_check_reports_the_backup_and_passes_either_way(site, monkeypatch, capsys, token, said):  # noqa: F811  # pylint: disable=redefined-outer-name
    env = env_for(site, **GO, SRE_GATEWAY_BACKUP=SONNET, CLAUDE_CODE_OAUTH_TOKEN=token)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert main(["--check"]) == 0
    out = capsys.readouterr().out
    assert f"backup agent: claude-code/{said}" in out and TOKEN not in out


# --- Slack ----------------------------------------------------------------------------------------


async def test_the_offers_blocks(state):
    backup, _claude_log = claude()
    gateway, chat, _log, session = await opened(state, [DOWN], backup)
    await say(gateway, session, "check the disk")
    (block,) = menu_blocks(chat.offers[0][1])
    button, select = block["elements"]
    assert (button["action_id"], button["value"]) == (OFFER_BUTTON, SONNET)
    assert select["action_id"] == OFFER_PICK and len(select["options"]) == 3
    assert block["block_id"].endswith(session.conv.key)
    await gateway.shutdown()
