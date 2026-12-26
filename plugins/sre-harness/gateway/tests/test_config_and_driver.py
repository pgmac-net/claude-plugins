"""Configuration, the link to the harness, and the SDK driver's mapping of messages to events."""

# The driver's mapping and permission callback are tested directly.
# pylint: disable=protected-access

from __future__ import annotations

import json
import os
import shutil
from types import SimpleNamespace

import pytest
import yaml
from claude_agent_sdk import (
    AssistantMessage,
    PermissionResultAllow,
    PermissionResultDeny,
    ResultMessage,
    SystemMessage,
    TextBlock,
    ToolPermissionContext,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)

from sre_gateway import config as config_module
from sre_gateway import harness, prompts
from sre_gateway.__main__ import agent_options, opencode_go_problems, pi_problems
from sre_gateway.agent import PermissionAnswer, SdkDriver, Text, ToolCall, ToolOutput, TurnEnd

USER = "U" + "0OWNER001"
CHANNEL = "C" + "0HUB00001"
BOT = "xoxb-" + "123456789012-abcdefghijkl"
APP = "xapp-" + "1-A0123456789-0123456789"


@pytest.fixture
def site(tmp_path, monkeypatch):
    root = tmp_path / "site"
    shutil.copytree(harness.PLUGIN_ROOT / "templates" / "site-repo", root)
    doc = yaml.safe_load((root / "site.yaml").read_text(encoding="utf-8"))
    doc["chat"] = {
        "adapter": "slack",
        "hub_channel": CHANNEL,
        "responders": [USER],
        "approvers": [USER],
        "approval_ttl_seconds": 120,
        "secrets_env": {"bot_token": "TEST_SLACK_BOT", "app_token": "TEST_SLACK_APP"},
    }
    (root / "site.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return root


def env_for(site, **extra):
    return {"SRE_HARNESS_SITE": str(site), "TEST_SLACK_BOT": BOT, "TEST_SLACK_APP": APP, **extra}


# --- configuration ----------------------------------------------------------------


def test_the_container_refuses_pi_by_name(site):
    env = env_for(site, SRE_GATEWAY_AGENT="pi", SRE_GATEWAY_CONTAINER="1")
    with pytest.raises(config_module.ConfigError, match="pi is not supported in the container image"):
        config_module.load(env, take_tokens=False)


@pytest.mark.parametrize("agent", ["claude-code", "opencode-go"])
def test_the_container_accepts_its_agents(site, agent):
    config = config_module.load(env_for(site, SRE_GATEWAY_AGENT=agent, SRE_GATEWAY_CONTAINER="1"), take_tokens=False)
    assert config.agent == agent


def test_pi_still_loads_outside_the_container(site):
    assert config_module.load(env_for(site, SRE_GATEWAY_AGENT="pi"), take_tokens=False).agent == "pi"


def test_load_reads_chat_and_takes_tokens_out_of_the_environment(site, monkeypatch):
    monkeypatch.setenv("TEST_SLACK_BOT", BOT)
    monkeypatch.setenv("TEST_SLACK_APP", APP)
    config = config_module.load(env_for(site))
    assert config.tokens == {"bot_token": BOT, "app_token": APP}
    assert config.approval_ttl == 120
    assert config.idle_stop_seconds == 30 * 60
    assert config.max_sessions == 2
    assert config.approvers == frozenset({USER})
    assert "TEST_SLACK_BOT" not in os.environ
    assert "TEST_SLACK_APP" not in os.environ
    assert BOT not in repr(config)


def test_missing_token_is_an_error(site):
    env = env_for(site)
    del env["TEST_SLACK_APP"]
    with pytest.raises(config_module.ConfigError, match="TEST_SLACK_APP"):
        config_module.load(env, take_tokens=False)


def test_no_chat_section_is_an_error(site):
    doc = yaml.safe_load((site / "site.yaml").read_text(encoding="utf-8"))
    doc["chat"] = {}
    (site / "site.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(config_module.ConfigError, match="no chat section"):
        config_module.load(env_for(site), take_tokens=False)


def test_invalid_site_is_an_error(site):
    doc = yaml.safe_load((site / "site.yaml").read_text(encoding="utf-8"))
    doc["chat"]["approvers"] = ["U" + "0STRANGE1"]
    (site / "site.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    with pytest.raises(config_module.ConfigError, match="not valid: .*chat/approvers/0: not listed"):
        config_module.load(env_for(site), take_tokens=False)


def test_agent_options_load_only_the_chat_policy(site):
    config = config_module.load(env_for(site), take_tokens=False)
    options = agent_options(config, "session-9", None)
    assert options.setting_sources == []
    assert options.permission_mode == "default"
    assert options.resume == "session-9"
    assert options.plugins == [{"type": "local", "path": str(harness.PLUGIN_ROOT)}]
    assert options.cwd == str(config.site_root)
    permissions = json.loads(options.settings)["permissions"]
    assert "WebFetch" in permissions["deny"]
    assert any("kube_read.py" in rule for rule in permissions["allow"])
    assert "kube_read.py" in options.system_prompt["append"]
    assert options.env == {"SRE_HARNESS_SITE": str(config.site_root), "SRE_HARNESS_NO_CURRENT": "1"}
    assert "--incident <id>" in options.system_prompt["append"]
    assert BOT not in json.dumps(options.env)


def test_triage_options_narrow_the_rules_and_flag_the_scripts(site):
    config = config_module.load(env_for(site), take_tokens=False)
    options = agent_options(config, None, None, triage="ab" * 16)
    assert options.env[harness.sre_common.TRIAGE_ENV] == "ab" * 16
    permissions = json.loads(options.settings)["permissions"]
    assert any(rule.endswith("incident.py open --auto *)") for rule in permissions["allow"])
    assert any(rule.endswith("incident.py close *)") for rule in permissions["deny"])
    assert "UNATTENDED TRIAGE" in options.system_prompt["append"]


def test_question_options_use_the_question_rules_and_instructions(site):
    config = config_module.load(env_for(site), take_tokens=False)
    options = agent_options(config, None, None, question=True)
    assert harness.sre_common.TRIAGE_ENV not in options.env
    permissions = json.loads(options.settings)["permissions"]
    assert not any("incident.py open" in rule or "timeline.py" in rule for rule in permissions["allow"])
    assert any(rule.endswith("timeline.py *)") for rule in permissions["deny"])
    assert any("slo.py status" in rule for rule in permissions["allow"])
    assert "This is a QUESTION, not an incident" in options.system_prompt["append"]
    assert "start-incident skill. Open the record" not in options.system_prompt["append"]
    assert config.question_idle_seconds == 300


@pytest.mark.parametrize("urgent", [False, True])
def test_security_options_carry_the_token_and_their_own_rules(site, urgent):
    config = config_module.load(env_for(site), take_tokens=False)
    token = "cd" * 16
    options = agent_options(config, None, None, triage=token if urgent else None, security=token)
    assert options.env[harness.sre_common.SECURITY_ENV] == token
    assert (harness.sre_common.TRIAGE_ENV in options.env) == urgent
    permissions = json.loads(options.settings)["permissions"]
    assert any(rule.endswith("security_triage.py submit *)") for rule in permissions["allow"])
    assert any(rule.endswith("incident.py open --auto *)") for rule in permissions["allow"]) == urgent
    assert "SECURITY TRIAGE" in options.system_prompt["append"]
    assert str(config.site_root) in options.system_prompt["append"], "it is told what it may read"


def test_a_joined_security_session_keeps_its_batch_under_the_chat_rules(site):
    config = config_module.load(env_for(site), take_tokens=False)
    token = "cd" * 16
    options = agent_options(config, None, None, security=token, private=True)
    assert options.env[harness.sre_common.SECURITY_ENV] == token
    assert harness.sre_common.TRIAGE_ENV not in options.env
    permissions = json.loads(options.settings)["permissions"]
    assert permissions == harness.chat_policy.joined_rules(config.chat)
    assert not any(" submit" in rule or " update" in rule for rule in permissions["allow"])
    assert "security_triage.py update" in options.system_prompt["append"]
    assert "SECURITY TRIAGE, started by the gateway with no person" not in options.system_prompt["append"]


def test_a_security_conversation_is_told_which_repositories_are_private(site):
    config = config_module.load(env_for(site), take_tokens=False)
    joined = agent_options(config, None, None, private=True)
    listed = joined.env[harness.sre_common.PRIVATE_ENV].split(",")
    private = {r["repo"] for r in config.doc["repos"].values() if r["visibility"] == "private"}
    public = {r["repo"] for r in config.doc["repos"].values() if r["visibility"] == "public"}
    assert set(listed) == private and not public & set(listed)
    assert harness.sre_common.SECURITY_ENV not in joined.env
    assert harness.sre_common.PRIVATE_ENV in agent_options(config, None, None, security="ab" * 16).env
    assert harness.sre_common.PRIVATE_ENV not in agent_options(config, None, None).env


@pytest.mark.parametrize(
    ("kwargs", "read_only"),
    [
        ({}, False),
        ({"triage": "ab" * 16}, False),
        ({"question": True}, True),
        ({"security": "cd" * 16}, True),
        ({"security": "cd" * 16, "triage": "cd" * 16}, False),
        ({"security": "cd" * 16, "private": True}, False),
    ],
)
def test_sessions_under_the_question_rules_are_flagged_read_only(site, kwargs, read_only):
    config = config_module.load(env_for(site), take_tokens=False)
    options = agent_options(config, None, None, **kwargs)
    assert (options.env.get(harness.sre_common.READONLY_ENV) == "1") == read_only
    rules = json.loads(options.settings)["permissions"]
    note_denied = any(rule.endswith("chart.py note *)") for rule in rules["deny"])
    assert note_denied == read_only, "the flag and the rules agree"


def test_incident_sessions_are_told_to_keep_their_charts_and_questions_are_not():
    assert "chart.py note" in prompts.system_append("/s")
    assert "chart.py note" in prompts.system_append("/s", triage=True)
    assert "chart.py note" in prompts.system_append("/s", joined=True)
    question = prompts.system_append("/s", question=True)
    assert "chart.py note" not in question and "share.py" in question
    assert "--clear conclusion" in prompts.system_append("/s") and "--clear" not in question
    assert "by the title `chart.py` printed" in prompts.system_append("/s")


def test_pi_accepts_security_triage_configured(site):
    config = config_module.load(env_for(site), take_tokens=False)
    config.doc["security_triage"] = {"enabled": False, "owner": "example", "trusted_authors": ["bot-owner"]}
    assert not any("security triage" in problem for problem in pi_problems(config))


def test_opencode_go_load_reads_its_settings_and_takes_the_key_out_of_the_environment(site, monkeypatch):
    monkeypatch.setenv("OPENCODE_API_KEY", "oc_test_key")
    env = env_for(
        site,
        OPENCODE_API_KEY="oc_test_key",
        SRE_GATEWAY_AGENT="opencode-go",
        SRE_GATEWAY_MODEL="opencode-go/deepseek-v4.1-flash",
        SRE_GATEWAY_OPENCODE_BASE_URL="http://127.0.0.1:9/v1",
        SRE_GATEWAY_OPENCODE_TIMEOUT="12.5",
    )
    config = config_module.load(env)
    assert config.agent == "opencode-go"
    assert config.opencode_api_key == "oc_test_key"
    assert config.opencode_base_url == "http://127.0.0.1:9/v1"
    assert config.opencode_timeout == 12.5
    assert config_module.opencode_model_id(config.model) == "deepseek-v4.1-flash"
    assert "oc_test_key" not in repr(config)
    assert "OPENCODE_API_KEY" not in os.environ


def test_opencode_go_model_parsing_and_problems(site):
    assert config_module.opencode_model_id("deepseek-v4.1-flash") == "deepseek-v4.1-flash"
    assert config_module.opencode_model_id("opencode-go/deepseek-v4.1-flash") == "deepseek-v4.1-flash"
    assert config_module.opencode_model_id("other/model") is None
    assert config_module.opencode_model_id("opencode-go/") is None
    assert config_module.opencode_model_id(None) is None
    config = config_module.load(
        env_for(site, SRE_GATEWAY_AGENT="opencode-go", SRE_GATEWAY_MODEL="deepseek-v4.1-flash"),
        take_tokens=False,
    )
    assert any("OPENCODE_API_KEY" in problem for problem in opencode_go_problems(config))
    config.opencode_api_key = "oc_test_key"
    assert opencode_go_problems(config) == []
    config.model = "other/model"
    assert any("model id" in problem for problem in opencode_go_problems(config))
    config.model = "deepseek-v4.1-flash"
    config.opencode_base_url = "not-a-url"
    assert any("SRE_GATEWAY_OPENCODE_BASE_URL" in problem for problem in opencode_go_problems(config))
    config.opencode_base_url = config_module.OPENCODE_DEFAULT_BASE_URL
    config.opencode_timeout = 0
    assert any("SRE_GATEWAY_OPENCODE_TIMEOUT" in problem for problem in opencode_go_problems(config))


# --- the harness link -------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "kind"),
    [
        ("uv run /opt/p/scripts/incident.py open --title x --severity P2", "open"),
        ("uv run /opt/p/scripts/incident.py attach incidents-7", "attach"),
        ("uv run /opt/p/scripts/incident.py close", "close"),
        ("uv run /opt/p/scripts/incident.py status", None),
        ("echo incident.py open", None),
    ],
)
def test_incident_calls_are_recognised(command, kind):
    assert harness.incident_call(command) == kind


@pytest.mark.usefixtures("site")
def test_opened_incident_needs_matching_local_state():
    state_file = harness.sre_common.incident_state_path("incidents-7")
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_text(json.dumps({"id": "incidents-7", "url": "https://example.com/7"}), encoding="utf-8")
    good = json.dumps({"id": "incidents-7", "url": "https://example.com/7", "bind": "0" * 32})
    assert harness.opened_incident(f"Cleared state.\n{good}\n")["id"] == "incidents-7"
    forged_url = json.dumps({"id": "incidents-7", "url": "https://elsewhere/7"})
    assert harness.opened_incident(forged_url) is None
    assert harness.opened_incident(json.dumps({"id": "../../etc", "url": "x"})) is None
    assert harness.opened_incident("not json") is None


def test_scrub_removes_tokens_without_a_digest():
    secrets = harness.outbound_secrets(extra={"bot_token": BOT})
    text = harness.scrub(f"token {BOT} here", secrets)
    assert BOT not in text
    assert "sha256" not in text


# --- the SDK driver ----------------------------------------------------------------


def test_sdk_messages_become_events():
    driver = SdkDriver(lambda resume, can_use: None, None)
    assert driver._events(SystemMessage("init", {"session_id": "s-1"})) == []
    assert driver.session_id == "s-1"
    assistant = AssistantMessage(
        [TextBlock("Looking."), TextBlock("  "), ToolUseBlock("t-1", "Bash", {"command": "date"})], "m"
    )
    assert driver._events(assistant) == [Text("Looking."), ToolCall("t-1", "Bash", {"command": "date"})]
    user = UserMessage([ToolResultBlock("t-1", [{"type": "text", "text": "Mon"}], False)])
    assert driver._events(user) == [ToolOutput("t-1", "Mon", False)]
    limited = AssistantMessage([], "m", error="rate_limit")
    assert driver._events(limited)[0].text.startswith("Claude Code hit its usage limit.")
    result = ResultMessage("error_max_turns", 1, 1, True, 3, "s-2", total_cost_usd=0.01)
    assert driver._events(result) == [TurnEnd("s-2", "error_max_turns", 0.01, provider_failed=True)]
    auth = ResultMessage("success", 1, 1, True, 1, "s-2", api_error_status=401)
    assert driver._events(auth)[0].error == "API error 401"
    failed = ResultMessage("success", 1, 1, True, 1, "s-2")
    assert driver._events(failed)[0].error == "the turn ended with an error"
    fine = ResultMessage("success", 1, 1, False, 1, "s-2")
    assert driver._events(fine)[0].error is None
    assert driver.session_id == "s-2"


async def test_permission_callback_binds_to_the_call_and_never_changes_input():
    seen = []

    async def ask(tool, data, call_id):
        seen.append((tool, data, call_id))
        return PermissionAnswer(data["command"] == "touch ok", "no")

    driver = SdkDriver(lambda resume, can_use: None, ask)
    allowed = await driver._can_use_tool("Bash", {"command": "touch ok"}, ToolPermissionContext(tool_use_id="t-1"))
    assert isinstance(allowed, PermissionResultAllow)
    assert allowed.updated_input == {"command": "touch ok"}
    denied = await driver._can_use_tool("Bash", {"command": "rm x"}, ToolPermissionContext(tool_use_id="t-2"))
    assert isinstance(denied, PermissionResultDeny)
    assert denied.message == "no"
    unbound = await driver._can_use_tool("Bash", {"command": "touch ok"}, ToolPermissionContext())
    assert isinstance(unbound, PermissionResultDeny)
    assert len(seen) == 2


class FakeClient:
    """The SDK's client: each query is answered with the next list of messages."""

    def __init__(self, *messages):
        self.messages, self.interrupts = list(messages), 0

    async def query(self, _message):
        return None

    async def receive_response(self):
        while self.messages:
            item = self.messages.pop(0)
            yield item
            if hasattr(item, "num_turns"):
                return

    async def interrupt(self):
        self.interrupts += 1


def sdk_result(num_turns, **extra):
    values = {"subtype": "success", "is_error": False, "session_id": "s", "total_cost_usd": None, "origin": None}
    return SimpleNamespace(**{**values, "num_turns": num_turns, **extra})


async def test_an_empty_result_about_a_background_task_does_not_end_the_turn(monkeypatch):
    """What Claude Code sends first when it resumes after a stop ended a command it had in the background."""
    driver = SdkDriver(lambda resume, can_use: None, None)
    task = sdk_result(0, origin={"kind": "task-notification"})
    client = driver._client = FakeClient(task, "answer", sdk_result(1))
    ends = {"answer": [Text("Here it is.")]}
    monkeypatch.setattr(
        driver, "_events", lambda item: ends[item] if isinstance(item, str) else [TurnEnd("s", str(item.num_turns))]
    )
    assert [event async for event in driver.turn("hello")] == [Text("Here it is."), TurnEnd("s", "1")]
    await driver.interrupt()
    assert client.interrupts == 1
