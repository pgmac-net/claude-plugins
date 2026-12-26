"""The direct OpenCode Go gateway agent, against a local fake Chat Completions server."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import os
import socket
from types import SimpleNamespace

import aiohttp.web
import pytest

from sre_gateway import direct_tools, harness, opencode
from sre_gateway.__main__ import opencode_go_driver_factory, opencode_go_problems
from sre_gateway.agent import Notice, PermissionAnswer, Text, ToolCall, ToolOutput, TurnEnd
from sre_gateway.config import Config


class FakeAPI:
    def __init__(self):
        self.requests: list[dict] = []
        self.responses: list[tuple[int, dict]] = []
        self.url = ""

    async def handle(self, request):
        body = await request.json()
        self.requests.append(
            {
                "path": request.path,
                "headers": {key.lower(): value for key, value in request.headers.items()},
                "body": body,
            }
        )
        status, payload = self.responses.pop(0)
        return aiohttp.web.json_response(payload, status=status)


@pytest.fixture
async def fake_api():
    fake = FakeAPI()
    app = aiohttp.web.Application()
    app.router.add_post("/chat/completions", fake.handle)
    runner = aiohttp.web.AppRunner(app)
    await runner.setup()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    site = aiohttp.web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    fake.url = f"http://127.0.0.1:{port}"
    yield fake
    await runner.cleanup()


def response(content="", tool_calls=None, cost=0.0):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return (
        200,
        {
            "id": "cmpl-1",
            "model": "deepseek-v4.1-flash",
            "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {"cost": cost, "total_tokens": 10},
        },
    )


def call(name, arguments, call_id="call-1"):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


class Approver:
    def __init__(self, allow=True):
        self._allow = allow
        self.asked = []

    async def __call__(self, tool, tool_input, call_id):
        self.asked.append((tool, tool_input, call_id))
        return PermissionAnswer(self._allow, "approved" if self._allow else "an approver said no")


def chat_policy():
    return harness.tool_policy.Policy.from_rules(harness.chat_policy.rules({}))


def make_setup(fake_api, tmp_path, **overrides):
    site = tmp_path / "site"
    site.mkdir(exist_ok=True)
    values = {
        "api_key": "oc_test_key",
        "base_url": fake_api.url,
        "model": "deepseek-v4.1-flash",
        "cwd": site,
        "session_dir": tmp_path / "opencode-sessions",
        "timeout": 5.0,
        "plugin_root": harness.PLUGIN_ROOT,
        "env": {"SRE_HARNESS_SITE": str(site), harness.sre_common.NO_CURRENT_ENV: "1"},
    }
    values.update(overrides)
    return opencode.OpenCodeSetup(**values)


async def started(fake_api, tmp_path, responses, **kwargs):
    setup = make_setup(fake_api, tmp_path, **kwargs.pop("setup", {}))
    fake_api.responses.extend(responses)
    ask = kwargs.pop("ask", Approver())
    resume = kwargs.pop("resume", None)
    driver = opencode.OpenCodeDriver(
        setup,
        kwargs.pop("policy", chat_policy()),
        ask,
        system_append=kwargs.pop("system_append", "extra"),
        **kwargs,
    )
    await driver.start(resume)
    return driver, ask


async def events_of(driver, message="hello"):
    return [event async for event in driver.turn(message)]


async def test_a_reply_uses_the_go_request_contract_and_persists_history(fake_api, tmp_path):
    fake_api.responses.append(response("Hello", cost=0.01))
    driver, _ask = await started(fake_api, tmp_path, [])
    session_id = driver.session_id
    try:
        events = await events_of(driver, "hello")
    finally:
        await driver.stop()
    assert events == [Text("Hello"), TurnEnd(session_id, cost_usd=0.01)]
    request = fake_api.requests[0]
    assert request["path"] == "/chat/completions"
    assert request["headers"]["authorization"] == "Bearer oc_test_key"
    assert request["headers"]["x-opencode-session"] == session_id
    assert request["headers"]["user-agent"].startswith("sre-gateway/")
    assert request["body"]["model"] == "deepseek-v4.1-flash"
    assert request["body"]["stream"] is False
    system = request["body"]["messages"][0]["content"]
    assert "sre-harness chat gateway" in system and "start-incident" in system
    assert request["body"]["messages"][-1] == {"role": "user", "content": "hello"}
    path = tmp_path / "opencode-sessions" / f"{session_id}.json"
    assert path.is_file() and (path.stat().st_mode & 0o777) == 0o600
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["messages"][-1] == {"role": "assistant", "content": "Hello"}
    assert "extra" in saved["system"]


async def test_a_tool_call_runs_with_policy_and_loops_back(fake_api, tmp_path):
    site = tmp_path / "site"
    site.mkdir(exist_ok=True)
    (site / "notes.txt").write_text("hello file", encoding="utf-8")
    driver, ask = await started(
        fake_api,
        tmp_path,
        [
            response(tool_calls=[call("read", {"path": "notes.txt"})]),
            response("done", cost=0.02),
        ],
    )
    try:
        events = await events_of(driver, "read notes")
    finally:
        await driver.stop()
    assert ask.asked == []
    assert ToolCall("call-1", "Read", {"path": "notes.txt"}) in events
    assert ToolOutput("call-1", "hello file", False) in events
    assert Text("done") in events
    assert isinstance(events[-1], TurnEnd) and events[-1].cost_usd == 0.02
    assert len(fake_api.requests) == 2
    first, second = fake_api.requests
    tool_names = {item["function"]["name"] for item in first["body"]["tools"]}
    assert {"bash", "read", "write", "edit", "grep", "find", "ls", "Skill"} <= tool_names
    assistant = second["body"]["messages"][-2]
    assert assistant["tool_calls"][0]["function"]["name"] == "read"
    assert second["body"]["messages"][-1] == {
        "role": "tool",
        "tool_call_id": "call-1",
        "content": "hello file",
    }


async def test_an_ask_goes_to_the_approval_callback_and_runs_when_allowed(fake_api, tmp_path):
    driver, ask = await started(
        fake_api,
        tmp_path,
        [
            response(tool_calls=[call("bash", {"command": "printf approved"})]),
            response("done"),
        ],
    )
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert ask.asked == [("Bash", {"command": "printf approved"}, "call-1")]
    assert ToolCall("call-1", "Bash", {"command": "printf approved"}) in events
    assert any(isinstance(event, ToolOutput) and event.text == "approved" for event in events)


async def test_the_shell_tool_asks_for_the_description_an_approver_reads(fake_api, tmp_path):
    asked = {"command": "printf approved", "description": "Prints a word; changes nothing."}
    driver, ask = await started(fake_api, tmp_path, [response(tool_calls=[call("bash", asked)]), response("done")])
    try:
        await events_of(driver)
    finally:
        await driver.stop()
    tools = {item["function"]["name"]: item["function"]["parameters"] for item in fake_api.requests[0]["body"]["tools"]}
    # The approval broker refuses a command with no description, so the model must be told to give one.
    assert "description" in tools["bash"]["properties"] and "description" in tools["bash"]["required"]
    assert ask.asked == [("Bash", asked, "call-1")]


async def test_an_ask_refusal_blocks_execution(fake_api, tmp_path):
    driver, ask = await started(
        fake_api,
        tmp_path,
        [
            response(tool_calls=[call("bash", {"command": "printf denied"})]),
            response("done"),
        ],
        ask=Approver(allow=False),
    )
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert ask.asked == [("Bash", {"command": "printf denied"}, "call-1")]
    assert not any(isinstance(event, ToolCall) for event in events)
    assert any(isinstance(event, ToolOutput) and "an approver said no" in event.text for event in events)
    tool_message = fake_api.requests[1]["body"]["messages"][-1]
    assert tool_message["role"] == "tool" and "an approver said no" in tool_message["content"]


async def test_a_denied_tool_never_asks_and_is_reported_to_the_model(fake_api, tmp_path):
    driver, ask = await started(
        fake_api,
        tmp_path,
        [
            response(tool_calls=[call("bash", {"command": "printenv"})]),
            response("done"),
        ],
    )
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert ask.asked == []
    assert not any(isinstance(event, ToolCall) for event in events)
    output = next(event for event in events if isinstance(event, ToolOutput))
    assert output.is_error and output.text.startswith("Refused:")
    assert fake_api.requests[1]["body"]["messages"][-1]["content"].startswith("Refused:")


@pytest.mark.parametrize(
    ("status", "expected"),
    [(401, "OPENCODE_API_KEY"), (403, "refused the request"), (429, "usage limit")],
)
async def test_http_errors_become_a_notice_and_turn_end(fake_api, tmp_path, status, expected):
    fake_api.responses.append((status, {"error": "nope"}))
    driver, _ask = await started(fake_api, tmp_path, [])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert not any(isinstance(event, Text) for event in events)
    assert any(isinstance(event, Notice) and expected in event.text for event in events)
    assert isinstance(events[-1], TurnEnd) and events[-1].error and expected in events[-1].error


async def test_a_skill_can_be_loaded_with_the_skill_tool(fake_api, tmp_path):
    driver, _ask = await started(
        fake_api,
        tmp_path,
        [response(tool_calls=[call("Skill", {"name": "start-incident"})]), response("done")],
    )
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    output = next(event for event in events if isinstance(event, ToolOutput))
    assert "name: start-incident" in output.text
    assert "Available skills:" in fake_api.requests[0]["body"]["messages"][0]["content"]


async def test_history_resumes_and_missing_or_corrupt_history_starts_fresh(  # pylint: disable=too-many-locals
    fake_api, tmp_path, caplog
):
    driver, _ask = await started(fake_api, tmp_path, [response("first")])
    session_id = driver.session_id
    await events_of(driver, "one")
    await driver.stop()
    fake_api.responses.append(response("second"))
    second, _ask2 = await started(fake_api, tmp_path, [], resume=session_id)
    try:
        events = await events_of(second, "two")
    finally:
        await second.stop()
    assert events == [Text("second"), TurnEnd(session_id)]
    messages = fake_api.requests[-1]["body"]["messages"]
    assert [message["content"] for message in messages if message["role"] in ("user", "assistant")] == [
        "one",
        "first",
        "two",
    ]
    missing = "ses_" + "0" * 32
    caplog.set_level(logging.WARNING)
    fresh, _ask3 = await started(fake_api, tmp_path, [], resume=missing)
    assert fresh.session_id != missing and fresh.session_id.startswith("ses_")
    await fresh.stop()
    assert "is missing" in caplog.text
    corrupt = "ses_" + "1" * 32
    path = tmp_path / "opencode-sessions" / f"{corrupt}.json"
    path.write_text("not json", encoding="utf-8")
    fresh2, _ask4 = await started(fake_api, tmp_path, [], resume=corrupt)
    assert fresh2.session_id != corrupt
    await fresh2.stop()
    assert "could not read" in caplog.text


def test_builtin_tools_cover_file_search_and_skill_operations(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    context = direct_tools.ToolEnv(cwd=site, plugin_root=harness.PLUGIN_ROOT)
    toolbox = direct_tools.DirectToolbox(context)
    for name in ("bash", "read", "write", "edit", "grep", "find", "ls", "Skill"):
        assert toolbox.has(name)
    out, err = asyncio.run(toolbox.execute("write", {"path": "a.txt", "content": "one\ntwo\n"}))
    assert not err and "Wrote" in out
    out, err = asyncio.run(toolbox.execute("edit", {"path": "a.txt", "oldText": "two", "newText": "three"}))
    assert not err
    out, err = asyncio.run(toolbox.execute("read", {"path": "a.txt"}))
    assert not err and out == "one\nthree"
    out, err = asyncio.run(toolbox.execute("grep", {"pattern": "three", "path": "."}))
    assert not err and "a.txt:2:three" in out
    out, err = asyncio.run(toolbox.execute("find", {"pattern": "*.txt"}))
    assert not err and out.endswith("a.txt")
    out, err = asyncio.run(toolbox.execute("ls", {}))
    assert not err and "a.txt" in out
    out, err = asyncio.run(toolbox.execute("Skill", {"name": "start-incident"}))
    assert not err and "name: start-incident" in out
    out, err = asyncio.run(toolbox.execute("Skill", {"name": "../start-incident"}))
    assert err


async def test_mcp_servers_are_advertised_and_routed(tmp_path, monkeypatch):
    class FakeClient:
        def __init__(self, server, **_kwargs):
            self.server = server

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return None

        async def list_tools(self):
            return SimpleNamespace(
                tools=[
                    SimpleNamespace(name="echo", description="Echo", input_schema={"type": "object", "properties": {}})
                ]
            )

        async def call_tool(self, name, arguments):
            return SimpleNamespace(content=[SimpleNamespace(text=f"{name}:{arguments}")], is_error=False)

    monkeypatch.setattr(direct_tools, "Client", FakeClient)
    async with direct_tools.MCPManager({"fake": {"command": "fake-mcp"}}, {"PATH": "/usr/bin"}) as mcp:
        assert mcp.has("mcp__fake__echo")
        assert mcp.specs[0]["function"]["name"] == "mcp__fake__echo"
        output, is_error = await mcp.call("mcp__fake__echo", {"x": 1})
        assert not is_error and output == "echo:{'x': 1}"
    servers, warnings = direct_tools.prepare_mcp_servers(
        {
            "sse": {"type": "sse", "url": "http://x"},
            "nagios": {"type": "http", "url": "http://nagios"},
        },
        {"nagios_url": "http://127.0.0.1/", "nagios_user": "u", "nagios_pass": "p"},
        "/usr/bin/nagios-mcp",
        tmp_path / "home",
    )
    assert "nagios" in servers and "sse" not in servers
    assert any("SSE" in warning for warning in warnings)
    secret = tmp_path / "home" / "nagios-mcp.json"
    assert (secret.stat().st_mode & 0o777) == 0o600
    data = json.loads(secret.read_text(encoding="utf-8"))
    assert data["nagios_pass"] == "p" and data["ca_cert_path"] is None


def test_without_a_local_nagios_mcp_the_configured_server_stays(tmp_path):
    """The gateway container ships no nagios-mcp: the agent keeps the HTTPS server, never no Nagios at all."""
    remote = {"type": "http", "url": "https://nagios-mcp.example/mcp"}
    servers, warnings = direct_tools.prepare_mcp_servers(
        {"nagios": remote},
        {"nagios_url": "http://127.0.0.1/", "nagios_user": "u", "nagios_pass": "p"},
        None,
        tmp_path / "home",
    )
    assert servers == {"nagios": remote}
    assert not warnings
    assert not (tmp_path / "home" / "nagios-mcp.json").exists(), "no login file for a server that is not run"


def test_with_neither_nagios_server_the_agent_is_warned(tmp_path):
    servers, warnings = direct_tools.prepare_mcp_servers(
        {}, {"nagios_url": "http://127.0.0.1/", "nagios_user": "u", "nagios_pass": "p"}, None, tmp_path / "home"
    )
    assert not servers
    assert any("no Nagios tools" in warning for warning in warnings)


async def test_audit_hook_records_the_direct_agent_and_binds(tmp_path, fake_api, monkeypatch):
    state = tmp_path / "xdg"
    monkeypatch.setenv("XDG_STATE_HOME", str(state))
    site = tmp_path / "site"
    site.mkdir(exist_ok=True)
    (site / "notes.txt").write_text("audit me", encoding="utf-8")
    driver, _ask = await started(
        fake_api,
        tmp_path,
        [response(tool_calls=[call("read", {"path": "notes.txt"})]), response("done")],
    )
    session = driver.session_id
    sessions = state / "sre-harness" / "sessions"
    sessions.mkdir(parents=True)
    (sessions / f"opencode-go-{session}.json").write_text(json.dumps({"incident": "incidents-7"}))
    try:
        await events_of(driver)
    finally:
        await driver.stop()
    records = [
        json.loads(line)
        for line in (state / "sre-harness" / "audit" / "incidents-7.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [record["event"] for record in records] == ["attempt", "complete"]
    assert {(record["agent"], record["model"]) for record in records} == {
        ("opencode-go", "opencode-go/deepseek-v4.1-flash")
    }
    assert records[1]["tool"] == "Read" and records[1]["tool_use_id"] == "call-1"


def factory_config(fake_api, tmp_path, **overrides):
    values = {
        "site_root": tmp_path / "site",
        "doc": {
            "incident": {"timezone": "UTC"},
            "repos": {"cat": {"repo": "example/catalog", "visibility": "private"}},
        },
        "chat": {"allow": []},
        "tokens": {},
        "model": "opencode-go/deepseek-v4.1-flash",
        "agent": "opencode-go",
        "opencode_api_key": "oc_test_key",
        "opencode_base_url": fake_api.url,
        "opencode_timeout": 5.0,
        "state_dir": tmp_path / "state",
    }
    values.update(overrides)
    return Config(**values)


def test_opencode_go_problems_and_pi_factory_are_separate(fake_api, tmp_path):
    config = factory_config(fake_api, tmp_path)
    assert opencode_go_problems(config) == []
    bad_model = factory_config(fake_api, tmp_path, model="other/model")
    assert any("model id" in problem for problem in opencode_go_problems(bad_model))
    missing_key = factory_config(fake_api, tmp_path, opencode_api_key="")
    assert any("OPENCODE_API_KEY" in problem for problem in opencode_go_problems(missing_key))
    assert opencode_go_problems(config) == []
    del config


async def test_direct_factory_selects_security_modes_and_strips_api_key(tmp_path, fake_api):
    config = factory_config(fake_api, tmp_path)
    (tmp_path / "site").mkdir(exist_ok=True)
    token = "cd" * 16

    quiet_ask = Approver(allow=True)
    quiet = opencode_go_driver_factory(config)(quiet_ask, None, security=token)
    await quiet.start(None)
    script = (
        'printf %s "$SRE_HARNESS_SECURITY:$SRE_HARNESS_READONLY:$SRE_HARNESS_PRIVATE:'
        '$SRE_HARNESS_TRIAGE:${OPENCODE_API_KEY:-absent}"'
    )
    fake_api.responses.extend([response(tool_calls=[call("bash", {"command": script})]), response("done")])
    events = await events_of(quiet)
    await quiet.stop()
    assert "SECURITY TRIAGE" in fake_api.requests[0]["body"]["messages"][0]["content"]
    assert "Nothing you write is posted" in fake_api.requests[0]["body"]["messages"][0]["content"]
    assert quiet_ask.asked == [("Bash", {"command": script}, "call-1")]
    output = next(event for event in events if isinstance(event, ToolOutput))
    assert output.text == f"{token}:1:example/catalog::absent"

    urgent_ask = Approver(allow=True)
    fake_api.responses.extend(
        [
            response(tool_calls=[call("bash", {"command": f"uv run {harness.SCRIPTS}/incident.py close"})]),
            response("done"),
        ]
    )
    urgent = opencode_go_driver_factory(config)(urgent_ask, token, security=token, private=True)
    await urgent.start(None)
    events = await events_of(urgent)
    await urgent.stop()
    assert "Submit every issue FIRST" in fake_api.requests[2]["body"]["messages"][0]["content"]
    assert urgent_ask.asked == []
    assert not any(isinstance(event, ToolCall) for event in events)

    joined_ask = Approver(allow=True)
    update = "uv run /s/security_triage.py update --issue example/tracker#1 --urgency accept"
    fake_api.responses.extend([response(tool_calls=[call("bash", {"command": update})]), response("done")])
    joined = opencode_go_driver_factory(config)(joined_ask, None, security=token, private=True)
    await joined.start(None)
    await events_of(joined)
    await joined.stop()
    assert "security_triage.py update" in fake_api.requests[4]["body"]["messages"][0]["content"]
    assert joined_ask.asked == [("Bash", {"command": update}, "call-1")]


# --- model choice and usage (homelabia#657) ----------------------------------------------------------


@pytest.mark.parametrize(("status", "failed"), [(503, True), (404, True), (429, False), (401, False), (403, False)])
async def test_only_a_models_fault_is_marked_for_failover(fake_api, tmp_path, status, failed):
    fake_api.responses.append((status, {"error": "nope"}))
    driver, _ask = await started(fake_api, tmp_path, [])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert events[-1].model_failed is failed


async def test_a_turns_tokens_are_summed_over_its_requests(fake_api, tmp_path):
    first, second = response(tool_calls=[call("bash", {"command": "true"})], cost=0.01), response("done", cost=0.02)
    first[1]["usage"].update(prompt_tokens=100, completion_tokens=7)
    second[1]["usage"].update(prompt_tokens=150, completion_tokens=3)
    driver, _ask = await started(fake_api, tmp_path, [first, second])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    end = events[-1]
    assert (end.tokens_in, end.tokens_out, end.cost_usd) == (250, 10, pytest.approx(0.03))


async def test_the_factory_starts_a_conversation_on_its_own_model(tmp_path, fake_api):
    config = factory_config(fake_api, tmp_path)
    (tmp_path / "site").mkdir(exist_ok=True)
    driver = opencode_go_driver_factory(config)(Approver(), None, model="opencode-go/glm-5.4")
    await driver.start(None)
    fake_api.responses.append(response("hi"))
    try:
        await events_of(driver)
    finally:
        await driver.stop()
    assert fake_api.requests[-1]["body"]["model"] == "glm-5.4"
    default = opencode_go_driver_factory(config)(Approver(), None)
    await default.start(None)
    fake_api.responses.append(response("hi"))
    try:
        await events_of(default)
    finally:
        await default.stop()
    assert fake_api.requests[-1]["body"]["model"] == "deepseek-v4.1-flash"


@pytest.mark.parametrize(
    ("usage", "cost"),
    [
        # What OpenCode Go sends for a call its subscription covers.
        ({"cost": 0, "opencode": {"billing_source": "go", "list_cost": 1.14e-05, "allowance": 6.84e-06}}, 1.14e-05),
        ({"cost": 0.02, "opencode": {"list_cost": 0.05}}, 0.02),
        ({"opencode": {"list_cost": 0.05}}, 0.05),
        ({"cost": 0}, 0.0),
        ({"cost": 0, "opencode": {"list_cost": None}}, 0.0),
        ({"cost": 0, "opencode": "go"}, 0.0),
        (None, 0.0),
    ],
)
def test_a_call_the_subscription_covers_counts_at_list_price(usage, cost):
    assert opencode._usage_cost(usage) == pytest.approx(cost)  # pylint: disable=protected-access


# --- whose fault a failed turn is (homelabia#668) ----------------------------------------------------


@pytest.mark.parametrize(("status", "failed"), [(503, True), (429, True), (401, True), (402, True), (400, False)])
async def test_a_providers_fault_is_marked_for_the_backup(fake_api, tmp_path, status, failed):
    fake_api.responses.append((status, {"error": "nope"}))
    driver, _ask = await started(fake_api, tmp_path, [])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert events[-1].provider_failed is failed


async def test_an_unreachable_provider_is_at_fault(fake_api, tmp_path):
    driver, _ask = await started(fake_api, tmp_path, [])
    driver._setup = dataclasses.replace(driver._setup, base_url="http://127.0.0.1:1")  # pylint: disable=protected-access
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert "the request failed" in events[-1].error and events[-1].provider_failed


async def test_an_overloaded_service_is_not_called_a_usage_limit(fake_api, tmp_path):
    """homelabia#714: the answer OpenCode Go gave in a drill, word for word."""
    said = "The inference service is overloaded. Please try again later."
    fake_api.responses.append((429, {"error": {"type": "server_error", "message": said}}))
    driver, _ask = await started(fake_api, tmp_path, [])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert events[-1].error == "OpenCode Go is overloaded. Send a message to try again."
    assert events[-1].model_failed and events[-1].provider_failed
    assert not any("limit" in event.text for event in events if isinstance(event, Notice))


@pytest.mark.parametrize("status", [401, 403, 429, 500])
async def test_an_error_names_the_agent(fake_api, tmp_path, status):
    fake_api.responses.append((status, {"error": "nope"}))
    driver, _ask = await started(fake_api, tmp_path, [])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    assert "OpenCode Go" in events[-1].error


async def test_each_command_starts_in_the_site_root(fake_api, tmp_path):
    """fresh_shell (homelabia#715) holds only while no command can move the next one."""
    calls = [response(tool_calls=[call("bash", {"command": c}, f"c{i}")]) for i, c in enumerate(["cd / && pwd", "pwd"])]
    driver, _ask = await started(fake_api, tmp_path, [*calls, response("done")])
    try:
        events = await events_of(driver)
    finally:
        await driver.stop()
    first, second = [event.text.strip() for event in events if isinstance(event, ToolOutput)]
    assert first == "/" and second not in ("", "/")


# --- a responder stops the turn (homelabia#721) -------------------------------------------------


async def interrupted_after(driver, message, when):
    """The events of a turn interrupted once 'when' says so of what has happened so far."""
    events = []

    async def read():
        async for event in driver.turn(message):
            events.append(event)

    turn = asyncio.create_task(read())
    async with asyncio.timeout(5):
        while not when(events):
            await asyncio.sleep(0.01)
        await driver.interrupt()
        await turn
    return events


async def gone(pid_file):
    """Wait for the process a file names to be gone: a killed one is there until it is reaped."""
    async with asyncio.timeout(2):
        while True:
            try:
                os.kill(int(pid_file.read_text()), 0)
            except ProcessLookupError:
                return
            await asyncio.sleep(0.01)


def open_calls(history):
    asked = {call["id"] for item in history for call in item.get("tool_calls") or []}
    return asked - {item.get("tool_call_id") for item in history}


async def test_interrupt_ends_a_running_command_its_children_and_leaves_a_usable_history(fake_api, tmp_path):
    command = f"(trap '' TERM; echo $BASHPID > {tmp_path}/child; sleep 60) & echo $$ > {tmp_path}/pid; wait"
    calls = [call("bash", {"command": command, "description": "a long command"}), call("ls", {}, "call-2")]
    driver, ask = await started(fake_api, tmp_path, [response("", calls)])
    pids = [tmp_path / "pid", tmp_path / "child"]
    events = await interrupted_after(
        driver, "go", lambda _events: all(path.is_file() and path.read_text().strip() for path in pids)
    )
    assert len(ask.asked) == 1
    assert [type(event) for event in events] == [ToolCall, TurnEnd], "a call is reported before it runs"
    for path in pids:
        await gone(path)
    await driver.stop()

    resumed, _ask = await started(fake_api, tmp_path, [response("carrying on")], resume=driver.session_id)
    assert (await events_of(resumed, "and now?"))[0] == Text("carrying on")
    sent = fake_api.requests[-1]["body"]["messages"]
    assert open_calls(sent) == set()
    assert [item["role"] for item in sent] == ["system", "user", "assistant", "tool", "tool", "user"]
    assert sent[3]["content"] == opencode.UNFINISHED


async def test_interrupt_ends_a_model_call(fake_api, tmp_path, monkeypatch):
    driver, _ask = await started(fake_api, tmp_path, [])
    asked = asyncio.Event()

    async def never(*_args):
        asked.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(driver, "_request", never)
    events = await interrupted_after(driver, "go", lambda _events: asked.is_set())
    assert [type(event) for event in events] == [TurnEnd] and not events[0].provider_failed


async def test_interrupt_between_steps_starts_no_more(fake_api, tmp_path):
    ran = tmp_path / "ran"
    calls = [call("bash", {"command": f"touch {ran}", "description": "leave a mark on disk"})]
    driver, _ask = await started(fake_api, tmp_path, [response("thinking", calls)])
    events = []
    async for event in driver.turn("go"):
        events.append(event)
        if isinstance(event, ToolCall):
            await driver.interrupt()
    assert [type(event) for event in events] == [Text, ToolCall, TurnEnd] and not ran.exists()


async def test_a_cancelled_turn_ends_its_command_too(fake_api, tmp_path):
    pid = tmp_path / "pid"
    calls = [call("bash", {"command": f"echo $$ > {pid}; sleep 60", "description": "a long command"})]
    driver, _ask = await started(fake_api, tmp_path, [response("", calls)])
    turn = asyncio.create_task(events_of(driver, "go"))
    async with asyncio.timeout(5):
        while not (pid.is_file() and pid.read_text().strip()):
            await asyncio.sleep(0.01)
        turn.cancel()
        await asyncio.gather(turn, return_exceptions=True)
    await gone(pid)


async def test_only_a_commands_own_group_is_signalled(monkeypatch):
    sent = []
    monkeypatch.setattr(direct_tools.os, "killpg", lambda group, number: sent.append((group, number)))
    for group in (os.getpgrp(), 0, 1, -1):
        await direct_tools._end_group(group)  # pylint: disable=protected-access
    assert sent == []


def run(command, cwd):
    return direct_tools._bash({"command": command}, cwd, dict(os.environ))  # pylint: disable=protected-access


async def test_a_command_runs_in_a_group_of_its_own(tmp_path):
    output, _error = await run("echo $$; ps -o pgid= -p $$", tmp_path)
    pid, group = output.split()
    assert pid == group and int(group) != os.getpgrp()


async def test_a_command_that_times_out_leaves_no_children(tmp_path, monkeypatch):
    monkeypatch.setattr(direct_tools, "BASH_TIMEOUT", 0.3)
    child = tmp_path / "child"
    command = f"sleep 60 & echo $! > {child}; wait"
    output, is_error = await run(command, tmp_path)
    assert is_error and "timed out" in output
    await gone(child)
