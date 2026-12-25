"""The direct OpenCode Go gateway agent (ADR 0034).

It calls OpenCode Go's OpenAI-compatible Chat Completions endpoint itself,
runs the model's tool calls through the same strict policy and approvals as
the other agents, and keeps its conversation history in the gateway state
directory. No Pi or other terminal harness is involved.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import uuid
from collections.abc import AsyncIterator, Coroutine
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import aiohttp

from sre_gateway import direct_tools, harness
from sre_gateway.agent import AskPermission, Event, Notice, Text, ToolCall, ToolOutput, TurnEnd
from sre_gateway.direct_tools import AuditRecorder, DirectToolbox, MCPManager, ToolEnv
from sre_gateway.models import model_failure, overloaded, provider_failure

log = logging.getLogger(__name__)

T = TypeVar("T")
UNFINISHED = "This call did not finish: the turn was stopped. It may have taken effect in part."
SESSION_ID = re.compile(r"^ses_[0-9a-f]{32}$")
DIRECT_SYSTEM_PROMPT = """\
You are a coding and operations agent working through the sre-harness chat gateway.
Use the available tools to inspect the site and run the harness scripts. Follow the \
gateway instructions below. When the instructions name a skill, load it with the \
Skill tool first; run harness scripts by their full path as instructed. Never print a \
secret, token or credential, and never try to read one.
"""


@dataclass
class OpenCodeSetup:
    """Everything that stays the same for every direct OpenCode Go session of one gateway."""

    api_key: str = field(repr=False)
    base_url: str
    model: str
    cwd: Path
    session_dir: Path
    timeout: float = 180.0
    plugin_root: Path = field(default_factory=lambda: harness.PLUGIN_ROOT)
    env: dict[str, str] = field(default_factory=dict)
    mcp_servers: dict[str, dict[str, Any]] = field(default_factory=dict)


class OpenCodeError(RuntimeError):
    """A failed OpenCode Go API request."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class Interrupted(Exception):
    """The turn was interrupted."""


ERRORS = {
    401: "OpenCode Go could not sign in. Check OPENCODE_API_KEY for its account.",
    403: "The OpenCode Go API refused the request (403). Check the subscription or API key.",
    429: "OpenCode Go hit its usage limit. It will continue when the limit resets; send a message then.",
}


def explain_error(error: OpenCodeError) -> str:
    if error.status in (None, 429) and overloaded(str(error)):
        return "OpenCode Go is overloaded. Send a message to try again."
    if error.status in ERRORS:
        return ERRORS[error.status]
    lowered = str(error).lower()
    if "usage limit" in lowered or "rate limit" in lowered:
        return ERRORS[429]
    if "timed out" in lowered:
        return f"OpenCode Go: {error}"
    return f"OpenCode Go API error: {error}"


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("text") is not None:
                parts.append(str(item["text"]))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(part for part in parts if part)
    return "" if content is None else str(content)


def _tool_calls(message: dict[str, Any]) -> list[dict[str, Any]]:
    raw = message.get("tool_calls")
    if not isinstance(raw, list):
        return []
    calls = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            continue
        function = item.get("function") if isinstance(item.get("function"), dict) else {}
        name = function.get("name") or item.get("name") or ""
        arguments = function.get("arguments") or item.get("arguments") or "{}"
        if not isinstance(arguments, str):
            arguments = json.dumps(arguments)
        calls.append(
            {
                "id": str(item.get("id") or f"call_{index}_{uuid.uuid4().hex[:8]}"),
                "type": "function",
                "function": {"name": str(name), "arguments": arguments},
            }
        )
    return calls


def _usage_tokens(usage: Any) -> tuple[int, int] | None:
    """(input, output) tokens of one response, when it reports them."""
    if not isinstance(usage, dict):
        return None
    tokens_in, tokens_out = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if not isinstance(tokens_in, int) and not isinstance(tokens_out, int):
        return None
    return (tokens_in if isinstance(tokens_in, int) else 0, tokens_out if isinstance(tokens_out, int) else 0)


def _usage_cost(usage: Any) -> float:
    """One response's cost: what was billed or, for a call the subscription covers, its list price.

    OpenCode Go sends `cost: 0` for a covered call, with the list price beside it.
    """
    if not isinstance(usage, dict):
        return 0.0
    cost = usage.get("cost")
    if isinstance(cost, (int, float)) and cost > 0:
        return float(cost)
    opencode = usage.get("opencode")
    if isinstance(opencode, dict) and isinstance(opencode.get("list_cost"), (int, float)):
        return float(opencode["list_cost"])
    return 0.0


class OpenCodeDriver:  # pylint: disable=too-many-instance-attributes
    """Runs one direct OpenCode Go conversation behind the gateway's AgentDriver interface."""

    # direct_tools starts a new bash in the site root for every command, so no command can move the next one.
    fresh_shell = True

    def __init__(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self,
        setup: OpenCodeSetup,
        policy: Any,
        ask: AskPermission,
        *,
        system_append: str,
        triage_token: str | None = None,
        read_only: bool = False,
        security_token: str | None = None,
        private_repos: str | None = None,
    ):
        self._setup, self._policy, self._ask = setup, policy, ask
        self._system_append = system_append
        self._triage_token, self._read_only = triage_token, read_only
        self._security_token, self._private_repos = security_token, private_repos
        self._history: list[dict[str, Any]] = []
        self._session_id: str | None = None
        self._started = False
        self._interrupted = False
        # The step of the turn being awaited: a request, an approval or a tool.
        self._running: asyncio.Future | None = None

    @property
    def session_id(self) -> str | None:
        return self._session_id

    async def start(self, resume: str | None) -> None:
        self._started = True
        self._interrupted = False
        self._session_id = None
        self._history = []
        if resume and SESSION_ID.fullmatch(resume):
            path = self._history_path(resume)
            if path.is_file():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    messages = data.get("messages") if isinstance(data, dict) else None
                    if isinstance(messages, list):
                        self._session_id = resume
                        self._history = [item for item in messages if isinstance(item, dict)]
                    else:
                        log.warning("OpenCode Go history for %s is not a messages list; starting fresh", resume)
                except (OSError, ValueError) as exc:
                    log.warning("could not read OpenCode Go history for %s (%s); starting fresh", resume, exc)
            else:
                log.warning("OpenCode Go history for %s is missing; starting a fresh session", resume)
        elif resume:
            log.warning("invalid OpenCode Go session id %s; starting a fresh session", resume)
        if not self._session_id:
            self._session_id = f"ses_{uuid.uuid4().hex}"
            self._save_history()

    async def stop(self) -> None:
        self._started = False

    def _history_path(self, session_id: str) -> Path:
        return self._setup.session_dir / f"{session_id}.json"

    def _system_prompt(self) -> str:
        names = direct_tools.skill_names(self._setup.plugin_root)
        catalogue = ", ".join(f"`{name}`" for name in names) or "(none)"
        return f"{DIRECT_SYSTEM_PROMPT}\nAvailable skills: {catalogue}.\n\n{self._system_append}"

    def _save_history(self) -> None:
        if not self._session_id:
            return
        data = {
            "v": 1,
            "session_id": self._session_id,
            "model": self._setup.model,
            "system": self._system_prompt(),
            "messages": self._history,
        }
        harness.private_files.write_private(
            self._history_path(self._session_id), json.dumps(data, indent=2, sort_keys=True) + "\n"
        )

    def _tool_env(self) -> dict[str, str]:
        env = {**os.environ, **self._setup.env}
        env.pop("OPENCODE_API_KEY", None)
        for name in (
            harness.sre_common.TRIAGE_ENV,
            harness.sre_common.SECURITY_ENV,
            harness.sre_common.PRIVATE_ENV,
            harness.sre_common.READONLY_ENV,
        ):
            env.pop(name, None)
        if self._triage_token:
            env[harness.sre_common.TRIAGE_ENV] = self._triage_token
        if self._security_token:
            env[harness.sre_common.SECURITY_ENV] = self._security_token
        if self._private_repos is not None:
            env[harness.sre_common.PRIVATE_ENV] = self._private_repos
        if self._read_only:
            env[harness.sre_common.READONLY_ENV] = "1"
        return env

    async def _request(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        url = f"{self._setup.base_url.rstrip('/')}/chat/completions"
        body: dict[str, Any] = {"model": self._setup.model, "messages": messages, "stream": False}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        headers = {
            "Authorization": f"Bearer {self._setup.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"sre-gateway/{harness.plugin_version()}",
            "x-opencode-session": self._session_id or "",
        }
        timeout = aiohttp.ClientTimeout(total=self._setup.timeout)
        try:
            async with aiohttp.ClientSession(timeout=timeout) as client:
                async with client.post(url, json=body, headers=headers) as response:
                    raw = await response.text()
                    if response.status >= 400:
                        detail = " ".join(raw.split())[:300]
                        raise OpenCodeError(f"HTTP {response.status}: {detail}", response.status)
        except TimeoutError as exc:
            raise OpenCodeError(f"the API timed out after {self._setup.timeout:.0f}s") from exc
        except aiohttp.ClientError as exc:
            raise OpenCodeError(f"the request failed: {type(exc).__name__}") from exc
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise OpenCodeError("the API response was not JSON") from exc
        if not isinstance(data, dict):
            raise OpenCodeError("the API response was not an object")
        return data

    async def _step(self, work: Coroutine[Any, Any, T]) -> T:
        """Await one step of the turn, so that interrupt can end it."""
        if self._interrupted:
            work.close()
            raise Interrupted
        self._running = asyncio.ensure_future(work)
        try:
            return await self._running
        except asyncio.CancelledError:
            if self._interrupted and self._running.cancelled():
                raise Interrupted from None
            raise
        finally:
            self._running = None

    async def interrupt(self) -> None:
        self._interrupted = True
        if self._running is not None:
            self._running.cancel()

    def _close_calls(self) -> None:
        """Answer each tool call a stopped or crashed turn left open: the API refuses a history with one."""
        repaired: list[dict[str, Any]] = []
        waiting: list[str] = []
        for item in [*self._history, {}]:
            if item.get("role") == "tool":
                waiting = [call_id for call_id in waiting if call_id != item.get("tool_call_id")]
            else:
                repaired += [{"role": "tool", "tool_call_id": call_id, "content": UNFINISHED} for call_id in waiting]
                waiting = [str(call["id"]) for call in item.get("tool_calls") or []]
            repaired.append(item)
        self._history = repaired[:-1]

    async def _process_tool_call(  # noqa: PLR0914  # pylint: disable=too-many-locals
        self,
        raw_call: dict[str, Any],
        toolbox: DirectToolbox,
        auditor: AuditRecorder,
    ) -> AsyncIterator[ToolCall | ToolOutput]:
        """Judge and run one call. The call is reported before it runs; the last event is its output."""
        call_id = str(raw_call["id"])
        function = raw_call.get("function") if isinstance(raw_call.get("function"), dict) else {}
        name = str(function.get("name") or "")
        raw_args = function.get("arguments")
        if isinstance(raw_args, dict):
            arguments: dict[str, Any] | None = dict(raw_args)
        elif isinstance(raw_args, str):
            try:
                parsed = json.loads(raw_args) if raw_args.strip() else {}
                arguments = parsed if isinstance(parsed, dict) else None
            except ValueError:
                arguments = None
        else:
            arguments = {}
        if arguments is None:
            yield ToolOutput(call_id, "Invalid tool arguments: expected a JSON object", True)
            return
        if not name or not toolbox.has(name):
            yield ToolOutput(call_id, f"Unknown tool: {name}", True)
            return
        canonical = harness.tool_policy.canonical_tool(name)
        await auditor.pre(canonical, arguments, call_id)
        verdict = harness.tool_policy.decide(self._policy, canonical, arguments, self._setup.cwd)
        if verdict.decision == harness.tool_policy.DENY:
            yield ToolOutput(call_id, f"Refused: {verdict.reason}", True)
            return
        if verdict.decision == harness.tool_policy.ASK:
            answer = await self._step(self._ask(canonical, arguments, call_id))
            if not answer.allow:
                yield ToolOutput(call_id, f"Refused: {answer.message or verdict.reason or 'denied'}", True)
                return
        yield ToolCall(call_id, canonical, arguments)
        try:
            output, is_error = await self._step(toolbox.execute(name, arguments))
        except Interrupted:
            raise
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            output, is_error = f"Tool {name} failed: {type(exc).__name__}: {exc}", True
        await auditor.post(canonical, arguments, call_id, output, is_error)
        yield ToolOutput(call_id, output, is_error)

    async def turn(self, message: str) -> AsyncIterator[Event]:  # noqa: C901, PLR0912, PLR0914, PLR0915  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        if not self._started or not self._session_id:
            raise RuntimeError("the agent session is not started")
        if message.lstrip().startswith("/"):
            message = f"(chat message) {message}"
        self._close_calls()
        self._history.append({"role": "user", "content": message})
        self._save_history()
        progressed = False
        total_cost = 0.0
        tokens: list[int] | None = None
        try:
            async with MCPManager(self._setup.mcp_servers, self._tool_env()) as mcp:
                toolbox = DirectToolbox(
                    ToolEnv(cwd=self._setup.cwd, plugin_root=self._setup.plugin_root, env=self._tool_env()), mcp
                )
                auditor = AuditRecorder(self._setup.plugin_root, self._session_id, self._setup.model, self._tool_env())
                while True:
                    messages = [{"role": "system", "content": self._system_prompt()}, *self._history]
                    response = await self._step(self._request(messages, toolbox.specs()))
                    choices = response.get("choices")
                    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                        raise OpenCodeError("the API response had no choices")
                    choice = choices[0]
                    assistant = choice.get("message")
                    if not isinstance(assistant, dict):
                        raise OpenCodeError("the API response had no assistant message")
                    content = _content_text(assistant.get("content"))
                    calls = _tool_calls(assistant)
                    recorded: dict[str, Any] = {"role": "assistant", "content": content}
                    if calls:
                        recorded["tool_calls"] = calls
                    self._history.append(recorded)
                    self._save_history()
                    progressed = True
                    total_cost += _usage_cost(response.get("usage"))
                    counted = _usage_tokens(response.get("usage"))
                    if counted is not None:
                        tokens = [a + b for a, b in zip(tokens or [0, 0], counted, strict=True)]
                    if content.strip():
                        yield Text(content)
                    if not calls:
                        yield TurnEnd(
                            self._session_id,
                            cost_usd=total_cost or None,
                            tokens_in=tokens[0] if tokens else None,
                            tokens_out=tokens[1] if tokens else None,
                        )
                        return
                    for raw_call in calls:
                        result = ""
                        async for event in self._process_tool_call(raw_call, toolbox, auditor):
                            if isinstance(event, ToolOutput):
                                result = event.text
                            yield event
                        self._history.append({"role": "tool", "tool_call_id": raw_call["id"], "content": result})
                        self._save_history()
        except Interrupted:
            yield TurnEnd(
                self._session_id,
                "the turn was interrupted",
                cost_usd=total_cost or None,
                tokens_in=tokens[0] if tokens else None,
                tokens_out=tokens[1] if tokens else None,
            )
        except OpenCodeError as exc:
            log.warning("OpenCode Go request failed: %s", exc)
            if not progressed and self._history and self._history[-1].get("role") == "user":
                self._history.pop()
                self._save_history()
            friendly = explain_error(exc)
            yield Notice(friendly)
            yield TurnEnd(
                self._session_id,
                friendly,
                cost_usd=total_cost or None,
                tokens_in=tokens[0] if tokens else None,
                tokens_out=tokens[1] if tokens else None,
                model_failed=model_failure(exc.status, str(exc)),
                # No status: the API was not reached, or what it sent was not an answer.
                provider_failed=exc.status is None or provider_failure(exc.status, str(exc)),
            )
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("direct agent turn failed")
            friendly = f"{type(exc).__name__}: {exc}"
            yield Notice(f"OpenCode Go agent error: {friendly}")
            yield TurnEnd(self._session_id, friendly)
