"""Tools, skills, MCP and audit capture for the direct OpenCode Go gateway agent."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import signal
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from sre_gateway import harness

log = logging.getLogger(__name__)

TOOL_OUTPUT_LIMIT = 32_000
BASH_TIMEOUT = 120.0
# How long a command that is being ended has to clean up before it is killed.
KILL_GRACE = 3.0
KILL_POLL = 0.05
MCP_TIMEOUT = 60.0
AUDIT_TIMEOUT = 5.0
READ_LINE_LIMIT = 200
SEARCH_LIMIT = 200


def tool_spec(name: str, description: str, parameters: dict[str, Any]) -> dict[str, Any]:
    return {"type": "function", "function": {"name": name, "description": description, "parameters": parameters}}


def skill_names(plugin_root: Path) -> list[str]:
    root = plugin_root / "skills"
    if not root.is_dir():
        return []
    return sorted(path.parent.name for path in root.glob("*/SKILL.md"))


def builtin_specs(plugin_root: Path) -> list[dict[str, Any]]:
    skill_enum = skill_names(plugin_root)
    skill_props: dict[str, Any] = {"name": {"type": "string"}}
    if skill_enum:
        skill_props["name"]["enum"] = skill_enum
    return [
        tool_spec(
            "bash",
            "Run one bash command in the site working directory.",
            {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "The command to run."},
                    # The approval broker refuses a command that comes without one (homelabia#719).
                    "description": {
                        "type": "string",
                        "description": "One sentence for the approver: what this command is for and what it changes.",
                    },
                },
                "required": ["command", "description"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "read",
            "Read a text file.",
            {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer", "description": "1-based first line."},
                    "limit": {"type": "integer", "description": "Maximum lines to return."},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "write",
            "Write a text file.",
            {
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path", "content"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "edit",
            "Replace text in a file using oldText/newText edits.",
            {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "oldText": {"type": "string"},
                    "newText": {"type": "string"},
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"oldText": {"type": "string"}, "newText": {"type": "string"}},
                            "required": ["oldText", "newText"],
                        },
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "grep",
            "Search file contents with a regular expression.",
            {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string"},
                    "glob": {"type": "string"},
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "find",
            "Find files matching a glob pattern.",
            {
                "type": "object",
                "properties": {"pattern": {"type": "string"}, "path": {"type": "string"}},
                "required": ["pattern"],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "ls",
            "List a directory.",
            {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": [],
                "additionalProperties": False,
            },
        ),
        tool_spec(
            "Skill",
            "Load one sre-harness skill by name.",
            {
                "type": "object",
                "properties": skill_props,
                "required": ["name"],
                "additionalProperties": False,
            },
        ),
    ]


def _truncate(text: str, limit: int = TOOL_OUTPUT_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[... truncated {len(text) - limit} characters ...]"


def _path(raw: Any, cwd: Path) -> Path:
    path = Path(os.path.expanduser(str(raw or ".")))
    return path if path.is_absolute() else cwd / path


def _text_result(text: str, is_error: bool = False) -> tuple[str, bool]:
    return _truncate(text), is_error


def _read_file(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    path = _path(args.get("path"), cwd)
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _text_result(f"Could not read {path}: {exc}", True)
    lines = raw.splitlines()
    try:
        offset = max(1, int(args.get("offset") or 1))
        limit = max(1, min(int(args.get("limit") or READ_LINE_LIMIT), READ_LINE_LIMIT))
    except (TypeError, ValueError):
        offset, limit = 1, READ_LINE_LIMIT
    selected = lines[offset - 1 : offset - 1 + limit]
    return _text_result("\n".join(selected))


def _write_file(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    path = _path(args.get("path"), cwd)
    content = args.get("content")
    if not isinstance(content, str):
        return _text_result("write requires a string content", True)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        return _text_result(f"Could not write {path}: {exc}", True)
    return _text_result(f"Wrote {path}")


def _edit_file(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    path = _path(args.get("path"), cwd)
    edits = args.get("edits")
    if edits is None:
        edits = [{"oldText": args.get("oldText"), "newText": args.get("newText")}]
    if not isinstance(edits, list) or not edits:
        return _text_result("edit requires oldText/newText or a non-empty edits list", True)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return _text_result(f"Could not read {path}: {exc}", True)
    for item in edits:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("oldText"), str)
            or not isinstance(item.get("newText"), str)
        ):
            return _text_result("each edit requires string oldText and newText", True)
        old, new = item["oldText"], item["newText"]
        if not old or old not in text:
            return _text_result(f"oldText was not found in {path}", True)
        text = text.replace(old, new, 1)
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        return _text_result(f"Could not write {path}: {exc}", True)
    return _text_result(f"Edited {path}")


def _grep_files(root: Path, glob: str | None) -> list[Path]:
    if root.is_file():
        return [root]
    pattern = glob or "**/*"
    return [path for path in root.glob(pattern) if path.is_file()]


def _grep(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    pattern = args.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return _text_result("grep requires a pattern", True)
    try:
        expression = re.compile(pattern)
    except re.error as exc:
        return _text_result(f"Invalid regular expression: {exc}", True)
    root = _path(args.get("path"), cwd)
    if not root.exists():
        return _text_result(f"Path does not exist: {root}", True)
    glob = args.get("glob") if isinstance(args.get("glob"), str) else None
    matches: list[str] = []
    for path in _grep_files(root, glob):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if expression.search(line):
                matches.append(f"{path}:{number}:{line}")
                if len(matches) >= SEARCH_LIMIT:
                    return _text_result("\n".join(matches) + "\n[... more matches omitted ...]")
    return _text_result("\n".join(matches) if matches else "(no matches)")


def _find(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    pattern = args.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        return _text_result("find requires a pattern", True)
    root = _path(args.get("path"), cwd)
    if not root.exists():
        return _text_result(f"Path does not exist: {root}", True)
    try:
        matches = sorted(str(path) for path in list(root.glob(pattern))[:SEARCH_LIMIT])
    except (ValueError, OSError) as exc:
        return _text_result(f"Invalid pattern: {exc}", True)
    return _text_result("\n".join(matches) if matches else "(no matches)")


def _ls(args: dict[str, Any], cwd: Path) -> tuple[str, bool]:
    path = _path(args.get("path"), cwd)
    try:
        entries = sorted(path.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        return _text_result(f"Could not list {path}: {exc}", True)
    lines = [item.name + ("/" if item.is_dir() else "") for item in entries[:SEARCH_LIMIT]]
    return _text_result("\n".join(lines) if lines else "(empty directory)")


def _read_skill(args: dict[str, Any], plugin_root: Path) -> tuple[str, bool]:
    name = args.get("name")
    if not isinstance(name, str) or name not in skill_names(plugin_root):
        return _text_result(f"Unknown skill: {name!r}", True)
    path = plugin_root / "skills" / name / "SKILL.md"
    try:
        return _text_result(path.read_text(encoding="utf-8"))
    except OSError as exc:
        return _text_result(f"Could not read skill {name}: {exc}", True)


def _signal_group(group: int, number: int) -> bool:
    """Signal a command's process group; False when it is gone, or is not one the gateway may signal."""
    if group <= 1 or group == os.getpgrp():
        return False
    try:
        os.killpg(group, number)
    except (ProcessLookupError, PermissionError):
        return False
    return True


async def _end_group(group: int) -> None:
    """End every process of a command: ask, then after KILL_GRACE kill what is left.

    The group's id cannot be used again while one of its processes lives, so it is looked at again right
    before each signal. A process another user owns (sudo) cannot be signalled, and is left.
    """
    left = KILL_GRACE
    running = _signal_group(group, signal.SIGTERM)
    try:
        while running and left > 0:
            await asyncio.sleep(KILL_POLL)
            left -= KILL_POLL
            running = _signal_group(group, 0)
    finally:
        if running:
            _signal_group(group, signal.SIGKILL)


async def _bash(args: dict[str, Any], cwd: Path, env: dict[str, str]) -> tuple[str, bool]:
    command = args.get("command")
    if not isinstance(command, str) or not command.strip():
        return _text_result("bash requires a command", True)
    try:
        process = await asyncio.create_subprocess_exec(
            "/bin/bash",
            "-c",
            command,
            cwd=str(cwd),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            # A session, so a process group, of its own: ending the command ends all it started, and only that.
            start_new_session=True,
        )
    except OSError as exc:
        return _text_result(f"bash could not start: {exc}", True)
    try:
        output, _ = await asyncio.wait_for(process.communicate(), BASH_TIMEOUT)
    except asyncio.CancelledError:
        await _end_group(process.pid)
        raise
    except TimeoutError:
        await _end_group(process.pid)
        return _text_result(f"Command timed out after {BASH_TIMEOUT:.0f}s", True)
    text = output.decode("utf-8", "replace")
    if process.returncode:
        text = f"exit code {process.returncode}\n{text}"
    return _text_result(text, bool(process.returncode))


@dataclass
class ToolEnv:
    cwd: Path
    plugin_root: Path
    env: dict[str, str] = field(default_factory=dict)


class DirectToolbox:
    """Executes the direct agent's built-in, skill and MCP tools."""

    def __init__(self, context: ToolEnv, mcp: MCPManager | None = None):
        self._context = context
        self._mcp = mcp

    def specs(self) -> list[dict[str, Any]]:
        specs = builtin_specs(self._context.plugin_root)
        if self._mcp is not None:
            specs += self._mcp.specs
        return specs

    def has(self, name: str) -> bool:
        if name.lower() in {"bash", "read", "write", "edit", "grep", "find", "ls", "skill"}:
            return True
        return self._mcp is not None and self._mcp.has(name)

    async def execute(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:  # noqa: PLR0911  # pylint: disable=too-many-return-statements
        key = name.lower()
        if key == "bash":
            return await _bash(arguments, self._context.cwd, self._context.env)
        if key == "read":
            return _read_file(arguments, self._context.cwd)
        if key == "write":
            return _write_file(arguments, self._context.cwd)
        if key == "edit":
            return _edit_file(arguments, self._context.cwd)
        if key == "grep":
            return _grep(arguments, self._context.cwd)
        if key == "find":
            return _find(arguments, self._context.cwd)
        if key == "ls":
            return _ls(arguments, self._context.cwd)
        if key == "skill":
            return _read_skill(arguments, self._context.plugin_root)
        if self._mcp is not None and self._mcp.has(name):
            return await self._mcp.call(name, arguments)
        return _text_result(f"Unknown tool: {name}", True)


def _mcp_text(result: Any) -> str:
    content = getattr(result, "content", None)
    if not content:
        structured = getattr(result, "structured_content", None)
        return json.dumps(structured, sort_keys=True) if structured is not None else ""
    parts: list[str] = []
    for item in content:
        text = getattr(item, "text", None)
        if text is not None:
            parts.append(str(text))
        elif isinstance(item, dict) and "text" in item:
            parts.append(str(item["text"]))
        else:
            parts.append(str(item))
    return "\n".join(parts)


class MCPManager:
    """Connects to the gateway's configured MCP servers for one direct-agent turn."""

    def __init__(self, servers: dict[str, dict[str, Any]], env: dict[str, str]):
        self._servers = servers
        self._env = env
        self._stack: contextlib.AsyncExitStack | None = None
        self._clients: dict[str, tuple[Any, str]] = {}
        self.specs: list[dict[str, Any]] = []
        self._started = False

    async def __aenter__(self) -> MCPManager:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    async def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._stack = contextlib.AsyncExitStack()
        for name, spec in self._servers.items():
            try:
                await self._start_server(name, spec, self._stack)
            except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("MCP server %s could not start: %s", name, exc)

    async def _start_server(self, name: str, spec: dict[str, Any], stack: contextlib.AsyncExitStack) -> None:
        if spec.get("url"):
            server: Any = str(spec["url"])
        elif spec.get("command"):
            args = [str(item) for item in (spec.get("args") or [])]
            extra = {str(key): str(value) for key, value in (spec.get("env") or {}).items()}
            server = StdioServerParameters(command=str(spec["command"]), args=args, env={**self._env, **extra})
        else:
            return
        client = await stack.enter_async_context(Client(server, mode="legacy", read_timeout_seconds=MCP_TIMEOUT))
        result = await client.list_tools()
        for tool in getattr(result, "tools", []) or []:
            tool_name = str(getattr(tool, "name", "") or "")
            if not tool_name:
                continue
            full = f"mcp__{name}__{tool_name}"
            schema = getattr(tool, "input_schema", None) or {"type": "object", "properties": {}}
            description = str(getattr(tool, "description", "") or "")
            self.specs.append(tool_spec(full, description, schema))
            self._clients[full] = (client, tool_name)

    def has(self, name: str) -> bool:
        return name in self._clients

    async def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        entry = self._clients.get(name)
        if entry is None:
            return _text_result(f"Unknown MCP tool: {name}", True)
        client, tool_name = entry
        try:
            result = await client.call_tool(tool_name, arguments or {})
            return _text_result(_mcp_text(result), bool(getattr(result, "is_error", False)))
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            return _text_result(f"MCP tool {name} failed: {type(exc).__name__}: {exc}", True)

    async def stop(self) -> None:
        stack, self._stack = self._stack, None
        if stack is not None:
            with contextlib.suppress(Exception):
                await stack.aclose()
        self._clients.clear()
        self.specs = []
        self._started = False


def prepare_mcp_servers(
    mcp_servers: dict[str, dict[str, Any]],
    nagios: dict[str, str] | None,
    nagios_command: str | None,
    home: Path,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """The direct driver's MCP server map, plus warnings, using a private Nagios config file.

    A local nagios-mcp, when one is installed, replaces the configured 'nagios' server so the agent
    reads Nagios with the runner's login. Without one (the gateway container ships none, ADR 0036)
    the configured server is kept: dropping it would leave the agent with no Nagios tools at all.
    """
    warnings: list[str] = []
    servers: dict[str, dict[str, Any]] = {}
    local_nagios = nagios is not None and bool(nagios_command)
    for name, spec in mcp_servers.items():
        if spec.get("type") == "sse":
            warnings.append(f"MCP server '{name}' speaks only SSE, which the direct agent cannot use; it is left out")
            continue
        if name == "nagios" and local_nagios:
            continue
        if "command" in spec or "url" in spec:
            servers[name] = dict(spec)
    if nagios is not None and nagios_command:
        config = home / "nagios-mcp.json"
        harness.private_files.write_private(config, json.dumps({"ca_cert_path": None, **nagios}) + "\n")
        servers["nagios"] = {
            "command": nagios_command,
            "args": ["--transport", "stdio", "--config", str(config)],
        }
    elif nagios is not None and "nagios" not in servers:
        warnings.append("no nagios-mcp command and no configured nagios server: the agent has no Nagios tools")
    return servers, warnings


class AuditRecorder:
    """Feeds the direct agent's tool calls to the plugin's audit hook, like Pi's adapter."""

    def __init__(self, plugin_root: Path, session_id: str, model: str, env: dict[str, str]):
        self._hook = plugin_root / "scripts" / "audit_hook.py"
        self._session = f"opencode-go-{session_id}"
        self._model = f"opencode-go/{model}"
        self._env = env

    async def record(  # noqa: PLR0913  pylint: disable=too-many-arguments
        self,
        event: str,
        tool: str,
        tool_input: dict[str, Any],
        call_id: str,
        *,
        output: str | None = None,
        is_error: bool = False,
    ) -> None:
        if not self._hook.is_file():
            return
        payload: dict[str, Any] = {
            "session_id": self._session,
            "agent": "opencode-go",
            "model": self._model,
            "hook_event_name": event,
            "tool_name": tool,
            "tool_input": tool_input,
            "tool_use_id": call_id,
        }
        if output is not None:
            payload["tool_response"] = {"stdout": output, "is_error": is_error}
        try:
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                str(self._hook),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                env=self._env,
            )
            await asyncio.wait_for(process.communicate(json.dumps(payload).encode("utf-8")), AUDIT_TIMEOUT)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.debug("audit hook failed: %s", exc)

    async def pre(self, tool: str, tool_input: dict[str, Any], call_id: str) -> None:
        await self.record("PreToolUse", tool, tool_input, call_id)

    async def post(self, tool: str, tool_input: dict[str, Any], call_id: str, output: str, is_error: bool) -> None:
        await self.record("PostToolUse", tool, tool_input, call_id, output=output, is_error=is_error)
