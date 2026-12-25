"""The agent interface, and the driver that runs Claude Code through the Agent SDK.

The gateway sees an agent as something that takes a message and yields
events: text to post, tool calls and their output, and the end of a turn.
A permission prompt is a callback the driver makes into the gateway.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from sre_gateway.carry_on import logged
from sre_gateway.models import Limit, model_failure, provider_failure

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Text:
    text: str


@dataclass(frozen=True)
class ToolCall:
    tool_use_id: str
    name: str
    input: dict[str, Any]


@dataclass(frozen=True)
class ToolOutput:
    tool_use_id: str
    text: str
    is_error: bool


@dataclass(frozen=True)
class Notice:
    """Something the people in the channel should know that is not the agent's own words."""

    text: str


@dataclass(frozen=True)
class TurnEnd:
    session_id: str | None
    error: str | None = None
    # This turn's cost and tokens, where the provider reports them (homelabia#657).
    cost_usd: float | None = None
    tokens_in: int | None = None
    tokens_out: int | None = None
    # The turn failed because of its model, not the account, so another model may succeed (ADR 0041).
    model_failed: bool = False
    # The turn failed because the provider did not serve it: an outage, sign-in, a limit or billing. Another
    # agent may succeed (homelabia#668, ADR 0043).
    provider_failed: bool = False


Event = Text | ToolCall | ToolOutput | Notice | TurnEnd | Limit


@dataclass(frozen=True)
class PermissionAnswer:
    allow: bool
    message: str = ""


# (tool name, exact input, tool_use_id) -> answer
AskPermission = Callable[[str, dict[str, Any], str], Awaitable[PermissionAnswer]]


class AgentDriver(Protocol):
    session_id: str | None

    async def start(self, resume: str | None) -> None: ...

    def turn(self, message: str) -> AsyncIterator[Event]: ...

    async def interrupt(self) -> None:
        """Ask the agent to end the turn under way, and the command it is running; turn() then ends."""

    async def stop(self) -> None: ...


class DriverFactory(Protocol):  # pylint: disable=too-few-public-methods
    """(permission callback, triage token, whether it is a question, security token, whether it may write
    to private repositories only, the conversation's model or None for the default) -> a driver under that policy.

    A security triage's conversation is private for life; with no triage token, a responder has joined it.
    """

    def __call__(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        ask: AskPermission,
        triage: str | None,
        question: bool = False,
        security: str | None = None,
        private: bool = False,
        model: str | None = None,
    ) -> AgentDriver: ...


def _tool_output_text(content: Any) -> str:
    """Tool output as text: the SDK gives a string or a list of content parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(part.get("text", "") for part in content if isinstance(part, dict))
    return "" if content is None else str(content)


class SdkDriver:
    """Runs one Claude Code session through the Claude Agent SDK."""

    def __init__(self, options_for: Callable[[str | None, Any], Any], ask: AskPermission):
        self._options_for = options_for
        self._ask = ask
        self._client: Any = None
        self.session_id: str | None = None
        # The CLI reports its cost as a running total for the connection: each turn's is the difference.
        self._cost_so_far = 0.0
        # The CLI named an account fault in this turn (one of ERRORS).
        self._account_fault = False

    async def _can_use_tool(self, tool: str, tool_input: dict[str, Any], context: Any) -> Any:
        # Imported here so tests that never start a real agent do not need the SDK's CLI.
        from claude_agent_sdk import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
            PermissionResultAllow,
            PermissionResultDeny,
        )

        tool_use_id = getattr(context, "tool_use_id", None) or ""
        if not tool_use_id:
            return PermissionResultDeny(message="Refused: the call has no id, so an approval could not be bound to it.")
        answer = await self._ask(tool, tool_input, tool_use_id)
        if answer.allow:
            # The input is passed back unchanged: the approval covered exactly this input.
            return PermissionResultAllow(updated_input=tool_input)
        return PermissionResultDeny(message=answer.message or "Refused.")

    async def start(self, resume: str | None) -> None:
        from claude_agent_sdk import ClaudeSDKClient  # noqa: PLC0415  pylint: disable=import-outside-toplevel

        self._client = ClaudeSDKClient(options=self._options_for(resume, self._can_use_tool))
        await self._client.connect()
        self.session_id = resume
        self._cost_so_far = 0.0

    async def turn(self, message: str) -> AsyncIterator[Event]:
        if self._client is None:
            raise RuntimeError("the agent session is not started")
        self._account_fault = False
        try:
            await self._client.query(message)
            waiting = True
            while waiting:
                waiting = False
                # Each pass ends at a result. One about a background task is not the end of this message's turn.
                async for item in self._client.receive_response():
                    if _task_result(item):
                        waiting = True
                        continue
                    for event in self._events(item):
                        yield event
                        if isinstance(event, TurnEnd):
                            return
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.exception("agent turn failed")
            yield TurnEnd(self.session_id, f"{type(exc).__name__}: {exc}")
            return
        yield TurnEnd(self.session_id, "the agent stopped without finishing its turn")

    async def interrupt(self) -> None:
        if self._client is not None:
            await self._client.interrupt()

    def _events(self, item: Any) -> list[Event]:
        """The gateway's events for one SDK message."""
        from claude_agent_sdk import (  # noqa: PLC0415  pylint: disable=import-outside-toplevel
            AssistantMessage,
            RateLimitEvent,
            ResultMessage,
            SystemMessage,
            TextBlock,
            ToolResultBlock,
            ToolUseBlock,
            UserMessage,
        )

        events: list[Event] = []
        if isinstance(item, SystemMessage) and item.subtype == "init":
            self.session_id = item.data.get("session_id") or self.session_id
        elif isinstance(item, AssistantMessage):
            if getattr(item, "error", None):
                self._account_fault = self._account_fault or str(item.error) in ERRORS
                events.append(Notice(_assistant_error(item.error)))
            for block in item.content:
                if isinstance(block, TextBlock) and block.text.strip():
                    events.append(Text(block.text))
                elif isinstance(block, ToolUseBlock):
                    events.append(ToolCall(block.id, block.name, dict(block.input or {})))
        elif isinstance(item, UserMessage) and isinstance(item.content, list):
            events += [
                ToolOutput(block.tool_use_id, _tool_output_text(block.content), bool(block.is_error))
                for block in item.content
                if isinstance(block, ToolResultBlock)
            ]
        elif isinstance(item, ResultMessage):
            self.session_id = item.session_id or self.session_id
            events.append(self._turn_end(item))
        elif isinstance(item, RateLimitEvent):
            info = item.rate_limit_info
            events.append(
                Limit(str(info.rate_limit_type or "account"), str(info.status), info.utilization, info.resets_at)
            )
        return events

    def _turn_end(self, result: Any) -> TurnEnd:
        error = _result_error(result)
        cost = None
        if isinstance(result.total_cost_usd, (int, float)):
            total = float(result.total_cost_usd)
            cost = max(0.0, total - self._cost_so_far) if total >= self._cost_so_far else total
            self._cost_so_far = total
        usage = result.usage if isinstance(getattr(result, "usage", None), dict) else {}
        tokens_in = sum(
            int(usage.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        )
        tokens_out = int(usage.get("output_tokens") or 0)
        status = getattr(result, "api_error_status", None)
        return TurnEnd(
            self.session_id,
            error,
            cost,
            tokens_in if usage else None,
            tokens_out if usage else None,
            model_failed=bool(error) and model_failure(status, error),
            provider_failed=bool(error) and (self._account_fault or provider_failure(status, error)),
        )

    async def stop(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            with logged(log, "agent disconnect failed"):
                await client.disconnect()


ERRORS = {
    "rate_limit": "Claude Code hit its usage limit. It will continue when the limit resets; send a message then.",
    "authentication_failed": "Claude Code could not sign in. The gateway's Claude token needs renewing.",
    "billing_error": "Claude Code's account has a billing problem.",
}


def _result_error(result: Any) -> str | None:
    """Why a turn failed, in words a person can act on; None if it did not.

    A turn can fail with subtype 'success' (an API error ends it early), so the
    subtype alone is not the reason.
    """
    if not result.is_error and result.subtype == "success":
        return None
    parts = []
    if getattr(result, "api_error_status", None):
        parts.append(f"API error {result.api_error_status}")
    if result.subtype != "success":
        parts.append(result.subtype)
    reason = getattr(result, "terminal_reason", None)
    if reason and reason not in parts:
        parts.append(str(reason))
    return ", ".join(parts) or "the turn ended with an error"


def _task_result(item: Any) -> bool:
    """Whether this is the empty result the CLI gives, ahead of the message's own, for a background task.

    A session resumed after its agent was stopped with a command in the background starts with one. Taken as
    the end of the turn, it would leave the answer to be read as the next message's.
    """
    origin = getattr(item, "origin", None)
    kind = origin.get("kind") if isinstance(origin, dict) else getattr(origin, "kind", None)
    return hasattr(item, "num_turns") and item.num_turns == 0 and kind == "task-notification"


def _assistant_error(kind: Any) -> str:
    return ERRORS.get(str(kind), f"Claude Code reported an error: {kind}.")
