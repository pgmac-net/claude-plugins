"""Which models an incident may run on, and when a failed turn should move to another (homelabia#657, ADR 0041).

The gateway runs one agent. Each conversation may pick its own model within that agent: from the allow-list
the gateway was started with, or, without one, from the models the provider reports. The gateway default is
always allowed. Failover moves a conversation along an ordered list of fallback models when its model, not
the account, has failed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import aiohttp

from sre_gateway.config import opencode_model_id

log = logging.getLogger(__name__)

LIST_SECONDS = 15.0
# '/incident usage' waits for this lookup, so it is short.
USAGE_SECONDS = 5.0
CACHE_SECONDS = 600.0
# Slack's static_select takes at most 100 options.
MAX_OPTIONS = 100
DEFAULT_WORD = "default"
# The Claude CLI resolves these aliases to the current model of each family; it lists nothing without a session.
CLAUDE_ALIASES = ("opus", "sonnet", "haiku")

# Account-wide limits and sign-in faults: another model on the same account fares no better.
NOT_MODEL = re.compile(
    r"usage limit|rate.?limit|quota|billing|credit|sign in|authenticat|unauthori[sz]ed|forbidden|\b(401|403|429)\b",
    re.IGNORECASE,
)
MODEL_FAULT = re.compile(
    r"overloaded|model[^.]{0,40}(not found|not available|unavailable|not supported|unsupported"
    r"|does not exist|retired|deprecated)"
    r"|(unknown|no such|invalid) model|not_found_error|service unavailable|bad gateway|gateway time-?out"
    r"|internal server error|timed out|\b(404|500|502|503|504|529)\b",
    re.IGNORECASE,
)


# A 429 is usually the account's, but providers also send one when the service itself is overloaded.
OVERLOADED = re.compile(r"\boverloaded\b", re.IGNORECASE)
ACCOUNT_LIMIT = re.compile(r"usage limit|rate.?limit|quota|billing|credit|too many requests", re.IGNORECASE)


def overloaded(text: str | None) -> bool:
    """Whether a provider said that it is overloaded, not that the account has reached a limit."""
    words = text or ""
    return bool(OVERLOADED.search(words)) and not ACCOUNT_LIMIT.search(words)


def model_failure(status: int | None, text: str | None) -> bool:
    """Whether a failed turn is the model's fault, so another model may succeed.

    Usage limits, rate limits and sign-in faults are the account's: they never fail over. An overloaded service
    is not, even when it answers 429.
    """
    words = text or ""
    if status in (None, 429) and overloaded(words):
        return True
    if status in (401, 402, 403, 429) or NOT_MODEL.search(words):
        return False
    if status is not None and (status in (404, 408, 529) or 500 <= status <= 599):
        return True
    return bool(MODEL_FAULT.search(words))


def provider_failure(status: int | None, text: str | None) -> bool:
    """Whether a failed turn is the provider's fault or its account's, so another agent may succeed (ADR 0043).

    Wider than model_failure: limits, sign-in and billing count too. A request the provider rejected does not.
    """
    if model_failure(status, text) or status in (401, 402, 403, 429):
        return True
    words = (text or "").lower()
    if status is not None:
        # The rest of the text is the provider's own detail, which can quote the request.
        return "usage limit" in words or "rate limit" in words
    return bool(NOT_MODEL.search(words))


def canonical(agent: str, name: str | None) -> str | None:
    """A model name in the agent's own spelling, or None when it cannot name a model for this agent.

    OpenCode Go takes a bare id ('opencode-go/<id>' is accepted); Pi needs 'provider/id'; Claude takes a name
    or an alias as given ('claude-code/<name>' is accepted).
    """
    if not name or not name.strip() or any(ch.isspace() for ch in name.strip()):
        return None
    name = name.strip()
    if len(name) > 120:
        return None
    if agent == "opencode-go":
        return opencode_model_id(name)
    if agent == "pi":
        provider, sep, model = name.partition("/")
        return name if sep and provider and model else None
    return name.removeprefix("claude-code/") or None


@dataclass(frozen=True)
class ModelInfo:
    """One model a conversation could run on. Prices are dollars per million tokens, when known."""

    id: str
    name: str = ""
    price_in: float | None = None
    price_out: float | None = None

    def price(self) -> str:
        if self.price_in is None or self.price_out is None:
            return ""
        return f"${self.price_in:g} in / ${self.price_out:g} out per Mtok"


@dataclass(frozen=True)
class Limit:
    """What the provider says of one of the account's usage windows: how much is used, and when it resets."""

    kind: str
    status: str
    utilization: float | None = None
    resets_at: int | None = None


def reset_text(resets_at: int) -> str:
    return datetime.fromtimestamp(resets_at, UTC).strftime("%Y-%m-%d %H:%M UTC")


Lister = Callable[[], Awaitable[list[ModelInfo]]]
LimitsReader = Callable[[], Awaitable[list[Limit]]]


class LimitsUnread(Exception):
    """The provider's answer held no limits. The message is safe to log: it never holds the key."""


class ModelChoice:
    """The models a gateway's conversations may run on: its default, its allow-list and its fallbacks."""

    def __init__(  # noqa: PLR0913, PLR0917  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        agent: str,
        default: str | None,
        allowed: tuple[str, ...] = (),
        fallbacks: tuple[str, ...] = (),
        lister: Lister | None = None,
        clock: Callable[[], float] = time.monotonic,
        limits_reader: LimitsReader | None = None,
        prefix: str | None = None,
    ):
        self.agent = agent
        # What people see before a model's name: always the agent's where a gateway has two (ADR 0043).
        self.prefix = prefix if prefix is not None else "opencode-go/" if agent == "opencode-go" else ""
        self.default = canonical(agent, default) if default else None
        self.allowed = tuple(dict.fromkeys(m for m in (canonical(agent, n) for n in allowed) if m))
        self.fallbacks = tuple(dict.fromkeys(m for m in (canonical(agent, n) for n in fallbacks) if m))
        self._lister = lister
        self._clock = clock
        self._limits_reader = limits_reader
        self._listed: list[ModelInfo] | None = None
        self._listed_at = 0.0
        self._lock = asyncio.Lock()

    def problems(self) -> list[str]:
        """Why this configuration cannot be used; empty when it can."""
        problems = []
        if self.allowed:
            stray = [m for m in self.fallbacks if m not in self.allowed and m != self.default]
            if stray:
                problems.append(f"fallback models not in the allow-list: {', '.join(stray)}")
        return problems

    def shown(self, model: str | None) -> str:
        """How a conversation's model is named for people: its model, or the default's."""
        name = model or self.default
        if not name:
            return "the agent's default"
        return f"{self.prefix}{name}"

    async def listed(self) -> list[ModelInfo]:
        """What the provider reports, cached for a while; empty when it cannot be read."""
        if self._lister is None:
            return []
        async with self._lock:
            if self._listed is not None and self._clock() - self._listed_at < CACHE_SECONDS:
                return self._listed
            try:
                found = await asyncio.wait_for(self._lister(), LIST_SECONDS)
            except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
                log.warning("could not list the provider's models", exc_info=True)
                return self._listed or []
            self._listed, self._listed_at = found, self._clock()
            return found

    @property
    def reads_limits(self) -> bool:
        """Whether the account's limits can be asked for, rather than only heard of during a turn."""
        return self._limits_reader is not None

    async def limits(self) -> list[Limit] | None:
        """The account's limits, asked for now; None when they cannot be read."""
        if self._limits_reader is None:
            return None
        try:
            return await asyncio.wait_for(self._limits_reader(), USAGE_SECONDS)
        except Exception as exc:  # noqa: BLE001  pylint: disable=broad-exception-caught
            # The type only, unless the message is ours: a client's error can carry the request, key included.
            reason = str(exc) if isinstance(exc, LimitsUnread) else type(exc).__name__
            log.warning("could not read the account's limits: %s", reason)
            return None

    async def options(self) -> list[ModelInfo]:
        """The models a responder may choose from: the default first, then the allow-list or the provider's list."""
        listed = await self.listed()
        known = {info.id: info for info in listed}
        names = list(self.allowed) if self.allowed else [info.id for info in listed]
        if self.default:
            names = [self.default, *(n for n in names if n != self.default)]
        return [known.get(name, ModelInfo(name)) for name in names][:MAX_OPTIONS]

    async def resolve(self, wanted: str) -> str | None:
        """The model a request names, in the agent's spelling, if a conversation may switch to it."""
        name = canonical(self.agent, wanted)
        if name is None:
            return None
        if name == self.default or name in self.allowed:
            return name
        if self.allowed:
            return None
        return name if name in {info.id for info in await self.listed()} else None

    def still_allowed(self, name: str) -> bool:
        """Whether a model chosen earlier may still run: judged from what is known now, without asking anyone."""
        if name == self.default or name in self.allowed:
            return True
        if self.allowed:
            return False
        return self._listed is None or name in {info.id for info in self._listed}

    def next_fallback(self, current: str | None, tried: set[str]) -> str | None:
        """The next fallback after the model that failed, skipping any tried in this turn; None when none is left."""
        current = current or self.default
        order = list(self.fallbacks)
        if current in order:
            index = order.index(current)
            order = order[index + 1 :] + order[:index]
        return next((m for m in order if m != current and m not in tried), None)


# --- what each provider reports -----------------------------------------------------------


def _price(cost: Any, side: str) -> float | None:
    """A model's text price for one side ('input' or 'output'), from the OpenCode Go model list."""
    try:
        value = cost["text"][side]["price"]
    except (KeyError, TypeError):
        return None
    return float(value) if isinstance(value, (int, float)) else None


def parse_opencode_models(doc: Any) -> list[ModelInfo]:
    """The OpenCode Go models that can call tools; the others cannot run the harness."""
    items = doc.get("data") if isinstance(doc, dict) else None
    found = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            continue
        tools = ((item.get("capabilities") or {}).get("tools") or {}).get("supported")
        if tools is not True:
            continue
        cost = item.get("cost") or item.get("pricing")
        found.append(ModelInfo(item["id"], str(item.get("name") or ""), _price(cost, "input"), _price(cost, "output")))
    return found


def opencode_lister(base_url: str, api_key: str, timeout: float = LIST_SECONDS) -> Lister:
    async def listing() -> list[ModelInfo]:
        url = f"{base_url.rstrip('/')}/models"
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"} if api_key else {}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as client:
            async with client.get(url, headers=headers) as response:
                response.raise_for_status()
                return parse_opencode_models(json.loads(await response.text()))

    return listing


# OpenCode Go's name for each limit, and ours, in the order they are shown.
OPENCODE_LIMITS = (("rolling", "5-hour"), ("weekly", "weekly"), ("monthly", "monthly"))
LIMIT_STATUS = re.compile(r"[A-Za-z][A-Za-z_-]{0,39}")


def _reset_time(value: Any) -> int | None:
    try:
        when = datetime.fromisoformat(value)
        return int((when if when.tzinfo else when.replace(tzinfo=UTC)).timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


def parse_opencode_limits(doc: Any) -> list[Limit]:
    """The limits in OpenCode Go's usage answer. One that is missing or malformed is left out, never guessed."""
    usage = doc.get("usage") if isinstance(doc, dict) else None
    found = []
    for key, kind in OPENCODE_LIMITS:
        meter = usage.get(key) if isinstance(usage, dict) else None
        if not isinstance(meter, dict):
            continue
        status, percent = meter.get("status"), meter.get("percent")
        if not isinstance(status, str) or not LIMIT_STATUS.fullmatch(status):
            continue
        if isinstance(percent, bool) or not isinstance(percent, (int, float)) or not 0 <= percent <= 100:
            continue
        found.append(Limit(kind, status, percent / 100, _reset_time(meter.get("resetsAt"))))
    return found


def opencode_usage_url(base_url: str) -> str:
    """The usage endpoint beside the configured API: '…/go/openai/v1' and '…/go/v1' both give '…/go/v1/usage'."""
    root = base_url.rstrip("/")
    return f"{root.removesuffix('/v1').removesuffix('/openai')}/v1/usage"


def opencode_limits_reader(base_url: str, api_key: str, timeout: float = USAGE_SECONDS) -> LimitsReader:
    async def reading() -> list[Limit]:
        headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json", "User-Agent": "sre-gateway"}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as client:
            # No redirects: the key goes to the configured host only.
            async with client.get(opencode_usage_url(base_url), headers=headers, allow_redirects=False) as response:
                if response.status != 200:
                    raise LimitsUnread(f"HTTP {response.status}")
                found = parse_opencode_limits(json.loads(await response.text()))
        if not found:
            raise LimitsUnread("no limits in the answer")
        return found

    return reading


def parse_pi_models(text: str) -> list[ModelInfo]:
    """'provider  model  context …' rows from `pi --list-models`, as provider/model ids."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] == "provider" or line.startswith("["):
            continue
        found.append(ModelInfo(f"{parts[0]}/{parts[1]}"))
    return found


def pi_lister(pi_bin: str, env: dict[str, str]) -> Lister:
    async def listing() -> list[ModelInfo]:
        binary = shutil.which(pi_bin) or pi_bin
        process = await asyncio.create_subprocess_exec(
            binary,
            "--list-models",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
        )
        try:
            out, _ = await asyncio.wait_for(process.communicate(), LIST_SECONDS)
        except TimeoutError:
            process.kill()
            raise
        return parse_pi_models(out.decode("utf-8", "replace"))

    return listing


def claude_lister() -> Lister:
    async def listing() -> list[ModelInfo]:
        return [ModelInfo(alias) for alias in CLAUDE_ALIASES]

    return listing


# --- usage ---------------------------------------------------------------------------------


def add_usage(  # pylint: disable=too-many-arguments
    usage: dict[str, dict[str, float]],
    model: str,
    tokens_in: int | None,
    tokens_out: int | None,
    cost: float | None,
) -> None:
    """Add one turn to a conversation's usage, by model."""
    if tokens_in is None and tokens_out is None and cost is None:
        return
    entry = usage.setdefault(model, {"in": 0, "out": 0, "cost": 0.0, "turns": 0})
    entry["in"] = int(entry.get("in", 0)) + int(tokens_in or 0)
    entry["out"] = int(entry.get("out", 0)) + int(tokens_out or 0)
    entry["cost"] = float(entry.get("cost", 0.0)) + float(cost or 0.0)
    entry["turns"] = int(entry.get("turns", 0)) + 1
