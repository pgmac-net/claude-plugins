"""Who an approval request @-mentions: the approvers who are in its channel (homelabia#720).

Best-effort. If the members cannot be read in time, nobody is mentioned and the request is posted as it is.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sre_gateway.chat import ChatAdapter
    from sre_gateway.indicator import IndicatedChat

log = logging.getLogger(__name__)

# A request must not page a crowd.
MOST = 5
LOOKUP_SECONDS = 5
KEPT_SECONDS = 300
# After a failure, how long until the members are read again.
RETRY_SECONDS = 60


@dataclass
class Mentions:
    chat: ChatAdapter | IndicatedChat
    approvers: frozenset[str]
    clock: Callable[[], float] = time.monotonic
    # By channel: (when to read it again, who to mention).
    _kept: dict[str, tuple[float, tuple[str, ...]]] = field(default_factory=dict)

    async def in_channel(self, channel: str) -> tuple[str, ...]:
        """The ids to mention in this channel, from the site's approvers; empty when none are there. Never raises."""
        until, found = self._kept.get(channel, (0.0, ()))
        if channel in self._kept and self.clock() < until:
            return found
        keep = KEPT_SECONDS
        try:
            async with asyncio.timeout(LOOKUP_SECONDS):
                found = tuple(sorted(self.approvers & await self.chat.members(channel)))[:MOST]
        except Exception:  # noqa: BLE001  pylint: disable=broad-exception-caught
            log.warning("could not read a channel's members; the request mentions nobody", exc_info=True)
            found, keep = (), RETRY_SECONDS
        self._kept[channel] = (self.clock() + keep, found)
        return found
