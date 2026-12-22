"""A menu the gateway offers in Slack: one static select in an actions block (homelabia#657).

Kept apart from slack.py, which has no room left.
"""

from __future__ import annotations

from typing import Any

from sre_gateway.chat import Menu

# A menu's select (homelabia#657); its block id carries the menu's target, which comes back with the pick.
MENU_PICK, MENU_BLOCK = "sre_menu_pick", "sre_menu:"
# Slack's limits: option text and description 75 characters, value 150, block id 255, 100 options.
OPTION_TEXT, OPTION_VALUE, BLOCK_ID, OPTIONS = 75, 150, 255, 100


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def menu_blocks(menu: Menu) -> list[dict[str, Any]] | None:
    """A menu's select, as one actions block; None when its target or values do not fit Slack's limits."""
    block_id = MENU_BLOCK + menu.target
    choices = [c for c in menu.choices if c.value and len(c.value) <= OPTION_VALUE][:OPTIONS]
    if len(block_id) > BLOCK_ID or not choices:
        return None
    options = []
    for choice in choices:
        option: dict[str, Any] = {
            "text": {"type": "plain_text", "text": _clip(choice.label or choice.value, OPTION_TEXT)},
            "value": choice.value,
        }
        if choice.description:
            option["description"] = {"type": "plain_text", "text": _clip(choice.description, OPTION_TEXT)}
        options.append(option)
    select = {
        "type": "static_select",
        "action_id": MENU_PICK,
        "placeholder": {"type": "plain_text", "text": _clip(menu.placeholder, 150)},
        "options": options,
    }
    return [{"type": "actions", "block_id": block_id, "elements": [select]}]
