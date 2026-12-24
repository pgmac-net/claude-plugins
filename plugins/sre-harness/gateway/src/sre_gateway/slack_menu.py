"""A menu the gateway offers in Slack: one static select in an actions block (homelabia#657), and for an offer to
a whole conversation a button beside it (homelabia#668).

Kept apart from slack.py, which has no room left.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sre_gateway.chat import Handler, Menu, Pick

# A menu's select (homelabia#657); its block id carries the menu's target, which comes back with the pick.
MENU_PICK, MENU_BLOCK = "sre_menu_pick", "sre_menu:"
# An offer's button and select: posted for everyone, so an answer to one person must not replace it.
OFFER_BUTTON, OFFER_PICK = "sre_offer_button", "sre_offer_pick"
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
        "action_id": OFFER_PICK if menu.button else MENU_PICK,
        "placeholder": {"type": "plain_text", "text": _clip(menu.placeholder, 150)},
        "options": options,
    }
    elements = [select]
    if menu.button:
        button = {
            "type": "button",
            "action_id": OFFER_BUTTON,
            "style": "primary",
            "text": {"type": "plain_text", "text": _clip(menu.button.label, OPTION_TEXT)},
            "value": menu.button.value,
        }
        elements = [button, select]
    return [{"type": "actions", "block_id": block_id, "elements": elements}]


def register(app: Any, handler: Handler, render: Callable[[str], str]) -> None:
    """Pass each pick to the gateway: from a menu one person asked for, or from an offer everyone sees."""

    async def pick(body: dict[str, Any], respond: Any, replace: bool) -> None:
        action = body["actions"][0]
        block = str(action.get("block_id", ""))
        if not block.startswith(MENU_BLOCK):
            return
        value = str(action.get("value") or (action.get("selected_option") or {}).get("value", ""))

        async def answer(text: str) -> None:
            await respond(text=render(text), response_type="ephemeral", replace_original=replace)

        await handler.on_pick(Pick(body["user"]["id"], block[len(MENU_BLOCK) :], value, answer=answer))

    @app.action(MENU_PICK)
    async def _menu(ack: Any, body: dict[str, Any], respond: Any) -> None:
        await ack()
        await pick(body, respond, True)

    @app.action(OFFER_BUTTON)
    async def _button(ack: Any, body: dict[str, Any], respond: Any) -> None:
        await ack()
        await pick(body, respond, False)

    @app.action(OFFER_PICK)
    async def _select(ack: Any, body: dict[str, Any], respond: Any) -> None:
        await ack()
        await pick(body, respond, False)
