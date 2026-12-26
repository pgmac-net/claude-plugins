"""An approval request as Slack shows it: its blocks, who it mentions, and the form that asks why not."""

from __future__ import annotations

import re
from typing import Any

from sre_gateway.chat import ApprovalView

APPROVE, DENY, DENY_REASON, REASON_VIEW = "sre_approve", "sre_deny", "sre_deny_reason", "sre_deny_reason_view"
USER_ID = re.compile(r"[UW][A-Z0-9]{8,12}")


def escape(text: str) -> str:
    """Slack's three control characters, so text cannot form a mention or a link."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def mentioning(users: tuple[str, ...]) -> str:
    """Slack's mention syntax for these ids, with a space after it. Anything not shaped like a user id is left out."""
    return "".join(f"<@{user}> " for user in users if USER_ID.fullmatch(user))


def request_blocks(
    view: ApprovalView, footer: str, buttons: bool, mention: tuple[str, ...] = (), answer_at: str | None = None
) -> list[dict[str, Any]]:
    """The request. What will run is a literal preformatted block: nothing in it can format, mention or link.

    The agent's description and the outcome are plain text for the same reason.
    """
    header = f"{mentioning(mention)}*Approval needed* for `{escape(view.tool)}`. This will run:"
    if answer_at:
        header += f"\n<{answer_at}|Answer it in the channel>"
    if view.statement_link:
        header += f"\n<{view.statement_link}|The agent's statement of the command and its blast radius>"
    elif not view.description:
        header += "\nNo statement of intent was given."
    blocks: list[dict[str, Any]] = [
        {"type": "section", "text": {"type": "mrkdwn", "text": header}},
        {
            "type": "rich_text",
            "elements": [{"type": "rich_text_preformatted", "elements": [{"type": "text", "text": view.summary}]}],
        },
    ]
    if view.description:
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "plain_text", "text": f"Agent's description (unverified): {view.description}"}],
            }
        )
    blocks.append({"type": "context", "elements": [{"type": "plain_text", "text": footer}]})
    if buttons:
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "action_id": APPROVE,
                        "style": "primary",
                        "text": {"type": "plain_text", "text": "Approve"},
                        "value": view.request_id,
                    },
                    {
                        "type": "button",
                        "action_id": DENY,
                        "style": "danger",
                        "text": {"type": "plain_text", "text": "Deny"},
                        "value": view.request_id,
                    },
                    {
                        "type": "button",
                        "action_id": DENY_REASON,
                        "text": {"type": "plain_text", "text": "Deny with reason"},
                        "value": view.request_id,
                    },
                ],
            }
        )
    return blocks


def reason_modal(request_id: str) -> dict[str, Any]:
    return {
        "type": "modal",
        "callback_id": REASON_VIEW,
        "private_metadata": request_id,
        "title": {"type": "plain_text", "text": "Deny with reason"},
        "submit": {"type": "plain_text", "text": "Deny"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "input",
                "block_id": "reason",
                "label": {"type": "plain_text", "text": "Why not?"},
                "element": {"type": "plain_text_input", "action_id": "reason", "multiline": True, "max_length": 500},
            }
        ],
    }
