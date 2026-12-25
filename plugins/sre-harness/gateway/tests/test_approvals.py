"""Approval requests: who can answer, expiry, single use, and the record before the answer."""

from __future__ import annotations

import asyncio

import pytest

from fakes import FakeChat, settle
from sre_gateway.approvals import WITHDRAWN, WITHDRAWN_REFUSAL, ApprovalBroker, Decision
from sre_gateway.chat import Click, Place

APPROVER = "U" + "0APPROVE1"
RESPONDER = "U" + "0RESPOND1"
TOKEN = "xoxb-" + "123456789012-abcdefghijkl"


def broker(chat, records, ttl=60, fail=False):
    def record(decision: Decision) -> None:
        if fail:
            raise OSError("disk full")
        records.append(decision)

    return ApprovalBroker(
        chat, approvers=frozenset({APPROVER}), ttl_seconds=ttl, record=record, scrub=lambda t: t.replace(TOKEN, "[R]")
    )


async def ask(b, command="kubectl rollout restart deploy/web", incident="incidents-7"):
    return await b.ask(
        incident=incident,
        place=Place("C1"),
        tool="Bash",
        tool_input={"command": command, "description": "test: why it runs here"},
        tool_use_id="toolu_1",
        statement_link="https://chat.example.com/x",
    )


async def pending_request(chat, b, **kw):
    task = asyncio.create_task(ask(b, **kw))
    await settle()
    return task, chat.approvals[-1][1]


async def test_approver_click_allows_and_is_recorded_first():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    answer = await task
    assert answer.allow
    assert records[0].outcome == "approved"
    assert records[0].approver == APPROVER
    assert records[0].tool_use_id == "toolu_1"
    assert records[0].link.startswith("https://chat.example.com/")
    assert "Approved" in chat.closed[view.request_id]


async def test_non_approver_cannot_approve_and_request_stays_open():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, RESPONDER, "approve"))
    await settle()
    assert not task.done()
    assert records == []
    assert any("Only the approvers" in text for _user, text in chat.told)
    await b.on_click(Click(view.request_id, APPROVER, "deny", "not now"))
    answer = await task
    assert not answer.allow
    assert "not now" in answer.message
    assert records[0].outcome == "denied"
    assert records[0].reason == "not now"


async def test_expired_request_is_refused_recorded_and_closed():
    chat, records = FakeChat(), []
    b = broker(chat, records, ttl=0.05)
    task, view = await pending_request(chat, b)
    answer = await task
    assert not answer.allow
    assert "expired" in answer.message
    assert records[0].outcome == "expired"
    assert records[0].approver is None
    assert "Expired" in chat.closed[view.request_id]


async def test_click_after_expiry_does_nothing():
    chat, records = FakeChat(), []
    b = broker(chat, records, ttl=0.05)
    task, view = await pending_request(chat, b)
    await task
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    assert [r.outcome for r in records] == ["expired"]


async def test_request_is_single_use():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, APPROVER, "deny"))
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    answer = await task
    assert not answer.allow
    assert [r.outcome for r in records] == ["denied"]


async def test_no_approval_before_the_incident_exists():
    chat, records = FakeChat(), []
    answer = await ask(broker(chat, records), incident=None)
    assert not answer.allow
    assert "incident record first" in answer.message
    assert chat.approvals == []


async def test_failed_record_refuses_the_call():
    chat, records = FakeChat(), []
    b = broker(chat, records, fail=True)
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    answer = await task
    assert not answer.allow
    assert answer.message == "Refused: the approval could not be recorded: disk full"
    assert "(disk full)" in chat.closed[view.request_id]


async def test_the_refusal_reason_is_scrubbed_and_bounded():
    chat = FakeChat()

    def record(_decision: Decision) -> None:
        raise OSError(f"cannot write {TOKEN} " + "x" * 1000)

    b = ApprovalBroker(
        chat, approvers=frozenset({APPROVER}), ttl_seconds=60, record=record, scrub=lambda t: t.replace(TOKEN, "[R]")
    )
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    answer = await task
    assert TOKEN not in answer.message and "[R]" in answer.message
    assert len(answer.message) < 400


async def test_request_text_is_scrubbed():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task, view = await pending_request(chat, b, command=f"curl -H 'x: {TOKEN}' https://x")
    assert TOKEN not in view.summary
    await b.on_click(Click(view.request_id, APPROVER, "deny", f"leaked {TOKEN}"))
    answer = await task
    assert TOKEN not in answer.message
    assert TOKEN not in chat.closed[view.request_id]


@pytest.mark.parametrize("action", ["approve", "deny"])
async def test_unknown_request_click_is_ignored(action):
    chat, records = FakeChat(), []
    await broker(chat, records).on_click(Click("nope", APPROVER, action))
    assert records == []


async def test_a_call_too_long_to_show_in_full_is_refused_unposted():
    chat, records = FakeChat(), []
    answer = await ask(broker(chat, records), command="echo " + "x" * 2000)
    assert not answer.allow
    assert "too long" in answer.message
    assert chat.approvals == []


async def test_description_is_kept_apart_from_what_runs():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task = asyncio.create_task(
        b.ask(
            incident="incidents-7",
            place=Place("C1"),
            tool="Bash",
            tool_input={"command": "touch x", "description": "only reads things"},
            tool_use_id="toolu_1",
            statement_link=None,
        )
    )
    await settle()
    view = chat.approvals[-1][1]
    assert view.summary == "touch x"
    assert view.description == "only reads things"
    await b.on_click(Click(view.request_id, APPROVER, "deny"))
    await task


async def test_a_closed_audit_log_is_refused_before_any_card():
    chat, records = FakeChat(), []
    b = ApprovalBroker(
        chat,
        approvers=frozenset({APPROVER}),
        ttl_seconds=60,
        record=records.append,
        scrub=lambda t: t,
        closed=lambda incident: incident == "catalog-57",
    )
    answer = await ask(b, incident="catalog-57")
    assert not answer.allow
    assert "audit log of catalog-57 is committed and closed" in answer.message
    assert chat.approvals == [] and records == []
    # Another incident's log is still open: its request is posted as usual.
    task, view = await pending_request(chat, b, incident="incidents-7")
    assert len(chat.approvals) == 1
    await b.on_click(Click(view.request_id, APPROVER, "deny"))
    await task


# --- the intent of a command (homelabia#656) ---------------------------------------


@pytest.mark.parametrize("description", [None, "", "   ", "run it", "check the log"])
async def test_a_command_with_no_stated_intent_is_refused_unposted_and_recorded(description):
    chat, records = FakeChat(), []
    tool_input = {"command": "kubectl rollout restart deploy/web"}
    if description is not None:
        tool_input["description"] = description
    answer = await broker(chat, records).ask(
        incident="incidents-7",
        place=Place("C1"),
        tool="Bash",
        tool_input=tool_input,
        tool_use_id="toolu_1",
        statement_link="https://chat.example.com/x",
    )
    assert not answer.allow
    assert "say what this command is for" in answer.message and "ask again" in answer.message
    assert chat.approvals == []
    refusal = records[-1]
    assert (refusal.outcome, refusal.approver, refusal.reason) == ("refused", None, "no statement of intent")


async def test_a_refusal_that_cannot_be_recorded_still_refuses():
    chat = FakeChat()
    answer = await broker(chat, [], fail=True).ask(
        incident="incidents-7",
        place=Place("C1"),
        tool="Bash",
        tool_input={"command": "reboot"},
        tool_use_id="toolu_1",
        statement_link=None,
    )
    assert not answer.allow and chat.approvals == []


async def test_other_tools_need_no_description():
    chat, records = FakeChat(), []
    b = broker(chat, records)
    task = asyncio.create_task(
        b.ask(
            incident="incidents-7",
            place=Place("C1"),
            tool="Edit",
            tool_input={"file_path": "/x", "old_string": "a", "new_string": "b"},
            tool_use_id="toolu_1",
            statement_link=None,
        )
    )
    await settle()
    assert len(chat.approvals) == 1
    task.cancel()


class SlowLinkChat(FakeChat):
    """Fetches a request's link only once told to, and keeps every label its card was given."""

    def __init__(self):
        super().__init__()
        self.gate, self.labels = asyncio.Event(), []

    async def permalink(self, posted):
        await self.gate.wait()
        return await super().permalink(posted)

    async def close_approval(self, posted, view, outcome):
        self.labels.append(outcome)
        await super().close_approval(posted, view, outcome)


@pytest.mark.parametrize("action, label", [("approve", "Approved by"), ("deny", "Denied by")])
async def test_a_click_while_the_link_is_fetched_keeps_its_label(action, label):
    """The command an approver allowed runs, so its card must never say that nothing did."""
    chat, records = SlowLinkChat(), []
    b = broker(chat, records)
    task, view = await pending_request(chat, b)
    await b.on_click(Click(view.request_id, APPROVER, action))
    chat.gate.set()
    assert (await task).allow is (action == "approve")
    assert len(chat.labels) == 1 and chat.labels[0].startswith(label)
    assert b.withdraw(Place("C1"), "a later stop") == [] and len(records) == 1


async def test_a_request_that_expires_after_a_slow_link_reads_as_expired():
    chat, records = SlowLinkChat(), []
    b = broker(chat, records, ttl=0.01)
    task, view = await pending_request(chat, b)
    await asyncio.sleep(0.03)
    chat.gate.set()
    assert "expired" in (await task).message
    await b.on_click(Click(view.request_id, APPROVER, "approve"))
    assert b.withdraw(Place("C1"), "a later stop") == []
    assert chat.labels == ["Expired with no answer. Nothing ran."] and [r.outcome for r in records] == ["expired"]


async def test_a_withdrawal_while_the_link_is_fetched_reads_as_withdrawn():
    chat, records = SlowLinkChat(), []
    b = broker(chat, records)
    task, _view = await pending_request(chat, b)
    await b.show_withdrawn(b.withdraw(Place("C1"), "a responder stopped the agent"))
    chat.gate.set()
    answer = await task
    assert not answer.allow and answer.message == WITHDRAWN_REFUSAL
    assert set(chat.labels) == {WITHDRAWN} and [r.outcome for r in records] == ["withdrawn"]
