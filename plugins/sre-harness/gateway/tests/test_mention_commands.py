"""A mention in the hub that is only a command does what '/incident' does, and opens no incident (homelabia#726)."""

import pytest

from fakes import settle
from sre_gateway.chat import FileRef, Incoming
from sre_gateway.commands import NOT_AN_INCIDENT
from test_commands import live, started  # pylint: disable=wrong-import-order
from test_gateway import HUB, OWNER, STRANGER  # pylint: disable=wrong-import-order


@pytest.fixture
def state(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    return tmp_path


async def mention(gateway, chat, text, user=OWNER, **kwargs):
    """What a mention with this text was answered, to the asker only."""
    before = len(chat.told)
    await gateway.on_message(Incoming(HUB, user, text, "90.0", mentions_bot=True, **kwargs))
    await settle()
    assert all(who == user for who, _said in chat.told[before:])
    return "\n".join(said for _who, said in chat.told[before:])


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("status", "agents in use"),
        ("STATUS", "agents in use"),
        ("status?", "agents in use"),
        ("help", "start an incident"),
        ("Help!", "start an incident"),
        ("?", "start an incident"),
        ("release", NOT_AN_INCIDENT),
        ("release a99", NOT_AN_INCIDENT),
        ("model", "/incident model"),
        ("usage", "/incident usage"),
        ("model a99", "No conversation has the id"),
        ("usage a99", "No conversation has the id"),
        ("stop a99", "No conversation has the id"),
        ("stop.", "stop"),
    ],
)
async def test_a_command_is_answered_and_opens_nothing(state, text, said):
    gateway, chat, _t, log, _ask = await started(state, [])
    assert said in await mention(gateway, chat, text)
    assert log == {} and gateway.sessions == {} and chat.posts == []
    await gateway.shutdown()


async def test_status_share_posts_in_the_hub_and_opens_nothing(state):
    gateway, chat, _t, log, _ask = await started(state, [])
    assert await mention(gateway, chat, "status share") == "Shared in the hub."
    assert len(chat.posts) == 1 and "shared the status" in chat.texts()[0]
    assert log == {} and gateway.sessions == {}
    await gateway.shutdown()


async def test_release_frees_an_idle_agent(state):
    gateway, chat, _t, _log, _ask = await started(state, [[]], "web is down")
    (session,) = gateway.sessions.values()
    assert live(gateway) == 1
    assert "released" in await mention(gateway, chat, f"release {session.sid}")
    assert live(gateway) == 0 and len(gateway.sessions) == 1
    await gateway.shutdown()


async def test_a_mistyped_release_opens_nothing(state):
    gateway, chat, _t, _log, _ask = await started(state, [[]], "web is down")
    (session,) = gateway.sessions.values()
    assert NOT_AN_INCIDENT in await mention(gateway, chat, f"relase {session.sid}")
    assert live(gateway) == 1 and len(gateway.sessions) == 1
    await gateway.shutdown()


@pytest.mark.parametrize("text", ["status page is down", "help desk is down", "release pipeline is failing!", "web?"])
async def test_a_description_still_starts_an_incident_with_its_own_words(state, text):
    gateway, chat, _t, log, _ask = await started(state, [[]])
    await mention(gateway, chat, text)
    assert len(gateway.sessions) == 1 and text in log["messages"][0]
    await gateway.shutdown()


async def test_a_command_word_with_a_file_starts_an_incident(state):
    gateway, chat, _t, _log, _ask = await started(state, [[]])
    await mention(
        gateway, chat, "status", files=(FileRef("F1", "out.txt", 5, "text/plain", False, "https://files.slack.com/F1"),)
    )
    assert len(gateway.sessions) == 1
    await gateway.shutdown()


async def test_someone_who_is_not_a_responder_is_ignored(state):
    gateway, chat, _t, log, _ask = await started(state, [])
    assert await mention(gateway, chat, "status", user=STRANGER) == ""
    assert log == {} and gateway.sessions == {} and chat.posts == []
    await gateway.shutdown()
