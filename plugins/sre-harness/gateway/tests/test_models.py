"""Which models a conversation may run on, what fails over, and how usage is counted (homelabia#657)."""

from __future__ import annotations

import pytest

from sre_gateway.chat import Choice, Menu
from sre_gateway.models import (
    ModelChoice,
    ModelInfo,
    add_usage,
    canonical,
    model_failure,
    parse_opencode_models,
    parse_pi_models,
)
from sre_gateway.slack_menu import MENU_BLOCK, MENU_PICK, menu_blocks


def listing(*ids: str):
    async def listed():
        return [ModelInfo(i, price_in=1.0, price_out=2.0) for i in ids]

    return listed


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (503, "HTTP 503: upstream unavailable"),
        (404, "HTTP 404: model not found"),
        (None, "API error 529, overloaded_error"),
        (None, "the API timed out after 180s"),
        (400, "HTTP 400: model glm-9 is not supported"),
        (None, "Unknown model: foo/bar"),
    ],
)
def test_a_models_fault_fails_over(status, text):
    assert model_failure(status, text)


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (429, "HTTP 429: too many requests, model overloaded"),
        (None, "The agent hit its usage limit. It will continue when the limit resets"),
        (None, "rate_limit_error from 503 upstream"),
        (401, "HTTP 401: unauthorized"),
        (403, "HTTP 403: forbidden"),
        (None, "billing_error"),
        (None, "the agent stopped without finishing its turn"),
        (None, None),
    ],
)
def test_the_accounts_fault_never_fails_over(status, text):
    assert not model_failure(status, text)


def test_names_are_spelled_as_the_agent_takes_them():
    assert canonical("opencode-go", "opencode-go/glm-5.4") == "glm-5.4"
    assert canonical("opencode-go", "glm-5.4") == "glm-5.4"
    assert canonical("opencode-go", "openai/gpt-6") is None
    assert canonical("pi", "claude-bridge/claude-opus-5-5") == "claude-bridge/claude-opus-5-5"
    assert canonical("pi", "opus") is None
    assert canonical("claude-code", "sonnet") == "sonnet"
    for bad in ("", "  ", "two words", "x" * 200, None):
        assert canonical("claude-code", bad) is None


async def test_an_allow_list_bounds_the_choice_and_the_default_is_always_allowed():
    choice = ModelChoice("opencode-go", "opencode-go/a", ("b", "opencode-go/c"), (), listing("a", "b", "c", "d"))
    assert [info.id for info in await choice.options()] == ["a", "b", "c"]
    assert await choice.resolve("opencode-go/b") == "b"
    assert await choice.resolve("a") == "a"
    assert await choice.resolve("d") is None
    assert choice.still_allowed("c") and not choice.still_allowed("d")


async def test_without_an_allow_list_the_providers_list_is_the_choice():
    choice = ModelChoice("opencode-go", "a", (), (), listing("b", "c"))
    assert [info.id for info in await choice.options()] == ["a", "b", "c"]
    assert await choice.resolve("c") == "c"
    assert await choice.resolve("zz") is None
    assert choice.still_allowed("c") and not choice.still_allowed("zz")


async def test_an_unreadable_provider_list_keeps_the_last_one_and_allows_what_was_chosen():
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        raise OSError("down")

    choice = ModelChoice("opencode-go", "a", (), (), flaky)
    assert [info.id for info in await choice.options()] == ["a"]
    # Nothing was ever listed: a choice made earlier is not taken away.
    assert choice.still_allowed("b")


async def test_the_provider_list_is_cached():
    calls = {"n": 0}

    async def counted():
        calls["n"] += 1
        return [ModelInfo("a")]

    now = [0.0]
    choice = ModelChoice("opencode-go", "a", (), (), counted, clock=lambda: now[0])
    await choice.options()
    await choice.options()
    assert calls["n"] == 1
    now[0] = 10_000.0
    await choice.options()
    assert calls["n"] == 2


def test_failover_follows_the_order_and_skips_what_was_tried():
    choice = ModelChoice("opencode-go", "a", ("a", "b", "c", "d"), ("b", "c", "d"))
    assert choice.next_fallback(None, {"a"}) == "b"  # the default is not on the list: start at the top
    assert choice.next_fallback("b", {"a", "b"}) == "c"
    assert choice.next_fallback("d", {"d"}) == "b"  # wraps round
    assert choice.next_fallback("c", {"a", "b", "c", "d"}) is None
    assert ModelChoice("opencode-go", "a").next_fallback(None, set()) is None


def test_fallbacks_must_be_allowed():
    assert ModelChoice("opencode-go", "a", ("a", "b"), ("b", "z")).problems() == [
        "fallback models not in the allow-list: z"
    ]
    assert not ModelChoice("opencode-go", "a", (), ("z",)).problems()  # no list: the provider decides


def test_shown_names_the_provider_for_opencode():
    assert ModelChoice("opencode-go", "a").shown(None) == "opencode-go/a"
    assert ModelChoice("opencode-go", "a").shown("b") == "opencode-go/b"
    assert ModelChoice("claude-code", None).shown(None) == "the agent's default"


def test_opencode_models_that_cannot_call_tools_are_left_out():
    doc = {
        "data": [
            {
                "id": "glm-5.4",
                "name": "GLM",
                "capabilities": {"tools": {"supported": True}},
                "cost": {"text": {"input": {"price": 1.4}, "output": {"price": 4.4}}},
            },
            {"id": "text-embedding-3-small", "capabilities": {"tools": {"supported": False}}},
            {"id": "no-capabilities"},
            "junk",
        ]
    }
    found = parse_opencode_models(doc)
    assert found == [ModelInfo("glm-5.4", "GLM", 1.4, 4.4)]
    assert found[0].price() == "$1.4 in / $4.4 out per Mtok"
    assert parse_opencode_models({"data": "x"}) == [] and parse_opencode_models(None) == []


def test_pi_model_list_rows():
    text = (
        "[llama-cpp] failed to reach http://localhost/v1/models\n"
        "provider        model                       context  max-out\n"
        "claude-bridge   claude-haiku-5-5            1M       128K\n"
        "opencode-go     glm-5.4                     200K     64K\n"
    )
    assert [m.id for m in parse_pi_models(text)] == ["claude-bridge/claude-haiku-5-5", "opencode-go/glm-5.4"]


def test_usage_adds_up_by_model():
    usage: dict = {}
    add_usage(usage, "a", 10, 2, 0.5)
    add_usage(usage, "a", 5, None, None)
    add_usage(usage, "b", None, None, None)  # nothing reported: no entry, no turn
    assert usage == {"a": {"in": 15, "out": 2, "cost": 0.5, "turns": 2}}


def test_the_menu_fits_slacks_limits():
    choices = tuple(Choice(f"m{i}", "x" * 100, "y" * 100) for i in range(120)) + (Choice("v" * 151, "too long"),)
    blocks = menu_blocks(Menu("text", "Choose", "C1:None", choices))
    assert blocks is not None
    block = blocks[0]
    assert block["block_id"] == MENU_BLOCK + "C1:None"
    select = block["elements"][0]
    assert select["action_id"] == MENU_PICK
    assert len(select["options"]) == 100
    assert all(len(o["text"]["text"]) <= 75 and len(o["description"]["text"]) <= 75 for o in select["options"])
    assert menu_blocks(Menu("text", "Choose", "x" * 300, choices)) is None
    assert menu_blocks(Menu("text", "Choose", "t", ())) is None
