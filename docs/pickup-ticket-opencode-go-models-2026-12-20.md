# pickup-ticket: OpenCode Go model selection (claude-plugins#107)

`pgmac-net/claude-plugins#107` asked for the `pickup-ticket` skill to accept equivalent or approximate models available on the OpenCode Go subscription, instead of only named Anthropic models delivered through Claude Code or `pi-claude-bridge`. Shipped as `pickup-ticket` v2.7.0 and `pgmac-workflows` 1.12.0.

## Problem

The skill hardcoded planning to Opus and the TRIVIAL/STANDARD/COMPLEX tiers to Haiku/Sonnet/Opus, with switch commands only for Claude Code and Pi's `pi-claude-bridge`. On an OpenCode Go session there was no guidance for judging whether the current model fit a role or tier, or which available model to ask for instead.

## What changed

- `plugins/pgmac-workflows/skills/pickup-ticket/SKILL.md`: model selection now uses per-harness capability classes (Opus-class, Sonnet-class, Haiku-class) with a preferred model plus acceptable equivalents per class.
- Added a `Pi (opencode-go)` switch-command column (`/model opencode-go/<id>`) and the approved OpenCode Go mappings:
  - Opus-class (planning + COMPLEX): preferred `opencode-go/kimi-k3.1-pro`; also `gemini-4-argon`, `kimi-k3`, `deepseek-v4-pro`, `glm-5.4`, `grok-4.7`.
  - Sonnet-class (STANDARD): preferred `opencode-go/deepseek-v4.1-flash`; also `deepseek-v4-pro`, `glm-5.4`, `qwen4-max`, `mimo-v2.6-pro`, `gpt-6-luna`.
  - Haiku-class (TRIVIAL): preferred `opencode-go/claude-haiku-5-5`; also `deepseek-v4.1-flash-fast`, `glm-5.3-flash`, `qwen3.8-flash`, `mimo-v2.6-flash`, `gpt-6-luna`.
- Documented provider detection (Pi + `opencode-go` vs `pi-claude-bridge` vs Claude Code), prefix/case-normalised model matching, fallback when a preferred model is missing, and the existing decline-and-continue path.
- Updated Phase 3/4 examples and the Pi usage bullet in `README.md`.
- Bumped `pickup-ticket` 2.6.0 → 2.7.0 and `pgmac-workflows` 1.11.0 → 1.12.0 in `plugin.json` and `marketplace.json`.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Matching | Capability classes with preferred + acceptable equivalent IDs, not only exact Anthropic models | Accepts close OpenCode Go equivalents without silently allowing a weaker tier |
| Tier policy | Match the explicit list for the role/tier; don't assume a stronger model is acceptable for a cheaper tier unless listed | Keeps cheaper implementation tiers cheap and prompts with a recorded deviation otherwise |
| Pi provider | Add a `Pi (opencode-go)` command column; detect from the current model/provider | Gives working `/model opencode-go/<id>` commands while preserving `pi-claude-bridge` and Claude Code |
| Direct gateway | No separate switch column | The non-interactive direct OpenCode Go agent has no `/model` command |
| Re-evaluation | Tracked separately in pgmac-net/claude-plugins#108 | Pricing, availability and model performance change over time |

## Verified

- Every OpenCode Go model ID referenced by the skill exists in `pi --list-models opencode-go` (15 chat IDs checked).
- `pickup-ticket` version 2.7.0, `pgmac-workflows` 1.12.0 in both plugin metadata files; JSON files parse.
- `git diff --check` clean.

## Deviations from plan

Implementation ran on DeepSeek V4.1 Flash instead of the planned `opencode-go/claude-haiku-5-5` because the model switch was declined; noted on the ticket.

## Not done

- Re-evaluating model selection, pricing and performance — follow-up issue pgmac-net/claude-plugins#108.
