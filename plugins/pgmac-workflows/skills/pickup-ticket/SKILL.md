---
name: pickup-ticket
description: This skill should be used when the user says "pick up a ticket", "pickup ticket", "work on issue N", "grab homelabia#42", or asks to start work on a GitHub Issue. The ticket reference may arrive as an argument in owner/repo#N form or as a bare issue number.
version: 2.7.0
---

# Pick Up a Ticket

Work a GitHub Issue end-to-end: read it, grill it, plan, get approval, implement on a branch, raise a PR, document, report back on the ticket.

**Hard gate: no implementation work before the user gives express approval of the plan (end of Phase 3). No exceptions — inspection, grilling, and planning only until then.**

## Resolve the Ticket

- The ticket comes from the skill arguments. If empty, ask: "Which ticket do you want to work on?" and wait for the answer.
- Format: `owner/repo#N` (e.g. `pgmac-net/homelabia#42`). Bare number → ask which repo it belongs to; if the user doesn't know, default to `pgmac-net/homelabia`.
- Use the resolved `owner/repo#N` in every `gh` command below.
- If the repo isn't cloned locally, clone it first: `pgmac-net/*` repos → `~/pgmac/<repo>`, work repos → `~/projects/<repo>`.

## Model Selection

Planning happens on a top-reasoning model (Opus-class); implementation happens on a model matched to the ticket's complexity, cheaper for simpler work. Don't suggest Fable: on the Pro plan it isn't included in usage limits and bills usage credits from the first token. The agent cannot switch the session's model itself — check the running model at each boundary and ask the user to switch with `/model`. If the user declines a switch, note it and continue on the current model — never block on a model change.

### Model classes and switch commands

Each harness has a preferred model per class plus acceptable equivalents. Match the current model against the explicit lists for the role or tier; don't assume a stronger model is acceptable for a cheaper tier unless it is also listed for that tier — prompt for the tier's class and record a decline as a deviation.

| Class | Claude Code | Pi (pi-claude-bridge) | Pi (opencode-go) |
|---|---|---|---|
| Opus-class | `/model opus` | `/model claude-bridge/claude-opus-5-5` | `/model opencode-go/kimi-k3.1-pro` |
| Sonnet-class | `/model sonnet` | `/model claude-bridge/claude-sonnet-5-5` | `/model opencode-go/deepseek-v4.1-flash` |
| Haiku-class | `/model haiku` | `/model claude-bridge/claude-haiku-5-5` | `/model opencode-go/claude-haiku-5-5` |

**Acceptable equivalents for the OpenCode Go column:**

- **Opus-class:** preferred `opencode-go/kimi-k3.1-pro`; also `opencode-go/gemini-4-argon`, `opencode-go/kimi-k3`, `opencode-go/deepseek-v4-pro`, `opencode-go/glm-5.4`, `opencode-go/grok-4.7`.
- **Sonnet-class:** preferred `opencode-go/deepseek-v4.1-flash`; also `opencode-go/deepseek-v4-pro`, `opencode-go/glm-5.4`, `opencode-go/qwen4-max`, `opencode-go/mimo-v2.6-pro`, `opencode-go/gpt-6-luna`.
- **Haiku-class:** preferred `opencode-go/claude-haiku-5-5`; also `opencode-go/deepseek-v4.1-flash-fast`, `opencode-go/glm-5.3-flash`, `opencode-go/qwen3.8-flash`, `opencode-go/mimo-v2.6-flash`, `opencode-go/gpt-6-luna`.

**Choosing the column** — give the command for the harness and provider the session runs in. Pi sets `PI_CODING_AGENT=true` in the shell environment; anywhere else, use the Claude Code column. Under Pi, use the `opencode-go` column when the session is running an OpenCode Go model (e.g. `opencode-go/...` or a known OpenCode Go ID), and `pi-claude-bridge` when it uses `claude-bridge/...`; if the provider is still unclear, ask the user which one they are on. Match current model IDs after stripping any provider prefix and normalising case, so bare `deepseek-v4.1-flash` and `opencode-go/deepseek-v4.1-flash` both match. Pi needs the full `provider/id` in `/model`: a bare `/model opus` fuzzy-matches across providers and can land on a non-Claude model.

The Claude-bridge Pi IDs are pinned versions, not aliases — if one is missing from Pi's `/model` picker, offer the newest `claude-bridge` model of the same family instead. For OpenCode Go, if the preferred ID is missing from the picker, offer another acceptable equivalent in the same class. If the session is already on an acceptable equivalent for the role or tier, no switch is needed; to switch, show the preferred class command and let the user substitute another acceptable ID in `/model opencode-go/<id>`. If the current model is unmapped or in the wrong class, ask the user to switch, wait for the switch or a decline, and record a decline as a deviation.

**Planning model (Phases 1–3):** Opus-class.

At skill start, check which model the session is running (stated in the system prompt, `/status` in Claude Code, or the footer in Pi — ask the user if unsure). If it isn't in the Opus-class, ask: "Planning phase — switch with `<Opus command>`, then say continue." Wait for the switch or a decline before proceeding.

**Complexity tiers** — assigned during Phase 3 as part of the plan. When in doubt between two tiers, pick the higher one.

| Tier | Criteria | Implementation model class |
|---|---|---|
| TRIVIAL | Mechanical change, docs, config tweak, single-file fix, no design decisions | Haiku-class |
| STANDARD | Typical feature or bugfix, a few files, tests | Sonnet-class |
| COMPLEX | Cross-cutting refactor, unfamiliar subsystem, infra-critical or concurrency work, migration | Opus-class |

## Phase 1 — Pickup

State labels (`in-progress`, `in-review`, `blocked`) are the only labels this skill may create; every other label must already exist. Spec, naming and swap commands: `references/state-labels.md`.

1. Read the ticket and its discussion: `gh issue view <N> --repo <owner>/<repo> --comments`
2. Assign it to yourself: `gh issue edit <N> --repo <owner>/<repo> --add-assignee @me`
3. Mark it in progress: resolve, creating if missing, and apply the `in-progress` state label per `references/state-labels.md`. Labelling is the one repo mutation allowed before the Phase 3 gate.
4. Inspect the relevant code until the ticket's scope and touchpoints are understood.

## Phase 2 — Grill the Ticket

Once the ticket and its code touchpoints are understood, run a grilling session on the ticket's requirements before writing any plan — same pattern as `grill-with-docs`: interview relentlessly using the `grilling` skill, capturing resolved terminology and hard-to-reverse decisions with the `domain-modeling` skill as they crystallise.

1. Interview one question at a time, each with a recommended answer, walking down the ticket's requirements until scope, edge cases, and any ambiguous terms are pinned down.
2. Look facts up in the codebase instead of asking when the answer is discoverable there.
3. Let `domain-modeling` update `CONTEXT.md` and, sparingly, write an ADR in the target repo as terms/decisions resolve — lazily, only when there's something real to write.
4. Do not proceed to Phase 3 until a shared understanding is reached.

## Phase 3 — Plan and Approval

1. Write an implementation plan. End it with a complexity line naming the tier and implementation model class from the Model Selection table — plus the harness's model when useful — e.g. `Complexity: STANDARD — implement on Sonnet` or `Complexity: STANDARD — implement on opencode-go/deepseek-v4.1-flash`. Approving the plan also approves the model choice.
2. Post it to the ticket: `gh issue comment <N> --repo <owner>/<repo> --body "<plan>"`
3. Share the ticket URL with the user so they can review the plan.
4. Iterate on feedback — post each revised plan to the ticket as a new comment.
5. Wait for express approval before any implementation.

## Phase 4 — Implement

0. Switch to the implementation model: if the session isn't already on a model in the tier class recorded in the approved plan (the preferred model or an acceptable equivalent), ask the user to switch with that class's command from the Model Selection table (e.g. "Plan rated STANDARD — switch with `/model sonnet`, then say continue"; under Pi with claude-bridge, `/model claude-bridge/claude-sonnet-5-5`; under Pi with OpenCode Go, `/model opencode-go/deepseek-v4.1-flash`) and wait. If the user declines or implementation ends up on a model outside the approved tier class, add a one-line note to the work-started ticket comment.
1. Confirm the current branch, and that the default branch is up to date (`git checkout main && git pull`). Never commit to main/master.
2. Create a branch named `<N>-<short-slug>` (e.g. `42-nrpe-watch-stall-check`).
3. Implement the approved plan.
4. Comment on the ticket at milestones only — work started, significant deviation from the plan, blocked. No play-by-play; completion is reported in Phase 5.
5. When blocked, swap `in-progress` for `blocked`; swap back when unblocked (`references/state-labels.md`).

## Phase 5 — Deliver

1. Commit to the branch and push.
2. Raise a PR. Reference the ticket in the PR body as a plain `owner/repo#N` link — not `Closes #N`, since the user closes the ticket themselves after review. Then swap the ticket's `in-progress` label for `in-review` (`references/state-labels.md`).
3. Update the in-repo markdown documentation to reflect any application usage changes.
4. Create a Notion page describing the work, the process, decisions made, and any deviations from the plan — under the Notion parent page named after the repo, with a markdown copy in the repo's `docs/` directory.
5. Post the completion comment (below). Mandatory — the ticket is not done until it's posted. Do not close the ticket.

### Completion comment

`gh issue comment <N> --repo <owner>/<repo> --body "<comment>"`

    ## Work complete

    <2-4 sentence summary of what changed and why>

    **Pull requests**
    - owner/repo#123 — <title>

    **Deviations from plan**
    - <or "None">

    **Docs**
    - <docs/ path or Notion link, if updated>

    **Follow-ups**
    - <or "None">

List every PR raised for the ticket, one per line. If no PR was raised, replace the section body with a one-line reason.
