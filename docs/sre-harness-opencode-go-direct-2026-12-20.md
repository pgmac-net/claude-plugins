# sre-harness 0.43.0: direct OpenCode Go gateway agent

- Ticket: pgmac-net/claude-plugins#104
- PR: pgmac-net/claude-plugins#105
- Branch: `104-opencode-go-direct`
- Notion: [claude-plugins#104: direct OpenCode Go gateway agent (sre-harness 0.43.0)](https://app.notion.com/p/43b524b4a07781c38cc1de676b2232ce)
- Date: 2026-12-20

## The problem

The gateway could run only Claude Code or the Pi terminal agent. With the OpenCode Go subscription, direct API access to the models is available, so the gateway should be able to use OpenCode Go models without installing or running Pi, while keeping Claude Code and Pi as selectable agents.

## Research finding

Direct OpenCode Go API access is supported and was verified without Pi:

- Go base URL: `https://opencode.ai/inference/go`; OpenAI-compatible Chat Completions at `/openai/v1/chat/completions`
- Auth: Console API key with `Authorization: Bearer <key>` from `OPENCODE_API_KEY`
- Requests need a descriptive `User-Agent` and a stable per-conversation `x-opencode-session` header; Go refuses requests without a session header
- Verified directly against `deepseek-v4.1-flash`: completion succeeded with `billing_source: go`, and OpenAI function tool calling returned a valid `tool_calls` response
- Free-tier models are not available through the Go API; use paid/Go models
- Usage limits/status endpoint: `/inference/go/v1/usage`

## What changed

- Added a third gateway agent option: `SRE_GATEWAY_AGENT=opencode-go`. Claude Code remains the default; Pi is unchanged.
- Direct driver calls OpenAI-compatible Chat Completions at `<base>/chat/completions` (non-streaming) with `OPENCODE_API_KEY`, a stable `ses_<uuid>` `x-opencode-session` ID, and a `sre-gateway/<version>` User-Agent; it persists conversation history under the gateway state directory (`opencode-go-sessions/<id>.json`, mode 0600) and resumes by session ID.
- Model accepts `opencode-go/<id>` or a bare `<id>`; other provider prefixes are rejected by `--check`. Optional `SRE_GATEWAY_OPENCODE_BASE_URL` (default `https://opencode.ai/inference/go/openai/v1`) and `SRE_GATEWAY_OPENCODE_TIMEOUT` (default 180s). The API key is taken out of tool subprocess environments.
- Full parity: built-in `bash`, `read`, `write`, `edit`, `grep`, `find` and `ls` tools; a `Skill` tool loading plugin skills; MCP tools (stdio, streamable HTTP and local Nagios MCP) under `mcp__<server>__<tool>`; same strict policy matcher and approval/refusal flow for chat, triage, question, quiet/urgent security and joined-security modes; session env flags; audit-hook PreToolUse/PostToolUse payloads naming `agent: opencode-go` and model `opencode-go/<id>`.
- Added `mcp` as an explicit gateway dependency; bumped `sre-harness` 0.43.0 and `sre-gateway` 0.30.0; updated README, CONTEXT and ADR 0034.

## Decisions (grilled on the ticket)

1. Add a third gateway agent option rather than configuring a provider inside an existing terminal harness.
2. Full parity with Claude Code/Pi: built-in tools, skills, MCP, approvals/policy, sessions, audit and security triage.
3. `SRE_GATEWAY_AGENT=opencode-go`; model accepts provider-prefixed or bare id; credential only from `OPENCODE_API_KEY` with no Pi `auth.json` fallback; default Go Chat Completions base URL with override; audit/status name direct OpenCode Go.
4. Non-streaming Chat Completions with persisted `ses_<uuid>` histories, `x-opencode-session`, descriptive User-Agent, configurable timeout and usage cost surfaced on TurnEnd.

## Process

pickup-ticket: grilling (4 questions), plan posted and approved, implemented on DeepSeek V4.1 Flash rather than the planned Opus because the session was kept on the current model.

Checks:
- Gateway pytest: 520 passed.
- Gateway pylint: 10.00/10, exit 0.
- `ruff check .` and `ruff format --check .`: clean.
- Full plugin pytest: 1428 passed, 13 skipped.
- `check_identifiers.py`: clean.

## Deviations from the plan

None in behaviour. Implementation ran on DeepSeek V4.1 Flash instead of Opus as noted on the ticket. MCP tool routing is covered with a fake MCP client rather than a separate fake server process.

## Rollout (owner)

1. Merge PR #105.
2. Bump `sre_gateway_plugin_version` in ansible to the merged commit and run `sre-gateway.yml` on macro.
3. To use direct API mode, set `SRE_GATEWAY_AGENT=opencode-go`, `SRE_GATEWAY_MODEL=opencode-go/deepseek-v4.1-flash` (or a bare id) and `OPENCODE_API_KEY` in the gateway environment from the vault, then run `sre-gateway --check` and a drill.
4. Claude Code (default) and Pi remain selectable by changing `SRE_GATEWAY_AGENT` and restarting; sessions in progress start fresh on the next use.
