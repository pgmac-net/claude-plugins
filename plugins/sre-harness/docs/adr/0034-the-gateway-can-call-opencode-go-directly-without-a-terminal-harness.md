# The gateway can call OpenCode Go directly without a terminal harness

Claude Code (ADR 0020) and Pi (ADR 0021) both run a terminal coding agent behind the
gateway. The OpenCode Go subscription also exposes its models through an API, so the
gateway can call them itself and keep a third agent option that needs no terminal
harness. The two existing agents remain supported and selectable.

**A third `SRE_GATEWAY_AGENT` value.** `SRE_GATEWAY_AGENT=opencode-go` selects a direct
OpenAI-compatible Chat Completions driver. The default stays `claude-code`; `pi` is
unchanged.

**Configuration.**
- The model comes from `SRE_GATEWAY_MODEL`, accepting either a bare id (`deepseek-v4.1-flash`)
  or the provider-prefixed form already used by Pi (`opencode-go/deepseek-v4.1-flash`).
  Other provider prefixes are refused by `--check`.
- The credential comes only from `OPENCODE_API_KEY`, matching the documented OpenCode
  variable. There is no fallback to Pi's `auth.json`: the direct agent works without a
  Pi install or login.
- The base URL defaults to `https://opencode.ai/inference/go/openai/v1` (the Go plan's
  Chat Completions endpoint) and can be overridden with
  `SRE_GATEWAY_OPENCODE_BASE_URL`; the request timeout defaults to 180 seconds and can
  be set with `SRE_GATEWAY_OPENCODE_TIMEOUT`.
- The gateway reads the API key into a non-printed config field and takes it out of the
  environment passed to tools, so the agent cannot inherit or print it.

**Protocol and sessions.** Requests are non-streaming OpenAI Chat Completions calls.
Each request sends the Console API key as a bearer token, a descriptive
`sre-gateway/<version>` User-Agent, and a stable `ses_<uuid>` session ID in
`x-opencode-session`. Go requires that header. Each session's message history is kept
atomically under the gateway state directory (`opencode-go-sessions/<id>.json`, mode
0600) and resumed by its stored ID after idle stops and restarts; a missing or corrupt
history starts fresh with a warning. `usage.cost` is surfaced on `TurnEnd` where present.
Free-tier models are not available through the Go API, so the direct agent uses Go/paid
models.

**Full parity through the gateway, not the agent.** The direct driver implements the
`AgentDriver` interface and runs its own tool loop:
- built-in `bash`, `read`, `write`, `edit`, `grep`, `find` and `ls` tools, plus a `Skill`
  tool that loads the plugin's `skills/<name>/SKILL.md` instructions;
- MCP tools from the existing MCP configuration and the local Nagios MCP server, under
  the same `mcp__<server>__<tool>` names and policy rules;
- the same strict `tool_policy` matcher and approval/refusal callback for chat, triage,
  question, quiet/urgent security and joined-security sessions;
- the same session environment flags for harness scripts, without `OPENCODE_API_KEY`;
- audit-hook PreToolUse/PostToolUse payloads naming `agent: opencode-go` and the
  `opencode-go/<id>` model, so binding, redaction, hashing and chaining match Pi/Claude.

## Consequences

- A gateway can run incidents, questions and security triage on OpenCode Go without
  installing Pi or another terminal agent, and can select any Go model by changing
  `SRE_GATEWAY_MODEL`.
- The gateway owns the direct tool loop and session history. The strict matcher, policy
  rules, approvals and audit hook stay the single shared implementation.
- Switching between `claude-code`, `pi` and `opencode-go` clears the old session owner's
  stored ID through the existing `session_agent` mechanism, so each agent starts a
  fresh session for conversations created under another agent.
- Claude Code and Pi keep their existing configuration and behavior. Streaming SSE and
  the Responses API are not part of this change; every Go text model works through Chat
  Completions via Console translation.
