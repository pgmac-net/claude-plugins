# A responder may move an incident to a second agent, and the gateway never does by itself

ADR 0041 lets a conversation change model within the gateway's agent. When the whole provider is down, refuses the sign-in or has reached the account's limit, every model on it fails and nothing moves (homelabia#668).

**A backup agent, offered.** `SRE_GATEWAY_BACKUP=claude-code/<model>` names a second agent. When a turn fails through the provider's fault, and any fallback models have failed too, the message is kept and the conversation gets an offer: a button for the backup's default model and a menu of its others. A responder's click moves that conversation and sends it the kept message. Any message instead tries the gateway's own agent again. The gateway never moves one by itself: the other agent bills another account and starts without the conversation, and a short outage would otherwise move every open incident. The cost is that an unattended triage waits for a person; the alert itself still reaches people by its own route.

**What counts.** Unreachable, timed out, an answer that is not one, a 5xx, sign-in refused, a usage or rate limit, billing. Limits count here though they never cause model failover: the other agent has its own account. A request the provider rejected would be rejected anywhere, so it is not offered. Nor are questions, closed incidents, and security triage that has not opened an incident, which its own source tries again.

**A move at any time.** `/incident model claude-code/<model>` moves an open conversation without a failure, and `default` moves it back, so the path can be drilled. The agent must be named: a bare model name always means one of the agent in use. A working agent finishes its turn first. The move is kept across restarts until a responder changes it; if the backup is removed or loses its credential, the conversation returns to the gateway's agent with a notice.

**Every move starts cold.** Agents keep history in their own forms, so nothing is carried over, in either direction. The first message to the new agent says that it is taking over, names the incident's record, timeline and audit log to read first, and tells it to check what was already run before repeating a change. This is repeated until a turn works. Policy is the conversation's, not the agent's: a triage-only session stays one, and open approvals do not carry over.

**One gateway, two agents.** The conversation records its agent, and the running driver records which one it is, so a session is always stored as its own agent's even when a move is waiting. Usage, limits and limit warnings are kept by agent.

**The credential.** The backup's token is read only when a backup is set. The gateway takes it out of its environment, so the main agent's commands and MCP servers do not inherit it, and gives it only to the backup agent's sessions. A missing token never stops the gateway: `--check` and `/sre status` say the backup is unavailable, and it is not offered.

**Record.** The incident's `model_change` audit record also names the agents when a move changes them.

**Considered.** Moving automatically, or only for unattended triage: rejected for the reasons above. A "move back" button on recovery: it needs the provider probed, and every move loses the conversation. Any pair of agents: only Claude Code behind OpenCode Go is supported, because it is the pair in use and the image carries no Pi.

**Risks accepted.**
- The container holds both credentials. The main agent's commands do not inherit the token, but the secret files are readable by the user it runs as, as every other secret there is (homelabia#653).
- Claude Code's own shell commands can see its token, as when it is the gateway's agent.
- A message kept for the backup is held in memory: after a gateway restart the button still moves the conversation, but the message must be sent again.
- The backup's token is used rarely, so it can expire unnoticed. It is known to work only when a turn has run on it: drill a move after setting it.
