# sre-harness 0.55.14: a responder can stop a working agent

- Ticket: pgmac-net/homelabia#721
- Date: 2026-12-25

## Problem

A responder could not interrupt an agent. A message sent while it worked waited for the end of the turn, `/sre release` refuses a working agent, and a pending approval could still be approved after everyone had changed their mind.

## Change

`stop` as a whole message, `/incident stop [<id>]` and `/sre stop [<id>]` end the turn, whichever agent runs it (Claude Code, Pi or the direct OpenCode one). `plugins/sre-harness/gateway/README.md`, "Status, release and help", describes the behaviour.

- **Approvals first.** Requests are withdrawn, and new ones refused, before the first `await`, so nothing slow or broken in the chat, the code host or the agent can delay it. A click is checked again after each of its own waits, so a stop wins until the agent has been told "yes".
- **Then the agent.** Each driver has `interrupt()`: the SDK's interrupt, Pi's `abort`, and for the direct agent, cancelling the step. After 15 seconds the turn is cancelled instead. The agent's process is always stopped afterwards, because Claude Code's interrupt leaves its background commands running.
- **The direct agent's commands** now run in a process group of their own. Stopping one, or its timeout, ends the group: SIGTERM, then SIGKILL after 3 seconds. The gateway's own group is never signalled.
- **Stopped stays stopped.** The conversation keeps a note about the stop, on disk too. While it is there, alerts are held for the agent, not sent to it. Only a responder's message clears it.
- **On record.** A `stop` record in the audit log with the outcome of each open call, `withdrawn` for the approval, and a `decision` entry in the timeline naming the responder.

## Choices

- No stop button: the word and the command work in every state and need no message to hang on.
- Messages between tool calls are not shown to a working agent. "Send it, then `stop`" covers the need, and the three agents would each need their own way to do it.
- One unknown word after `stop` is answered "No conversation has the id", not opened as an incident.

## Deviations from the plan

- A stopped urgent security triage gives up the issues it had not commented on for 7 days. Otherwise the next poll would start it again. The notice in the conversation names the issues and says how to have them looked at sooner.
- For that, `security_triage.py submit` works again in a stopped triage a responder has joined, only for an issue without a comment, and with an approval request each time.
- The SDK driver skips an empty result about a background task. Claude Code sends one first when it resumes after such a stop, and it would have ended the next turn with no answer.
