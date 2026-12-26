# A mention that is only a command opens no incident

Ticket: pgmac-net/homelabia#726. Versions: sre-harness 0.55.19, gateway 0.39.42.

## The problem

Mentioning the bot in the hub channel with `status`, `help` or `release <id>` started an incident with that word as its description, using an agent session and opening a tracking issue. The gateway answered these only as slash commands.

## What changed

- A responder's mention in the hub is first read as `/incident <text>` is, by the same code. If it is a command, or a mistyped `release`, it is answered and nothing is opened. Otherwise it starts an incident, as before.
- A private reply is now formatted like a slash command's answer. It was plain text, so a status would have shown its `**` marks. If Slack refuses the formatted version, the reply is sent as text.
- `/incident help` and the gateway README describe this.

## Decisions

| Question | Choice |
|---|---|
| Do the command, or point to the slash command? | Do it |
| Who sees the answer? | The asker only. `status share` still posts for everyone |
| `status?` and `help!` | Commands: trailing `?`, `!` and `.` are ignored, in mentions only |
| A command word with a file attached | An incident: there is something to look at |
| `status page is down` | An incident: only the whole message counts as a command |
| `model <id>` | Lists the models as text. A mention cannot open the private menu |
| Someone who is not a responder | Ignored, as before |

## Not covered

- A slash command typed inside a mention, such as `@bot /sre status`, still starts an incident.
- `@bot drill alert …` starts an ordinary drill, not an alert triage.
