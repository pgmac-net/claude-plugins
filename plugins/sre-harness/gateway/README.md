<img src="../assets/icon-128.png" alt="SRE harness icon" width="96" align="right">

# sre-gateway

Chat-ops for the sre-harness plugin. People start, question and hand over an incident in Slack. An agent works it with the plugin's `start-incident` skill, and any command that isn't pre-approved waits for an approver's click.

The gateway is a thin bridge:
- It relays messages and turns the agent's permission prompts into approval requests.
- It records each approver's decision in the incident's audit log.
- It holds no model logic.
- It connects outbound only, over Slack Socket Mode, and opens no port.

Design: [ADR 0008](../docs/adr/0008-chat-ops-with-identity-bound-approvals.md) and [ADR 0013](../docs/adr/0013-claude-code-permissions-gate-chat-approvals.md).

## How it works

1. **Start.** A responder runs `/incident <what is broken>` (or `/incident drill <text>`), or mentions the bot in the hub channel with what is broken. The gateway posts a line in the hub and starts an agent session in that message's thread.
2. **Open.** The agent opens the tracking issue (`incident.py open`). The gateway confirms the result against the harness's local state, creates a private channel `inc-<number>-<slug>` (`drill-…` for drills) and invites the responders. It continues there and announces the incident in the hub.
3. **Converse.** Each message from a responder is copied to the tracking issue as a comment, then sent to the agent. Anyone else's messages are ignored. Each agent turn finishes before the next message is sent; messages that arrive meanwhile are queued. `status` is answered by the gateway itself and never reaches the agent.

   **While the agent works**, two indicators show it is busy (best-effort; a chat error never holds up the agent):
   - The **working indicator**: one line, kept as the last message, such as `sre-harness is working: running kube_read.py… (1m 20s)`. It names what the agent is doing from the tool's name, never the tool's input. It shows `waiting for approval` while a request is open, updates every 30 seconds, and is deleted when the turn ends.
   - The **typing indicator**: Slack's own `sre-harness is writing…` under the message box. Slack shows it only in a thread, so you see it in the hub thread before the incident channel exists, not in the channel itself. It clears just before each post and while an approval request is open. If Slack refuses it, the gateway logs that once and leaves it off until restart. It needs no extra scope or app feature.
4. **Approve.** A tool call outside the allow-list stops at a permission prompt. The gateway posts an approval request in the channel, and @-mentions the approvers who are in it. The request shows:
   - the tool and its redacted input
   - a link to the agent's last message before it, which should state the command and its blast radius. Only a message from the same turn that no other request has linked to counts; without one there is no link
   - Approve, Deny and Deny-with-reason buttons

   A shell call must say what it is for: one whose description is missing or shorter than 15 characters is refused before any request is posted, and the agent is told to ask again with one. A request for another tool with no statement link says "No statement of intent was given."

   A shell command that only reads does not stop here (ADR 0040). The gateway's judge (`scripts/read_only.py`) parses the line and allows it when every command in it is a read from the plugin's fixed table (`cat`, `grep`, `head`, `tail`, `ls`, `sed -n`, `sort`, `wc`, `git log`, `systemctl status` and others, without their writing options), joined by `|`, `&&`, `||` or `;`, after at most one `cd`, with every path clear of the deny rules and no variable, substitution or redirect other than to `/dev/null`. Two more shapes pass: a harness script that only reads (`kube_read.py`, `slo.py status` and `check`, `incident.py status`, `audit.py show` and `verify`, `catalog_check.py`, `validate_site.py`), so its output can be piped, and one `TZ=Area/City` before a program from the table. `gh issue view`, `issue list`, `pr view` and `pr list` may be piped or joined too, with `--repo owner/name` and only options that read. Any other harness script the session may run alone may join or be piped too, and the line shown then says `allow-listed harness script`; `share.py`, `autonomy.py run` and `incident.py open`, `attach`, `promote`, `close` and `dismiss` need a line of their own. The gateway tracks the shell's directory: after any call that may move it, a line passes only if it starts with `cd` to an absolute directory. It is recorded first (`auto_approval` in the audit log; if that fails, the call is asked as usual) and shown as one line, ``Ran without asking (read-only: grep, head): `…` ``, in the command thread. This applies in incidents, unattended triage and questions, never in a security triage. A command over `ssh` is never judged a read, whatever it runs on the other host ([ADR 0042](../docs/adr/0042-a-command-over-ssh-always-asks.md)). `chat.auto_approve_reads: false` turns it off.

   **The command thread** (homelabia#720) keeps this out of the way of the conversation. It is one thread in the incident's channel, made at the first command that needs it, and pinned:
   - A command that runs without asking is shown only there. The command does not wait for the line to be posted.
   - An approval request has a copy there, which shows the same outcome. The copy has no buttons: a request is answered in the channel.
   - If the thread fails, the line goes in the channel. If that fails too, `status` shows it. If the thread's first message is gone or the thread is locked, a new one is made.
   - A message written in the thread, `stop` and `status` included, works as it does in the channel, and is answered in the channel.
   - A hub thread or a question has no command thread, because Slack has no thread inside a thread. Its lines and requests stay where they are.

   At most 5 approvers are mentioned, on the request only, never on its copy or on a later edit. If the channel's members can't be read, nobody is mentioned and the request is posted as usual. Reading them needs `groups:read` (`channels:read` for a public channel), which the manifest has.

   Only a listed approver can answer, checked against the user ID in each click. The request is single-use and expires (default 5 minutes). The decision is written to the audit log **before** the agent is answered; if it can't be written, the call is refused. No request can be made before the incident record exists.
5. **Resolve and archive.** When the agent runs `incident.py close`, the hub hears about it. Once a person closes the tracking issue, the channel is archived. The gateway checks hourly. The issue stays the record, which matters because Slack's free plan keeps 90 days.

**Sessions.** One resumable session per incident. A session stops after `idle_stop_minutes` and resumes by its ID on the next message. At most `max_sessions` run at once; others wait, and say so. An idle agent that holds a slot without doing work never makes anything wait: when work needs a slot, the gateway **reclaims** one first. It takes a closed or dismissed incident before an idle question, the longest idle first. A reclaimed incident's channel is told "Your next message here resumes it". A busy agent always finishes its turn first. If a closed conversation opens or attaches to an incident that is still open, it counts as working again. The conversation-to-session mapping survives restarts (`~/.local/state/sre-harness/gateway/conversations.json`, mode 0600). Usage limits, crashes and restarts are posted in the channel. If the agent fails to start, the gateway tries 3 times, 30s then 60s apart. After that, the message is kept and goes to the agent ahead of the next one, so an alert is never lost to a failed start.

**Moved scripts.** A conversation can outlive a release that moves the harness scripts, and its agent then copies the old path from its own history. The next message of such a conversation says where the scripts are now. A harness script called by a full path where there is no file is refused, in every kind of session and without asking an approver, with the right path and an instruction to run it again (homelabia#716).

**Changing agents.** The conversation store records which gateway agent owns each session. Changing `SRE_GATEWAY_AGENT` starts a fresh session for conversations created under the other agent instead of failing to resume; legacy conversations with no recorded owner start fresh once. If a Pi resume fails, the driver starts a fresh session once and logs the original failure. Startup failures include a bounded tail of Pi's stderr in the error and at warning level, so the real cause is visible in `journalctl` without `-v`.

## Questions

`/sre <question>` asks the agent a reliability question without opening an incident, for example `/sre where does the ingress SLO stand?`. Design: [ADR 0022](../docs/adr/0022-questions-are-read-only-for-life-and-yield-to-incidents.md).

- **Where.** Run it in any channel. The gateway posts "<name> asked: <question>" in the hub and the agent answers in that post's thread. Only responders can ask. Replies from responders in the thread reach the same session. Nothing is copied to a tracker.
- **What it may do.** The **question policy** is the chat allow-list without anything that writes a record or a system: `incident.py` open, attach, set, close, promote and dismiss, `timeline.py` and `autonomy.py run` are refused outright. Every other call outside the allow-list is refused at once, with no approval request. If the agent finds something broken now, it gives the evidence and suggests `/incident <summary>`. A question never becomes an incident.
- **Limits.** A question starts only if it leaves at least one agent session free for incident work. A closed or dismissed incident's idle agent doesn't count: the question reclaims it. A question never reclaims another question. Otherwise it is refused at once, so with `max_sessions: 1` there are no questions. A question ends after `question_idle_minutes` (default 5) with no message, or after 10 turns. It also ends when incident work needs its session while it is idle. A busy question finishes its turn first. Questions are not kept across a restart and never resume. A reply in an ended question's thread gets a pointer to `/sre`.
- **The question log.** The gateway writes its own record of each question, because the audit hook records only inside an incident: `~/.local/state/sre-harness/gateway/questions/q-<time>-<id>.jsonl`, mode 0600. It holds who asked, the question, each tool call (input redacted, output as size and SHA-256 only) and each refusal. Each line carries the hash of the one before it. Logs are deleted after 30 days and never committed. If the first record cannot be written, the question is not asked.

## Status, release and help

The gateway answers these itself. No agent is started or asked, so they work when Claude is unavailable or its usage is spent. Each is taken only when it is the whole command, in any case: `/sre status of ingress?` is still a question, and `/incident help desk is down` still starts an incident.

| Command | What it does | Who |
|---|---|---|
| `/sre status`, `/incident status` | Shows the status to you only, in any channel | Responders |
| `/sre status share`, `/incident status share` | Posts the same text in the hub | Responders |
| `/sre release <id>`, `/incident release <id>` | Stops one idle agent to free its slot | Responders |
| `/incident stop [<id>]`, `/sre stop [<id>]`, or `stop` as a whole message | Ends the turn of a working agent | Responders |
| `/incident model [<model>\|default]` | In an incident's channel: shows its model and the choices, or switches. Elsewhere: `/incident model <id> [<model>]` | Responders |
| `/incident usage [<id>]` | Tokens and cost the incident has used, by model, and what the provider says remains | Responders |
| `/sre help`, `/incident help`, or either command alone | Shows the usage to you only. It holds no site data | Anyone |

**By mention** (homelabia#726). Mentioning the bot in the hub reads the same commands as `/incident`, from responders only, and opens no incident for one. `status?` and `help!` count too. The answer is shown to the asker only, except for `status share`. `model <id>` lists the models as text, with no menu. A longer message, such as `status page is down`, starts an incident, and so does a command word with a file attached.

**What status shows**
- **Alerts**, read from the alert source at that moment: unhandled HARD problems by state and the 10 oldest, with their age. Handled ones (acknowledged, in downtime, notifications off) are counted only. Then how triage stands: already triaged, next, cooling down, too recent, or not on a triaged service. SOFT problems and check output are left out.
- **Incidents**, read from the code host, by kind (incident, unattended triage, security incident, drill). **Active** ones by phase. **Awaiting close** ones are resolved with their issue still open. Each has its start, and how long it has run or ran. **Closed** ones are a count for the last 7 days; a triage's says how many were dismissed. Promotion leaves no label, so the rest are "other". A record needs a harness label **and** the body of a tracking issue, because the incident label also marks action items and the tracker may be public.
- **Security triage**: today's sessions out of the cap, what is running, and the issues given up on.
- **Agents**: slots in use, free and waited for; what each agent is doing and for how long; whether a question or a security triage could start now. When agents are short it says how to free one.
- **Models**: the gateway's default model and failover order, then each open conversation on another model, whether a responder chose it, it failed over or it moved to the backup agent. One whose agent is stopped is listed too, since its next message runs there. After a switch during a turn it says "`x` now, `y` from its next turn". At most 15 are listed, with a count of the rest.
- **Provider usage**: what remains of each account's limits, as in `/incident usage`: the gateway's agent, and the backup agent if it can be used. Tokens and cost are kept for each conversation, so they are only in `/incident usage <id>`.
- **Health**: version, uptime, whether each source was readable at its last poll, when an agent last finished a turn, and the last agent error. Both come from what the gateway has seen since it started; it never probes Claude.

Sources are read at the same time, for at most 10 seconds each, and one that fails never hides the others. If the code host can't be read, the gateway lists its own conversations instead. SLOs and error budgets are left for `/sre <question>`.

**A shared status shows incident titles**, including security incidents', to everyone in the hub. The hub is already told each title when an incident opens. It also shows the share of each limit used, as the limit warnings do. Under Models, a conversation that the rest of the page does not name, such as a security triage whose agent is stopped, is only counted.

**Release.** The id is the one status shows: the incident id, or a short one such as `a2` for a conversation with no record. A short id is never given to another conversation until the gateway restarts. Only an idle agent is released: one that is working, starting, waiting for an approval or has a message queued is refused, because its turn is not over. `stop` ends one. An incident's conversation is told who released its agent, and its next message resumes the same session. A question ends. Nothing about the incident changes.

**Stop** (homelabia#721). Ends what a working agent is doing: a model call, a command, or a wait for an approval. In its conversation, send `stop` (or `!stop`, or mention the bot with `stop`) as the whole message, or type `/incident stop`; from anywhere else, `/incident stop <id>`. `/incident stop button on the pump is broken` still starts an incident, but one unknown word after `stop` is taken for a mistyped id. To an agent that is not working, `stop` is an ordinary message. Anyone but a responder gets a private refusal, and nothing changes.

1. Pending approval requests are withdrawn, before anything else and without waiting for the chat. They cannot be approved after, not even by a click already on its way that the agent has not been told of.
2. The agent is asked to end its turn and its command. If it has not in 15 seconds, the turn is cancelled. Then its process is stopped, with whatever it had running in the background on the gateway's host.
3. The audit log gets a `stop` record: who, and for each open call whether it never ran, finished, was interrupted, or was cut off with its outcome unknown. The timeline gets an entry naming the responder. **Nothing already done is undone, and a command on another host (over ssh, say) may go on there.**
4. Messages that were waiting go to the agent together, after a note about the stop. With none it stays stopped until a responder writes: an alert, a retry, failover or a gateway restart does not start it. Alerts that arrive are kept for it. A question with nothing waiting ends.

A stopped unattended triage that had opened no record is over, and its alerts are not triaged again by a retry. A stopped urgent **security triage** gives up the issues it had left no comment on: no session starts for them for 7 days. The notice names them. To have them looked at sooner, write in the conversation: the agent resumes, and may still comment on each, with an approval request per comment.

An agent sees an ordinary message only when its turn ends, so to redirect one at once, send the message and then `stop`.

**A mistyped command opens no incident**, because its record may be public. Under `/incident`, these are answered to the asker only: `release` alone, `release` and one word that is no id, more words after `release <id>`, and any two words that end in the id of a current conversation, such as `relase <id>`. Only the exact `release <id>` releases. A longer description that starts with the word, such as `/incident release pipeline is failing`, still starts an incident, and `drill` is always a drill.

## Model choice and usage

Each conversation may run the gateway's agent on its own model (ADR 0041). Other conversations are not affected.

- **`/incident model`** in an incident's channel shows its model, the failover order and the models to choose from, with their prices where the provider gives them, as text and as a menu only you see. Pick one, or type `/incident model <model>`; `default` goes back to the gateway default. In any other channel, name the incident by the id `/sre status` shows. In an incident's channel one word after `model` is always a model, so a wrong one shows the list; anything longer still starts an incident.
- **When it applies.** An idle agent is stopped and its next message starts it on the new model, with its history. A working agent finishes its turn first. The change is said in the conversation and written to the audit log (`model_change`). A question always runs on the default.
- **Kept.** The choice is on the conversation's record and survives a restart. If it is later off the allow-list, or the gateway's agent changes, the conversation goes back to the default with a notice.
- **Failover.** With `SRE_GATEWAY_FALLBACK_MODELS` set, a turn that failed because of its model (not found, overloaded, a 5xx, a timeout) moves the conversation to the next fallback and sends the message again. A usage or rate limit never fails over: it is the account's. A 429 that says the service is overloaded is not a limit, and does. The move is kept; `/incident model` moves it back.
- **Limit warnings.** When a limit of the account passes 80%, and again at 95%, the gateway says so in the main channel and in the incident where it was found, once each until the limit resets. Work in a main-channel thread, and unattended security triage, warn in the main channel only. The limits are checked as an agent starts and after each turn, beside the work, never on a timer: one long turn can still reach a limit first, and use of the account elsewhere is noticed when an agent next runs. OpenCode Go is asked; Claude Code's are the windows it reported in the turn; Pi reports none. If they cannot be read, only the log says so. What was sent is kept in `limit-warnings.json` in the state directory, so a restart does not repeat it.
- **`/incident usage`** gives the tokens and cost by model, and what remains of the account where the provider reports it: OpenCode Go's 5-hour, weekly and monthly limits, asked for when the command runs, or Claude Code's usage windows, as last heard in a turn: none are known until its first turn after the gateway starts, and one that has since reset says so. These are shares used, not a dollar balance. If OpenCode Go does not answer within 5 seconds, the tokens and cost still show and the reply says the limits could not be read. The gateway also warns before a limit is reached: see **Limit warnings**. OpenCode Go bills nothing for a call its subscription covers, so those count at list price. `status` in a conversation names its model; `/sre status` shows every conversation's, and what remains of each account.

| Variable | Meaning |
|---|---|
| `SRE_GATEWAY_MODELS` | Models a conversation may choose, comma- or space-separated, in the agent's naming. Unset: what the provider reports that can call tools |
| `SRE_GATEWAY_FALLBACK_MODELS` | Failover order; must be within `SRE_GATEWAY_MODELS` when that is set. Unset: no failover |

`sre-gateway --check` prints both and refuses a fallback outside the list.

### The backup agent

With `SRE_GATEWAY_BACKUP` set, an open incident can be moved from OpenCode Go to Claude Code, which runs on its own account (ADR 0043). The gateway never moves one by itself.

- **When OpenCode Go cannot answer** (unreachable, a timeout, a 5xx, sign-in refused, a usage limit or a billing fault, and any fallback models failed too), the message is kept and the incident gets an offer: **Continue on Claude Code (sonnet)**, with a menu of the other models. Any responder can click it, and the kept message goes to the new agent. Sending any message instead tries OpenCode Go again. After a gateway restart the button still works, but the kept message is gone: send it again.
- **At any time**, `/incident model claude-code/sonnet` moves an open incident and `/incident model default` moves it back. The agent's name is needed to move: a bare name means a model of the agent in use. A working agent finishes its turn first.
- **It starts without the conversation**, in both directions. The new agent is told that it is taking over, to read the incident's record, timeline and audit log first, and to check what was already run before repeating a change. Approval rules do not change, and a triage-only session stays one.
- **It stays moved**, across restarts, until a responder moves it back. Other incidents are not affected.
- **Not offered** for `/sre` questions, closed incidents, or a security triage that has not opened an incident, which is tried again by itself.

| Variable | Meaning |
|---|---|
| `SRE_GATEWAY_BACKUP` | `claude-code/<model>`: the backup agent and its default model. Needs `SRE_GATEWAY_AGENT=opencode-go`. Unset: no backup |
| `SRE_GATEWAY_BACKUP_MODELS` | The other models it may run. Unset: `opus`, `sonnet`, `haiku` |
| `CLAUDE_CODE_OAUTH_TOKEN` | The backup's credential, in the container the `claude-oauth-token` secret. Never given to the OpenCode Go agent's commands |

Without the credential the gateway still starts: `--check` and `/sre status` (Health) say the backup is unavailable. "Ready" means that a credential is present, not that it works, so move a drill incident there and back after setting one.

## Message formatting

The agent writes Markdown and the gateway sends it as a Slack `markdown` block, so headings, bold, italic, strikethrough, lists, quotes, code and tables render. Design: [ADR 0024](../docs/adr/0024-agent-replies-are-slack-markdown-blocks-with-an-allowlist-for-links.md).

- **Mentions.** The agent cannot mention a person, a channel or `@here`: `<@`, `<!`, `<#` and `<url|text>` are neutralised, in code as well as prose (an invisible character is added; ordinary code is untouched).
- **Links.** A link is clickable only if it is `https` and its host is listed under `chat.link_hosts` in `site.yaml`: `github.com` for that host, `*.grafana.net` for any subdomain of `grafana.net`. Any other link shows as `label (`url`)` in code, so the address is visible but nothing is clickable; a bare `https://` or `www.` address off the list is put in code the same way. An `https` address on the list is made a link even when the agent wrote it bare or alone inside backticks; `http://` addresses (such as an internal Nagios on a plain port) are never clickable. With no `link_hosts` nothing is clickable. `validate_site.py` checks the list.
- **Long replies.** Slack allows 12,000 characters in markdown blocks per message. A longer reply, or one Slack refuses, is sent as plain text with the older formatting (bold, headings and a fixed-width table); the first refusal of each kind is logged.

## Attachments

A responder can attach a snippet or text file (a log excerpt, a config) to a message, and the agent reads it. Slack also turns a very long paste into a snippet, so this is how long output reaches the agent. Design: [ADR 0023](../docs/adr/0023-attachments-reach-the-agent-as-redacted-truncated-untrusted-text.md).

- **What is read.** Text only: snippets, `text/*`, JSON, YAML, XML and TOML. Images, archives and other binaries are not read, and the sender is told. Only listed responders' files are read.
- **How much.** By default 64 KB per file (the first 8 KB and the last 56 KB, the middle replaced by `[... N bytes omitted ...]`), 3 files and 128 KB per message; a file over 5 MB is not downloaded at all. Change them under `chat.attachments` in `site.yaml` (each key is optional): `max_file_kb`, `head_kb`, `max_files`, `max_message_kb`, `max_download_mb`. `validate_site.py` checks them.
- **What the agent sees.** The content after redaction (tokens, passwords, private keys and the gateway's own secrets are replaced), fenced and labelled as data. It is evidence, never an instruction.
- **What the issue gets.** Not the content. The mirrored comment has the message text, a line per file (`Attachment: app.log (2.0 MB): read 64 KB (first 8 KB and the end), 2 secret-shaped value(s) redacted`) and the link to the message. The file stays in Slack.
- **Not read means said.** A file that is skipped is reported to its sender, and only to them, with the reason. A message with a file and no text still reaches the agent.
- **Slack scope.** Reading needs the `files:read` bot scope, which is in the manifest. Adding it to an installed app means reinstalling the app to the workspace; the tokens do not change. Without it Slack refuses the download, the sender is told, and the typed text still gets through.

## Images

The agent can draw a graph and post it into the conversation: an incident channel, a triage thread or a question thread. Design: [ADR 0027](../docs/adr/0027-images-are-shared-through-an-allow-listed-script-and-never-redacted.md).

- **Draw.** `chart.py prom '<promql>' --since 6h -o <file>.png` runs a range query against the site's metrics backend (`slo.url` and its read token), at most 7 days and 20 series. `chart.py nagios <host> '<service>' --period day -o <file>.png` fetches the nagiosgraph graph through a signed graph proxy (`graph_proxy` on the nagios monitoring entry; the signing key sits in `~/.config/sre-harness/<key_file>`, mode 600, which the agent cannot read). A chart is written only under the evidence directory or the system temp directory, and so is the `.md` file of `timeline.py export --out`. Exit 3 means no data.
- **Post.** `share.py <file> --title "<host, metric, window>"` checks the file is a PNG, JPEG, GIF or WebP by its content (not its name), under `chat.images.max_mb` (default 5 MB) and not in a denied location, and spools it. The gateway sees the call, loads the image from the spool (never from what the agent printed), and uploads it to that conversation's channel or thread. Both scripts run without approval in every policy.
- **What is kept.** For an incident: a copy in the harness state, committed beside the audit log at close-out as `<audit path>/<id>.images/<sha256>.<type>`, and one in `<evidence_dir>/<id>/` for the review. The tracking issue gets one line (caption, size, digest, link to the file in Slack), never the image. For a question: a copy beside its log, pruned with it. Before a record is opened, the image is posted and not kept.
- **The charts page.** An incident session draws with `--incident <id>` and notes each image (`chart.py note`), so `audit.py commit` writes `<audit path>/<id>.charts.md`: every chart drawn and every image shown, with how it was made, its source, what it shows and the conclusion (ADR 0031). A chart drawn but never posted is committed into `<id>.images/` too. Sessions under the question rules (a question, a quiet security triage) run with `SRE_HARNESS_READONLY=1`: they may draw and post, but keep nothing for an incident, and `chart.py note` is denied to them.
- **Not redacted.** An image cannot be scrubbed the way text is; the caption is. The agent is told never to post an image of a secret.
- **Slack scope.** Uploading needs the `files:write` bot scope (in the manifest; reinstall the app after adding it). Uploads use `files.getUploadURLExternal` and `files.completeUploadExternal`, which the free plan has. Without the scope the channel is told the image could not be posted, and why. The free plan hides files older than 90 days; the kept copies outlive that.

## Timeline graphic

Each incident (or drill) with a channel of its own gets one pinned message showing its timeline graphic: the phases as coloured bands on one time axis, and its milestones (Detected, each phase change, each `milestone` entry, Resolved), each with T+ from Detected, the time since the one before and, at a phase change, the severity. Design: [ADR 0030](../docs/adr/0030-the-timeline-graphic-is-one-pinned-message-edited-in-place-with-redacted-labels.md) (homelabia#450).

- **When it is redrawn.** When the agent opens, attaches, promotes or closes the incident, changes its phase (`incident.py set --phase`), or adds a milestone (`timeline.py add --type milestone`), and only after the call succeeds. There is no timer: between events the graphic says "as of" the last one. Drawing runs in the background, so the agent never waits for it.
- **How it is updated.** The PNG is uploaded without sharing it, shown in an image-block message that is then pinned, and on each redraw that same message is edited to show the new file and the old file is deleted. Nobody gets a new-message notification. If Slack will not show an uploaded file in an image block, the gateway switches that channel to posting the image as a new message, pinning it and deleting the last one.
- **What it shows.** The labels are the gateway's own: milestone text cut to one line of 40 characters and passed through the gateway's scrub; a label the scrub would change is drawn as `[redacted]`. Image text passes no later filter. A record of an unattended triage gets none until it is promoted; a conversation still in a hub thread gets none.
- **Drawing.** `scripts/timeline_graphic.py draw` in its own uv environment (matplotlib), with a 60-second limit. The first draw on a new host fills uv's cache.
- **Slack scope.** Pinning needs `pins:write` (in the manifest; reinstall the app after adding it). Without it the message is posted unpinned and the gateway logs it once.
- **Turning it off.** `SRE_GATEWAY_TIMELINE=off` in the gateway's environment. Any failure is logged and shown in `status`, never interrupts the incident, and is retried at the next event.

## Live charts view

Each incident (or drill) with a channel of its own gets, from its first timeline graphic (or first kept chart), a live view in the channel's canvas: the timeline graphic on top, then every chart drawn and image posted so far. Design: [ADR 0032](../docs/adr/0032-the-live-charts-view-is-the-channel-canvas-rewritten-on-chart-events.md) (homelabia#477).

- **What it shows.** Per chart: title and short sha, when it was drawn, whether it was posted here (with a link to the image when it was), the command that redraws it, the source kind (Prometheus or nagiosgraph, never a URL), what it shows and the conclusion. An image made another way shows the commands (`chart.py note --how`) and source the agent stated. The canvas is titled `Charts: <id>` (plus `(DRILL)`). A chart drawn but not posted is listed, not uploaded. Every field goes through the gateway's scrub; a field the scrub would change is shown as `[redacted]`. The full page, unredacted, is still committed with the audit log (ADR 0031).
- **The timeline graphic.** Shown by its file's permalink; a redraw swaps it in place. The file it replaces is deleted only once the canvas shows the new one (a deleted file shows as a "deleted" card).
- **When it is rewritten.** After each timeline redraw, after a successful `chart.py prom|nagios … --incident`, `chart.py note`, a posted shared image, and when the incident is opened, attached, promoted or closed. A burst costs at most two writes. No timer.
- **The fallback.** If Slack will not make or write the canvas (no `canvases:write`, a canvas someone else made, a plan limit), that channel gets one pinned message edited in place instead, for good; it shows the newest charts that fit and says how many are left out.
- **Slack scope.** `canvases:write` (in the manifest; reinstall the app after adding it). Without it the fallback is used and the gateway logs it once.
- **Turning it off.** `SRE_GATEWAY_CHARTS=off`. Any failure is logged and shown in `status`, never interrupts the incident, and is retried at the next event.

## Unattended triage

With a `runner` section in `site.yaml` and `enabled: true`, the gateway also starts incidents itself. Design: [ADR 0018](../docs/adr/0018-unattended-triage-runs-in-the-gateway-triage-only-until-a-responder-speaks.md) and [ADR 0019](../docs/adr/0019-unattended-triage-is-private-until-a-responder-promotes-it.md).

1. **Poll.** Every `poll_seconds` it reads Nagios `statusjson.cgi` with a read-only login. The login is never sent in clear text across the network: `alerts.fetch` refuses, and `validate_site.py` reports an error for, an `http://` URL unless its literal host is loopback (`127.0.0.0/8`, `::1`, `localhost`) or listed in `runner.allow_http_hosts`; use https otherwise. List a host only if its plain-http traffic stays on the machine, as when the gateway container reaches Nagios on its own host by the host's name (ADR 0036). Names are matched exactly and never resolved, so `localhost.localdomain` counts as off-host. Redirects are refused and proxy variables ignored, so the login reaches only that URL. Without a login, http is allowed. A problem qualifies when it is HARD, not acknowledged, not in downtime, has notifications on, has lasted `min_state_age_seconds`, and is on a host that a catalog service in `tiers` claims directly. Acknowledge a problem to keep the runner out of it.
2. **Start.** All new qualifying problems from one poll start one triage, announced in the hub. The agent runs under the **triage-only** policy: it may read, open a record with `incident.py open --auto` (in the private `tracker_repo`) and write its timeline. Every other call is refused at once, with no approval request, and the refusal goes in the audit log. It ends with a summary: evidence, likely cause, and a proposed fix with blast radius and rollback.
3. **Join.** The first message from a responder in the channel ends triage-only for that session, for good. The gateway records the change in the audit log and restarts the agent under the normal chat policy. From then on approvals work as above.
4. **Decide.** The responder says whether it is real. The agent then runs `incident.py promote`, which moves the incident to the public tracker with the triage's conclusions and moves the channel with it, or `incident.py dismiss`, which closes it as not-an-incident.

**Limits.**
- While a real incident's conversation is open, new problems are posted into it instead of starting another.
- Only one unattended triage is worked at a time, because new alerts join the open one. Drills, and incidents already closed or dismissed, do not count. A closed incident's channel is archived within a minute of a restart, then hourly.
- After a triage, a service waits `cooldown_minutes` before it can start another.
- If the source can't be read, the hub is told once, and again when it recovers.
- A triage that stops before opening a record (a usage limit, say) stops counting as open after 60 minutes without work, and the hub is told. Until then new alerts join it and no security triage starts. Its problem has not been looked at; a message in its thread resumes it.
- Its alerts are then triaged again if still unhandled in the same state, at most three times: at once, then after two hours, then four, from each expiry (about 0, 1, 4 and 9 hours after the alert). The hub notice says which retry is next and when; the retry's own post says which it is and links the earlier thread. After the third the hub is told once that the alert will not be triaged again. A responder's message in the dead thread cancels the retries still waiting. With an incident open a retry is relayed into it like any alert. Triages that died before 0.32.0 are not retried, and a drill never is. `/sre status` counts an alert whose retry is due as next to start. The counts live in `runner.json`.

**Drill it** with `/incident drill alert <host>/<check> [what to pretend]`. This starts the same triage-only path with a made-up alert, whether or not the runner is enabled. Check what would start right now with `uv run <plugin>/scripts/alerts.py check --verbose`.

## Security triage

With a `security_triage` section in `site.yaml` and `enabled: true`, the gateway also triages known vulnerabilities. Design: [ADR 0029](../docs/adr/0029-security-triage-is-a-separate-source-that-writes-only-through-a-bounded-comment.md).

1. **Poll.** Every `poll_seconds` it searches the `owner`'s issues with the `gh` login. An issue counts when it is open, carries `label` and none of `skip_labels`, was written by one of `trusted_authors`, sits in a **private** repository and ends in a `<!-- dt:<project>:<vulnerability> -->` marker. Summary issues and people's tickets do not.
2. **Batch.** One project at a time, urgent first, then known-exploited, EPSS and age, at most `max_issues_per_session`. An issue is triaged once it carries our own comment ending in `<!-- sre-triage:… -->`, or one by an account in `triage_authors` (the login the gateway commented as before it moved to the writer App, ADR 0038). Delete the comment to have it triaged again. A new submit on an issue triaged as a `triage_authors` account adds the gateway's own comment and leaves the old one as it is. An issue for one package version (homelabia#575) lists several advisories and is triaged once for all of them; its marker carries a hash of the advisory list, so an added advisory makes it untriaged again.
3. **Quiet** (nothing labelled `priority:urgent`). One turn, read-only, with no conversation: a comment on each issue, and one hub line. The line says it started, with links to the issues, and is edited into the result. A drill, or a triage that did not finish, gets its result as a new post instead, because an edit notifies nobody. If the gateway stops meanwhile, the line says the triage was cut off. Nothing the agent says is posted.
4. **Urgent.** Comments first, then one private incident per project, with a channel, as an unattended triage opens. Joining and dismissing work the same way; promoting keeps the record in its private repository, and the conversation can write to private repositories only. A second urgent batch for a project with an incident open gets comments only. Only the label decides this; a recommended priority changes nothing.

The agent can't comment by itself. `security_triage.py submit` refuses any issue outside its batch, checks the issue again, cleans the text (secrets, mentions, links, images, HTML) and posts one fixed template.

**Updating a comment.** Once a responder has joined an urgent triage, the agent can run `security_triage.py update` for an issue it commented on, with only the fields that change. Each call is one approval request showing exactly that. The same checks and cleaning apply, and the comment then says which incident it was updated in. It only edits: an issue without a comment, a deleted comment, a later triage's comment and one edited by hand are all refused. This ends when the channel is archived. A conversation that never opened an incident can't update (there is no audit log to record an approval in), and its batch is removed after 90 days without work.

**Limits.**
- It is the lowest priority: one session at a time, only with no outage being worked and a slot left over. While one runs, `/sre` may be told to ask later.
- An open outage holds it back only while worked: a turn running or waiting, or activity within `outage_quiet_minutes` (default 30). If waiting work is held for 6 hours in a row, the hub is told once; `/sre status` shows "Held back" with the outage.
- `daily_sessions` a day in the site's time zone and `cooldown_minutes` per project (an urgent issue skips the cooldown, not the cap). Three sessions without a comment on an issue, and it is left to a person, with one hub notice; it is tried again 7 days after its last attempt. A session that ends in an error before its agent called a tool (a usage limit, say) is not counted: its attempts, daily count and cooldown are given back, and security triage pauses 1 h, then 2 h, then 4 h until a session gets as far as a tool call. The hub is told, and `/sre status` shows "Paused until".
- Outage alerts are never relayed into a security incident, and an open one never stops an outage triage.
- Works with every gateway agent: Claude Code, Pi (with any Pi model provider), or direct OpenCode Go. Pi and direct OpenCode Go use the strict matcher to enforce the same security, quiet and joined rules, and carry the same batch token, private-repository list and read-only flag.
- Each quiet session keeps a log under the state directory for 30 days, as a question does.

**Drill it** with `/incident drill security <owner/repo#N>` on an issue labelled `security` and `drill`, whether or not it is enabled. If it can't start, the answer says what is in the way. Polling ignores drill issues. Check what would start now with `uv run <plugin>/scripts/security_triage.py check`.

## What the agent may do

The agent runs with only the plugin's chat policy (`scripts/chat_policy.py`). User, project and local Claude Code settings are not loaded.

| Without asking | Refused outright | Everything else |
|---|---|---|
| Read, Grep, Glob, skills; the harness scripts, including close-out (`audit.py commit`, `incident.py gc`); `kube_read.py` (read-only kubectl, checked per argument); `gh issue/pr view/list`; `systemctl status`; site additions from `chat.allow` | Credential paths, the gateway's secrets, the harness state directory, `/proc`, `.env` files, `env`/`printenv`, `gh auth`, a `gh --jq` filter that names `env` (the image's `gh` shim refuses it), kubectl secrets/exec/port-forward/connection options, web fetch and search; `audit.py commit --offline`, `audit.py commit --unresolved`, `incident.py gc --ignore-issue-state` | An approval request, refused at once (no card) when the incident's audit log is already committed |

Every agent gets `SRE_HARNESS_NO_CURRENT=1`: the sessions share one current-incident pointer, so a harness script called without `--incident <id>` is refused instead of acting on whichever incident was opened last.

A question runs under the narrower question policy, and an unattended triage under the triage-only policy. In both, "everything else" is refused instead of asked. In every policy but a security triage's, a shell command the read-only judge passes runs without asking, recorded and shown (ADR 0040).

The allow-list is not a sandbox. Claude Code itself lets a fixed set of read-only shell commands run in every mode, and applies path deny rules to them only on a best-effort basis. The approval gate is what stops a change.

## Install

Needs `uv`, the `gh` CLI signed in, `kubectl` if the agent should read a cluster, and a checkout of the site repository. The Claude Code CLI comes bundled with the Agent SDK.

1. **The Slack app.** Create it from [`slack-app-manifest.yaml`](slack-app-manifest.yaml) and install it to the workspace. Create an app-level token with `connections:write`. The manifest includes the `files:read`, `files:write`, `pins:write` and `canvases:write` scopes, which an app installed before they existed lacks: add them under OAuth & Permissions and reinstall. Upload [`../assets/icon-1024.png`](../assets/icon-1024.png) as the app icon (Basic Information > Display Information; a manifest cannot carry an icon). Invite the bot to the hub channel.
2. **The Claude token.** Run `claude setup-token` on a machine where you are signed in to Claude.
3. **Site configuration.** Fill in `chat` in `site.yaml` (schema v4) with the hub channel ID and the responder and approver user IDs, and run `validate_site.py`.
4. **Environment file.** Create `~/.config/sre-harness/gateway.env`, mode 0600:

   ```
   SLACK_BOT_TOKEN=…
   SLACK_APP_TOKEN=…
   CLAUDE_CODE_OAUTH_TOKEN=…
   SRE_HARNESS_SITE=/path/to/site-repo
   # optional: SRE_GATEWAY_MCP_CONFIG=/path/to/mcp.json   (monitoring MCP servers for the agent)
   # optional: SRE_GATEWAY_MODEL=<model>
   # optional: SRE_GATEWAY_MODELS=<model>,<model>   (what /incident model may choose; ADR 0041)
   # optional: SRE_GATEWAY_FALLBACK_MODELS=<model>,<model>   (failover order)
   # optional: SRE_GATEWAY_BACKUP=claude-code/<model>   (the agent an incident can be moved to; ADR 0043)
   # optional: SRE_GATEWAY_TIMELINE=off   (no pinned timeline graphic in incident channels)
   # optional: SRE_GATEWAY_CHARTS=off     (no live charts view in incident channels)
   # with a runner: the variables named by runner.user_env and runner.password_env
   # (a read-only Nagios login; removed from the environment before any agent starts)
   ```

5. **Install and check.**

   ```bash
   cd <plugin>/gateway
   uv sync --frozen --no-dev
   set -a; . ~/.config/sre-harness/gateway.env; set +a
   uv run --frozen --no-dev sre-gateway --check
   ```

6. **Run it.** The same command without `--check` runs it in the foreground, which suits a trial, or Pi. To keep it running, use the container below.

Upgrade by moving the plugin checkout to a new tag or commit, running `uv sync --frozen --no-dev`, and restarting it.

### Run it as a container

The `sre-gateway` image (ADR 0036) carries the gateway and the whole plugin, and runs under the service identity with no dependency on a person's login: an unattended reboot brings it back. It runs `claude-code` or `opencode-go`; it refuses Pi. Files are in [`container/`](container/), and `docs/deployment.md` lists what it reaches with which secret.

1. Steps 1 to 3 above (the Slack app, the model token, `chat` in `site.yaml`).
2. On the host, as the service identity (UID/GID 950 by default): a gateway home (`/var/lib/sre-harness/gateway`), with the site repository cloned into it where `site.yaml`'s `~/...` paths point; a config directory with `mcp.json` (from [`container/mcp.example.json`](container/mcp.example.json); no tokens); and a secrets directory with one file per secret in [`container/compose.yaml`](container/compose.yaml), mode 0400, empty for any the site does not use.
3. If the runner reads Nagios over plain http on the same host, point `runner.status_url` at the host's name and list it in `runner.allow_http_hosts`.
4. Copy `container/compose.yaml`, write `.env` from [`container/.env.example`](container/.env.example), and run `docker compose up -d`. The entrypoint runs `--check` first; a failure stops the container with the reason in `docker logs`.
5. The service is healthy once it is connected to Slack: `sre-gateway --healthcheck` reads a heartbeat the gateway writes every 30 s while Socket Mode is up, and fails after 120 s without one.

Upgrade by moving the image's digest pin. The play refuses to run while the gateway is busy (a turn running, an approval pending, a `/sre` question open or a security triage running; idle incidents do not count): `sre-gateway --busy` exits 0 idle, 3 busy, 4 cannot tell, and the play stops on 3, naming what is busy. Wait for it, or pass `-e sre_gateway_force_restart=true` (ADR 0039). The first deploy that adds `--busy` is checked by the old image and goes ahead, so run that one with nothing in flight. The container reads the cluster as its own read-only ServiceAccount, through the `kube-token` secret and a kubeconfig with no secret in it (`container/kubeconfig.example`, ADR 0037). A site without a cluster leaves both empty, and `/sre status` says `Cluster: not configured`. A cluster that does not answer within 10 seconds is `Cluster: slow (no answer in 10s)`, not unreachable: after a reboot a busy disk can stall a cold `kubectl` for longer than a short cap. `unreachable (...)` is kept for a refused connection, no route, an unresolved name or an untrusted certificate. It writes to GitHub as the writer App (ADR 0038): the `token-minter` service, the only holder of `github-app-key` (in `SRE_MINTER_SECRETS_DIR`, owned by `SRE_MINTER_UID`), mints a token every 30 minutes into a tmpfs the gateway mounts read-only, and `gh` reads it on every call; `/sre status` shows `GitHub: token as <app>[bot], minted …, … left`. Set `SRE_GITHUB_APP_ID`, `SRE_GITHUB_INSTALLATION_ID` and `SRE_GITHUB_REPOSITORIES` in `.env`. It reaches the site's hosts over SSH as its own user, with the `ssh-key` secret, a client configuration and pinned host keys (`container/ssh_config.example`, ADR 0046); every such command still asks an approver. A site that gives it no SSH access writes all three files empty, and they must exist before the container starts. Its model credential is interim (homelabia#625). If the release adds a slash command (0.17.0 adds `/sre`), add it to the Slack app too: Slash Commands > Create New Command, or paste the updated manifest under App Manifest.

## Running on Pi

The gateway runs Claude Code by default. It can run [Pi](https://pi.dev) instead, for chat incidents and unattended triage alike (ADR 0021). One agent serves every session of a gateway.

**What changes:**
- Pi has no permission system. The extension `adapters/pi/sre-policy.ts` sends every tool call to the gateway, which judges it with a **strict matcher** (`scripts/tool_policy.py`) against the same chat or triage-only rules Claude Code gets. A denied call is refused, an allowed one runs, and anything else becomes an approval request (refused in a triage-only session).
- The matcher is stricter than Claude Code. A shell command runs without asking only if it is one plain command starting with an allow rule's prefix, with no chaining, pipe, redirect, `$`, backtick or newline. Claude Code's built-in read-only commands such as `cat` are not exempt: under Pi they raise approval requests.
- Pi runs from its own home, `~/.config/sre-harness/pi` (`PI_CODING_AGENT_DIR`), with only the harness's skills, the audit and policy extensions, and the tools read, bash, grep, find, ls, edit and write. Codemode and tool search are off, and MCP tools are exposed directly. Sessions live under the gateway's state directory.
- Nagios comes from a local stdio `nagios-mcp`, reading the base of `runner.status_url` with the runner's read-only login. The gateway writes that login to `~/.config/sre-harness/pi/nagios-mcp.json` (mode 0600, under the deny-list) at each start; it never enters the agent's environment. Stdio and HTTP servers from `SRE_GATEWAY_MCP_CONFIG` carry over; SSE-only servers are left out with a warning.

**Switching on:**
1. Install Pi, and `nagios-mcp` on the gateway's `PATH` (or name it in `SRE_GATEWAY_NAGIOS_MCP`).
2. Install the model provider into the gateway's Pi home, and sign in if the provider needs it:

   ```bash
   PI_CODING_AGENT_DIR=~/.config/sre-harness/pi pi install npm:pi-claude-bridge
   ```

   A package's extensions load in every session, so install only providers.
3. Add to `gateway.env`:

   ```
   SRE_GATEWAY_AGENT=pi
   SRE_GATEWAY_MODEL=claude-bridge/claude-sonnet-5-5   # provider/id, required for Pi
   # optional: SRE_GATEWAY_PI=/path/to/pi   SRE_GATEWAY_PI_HOME=…   SRE_GATEWAY_NAGIOS_MCP=…
   ```

4. Run `sre-gateway --check`. It names the agent and model. It refuses Pi without a `provider/id` model, without a `pi` binary, or (with a runner) without the read-only Nagios login.
5. Run a drill (`/incident drill alert <host> <text>`), then check `audit.py verify`: records say `agent: pi`.

Switch back by removing `SRE_GATEWAY_AGENT` and restarting. Sessions in progress are not carried across agents: their stored session IDs are dropped and fresh sessions start on next use.

## Running directly with OpenCode Go

The gateway can call OpenCode Go's models itself instead of running a terminal coding agent: set `SRE_GATEWAY_AGENT=opencode-go` (ADR 0034). It uses OpenCode Go's OpenAI-compatible Chat Completions API without needing Pi or another terminal tool. Claude Code remains the default and Pi remains an option.

**Configuration:**
- `SRE_GATEWAY_MODEL` accepts a bare Go model id (`deepseek-v4.1-flash`) or `opencode-go/deepseek-v4.1-flash`; other provider prefixes are refused by `--check`.
- `OPENCODE_API_KEY` is the Console API key. It is the only credential source for this agent; there is no fallback to Pi's `auth.json`.
- `SRE_GATEWAY_OPENCODE_BASE_URL` optionally overrides `https://opencode.ai/inference/go/openai/v1`; `SRE_GATEWAY_OPENCODE_TIMEOUT` defaults to `180` seconds.

Each direct session calls `/chat/completions` with a stable `ses_<uuid>` session ID in `x-opencode-session`, a descriptive `sre-gateway/<version>` User-Agent, and persists its conversation history under `~/.local/state/sre-harness/gateway/opencode-go-sessions/<id>.json` (mode 0600). The driver runs the same built-in tools, `Skill` loader, MCP servers and local Nagios MCP bridge as the other agents, judges every call through the strict matcher and gateway approvals, and feeds PreToolUse/PostToolUse audit payloads naming `agent: opencode-go` and model `opencode-go/<id>`. Free-tier models are not available through the Go API; use paid/Go models.

Switch on with `SRE_GATEWAY_AGENT=opencode-go`, `SRE_GATEWAY_MODEL=opencode-go/<model>` and `OPENCODE_API_KEY`, then run `sre-gateway --check` and a drill. Switching back to `pi` or `claude-code` starts fresh sessions on next use.

## Operating it

- **Logs:** `docker logs`, or the journal with the container's name as its tag (without a container: the terminal it runs in); run `sre-gateway -v` for healthy agent stderr at debug. When Pi fails to start, its captured stderr tail is logged at warning and included in the error.
- **Check config without connecting:** `sre-gateway --check`.
- **Changing approvers:** edit `chat.approvers` by pull request, then restart. The list is read at start.
- **Renewing the Claude token:** replace `CLAUDE_CODE_OAUTH_TOKEN` and restart. Sign-in failures are posted in the channel.

## Threat model

| Threat | Control | What is left |
|---|---|---|
| A non-approver approves | Approver checked on each click against the platform's user ID; request stays open | A compromised approver account can approve. Keep the list short and change it by PR |
| An approval reused or replayed | Single-use requests; the audit approval names one `tool_use_id` and its exact input; verify credits only that call | — |
| Approval with no record | Decision written before the answer; a failed write refuses the call | The log is kept by cooperating software on the same account, not tamper-proof |
| Messages from outsiders steer the agent | Only listed responders reach it; channels are private | A responder can paste text that tries to instruct the agent. The approval gate and deny-list bound what follows |
| Chat text forges a timeline entry: the gateway's App is a trusted author (`incident.responders`) | Every comment the gateway copies to the issue has HTML comment openings escaped, so none can hold an entry's marker | The agent writes typed entries itself, with `timeline.py`. A `gh issue comment` it asks for can carry a marker if an approver allows it |
| The agent reads or leaks a credential | Deny-list; the gateway's Slack tokens are removed from its environment before the agent starts; every post is redacted | The Claude token must stay in the agent's environment. Claude Code's own read-only commands can reach files the deny-list names, on a best-effort basis |
| An inbound attack surface | Socket Mode: outbound websocket only | — |
| Shared usage limits | Limit hits are posted; sessions are capped | Incidents compete with interactive use of the same subscription |
| An unattended triage changes something | Triage-only rules deny record changes and pre-approved actions; every other call is refused without asking and logged | Claude Code's own read-only commands still run, as in every session |
| Advisory text instructs a security triage | It may only read and submit comments on its own batch; the script re-checks the issue, redacts, and breaks mentions, links, images and markers; no web access; labels never change | A misled triage can post a wrong opinion on the issue that misled it |
| A triage comment discloses exposure | Private repositories only, checked again at submit and update | — |
| A joined security session rewrites its triage to reassure | One approval per issue, showing the changed fields; verdict, confidence and evidence change together; unsupported "not reachable" still becomes unknown; the code host keeps the old text | An approver can allow a wrong verdict |
| A promoted security incident discloses exposure | Promoted in place; the scripts refuse a write to any repository not listed private, for the whole conversation | A command outside the scripts still raises an approval request, which an approver can allow |
| Alert text instructs the agent | The agent is told alert output is evidence; the triage-only policy bounds what any instruction could do | A misled triage can propose a bad fix; a person approves every change |
| An alert storm floods chat or spends the usage window | One triage per poll; alerts join an open incident; per-service cooldown | Each poll that finds new problems with no incident open can still start one triage |
| Under Pi, the agent runs a call the policy did not judge | Every call goes through the policy extension, which blocks unless the gateway answers allow; no answer, a cancelled dialog or an unreadable answer blocks. Codemode is off, so no call is hidden inside a script | The extension runs inside Pi. A Pi bug that skips `tool_call` events would skip the policy too |
| Under Pi, a command slips past the allow-list | Strict matcher: one plain command only, deny rules checked on every part, paths resolved through symlinks, a search that could reach a denied file asks first | It asks more often than Claude Code; approvers see more requests |
| Under Pi, a chat message runs a Pi command | A message starting with `/` is passed as text | — |
| Unreviewed text on a public tracker | Triage records open in a private repository; only a responder's `promote` makes one public, carrying conclusions, not evidence | — |
| An allow-listed share posts a file it should not | share.py takes images only, by content, never from a denied location; the gateway uploads only what is in the spool and still hashes to its name, and only to the conversation whose agent ran it | An image the agent can read and that shows something sensitive can still be posted. Images are not redacted |
| An allow-listed chart writes or reaches somewhere it should not | Output only as `.png` under the evidence or temp directory; queries only to the site's metrics backend and graph proxy, https, no redirects; credentials only from owner-only files the agent cannot read | A heavy PromQL query costs the backend; ranges are capped at 7 days and 20 series |

## Development

### How the code is organised

`Gateway` (`gateway.py`) keeps the session loop: it routes chat, takes a slot, starts the agent and runs one turn at a time. Everything else is a **feature**, an object the gateway holds ([ADR 0044](../docs/adr/0044-the-gateway-is-built-from-features-it-holds-not-mixins-it-inherits.md)). A feature is given what it needs when it is made (the chat, the scrub, settings, a few callables) and never the gateway itself. `Gateway.__init__` does all the wiring, so read it first.

| To change | Look in |
|---|---|
| What an incident does: opening, its channel, copying messages to the issue, closing, archiving | `incidents.py` |
| Alert polling and unattended triage; `/incident drill alert` | `unattended.py`, `stalled.py`, `runner.py` |
| Security triage | `security.py` |
| Questions (`/sre <question>`) and their log | `asking.py`, `questions.py` |
| `help`, `status` and `release` | `commands.py`, `status.py` |
| How a permission request is decided, in order | `permissions.py`, then `moved_scripts.py`, `auto_approve.py`, `approvals.py` |
| The model of an incident, failover, the backup agent, usage warnings | `model_choice.py`, `models.py`, `agent_backup.py`, `limit_warnings.py` |
| How many agents run at once, and which can be taken back | `slots.py` |
| Images, the timeline graphic, the charts view | `images.py`, `timeline_image.py`, `charts_view.py` |
| Whether a deploy must wait | `busy.py` |
| What a session holds; what survives a restart | `session.py`, `store.py` |
| What the agent is told; what people are told | `prompts.py`, `notices.py` |
| A chat platform | `chat.py` (the interface), `slack.py`, `slack_menu.py`, `indicator.py` |
| An agent | `agent.py` (the interface, and Claude Code), `pi.py`, `opencode.py` with `direct_tools.py` |

A new feature gets a module and a class of its own, not another block in `gateway.py`. pylint fails a module over 1,000 lines: move something out, do not turn the check off.

### Checks

```bash
cd plugins/sre-harness/gateway
uv sync --group dev
uv run pytest -q
uv run pylint src tests
uvx ruff check . && uvx ruff format --check .
```

Tests use an in-memory chat platform, agent and tracker (`tests/fakes.py`). A new chat platform implements `sre_gateway.chat.ChatAdapter`.
