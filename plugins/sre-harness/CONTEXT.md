# SRE harness

The portable vocabulary of the harness: the terms its skills, schemas and records use, independent of any one site.

## Language

### Sites and catalog

**Site**:
One operated environment the harness serves, described entirely by its site repository.
_Avoid_: Environment, tenant, installation

**Site repository**:
The private repository holding everything the harness knows about one site: configuration, catalog, tier definitions, audit logs and site decisions.
_Avoid_: Config repo, CMDB repo

**Site configuration**:
The `site.yaml` file at the root of the site repository.
_Avoid_: Settings, config file

**Catalog**:
The set of entity files describing a site's services, systems and resources and how they depend on each other.
_Avoid_: CMDB, inventory, registry

**Entity**:
One catalog record, in Backstage entity format: a Component, System, Resource or API.
_Avoid_: Item, asset, CI

**Service**:
Something a person or another service depends on, recorded as one hand-written Component entity.
_Avoid_: App, application, workload

**Deployment unit**:
One thing a source repository deploys or declares (a host, an ArgoCD application, a monitored host), recorded as one generated Resource entity.
_Avoid_: App, instance, workload

**System**:
A group of services with a shared purpose, recorded as a System entity.
_Avoid_: Area, domain, stack

**Source**:
A git checkout the generated layer is built from, read through one adapter.
_Avoid_: Feed, integration, provider

**Generated layer**:
The part of the catalog written only by sync and rewritten wholesale on every run.
_Avoid_: Auto catalog, discovered entities

**Drift**:
A mismatch between the generated layer and the hand-written entities: an uncatalogued deployment unit, a dangling reference, or a service missing what its tier requires.
_Avoid_: Skew, staleness

**Stale**:
Said of a generated layer that differs from what its sources would produce now.
_Avoid_: Drifted, out of date

**Uncatalogued**:
Said of a deployment unit that no service reaches and that is not deliberately ignored.
_Avoid_: Orphan, unowned

**Pattern**:
An agreed way a service is shipped at a site, described on one page and referred to by id.
_Avoid_: Template, blueprint, golden path

**Unverified**:
Said of a fact in a service entry that was drafted from evidence, or is not yet known, and that no person has confirmed.
_Avoid_: Draft, TODO, assumed

**Tier**:
A level of reliability commitment assigned to a service, which sets how much process the service gets.
_Avoid_: Priority, class, criticality level

### Reliability

**Journey**:
A path a user takes through a service to get something done, made of ordered critical steps.
_Avoid_: Flow, use case, user story

**SLI**:
A measured ratio of good events to all events for one journey step. For a probe, a window's ratio is failed probes over probes in that window, so each sample counts once, however early in the SLO's life it is (claude-plugins#67). One failure in a new SLO's first samples is a real 1-in-N error and reads exhausted until the window fills. For a request ratio, a window's ratio is weighted by request, so a busy hour outweighs a quiet one (claude-plugins#68).
_Avoid_: Metric, KPI

**SLO**:
A target for an SLI over a rolling window.
_Avoid_: Target, goal, threshold

**SLA**:
A written commitment to a service's users, backed by a periodic report of SLO attainment.
_Avoid_: Contract, guarantee

**Error budget**:
The amount of unreliability an SLO permits over its window.
_Avoid_: Allowance, downtime budget

**Error-budget policy**:
The agreed consequences of each budget state: healthy, burning fast, exhausted.
_Avoid_: Freeze policy

**Budget state**:
Where an SLO's error budget stands now: healthy, burning fast (spending faster than the window allows), exhausted (none left), or unknown (no data).
_Avoid_: Health, status colour

**Freeze scope**:
The services an SLO's exhausted budget freezes: its journey's service, plus those the journey lists in `suspends`.
_Avoid_: Blast radius, dependency set

**Freeze**:
The state of a service in an exhausted budget's freeze scope: risky change waits for the owner's recorded exception, and its pre-approved actions are held at Tier 1.
_Avoid_: Lock, change freeze window

**Budget suspension**:
A pre-approved action held at Tier 1 because an error budget governing its service is exhausted, unknown or unreadable. Decided live, recorded in the audit log.
_Avoid_: Disabled action, Tier 2 off

**Snapshot**:
One line recording an SLO's day: attainment, lowest budget, highest burn, worst state and minutes measured. Kept outside the metrics backend, which forgets.
_Avoid_: Sample, export, backup

**Reliability report**:
The monthly report of attainment, budget and incidents for every service whose tier requires an SLA report. Merging it is the owner's acceptance.
_Avoid_: SLA report (the commitment is the SLA; this is its evidence), dashboard

**Canary**:
A minimal backend that exists only to be probed, so a probe's failure means the path to it failed, not an application.
_Avoid_: Test app, dummy service

**Probe**:
A synthetic request made on a schedule from outside what it measures; its success ratio is an SLI. A probe that stops reporting counts as failing; one that has never reported within the SLO's window records nothing, so its status is `unknown` rather than exhausted (claude-plugins#61).
_Avoid_: Ping, health check

### Incidents

**Incident**:
An unplanned loss or degradation of a service, tracked by one incident issue from opening to review.
_Avoid_: Outage, problem, event

**Severity**:
The impact rating of an incident, P1 (worst) to P4.
_Avoid_: Priority, tier

**Autonomy tier**:
The rule class of an action the agent may take: Tier 0 read-only, Tier 1 mutation confirmed by a person, Tier 2 pre-approved runbook step.
_Avoid_: Permission level, mode

**Advisory helper**:
An optional judgment model that suggests a severity, ranks runbooks to read and types timeline entries, and decides nothing.
_Avoid_: Assistant, judge, classifier

**Pre-approved action**:
A mutation listed in a site's allow-list as an exact command template for one service, runnable without asking when its precondition holds.
_Avoid_: Safe action, auto-fix, auto-remediation

**Claim**:
The recorded statement that a command matched a pre-approved action and that its precondition was observed.
_Avoid_: Use, invocation

**Mutation**:
Any action that changes the state of a system.
_Avoid_: Write, change, fix

**Simple command**:
One program and its arguments, as the shell runs it between operators or newlines. The unit mutation detection judges and approvals pair on.
_Avoid_: Segment, statement

**Carrier**:
A command that runs another command it is given: ssh's remote command, `sh -c`, `sudo`, `watch`, `xargs`, `find -exec`, `docker exec`, `kubectl exec`. Mutation detection judges what it carries.
_Avoid_: Wrapper (that is a carrier that runs its remaining words, such as `sudo` or `timeout`)

**srectl**:
The command a person types to run the harness scripts: one file, grouped by topic, with shell completion. It replaces itself with the script it names and adds no behaviour. Agents never use it; they run scripts by full path.
_Avoid_: Wrapper (reserved for carriers), CLI (the scripts are the command line; srectl is a front end to them)

**Unauthorised mutation**:
A mutating simple command in the audit log with no approval recorded before it for the same words. A finding for a reviewer, not proof of wrongdoing.
_Avoid_: Unapproved change, violation

**Blast radius**:
What a mutation can affect if it goes wrong, stated before approval is asked.
_Avoid_: Impact, risk

**Approver**:
A person whose identity is listed in site configuration as allowed to approve Tier 1 mutations.
_Avoid_: Admin, operator, owner

**Read-only call**:
A shell command line that `read_only.judge` finds only reads (ADR 0040): every simple command is a program in the plugin's fixed table, used without its writing options, joined by `|`, `&&`, `||` or `;`, after at most one `cd`, with every path clear of the Read deny rules. Decided by the line's shape, never by a pattern over its text. A site cannot add to the table. A command over `ssh` is never one, whatever it runs on the other host (ADR 0042).
_Avoid_: Safe command, Tier 0 command (Tier 0 is a kind of work, not a judged line)

**Auto-approval**:
The gateway running a read-only call without asking an approver, in an incident, an unattended triage or a question, never a security triage (ADR 0040). It is recorded first (an `auto_approval` audit record, or an `auto_approved` question-log line) and shown as one `Ran without asking` line, in the command thread where there is one. It never credits a mutation: `audit.py verify` still reports one that ran this way. Off with `chat.auto_approve_reads: false`.
_Avoid_: Pre-approval (that is Tier 2), Allow-listing

**Audit log**:
The machine-captured, append-only record of every command, tool call, approval and denial in an incident, on one machine. An incident worked from two machines has two, each committed as its own file (ADR 0045).
_Avoid_: History, transcript, command log

**Log id**:
What tells an incident's audit logs apart: the first 12 hex digits of the hash of a log's first record. A timeline pin carries it, and so does the file name of every log committed after the first.
_Avoid_: Machine name, session id

**Pin**:
The log id, record count and head hash of an audit log, written in a timeline entry's marker, so a later change to the records before it shows.
_Avoid_: Anchor (the code's older word), checkpoint

**Capture**:
How an audit record came to exist: by the hook, or self-reported by an agent that has none.
_Avoid_: Source, origin

**Agent**:
The program that runs the skills and calls the tools (Claude Code, Pi, Codex), as distinct from the model it runs. Every audit record names it.
_Avoid_: Harness (that is this plugin), client, LLM

**Agent adapter**:
A small piece of agent-specific code that turns that agent's tool events into the audit hook's input, so capture is the same code everywhere.
_Avoid_: Shim (that is AGENTS.md), wrapper, plugin

**Supported floor**:
The documented, per-step result of the alert drill for one agent and model: what is known to work, and what is not.
_Avoid_: Compatibility matrix, certification

**Timeline**:
The curated, human-readable record of an incident, made of typed entries on the incident issue.
_Avoid_: Log, notes, journal

**Timeline entry**:
One timeline record with a type: discovery, action, decision, milestone, update, handover or summary.
_Avoid_: Comment, note

**Site procedure**:
A document in the site repository, written for the agent, saying how something is done at that site; the harness's skills say when it is read.
_Avoid_: Playbook, site notes, local docs

**Tracking issue**:
The one issue that is an incident's record: stable facts in its body, the timeline in its comments.
_Avoid_: Ticket, hold-all, incident page

**Incident id**:
The repository alias and issue number of the tracking issue, written `<alias>-<number>`.
_Avoid_: Incident number, reference

**Status update**:
A timeline entry of type update, owed at an interval the site sets per severity.
_Avoid_: Heartbeat, check-in

**Handover**:
A timeline entry that passes an incident to someone else, with five fixed fields.
_Avoid_: Handoff note

**Drill**:
A practice incident, worked end to end without mutations and tracked in a private repository.
_Avoid_: Test incident, game day, simulation

**Runbook**:
A documented procedure for one failure mode, with diagnosis separated from recovery.
_Avoid_: Playbook, SOP

**Chat gateway**:
The process that connects a chat platform to an agent session: it relays messages and asks for approvals, and holds no model logic.
_Avoid_: Bot, chat bridge

**Responder**:
A chat user whose messages reach the agent, listed by ID in site configuration.
_Avoid_: Member, participant

**Approver**:
A responder whose answer to an approval request counts.
_Avoid_: Admin, owner

**Approval request**:
A single-use, expiring chat message asking an approver to allow one tool call, stating the call and its blast radius.
_Avoid_: Approval card, confirmation prompt

**Question**:
A read-only conversation a responder starts with `/sre <question>`, answered in a hub thread by a short-lived agent session that opens no incident and can change nothing.
_Avoid_: Query, ask, chat session

**Question policy**:
The tool policy of a question: the chat allow-list without the calls that write a record or change a system, with every other call refused without asking anyone.
_Avoid_: Read-only mode (that is the triage-only policy's avoided name too), Q&A mode

**Attachment**:
A snippet or text file a responder sends with a chat message, read by the gateway within the site's size limits, redacted and given to the agent as untrusted data; the tracking issue gets a description of it, never its content.
_Avoid_: Upload, paste, file share (that is Slack's name for the message subtype)

**Shared image**:
An image the agent hands to the chat gateway with `share.py`, checked by content and posted only to its own conversation; it is never redacted, the tracking issue gets a description of it, and for an incident a copy is kept with the evidence and committed beside the audit log.
_Avoid_: Attachment (that comes from a person), upload, screenshot

**Chart**:
A PNG `chart.py` draws read-only from the site's metrics backend or the nagiosgraph proxy, written under the evidence or temp directory; it reaches chat only as a shared image. Drawn for an incident, it is also kept with a chart record.
_Avoid_: Graph render, panel, dashboard (those are Grafana's)

**Chart record**:
What the harness keeps about one image of an incident, by its sha256: for a chart, how `chart.py` drew it (the command, window and source, written by the script and never restated by the agent); for any image, what it shows and what was concluded from it, written by the agent with `chart.py note`. An image not drawn by `chart.py` gets its source in the agent's own words. A read-only session keeps none (ADR 0031).
_Avoid_: Chart metadata, caption (the caption is the shared image's title, posted in chat)

**Charts page**:
`<incident id>.charts.md`, written by `audit.py commit` beside the audit log and its images: every chart drawn for the incident and every image shown in its chat, in order, each with how it was made, where it came from, whether it was shown, what it shows and the conclusion. Private like the log; the review takes from it what it needs, restated for a public reader (ADR 0031).
_Avoid_: Evidence page, gallery, chart report

**Live charts view**:
The charts page's story while the incident runs, in the incident channel's canvas (or, where Slack refuses a canvas, one pinned message edited in place), with the timeline graphic on top, rewritten by the gateway on chart and timeline events. Redacted whole field by field, with the source kind but no URL; the charts page stays the record (ADR 0032).
_Avoid_: Live page, charts canvas, dashboard

**Timeline graphic**:
One PNG of an incident's phases as coloured bands on a time axis, with its milestones marked on it (each with T+ from Detected, the time since the milestone before, and the severity at a phase change). The gateway keeps it pinned in the incident's own channel and edits that one message as the incident moves on; `timeline_graphic.py render` draws it on demand. Its labels are cut to one short line and redacted, whole or not at all (ADR 0030).
_Avoid_: Gantt, status board, dashboard

**Phase milestone**:
The `milestone` timeline entry `incident.py set --phase` writes when the phase changes, `Phase → <phase> (severity <P>)`. It is what gives the timeline graphic real phase lengths: the Phase field in the issue body is edited in place and keeps no history.
_Avoid_: Phase change event, status change

**Link allowlist**:
The hosts in `chat.link_hosts` whose links stay clickable in the agent's chat replies; any other link is shown as its address in code, and with no list nothing is clickable.
_Avoid_: Domain filter, URL whitelist

**Question log**:
The gateway's own record of one question: who asked, what, and every tool call and refusal, kept on the gateway host for 30 days and never committed.
_Avoid_: Audit log (that belongs to an incident), transcript

**Reclaim**:
To stop an idle agent session that holds a slot without doing work (a closed or dismissed incident, or a question) so that other work can start; the conversation keeps its session and the next message resumes it, except a question, which ends.
_Avoid_: Evict, kill, preempt (a busy session is never reclaimed)

**Status**:
The gateway's own account of alerts, incidents, agents and its health, given to a responder with no agent involved (`/sre status`). The word `status` inside a conversation gives only that conversation's.
_Avoid_: Dashboard, report, stats

**Release**:
A responder's decision to stop an idle agent so its slot is free (`/sre release <id>`). It changes the slot and nothing else: the conversation resumes on its next message, except a question, which ends.
_Avoid_: Reclaim (the gateway's own choice), kill, close (that ends an incident)

**Stop**:
A responder's decision to end the turn of a working agent, its command and its pending approval requests (`stop` as a whole message, or `/incident stop [<id>]`). Nothing already done is undone. The agent stays stopped until a responder writes to it, or goes on with the messages that were waiting.
_Avoid_: Release (an idle agent, for its slot), cancel, abort, close (that ends an incident)

**Command thread**:
The one thread in an incident's channel that lists the commands its agent runs: each auto-approval, and a copy of each approval request, without buttons. The request itself is in the channel. A hub thread or a question has none.
_Avoid_: Log (that is the audit log), activity feed

**Withdrawn**:
Said of an approval request that a stop ended. Nobody decided it, and it cannot be approved after.
_Avoid_: Denied, expired

**Awaiting close**:
Said of an incident that is resolved while its tracking issue is still open for a person to close.
_Avoid_: Pending, half-closed

**Working indicator**:
The one line the chat gateway keeps as the last message of a conversation while its agent starts and works a turn, naming the activity from the tool's name (never its input) and the time taken; deleted when the turn ends.
_Avoid_: Status message (the `status` command is something else), progress bar

**Typing indicator**:
The chat platform's own "is writing…" status for the gateway's bot, shown while the agent works and cleared just before each post and while an approval request waits. Best-effort: only where the platform has one, and in Slack only in a thread.
_Avoid_: Typing event, presence

**Close-out**:
What follows resolving an incident, in order: commit the audit log, merge its pull request, close the tracking issue, then clear local state with `incident.py gc --apply`. `close` and `dismiss` print the steps still to do.
_Avoid_: Cleanup, teardown, wrap-up

**Retired incident**:
An incident whose committed audit log `incident.py gc` proved preserved and whose local state it cleared, leaving only a tombstone (`retired/<id>.json`). It counts as committed: nothing more is recorded for it until `attach --reopen`, which continues the committed log rather than starting a new one (ADR 0028).
_Avoid_: Archived incident, deleted incident

**Post-commit spool**:
A spool started for an incident after its log was committed: a new chain, not a damaged copy of the committed one. Since ADR 0028 none is created; one left from before is dropped only by a person with `gc --discard-spool`.
_Avoid_: Re-spool (informal), lost records

**PIR**:
A post-incident review: the written analysis of an incident's causes and the actions that follow.
_Avoid_: Post-mortem, RCA document

### Unattended triage

**Alert source**:
The monitoring system the chat gateway polls for problems, named by `runner.source`. Security findings have a source of their own: see Security source.
_Avoid_: Feed, webhook, alert stream

**Qualifying problem**:
An unhandled HARD problem, old enough, on a host that a service in one of the runner's tiers claims directly.
_Avoid_: Alert (any problem), page

**Retry**:
A new unattended triage for a problem whose earlier triage expired with no record, started once its wait is over and only if the problem is still unhandled in the same state. At most three per problem; a responder joining the dead thread cancels the ones waiting.
_Avoid_: Re-triage (a person deletes a security comment for that), resume (the dead session is never resumed)

**Unattended triage**:
An incident started by the alert source with no person watching: it opens a private record, gathers evidence and proposes a fix, and changes nothing.
_Avoid_: Auto-remediation, bot incident, autopilot

**Triage-only policy**:
The tool policy of an unattended triage: read-only, plus opening its own private record and writing its timeline. Every other call is refused without asking anyone.
_Avoid_: Read-only mode, safe mode

**Gateway agent**:
The one agent a chat gateway runs for every session: Claude Code, Pi, or the direct OpenCode Go agent, set by `SRE_GATEWAY_AGENT`.
_Avoid_: Backend, engine, runtime

**Incident model**:
The model one conversation's agent runs on, within the agent it runs on: the gateway default, or one a responder chose with `/incident model` or failover moved it to. Kept on the conversation's record; a change applies from the agent's next turn (ADR 0041).
_Avoid_: Agent (which changes only by a move to the backup agent), engine, LLM

**Limit warning**:
The gateway's message that a usage limit of the agent's account has passed 80% or 95%, sent once per level until that limit resets, to the main channel and the incident where it was found.
_Avoid_: Quota alert, budget warning (an error budget is an SLO's)

**Model allow-list**:
The models a conversation may choose, from `SRE_GATEWAY_MODELS`; without one, the models the provider reports that can call tools. The default is always on it.
_Avoid_: Approved models (nothing is approved per call), whitelist

**Fallback model**:
A model a conversation moves to when its own failed through the model's fault, not the account's, taken in the order of `SRE_GATEWAY_FALLBACK_MODELS`. The move is kept, like a responder's choice.
_Avoid_: Backup model (the backup is another agent), retry model

**Backup agent**:
A second agent, with its own account, that a responder can move an open incident to: from the offer posted when the gateway agent's provider fails, or with `/incident model` at any time. Set with `SRE_GATEWAY_BACKUP`; the gateway never moves an incident by itself (ADR 0043).
_Avoid_: Failover agent, fallback agent (a fallback is a model, and automatic)

**Takeover**:
The start of an agent on a conversation another agent ran until then. It has none of the history, so its first message points it at the incident's record, timeline and audit log.
_Avoid_: Handover (a timeline entry between people), resume (the same agent, with its history)

**Direct OpenCode Go agent**:
The gateway's own non-terminal agent: it calls OpenCode Go's OpenAI-compatible Chat Completions API directly, runs the model's tool calls through the strict matcher, approvals and audit hook, and keeps its conversation history in the gateway state directory (ADR 0034).
_Avoid_: OpenCode CLI (a separate harness), raw model (has no policy, tools or approvals)

**Strict matcher**:
The gateway's own judge of a tool call against the chat policy's rules, used for an agent with no permission system (Pi): allow, deny, or ask when it cannot be sure.
_Avoid_: Policy engine, firewall, sandbox

**Policy change**:
The one-way move of a session from the triage-only policy to the chat policy, made when a responder first speaks, and recorded in the audit log.
_Avoid_: Handover (that is a timeline entry), escalation

**Promotion**:
A responder's decision that an unattended triage is a real incident: its conclusions move to the site's tracker and its audit log chains to the new one.
_Avoid_: Escalation, publishing

**Dismissal**:
A responder's decision that an unattended triage was not an incident; its private record is closed as `not-an-incident`.
_Avoid_: False positive (a property of the check, not the decision)

### Security triage

**Security finding issue**:
An open issue, by a trusted author in a private repository, for one vulnerability on one project. Its body ends in the `dt:` fingerprint marker.
_Avoid_: Security issue (any issue with the label), alert, CVE (a CVE can be many findings)

**Security source**:
The code host, polled by the chat gateway for security finding issues, set by `security_triage`. It is separate from the alert source and never mixes with it.
_Avoid_: Alert source, feed

**Batch**:
The security finding issues of one project that one security triage session may comment on. Nothing outside it can be commented on. It is open during the triage's turn, then closed: its comments can be updated, and none added.
_Avoid_: Queue, group

**Unread session**:
A security triage session that ended in an error before its agent called a tool, a usage limit for example. It never saw its issues, so it does not count against them, and it pauses security triage for a while.
_Avoid_: Failed attempt (a session that read its batch and still failed does count)

**Worked outage**:
An open outage conversation with a turn running or waiting, or activity within `outage_quiet_minutes`. Only a worked outage holds security triage back; an idle open record does not.
_Avoid_: Open incident (open is not enough), active

**Security triage**:
An advisory write-up of the findings in a batch, one comment per issue, made with no person watching. It recommends; a person decides. Lighter than an incident.
_Avoid_: Unattended triage (that is started by the alert source and opens an incident), remediation

**Quiet triage**:
A security triage of a batch with no urgent issue: comments and one hub line, with no incident and no conversation.
_Avoid_: Silent run, background triage

**Urgent triage**:
A security triage of a batch holding an issue the checker labelled urgent: comments first, then one private incident for the project, as an unattended triage opens.
_Avoid_: Escalation

**Triage update**:
A change to a comment a security triage posted, made in its incident after a responder joined, with an approver's approval. It changes named fields and keeps the rest.
_Avoid_: Re-triage (a person deletes the comment for that), resubmission

**Reachability**:
Whether vulnerable code is present here and whether an attacker can get to it: reachable, present but not reachable, not present, or unknown. A claim of not reachable needs evidence and more than low confidence, or it is recorded as unknown.
_Avoid_: Exposure (whether the project faces the internet), exploitability (a score from outside)

### Reliability design

**Design review**:
A targeted STPA analysis of one service's control structure, drafted from evidence and gated by a person at every step. Recorded as one analysis file per service in the site repository.
_Avoid_: Architecture review, audit

**Control structure**:
The controllers that act on a service, the processes they act on, the control actions between them and the feedback that comes back.
_Avoid_: Architecture diagram, topology

**Controller**:
Anything that decides and acts on a process: a person, an automated handler, or software. Automated controllers act with no person in the loop.
_Avoid_: Operator (only one kind of controller), agent

**Control action**:
One thing a controller can do to a process or to another controller.
_Avoid_: Command, operation

**Feedback**:
What tells a controller the state of what it controls. Present, inadequate or missing.
_Avoid_: Monitoring (one source of feedback), telemetry

**Process model**:
What a controller believes about the process it controls. Most unsafe actions come from a process model that is wrong.
_Avoid_: Assumption, mental model

**Unsafe control action (UCA)**:
A control action that, in a stated context, leads to a hazard: not provided, provided unsafely, at the wrong time or order, or for the wrong duration.
_Avoid_: Bad action, mistake

**Loss scenario**:
How an unsafe control action could come about, by its causal factors. Controlled when a working control handles it today; uncontrolled otherwise.
_Avoid_: Failure mode, risk

**Design-review finding**:
An uncontrolled loss scenario, tracked by one issue with the `design-review` label.
_Avoid_: Recommendation (that is the backlog's word), defect

**CAST**:
The STPA control model applied to one incident in a PIR: per controller, what it did, what it believed and what it was told. Optional, beside Infinite How's.
_Avoid_: Root cause analysis (Infinite How's is the RCA)

**Recurring theme**:
A service or PIR tag that appears on at least the site's threshold of PIRs inside the rolling window.
_Avoid_: Trend, pattern (a pattern is a deployment pattern)

**Recommendations backlog**:
The open action items (issues labelled `incident` or `design-review`), ranked by rules from PIR trends, with the design reviews that are due. Shown in the reliability report.
_Avoid_: Wishlist, roadmap

### Deployment

**Probe stack**:
Alloy and the harness's probes, run together as one compose project under the service identity, shipping `probe_*` series for the SLOs. Its code is the plugin's; its targets and settings are the site's.
_Avoid_: Prober (that is the host), exporters

**Service identity**:
The system user and group (`sre-harness`, UID/GID 950 by default) that owns the harness's files on a host and that its containers run as. Never a person's account.
_Avoid_: Service account (that is the cluster's word), bot user

**Host access identity**:
The user the gateway logs in to other hosts as over SSH, with a key only the gateway holds (ADR 0046). Named and limited per host by the site, and it may be an account the host already has. Every command it runs is approved first. Distinct from the service identity, which owns the harness's files and cannot log in.
_Avoid_: SSH service account, ansible user

**Gateway container**:
The chat gateway run as one compose service from the `sre-gateway` image, which carries the whole plugin, under the service identity (ADR 0036). Runs `claude-code` or `opencode-go`, never Pi.
_Avoid_: Gateway pod, bot container

**Gateway home**:
The host directory (`/var/lib/sre-harness/gateway`) that is the gateway container's `$HOME`: the site and repository checkouts, the harness state, Claude Code's config and the incident evidence. The only persistent, writable place the gateway has.
_Avoid_: Data volume, workdir

**Secrets contract**:
The list of secret file names a site delivers to the secrets directory, each owned by the service identity with mode 0400. The containers read them at `/run/secrets/<name>`. It is all a second environment must supply, whatever its secret store.
_Avoid_: Vault, env file

**Writer App**:
The GitHub App the gateway writes to GitHub as (ADR 0038): Contents, Issues and Pull requests RW, Metadata R, installed on the site's repositories only. It opens pull requests but cannot merge them: the default branch needs a review a bot cannot give. Its commits are made through the API, so GitHub signs them. Distinct from `sre-harness-reader`, the security probe's read-only App.
_Avoid_: Bot account, machine user, PAT

**Token minter**:
The compose service that alone holds the Writer App's key (ADR 0038). It runs as its own user, mints an hour-long installation token every 30 minutes, and writes it where the gateway reads it read-only. The agent may read the current token; it can never reach the key.
_Avoid_: Token refresher, credential helper

**Busy**:
The gateway holds work a restart would lose (ADR 0039): an agent turn running, an approval pending, or a `/sre` question open. Idle incidents never count, because a conversation is saved with its session ID and resumes on the next message. The gateway writes `busy.json` on every change and every beat, `sre-gateway --busy` reads it (0 idle, 3 busy, 4 cannot tell), and the deploy play stops on 3.
_Avoid_: Active (an incident is active until it is closed, busy or not), In use

**Triage account**:
The cluster's ServiceAccount the gateway container reads the cluster as (ADR 0037): a ClusterRole that only reads, a long-lived token delivered as the `kube-token` secret, and a kubeconfig with no secret in it. Distinct from the service identity, which is the host's user. Remediation, when it exists, is a separate account.
_Avoid_: Admin kubeconfig, cluster user
