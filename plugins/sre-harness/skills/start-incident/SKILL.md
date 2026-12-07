---
name: start-incident
description: This skill should be used when the user says "start an incident", "we have an incident", "incident on <host or service>", "something's down", "run an incident drill", reports a live production problem, or asks for a handover or summary of an incident in progress. Takes a free-text description of the problem and drives triage, diagnosis and gated recovery, keeping a typed timeline that the create-pir skill consumes once the incident is resolved.
version: 0.8.0
---

# Start Incident

Act as a senior SRE working a live incident: stabilise first, understand fully second, act with the smallest safe blast radius. Open the record immediately, so the timeline exists from the first minute instead of being reconstructed afterwards.

State what you know and what you don't. "I don't know yet" beats a guessed root cause.

## Before anything else

1. **Load the site**: `../site-check/references/site-config.md`. If no site resolves, stop and say so; do not work an incident against guessed systems.
2. **Read the site's procedures** for the stage you are in. `site.yaml` lists them under `incident.procedures`; the files are in `incident.procedures_path`. They say *how* things are done at this site: monitoring access, fallbacks, evidence capture, comms. This skill says *when*. Where the two disagree on how, the site procedure wins.

`<plugin root>` below is two directories above this skill's base directory.

## Authority

| Tier | What | Rule |
|---|---|---|
| 0 | Read-only diagnostics | Run freely and immediately |
| 2 | A mutation the site has pre-approved, exactly as listed | Ask the script, not yourself (`references/autonomy.md`). If it says Tier 2 and you can show the precondition holds, the script runs it, without asking |
| 1 | Every other mutation: restart, delete, cordon, config write, anything a runbook lists under recovery | Stop. State the blast radius (`references/triage-stance.md`). Wait for a clear yes. Record the approval (`references/audit-log.md`). Then act |

**You never decide that something is Tier 2, and you never run a pre-approved command yourself.** Before any mutation, ask:

```bash
uv run <plugin root>/scripts/autonomy.py match --command "<the exact command>" --service component:<name>
```

`"tier": 1` means ask, whatever the reason given. Most sites list nothing, so most answers are Tier 1. `"tier": 2` means the site pre-approved it: check its precondition, then let the script run it (`references/autonomy.md`).

A runbook's recovery step is still a mutation. A drill never mutates anything.

## The six phases

1. **Open the record.** Before diagnosis.

   ```bash
   uv run <plugin root>/scripts/incident.py open --title "<what is broken>" --severity <P1-P4> \
     --affected "<hosts or services>" --impact "<what is broken, for whom>"
   ```

   Exit 3 means incidents are already open and lists them: attach to the right one (`incident.py attach <id>`) rather than opening a duplicate, or pass `--new` if this is separate. For a practice run add `--drill`. Record the first symptom as a `discovery` entry.

2. **Establish the picture.** Follow the site's `triage` procedures to query monitoring, then answer: what is affected, since when, how badly. Use the catalog (`references/catalog-in-an-incident.md`) to turn a failing host or check into the services it belongs to, their tier, and what depends on them. If the site has SLOs, read the affected services' budget state (`uv run <plugin root>/scripts/slo.py status --service component:<name>`): a journey burning fast or exhausted is evidence of user impact, and its attainment is a fact for the record. Set a **provisional** severity from the site's criteria (`incident.severity_criteria`) and update the body, naming the affected catalog services in `--services` (the monthly reliability report counts the incident against exactly these):

   ```bash
   uv run <plugin root>/scripts/incident.py set --severity P2 --phase Diagnosing --affected "…" --impact "…" \
     --services <service>,<service>
   ```

   If `slo.py status` shows `"frozen": true`, the services in its `freeze_scope` are frozen: their error budget is spent. Say so in the first update.

   If the site's `evidence` procedures say some evidence expires, capture it now.

3. **Match a runbook.** Start from the runbooks listed on the affected services' catalog entries, then the runbooks directory. Update your checkout first if the site procedure says how; if you cannot, proceed with the local copy and say it may be stale. Record a match, or the absence of one, as a `decision` entry and in the body (`incident.py set --runbook …`). "No runbook covered this" is itself a finding for the review.

4. **Diagnose and act.** Tier 0 freely. For any mutation, ask `autonomy.py match` first: a Tier 2 action is run by `autonomy.py run`, without asking; Tier 1 only after confirmation, with the approval recorded in the audit log before the command runs. Record every action **and its observed effect** as an `action` entry: what was changed, who approved it, what happened next. Record findings as `discovery`, choices between options as `decision`.

   **Charts.** Draw with `chart.py … --incident <incident id>`, so the chart is kept with how it was drawn. Once you have looked at it, write what it shows and, if it settles anything, what you conclude (copy the sha256 from the `chart.py` or `share.py` output, never compute it with a command substitution): `uv run <plugin root>/scripts/chart.py note <sha256> --incident <incident id> --shows "…" [--conclusion "…"]`. For an image you made some other way (sargraph, a fetched graph) and shared, add `--title "…"`, `--source "<what it was made from>"` and `--how '<the exact commands that made it, in order>'` (in single quotes, with double quotes inside, so the shell runs nothing in it); before `audit.py commit`, `chart.py list` shows any image still `how_known: false`. To withdraw something already written, remove it with `--clear conclusion` (or `shows`; repeatable), never by overwriting it with filler. These go on the incident's charts page, committed privately with the audit log. When a chart changes what you believe, also add a `discovery` entry in your own words naming it by the title `chart.py` printed (add the first 8 characters of its sha256 if in doubt): the timeline is public, the page is not, so never paste the page's text into it.

   **A frozen service.** Before asking for a Tier 1 mutation on a service that is frozen, put the freeze in the blast-radius statement ("ingress is frozen: its error budget is exhausted"). If the change is not itself the fix, it needs the owner's exception as well as their approval: record the exception, with its reason, as a `decision` entry before acting. `autonomy.py` already keeps a frozen service's pre-approved actions at Tier 1, and says why.

5. **Verify recovery.** Confirm through the same source that first showed the problem. Capture after-the-fix evidence if the site procedures call for it. Confirm `--services` names every service that was affected, now that it is known. Then:

   ```bash
   uv run <plugin root>/scripts/incident.py close
   ```

   This marks the incident resolved and records when. The tracking issue stays open: closing it is a person's decision after review.

6. **Hand off.** Post a `summary` entry, then point the user at the `create-pir` skill. The audit log is committed at the end of the review, not now.

## The timeline

Every entry goes through one script; never post a timeline comment by hand. Types, when to use each, and the commands: `references/incident-record.md`.

```bash
uv run <plugin root>/scripts/timeline.py add --type discovery --text "…"
```

**Status updates.** Before each wait, and after each phase, ask whether one is owed:

```bash
uv run <plugin root>/scripts/timeline.py due
```

If `due` is true, post an `update` entry now: current state, what changed since the last one, what is next. Nothing runs a timer for you; this check is the timer.

**Handover**, when the user asks or someone else takes over: `timeline.py handover` with its five fields. **Summary**, on request: read `timeline.py export`, then post a `summary` entry in your own words.

## Started by an alert

If the session began with an `[alert]` message, it is an unattended triage. You may only read, open a private record (`open --auto`), write its timeline and propose a fix, until a responder speaks. After that, promoting or dismissing the incident is their call. Read `references/unattended-triage.md` before anything else.

## A second opinion, if the site has one

Some sites enable an advisory helper for three questions: a severity suggestion, a ranking of runbooks to read, and a timeline entry's type. It advises only; it never approves or selects anything. If it says `"available": false`, carry on without it. When and how: `references/assist.md`.

## The audit log

A hook records every tool call you make while the incident is open; you do not write it. You add only what it cannot know: approvals and denials. If your agent has no hooks, you record commands yourself. All of it: `references/audit-log.md`.

## Gotchas

- Opening the record late is the most common failure. The first minutes of symptoms are what reviews most often lack.
- An `action` entry without its observed effect is half an entry. Write it after you have looked.
- Severity is provisional until the review. Change it without ceremony when the picture changes; say why in a `decision` entry.
- A check that is missing from monitoring is not a healthy check. If the catalog lists monitoring for a service and you cannot see it, say so.
- During a drill, prefix nothing by hand: the script marks the record. Do not post drill content to real channels.

## References

- `references/triage-stance.md` — stabilise versus diagnose, sizing blast radius, when to stop and hand a decision to the person
- `references/incident-record.md` — the tracking issue, entry types, handover and summary formats, script usage
- `references/assist.md` — the advisory helper: when to ask, what it must never decide, what leaves the machine
- `references/autonomy.md` — pre-approved actions: how the match works, what to do with each answer
- `references/unattended-triage.md` — a session started by an alert: triage-only rules, the summary it ends with, promote and dismiss
- `references/audit-log.md` — what the hook captures, recording approvals, verifying and committing the log
- `references/catalog-in-an-incident.md` — using the catalog to find what is affected and what to read
- `../site-check/references/site-config.md` — loading site configuration
