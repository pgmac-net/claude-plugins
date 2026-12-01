# sre-harness 0.29.0: security triage

Ticket: pgmac-net/homelabia#295 (C6 of the CVE checker epic, pgmac-net/homelabia#267) · Branch: `295-security-triage` · ADR: `plugins/sre-harness/docs/adr/0029-security-triage-is-a-separate-source-that-writes-only-through-a-bounded-comment.md`

## What it does

The chat gateway polls GitHub for the CVE checker's individual issues and triages them with nobody watching.

- **Quiet batch** (nothing `priority:urgent`): one read-only session per project. One advisory comment per issue, then one hub line. No incident.
- **Urgent batch**: comments first, then one private `--auto` incident for the project, as an unattended triage opens.

How to run, configure and drill it: "Security triage" in `plugins/sre-harness/gateway/README.md`.

## How it is built

| Part | Where |
|---|---|
| Which issues qualify, batches, `check`, `context`, `submit` | `scripts/security_triage.py` |
| Poller, state, quiet sessions, drill | `gateway/src/sre_gateway/security.py` |
| Tool policy | `chat_policy.security_rules` |
| Configuration | `security_triage` in `site.yaml` |

## Decisions (grilled 2026-11-30)

1. Individual issues only; summary issues are read as context.
2. One org-wide search, private repositories only.
3. The agent submits fields; a script checks, cleans and posts them. `gh issue comment` stays refused.
4. The checker's label decides quiet or urgent. Outage alerts are never relayed into a security incident.
5. No cut-off for the backlog: issues already open at go-live are triaged like new ones, one project at a time.
6. Lowest priority: one session at a time, a slot left free, 10 a day, 60 minutes per project.
7. The comment on GitHub is the record that an issue is triaged. Delete it to triage again.
8. No Dependency-Track key and no web access.
9. Fixed fields: severity, reachability, recommended priority, urgency, fix options.
10. Own `security_triage` section; the gateway host's existing `gh` login.
11. Drills before a separate pull request enables it.

## Deviations from the plan

- A conversation's origin is `outage` or `security`. The plan said `nagios`, but people start outage conversations too.
- `/incident drill alert` never relays, so it cannot show the separation in decision 4 by itself. A test does (`test_outage_alerts_are_never_relayed_into_a_security_incident`).
- A quiet session keeps a hash-chained log like a `/sre` question's. The plan did not ask for one.
- `context` cuts each body so a whole batch fits one tool output; `--issue` gives one in full.
- Session code that other modules now share moved out of `gateway.py` (`naming.py`, `notices.py`), which was at pylint's module limit. The driver factory's type moved to `agent.py`.
- `fix_pr_authors` is configuration, because the dependency bot's account differs by site.
- A `/sre` question can be refused while a security session runs, as only two sessions exist.

## 0.29.1: evidence rules, from the drills

Drills on real findings showed two weaknesses. The agent spent its searches on piped commands the policy refuses, and it discounted the checker's exposure because an ingress had an internal name. Now:

- the agent is told which directories it may read, and that each call is one plain command;
- exposure comes from the issue's table, is shown in the comment, and the agent takes it as given;
- "not present" or "not reachable" with low confidence is posted as unknown, as it already was without evidence.

## 0.29.3: a triage that dies before its record

An outage triage hit the usage limit before opening a record. With no record nothing could end it, so it counted as an open outage across a restart and held back every security session. Now:

- an unattended triage with no record, no responder and no agent running stops counting as open after 60 minutes without work, and the hub is told once;
- a refused security drill says what is in the way.

The alert such a triage was started for stays recorded as seen, so it does not start another by itself. The hub notice says it has not been looked at.

## 0.29.4: promotion stays private

Promoting a security triage used the ordinary path, which opens an issue on the site's tracker. That can be a public repository. Now:

- `promote` keeps a security record where it is and labels it `security-incident`;
- a security conversation, also after a responder joins, can write issues and pull requests only in repositories the site lists as private;
- `create-pir` asks before writing anything about such an incident;
- records opened before this version are marked when the gateway starts.
