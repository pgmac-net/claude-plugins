# sre-harness 0.30.0: updating security triage comments

Ticket: pgmac-net/homelabia#402 (from pgmac-net/homelabia#295) · Branch: `402-update-triage-comments` · ADR: 0029, amended

## Why

`security_triage.py submit` ended with the unattended turn. When a responder's evidence changed a verdict, the issue comments kept saying `unknown` and the new verdict lived only in the incident timeline.

## What it does

After a responder joins a security incident, its agent can run:

```
security_triage.py update --issue owner/repo#N [only the submit options that change]
```

Each call raises one approval request that shows the changed fields. The edited comment names the incident it was updated in. How to use it and its limits: "Security triage" in `plugins/sre-harness/gateway/README.md`.

## Life of a batch

| Stage | submit | update | context |
|---|---|---|---|
| Unattended turn | allowed | refused | allowed |
| Turn over, nobody joined | refused | refused | allowed |
| Responder joined | refused | by approval | allowed |
| Channel archived (issue closed by a person) | refused | refused | refused |

A quiet batch is still removed when its turn ends. A batch whose conversation never opened an incident is removed after 90 days without work.

## Decisions (grilled 2026-12-01)

1. A partial update with one approval per issue. The approval broker refuses a call over 1500 characters, and real comments run from 1292 to 3429.
2. The right ends when the channel is archived, not when the agent closes the incident: the last verdict is often written at close.
3. Edit only. A deleted comment means "triage this again" and stays deleted.
4. The footer names the incident but not the approver: the audit log holds that, and the script cannot verify a name.
5. No migration. Batches from before 0.30.0 are gone, so their comments are corrected by hand.

## Deviations from the plan

- `--reachability`, `--confidence` and `--evidence` must be given together, so old evidence cannot back a new claim. The plan said only fixes are replaced as a set.
- `assist.py` is denied to a joined security session too (it was allowed before): it sends text to a third party, and `context` prints advisory text. Found by the automated review.
- A changed priority drops the old priority's reason.
- The 90-day cleanup and the end at archive are one hourly sweep, which runs straight after the archive check.
- A turn cut off after its incident opened is closed at the next start of the gateway.

## Rollout

1. ansible: gateway pin to 0.30.0.
2. sre-catalog: `SRE_HARNESS_REF` in its three workflows.
3. `/incident drill security <owner/repo#N>` on an issue labelled `security` and `drill`: join, ask for an update, approve it, read the comment.
