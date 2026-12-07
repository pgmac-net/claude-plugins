# sre-harness 0.35.0: pinned incident timeline graphic

- Ticket: pgmac-net/homelabia#450 ("SRE Harness: timeline")
- PR: pgmac-net/claude-plugins#87
- Design record: `plugins/sre-harness/docs/adr/0030-the-timeline-graphic-is-one-pinned-message-edited-in-place-with-redacted-labels.md`
- Date: 2026-12-07

## What was asked

A timeline image for an incident as it moves through its stages. It shows the milestones and the time between them, uses a different colour per stage, and gives brief stats per milestone. It must be an image, posted to the incident's dedicated channel and pinned, and the image must be updated in the pinned message.

## What was built

- **The graphic.** The five phases (Establishing picture → Diagnosing → Mitigating → Verifying → Resolved) are coloured bands on one time axis, in the site timezone, using the Okabe-Ito palette with Resolved in green.
  - Milestones: Detected, each phase change, each `milestone` timeline entry, and Resolved.
  - Each milestone shows T+ from Detected and Δ since the previous one; phase changes also show the severity.
  - The header gives incident, severity, phase and duration, with "as of" / "resolved" in the corner.
  - The legend gives total time per phase. Drills carry a DRILL banner. The image is 3200×1000 PNG.
- **Phase milestones.** `incident.py set --phase` now posts `Phase → X (severity P)` as a `milestone` entry when the phase changes. This gives real band lengths: the issue body's Phase field is edited in place and keeps no history.
- **`scripts/timeline_graphic.py`** (matplotlib via PEP 723):
  - `render --incident <id> -o <png>` is for the agent and people, and is allow-listed in the chat policy.
  - `draw --model <json> -o <png>` is for the gateway and writes only under the temp directory.
- **Gateway 0.23.0** (`sre_gateway/timeline_image.py`):
  - Redraws in the background after a successful open/attach/promote/close, `set --phase`, or `timeline.py add --type milestone`.
  - First render: upload the PNG unshared, post an image-block message (`slack_file: {id}`), pin it.
  - Later renders: `chat.update` the same message to show a new file, then delete the old file. The pin stays and nobody is notified.
  - Fallback if Slack refuses `slack_file` image blocks: upload into the channel, pin, delete the previous message.
- **Config.** On by default; `SRE_GATEWAY_TIMELINE=off` disables it. There is no `site.yaml` change. The Slack manifest gains `pins:write`; without it the message is posted unpinned and logged once.

## Decisions (grilled on the ticket)

1. Stages are the phases; milestones are Detected, phase changes, `milestone` entries and Resolved. Other entry types stay off the image.
2. Redraws are event-only, with no periodic refresh; the image is stamped "as of".
3. One message is edited in place (private upload + `chat.update` + delete old file), with repost-and-pin as the fallback.
4. A standalone script is called by subprocess. matplotlib stays out of the gateway's locked environment.
5. Labels are truncated to 40 chars after the whole line is checked; anything the scrub would change is drawn as `[redacted]`.
6. The graphic applies only to incidents and drills with their own channel. Unattended triage gets one only after promote. Failures are logged and never block the incident.
7. No schema change. The look is fixed in the plugin, colour-blind-safe.

## Process

pickup-ticket: grilling (7 questions), plan posted to the ticket and approved, implemented on Opus in a worktree on branch `450-incident-timeline-graphic`.

Checks:
- Plugin: pytest 1225 passed; ruff and pylint clean (exit 0).
- Gateway: pytest 424 passed; pylint exit 0.
- `validate_site` passes and `check_identifiers` is clean.
- A sample drill image was rendered and inspected.

## Deviations from the plan

- **No site identifier mask on labels.** The plan said "redact_text plus the site mask". The gateway applies no identifier mask to chat (its `_scrub` is `redact_text` with its secrets), and `assist-mask.txt` exists for the advisory helper. Labels therefore get exactly the gateway's scrub. The model is built in-process in the gateway, because its Slack tokens are removed from its environment and a child process could not scrub them.
- **Unattended triage before promotion** is skipped by reading the record's `auto` flag. Auto-triage conversations can also get a channel, so "no channel" alone did not cover it.
- `gateway.py` was at 993 of pylint's 1000-line limit, so the redraw trigger lives in a `TimelineMixin` next to the existing mixins.
- `timeline_graphic.py` is hidden from `srectl`, like `chart.py`.
- The gateway version is 0.23.0, not the plan's 0.22.0: main was already at 0.22.0.

## Rollout (owner)

1. Merge PR #87.
2. Update the Slack app from the manifest (`pins:write`) and reinstall it.
3. Bump `sre_gateway_plugin_version` in ansible, then run `sre-gateway.yml` from ansible master.
4. Drill: open → phase change → milestone → close. Check that the pinned image updates in place, old files are deleted, and the final render shows Resolved. If Slack refuses `slack_file` image blocks, the gateway logs the switch to repost mode.
