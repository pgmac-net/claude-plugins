# sre-harness: live charts view (homelabia#477)

sre-harness 0.37.0, sre-gateway 0.25.0. Design: `plugins/sre-harness/docs/adr/0032-the-live-charts-view-is-the-channel-canvas-rewritten-on-chart-events.md`.

## What it does

While an incident runs, its Slack channel gets a live view of every chart drawn and image posted so far: title and short sha, when it was drawn, whether it was posted (linked when it was), the command that redraws it, the source kind, what it shows and the conclusion. It is the incident charts page (ADR 0031) while the incident is still open.

- **Where:** the channel's canvas, made with the first kept chart and replaced whole on each update. If Slack refuses a canvas (no `canvases:write`, someone else's canvas already in the channel, a plan limit), that channel falls back for good to one pinned message edited in place, capped under the 12,000-character markdown-block limit (newest charts kept, "N earlier chart(s) are not shown here").
- **When:** after a successful `chart.py prom|nagios … --incident` or `chart.py note`, after the gateway posts a shared image, and on open/attach/promote/close. Coalesced: one write running, at most one waiting.
- **Redaction:** each field goes through the gateway's scrub; if the scrub would change it, the field shows `[redacted]`. Source kind only, never a URL. Agent text is escaped (no mentions, links or formatting).
- **Applies:** incident or drill in its own channel; not hub threads, questions, or an unpromoted unattended triage. `SRE_GATEWAY_CHARTS=off` turns it off. Failures go to `status` as the last problem and are retried next event.

## Process

Picked up with pickup-ticket; grilled (5 questions); plan approved on the ticket. Owner picked "canvas, fall back to a pinned message" after confirming the free plan allows one canvas per channel.

## Code

- `gateway/src/sre_gateway/charts_view.py`: rendering, `ChartsView` (applies/refresh, canvas then fallback), `remember_link`, `ChartsMixin`.
- `chat.py`: `CanvasRefused`, `CanvasGone`, four protocol methods; `slack.py` implements them (`conversations.canvases.create`, `canvases.edit` replace, markdown-block message).
- `store.py`: `charts_canvas`, `charts_ts`, `charts_fallback`, `image_links` on the conversation.
- `images.py`: `Outcome.link`; `_on_share` moved from `gateway.py` into `images.SharingMixin` (keeps `gateway.py` under pylint's 1000-line limit) and records the image's link.
- `harness.py`: imports `chart_records`; `changes_charts_view(command)`.
- `scripts/chart_records.py`: `_when` made public as `when`.
- Manifest: `canvases:write`.

## Deviations from plan

- `_on_share` moved into `images.SharingMixin`: not in the plan, needed for the module-size limit.
- Matcher narrowed to `note` and `prom|nagios … --incident`; `list`/`page` with `--incident` change nothing, so they do not refresh.

## After merge

1. Slack app: `canvases:write` added and app reinstalled (owner did this on 2026-12-08, with `canvases:read`, which is not needed).
2. Pin bumps: ansible `vars/sre_gateway.yml` and sre-catalog `SRE_HARNESS_REF` (three workflows); run `sre-gateway.yml`.
3. One drill: canvas made on first chart and edited in place; posted links open; escaped text shows literally in canvas and in the fallback; fallback works when a canvas already exists.
