# sre-harness: the timeline graphic on the live charts canvas (homelabia#483)

sre-harness 0.39.0, sre-gateway 0.27.0. Builds on the timeline graphic (#450, ADR 0030) and the live charts view (#477/#482, ADR 0032).

## Spike first (real Slack, private test channel, since archived)

- A channel canvas shows a Slack-hosted image from `![alt](<file permalink>)`, including a file the app uploaded without sharing it. The upload reply carries the permalink.
- A deleted file shows on the canvas as a "This file was deleted." card.
- The canvas title and a leading `#` heading both display.

## Changes

- **Timeline on top:** the canvas starts with the timeline graphic by its current file's permalink (`Conversation.timeline_link`). A redraw changes that line, so only the new image shows, in the same place.
- **Old file held:** when the canvas shows the graphic (`ChartsView.shows_timeline`), a replaced timeline file goes into `Conversation.timeline_stale` instead of being deleted. The charts view snapshots that list before each canvas write and deletes those files after the write succeeds; a failed write keeps the old image visible; a file held during a write waits for the next one. With no canvas showing the graphic (view off, fallback), files are deleted at once, as before.
- **Canvas made at open:** with the first timeline graphic, or the first chart if the timeline is off. "No charts yet." until a chart is kept.
- **No heading on the canvas:** its title names it. The fallback message keeps its heading and has no timeline image.
- **Links:** `ChatAdapter.image_link(file_id)`; Slack keeps permalinks from upload replies, else `files.info`.
- **Every timeline redraw refreshes the canvas.**
- **Noting without an approval:** prompt and skill tell the agent to copy the sha256 from `chart.py`/`share.py` output, never `$(sha256sum …)`.

## Process

Picked up with pickup-ticket; spike in real Slack; grilled (4 questions); plan approved; implemented on Opus.

## Deviations from plan

None.

## After merge

Pin bumps, `sre-gateway.yml`, drill: canvas at open with the timeline first and "No charts yet."; after a phase change only the new timeline image, no "deleted" card; a note on a shared image with no approval prompt.
