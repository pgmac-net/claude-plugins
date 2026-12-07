# sre-harness 0.36.0: incident charts page beside the audit log

- Ticket: pgmac-net/homelabia#451 ("SRE Harness: incident charts")
- Follow-up: pgmac-net/homelabia#477 (live view during the incident)
- Design record: `plugins/sre-harness/docs/adr/0031-an-incidents-charts-are-kept-with-how-they-were-made-on-a-private-page-beside-the-log.md`
- Date: 2026-12-07

## What was asked

Charts produced during an incident should be collected on a page, each with text saying how it was created, where it came from, what it shows and any conclusions. The goal is a visual reference and story of the incident, included in the incident's audit files. The page is needed after the incident, not live; a markdown document with the images is enough.

## What was built

- **Chart records.**
  - `chart.py prom|nagios … --incident <id>` (outside chat, the current incident by default) keeps the PNG and a record in the harness state, `charts/<id>/<sha256>.{png,json}`, owner-only.
  - The script writes the provenance: the redraw command with absolute times, the window, the source (metrics backend URL or graph proxy), the title, when it was drawn and the output file.
  - The output line gains `sha256` and `kept_for`.
- **Narrative.**
  - `chart.py note <sha256> --shows … [--conclusion …]` records what an image shows and concludes. For an image `chart.py` did not draw (sargraph, a fetched graph), `--source` and `--title` add its provenance in the agent's words.
  - Text is flattened to one paragraph, redacted and capped (1,000 chars; 200 for a title).
- **Reading.** `chart.py list` shows each image with shown / described / concluded and its file. `chart.py page` prints the page before the commit.
- **The page.**
  - `audit.py commit` writes `<audit path>/<id>.charts.md` beside the log and copies charts never shown into `<id>.images/`.
  - Entries are in drawn order, each with: image, when, shown in chat, how it was made, source, window, sha256, what it shows, conclusion.
  - Gaps read "_not described_". All agent text is Markdown-escaped. The page is rendered again on `--amend`.
- **Shown in chat** comes from the gateway's own copies in `images/<id>/`, which are written only after a successful upload.
- **Read-only sessions.**
  - The gateway sets `SRE_HARNESS_READONLY=1` for sessions under the question rules (a question, a quiet security triage), under both Claude Code and Pi. Under it the scripts refuse `--incident` and `note`.
  - `chart.py note` is withheld from the question rules.
  - Unattended triage may keep charts only for its own record. Under the gateway, the incident must always be named.
- **After commit**, nothing more is kept for the incident. `incident.py gc` removes `charts/<id>/` with the rest of its state.
- **Gateway 0.24.0.** The prompt tells incident sessions to draw with `--incident`, note each image, name charts in their own `discovery` entries, and run `list` before commit.
- **Skills.** `start-incident` covers drawing and noting during the incident. In `create-pir`, step 1 fills the gaps and reads the page, the review restates the charts it uses for a public reader, and step 11's commit writes the page.
- **Docs.** CONTEXT terms (*chart record*, *charts page*), README, gateway README, ADR 0031.

## Decisions (grilled on the ticket)

1. The page lives beside the log in the private audit repo. The public review copies only what it needs.
2. It covers every `chart.py` chart for the incident (shown or not) and every image shown in its chat.
3. The agent writes "shows" and "conclusion" at the time with `chart.py note`. A close-out sweep fills the gaps, and a gap never blocks the commit.
4. The page and the timeline are separate. The agent writes its own `discovery` entry naming a chart. Nothing from the page goes to the public issue automatically.
5. Scope: not live (#477), no backfill, no question charts, no site schema change.

## Process

pickup-ticket: grilling (5 questions), plan posted to the ticket and approved. Implemented on Opus in a worktree on branch `451-incident-charts`.

Checks:
- Plugin: pytest 1268 passed, 13 skipped. ruff check, ruff format and pylint each exit 0.
- Gateway: pytest 433 passed; pylint exit 0.
- `validate_site` on the template passes. `check_identifiers` is clean.
- Against the private denylist, hits in touched files are `homelabia#NNN` references (the existing convention) and pre-existing test lines only.
- A sample page was rendered and read (one drawn chart with notes, one shared sargraph with an undescribed gap).

## Deviations from the plan

- **No `share.py --source`.** The source of an image `chart.py` did not draw goes through `chart.py note --source` (and `--title`). `share.py` is the security-reviewed path the gateway trusts and names no incident under the gateway, so it stays unchanged.
- **No "shown" flag written at share time.** "Shown in chat" is read from the gateway's own post-upload copies, so nothing the agent runs can set it.
- **Small gateway behaviour change, not prompt text only.** Question-rule sessions now get `SRE_HARNESS_READONLY=1`. Without it, a read-only question could have written to an incident's records with `--incident`, because `chart.py` is allowed wholesale.
- **Added `chart.py page`.** `create-pir` gathers evidence (step 1) before the audit commit writes the page (step 11), so the review needs to read it earlier.
- **Writes are refused once the log is committed.** A note written after the commit would never reach the page.
- **Provenance is redacted too** (automated security review on the first push). Every string the script records (query, command, title, source) is redacted with the site's credential variables, and the backend and proxy URLs are stored without user info.
- **Records keep the output file path,** so the review can copy a chart that was never shown; the agent cannot read the harness state.

## Rollout (owner)

1. Merge the claude-plugins PR.
2. Bump `SRE_HARNESS_REF` in the three sre-catalog workflows and `sre_gateway_plugin_version` in ansible `vars/sre_gateway.yml`. Merge both, then run `sre-gateway.yml` once.
3. Run a drill:
   - draw two charts with `--incident` and share one;
   - note both;
   - close, then `audit.py commit`;
   - on the audit PR, check `audit/<id>.charts.md` and both images in `<id>.images/`;
   - check that `/sre` with `chart.py … --incident` is refused.
