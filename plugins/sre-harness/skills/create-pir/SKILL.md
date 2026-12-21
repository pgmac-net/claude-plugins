---
name: create-pir
description: This skill should be used when the user says "create a PIR", "write a post-incident review", "generate an incident report", "document this incident", "write a post-mortem", "capture this incident", "add a CAST section", "PIR with CAST", or asks for formal incident documentation once an incident is resolved. Writes the review from the incident's timeline, applies Infinite How's root cause analysis (and CAST on request), evaluates runbooks, files action items and raises a pull request.
version: 0.7.0
---

# Create a post-incident review (PIR)

Turn a resolved incident into a review document, end to end: analysis, runbooks, tracked action items, pull request. Do the work; do not describe it.

## Before anything else

1. **Load the site**: `../site-check/references/site-config.md`.
2. **Read the site's `review` procedures** (`incident.procedures.review` in `site.yaml`). They define this site's document template, format rules, file naming, where reviews and runbooks live, how the result is validated, and where action items are filed. This skill defines the steps; where the two disagree on format, the site procedure wins.

`<plugin root>` below is two directories above this skill's base directory.

3. **Is this a security incident?** If the tracking issue is in a private repository, is labelled `security-incident`, or concerns a vulnerability not yet fixed, nothing from it goes to a public repository: not the review, its pull request, runbook changes, action items, evidence or index line. Ask the user which private repository to use, or whether the fix is out and they want a public version. Do not start the steps until they answer.

## Sources, in order of trust

1. **The timeline export.** If the incident was worked with `start-incident`, this is the primary source:

   ```bash
   uv run <plugin root>/scripts/incident.py attach <incident id>    # if it is not the current incident
   uv run <plugin root>/scripts/timeline.py export
   ```

2. **The tracking issue body**: final severity, affected scope, matched runbook.
3. **The conversation**: for reasoning the timeline did not capture. Timeline entries record what happened, not always why.

With no tracking issue, extract from the conversation alone and say so in the document.

## The steps

1. **Extract** metadata (dates, duration, severity, resolution, impact, affected services as catalog names for the `services:` front-matter line), the timeline, one to four root-cause chains, and action items. Collect evidence gathered during the incident, including images the agent shared in chat (`<evidence_dir>/<incident id>/shared-*`; the tracking issue lists each one) and the incident's charts: run `uv run <plugin root>/scripts/chart.py list --incident <incident id>`, write a note for every image under `not_described` (what it shows, what it concludes; for one not drawn by chart.py, its source), then read the charts page with `chart.py page --incident <incident id>`. Match a `discovery` entry to its chart by the title it names (each is unique within the incident; the page heading also shows the short sha256). A chart that backs a `discovery` entry or a root-cause chain goes into the review with its write-up, from the `file` that `list` names or its `shared-*` copy, after you have looked at it and are sure it shows nothing that must stay private: the page is private and the review is not, so restate its text redacted rather than copying it; if the site's `evidence` procedures can still produce something that proves cause or recovery, produce it now, before it expires.
2. **Root-cause** each chain with Infinite How's: `references/infinite-hows.md`.
   - **CAST, optional**: add a CAST section when the user asks. When the timeline shows an automated controller acting or failing to act (self-heal, watchdog, GitOps self-heal, scheduled job), offer it once. It reuses the service's STPA analysis and proposes anything new back to it: `references/cast.md`.
3. **Name** the document by the site's convention.
4. **Write** it against the site's template. Embed evidence where it proves a claim.
5. **Runbooks**: for each chain, decide create, extend or skip, and act on it.
6. **Catalog**: note every place the incident proved the catalog wrong or incomplete (a missing dependency, an `unverified` fact now confirmed or refuted, an uncatalogued Resource). Each becomes an action item.
7. **Action items**: one tracked issue per item, filed where the site's procedure says, each linking back to the review and the incident.
8. **Back-fill** the issue links into the document, and update the site's index of reviews if it has one.
9. **Ship**: validate as the site procedure says, then put the files on a new branch and open a pull request. Never commit to the default branch. Under the chat gateway, commit with `uv run <plugin root>/scripts/gh_commit.py --repo <owner/name> --branch <branch> --message "<message>" <path>...` from the review repository's checkout: one commit, made through GitHub's API so GitHub signs it (run it again to add another), then `gh pr create --head <branch>`. Do not `git commit` and `git push` there: the site's repositories require signed commits on every branch, and a pushed commit is refused (ADR 0038). In a person's own session, branch, commit and push as usual.
10. **Link back**: comment on the tracking issue with the review, the pull request and every action item. Leave the issue open; closing it is a person's decision.
11. **Commit the audit log**: `uv run <plugin root>/scripts/audit.py verify --incident <incident id>`, put its findings in the review (records, self-reported count, approvals, Tier 2 actions run, attempts that never completed, mutations with no approval, capture errors), then `audit.py commit --incident <incident id>` (safe to rerun; it says `pending` or `preserved` if already done). The commit also writes the charts page, `<incident id>.charts.md`, beside the log; after it, no chart can be noted, so do step 1's notes first. Detail: `../start-incident/references/audit-log.md`.

Detail for every step, and the closing checklist: `references/pir-workflow.md`.

## Gotchas

- A review with no action items was either trivial or not investigated deeply enough.
- Action-item priority is not incident severity. A severe incident can produce a low-priority item, and the reverse.
- Do not stop a chain at "the component failed" or "nobody knew". See the stopping rules in `references/infinite-hows.md`.
- Evidence links that expire do not belong in a permanent document. Commit the artefact.
- Step 6 is new to most people and easy to skip. The incident is the best test the catalog ever gets.
- `services:` in the front matter is what the recommendations backlog (`trends.py`) counts. Use catalog names; a PIR without it is matched on tags, and one that matches nothing is reported as unattributed.

## References

- `references/pir-workflow.md` — each step in detail, and the quality checklist
- `references/infinite-hows.md` — the root-cause drilling method
- `references/cast.md` — the optional CAST lens and how it feeds the STPA analysis
- `../start-incident/references/incident-record.md` — timeline entry types and export
- `../start-incident/references/catalog-in-an-incident.md` — reading the catalog
