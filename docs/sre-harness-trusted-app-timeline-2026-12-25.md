# sre-harness: the gateway's App is a trusted timeline author

Date: 2026-12-25. Ticket: pgmac-net/homelabia#718. Versions: sre-harness 0.55.11, gateway 0.39.34.

An incident's timeline is the comments on its tracking issue. A comment counts as a typed entry only when its author is trusted, because anyone can comment on a public tracker. Since ADR 0038 the gateway comments as a GitHub App. GitHub gives an App's comments the association `NONE`, and the site schema did not allow an App's login in `incident.responders`. So every entry the gateway wrote was read as a plain note:

- the pinned graphic stayed at "Establishing picture";
- `timeline.py due` always counted from when the incident was opened;
- `timeline.py export` lost the entry types;
- the audit log hashes pinned in those entries were not checked.

## Use

List the App in the site's `site.yaml`:

```yaml
incident:
  responders: ["<app name>[bot]"]
```

An older harness rejects this value as an invalid site, so follow this order:

1. Deploy a gateway with sre-harness 0.55.11 or later, and update the plugin wherever else it runs, including any workflow that validates the site.
2. Merge the site change and update the site checkout.
3. Restart the gateway. It reads the list when it starts.

Past incidents are read correctly too, because trust is decided when the timeline is read.

If the App is renamed or deleted, remove its entry: its name can then be taken by someone else.

## What changed

- **Schema.** `incident.responders` accepts a login with a `[bot]` suffix, and nothing else in brackets.
- **Who is trusted.** `timeline.is_trusted` needs an exact login match (ignoring case) and the right account type: `Bot` for a login ending in `[bot]`, and not `Bot` for any other. An unlisted bot, an outsider, and a person who registers the App's name without the suffix stay untrusted.
- **Text copied from chat.** `timeline.defuse` escapes every `<!--`. The parser's marker pattern is built from the same constant, so no defused text can match it. The gateway's tracker applies it to every comment it posts: chat messages, display names, attachment names and image captions. An HTML comment typed in chat is now visible on the issue. Inside a code block it shows as `&lt;!--`.

Listing an App gives it no other power. Who may talk to the agent, and who may approve, are `chat.responders` and `chat.approvers`, which hold chat user IDs.

## Decisions

- **The site lists the App; the harness does not trust "whoever it writes as".** The second works only where the gateway's token is, so an export or audit check run elsewhere would disagree with the gateway.
- **Match by login and account type, not numeric ID.** Nobody can register a login with brackets, and App names are unique while the App exists.
- **Escape a marker, do not refuse the message.** The message must still reach the record.
- **No ADR.** It is easy to reverse and follows the existing trust rule.

## Known limits

- `incident.py promote` does not use the list, so entries the App wrote on an unattended triage are still not carried to the promoted incident. Changing that sends more text to a tracker that may be public, so it was left for the site's owner to decide. A test pins today's behaviour.
- Hashes pinned in the App's entries are checked again. If a log does not match one, `audit.py commit` refuses to commit it, and `incident.py gc --discard-spool` keeps the spool.
- The agent can run `gh issue comment` if an approver allows it, and that text is not escaped. It can already write typed entries with `timeline.py add`.

## Deviations from the plan

- `defuse` is not applied to the text of typed entries. Only a comment's first line is parsed, and there it is always the harness's own marker. Escaping there would also have changed what `promote` copies.
- The `promote` fix was taken out of scope at plan approval.
