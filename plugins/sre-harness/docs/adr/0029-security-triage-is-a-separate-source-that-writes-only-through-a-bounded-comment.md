# Security triage is a separate source that writes only through a bounded comment

The vulnerability checker files issues in private repositories (homelabia#267). This records how the harness triages them with nobody watching.

**It is a second source, not a kind of alert.** A finding is not an outage: it lasts for weeks, and nothing is broken. So it has its own section, poller and limits beside `runner`, and its conversations carry an origin. Outage alerts are never relayed into a security incident, and an open one never stops an outage triage starting. Without that, a vulnerability left open for days would swallow the alerts ADR 0018 relays into "the open incident". It runs only when no outage is being worked and a session is left over.

**Held only while worked** (amended 2026-12-04, 0.33.0, homelabia#444). "No outage open" let one record, left open for two days as alerts kept joining it, stop all security triage. An outage now holds security triage back only while it is being worked: a turn running or waiting, or activity within `outage_quiet_minutes` (default 30, the same as the idle time after which its agent is parked). An idle open record costs no usage, so holding for it bought nothing. If waiting work is held back for six hours in a row, the hub is told once, naming the outage, and `/sre status` shows it.

**The agent submits; a script posts.** The agent reads advisory text anyone can write, so it gets no general write. Claude Code's permission rules match command prefixes and cannot limit which issue `gh issue comment` writes to. `security_triage.py submit` takes structured fields, and accepts only issues in the batch the gateway wrote for that session's token. It checks each issue again as it is now (open, private, same author, same marker), redacts the text, and breaks mentions, references, links, images and HTML. It then posts one fixed template, or edits its own earlier comment. Links in the comment are ones the script found. The session has no web access, and cannot use the advisory helper, which sends text to a third party.

**The checker's label decides what opens an incident; the model only advises** (ADR 0012). A batch with an issue labelled `priority:urgent` opens one private incident for the project, under the triage-only policy of ADR 0018. Any other batch is quiet: comments and one hub line built from what the script recorded, never from the agent's words. A recommended priority never changes a label.

**The comment is the record that an issue is triaged.** It survives losing the gateway's state, and a person can see it and remove it, which is how an issue is triaged again. Local state holds only attempts, cooldowns and the daily count.

**Private repositories only.** A public comment saying whether a flaw is reachable here would be a disclosure.

**Promotion stays private, for the whole conversation** (added in 0.29.4). ADR 0019's `promote` moves a triage to the site's tracker, which may be public. That would publish open findings. A security record is now promoted in place: same issue, same audit log, the `security-incident` label. The gateway also gives every security conversation, joined or not, the list of private repositories, and the scripts refuse any other issue or pull-request write, so opening or commenting elsewhere is no way round it. The gateway applies the same rule to what it copies itself: messages, images and the record a conversation follows. A person can still publish by hand.

**A responder's session may update its own comments, by approval** (added in 0.30.0). A verdict often changes with what a responder finds, but submitting ends with the unattended turn. The batch is now kept, closed, until the incident's channel is archived. `submit` stays refused. Once a responder has joined, `security_triage.py update` changes named fields of a comment this session posted, and no policy allows it, so each call is one approval request. It takes only what changes because the approval broker refuses a call too long to show in full. The live checks, the cleaning and the "not reachable" rule are the same code. A verdict and its evidence change together, so old evidence cannot back a new claim. It edits and never creates: a deleted comment, a later triage's, or one edited by hand is left alone. The gateway, not the agent, records which incident the comment names. The joined session may read its batch again without asking, so the advisory helper stays denied to it. We rejected one approval for several issues (the card would show a file name instead of the text) and full re-submits (often too long to show).

We rejected a webhook from the issue tracker (an inbound port), a list of repositories (a new private repository's findings would be missed without a sign), and a `triaged` label (anyone can add one with no triage behind it). We also rejected triaging summary issues: they are a person's work queue, rewritten daily.

## Consequences

- Comments appear as the account behind the gateway's `gh` login, as incident records do.
- An injected instruction can at worst produce a wrong comment on the issue that contained it.
- Every session spends the shared usage window, so the daily cap holds urgent batches too.
- While a security session runs, a `/sre` question may be refused for want of a slot.
- The gateway runs it on Claude Code only, until the strict matcher is given the same rules.
