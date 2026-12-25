# sre-harness 0.55.12: a running security triage can be seen (homelabia#725)

- **Ticket:** pgmac-net/homelabia#725
- **Decision records:** amendments to ADR 0039 (the busy file) and ADR 0029 (the hub line), in `plugins/sre-harness/docs/adr/`

## The problem

A security triage that is not urgent runs without a conversation. While one ran, for about five minutes in a drill:

- the hub showed nothing, so the person who started it could not tell whether it had started;
- `sre-gateway --busy` said `idle: nothing in flight`, so a deploy would have gone ahead and cut it off.

## What changed

**In the hub.** Every quiet triage posts a line when it starts: "Security triage of <project> started:" and links to the issues. What happens to it at the end depends on who needs the result:

| How it ended | The started line | New post |
|---|---|---|
| Scheduled, finished | becomes the result | none |
| A drill | "ended, see below" | the result |
| Failed, timed out, or its agent did not start | "ended, see below" | the result |
| Cut off by a gateway stop | adds "Cut off: the gateway stopped." | none |

If the chat refuses the first post or the edit, the result is still posted. If it refuses the new post, the started line becomes the result.

**In `sre-gateway --busy`.** It says `busy: 1 security triage running` and exits 3, from the start until the result is in the hub. `busy.json` has a new key, `triages`: a count, with no project or issue.

An urgent triage has a conversation. Its started line and its turn were already visible, and it is not counted twice.

## Decisions

- **One line edited, not two posts.** Scheduled triages would otherwise add a post each to a channel that is already noisy.
- **A new post where someone needs to see the result.** An edit notifies nobody.
- **The count is read from the running tasks.** Nothing is added and taken away by hand, so no way of ending can leave the gateway busy for good.
- **Marking a cut-off triage may not hold up a stop.** It is the last step, after everything is saved, and is given up after 3 seconds.
- **The deploy play did not change.** It stops on exit code 3 and prints the line it is given.

## Limits

- The guard starts with the deploy after the one that installs it, because the old image answers `--busy` the first time. Run that deploy with no triage running.
- If the gateway is killed, rather than stopped, the line keeps saying "started".
- If writing the batch file fails, no triage starts and the hub is not told. That was so before.

## Checks

`gateway/tests/test_security_visible.py` covers a triage that finishes, times out, does not start, is cancelled (also before it first runs), and one whose post, edit or report fails. It also covers a stop, a chat that hangs during a stop, scrubbing, and an urgent triage. It was not tried against a live gateway before the merge.
