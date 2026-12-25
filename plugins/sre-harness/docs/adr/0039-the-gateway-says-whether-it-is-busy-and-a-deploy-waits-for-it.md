# The gateway says whether it is busy, and a deploy waits for it

Recreating the gateway container ends every agent turn in flight and drops every pending approval: the approval's future lives in memory, so its buttons go nowhere, and a command that was about to be approved is lost. The ansible play that deploys the gateway recreated it with no regard for any of that, and on 2026-12-21 it did so in the middle of an active incident (homelabia#662). The investigation had to be restarted by hand.

**What is not a problem.** An idle incident is safe to restart under. Its conversation is saved with the agent's session ID, and the next message resumes it. So the gateway counts as busy only when it holds work a restart would lose:
- an agent turn is running (`Session.busy`);
- an approval is waiting for an approver (`ApprovalBroker.open_requests`);
- a `/sre` question is open. Questions are never saved, so a restart ends them.

Any number of idle incidents does not make it busy.

**A quiet security triage counts too** (amended 2026-12-25, 0.55.12, homelabia#725). It runs without a conversation, so none of the three above saw it, and `--busy` said idle for the minutes one ran. `busy.json` now also holds `triages`, how many are running: a count only, never the project or an issue. It is the number of their tasks that are not done, not a tally kept by hand, so a triage that finishes, times out, is cancelled, does not start or fails while posting cannot leave it raised. A triage counts until its result is in the hub. An urgent triage has a conversation and is counted as its turn. A file without `triages` is read as having none.

**The gateway publishes one small file.** `busy.json` in the state directory holds `written` (a Unix time), the ids of the conversations with a turn running, and the counts of pending approvals, open questions and running quiet security triages. It is rewritten whenever one of those changes, and on every 30-second beat of the heartbeat, so a quiet gateway's file stays fresh. It holds no message text, no command text and no chat names: ids are cut to the characters an id is made of, so the line a deploy prints cannot carry anything else. Writing it never raises, because a deploy guard must not be able to stop a turn. From the moment the gateway starts to stop, it says idle: what is still running is about to be cut off anyway, and a turn unwinding afterwards must not mark it busy again.

**`sre-gateway --busy` reads it** and exits:
- `0`, nothing in flight;
- `3`, busy, with a line naming what (`busy: 1 agent turn running (incidents-197), 1 approval pending`);
- `4`, cannot tell.

It reads the file and the heartbeat, makes no network call, and sends no chat message. It believes the file only when the heartbeat is also fresh (under 120 seconds): a gateway that is not beating has nothing running that a restart could cut off, and a file left behind by a crash must not block a deploy for good. A missing, unreadable or stale file is "cannot tell", never "idle" and never "busy".

**The play checks before it changes anything.** `sre-gateway.yml` runs `--busy` inside the running container as its first task. Exit `3` fails the play, naming what is busy and the override. Every other outcome goes ahead: idle, cannot tell, no container yet, or an image from before this release that has no `--busy`. The check runs at the start, not only before the recreate, because the play also fast-forwards the checkouts an agent is reading and writing. `-e sre_gateway_force_restart=true` skips it.

**Rejected alternatives:**
- Asking the gateway over a socket or a chat command. That needs the gateway to be reachable and a new surface to authenticate, and the file needs neither.
- Guarding only the two recreate points. It is more precise, but it needs a dry-run of `compose up` to know whether the container would be recreated, and it leaves the checkouts unguarded.
- Draining on stop (finish the turns, then exit). It would make a restart safe, but it is a much larger change, and a stop that waits on an agent has its own failure modes. Out of scope here.
- Trusting the file with no freshness check. A crash would leave "busy" behind and block every later deploy until someone overrode it.

**Rollout.** The first deploy of the release that adds `--busy` is checked by the old image, which cannot answer, so it goes ahead unguarded. Run that one with nothing in flight. Every deploy after it is guarded.
