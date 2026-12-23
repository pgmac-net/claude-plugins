# sre-harness: a command over ssh always asks

Date: 2026-12-23. Ticket: pgmac-net/homelabia#664. Decision record: `plugins/sre-harness/docs/adr/0042-a-command-over-ssh-always-asks.md`.

ADR 0040 lets the gateway run read-only shell lines without asking, but left out `ssh <host> '<command>'`. The ticket asked whether remote reads could run without asking too. The answer is no: `ssh` stays off the judge's table.

## Evidence

- The audit logs hold 48 approval requests for an ssh command (the ticket counted 45): 44 reads and 4 mutations.
- Judged as if local, 1 of the 48 remote commands passes today's table, and still only 1 if `sudo` is ignored. 38 use `sudo`; 29 run `kubectl` on a node, 21 of those through `exec` into a pod.
- The judge's path checks read the gateway's own disk (symlinks, globs, directory trees), so for another host they could only compare text.
- The gateway's container has no SSH key mounted, by the deployment documentation and the deployment's files. This was not tried on the live gateway.

## Decision

Three options were put to the owner on 2026-12-23: always ask, extend the judge to parse the remote command, or build a host-side reader now. The owner chose the first.

It is reopened if the gateway is given an SSH identity again. The host would then enforce the limit: a dedicated user whose key is forced to run a small, fixed set of read verbs.

## What changed

- ADR 0042, with pointers from ADR 0040, the gateway README, the glossary and `docs/deployment.md`.
- `test_read_only.py`: 26 ssh shapes that must ask (plain and quoted reads, `sudo`, `kubectl exec`, mutations, and the options that proxy, forward or read another configuration).
- `test_read_only_replay.py`: every historic ssh request in the fixture still asks.
- No runtime code changed, so there is no version bump, image or deploy.

Checked by adding `ssh` to the table for a moment: 29 tests failed, then it was removed.

## Deviations from the plan

- Implemented on Opus, not the Sonnet class the plan named, by the owner's choice.
- ADR 0042 also records that a site may still name an ssh command in `chat.allow`, which `validate_site.py` warns about. The plan did not mention it.

## Follow-up

- pgmac-net/homelabia#697: some site procedures still tell the agent to use ssh.
