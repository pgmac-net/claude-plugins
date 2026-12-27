# A command over ssh always asks, until the far host can enforce the limit itself

ADR 0040 lets the gateway run a shell line without asking when its judge finds that the line only reads. It left out `ssh <host> '<command>'`, and homelabia#664 asked whether remote reads could be judged too. They will not be: `ssh` stays off the judge's table, whatever the remote command is.

**It would save almost nothing.** One site's audit logs hold 48 approval requests for an ssh command: 44 reads and 4 mutations. (The ticket counted 45.) Judged as if it were local, the remote command passes today's table in 1 of the 48, and in the same 1 if `sudo` is ignored. The rest are not plain reads of files:
- 38 of them use `sudo`.
- 29 of them run `kubectl` on a cluster node, 21 of those through `exec` into a pod.
- The others are mostly the storage controller, container runtime and database command-line tools, `journalctl` under `sudo`, and `sar`.

To pass more of them, the judge would have to rule on root commands and on commands carried two shells deep.

**The path checks do not carry over.** They are what makes a local read safe: a path is resolved through symlinks, a glob is expanded and every match checked, and a directory tree is scanned for denied files. All of that reads the gateway's own disk. For another host the judge could only compare text with the deny rules, so a link with an innocent name that points at a secret would pass. The deny rules are also written for the gateway's home and secrets, not for what is secret elsewhere.

**The gateway has no SSH identity.** Since ADR 0036 it runs in a container with no SSH key mounted, so the rule would have nothing to act on. *It has one since ADR 0046, which keeps this decision: a command over ssh still always asks.*

**What would reopen this.** The gateway being given an SSH identity again. Then the host enforces the limit, not a parser on the gateway: a dedicated user, whose key is forced to run one program that offers a small, fixed set of read verbs (a unit's journal, a day's `sar`, a controller's status). ADR 0037 made the same choice for the cluster, where the ClusterRole is the limit and the harness's own rules are only a second layer, and the VM write probe already uses a forced command. The gateway could then allow that key's calls because the worst case is known on the far side.

**What does not change.**
- An ssh command in an incident goes to an approver. In a question or a triage it is refused, like any other call outside the allow-list.
- `chat.allow` may still name an ssh command. That is the site's own reviewed decision, about a whole rule, and `validate_site.py` warns about it (ADR 0013). The judge never reads it.
- Mutation detection still opens the remote command (ADR 0025). It decides what the audit log calls a change, not what may run.

**Tested.** `test_read_only.py` lists the shapes seen in the logs and the ssh options that forward, proxy or read another configuration; every one asks. The scrubbed replay blanks quoted remote commands, so `test_read_only_replay.py` checks only that each historic ssh request still asks.

**Rejected alternatives:**
- **Parse the remote command under the same rules, with the ssh options pinned and the hosts listed** (the ticket's sketch). It is a second quoting layer on a security boundary, with path checks that cannot see the disk they judge, for 1 request in 48.
- **Add `sudo`, `kubectl exec` and the vendor tools to the table so that more would pass.** Each runs as root or carries another command, and each has verbs that change things.
- **Build the host-side reader now.** It is the right shape, but it is an access project: a key, a user and a program on every host. It needs its own ticket and a reason to give the gateway SSH again.
