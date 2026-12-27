# The gateway reaches hosts as its own user, and the approver is the limit

Since ADR 0036 the gateway has had no SSH key, so its agent handed every step on a host to a person. homelabia#743 asks for an SSH identity of the gateway's own. ADR 0042 said that would reopen its decision, and named a preferred shape: a key each host forces to run one read-only program.

**The gateway gets a host access identity: one user, with one key that only the gateway holds.** People, ansible and CI keep their own logins, so a host's log says which of them acted, and revoking the gateway breaks nothing else. The site names the user per host. It may be an account the host already has, where the operating system does not keep added ones.

**The approver is the limit, not the host.** ADR 0042's rule stands: a command over `ssh` in an incident always asks, and in a question or a triage it is refused. The host itself accepts whatever the user may do, which on the first site is `sudo` without a password. This is weaker than ADR 0042's forced command, and it is accepted for these reasons:

- Most past requests over ssh needed root or a vendor tool (ADR 0042 counts them), so a small fixed set of commands would leave most of the work with a person.
- What the set should hold is not known until the gateway has used SSH for a while. The audit log will show it.
- The user, its `sudo` rule and its key options are per-host settings, so a host can be tightened later with no change here.

**What still limits it on the host.** Each key line carries `restrict` (no forwarding) and `from=` (the gateway's address only). A copied key is then useless from another machine. Neither stops misuse from the gateway's own host.

**The key is a secret file like the others.** It is made on the gateway's host and never leaves it. The agent runs as the gateway's user, so a command could read it, as with every other credential in the container. The chat policy denies the path to the file tools and the read-only judge, and the gateway redacts private keys and the file's own value from what it posts.

**The hosts are read-only configuration.** The client configuration and the pinned host keys are mounted read-only, outside the writable home. A host the site does not list has no pinned key, and one whose key changed no longer matches: both are refused, never accepted on first use. ssh reads `~/.ssh/config` before either file, so an empty read-only mount covers `~/.ssh`: the agent cannot weaken a later command where the approver would not see it. An approved command could still override this with `-o` or `-F`, and the approver sees that in the command.

**Consequences:**

- Three new files must exist before the container starts: `ssh-key`, `ssh_config` and `ssh_known_hosts`. A site without SSH access writes them empty.
- Reinstalling a host changes its key, and the gateway refuses it until the site updates the pin.
- An approval for a command over ssh can now change a host, where before the command failed. Approvers must read it as a root command.

**Rejected alternatives:**

- **Share the login ansible uses.** Its key would then be held in several places, and no log could tell the gateway from a play.
- **Hold the key in an agent process under another user**, as the token minter holds the App's key. The agent could still use the key through the socket, and `from=` already makes a copy useless elsewhere. It adds a service for little.
- **Build the forced-command reader now.** Still the better limit, and left for its own ticket once the audit log shows what it should allow.
