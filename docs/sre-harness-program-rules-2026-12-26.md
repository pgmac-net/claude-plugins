# Rules for programs that both read and write (sre-harness 0.55.26)

Ticket: pgmac-net/homelabia#741. Found by: pgmac-net/homelabia#740. Decision record: `plugins/sre-harness/docs/adr/0025-mutation-detection-is-structural-per-simple-command.md`.

## What changed

`audit.py verify` reports changes that ran without an approval. It passed some programs because it had no rule for them. These now count:

| Program | Counts as a change | Still only reads |
|---|---|---|
| `kubectl` | `run`, `debug`, `expose`, `autoscale`, `certificate approve` and `deny`, `cp` into a pod | `cp` out of a pod |
| `systemctl` | `reset-failed`, `set-property`, `set-default`, `daemon-reexec`, `edit`, `revert` | `status`, `is-failed` |
| `find` | `-delete`, also after an `-exec … \;` | a search |
| `curl`, `wget` | a request that writes, one held in a file, or a download into a system folder | GET, HEAD, and Prometheus queries sent as POST |
| `psql`, `mysql`, `mariadb` | a statement that writes, or SQL from a file or stdin | `SELECT`, `SHOW`, `EXPLAIN`, `\d` |
| `scp`, `rsync` | copying to another host or into a system folder, `--remove-source-files` | copying from a host, `rsync --dry-run` |
| `cp`, `install` | writing into a system folder such as `/etc` | copies elsewhere |
| `crontab`, `sysctl` | setting, loading or removing | listing |
| `useradd`, `usermod`, `passwd` and similar | always | `passwd -S` |
| `argocd` | `app sync`, `app delete` and other writes | `get`, `list`, `diff`, `wait` |
| `gh` | `pr merge`, `workflow run`, `api` writes, every `delete` | everything else |

## Decisions

- **`gh` comments, edits, creation and closing do not count.** They are how an incident is written up, and each would need an approval.
- **What the line does not show counts**, for example `curl -X "$METHOD"`, `cp app.conf $DEST` or `psql -f fix.sql`.
- **No model at `verify` time.** Text in a command can steer it. An occasional offline sweep is enough to find missing rules.

## Found on the way

A command after `\;` in a `find` was not judged, so `find … -exec echo {} \; -exec rm {} \;` passed. It is now reported.

## Follow-up: 0.55.27

Ticket: pgmac-net/homelabia#742. Automated review of the first change left four gaps, now closed:

- **Declarations with bare names.** `export A=stop B; systemctl $A web` passed, because no value was recorded when the line also listed a bare name. This held for `declare`, `typeset`, `readonly` and `local` too, and for any variable. It was in older code.
- **`HOME+=` and `HOME[0]=`** now count as setting `HOME`, so it is no longer trusted as a safe destination.
- **`mysql --te`**, the shortest form of `--tee`, is recognised.
- **`\copy` with an escaped quote or a comment** counts, because where the quoted text ends cannot be told.

## Not seen

- A redirect into a system folder: `echo x > /etc/app.conf`.
- A copy to a relative path after `cd /etc`.
- `gh` writes outside the list above, such as `gh secret set` and `gh repo edit`.

## Effect on a site

A `chat.allow` rule whose command now counts as a change is refused by `validate_site.py`. Approve such a command per call, or list it in Tier 2.
