# SRE Harness: audit verify sees scripts sent to a remote shell

Ticket: pgmac-net/homelabia#736. Design: `plugins/sre-harness/docs/adr/0025-mutation-detection-is-structural-per-simple-command.md`. Versions: sre-harness 0.55.22, gateway 0.39.45.

## The problem

`audit.py verify` lists changes that ran without a recorded approval. It missed changes in a script sent by heredoc to a shell that another command runs:

```bash
ssh host 'sudo -n bash -s' <<'EOF'
umount /data
EOF
```

This is how the `umount` that fixed pgmac-net/incidents#122 was sent. The classifier looked at the remote command, but dropped the fact that it reads commands from stdin, so the heredoc was treated as data. `docker exec -i c sh`, `kubectl exec -i p -- bash`, `watch bash`, `eval bash` and `env -S 'bash -s'` had the same gap.

## What changed

If any command that ssh, a shell, `docker exec` or `kubectl exec` carries reads commands from stdin, the heredoc is now judged as commands. A heredoc to anything else, such as `ssh host cat`, is still data.

Automated security reviews of the commits found more forms with the same effect, fixed here too:

- **`bash -s arg` and `bash /dev/stdin`:** the argument was taken for a script file, so the heredoc was not judged.
- **`bash -euo pipefail -s` and `bash -euo pipefail -c '…'`:** `pipefail` was taken for a script file. Shell options are now parsed in order, with their values.
- **`docker compose exec` and `docker-compose exec`:** the command they run was not judged as `docker exec`'s is, with or without a heredoc. `compose run`, `kill`, `create`, `pause`, `unpause` and `scale` now count as changes.

There is nothing new to run or configure. `verify` may list changes it did not list before. An approval of the whole call, or of the change itself, covers them as usual.

## Measured on past logs

| Logs | Unique commands | Verdicts changed |
|---|---|---|
| 52 merged logs | 2,574 | 0 |
| Laptop's incidents#122 log | 66 | 0 |

The incidents#122 call was already listed, but only for an unrelated `tee`. It now also lists the `umount`.

## Decisions

- **All heredoc forms are fixed together**, not only the three in the ticket, because they share one cause.
- **Pipes are separate** (`echo umount /data | ssh host`, pgmac-net/homelabia#737). The classifier does not track what a pipe feeds a command, and no past log has this form.

## Known limits

- If a carried line has several commands and one of them reads stdin, the heredoc is judged as commands even if another command consumes it. This can list too much, but does not hide a change.
- A heredoc to another interpreter, such as `ssh host python3 -`, is still data.
- A quoted argument that starts with a changing command's name is listed too, such as `echo "umount rc=$?"`. This is not new.

## Deviations from the plan

- The forms from the security reviews were added after the plan was approved.
- Implemented on Opus 5.6 instead of Sonnet, at the owner's request.
- The plan named `kubectl apply` as a heredoc that stays data. It is a change in its own right and stays flagged, so the test uses `kubectl exec -i p -- cat`.
