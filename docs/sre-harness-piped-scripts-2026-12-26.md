# SRE Harness: audit verify sees what a pipe or redirect feeds a shell

Ticket: pgmac-net/homelabia#737. Design: `plugins/sre-harness/docs/adr/0025-mutation-detection-is-structural-per-simple-command.md`. Versions: sre-harness 0.55.25, gateway 0.39.48.

## The problem

`audit.py verify` lists changes that ran without a recorded approval. It judged a script sent to a shell by heredoc, but not one sent through a pipe or a redirect:

```bash
echo umount /data | ssh host
curl -s https://example.test/fix.sh | bash
ssh host < fix.sh
```

## What changed

- **Commands the line shows are judged.** This covers `echo`, `printf`, and a heredoc or here-string through `cat`, also when a plain `cat` or `tee` passes them on. `echo 'df -h' | ssh host` is not listed.
- **Commands the line does not show are listed**, with the pipeline that ran them, because the log cannot say what they did. This covers a file, a download, or a filter such as `base64 -d`.
- **Groups work too:** `{ … }`, `( … )`, `if`, `for`, `while` and `case`, on either side of the pipe.
- **Here-strings are read properly.** `cat <<< 'umount /data'` was listed before, and is data.
- **Input reaches a shell in other ways too:** `exec < file`, `> >(bash)`, `x=$(bash)` and a function defined on the line (`r() { ssh host bash -s; }; r < fix.sh`).
- `source /dev/stdin`, `sudo -iu root`, `doas -s`, `csh`, `ssh host -p 22` and `kubectl exec pod sh` without `--` count as shells that read commands.
- **A variable keeps every value it may hold.** `A=stop; test -f x && A=status; systemctl $A web` is listed, because the condition may not have been met.
- `bash 3< file` is not listed: only a redirect of stdin feeds the shell.

An approval covers a listed pipeline when it names the pipeline or the whole line. The pipeline includes the files its stages read, so an approval of `cat < a.sh | bash` does not cover `b.sh`. An approval of `bash` alone covers neither.

The code that splits a line into commands moved from `shell_mutations.py` to `shell_split.py`, because the module had grown past the size limit. `shell_feeds.py` is new.

## How it was checked

- No verdict changed from 0.55.24 on 2,649 past commands.
- Random shell lines were run in real `bash`, where the only change available was a harmless stand-in for `umount`. The classifier flagged every line that ran it, and never listed fewer changes than ran.
- A security review of the change ran twice before the pull request was opened. It found nine ways that an earlier draft could hide a change that 0.55.24 listed, such as `{ cat <<EOF … EOF; echo 'umount /data'; } | ssh host`. All are fixed, with tests.
- Automated reviews of the pushed commits found eleven more problems, also fixed with tests. Seven were in how a heredoc's variables, backslashes and substitutions are read. The others were values of a variable that multiplied without end, an approval of one value that covered another, a variable set on the line but not filled in inside a heredoc, and an `exec < file` that a later `exec` could hide.

## Decisions

- Commands the log does not show are reported, not left out. The owner decided this on the ticket.
- `bash fix.sh` is still not listed. Its content is not in the log either, but the script is named, and people run test scripts that way.

## Known limits

- Input that becomes part of a command, such as `xargs sh -c '{}'`, and other interpreters, such as `… | python3 -`, are not judged.
- `bash <(curl …)` and `source <(curl …)` are not listed. The script is an argument there, and `source <(kubectl completion bash)` is everyday use.
- `coproc bash` is not followed.
- A verb that only an expansion holds is not seen, as before: `systemctl ${A:-stop} web`, `systemctl $1 web`, or `for A in stop; do systemctl $A web; done`. This is the same on the line itself and in a heredoc.
- zsh gives a shell both its pipe and its redirect (`echo … | bash < file`). Only the redirect is judged, as in bash.
- Some harmless lines are listed, such as `env echo date | bash`, because only the plain forms above are read as text.

## Deviations from the plan

- The plan left out a shell inside a loop fed by a pipe (`… | while read x; do bash; done`). It is covered, because `if` and loops had to be read as groups anyway.
- The security review led to changes outside pipes and redirects: variables that keep every value they may hold, options after the host for `ssh` and after the pod for `kubectl exec`, and `sudo -iu root`.
- `shell_split.py` was not planned. The module had passed pylint's size limit.
