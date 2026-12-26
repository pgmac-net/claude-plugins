# SRE Harness: audit verify reads grouped options

Ticket: pgmac-net/homelabia#738, following #736. Versions: sre-harness 0.55.23, gateway 0.39.46.

## The problem

To judge what `docker exec`, `sudo` or `xargs` runs, `audit.py verify` skips the program's own options first. It got some of them wrong, took an option's value for the command, and missed the change:

- **Grouped options:** `docker exec -itu root app rm …`, `sudo -nu app rm …`, `xargs -0I {} rm {}`.
- **Options that take a value only when it is attached:** `xargs -i rm {}`, `watch -d kubectl delete …`, `nsenter -t 1 -r umount …`. The next word was taken for the value.
- **An option name attached to `-o`:** `zsh -coerrexit '…'`. This one was new in 0.55.22.

`docker pause`, `unpause` and `create` were not counted as changes. Neither were some compose commands in a line that can't be parsed.

## What changed

One function reads options for all these programs, so the first fix covers `ssh`, `sudo`, `docker`, `xargs` and the rest together. In a group, the first option that takes a value ends it: the value is the rest of the word (`-uroot`), or the next word (`-itu root`).

There is nothing new to run or configure. `verify` may list changes it did not list before.

## Fixed in 0.55.24

Ticket: pgmac-net/homelabia#739 (gateway 0.39.47). 0.55.23 read a value attached to an option as more options, so it lost the command after `nsenter -n/proc/1/ns/net` and `docker exec -i=false app`. Reading a group now stops at the first character that is not a letter or digit, and at an option whose value can only be attached, such as nsenter's `-n`.

A test now runs many spellings of the options of every carrier that uses the shared parser, and checks that the exact command after them is found.

## Measured on past logs

No verdict changed from 0.55.22 on the 2,574 unique commands in 52 merged logs, or on the 66 in the laptop's incidents#122 log.

## Decisions

- `docker update` and `docker rename` are not counted. Counting `update` flagged a past timeline note that only mentions `docker update --restart`.
- A test checks every docker and compose verb in both a normal line and one that can't be parsed, so the two lists cannot drift apart.
