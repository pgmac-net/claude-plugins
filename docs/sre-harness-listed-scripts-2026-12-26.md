# Harness scripts run without asking in a joined line (homelabia#730)

2026-12-26, sre-harness 0.55.8, gateway 0.39.31. Decision record: ADR 0040, amended.

## What changed

Most harness scripts already ran without approval as one plain command. They asked when the agent added a pipe or a second command. Now a script the session may run alone may also be piped or joined:

```
uv run <scripts>/chart.py nagios web 'Root partition' -o /tmp/x.png 2>&1 | tail -5
uv run <scripts>/timeline.py due --incident example-7; date -u
```

Each session keeps its own limits. A question still cannot write a record, and an unattended triage cannot close, promote or commit one.

New on the allow-list, all reads: `alerts.py check`, `autonomy.py list`, `budget.py nagios`, `catalog_sync.py --check` and `--check-live`, `stpa.py check` and `findings`, `trends.py`, `incident.py show` (the same as `status`), and `--help` of each script but `security_triage.py`.

## What still asks

| Call | Why |
|---|---|
| `audit.py record` | An agent could credit its own change with an approval |
| `incident.py open`, `attach`, `promote`, `close`, `dismiss`, and `share.py`, in a joined line | The gateway follows them by their output and exit status. Alone they run |
| `autonomy.py run` in a joined line | It changes a system. Alone it runs, under its own limits |
| Anything piped into a harness script | It could post text nobody has seen |
| A pipe into `python3`, `jq`, `sh`, `tee` or a file | Not a read |
| `$`, backticks, loops | The judge does not expand them |
| `--site`, or `timeline.py export --out`, in a joined line | Another site, or a file to write |

## How it is recorded

The chat line and the audit log say `allow-listed harness script: chart.py; read-only: tail`. A line made only of reads still says `read-only: ...`.

## Turning it off

`chat.auto_approve_reads: false` in `site.yaml`, as before, turns off every automatic approval of a shell line.
