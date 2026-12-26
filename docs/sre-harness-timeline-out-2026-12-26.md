# `timeline.py export --out` writes only where a chart may (homelabia#733)

2026-12-26, sre-harness 0.55.18, gateway 0.39.41.

`timeline.py` runs without approval in an incident and an unattended triage. Its `export --out` option wrote to any path the gateway's user could write to, so an agent could overwrite a file in a site checkout with nobody asked.

From chat, `--out` now takes only a `.md` file under the site's evidence directory or the system temp directory. The path is judged after links and `..` are followed, and a path the chat policy denies is refused. It uses the same check as `chart.py` (`chart.output_path`), and it runs before the tracker is read.

A person running the script outside the gateway may still write anywhere.

The other scripts on the allow-list were read for the same problem. They write only to fixed places, or already use this check. Another site cannot be named to move the evidence directory: under the gateway `--site` takes only the gateway's own site.
