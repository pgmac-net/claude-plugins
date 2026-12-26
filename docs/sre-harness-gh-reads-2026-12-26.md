# `gh` reads: the token kept from filters, and pipes allowed (homelabia#734)

2026-12-26, sre-harness 0.55.9, gateway 0.39.32. Decision records: ADR 0038 and ADR 0040, amended.

## The token

`gh issue view`, `gh issue list`, `gh pr view` and `gh pr list` run without an approver. Their `--jq` filter can read `gh`'s own environment, and in the gateway image that holds the GitHub App's token. The `gh` shim now refuses any filter that names `env` or `ENV`, with exit status 5:

```
gh: a --jq filter may not read the environment (env, $ENV)
```

This holds for every `gh` call in the image, an approved one too. A field such as `.environment` is not affected. For a field that is really called `env`, leave out `--jq` and read the JSON.

## Pipes

The four reads may now be piped or joined without asking:

```
gh issue view 7 --repo example-net/site --comments 2>&1 | tail -30
```

In a line they need `--repo owner/name` (or a full github.com address), and only options that read. `--web`, another host, `gh api` and every `gh` command that writes still ask.

## `alerts.py check`

It is off the allow-list. It needs the alert source's login, which the gateway keeps from the agent, so it could only fail.
