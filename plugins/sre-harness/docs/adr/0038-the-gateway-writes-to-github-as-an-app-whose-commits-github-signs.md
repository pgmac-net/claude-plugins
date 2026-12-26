# The gateway writes to GitHub as an App, and GitHub signs its commits

ADR 0036 left the gateway writing to GitHub with a person's fine-grained token: long-lived, held in the gateway's environment, which every agent session inherits, and with nothing but the harness's code stopping it from merging its own pull requests. Its audit commits were local `git commit`s, pushed and unsigned (homelabia#623).

**A writer App, installed on the site's repositories only.** The site creates one GitHub App, `sre-harness-writer`, with repository permissions Contents RW, Issues RW, Pull requests RW and Metadata R, and nothing else: no Actions, Workflows or Administration. It is installed only on the repositories the gateway writes to; for pgmac-net those are sre-catalog, incidents and homelabia. The read-only `sre-harness-reader` App, used by the security probe, is unchanged. One App covers both writes and the gateway's reads in those repositories. Splitting readers from writers was rejected: the agent's own `gh issue create`, for review action items, needs writes anyway.

**Only the token minter holds the key.** The agent runs as the gateway's user, so any file the gateway can read, the agent can too. The key is worth more than a token: it mints new tokens with every permission the App has, until it is rotated. So the key goes to a second compose service, `token-minter`, built from the same image and running as its own user (UID 951, group 950). It is the only service that mounts `github-app-key`, a file owned by 951 with mode 0400. Every 30 minutes it mints an installation token, narrowed to `SRE_GITHUB_REPOSITORIES` and the four permissions. It writes the token to a tmpfs volume: mode 0750 and owned by 951:950, so the gateway's group can read it, and mounted read-only in the gateway at `/run/sre-github`. Two files are replaced atomically:
- `token`, the token alone;
- `token.json`, with no secret in it: the bot's login, the mint time, the expiry, the repositories and the permissions.

A failed mint is retried with backoff (30 s up to 5 min), and the previous token stays until it expires. The agent can still read an hour-long token, as it could the old one; what it can never reach is the key that makes more. Rejected alternatives:
- the gateway minting the token itself, which would hand the agent the key;
- a root systemd timer on the host, which ties the design to one host while the rest is a compose project.

**`gh` reads the token on every call; nothing holds it.** `GH_TOKEN` leaves the entrypoint. The image installs the real `gh` at `/usr/local/libexec/gh`, off `PATH`, and a shim at `/usr/local/bin/gh` that exports the current token for that one call. The shim covers:
- the agent's `gh`;
- the gateway's own calls (`run_gh`, the tracker);
- git, whose credential helper is already `gh auth git-credential`, so no separate helper is needed.

With no token file the shim uses `GH_TOKEN` if one is set, so a site without the App can still run. Scrubbing needs no new code: installation tokens are `ghs_…`, which the redaction patterns already match, so every rotated token is scrubbed by pattern. `/run/sre-github/**` is a denied read in the chat policy, beside `/run/secrets/**`.

A `gh --jq` filter can read `gh`'s environment, and can write the token in a form no pattern matches. The shim refuses a filter that names `env` or `ENV`, for every call (added by homelabia#734).

**Every commit goes through the API, and GitHub signs it.** A local commit pushed with an App token is unsigned: an App cannot hold a signing key. A commit made with GraphQL `createCommitOnBranch` is signed by GitHub as the App and shows Verified. Under the gateway:
- `audit.py commit` stages the log, images and charts page in its worktree, as before. When `origin` is on GitHub, it creates the branch with the REST API and makes one `createCommitOnBranch` holding every staged file, with `expectedHeadOid` set to the worktree's head. When `origin` is anywhere else, it still commits and pushes.
- The create-pir skill's Ship step uses `scripts/gh_commit.py`. It commits named files from the working tree onto a branch other than the default, creating the branch from the base when needed. It refuses paths outside the checkout, links, read-only sessions, unattended triage, and, in a security conversation, any repository not listed as private. The classifier counts it as a mutation, so it needs an approval, as `git push` does.

The 2026-12-21 spike (`scripts/spike_app_commits.py`, removed once it had answered; it is in the history at `3577dcf`) showed:
- API commits are Verified as `sre-harness-writer[bot]`, with a 1.33 MB request in 5 s, and so is the amend;
- a stale head is refused;
- the Git Data API (blobs, trees, commits, refs) is Verified too, so it is the fallback for a commit too large for one GraphQL request;
- a pushed commit is accepted, but unsigned.

A machine user with an SSH signing key was rejected: it costs a seat and a person-like credential, which is what the App removes.

**GitHub enforces the limits, not the harness.** A ruleset on every branch (`~ALL`) of the three repositories requires signed commits. Its bypass list holds the repository admin, the owner, and GitHub Actions, whose report and `slo-history` workflows push to their own branches. The default branch requires a pull request with one approving review. The owner may bypass that; the App may not. A bot cannot approve its own pull request, so the App cannot merge or push to the default branch, although Contents RW would otherwise allow merging through the API. An unsigned `git push` from the agent is refused by GitHub. Both rules live in terraform-github. The repositories already allow only squash merges, so merged commits are signed by GitHub too.

**The state is always said.** `/sre status` shows a `GitHub:` line read from `token.json`, with no request made:
- `token as sre-harness-writer[bot], minted 12m ago, 47m left`;
- `no token (is the token minter running?)`;
- `token expired …`;
- `not configured`.

The gateway waits for the minter to start, not for it to be healthy. With GitHub down at boot, the gateway still starts and says it has no token, as it says the cluster is unreachable (ADR 0037).

## Consequences

- No long-lived GitHub token reaches the gateway. A leaked token lasts at most an hour and reaches three repositories. Revoking the App's key, or uninstalling the App, stops everything at once.
- Audit and review commits are Verified as the App. A commit by anyone else on these repositories must be signed, or come from the owner or Actions.
- The key is rotated by generating a new one in the App's settings, putting it in the deployment's secret store, redeploying, then deleting the old key in the App's settings. Nothing else changes.
- A second compose service, and a second host user, on every site.
- The fine-grained token is deleted once the App is verified.

**Amendment (homelabia#667, 0.49.1): security triage under the App.** The move changed who "we" are on GitHub, and security triage depended on it twice:
- An issue counted as triaged only if its triage comment was the viewer's. Every comment written before the move was the old login's, so every triaged issue looked new, was picked again and given up on after three sessions (28 issues on the first night). `security_triage.triage_authors` in `site.yaml` names logins whose triage comments also count. They are never edited: a new submit on such an issue adds the App's own comment.
- `submit` asked REST `GET /user` who it was. GitHub refuses that to an installation token, so nothing could be posted. It now asks GraphQL's `viewer`, as the search does, and the search asks for the viewer's `__typename` so the App's login keeps its `[bot]` suffix and matches its own comments.
- The security probe counts triage comments by its own `--triage-authors`; the deployment lists both logins there.
