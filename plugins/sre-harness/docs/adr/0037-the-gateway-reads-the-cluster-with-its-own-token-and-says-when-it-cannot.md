# The gateway reads the cluster with its own token, and says when it cannot

ADR 0036 put the gateway in a container with no cluster credential at all. Before that it used a person's admin kubeconfig: the chat policy denied mutations and secret reads, but the credential itself could do anything, so the limit lived only in the harness's code (homelabia#624).

**The cluster grants the limit, not the harness.** The gateway uses a ServiceAccount of its own, bound to a ClusterRole that reads and nothing else. The role gives `get`, `list` and `watch` on the resources triage reads, and `pods/log`. It never gives secrets, configmaps, `pods/exec`, `attach` or `portforward`, any proxy, `serviceaccounts/token`, RBAC objects, or a write verb. The role lists its resources by name rather than binding the built-in `view` role, because `view` reads configmaps and grows whenever a chart adds an aggregated rule. A resource triage needs and the role lacks fails closed, with a 403 the agent reports, and is added by a reviewed change to the role. `kube_read.py` and the chat policy's kubectl rules stay as a second layer.

**The token is a file; the kubeconfig holds no secret.** Compose mounts the token as the `kube-token` secret, like every other credential, so the gateway scrubs its value from everything it posts. The kubeconfig is configuration: the server, the cluster's CA, a context named as the site's catalog sources name it, and a user whose `tokenFile` is `/run/secrets/kube-token`. It is mounted read-only from the config directory and named by `KUBECONFIG`. A whole kubeconfig as one secret file would defeat the scrubbing, which matches a file's whole value, and the token is only part of it. A kubeconfig in the writable home would let the gateway's own user replace it.

**The token is long-lived and kept by the deployment.** The cluster fills in a `kubernetes.io/service-account-token` Secret, and the site copies it once into its deployment's secret store. The deployment never contacts the cluster, so it still runs while the API is down. To revoke the token, delete the Secret; to rotate it, let the cluster issue a new one and copy that. A bound token renewed by the gateway itself was rejected. It needs a role that can mint the account's own tokens, so a stolen token could keep itself alive, and an outage longer than the token's lifetime would lock the gateway out.

**The cluster is never needed to start, and its state is always said.** The gateway monitors the cluster it reads, so it must come up while that cluster is down. `--check` makes no network call: it reports only whether a kubeconfig is configured. `/sre status` asks once each time it runs, with `kubectl auth whoami` and a 10-second timeout (3 seconds until 0.47.1, see below). Any authenticated identity may make that call, and its answer names the identity, so it can tell a working token, a rejected one and an anonymous fallback apart. A health endpoint answers anyone, so it could not. The status line is one fixed phrase: no address, URL or raw error text is posted. When `kube_read.py` cannot connect, the agent is told to say the cluster API is unreachable and carry on with monitoring and metrics.

**Remediation gets its own role, later.** When Tier 2 actions exist (`tier2_enabled`), they get a separate ServiceAccount and role with exactly those verbs, and a separate token. The read role never grows write verbs.

## Consequences

- Cluster reads work again in the container, as an identity whose worst case is reading workload state and logs.
- Logs can carry secrets an application printed. The role reads them, as triage must; the gateway scrubs only its own credentials from what it posts.
- A site without a cluster mounts an empty kubeconfig and an empty `kube-token`, and status says `not configured`.
- The token does not expire. Rotation is a person's step, and is recorded in the site's deployment notes.
- Supersedes ADR 0036's "no kubeconfig until homelabia#624".

**Amendment (homelabia#659, 0.47.1): a slow answer is "slow", not "unreachable".** After a reboot of a host with a busy disk, a cold `kubectl` start overran the 3-second cap while the cluster was healthy, and the line said `unreachable (no answer)` until the disk settled. A timeout is not evidence that the cluster is down, so:
- the cap is 10 seconds (kubectl's `--request-timeout`; the process is cut off 2 seconds later);
- both ways of timing out, kubectl's own `i/o timeout` or deadline and the gateway's cap, say `slow (no answer in 10s)`;
- `unreachable (...)` stays for answers that mean it: connection refused, no route, a name that does not resolve, an untrusted certificate;
- the agent is told that a `kube_read.py` timeout means the API is slow, not down: retry once, then say so and look at the load of its own host; refused or unauthorised is still "unreachable, do not retry".

`/sre status` is idle-only and LLM-free (homelabia#397), and its other sources do not wait on this one, so the longer cap only delays that one line.
