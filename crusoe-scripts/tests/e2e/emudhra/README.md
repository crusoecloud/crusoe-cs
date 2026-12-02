# e2e for `cmk-emudhra-ca-fix.sh`

Two tiers, split by what they need:

| Tier | Command | Needs | CI? |
| --- | --- | --- | --- |
| offline | `python3 run.py offline-all` | bash only (helm/kubectl are stubbed) | **yes — every push** |
| real cmk | `python3 run.py cmk-fleet [--delete]` | the `crusoe` CLI, a real cluster budget | no — laptop only |
| version matrix | `python3 run.py cmk-matrix [--versions …]` | the `crusoe` CLI, several billed clusters at once | no — laptop only |

## Offline (the CI tier)

Stubbed `helm`/`kubectl` on `PATH`; asserts on the script's output and
exit codes. Pins the behaviors the review cycles established:

- `offline-patches` — the six CA-bundle add-ons' patch invariants
- `offline-upgrade-happy` — CSI upgrade + Watch Agent reinstall, from → to
- `offline-refusals` — failed release, private registry, pinned tag
- `offline-values-fail-closed` — a failed values read changes nothing
- `offline-ondelete` — OnDelete pods behind vs. an incomplete rollout
- `offline-manual-block` — manual steps collected before the summary
- `offline-message-format` — labelled from → to messages
- `offline-dry-run-inert` — a full `--dry-run` makes zero mutating calls
- `offline-lb-discovery` — mirrored controller refused; forged image dropped
- `offline-autoscaler-container` — renamed container resolved; absent reported

Run one: `python3 run.py <scenario>`. List: `python3 run.py list`.

## Real CMK (laptop only)

`cmk-fleet` creates a throwaway CMK cluster (shape and defaults: the
`DEFAULT_*` constants in `e2e.lib.cmk` — one source of truth; c1a.4x
× 3 nodes today: 4 vCPU/node because 2 vCPU nodes starve the 3-replica
add-ons' rolling restarts, and 3 nodes because a 2-replica
anti-affinity rollout deadlocks on 2), runs the phases, and keeps it
by default — a kept cluster is reused by the next run; `--delete`
tears it down on exit instead:

1. `--list` — every present add-on reported
2. pre-fix proof — for EVERY CA-bundle add-on the script targets
   (coredns, konnectivity-agent, kube-state-metrics, cert-manager ×3;
   absent ones are skipped), the live image's CA bundle is extracted
   (docker create + cp; the add-ons are distroless) and the Go
   trust-store verifier confirms it carries the distrusted roots
3. `--dry-run` — every present add-on accepted, nothing changed
   (asserted twice: exit 0, and a hash over every Deployment and
   DaemonSet spec is identical before and after)
4. apply — the CA-bundle fix, per add-on CONCURRENTLY (the rolling
   restarts are independent; the harness runs `--only <addon>` in
   parallel with a 2m rollout timeout — a fresh cluster's roll either
   finishes fast or is worth investigating)
5. post-fix proof — for every targeted add-on, the bundle a RUNNING
   pod actually sees (kubectl exec, the mounted volume) verifies
   clean: good public chains still verify, the four distrusted roots
   are gone
6. upgrades — the four version upgrades, concurrently per add-on,
   **only** with `EMUDHRA_E2E_CM_APPLY_UPGRADES=1` (a fresh cluster's
   add-ons may be control-plane managed; the `--list` output shows
   which paths are live)
7. idempotent re-run

The verifiers live under `verifiers/`, one directory per language stack:

| Directory | Stack | Proves |
| --- | --- | --- |
| `golang-verifier/` | `crypto/x509` over `/etc/ssl/certs/ca-certificates.crt` | The bundle the add-ons themselves read — real public chains (Let's Encrypt, DigiCert, Amazon) still verify, the four distrusted eMudhra roots are gone. Chains embedded in `testdata/`, no network |
| `python-verifier/` | stdlib `ssl` | The system bundle inside the Watch Agent stack's images (the file the fix's mount replaces); certifi is the extended patch's job |
| `rust-verifier/` | `native-tls` + `rustls` | The trust stores inside the vector image |

The Python and Rust verifiers run inside the images of the add-ons the
script upgrades — the Watch Agent stack (the CWA reinstall recreates it).

Cluster shape and lifecycle env vars: see the `e2e.lib.cmk` docstring
(`EMUDHRA_E2E_CMK_NAME`, `_LOCATION`, `_VERSION`, `_VM_TYPE`,
`_NODE_COUNT`, `_KEYFILE`, `_TIMEOUT`, `_DELETE`; defaults live in the
`DEFAULT_*` constants — one source of truth). Deletion is
prefix-guarded: the harness refuses to delete any cluster whose name
does not start with its prefix.

## Version matrix (laptop only)

`cmk-matrix` creates one throwaway cluster per Kubernetes version
(default 1.33–1.36), **concurrently**, each in a location that offers
that version (discovered from `crusoe kubernetes versions list` — the
catalogs differ per location group, so the pairing is discovered, not
hardcoded). The unit of concurrency is the whole per-cluster
lifecycle, so the matrix takes one provisioning window. Per cluster
it runs the full `cmk-fleet` scenario, language validations included.
The autoscaler's fixed image is per minor (1.33 has its own line;
1.36 may have none yet — its refusal is itself a valid path to test).

The shared library lives in `crusoe-cs-ansible/tests/e2e/lib/` — the
same foundation the cve-2026-98432 harness uses (retried commands,
bounded waits, the scenario registry). `lib/cmk.py` (cluster
create/credentials/delete) is new and shared: future CVE e2e can use
it unchanged.
