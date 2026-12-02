# How To Remove the Distrusted eMudhra Root CAs from CMK Add-ons (CVE-2026-111943)

## Introduction

On 2026-10-20, it was disclosed that the private keys of eight eMudhra intermediate
certificate authorities had been compromised (CVE-2026-111943). The intermediates chain
to four root CAs. Any client that trusts one of those roots will accept a certificate an
attacker issues with the stolen keys.

| Distrusted root CA | SHA-256 fingerprint |
| --- | --- |
| emSign ECC Root CA - G3 | `86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B` |
| AAA Certificate Services | `D7A7A0FB5D7E2731D771E9484EBCDEF71D5F0C3E0A2948782BC83EE0EA699EF4` |
| emSign Root TLS CA - G3 | `7DD78D5F4F13459A83DFF9ABBBA62EDBAF6F2D102BF257FD712F4D9F2746ED8D` |
| emSign Root CS CA - G3 | `F2EDAAFF3D9B701FB4D14C9F285F8C0BAD90FC3BCC1FA07D47F4718EDABA34A5` |

Several CMK add-ons run upstream container images whose CA bundles include **emSign ECC
Root CA - G3** and **AAA Certificate Services**:

| Add-on | Where | Does it use the public trust store? |
| --- | --- | --- |
| CoreDNS | Deployment `kube-system/coredns` | No. Forwards over plain DNS and reaches the API server with the cluster's own CA. Only a `tls://` forward to a public resolver would use it. |
| Konnectivity agent | Deployment `kube-system/konnectivity-agent` | No. Validates its one TLS connection against the cluster CA passed in `--ca-cert`. |
| kube-state-metrics | Deployment `kube-system/kube-state-metrics` | No, in the default configuration. Only `kubeconfig.enabled` pointed at an external API server over a publicly trusted connection would use it. |
| cert-manager (`controller`) | Deployment `cert-manager/cert-manager` | **Possibly yes.** If any `Issuer`/`ClusterIssuer` is an ACME issuer pointed at a public CA such as Let's Encrypt, the controller validates that CA against the public trust store. Internal issuers (for example Vault-backed, which is how CMK's own install is configured) are unaffected. |
| cert-manager (`webhook`, `cainjector`) | Deployments `cert-manager/cert-manager-webhook`, `cert-manager/cert-manager-cainjector` | No. They talk only to the Kubernetes API server. Covered here so the images pass trust-store scans. |

For most clusters this is hygiene: it makes the images pass trust-store scans and removes
a latent dependency on the current configuration, and changes nothing about how the
add-ons run. **cert-manager with a public ACME issuer is the one case where it closes a
real exposure**, so prioritise that cluster if you have one.

This directory covers the **add-on container images**. The host operating system of your
nodes is a separate trust store, remediated by the
[`emudhra_ca` role and `crusoe-distrust-emudhra-ca` chart](../../crusoe-cs-ansible/) in
this repository; the two are independent and both are needed for a fully clean cluster.

The script `cmk-emudhra-ca-fix.sh` applies the fix to every applicable add-on in one go.
For the add-ons above it does so **without changing any add-on's version, configuration,
or Helm values, and without a build toolchain or a container registry.**

Four Crusoe add-ons get the fix only from a new release, because their own code also
trusts the compromised CAs. The script moves each to its fixed version where that is safe
to do unattended (see [Add-ons that need a new version](#add-ons-that-need-a-new-version)):

| Add-on | Fixed version | How |
| --- | --- | --- |
| Crusoe CSI driver | chart 0.10.27 (driver v0.4.21) | `helm upgrade`, keeping your values |
| Crusoe Watch Agent (with the log collector) | chart 0.3.43 | `helm uninstall`, then `helm install` with your values |
| Cluster autoscaler | `1.34.3-crusoe.3` (Kubernetes 1.34, 1.35), `1.33.2-crusoe.9` (1.33) | new image on the Deployment |
| Crusoe Load Balancer Controller | v0.0.48 | new image on the Deployment |

## Does this apply to your cluster?

The script works it out for itself, and you can see its verdict without changing
anything:

```bash
./cmk-emudhra-ca-fix.sh --list
```

For each add-on it looks for the Deployment:

- **Deployment present** — the add-on is yours to change and the script patches it.
- **Not installed** — skipped. cert-manager in particular is optional and absent from
  most clusters.
- **Fix already present** — reported and skipped, so the script is safe to re-run.
- **Not applicable in this mode** — `N/A`. Under `--rollback`, the version upgrades and
  image bumps are not the script's to undo; each `N/A` line prints the exact command to
  go back yourself. Counted separately from `skipped` in the summary.

If an add-on was installed under a non-default Helm release name, its Deployment name
will not match and the script will report it as not installed. Use `--print-patch` to get
the patch and apply it by hand to the Deployment you do have. The script does look up a
Deployment in a different namespace by name, so a cert-manager installed outside the
`cert-manager` namespace is found automatically.

## How the fix works

- A strategic-merge `kubectl patch` on each Deployment adds one init container, one
  in-memory volume, and one volume mount. Nothing else in the Deployment, its ConfigMaps,
  or its Helm release is touched, so customised configuration survives.
- The init container, `filter-ca-certs`, runs on `alpine:3.22` pinned by digest. Crusoe
  verified that image's CA bundle: Alpine 3.22.7, 118 certificates, none of the four
  distrusted roots. The init container copies that bundle into the in-memory volume and
  exits. It installs no packages, needs no network at pod start, runs as an unprivileged
  uid with a read-only root filesystem and no capabilities, and refuses to start the pod
  if the bundle it is about to install is missing or implausibly small.
- The add-on container mounts the volume read-only over `/etc/ssl/certs`, so the process
  sees the clean bundle instead of the one baked into its image.
- For the konnectivity agent the patch also sets the Deployment's rolling-update strategy
  to `maxUnavailable: 1`. That agent as installed carries the Kubernetes default strategy,
  which at three replicas allows zero pods to be unavailable; combined with its hard
  anti-affinity (three replicas on three distinct nodes), no rollout can complete on a
  cluster with exactly three workers. The setting lets one old pod be removed first, and
  is harmless on larger clusters.
- Each add-on rolls one pod at a time, and the script waits for each rollout before
  starting the next. CoreDNS keeps serving throughout, and the API server keeps at least
  two konnectivity tunnels. A long-running `kubectl exec` or `port-forward` session that
  happens to ride the konnectivity agent being replaced is disconnected once and must be
  reopened. kube-state-metrics is a single replica, so Prometheus may miss a scrape.
  cert-manager's webhook briefly shifts to a new pod, so a cert-manager API request made
  during that second may need a retry.
- The patch is keyed on container and volume names. Helm's three-way merge and
  `kubectl apply` both preserve live fields that the add-on's own manifests do not set,
  and none of these charts sets `initContainers`, so the fix carries over routine add-on
  and CMK upgrades. If CMK later ships the same init container built in, the two merge
  into one. Confirm after an upgrade with `--list`.

## Add-ons that need a new version

After the add-ons above, the script checks the four add-ons that need a new release. For
each one it either moves it to the fixed version, reports it as already fixed or not
installed, or **changes nothing and prints `FAIL` with the reason and the next step you can
take yourself** when an unattended upgrade is too risky — inspect the values and re-run
(a private registry or a pinned image tag), fix the stale topology label, or upgrade
Kubernetes first. A `FAIL` means that add-on is still running a version without the fix;
the line itself says what to do next, and the summary repeats any manual steps in one
block before it.

A `WARN` line is different: it marks a case the platform owns (a CMKv2-managed add-on
pinned by the control plane, or an operator that manages its own upgrades). The script
exits 0 when only `WARN` lines fired — the add-on still needs attention, but nothing the
script could do was blocked.

| Add-on | Upgraded when | Left alone (`FAIL`) when |
| --- | --- | --- |
| CSI driver (`crusoe-system/crusoe-csi-driver`) | the release is `deployed` and runs driver v0.4.12 or later | the driver is older than v0.4.12, the release is stuck mid-operation, its values point at a private registry or proxy, its values pin an image tag or digest, a node carries the stale topology label `fs.csi.crusoe.ai/supports-shared-disks=false` (fix the label first — see the manual action the script prints), or the node probe fails (the script needs permission to list nodes) |
| Watch Agent (`crusoe-system/crusoe-watch-agent`) | the release is `deployed` | the release is stuck, its values point at a private registry or pin an image tag or digest, or the cluster runs the older `crusoe-telemetry-agent` instead (WARN) |
| Cluster autoscaler (`crusoe-system/cluster-autoscaler`) | it runs Crusoe's image for the same autoscaler release as the fix | it runs a different autoscaler release, or its image comes from a private registry. Below Kubernetes 1.33 is a FAIL — no fixed image exists or is planned for those versions, so the remediation is a Kubernetes upgrade. On 1.36, where a fixed image has not been published yet, it is a WARN advisory |
| Load Balancer Controller (any namespace) | it runs v0.0.43 or later | it runs a version older than v0.0.43 (later versions rename load balancers and firewall rules), its version cannot be determined, its image comes from a private registry, or more than one copy is installed |

A release that is not `deployed` (for example `failed` or `pending-upgrade` after an
interrupted run) is reported with `FAIL` even when its chart is already the fixed version:
the rollout never finished, so the old pods may still be serving. Re-running the script
does not turn that into `OK`; check `helm -n <namespace> history <release>` and either
roll back or complete the rollout yourself.

The two image updates pin the digest as well as the tag, so a moved tag cannot change what
runs on the cluster.

On a cluster created with CMK's newer control plane (the script recognises it by its
konnectivity agent), the CSI driver, Watch Agent and cluster autoscaler are left alone:
Crusoe pins their versions in the control plane and upgrades them there. The Load Balancer
Controller is one you installed yourself, so it is upgraded on those clusters too.

What to expect during the upgrade:

- **CSI driver.** The controller rolls; existing volumes stay mounted. The node plugin
  pods roll too, unless their DaemonSet uses `updateStrategy: OnDelete` (see below). Mounts
  on a node are kernel mounts and survive a node plugin restart; only new volume attaches
  on that node wait the few seconds the pod is down. **Caveat:** if the chart's own
  DaemonSet template sets `updateStrategy` explicitly, helm's upgrade can revert CMK's
  out-of-chart `OnDelete` to the chart's value and roll those pods anyway — the script
  restores `OnDelete` afterwards and reports any pods left behind, but it cannot undo that
  first roll. If your cluster relies on `OnDelete` for the node plugin, check with Crusoe
  support before upgrading.
- **Watch Agent.** The agent is uninstalled and reinstalled at the fixed chart with the
  same values you set. Metrics and logs pause for the minute or so this takes, and logs the
  log collector had buffered but not yet sent are lost. Your values are saved to
  `./crusoe-watch-agent-values-backup-<id>.yaml` (mode `0600`) before the uninstall, so
  they survive a failed or interrupted reinstall. `<id>` is derived from the cluster's API
  server address, so a backup left by a run against another cluster is never mistaken for
  this one's. The file may contain credentials, so delete it once the reinstall is done. If
  the reinstall fails, the script prints the exact `helm install` command to finish it,
  including any `--kubeconfig`/`--context` you passed. DaemonSets of the release that used
  `updateStrategy: OnDelete` before the reinstall are set back to `OnDelete` afterwards,
  since CMK applies that setting outside the chart and the reinstall would otherwise drop
  it.
- **Cluster autoscaler and Load Balancer Controller.** One replica each, restarted with the
  new image. Scaling and load balancer changes pause for the restart; existing nodes and
  load balancers are untouched. If you installed the Load Balancer Controller with Helm, a
  later `helm upgrade` resets the image to the chart's `latest` tag, which already has the
  fix.

**Manual action for `OnDelete` DaemonSets.** CMK sets `updateStrategy: OnDelete` on some
DaemonSets that run on every node (for example GPU, network, storage and log-collector
agents), so that a chart change never restarts their pods under running workloads. Their
pods move to a new version only when someone deletes them. The script detects this for
every DaemonSet of an add-on, whatever its name, and does not delete those pods itself:

- `--list` and `--dry-run` say when an upgrade will leave such pods behind.
- After an upgrade, if any of those pods still run the old version, the add-on is reported
  with `FAIL` and the number of pods, because they still run the vulnerable version.
- Every step you need to take by hand is repeated under **Manual action needed** just
  before the summary. Replace those pods one node at a time when convenient: delete the
  node's pod and wait for its replacement to be `Running` before the next.

A DaemonSet that rolls its pods automatically but has not finished (for example pods that
cannot be scheduled) is reported separately, with `the rollout … has not finished`, since
deleting pods would not help there.

**Cilium is never upgraded by this script.** Cilium is the CNI — a core
add-on. Per the [add-on lifecycle FAQ](https://support.crusoecloud.com/hc/en-us/articles/51219137692571-FAQ-CMK-Add-on-Lifecycle-and-Upgrades):
Crusoe manages installation and critical upgrades; routine version upgrades
are yours to perform. The release is a standard helm release (the upstream
chart), not control-plane-pinned.
The script reports the running Cilium version against 1.19.10 — the minimum
with the fix — and, when it is older, lists the manual upgrade under
**Manual action needed** pointing at the upstream
[upgrade guide](https://docs.cilium.io/en/stable/operations/upgrade/).
A CNI upgrade is a maintenance-window operation: restarting the CNI resets
in-flight connections, so expect network blips while the DaemonSet rolls
(one minor release at a time; GB/AMD clusters are capped at 1.19.6 and use
a host-bundle procedure instead).

`--rollback` does not undo version upgrades. Those add-ons report `N/A` with the command
to go back yourself (`helm rollback` for the CSI driver, `kubectl rollout undo` for the
autoscaler and the Load Balancer Controller) — and when the release has `OnDelete`
DaemonSets, the `N/A` line and the manual block name them and carry the exact patch
command to set `OnDelete` back afterwards, because a hand-run `helm rollback` is another
template change that reverts it. The same warning follows every hint that sends you to
helm by hand (a failed upgrade, a stuck release, a not-deployed release). The watch
agent is the exception: its fix
was applied by uninstall + install, so there is no earlier helm revision — instead the
rollback performs the downgrade itself: it pulls the pinned older chart and verifies its
sha256 first, and only then uninstalls the fixed release and installs the old chart with
the values backup from the fix's run — the backup is kept after a successful apply
precisely so the rollback has it (delete it yourself once you are satisfied with the
fix). The reinstall restores CMK's out-of-chart `updateStrategy: OnDelete` patches on
whatever DaemonSets of the release carry them (probed by name — nothing is hard-coded),
the same way the apply path does — a
failed restore is a `FAIL` with the exact patch command in the manual block. Without a
values backup — or when the release is not deployed at the fixed chart
(already rolled back, or a backup left over from an interrupted reinstall) — it reports
`N/A` with the reason and changes nothing. Either
way, re-running the script without `--rollback` reinstalls the fixed chart.

## Prerequisites

- `kubectl` with access to the cluster and permission to get and patch Deployments in
  `kube-system`, `crusoe-system` and, if cert-manager is installed, its namespace
  (cluster-admin, which CMK grants to the cluster creator). The Load Balancer Controller is
  customer-installed in any namespace, so finding it needs cluster-wide permission to list
  Deployments; without it that add-on is reported with `FAIL` rather than skipped. The CSI
  driver's stale-topology-label check needs permission to list nodes; without it the CSI
  upgrade is refused with `FAIL` (the script cannot tell whether the label is present).
- `helm` 3.14 or later, for the CSI driver and Watch Agent upgrades. Without it those two
  are reported with `FAIL` and everything else still runs.
- `bash` (the stock macOS `/bin/bash` 3.2 is fine).

**Private clusters.** The init container image is pulled from Docker Hub. If your nodes
cannot reach Docker Hub, copy the image into a registry they can reach and pass it with
`--init-image`. `skopeo copy --all` preserves the digest, so the pin stays intact:

```bash
skopeo copy --all \
  docker://alpine:3.22@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f \
  docker://<your-registry>/alpine:3.22
./cmk-emudhra-ca-fix.sh --init-image <your-registry>/alpine:3.22@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f
```

## Instructions

### Step 1: Get and review the script

Clone this repository or download `cmk-emudhra-ca-fix.sh` from this directory, and make
it executable. To see exactly what will be patched, print a patch:

```bash
git clone https://github.com/crusoecloud/crusoe-cs.git
cd crusoe-cs/crusoe-scripts/emudhra
chmod +x cmk-emudhra-ca-fix.sh
./cmk-emudhra-ca-fix.sh --print-patch coredns
./cmk-emudhra-ca-fix.sh --print-patch cert-manager-controller
```

### Step 2: See what is installed, then dry run

```bash
./cmk-emudhra-ca-fix.sh --list
./cmk-emudhra-ca-fix.sh --dry-run
```

The dry run has the API server validate each patch without applying it. Expect one line
per add-on:

```
Cluster: Kubernetes v1.34.5
Mode:    dry run, nothing will change

OK coredns: patch accepted by the API server (dry run); would roll 3 pods in kube-system
OK konnectivity-agent: patch accepted by the API server (dry run); would roll 3 pods in kube-system
OK kube-state-metrics: patch accepted by the API server (dry run); would roll 1 pods in kube-system
OK crusoe-csi-driver: chart 0.10.27 accepted by the API server (dry run); would upgrade chart 0.10.21 → 0.10.27 (driver v0.4.12 → v0.4.21)
OK crusoe-watch-agent: chart 0.3.43 accepted by the API server (dry run); would reinstall chart 0.3.14 → 0.3.43
OK cluster-autoscaler: image 1.34.3-crusoe.3 accepted by the API server (dry run); would set image 1.34.3-crusoe.2 → 1.34.3-crusoe.3 in crusoe-system/cluster-autoscaler
OK cilium: on 1.19.10, which has the fix (>= 1.19.10)

Summary: 6 would change, 7 skipped, 0 advised, 0 failed
```

### Step 3: Apply

```bash
./cmk-emudhra-ca-fix.sh
```

The script patches each applicable add-on in turn, waits for its rolling restart,
verifies every new pod's init container reported success and that the mount is live, and
prints the result before moving on:

```
coredns: applying
   patched; waiting for the rolling restart (up to 5m)
OK coredns: fixed: 3 pods rolled, clean bundle of 118 certificates mounted over /etc/ssl/certs
...
crusoe-csi-driver: upgrading chart 0.10.21 → 0.10.27 (driver v0.4.12 → v0.4.21)
FAIL crusoe-csi-driver: chart is now 0.10.27 (driver v0.4.21), but these DaemonSets use updateStrategy OnDelete and still run the old version on some pods: crusoe-csi-driver-fs-node (3 of 3 pods). Manual action needed: ...
...
Manual action needed:
  - crusoe-csi-driver: in namespace crusoe-system, for crusoe-csi-driver-fs-node (3 of 3 pods): delete their old pods one node at a time when convenient (kubectl -n crusoe-system get pods -o wide), waiting for each replacement to be Running before the next

Summary: 5 changed, 7 skipped, 0 advised, 1 failed
```

The CSI line above is what a cluster whose CSI node plugin uses `updateStrategy: OnDelete`
shows; it is not an error in the run. See
[Add-ons that need a new version](#add-ons-that-need-a-new-version) for replacing those
pods.

During a roll a new pod may briefly show `Pending` with a `FailedScheduling` event
mentioning anti-affinity. That is expected: the new pod is waiting for an old one on the
same node to be removed, which happens within a minute.

A failure on one add-on is reported with `FAIL` and a pointer to the pod log to inspect; the
script continues with the next add-on and exits non-zero at the end. The old pods keep
serving while a new pod is stuck, so a failed roll does not cause an outage. Use
`--only <add-on>` to retry one add-on after fixing the cause; `--only cert-manager`
selects all three cert-manager components. The version upgrades are named
`crusoe-csi-driver`, `crusoe-watch-agent`, `cluster-autoscaler` and `crusoe-lb-controller`.

### Step 4: Verify (optional)

The script already checks each pod's init log and the mount. To look yourself:

```bash
kubectl -n kube-system logs deployment/coredns -c filter-ca-certs
./cmk-emudhra-ca-fix.sh --list
```

Expect `ca-certs: ok: installed 118 certificates from the pinned alpine 3.22 bundle`.

If your cert-manager uses a public ACME issuer, confirm issuance still works after the
change by watching an existing `Certificate` renew, or by issuing a throwaway one against
your ACME staging endpoint.

## Rolling back

```bash
./cmk-emudhra-ca-fix.sh --rollback
```

Removes the init container, volume, and mount from each patched add-on with a rolling
restart, and reports each result. The konnectivity agent's `maxUnavailable: 1` is
deliberately kept: the rollback is itself a rolling update and would deadlock without it
on a three-worker cluster, and keeping it protects future rollouts of that Deployment the
same way. To restore that Deployment byte for byte as CMK installed it, run this only
after the rollback has finished (changing the strategy alone restarts no pod):

```bash
kubectl -n kube-system patch deployment konnectivity-agent --type strategic \
  -p '{"spec":{"strategy":{"rollingUpdate":{"maxUnavailable":"25%"}}}}'
```

## Later upgrades and removing the fix

- The fix survives routine add-on and CMK upgrades, because none of these charts sets
  `initContainers` and both Helm and `kubectl apply` preserve live fields their manifests
  do not set. Run `--list` after an upgrade to confirm.
- Once an add-on moves to an image that no longer ships these roots, remove the fix for
  it with `--rollback --only <add-on>`.

## Additional Resources

- [eMudhra intermediate CA compromise advisory](https://emudhra.we-have-a-problem.com/)
- [Red Hat RHSB-2026-012](https://access.redhat.com/security/vulnerabilities/RHSB-2026-012)
- [CoreDNS releases](https://github.com/coredns/coredns/releases)
- [apiserver-network-proxy (konnectivity) releases](https://github.com/kubernetes-sigs/apiserver-network-proxy/releases)
- [kube-state-metrics releases](https://github.com/kubernetes/kube-state-metrics/releases)
- [cert-manager releases](https://github.com/cert-manager/cert-manager/releases)
