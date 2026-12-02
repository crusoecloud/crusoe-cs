"""Offline e2e scenarios for cmk-emudhra-ca-fix.sh — no cluster, no
network, no helm/kubectl binaries.

Every scenario runs the script against stub `helm`/`kubectl` shims on
PATH and asserts on its stdout and exit code. This is the tier CI runs
on every push: it pins the behaviors the review cycles established —
the refusals, the fail-closed paths, the OnDelete handling, the
manual-action block, and the message formats.

The stubs are deliberately minimal: they answer exactly the calls the
script makes for the scenario's add-on, and fail loudly
(exit 9, "unexpected call") on anything else, so a refactor that
changes the call shape breaks the test instead of silently passing.

Usage: run.py <scenario> | run.py offline-all
"""

from __future__ import annotations

import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from e2e.lib.scenarios import Registry

REGISTRY = Registry()

SCRIPT = str(Path(__file__).resolve().parents[3] / "emudhra" / "cmk-emudhra-ca-fix.sh")

OK = "OK"
BAD = "FAIL"
SKIP = "SKIP"
WARN = "WARN"


class Harness:
    """One script run with stubbed helm/kubectl in a temp dir."""

    def __init__(self, kubectl: str, helm: str) -> None:
        self.bin = Path(tempfile.mkdtemp(prefix="emudhra-e2e-"))
        for name, body in (("kubectl", kubectl), ("helm", helm)):
            p = self.bin / name
            p.write_text(body)
            p.chmod(p.stat().st_mode | stat.S_IEXEC)
        self.home = self.bin / "home"
        self.home.mkdir()
        # the real chart fixtures, for the stub's helm-pull arm (the
        # script's integrity gate hashes them against its pin)
        fixtures = Path(__file__).parent / "fixtures"
        shutil.copytree(fixtures, self.bin / "chart-fixtures", dirs_exist_ok=True)

    def run(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.home),
            "EMUDHRA_E2E": "1",
        }
        # cwd ISOLATION (found by review, 2026-11-24: the script writes
        # its values backups into the current directory, so a failed
        # reinstall scenario leaked ./crusoe-watch-agent-values-backup-*
        # into the developer's or CI's working directory — and the next
        # scenario then took the interrupted-reinstall branch instead
        # of the path it meant to test)
        return subprocess.run(
            ["bash", SCRIPT, *args],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            cwd=self.bin,
        )

    def result_lines(self, *args: str) -> list[str]:
        """Only the OK/FAIL/SKIP result lines."""
        r = self.run(*args)
        return [ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP))]

    def cleanup(self) -> None:
        import shutil

        shutil.rmtree(self.bin, ignore_errors=True)


# -- stubs ---------------------------------------------------------------

KUBECTL_BASE = """#!/bin/bash
D="$(cd "$(dirname "$0")" && pwd)"
# every mutating call is logged: the dry-run inertness scenario
# asserts this log stays empty after a --dry-run
log_mutating() { echo "kubectl $*" >> "$D/MUTATING.log"; }
case "$*" in
  *"version -o json"*)
      [[ -f "$D/SERVER_VERSION" ]] && cat "$D/SERVER_VERSION" \
        || echo '{"server":{"gitVersion":"v1.34.1"}}' ;;
  *"config view"*) printf 'https://example:6443' ;;
  # TWO different probes carry "kamaji" (found by review, 2026-11-24:
  # one arm answered both, so a CMKV2 scenario also marked every
  # present CA-bundle Deployment as control-plane-owned, and no
  # scenario could test the mixed cases). The cluster-wide CMKv2
  # probe lists by LABEL; the per-add-on ownership probe reads ONE
  # Deployment's label.
  *"get daemonsets,deployments"*"kamaji"*)
      [[ -f "$D/CMKV2" ]] && echo daemonset/kube-system/konnectivity-agent; exit 0 ;;
  *"get deployment"*"kamaji"*)
      for a in $(cat "$D/KAMAJI_OWNED" 2>/dev/null); do [[ "$*" == *"get deployment $a "* ]] && { echo component; exit 0; }; done
      exit 0 ;;
  *"get daemonset konnectivity-agent"*)
      echo "Error from server (NotFound): daemonsets.apps \"konnectivity-agent\" not found" >&2; exit 1 ;;
  *"-n nvidia-gpu-operator get deployment gpu-operator"*)
      if [[ -f "$D/GOP_IMAGE" ]]; then cat "$D/GOP_IMAGE" 2>/dev/null; else echo "Error from server (NotFound): deployments.apps \"gpu-operator\" not found" >&2; exit 1; fi ;;
  *"-n nvidia-network-operator get deployment network-operator"*)
      if [[ -f "$D/NOP_IMAGE" ]]; then cat "$D/NOP_IMAGE" 2>/dev/null; else echo "Error from server (NotFound): deployments.apps \"network-operator\" not found" >&2; exit 1; fi ;;
  *"get deployments -A"*) cat "$D/LB_LISTING" 2>/dev/null || : ;;
  # an absent DS_STATES is an EMPTY listing, not a failed probe (found
  # by review, 2026-11-24: cat's exit 1 made the stub fail, and the
  # script's fail-closed DaemonSet probe then refused every CSI/CWA
  # upgrade in the happy-path scenarios). DS_STATES_FAIL models a real
  # failed listing (RBAC, API blip) for the fail-closed scenarios.
  *"get daemonsets -o jsonpath="*)
      # the release filter IS the logic (found by review, 2026-11-24:
      # the arm answered whatever the annotation filter was, so a wrong
      # key or escaping would list nothing on a real cluster and the
      # run would report OK — no scenario would catch it)
      case "$*" in
        *'release-name=='*) : ;;
        *) echo "unexpected kubectl call (no release filter): $*" >&2; exit 9 ;;
      esac
      if [[ -f "$D/DS_STATES_FAIL" ]]; then echo "Error from server (Forbidden): daemonsets.apps is forbidden" >&2; exit 1; fi
      cat "$D/DS_STATES" 2>/dev/null || : ;;
  # the cilium advisory probe: an absent CILIUM file is a NotFound (the
  # DaemonSet is not installed); CILIUM holds the image reference
  *"get ds cilium -o jsonpath="*)
      if [[ -f "$D/CILIUM" ]]; then cat "$D/CILIUM" 2>/dev/null; else echo "Error from server (NotFound): daemonsets.apps \"cilium\" not found" >&2; exit 1; fi ;;
  # the CSI topology probe: an absent NODES file is an empty node list
  # (success); a scenario that wants a FAILED probe sets NODES_FAIL
  *"get nodes -l fs.csi.crusoe.ai/supports-shared-disks=false"*)
      if [[ -f "$D/NODES_FAIL" ]]; then echo "Error from server (Forbidden): nodes is forbidden" >&2; exit 1; fi
      cat "$D/NODES" 2>/dev/null || : ;;
  *"get deployment cluster-autoscaler -o name"*)
      if [[ -f "$D/CA_PRESENT" ]]; then echo deployment.apps/cluster-autoscaler; else echo "Error from server (NotFound): deployments.apps \"cluster-autoscaler\" not found" >&2; exit 1; fi ;;
  *"get deployment cluster-autoscaler -o jsonpath={range .spec.template.spec.containers[*]}{.name}"*)
      cat "$D/CA_CONTAINERS" 2>/dev/null ;;
  # a CA-bundle Deployment named in CA_BUNDLE_PRESENT is INSTALLED: its
  # probe succeeds and its container list is the add-on's own container
  *"get deployment "*"-o jsonpath={range .spec.template.spec.containers[*]}{.name}"*)
      for a in $(cat "$D/CA_BUNDLE_PRESENT" 2>/dev/null); do [[ "$*" == *"get deployment $a "* ]] && { echo "$a "; exit 0; }; done
      cat "$D/CA_CONTAINERS" 2>/dev/null ;;
  # the has_fix probe (initContainers) and the custom_ca probe
  # (volumeMounts) (found by review, 2026-11-24: both fell into the
  # fail-loud catch-all, whose exit 9 the script's 2>/dev/null read as
  # "no fix present / no custom CA" — so the patch path's own probes
  # were never really stubbed and a refactor breaking them would pass)
  *"get deployment "*"-o jsonpath={.spec.template.spec.initContainers[*].name}"*)
      for a in $(cat "$D/CA_BUNDLE_PRESENT" 2>/dev/null); do [[ "$*" == *"get deployment $a "* ]] && { echo ""; exit 0; }; done
      exit 1 ;;
  *"get deployment "*"-o jsonpath={range .spec.template.spec.containers[?(@.name=="*)
      for a in $(cat "$D/CA_BUNDLE_PRESENT" 2>/dev/null); do [[ "$*" == *"get deployment $a "* ]] && { echo ""; exit 0; }; done
      exit 1 ;;
  # the post-patch mount verification reads the volumeMounts by
  # mountPath; MOUNT_FIXED answers "filtered-ca-certs" (found by
  # review, 2026-11-25: unstubbed, the verification read the mount as
  # missing and the retry scenario could not reach its assertion)
  *"get deployment "*"volumeMounts"*)
      [[ -f "$D/MOUNT_FIXED" ]] && { echo "filtered-ca-certs"; exit 0; }
      exit 1 ;;
  # readyReplicas/replicas BEFORE the catch-all image arm: case takes
  # the FIRST match, so the image arm shadowed them (found by review,
  # 2026-11-24: set_image's apply-mode checks got the image string for
  # both and hit arithmetic errors)
  *"get deployment "*"-o jsonpath={.status.readyReplicas}"*) echo 1 ;;
  *"get deployment "*"-o jsonpath={.spec.replicas}"*) echo 1 ;;
  *"get deployment cluster-autoscaler -o jsonpath="*) cat "$D/CA_IMAGE" 2>/dev/null ;;
  *"-n lb get deployment crusoe-lb -o jsonpath={.spec.template.spec.containers[?(@.name=="*) cat "$D/LB_IMAGE" 2>/dev/null ;;
  *"-n tenant get deployment evil -o jsonpath="*) printf 'ghcr.io/crusoecloud/crusoe-load-balancer-controller:v0.0.47|coredns|kube-system|coredns\nx' ;;
  *"get deployment "*"-o jsonpath={.spec.template.spec.containers[?(@.name=="*) : ;;
  *"get pods"*"-o name"*)
      [[ -f "$D/PODS_LIST" ]] && { cat "$D/PODS_LIST"; exit 0; }; : ;;
  *"get pods"*) : ;;
  *"set image"*"--dry-run=server"*) echo ok ;;
  *"set image"*)
      log_mutating "$@"
      for a in "$@"; do case "$a" in *=ghcr.io/*) echo "${a#*=}" > "$D/CA_IMAGE" 2>/dev/null; echo "${a#*=}" > "$D/LB_IMAGE" 2>/dev/null ;; esac; done
      echo ok ;;
  *"rollout status"*) echo ok ;;
  *"patch"*"--dry-run=server"*) echo ok ;;
  *"patch"*) log_mutating "$@"; echo ok ;;
  # the explicit NOT-FOUND probes the script relies on (a Deployment
  # check that fails means "not installed"): these must exit 1 QUIETLY
  # a CA-bundle Deployment named in CA_BUNDLE_PRESENT is INSTALLED
  *"get deployment "*"-o name"*)
      for a in $(cat "$D/CA_BUNDLE_PRESENT" 2>/dev/null); do [[ "$*" == *"get deployment $a -o name"* ]] && exit 0; done
      exit 1 ;;
  # the CA-bundle add-ons' cross-namespace lookup and DaemonSet check
  # (found by review, 2026-11-24: unstubbed, they fell into the fail-
  # loud catch-all, whose exit 9 the script's 2>/dev/null read as "not
  # found" — so the patch path was never exercised and the fail-loud
  # contract silently didn't hold for it)
  *"get deployment -A"*"--field-selector"*) exit 1 ;;
  *"get daemonset "*"-o name"*) exit 1 ;;
  # the per-POD initContainerStatuses read in the race-safe
  # verification (found by review, 2026-11-25: the gate is the init
  # container's TERMINATED/exitCode 0 status, not the log's
  # readability. INIT_STATUS_FAIL_ONCE models the status lag: the
  # FIRST read fails, the rest report success.)
  *"get pod/"*"initContainerStatuses"*)
      if [[ -f "$D/INIT_STATUS_FAIL_ONCE" ]]; then
        rm -f "$D/INIT_STATUS_FAIL_ONCE"
        exit 1
      fi
      # the REAL kubectl jsonpath shape: the KEY is quoted, the
      # number is not — {"terminated":{...,"exitCode":0,...}} (found
      # live, 2026-11-25: the stub's first shape had a quoted wrapper
      # key the real output never has, so the scenario validated the
      # wrong thing)
      printf '{\"terminated\":{\"exitCode\":0,\"reason\":\"Completed\"}}'; exit 0 ;;
  # the per-POD initContainers read in the post-patch verification
  # (found by review, 2026-11-25: the verification reads each pod's
  # initContainers; unstubbed it fell into the catch-all and the pod
  # was skipped, so the log retry was never exercised)
  *"get pod/"*"-o jsonpath={.spec.initContainers[*].name}"*)
      echo "filter-ca-certs"; exit 0 ;;
  # the init-container log read (found by review, 2026-11-25: unstubbed,
  # it fell into the catch-all and read as "no log" — so the verification
  # retry was never exercised. LOGS_FAIL_ONCE models the kubelet log lag:
  # the FIRST logs call fails, the rest answer the healthy report)
  *"logs "*"-c filter-ca-certs"*)
      if [[ -f "$D/LOGS_FAIL_ONCE" ]]; then
        rm -f "$D/LOGS_FAIL_ONCE"
        echo "Error from server (NotFound): the container log endpoint is not ready" >&2; exit 1
      fi
      echo "ca-certs: ok: installed 118 certificates from the pinned alpine 3.22 bundle" ;;
  # anything else is an UNEXPECTED call shape (found by review,
  # 2026-11-24: the bare `exit 1` read as "not found" for every unknown
  # call, so a refactor that changed a kubectl invocation made the
  # add-on quietly look absent and the scenarios passed testing
  # nothing — the fail-loud contract the module docstring promises)
  *) echo "unexpected kubectl call: $*" >&2; exit 9 ;;
esac
"""

HELM_BASE = """#!/bin/bash
D="$(cd "$(dirname "$0")" && pwd)"
log_mutating() { echo "helm $*" >> "$D/MUTATING.log"; }
a=("$@"); while [[ ${#a[@]} -gt 0 && "${a[0]}" == --* ]]; do
  if [[ "${a[0]}" == "--kube-context" || "${a[0]}" == "--kubeconfig" ]]; then a=("${a[@]:2}"); else a=("${a[@]:1}"); fi
done
case "${a[*]}" in
  "version --template {{.Version}}") echo v3.14.4 ;;
  *"--filter ^crusoe-csi-driver$"*)
      case "${a[*]}" in
        *"--deployed --failed --pending --uninstalling"*) : ;;
        *) echo "unexpected helm list (missing status flags): ${a[*]}" >&2; exit 9 ;;
      esac
      if [[ -f "$D/UPGRADED" ]]; then echo '[{"chart":"crusoe-csi-driver-0.10.27","status":"deployed","app_version":"v0.4.21"}]'
      else cat "$D/CSI_LIST" 2>/dev/null; fi ;;
  *"--filter ^crusoe-watch-agent$"*)
      case "${a[*]}" in
        *"--deployed --failed --pending --uninstalling"*) : ;;
        *) echo "unexpected helm list (missing status flags): ${a[*]}" >&2; exit 9 ;;
      esac
      if [[ -f "$D/ROLLED_BACK" ]]; then echo '[{"chart":"crusoe-watch-agent-0.3.41","status":"deployed","app_version":""}]'
      elif [[ -f "$D/REINSTALLED" ]]; then echo '[{"chart":"crusoe-watch-agent-0.3.43","status":"deployed","app_version":""}]'
      elif [[ -f "$D/UNINSTALLED" ]]; then echo '[]'
      else cat "$D/CWA_LIST" 2>/dev/null; fi ;;
  *"crusoe-telemetry-agent"*) [[ -f "$D/LEGACY_TELEMETRY" ]] && echo "crusoe-telemetry-agent"; exit 0 ;;
  *"list -n"*) exit 0 ;;
  # helm pull: copy the REAL chart fixture (the integrity gate hashes
  # it against the script's pin before any install path). CHART_SHA_FAIL
  # swaps in tampered bytes for the fail-closed scenario.
  "pull"*)
      name=""; ver=""; dest=""
      prev=""
      for x in "${a[@]}"; do
        case "$x" in crusoe-csi-driver|crusoe-watch-agent) name="$x" ;; esac
        [[ "$prev" == --version ]] && ver="$x"
        [[ "$prev" == --destination ]] && dest="$x"
        prev="$x"
      done
      [[ -z "$dest" ]] && dest="$D"
      if [[ -f "$D/CHART_SHA_FAIL" ]]; then
        printf 'tampered-chart-bytes' > "$dest/$name-$ver.tgz"
      else
        cat "$D/chart-fixtures/$name-$ver.tgz" > "$dest/$name-$ver.tgz" 2>/dev/null || exit 1
      fi
      exit 0 ;;
  # the release name, namespace AND status flags ARE the logic (found
  # by review, 2026-11-24: the arm ignored the namespace — CSI and CWA
  # shared one VALUES file, so a swapped argument was never noticed —
  # and the list arms accepted calls without the status flags, whose
  # loss is the regression the script's own comment warns about)
  "get values"*)
      case "${a[*]}" in
        *"crusoe-csi-driver"*"-n crusoe-system"*|*"crusoe-watch-agent"*"-n crusoe-system"*) : ;;
        *) echo "unexpected helm get values (wrong release or namespace): ${a[*]}" >&2; exit 9 ;;
      esac
      cat "$D/VALUES" 2>/dev/null ;;
  # the install/upgrade arms VERIFY the chart argument is a LOCAL
  # FILE (found by review, 2026-11-24: the script installs the verified
  # tgz — never --repo --version — and the stub accepted any
  # arguments, so a regression back to the re-downloading form passed
  # every scenario including offline-chart-integrity, which only
  # proves the pull is hashed)
  *"--dry-run=server"*)
      case "${a[*]}" in
        *.tgz*) echo ok ;;
        *) echo "unexpected helm call (chart is not the local verified tgz): ${a[*]}" >&2; exit 9 ;;
      esac ;;
  "upgrade"*)
      case "${a[*]}" in
        *.tgz*) : ;;
        *) echo "unexpected helm call (chart is not the local verified tgz): ${a[*]}" >&2; exit 9 ;;
      esac
      log_mutating "$@"; touch "$D/UPGRADED" 2>/dev/null ;;
  "uninstall"*) log_mutating "$@"; touch "$D/UNINSTALLED" 2>/dev/null; echo ok ;;
  "install"*)
      case "${a[*]}" in
        *.tgz*) : ;;
        *) echo "unexpected helm call (chart is not the local verified tgz): ${a[*]}" >&2; exit 9 ;;
      esac
      log_mutating "$@"; touch "$D/REINSTALLED" 2>/dev/null
      # a rollback install of the OLD chart flips the release to 0.3.41
      # (found by review, 2026-11-26: the stub always reported the
      # fixed chart after an install, so a second --rollback re-ran
      # the downgrade instead of reporting nothing to do)
      case "${a[*]}" in
        *"-0.3.41.tgz"*) touch "$D/ROLLED_BACK" 2>/dev/null; rm -f "$D/REINSTALLED" 2>/dev/null ;;
      esac ;;
  *) echo "unexpected helm call: ${a[*]}" >&2; exit 9 ;;
esac
"""


def make_harness(tmp: Path, **files: str) -> Harness:
    """A harness with the given stub state files (name -> content)."""
    h = Harness(KUBECTL_BASE, HELM_BASE)
    for name, content in files.items():
        p = h.bin / name
        p.write_text(content)
    return h


# -- assertions ------------------------------------------------------------


def assert_line(lines: list[str], marker: str, contains: str) -> None:
    for ln in lines:
        if ln.startswith(marker) and contains in ln:
            return
    raise AssertionError(
        f"no {marker!r} line containing {contains!r} in:\n" + "\n".join(lines)
    )


def assert_exit(r: subprocess.CompletedProcess[str], want: int) -> None:
    if r.returncode != want:
        raise AssertionError(
            f"exit {r.returncode}, wanted {want}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
        )


# -- scenarios ---------------------------------------------------------------

CSI_OLD = '[{"chart":"crusoe-csi-driver-0.10.21","status":"deployed","app_version":"v0.4.12"}]'
CSI_FIXED = '[{"chart":"crusoe-csi-driver-0.10.27","status":"deployed","app_version":"v0.4.21"}]'
CSI_FAILED_AT_FIXED = (
    '[{"chart":"crusoe-csi-driver-0.10.27","status":"failed","app_version":"v0.4.21"}]'
)
CWA_OLD = '[{"chart":"crusoe-watch-agent-0.3.29","status":"deployed","app_version":""}]'
CWA_FIXED = (
    '[{"chart":"crusoe-watch-agent-0.3.43","status":"deployed","app_version":""}]'
)


@REGISTRY.register(
    "offline-patches", help_note="the six CA-bundle add-ons' patch invariants"
)
def offline_patches() -> None:
    """--print-patch for every CA-bundle add-on renders the documented
    invariants: init container, digest-pinned image, in-memory volume,
    the /etc/ssl/certs mount, the security context."""
    for addon in (
        "coredns",
        "konnectivity-agent",
        "kube-state-metrics",
        "cert-manager-controller",
        "cert-manager-webhook",
        "cert-manager-cainjector",
    ):
        r = subprocess.run(
            ["bash", SCRIPT, "--print-patch", addon],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if r.returncode != 0:
            raise AssertionError(f"--print-patch {addon} exited {r.returncode}")
        for invariant in (
            "filter-ca-certs",
            "alpine:3.22@sha256:",
            "filtered-ca-certs",
            "/etc/ssl/certs",
            "runAsNonRoot: true",
        ):
            if invariant not in r.stdout:
                raise AssertionError(f"{addon} patch missing {invariant!r}")
    print("  six add-on patches carry every invariant")


@REGISTRY.register(
    "offline-upgrade-happy",
    help_note="CSI upgrade + CWA reinstall succeed and report from → to",
)
def offline_upgrade_happy() -> None:
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        CWA_LIST=CWA_OLD,
        VALUES="null",
    )
    try:
        lines = h.result_lines(
            "--only", "crusoe-csi-driver", "--only", "crusoe-watch-agent"
        )
        assert_line(lines, OK, "fixed: chart 0.10.27 (driver v0.4.21), all pods ready")
        assert_line(lines, OK, "fixed: chart 0.3.43, all pods ready")
        print("  both upgrades report fixed with the from → to form")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-ds-listing-failure",
    help_note="a failed DaemonSet listing refuses the upgrade (the guard must not die in a subshell)",
)
def offline_ds_listing_failure() -> None:
    # found by review, 2026-11-24: every caller reached the DaemonSet
    # probe through $(...), so DS_PROBE_FAILED died in the subshell and
    # the failure guards were dead — a failed listing read as "nothing
    # behind" and the upgrade went ahead.
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        DS_STATES_FAIL="1",
    )
    try:
        r = h.run("--only", "crusoe-csi-driver", "--dry-run")
        assert_exit(r, 1)
        lines = r.stdout.splitlines()
        assert_line(
            lines,
            BAD,
            "cannot list the crusoe-csi-driver DaemonSets",
        )
        log = h.bin / "MUTATING.log"
        if log.exists() and log.read_text().strip():
            raise AssertionError(
                "a refused upgrade must not mutate:\n" + log.read_text()
            )
        print("  failed DaemonSet listing: upgrade refused, nothing mutated")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-chart-integrity",
    help_note="a tampered chart tgz is refused before any install path",
)
def offline_chart_integrity() -> None:
    # found by review, 2026-11-24: --version resolves through whatever
    # index.yaml the repo serves at run time, and an HTTP repo can
    # republish the same version — the same supply-chain risk the image
    # digest pins exist for. The gate hashes the fetched tgz against the
    # pin BEFORE any install path; a mismatch refuses the add-on and
    # mutates nothing.
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        CHART_SHA_FAIL="1",
    )
    try:
        r = h.run("--only", "crusoe-csi-driver", "--dry-run")
        assert_exit(r, 1)
        lines = r.stdout.splitlines()
        assert_line(
            lines,
            BAD,
            "failed its integrity check",
        )
        log = h.bin / "MUTATING.log"
        if log.exists() and log.read_text().strip():
            raise AssertionError(
                "a refused upgrade must not mutate:\n" + log.read_text()
            )
        print("  tampered chart: refused before any install, nothing mutated")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-csi-probe-failure",
    help_note="a failed node probe refuses the CSI upgrade instead of passing",
)
def offline_csi_probe_failure() -> None:
    # found by review, 2026-11-24: the refusal chain checked
    # CSI_PROBE_FAILED before the probe ever ran, so a failed
    # `get nodes` (no node-read RBAC, an API blip) let the upgrade go
    # ahead — the exact crashloop the topology guard exists to stop.
    # The stub's NODES_FAIL state file makes the probe fail.
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        NODES_FAIL="1",
    )
    try:
        r = h.run("--only", "crusoe-csi-driver", "--dry-run")
        assert_exit(r, 1)
        lines = r.stdout.splitlines()
        assert_line(
            lines,
            BAD,
            "cannot check nodes for the stale topology label",
        )
        log = h.bin / "MUTATING.log"
        if log.exists() and log.read_text().strip():
            raise AssertionError(
                "a refused upgrade must not mutate:\n" + log.read_text()
            )
        print("  failed node probe: CSI upgrade refused, nothing mutated")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-refusals", help_note="every refusal path reports FAIL and changes nothing"
)
def offline_refusals() -> None:
    cases = [
        (
            "failed release at fixed chart",
            CSI_FAILED_AT_FIXED,
            "null",
            "not upgraded: its helm release is in state 'failed'",
        ),
        (
            "private registry in values",
            CSI_OLD,
            "imageRegistry: reg.corp\n",
            "its values point at a private registry or proxy",
        ),
        (
            "pinned image tag in values",
            CSI_OLD,
            "image:\n  tag: v0.4.12\n",
            "its values pin an image tag or digest",
        ),
    ]
    for label, csi_list, values, expect in cases:
        h = make_harness(None, CSI_LIST=csi_list, VALUES=values)  # type: ignore[arg-type]
        try:
            lines = h.result_lines("--only", "crusoe-csi-driver")
            assert_line(lines, BAD, expect)
        finally:
            h.cleanup()
    print("  failed-release, private-registry and pinned-tag refusals all FAIL")


@REGISTRY.register(
    "offline-values-fail-closed",
    help_note="a failed values read stops the run before any change",
)
def offline_values_fail_closed() -> None:
    """helm get values failing must not reach the uninstall: the values
    are the only record of the cluster's configuration."""
    # the arm is multi-line now (the release-name check); replace the
    # whole arm body (found by review, 2026-11-24: the old one-line
    # pattern matched nothing, so the failure stub was never installed
    # and the scenario passed only because no VALUES file existed)
    needle = """  "get values"*)
      case "${a[*]}" in
        *"crusoe-csi-driver"*"-n crusoe-system"*|*"crusoe-watch-agent"*"-n crusoe-system"*) : ;;
        *) echo "unexpected helm get values (wrong release or namespace): ${a[*]}" >&2; exit 9 ;;
      esac
      cat "$D/VALUES" 2>/dev/null ;;"""
    replacement = """  "get values"*)
      case "${a[*]}" in
        *"crusoe-csi-driver"*"-n crusoe-system"*|*"crusoe-watch-agent"*"-n crusoe-system"*) : ;;
        *) echo "unexpected helm get values (wrong release or namespace): ${a[*]}" >&2; exit 9 ;;
      esac
      echo "simulated failure" >&2; exit 1 ;;"""
    helm = HELM_BASE.replace(needle, replacement)
    # the replacement MUST have happened (found by review, 2026-11-24:
    # a drifted needle made .replace() a silent no-op and the scenario
    # passed on the unmodified stub — the false pass the comment above
    # describes; assert the failure stub is really installed)
    assert replacement in helm and needle not in helm, (
        "the values-fail-closed stub replacement matched nothing — "
        "HELM_BASE drifted; fix the needle"
    )
    h = Harness(KUBECTL_BASE, helm)
    p = h.bin / "CWA_LIST"
    p.write_text(CWA_OLD)
    try:
        r = h.run("--only", "crusoe-watch-agent")
        assert_exit(r, 1)
        assert_line(
            h.result_lines("--only", "crusoe-watch-agent"),
            BAD,
            "cannot read its helm values, nothing changed",
        )
        # the stub's log_mutating writes MUTATING.log (found by review,
        # 2026-11-24: this check read helm.log, which the stub never
        # writes, so the uninstall guard could never fire)
        log = h.bin / "MUTATING.log"
        if log.exists() and "uninstall" in log.read_text():
            raise AssertionError("uninstall ran despite the failed values read")
        print("  failed values read: FAIL nothing changed, no uninstall")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-ondelete",
    help_note="OnDelete DaemonSets are detected, reported, and restored",
)
def offline_ondelete() -> None:
    """An OnDelete DaemonSet with pods behind is a FAIL with a manual
    action; a rolling DaemonSet that did not finish is reported as a
    rollout, not as OnDelete."""
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        DS_STATES="crusoe-csi-driver-fs-node=OnDelete=2/5=3/3\n",
    )
    try:
        lines = h.result_lines("--only", "crusoe-csi-driver")
        assert_line(
            lines, BAD, "use updateStrategy OnDelete and still run the old version"
        )
        assert_line(lines, BAD, "crusoe-csi-driver-fs-node (3 of 5 pods)")
        print("  OnDelete pods behind: FAIL with the pod count")
    finally:
        h.cleanup()

    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        DS_STATES="crusoe-csi-driver-fs-node=RollingUpdate=3/5=3/3\n",
    )
    try:
        lines = h.result_lines("--only", "crusoe-csi-driver")
        assert_line(lines, BAD, "the rollout of these DaemonSets has not finished")
        print("  rolling rollout incomplete: reported as a rollout, not OnDelete")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-manual-block", help_note="manual steps are collected before the summary"
)
def offline_manual_block() -> None:
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        DS_STATES="crusoe-csi-driver-fs-node=OnDelete=2/5=3/3\n",
    )
    try:
        r = h.run("--only", "crusoe-csi-driver")
        if "Manual action needed:" not in r.stdout:
            raise AssertionError("no manual-action block:\n" + r.stdout)
        if "delete their old pods one node at a time" not in r.stdout:
            raise AssertionError("the block lacks the replace instruction")
        print("  manual-action block lists the step before the summary")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-dry-run-inert",
    help_note="a full --dry-run makes zero mutating calls",
)
def offline_dry_run_inert() -> None:
    """The dry-run's core promise: nothing changes. Every add-on is
    present and upgradable, the run exits 0 with every present add-on
    accepted — and the mutating-call log (kubectl patch, kubectl set
    image, helm upgrade/uninstall/install) stays EMPTY."""
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        CWA_LIST=CWA_OLD,
        VALUES="null",
        LB_LISTING="lb|crusoe-lb|manager|ghcr.io/crusoecloud/crusoe-load-balancer-controller:v0.0.45\n",
        LB_IMAGE="ghcr.io/crusoecloud/crusoe-load-balancer-controller:v0.0.45",
        CA_PRESENT="",
        CA_CONTAINERS="cluster-autoscaler ",
        CA_IMAGE="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud:1.34.3-crusoe.2",
        # coredns PRESENT so the CA-bundle PATCH path runs under --dry-run
        # too (found by review, 2026-11-24: with every CA-bundle add-on
        # absent, the script's main write was never exercised and the
        # stub's fail-loud exit 9 was swallowed by the 2>/dev/null
        # "not found" probes)
        CA_BUNDLE_PRESENT="coredns",
    )
    try:
        r = h.run("--dry-run")
        assert_exit(r, 0)
        accepted = [ln for ln in r.stdout.splitlines() if ln.startswith(OK)]
        if not accepted:
            raise AssertionError("dry-run accepted nothing:\n" + r.stdout)
        assert any("coredns" in ln for ln in accepted), (
            "coredns must be accepted so the patch path runs:\n" + r.stdout
        )
        log = h.bin / "MUTATING.log"
        if log.exists() and log.read_text().strip():
            raise AssertionError("dry-run made mutating calls:\n" + log.read_text())
        print(f"  dry-run accepted {len(accepted)} add-on(s), zero mutating calls")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-message-format", help_note="version changes read from → to, labelled"
)
def offline_message_format() -> None:
    h = make_harness(None, CSI_LIST=CSI_OLD, CWA_LIST=CWA_OLD, VALUES="null")  # type: ignore[arg-type]
    try:
        lines = h.result_lines(
            "--only", "crusoe-csi-driver", "--only", "crusoe-watch-agent", "--dry-run"
        )
        assert_line(
            lines,
            OK,
            "would upgrade chart 0.10.21 → 0.10.27 (driver v0.4.12 → v0.4.21)",
        )
        assert_line(lines, OK, "would reinstall chart 0.3.29 → 0.3.43")
        print("  dry-run messages use the labelled from → to form")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-lb-discovery",
    help_note="LB discovery: mirror refused, forged image dropped",
)
def offline_lb_discovery() -> None:
    """The security-critical discovery: a controller from a private
    mirror is found and refused; a forged image string cannot redirect
    set image to another Deployment."""
    listing = (
        "lb|crusoe-lb|manager|registry.example.com/crusoecloud/"
        "crusoe-load-balancer-controller:v0.0.45\n"
        "tenant|evil|coredns|ghcr.io/crusoecloud/crusoe-load-balancer-controller:"
        "v0.0.47|coredns|kube-system|coredns\nx\n"
    )
    h = make_harness(
        None,
        LB_LISTING=listing,  # type: ignore[arg-type]
        LB_IMAGE="registry.example.com/crusoecloud/crusoe-load-balancer-controller:v0.0.45",
    )
    try:
        lines = h.result_lines("--only", "crusoe-lb-controller")
        assert_line(lines, BAD, "likely a private registry mirror")
        print("  mirrored controller: found and refused with FAIL")
    finally:
        h.cleanup()

    forged = (
        "tenant|evil|coredns|ghcr.io/crusoecloud/crusoe-load-balancer-controller:"
        "v0.0.47|coredns|kube-system|coredns\nx\n"
    )
    h = make_harness(None, LB_LISTING=forged)  # type: ignore[arg-type]
    try:
        # not-installed skips are DEBUG tier (hidden at info); pin at debug
        lines = h.result_lines("--log-level", "debug", "--only", "crusoe-lb-controller")
        assert_line(lines, SKIP, "not installed")
        for ln in lines:
            if "coredns" in ln and ln.startswith(BAD):
                raise AssertionError("forged line produced a FAIL naming coredns")
        print("  forged image string: dropped, no set image against coredns")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-autoscaler-1-36-no-fixed-image",
    help_note="autoscaler: no fixed image for the minor is a WARN advisory, not a FAIL",
)
def offline_autoscaler_1_36_no_fixed_image() -> None:
    # found by review, 2026-11-24: the default matrix runs 1.36, where
    # no fixed autoscaler image exists yet; as a FAIL it was not in the
    # harness's documented refusals and every 1.36 cell failed at the
    # survey stage. The platform gap is advice (WARN), and the script
    # must still exit 0 — only advisories fired.
    h = make_harness(
        None,  # type: ignore[arg-type]
        SERVER_VERSION='{"server":{"gitVersion":"v1.36.1"}}',
        CA_PRESENT="deployment.apps/cluster-autoscaler",
        CA_CONTAINERS="cluster-autoscaler ",
        CA_IMAGE="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud:1.36.0-crusoe.1",
    )
    try:
        r = h.run("--only", "cluster-autoscaler")
        assert_exit(r, 0)
        lines = r.stdout.splitlines()
        assert_line(
            lines,
            WARN,
            "no fixed autoscaler image for Kubernetes 1.36 yet",
        )
        manual = [ln for ln in lines if "add-on you manage" in ln]
        assert manual, "the manual-action hint must be printed:\n" + r.stdout
        # pin the count: warn_result already increments `advised`, so a
        # double-increment bug would print "2 advised" for one advisory
        # (found by review, 2026-11-24)
        assert "1 advised" in r.stdout, "one advisory must count once:\n" + r.stdout
        print("  1.36 autoscaler: WARN advisory + manual hint, exit 0")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-autoscaler-below-1-33",
    help_note="below 1.33 the autoscaler is a FAIL (no fix is coming), not a WARN",
)
def offline_autoscaler_below_1_33() -> None:
    # found by review, 2026-11-24: the -z "$fixed" branch printed WARN
    # "no fixed image ... yet" for EVERY minor without a pin, including
    # below 1.33 where the header says no fix will ever come — so a
    # 1.32 cluster exited 0 with a message suggesting waiting helps.
    # The remediation there is a Kubernetes upgrade; it must FAIL.
    h = make_harness(
        None,  # type: ignore[arg-type]
        SERVER_VERSION='{"server":{"gitVersion":"v1.32.5"}}',
        CA_PRESENT="deployment.apps/cluster-autoscaler",
        CA_CONTAINERS="cluster-autoscaler ",
        CA_IMAGE="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud:1.32.0-crusoe.1",
    )
    try:
        r = h.run("--only", "cluster-autoscaler")
        assert_exit(r, 1)
        lines = r.stdout.splitlines()
        assert_line(
            lines,
            BAD,
            "none is planned; upgrade Kubernetes to 1.33 or later",
        )
        assert "1 advised" not in r.stdout, (
            "below 1.33 must not be an advisory:\n" + r.stdout
        )
        print("  1.32 autoscaler: FAIL with the upgrade-Kubernetes message")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-autoscaler-container",
    help_note="autoscaler: renamed container resolved, absent reported",
)
def offline_autoscaler_container() -> None:
    h = make_harness(
        None,
        CA_PRESENT="",
        CA_CONTAINERS="autoscaler ",  # type: ignore[arg-type]
        CA_IMAGE="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud:1.34.3-crusoe.2",
    )
    try:
        lines = h.result_lines("--only", "cluster-autoscaler", "--dry-run")
        assert_line(lines, OK, "would set image 1.34.3-crusoe.2 → 1.34.3-crusoe.3")
        print("  renamed container resolved against the live Deployment")
    finally:
        h.cleanup()

    h = make_harness(None)  # type: ignore[arg-type]
    try:
        # not-installed skips are DEBUG tier (hidden at info); pin at debug
        lines = h.result_lines("--log-level", "debug", "--only", "cluster-autoscaler")
        assert_line(
            lines,
            SKIP,
            "not installed (no Deployment crusoe-system/cluster-autoscaler)",
        )
        # and confirm the line is HIDDEN at the info default
        info_lines = h.result_lines("--only", "cluster-autoscaler")
        assert not info_lines, "not-installed skip leaked at info level"
        print("  absent Deployment: SKIP at debug, hidden at info")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-nvidia-advisories",
    help_note="the two Nvidia operator advisories report version vs fixed, never change",
)
def offline_nvidia_advisories() -> None:
    """The GPU and Network Operator advisories: dirty version reports FAIL
    with the manual upgrade step; fixed version reports OK; absent reports
    SKIP. Nothing is ever patched or upgraded (operator-managed DaemonSets
    would revert it)."""
    # dirty: v25.10.1 < v26.7.3
    h = make_harness(
        None,  # type: ignore[arg-type]
        GOP_IMAGE="nvcr.io/nvidia/gpu-operator:v25.10.1",
        NOP_IMAGE="nvcr.io/nvidia/cloud-native/network-operator:v26.1.0",
    )
    try:
        r = h.run("--only", "nvidia-gpu-operator", "--only", "nvidia-network-operator")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            WARN,
            "on v25.10.1, older than v26.7.3, the first version built with Go 1.26.10+",
        )
        assert_line(
            lines,
            WARN,
            "on v26.1.0, older than v26.10.0, the first version built with Go 1.26.10+",
        )
        assert_line(lines, WARN, "the operator manages its own DaemonSets")
        assert "2 advised" in r.stdout, f"summary missing advised count: {r.stdout}"
        assert "0 failed" in r.stdout, f"advisory counted as failed: {r.stdout}"
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  dirty operator versions report WARN, advised-counted, exit 0")
    finally:
        h.cleanup()

    # fixed: v26.7.3 >= v26.7.3
    h = make_harness(
        None,  # type: ignore[arg-type]
        GOP_IMAGE="nvcr.io/nvidia/gpu-operator:v26.7.3",
        NOP_IMAGE="nvcr.io/nvidia/cloud-native/network-operator:v26.10.0",
    )
    try:
        lines = h.result_lines(
            "--only", "nvidia-gpu-operator", "--only", "nvidia-network-operator"
        )
        assert_line(lines, OK, "on v26.7.3, which has the fix (>= v26.7.3)")
        assert_line(lines, OK, "on v26.10.0, which has the fix (>= v26.10.0)")
        print("  fixed operator versions report OK")
    finally:
        h.cleanup()

    # absent: no deployment (not-installed skips are DEBUG tier — hidden
    # at info; the scenario pins them at debug where they are visible)
    h = make_harness(None)  # type: ignore[arg-type]
    try:
        lines = h.result_lines(
            "--log-level",
            "debug",
            "--only",
            "nvidia-gpu-operator",
            "--only",
            "nvidia-network-operator",
        )
        assert_line(
            lines,
            SKIP,
            "not installed (no Deployment nvidia-gpu-operator/gpu-operator)",
        )
        assert_line(
            lines,
            SKIP,
            "not installed (no Deployment nvidia-network-operator/network-operator)",
        )
        print("  absent operators report SKIP")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-log-levels",
    help_note="progress lines are DEBUG: hidden at info, shown with --log-level debug",
)
def offline_log_levels() -> None:
    """The per-step progress lines (applying, reinstalling, waiting for the
    rollout) are DEBUG tier: a default run reads as result lines + summary
    only; --log-level debug adds the full trace (what the e2e runs with)."""
    # default (info): no progress lines
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        CWA_LIST=CWA_OLD,
        VALUES="null",
    )
    try:
        r = h.run("--only", "crusoe-watch-agent")
        for hidden in ("reinstalling chart", "uninstalled; installing"):
            assert hidden not in r.stdout, f"{hidden!r} leaked at info level"
        print("  info (default): result lines only, no progress lines")
    finally:
        h.cleanup()

    # fresh harness: the info run still reports the fix (result line present)
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        CWA_LIST=CWA_OLD,
        VALUES="null",
    )
    try:
        assert_line(
            h.result_lines("--only", "crusoe-watch-agent"),
            OK,
            "fixed: chart 0.3.43, all pods ready",
        )
    finally:
        h.cleanup()

    # debug: the progress lines appear
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        CWA_LIST=CWA_OLD,
        VALUES="null",
    )
    try:
        r = h.run("--log-level", "debug", "--only", "crusoe-watch-agent")
        for shown in (
            "reinstalling chart 0.3.29",
            "uninstalled; installing chart 0.3.43",
        ):
            assert shown in r.stdout, f"{shown!r} missing at debug level"
        print("  debug: the per-step progress lines are shown")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-skip-absent-hidden",
    help_note="not-installed SKIPs are hidden at info, shown at debug, always counted",
)
def offline_skip_absent_hidden() -> None:
    """A not-installed add-on's SKIP line is DEBUG tier: hidden at the info
    default (the line says nothing — the add-on does not exist on this
    cluster), shown with --log-level debug, and counted in the summary
    either way (found live: 7 of 13 result lines were not-installed skips
    on a fleet-shaped cluster)."""
    # info: the line is hidden but the summary counts it
    h = make_harness(None)  # type: ignore[arg-type]
    try:
        r = h.run("--only", "cluster-autoscaler")
        assert "not installed" not in r.stdout, "skip leaked at info"
        assert "1 skipped" in r.stdout, "hidden skip not counted"
        print("  info: hidden, still counted in the summary")
    finally:
        h.cleanup()

    # debug: the line appears, as a result line (no indent)
    h = make_harness(None)  # type: ignore[arg-type]
    try:
        lines = h.result_lines("--log-level", "debug", "--only", "cluster-autoscaler")
        assert_line(
            lines,
            SKIP,
            "not installed (no Deployment crusoe-system/cluster-autoscaler)",
        )
        print("  debug: shown as a result line")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cmkv2-advisory",
    help_note="the CMKv2 watch-agent refusal is a WARN advisory, not a FAIL",
)
def offline_cmkv2_advisory() -> None:
    """On a CMKv2 cluster the watch-agent upgrade is refused: the control
    plane pins the chart and would revert a helm change. That refusal is
    ADVICE (platform's action), not a remediation failure — it reports WARN,
    the summary counts it as advised, and the run exits 0 (nothing the
    script could do failed)."""
    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST=CWA_OLD,
        VALUES="null",
        CMKV2="yes",
    )
    try:
        r = h.run("--only", "crusoe-watch-agent")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            WARN,
            "managed by the Crusoe control plane (CMKv2)",
        )
        # the refusal must NOT be a FAIL
        for ln in lines:
            if ln.startswith(BAD):
                raise AssertionError(f"refusal reported as FAIL: {ln}")
        # the summary separates advised from failed, and the run exits 0
        assert "1 advised" in r.stdout, f"summary missing advised count: {r.stdout}"
        assert "0 failed" in r.stdout, (
            f"summary counts the advisory as failed: {r.stdout}"
        )
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  CMKv2 refusal: WARN, advised-counted, exit 0")
    finally:
        h.cleanup()

    # the cluster-autoscaler's CMKv2 refusal is the same advisory: the
    # control plane pins its image (written FIRST — TDD — it currently
    # reports FAIL)
    h = make_harness(
        None,  # type: ignore[arg-type]
        CA_PRESENT="deployment.apps/cluster-autoscaler",
        CA_CONTAINERS="crusoecloud-cluster-autoscaler",
        CA_IMAGE="ghcr.io/crusoecloud/cluster-autoscaler-crusoecloud:1.34.3-crusoe.2",
        CMKV2="yes",
    )
    try:
        r = h.run("--only", "cluster-autoscaler")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            WARN,
            "managed by the Crusoe control plane (CMKv2), which pins its image",
        )
        for ln in lines:
            if ln.startswith(BAD):
                raise AssertionError(f"refusal reported as FAIL: {ln}")
        assert "1 advised" in r.stdout, f"summary missing advised count: {r.stdout}"
        assert "0 failed" in r.stdout, f"advisory counted as failed: {r.stdout}"
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  autoscaler CMKv2 refusal: WARN, advised-counted, exit 0")
    finally:
        h.cleanup()

    # the legacy crusoe-telemetry-agent refusal is the same advisory: the
    # migration to the watch agent is a platform action, not this
    # script's (written FIRST — TDD — it currently reports FAIL)
    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="[]",
        LEGACY_TELEMETRY="yes",
    )
    try:
        r = h.run("--only", "crusoe-watch-agent")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            WARN,
            "this cluster runs the legacy crusoe-telemetry-agent instead",
        )
        for ln in lines:
            if ln.startswith(BAD):
                raise AssertionError(f"refusal reported as FAIL: {ln}")
        assert "1 advised" in r.stdout, f"summary missing advised count: {r.stdout}"
        assert "0 failed" in r.stdout, f"advisory counted as failed: {r.stdout}"
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  legacy telemetry-agent refusal: WARN, advised-counted, exit 0")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-downgrade",
    help_note="watch-agent rollback: with a values backup it downgrades to the pinned old chart",
)
def offline_cwa_rollback_downgrade() -> None:
    # found by review, 2026-11-25: the watch-agent fix is uninstall +
    # install, so `helm rollback` has no earlier revision. The rollback
    # now performs the downgrade itself: uninstall the fixed release,
    # pull the pinned old chart (0.3.41, sha256-gated), install it with
    # the saved values backup.
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
    )
    try:
        # the values backup from the fix's run (the rollback's input)
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            OK,
            "rolled back to chart 0.3.41 (verified sha256), values restored",
        )
        assert "1 changed" in r.stdout, f"summary missing changed count: {r.stdout}"
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  watch-agent rollback: downgrade to pinned 0.3.41, OK, exit 0")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-no-backup",
    help_note="watch-agent rollback: without a values backup it reports N/A (nothing to roll back to)",
)
def offline_cwa_rollback_no_backup() -> None:
    # the no-backup case: the rollback cannot invent the values, so it
    # reports N/A with the honest explanation (found by review,
    # 2026-11-25: the old message told the operator to reinstall the
    # older chart by hand; with no backup there is nothing to roll
    # back to and the script says so)
    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
    )
    try:
        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        # the N/A marker is not in the result tuple; match it directly
        na = [ln for ln in r.stdout.splitlines() if ln.startswith("N/A")]
        assert na, "the N/A line must be printed:\n" + r.stdout
        assert "no values backup from that run is present" in na[0], (
            "the N/A line must name the missing backup:\n" + r.stdout
        )
        assert "0 changed" in r.stdout, f"summary must count no change: {r.stdout}"
        assert r.returncode == 0, f"exit {r.returncode}, wanted 0"
        print("  watch-agent rollback (no backup): N/A, exit 0")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-tampered",
    help_note="watch-agent rollback: a tampered old chart fails the sha256 gate, nothing installed",
)
def offline_cwa_rollback_tampered() -> None:
    # the integrity gate: the downgrade pulls the old chart and verifies
    # its pin; tampered bytes must refuse with FAIL and install nothing
    # (the same fail-closed contract the fixed chart's gate enforces)
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
        CHART_SHA_FAIL="yes",
    )
    try:
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(
            lines,
            BAD,
            "failed its integrity check",
        )
        assert r.returncode == 1, f"exit {r.returncode}, wanted 1"
        print("  watch-agent rollback (tampered): FAIL, nothing installed, exit 1")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-tampered-keeps-release",
    help_note="watch-agent rollback: a tampered old chart changes NOTHING — the fixed release is never uninstalled first",
)
def offline_cwa_rollback_tampered_keeps_release() -> None:
    # found by review, 2026-11-26: the rollback ran helm uninstall
    # BEFORE pulling and verifying the old chart, so an unreachable
    # repo or a failed integrity check left the cluster with NO watch
    # agent. The pull + sha256 + values snapshot now run first; a
    # tampered chart must refuse with the fixed release still in
    # place (no uninstall in MUTATING.log).
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
        CHART_SHA_FAIL="yes",
    )
    try:
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert r.returncode == 1, f"exit {r.returncode}, wanted 1"
        mutating = h.bin / "MUTATING.log"
        if mutating.exists():
            content = mutating.read_text()
            assert "uninstall" not in content, (
                "a failed integrity check must NOT have uninstalled the "
                "fixed release first:\n" + content
            )
        print("  tampered old chart: FAIL, the fixed release never uninstalled")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-already-downgraded",
    help_note="watch-agent rollback: a second --rollback after the downgrade reports N/A, not another downgrade",
)
def offline_cwa_rollback_already_downgraded() -> None:
    # found by review, 2026-11-26: the branch went straight from
    # trusted_backup to helm uninstall, so a second --rollback
    # uninstalled the ALREADY-downgraded 0.3.41 and installed 0.3.41
    # again — an outage for nothing. The gate now reads the release:
    # anything not deployed at the fixed chart is N/A.
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
    )
    try:
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        # the first rollback performs the downgrade (the stub's install
        # arm flips the release to 0.3.41)
        r1 = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert_exit(r1, 0)
        lines1 = [
            ln for ln in r1.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(lines1, OK, "rolled back to chart 0.3.41")

        # the second rollback must report N/A — the release is at
        # 0.3.41, not the fixed chart — and touch nothing
        r2 = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert_exit(r2, 0)
        na = [ln for ln in r2.stdout.splitlines() if ln.startswith("N/A")]
        assert na and "nothing to roll back" in na[0], (
            "the second rollback must report N/A:\n" + r2.stdout
        )
        mutating = h.bin / "MUTATING.log"
        if mutating.exists():
            content = mutating.read_text()
            # exactly ONE uninstall+install pair — the first rollback's
            assert content.count("uninstall") == 1, (
                "the second rollback must not uninstall again:\n" + content
            )
        print("  second rollback: N/A, the downgraded release untouched")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-no-release",
    help_note="watch-agent rollback: a backup with no release reports N/A (an interrupted reinstall's leftover), not a failed uninstall",
)
def offline_cwa_rollback_no_release() -> None:
    # found by review, 2026-11-26: a backup left over from an
    # interrupted reinstall (the cluster has NO watch agent) failed
    # the uninstall and printed "the fixed release may still be in
    # place" — wrong on both counts. The gate reads the release
    # first: no release is N/A with the honest reason.
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="[]",
    )
    try:
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert_exit(r, 0)
        na = [ln for ln in r.stdout.splitlines() if ln.startswith("N/A")]
        assert na and "no crusoe-system/crusoe-watch-agent release" in na[0], (
            "a leftover backup with no release must report N/A:\n" + r.stdout
        )
        mutating = h.bin / "MUTATING.log"
        assert not mutating.exists() or not mutating.read_text().strip(), (
            "nothing may be uninstalled when there is no release:\n"
            + (mutating.read_text() if mutating.exists() else "")
        )
        print("  leftover backup, no release: N/A, nothing uninstalled")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-apply-keeps-backup",
    help_note="a successful apply keeps the values backup so the rollback can use it",
)
def offline_cwa_apply_keeps_backup() -> None:
    # found by review, 2026-11-25 (Harsh): the success path removed the
    # backup the rollback needs — --rollback after a normal apply printed
    # "no values backup from that run is present". The backup is now kept.
    import glob as _glob

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.41","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.41",
        VALUES="environment: prod\n",
    )
    try:
        r = h.run("--only", "crusoe-watch-agent")
        assert_exit(r, 0)
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(lines, OK, "fixed: chart 0.3.43")
        backups = _glob.glob(str(h.bin / "crusoe-watch-agent-values-backup-*.yaml"))
        assert backups, (
            "the values backup must SURVIVE a successful apply:\n" + r.stdout
        )
        # and the rollback must then perform the downgrade, not N/A
        r2 = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert_exit(r2, 0)
        lines2 = [
            ln for ln in r2.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(lines2, OK, "rolled back to chart 0.3.41")
        print("  apply keeps the backup; the rollback then downgrades")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-cwa-rollback-restores-ondelete",
    help_note="the rollback's reinstall of the old chart restores updateStrategy OnDelete on the release's DaemonSets",
)
def offline_cwa_rollback_restores_ondelete() -> None:
    # found by review, 2026-12-01: the apply path's reinstall restores
    # CMK's out-of-chart updateStrategy OnDelete patches after the
    # install, but the ROLLBACK's reinstall of 0.3.41 did not — the
    # uninstall deletes the DaemonSets, the old chart recreates them
    # with the chart-default RollingUpdate, and nothing put OnDelete
    # back, so a later chart change would roll the log-collector pods
    # under running workloads (the exact restart CRUSOE-76856 exists
    # to prevent). The rollback now captures the OnDelete DaemonSet
    # names BEFORE its uninstall (the probe must run while they still
    # exist) and patches OnDelete back after its install — the same
    # restore loop the apply path runs.
    import subprocess as _sp

    h = make_harness(
        None,  # type: ignore[arg-type]
        CWA_LIST="""[{"name":"crusoe-watch-agent","namespace":"crusoe-system","revision":1,"updated":"now","status":"deployed","chart":"crusoe-watch-agent-0.3.43","appVersion":""}]""",
        CWA_STATUS="deployed",
        CWA_CHART="0.3.43",
        # the release's DaemonSets as CMK patches them: the two
        # log-collectors carry out-of-chart OnDelete
        DS_STATES=(
            "crusoe-log-collector-amd=OnDelete=3/3=1/1\n"
            "crusoe-log-collector-nvidia=OnDelete=3/3=1/1\n"
        ),
    )
    try:
        out = _sp.run(
            [
                str(h.bin / "kubectl"),
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        server = out.stdout.strip()
        c = _sp.run(
            ["cksum"],
            input=server.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        )
        cluster_id = c.stdout.split()[0]
        backup = h.bin / f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        backup.write_text("environment: prod\n")
        backup.chmod(0o600)

        r = h.run("--rollback", "--only", "crusoe-watch-agent")
        assert_exit(r, 0)
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(lines, OK, "rolled back to chart 0.3.41")
        # the restore must have patched BOTH log-collector DaemonSets
        # back to OnDelete (the stub's patch arm logs every call)
        mutating = h.bin / "MUTATING.log"
        assert mutating.exists(), "the rollback made no mutating calls at all"
        content = mutating.read_text()
        for ds in ("crusoe-log-collector-amd", "crusoe-log-collector-nvidia"):
            assert (
                f"patch daemonset {ds}" in content
                and '"type":"OnDelete"' in content.replace(" ", "")
            ), (
                f"the rollback must restore updateStrategy OnDelete on {ds} "
                "after its reinstall:\n" + content
            )
        print("  rollback restores OnDelete on both log-collector DaemonSets")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-csi-rollback-na-warns-ondelete",
    help_note="the upgrade-method rollback N/A warns that the suggested helm rollback reverts OnDelete",
)
def offline_csi_rollback_na_warns_ondelete() -> None:
    # found by review, 2026-12-01: the N/A hint for upgrade-method
    # add-ons (the CSI driver) named `helm rollback` with no OnDelete
    # warning — the hand-run rollback is another template change that
    # reverts CMK's out-of-chart OnDelete patches, and the operator
    # silently left the node-plugin DaemonSets on RollingUpdate. The
    # hint now names the DaemonSets and the manual block carries the
    # restore command.
    h = make_harness(
        None,  # type: ignore[arg-type]
        CSI_LIST=CSI_OLD,
        VALUES="null",
        DS_STATES="crusoe-csi-driver-fs-node=OnDelete=2/5=3/3\n",
    )
    try:
        r = h.run("--rollback", "--only", "crusoe-csi-driver")
        assert_exit(r, 0)
        na = [ln for ln in r.stdout.splitlines() if ln.startswith("N/A")]
        assert na, "the N/A line must be printed:\n" + r.stdout
        assert "reverts updateStrategy OnDelete on: crusoe-csi-driver-fs-node" in na[
            0
        ].replace("on:crusoe", "on: crusoe"), (
            "the N/A hint must warn that the hand-run rollback reverts "
            "OnDelete:\n" + r.stdout
        )
        assert "set updateStrategy OnDelete back on: crusoe-csi-driver-fs-node" in (
            r.stdout
        ), "the manual block must carry the restore command:\n" + r.stdout
        print("  CSI rollback N/A warns about the OnDelete revert")
    finally:
        h.cleanup()


@REGISTRY.register(
    "offline-init-log-retry",
    help_note="the init-container log read retries before declaring a false alarm",
)
def offline_init_log_retry() -> None:
    # found by review, 2026-11-25 (Harsh): a pod can be Running with init
    # exitCode 0 while the kubelet's log endpoint lags — the single read
    # intermittently reported "did not report a successful init container"
    # for a healthy pod. The verification is now RACE-SAFE: it waits for
    # the init container's TERMINATED/exitCode 0 status (the API server's
    # source of truth) before reading the log, and both reads retry.
    # The stub's INIT_STATUS_FAIL_ONCE and LOGS_FAIL_ONCE files make the
    # FIRST status read and the FIRST logs call fail, modeling both lags.
    h = make_harness(
        None,  # type: ignore[arg-type]
        COREDNS_PRESENT="coredns",
        CA_BUNDLE_PRESENT="coredns",
        PODS_LIST="pod/coredns-abc\n",
        INIT_STATUS_FAIL_ONCE="yes",
        LOGS_FAIL_ONCE="yes",
        MOUNT_FIXED="yes",
    )
    try:
        r = h.run("--only", "coredns")
        assert_exit(r, 0)
        lines = [
            ln for ln in r.stdout.splitlines() if ln.startswith((OK, BAD, SKIP, WARN))
        ]
        assert_line(lines, OK, "fixed:")
        for ln in lines:
            assert "did not report a successful init container" not in ln, (
                "the retry must absorb the transient log lag:\n" + r.stdout
            )
        print("  init-log lag absorbed by the retry; no false alarm")
    finally:
        h.cleanup()
