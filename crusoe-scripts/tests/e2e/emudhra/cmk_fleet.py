#!/usr/bin/env python3
"""The real-cmk adapter: a throwaway CMK cluster, end to end.

LAPTOP ONLY — never in CI (offline-all) and never in a pipeline:
this creates a real cluster (billed per minute), needs the crusoe CLI
authenticated, and runs the script against live add-ons.

What only a real cluster proves here:
  - the script against the add-ons CMK actually installs, at the
    versions CMK actually ships (a fresh cluster may already carry
    the fixed versions — the harness reports which paths are live)
  - the helm upgrade and reinstall against the real chart repos
  - the OnDelete DaemonSet handling on CMK's real shapes

Phases (each PASS/FAIL, run in order):
  1. LIST      --list: every present add-on reported, exit 0
  2. DRY-RUN   --dry-run: every present add-on accepted, exit 0
  3. APPLY     the CA-bundle fix (advisory-mandated end state)
  4. UPGRADES  the four version upgrades — ONLY with
               EMUDHRA_E2E_CM_APPLY_UPGRADES=1; otherwise reported
               as skipped (the default: a fresh cluster's add-ons
               may be managed by the control plane)

Usage: python3 run.py cmk-fleet [--delete]
    --delete  delete the cluster after the run (default: KEEP — a kept
             cluster is reused by the next run, skipping provisioning;
             delete explicitly or run the sweep when done)

Env: see e2e.lib.cmk (name, location, version, vm type, node count,
keyfile, timeout all overridable).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(
    0,
    os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "..",
        "..",
        "..",
        "crusoe-cs-ansible",
        "tests",
    ),
)

from e2e.lib.cmk import CmkCluster
from e2e.lib.logging_setup import get_logger


# under the matrix, each cell overrides this with its own per-cell logger
# (E2E_CELL_LOGGER) so its lines land in its own file; standalone runs use
# the plain cmk-fleet logger. RESOLVED PER CALL, not at import time (found
# live: the module-level binding ran at import — before any cell set the
# env var — so every cell logged to the shared logger and the per-cell
# files sat empty while the run's evidence lived only on stdout).
def _cell_logger_name() -> str:
    """The per-cell logger name, captured on the CELL thread.

    The inner apply/upgrade ThreadPoolExecutors run their workers on NEW
    threads (found by review, 2026-11-24: the thread-local _cell has no
    `logger` attribute there, so run_script's log lines fell back to the
    SHARED cmk-fleet logger and the per-cell log file missed the apply/
    upgrade evidence — the main verdict lines). Call this on the cell
    thread to capture the name, then _bind_cell_logger(name) inside each
    worker to restore it."""
    from e2e.lib.cmk_matrix import _cell

    return getattr(_cell, "logger", None) or os.environ.get("E2E_CELL_LOGGER") or ""


def _bind_cell_logger(name: str, cluster_name: str = "") -> None:
    """Bind the cell's logger AND cluster name on the CURRENT thread
    (found by review, 2026-11-25: the apply/upgrade workers are NEW
    ThreadPoolExecutor threads — _cell is a threading.local, so
    _cell.name was unset in every worker and all concurrent cells
    resolved to the same adhoc workdir, sharing CWA reinstall state
    and racing the cleanup. The name is captured on the cell thread
    and re-bound in each worker alongside the logger.)"""
    from e2e.lib.cmk_matrix import _cell

    if name:
        _cell.logger = name
        # the cluster name for cell_cwd: the logger name embeds it
        # (cmk-fleet-<cluster-name>), so recover it; a direct call with
        # the bare logger name keeps whatever _cell.name already holds
        if name.startswith("cmk-fleet-"):
            _cell.name = name[len("cmk-fleet-") :]
    if cluster_name:
        # an EXPLICIT name wins (found by review, 2026-11-25: the
        # standalone path never sets _cell.logger, so the workers'
        # _bind_cell_logger("") did nothing and _cell.name stayed
        # empty in every apply/upgrade worker — the CWA recovery
        # state then went to adhoc-<pid>, a fresh directory every
        # process, and a kept cluster's next run read "not installed"
        # as clean)
        _cell.name = cluster_name


class _CellLogger:
    """Resolves the logger PER CALL: the per-cell logger when running
    under the matrix (E2E_CELL_LOGGER is set by the cell thread before
    the scenario runs), else the shared cmk-fleet logger. A module-level
    binding ran at import time — before any cell set the env var — so
    every cell logged to the shared logger and the per-cell files sat
    empty while the run's evidence lived only on stdout."""

    def __getattr__(self, name: str) -> object:
        # thread-local (set by the matrix cell thread), not os.environ:
        # the env var is process-global and four concurrent cells race
        # on it — the last setter wins for every reader
        from e2e.lib.cmk_matrix import _cell

        who = getattr(_cell, "logger", None) or os.environ.get("E2E_CELL_LOGGER")
        return getattr(get_logger(who or "cmk-fleet"), name)


log = _CellLogger()

SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "..",
    "..",
    "emudhra",
    "cmk-emudhra-ca-fix.sh",
)


# The scenario's stages, in order. phase() counts through them so the log
# always shows how far a cell is: "[3/8] apply: …". The list is fixed so
# the denominator is honest (a skipped stage still counts — it ran, as a
# skip).
STAGES = [
    "cluster survey",
    "pre-fix proof",
    "dry-run (inert)",
    "apply: the CA-bundle fix",
    "post-fix proof (double-check)",
    "upgrades",
    "rollback validation (CWA downgrade + OnDelete restore)",
    "language validations",
    "idempotent re-run",
]
# per-cell stage counter: THREAD-LOCAL (a module-global dict raced across
# four concurrent cells — the counter hit [32/8] instead of [8/8])
_stage = threading.local()


def phase(name: str) -> None:
    n = getattr(_stage, "n", 0) + 1
    _stage.n = n
    line = f"[{n}/{len(STAGES)}] {name}"
    # under the matrix, stdout interleaves 4 cells: name the cluster so
    # the live pane stays readable (the per-cell log file needs no prefix).
    # Thread-local, not os.environ — the env var races across cells.
    from e2e.lib.cmk_matrix import _cell

    who = getattr(_cell, "name", None) or os.environ.get("E2E_CELL_NAME", "")
    prefix = f"{who}: " if who else ""
    print(f"\n== {prefix}{line} ==")
    log.info("STAGE %s%s", prefix, line)


VERIFIER = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "verifiers", "golang-verifier"
)

# The CA-bundle add-ons THIS SCRIPT targets (its ADDONS table), and only
# those: every one gets the independent Go-verifier proof. cert-manager
# is absent on a fresh cluster; the version-upgrade add-ons are verified
# by their own phases (image tag + the language tier for the CWA stack).
CA_BUNDLE_ADDONS = [
    # (namespace, deployment, pod selector, container, script --only name)
    # The --only name is the script's ADD-ON name, NOT the group: the
    # controller's deployment is "cert-manager" but --only cert-manager
    # matches the GROUP and patches all three cert-manager add-ons at
    # once (found by review, 2026-11-24: the concurrent pool then ran
    # the same rollout twice).
    ("kube-system", "coredns", "k8s-app=coredns", "coredns", "coredns"),
    (
        "kube-system",
        "konnectivity-agent",
        "k8s-app=konnectivity-agent",
        "konnectivity-agent",
        "konnectivity-agent",
    ),
    (
        "kube-system",
        "kube-state-metrics",
        "app.kubernetes.io/name=kube-state-metrics",
        "kube-state-metrics",
        "kube-state-metrics",
    ),
    (
        "cert-manager",
        "cert-manager",
        "app.kubernetes.io/component=controller",
        "cert-manager-controller",
        "cert-manager-controller",
    ),
    (
        "cert-manager",
        "cert-manager-webhook",
        "app.kubernetes.io/component=webhook",
        "cert-manager-webhook",
        "cert-manager-webhook",
    ),
    (
        "cert-manager",
        "cert-manager-cainjector",
        "app.kubernetes.io/component=cainjector",
        "cert-manager-cainjector",
        "cert-manager-cainjector",
    ),
]


# BUILD-ONCE LOCK (found by review, 2026-11-24: the matrix runs up to 4
# cells concurrently and both verifier builds used an unlocked
# check-then-build on shared paths — every cell started its own
# container build against the same target/ dir, and a cell could exec a
# half-written binary. The lock plus the in-lock re-check builds once.)
_BUILD_LOCK = threading.Lock()
# a rust build that already failed is not retried (found by review,
# 2026-11-24: nothing remembered the failure, so every caller re-ran the
# full 900s container build — 2 calls per cell x 4 cells, one at a time
# under the lock, ~2 hours of the same error)
_RUST_BUILD_FAILED = False


def build_verifier() -> str:
    """Build the Go trust-store verifier (verifiers/golang-verifier/);
    returns its path.

    The verifier proves a bundle the way the add-ons themselves do
    (crypto/x509 over /etc/ssl/certs/ca-certificates.crt): good public
    chains still verify, the four distrusted eMudhra roots are gone.
    """
    binary = os.path.join(VERIFIER, "verifier")
    # fast path WITHOUT the lock (found by review, 2026-11-24: the lock
    # is shared with the rust container build, which can hold it for up
    # to 900s under qemu — a cell needing only the already-built Go
    # binary blocked behind another cell's cargo build for no reason)
    if os.path.exists(binary):
        return binary
    with _BUILD_LOCK:
        if not os.path.exists(binary):
            # build to a TEMP path, then os.replace into place (found by
            # review, 2026-11-24: `go build -o` writes the target in
            # place when TMPDIR is on a different filesystem — O_TRUNC
            # and copy — so the unlocked fast path could exec a
            # half-written binary; the final path only ever appears
            # complete)
            tmp_out = binary + ".building"
            subprocess.run(
                ["go", "build", "-o", tmp_out, "."],
                cwd=VERIFIER,
                check=True,
                capture_output=True,
                timeout=300,
            )
            os.replace(tmp_out, binary)
    return binary


def verify_bundle(binary: str, expect: str, bundle_path: str, label: str = "") -> None:
    """Run the verifier against one bundle; raises on failure.

    The full verifier output is printed (it lands in the run log), framed
    by a header and a one-line verdict naming the add-on — so the log
    shows, per add-on: what was checked, and the grep-able verdict.
    """
    who = label or bundle_path
    print(f"== {who}: verifier -expect {expect} ==")
    # cwd=VERIFIER: the verifier's embedded chains live in testdata/
    # next to it (found live: run from elsewhere it panics with
    # 'open testdata/good-letsencrypt.crt: no such file')
    r = subprocess.run(
        [binary, "-expect", expect, bundle_path],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=VERIFIER,
    )
    print(r.stdout)
    if r.returncode != 0:
        log.error("%s: verifier -expect %s FAILED", who, expect)
        raise AssertionError(
            f"verifier -expect {expect} failed on {bundle_path}:\n{r.stderr}"
        )
    log.info("%s: verifier -expect %s PASSED", who, expect)


def extract_image_bundle(image: str, dest: str) -> bool:
    """Pull an image and copy out its /etc/ssl/certs/ca-certificates.crt.

    The add-ons are distroless (no cat), so the bundle is read from the
    image on the host: same image, same file the pod sees pre-fix.
    Returns False when the image has no bundle (nothing to prove).
    """
    r = subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True, check=False
    )
    if r.returncode != 0:
        # check=False + TimeoutExpired → False (found by review,
        # 2026-11-25: check=True raised CalledProcessError on an
        # unpullable image — registry auth, amd64-only on an arm64
        # laptop, a registry blip — and killed the scenario with a
        # traceback instead of the "could not extract the image
        # bundle" path both callers already handle)
        try:
            # --platform linux/amd64 (found live, 2026-11-25: the
            # add-on images publish amd64-only manifests, so a bare
            # pull on an arm64 laptop fails with "no matching
            # manifest" and the log-collector image-bundle check
            # read as "could not extract" — the v0.2.36 tag has no
            # arm64 entry at all. Every other docker call in this
            # harness already pins the platform.)
            p = subprocess.run(
                ["docker", "pull", "--platform", "linux/amd64", image],
                capture_output=True,
                timeout=600,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False
        if p.returncode != 0:
            return False
    cid = subprocess.run(
        [
            "docker",
            "create",
            "--platform",
            "linux/amd64",
            "--entrypoint",
            "/none",
            image,
        ],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    if not cid:
        return False
    try:
        subprocess.run(
            ["docker", "cp", f"{cid}:/etc/ssl/certs/ca-certificates.crt", dest],
            capture_output=True,
            check=False,
            timeout=120,
        )
        return os.path.exists(dest) and os.path.getsize(dest) > 0
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=False)


def extract_pod_bundle(
    kubeconfig: str,
    context: str,
    namespace: str,
    selector: str,
    container: str,
    dest: str,
) -> tuple[bool, str]:
    """Prove the bundle a RUNNING pod actually sees is clean.

    This is the post-fix proof: not what the image ships, but what the
    add-on's TLS stack reads at runtime. Two mechanisms, in order:

    1. exec `cat` of the mounted bundle — works when the image has a
       shell (konnectivity-agent); the extracted bundle is written to
       dest for the verifier.
    2. the init container's own report — coredns and kube-state-metrics
       are DISTROLESS (found live, 2026-11-20: no cat, no tar, so both
       exec and kubectl cp fail with 'executable file not found'), but
       the fix's filter-ca-certs init container logs
       'ca-certs: ok, installed N certificates' after filtering. That
       log line IS the proof: the init read the image bundle, removed
       the distrusted roots, and wrote the result to the volume the
       main container mounts at /etc/ssl/certs. The script's own
       post-roll verification uses the same line.

    Returns (ok, mode): mode is "bundle" (dest holds a PEM the
    verifier can check) or "init-report" (dest holds the init
    container's log line — the proof itself, not verifier input).
    (False, "") when no pod with the selector is running.
    """

    # Pick a pod from the NEW generation (found by review, 2026-11-24:
    # .items[0] right after `rollout status` can be a Terminating pod
    # of the old ReplicaSet — it still matches the selector, so the
    # proof read the pre-fix bundle and failed a correct fix, or the
    # distroless `logs -c filter-ca-certs` failed on a pod without the
    # init container). Filter to Running pods server-side, then match
    # the init-container list IN PYTHON: a jsonpath filter on
    # initContainers[*].name errors with "can only compare one element
    # at a time" when a pod has 2+ init containers (the fix ADDS one,
    # so any add-on that already had an init step hits it), and
    # check=False turned that error into an empty string.
    listing = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "get",
            "pods",
            "-n",
            namespace,
            "-l",
            selector,
            "--field-selector",
            "status.phase=Running",
            "-o",
            # RAW string: jsonpath needs the LITERAL backslash-n escape,
            # not a real newline (found by review, 2026-11-24: a plain
            # string turned \\n into LF, client-go's parseQuote rejects a
            # raw newline as an unterminated quoted string, and every
            # post-fix proof failed with "bundle could not be read")
            r'jsonpath={range .items[*]}{.metadata.name}={.spec.initContainers[*].name}{"\n"}{end}',
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout.strip()
    pod = ""
    for line in listing.splitlines():
        name, _, inits = line.partition("=")
        if "filter-ca-certs" in inits.split():
            pod = name
            break
    if not pod:
        return False, ""
    r = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "exec",
            "-n",
            namespace,
            pod,
            "-c",
            container,
            "--",
            "cat",
            "/etc/ssl/certs/ca-certificates.crt",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if r.returncode == 0 and r.stdout.strip():
        with open(dest, "w") as f:
            f.write(r.stdout)
        return True, "bundle"
    # distroless: no cat. Fall back to the init container's report —
    # the same proof the script itself uses post-rollout.
    init_log = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "logs",
            "-n",
            namespace,
            pod,
            "-c",
            "filter-ca-certs",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if init_log.returncode == 0 and "ca-certs: ok" in init_log.stdout:
        # the init container proved the filtered bundle; keep its
        # report line as the artifact (the proof itself)
        with open(dest, "w") as f:
            f.write(init_log.stdout)
        return True, "init-report"
    return False, ""


VERIFIERS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verifiers")


def _chart_at_least(version: str, floor: str) -> bool:
    """version >= floor, numerically by dot-separated components
    (the script's ver_ge semantics — a LATER chart than the fixed one
    also has the fix; found by review, 2026-11-24: the exact-match
    check treated 0.3.44+ as pre-fix and failed the cell on a clean
    bundle)."""
    try:
        a = [int(p) for p in version.split(".")]
        b = [int(p) for p in floor.split(".")]
    except ValueError:
        return False
    for x, y in zip(a + [0] * len(b), b + [0] * len(a)):
        if x != y:
            return x > y
    return True


def _running_pod(kubeconfig: str, context: str, namespace: str, selector: str) -> str:
    """A Running pod that is NOT terminating.

    status.phase=Running alone does not exclude a Terminating pod (found
    by review, 2026-11-24: a pod with a deletionTimestamp keeps phase
    Running until its containers exit, so .items[0] could still be an
    old-generation pod — right after the CWA uninstall, whose pods are
    garbage-collected in the background, the language stage read a
    pre-fix bundle and failed the cell with "DIRTY while the chart is
    fixed"). The listing carries each pod's deletionTimestamp; a pod
    that has one is skipped."""
    out = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "-n",
            namespace,
            "get",
            "pods",
            "-l",
            selector,
            "--field-selector",
            "status.phase=Running",
            "-o",
            r'jsonpath={range .items[*]}{.metadata.name}={.metadata.deletionTimestamp}{"\n"}{end}',
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout.strip()
    for line in out.splitlines():
        name, _, deleting = line.partition("=")
        if name and not deleting.strip():
            return name
    return ""


def _cwa_chart_is_fixed(kubeconfig: str, context: str) -> bool:
    """Whether the cluster's crusoe-watch-agent release runs the fixed
    chart (0.3.43 OR LATER) — the ground truth for the log-collector's
    image expectation, independent of what this run attempted.

    Fail-loud on a failed probe (found by review, 2026-11-24: a failed
    read returned False — "pre-fix" — and the cell then failed on a
    clean bundle with a wrong message)."""
    r = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "-n",
            "crusoe-system",
            "get",
            "deployments",
            "-l",
            "app.kubernetes.io/name=crusoe-watch-agent",
            "-o",
            "jsonpath={.items[*].metadata.labels['helm-sh/helm-chart-version']}",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    # the chart version label is the reliable signal; fall back to the
    # release history when the label is absent
    if r.returncode == 0 and r.stdout.strip():
        # kubectl JOINS multiple Deployments' labels with spaces (found
        # by review, 2026-11-24: "0.3.43 0.3.43" fed whole to the
        # comparator raised ValueError -> False -> "pre-fix", failing
        # the cell on a fixed cluster). Take the first value; the
        # deployments of one release share the chart version.
        first = r.stdout.strip().split()[0]
        return _chart_at_least(first, "0.3.43")
    h = subprocess.run(
        [
            "helm",
            "--kubeconfig",
            kubeconfig,
            "--kube-context",
            context,
            "-n",
            "crusoe-system",
            "history",
            "crusoe-watch-agent",
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    import json as _json

    try:
        revisions = _json.loads(h.stdout)
    except ValueError as e:
        raise RuntimeError(
            "cannot read the crusoe-watch-agent release to ground the "
            f"image-bundle expectation: {(h.stderr or h.stdout).strip()[:120]}"
        ) from e
    deployed = [
        str(e.get("chart", "")) for e in revisions if e.get("status") == "deployed"
    ]
    if not deployed:
        raise RuntimeError(
            "no deployed crusoe-watch-agent revision to ground the "
            "image-bundle expectation"
        )
    chart_ver = deployed[0].removeprefix("crusoe-watch-agent-")
    return _chart_at_least(chart_ver, "0.3.43")


def _validate_log_collector(
    kubeconfig: str,
    context: str,
    namespace: str,
    selector: str,
    container: str,
    image: str,
    verifier_py: str,
) -> int:
    """The log-collector's three checks, aligned with vector's (2026-11-21).

    Unlike vector, the log-collector has NO SSL_CERT_FILE env override
    and NO CA mount (verified live): its runtime bundle IS the image
    bundle, so the fix path is the extended patch (certifi rewrite) or
    an image rebuild — a /etc/ssl/certs mount alone would work for the
    stdlib path but the pod is GPU-only (amd-gpu=true node affinity) and
    never exists on the CPU e2e clusters.

    Checks:
      1. env override: reported as ABSENT (documents that the runtime
         bundle is the image bundle — informational, not an error; the
         chart's design has no override to lose)
      2. runtime bundle: from the pod when one exists (GPU clusters);
         on CPU clusters the pod cannot exist, so the tier falls back
         to image-only with an explicit note — never a silent skip
      3. image bundle: the stdlib-ssl + certifi check inside the image
         (the verifier runs in the image because that is where the
         add-on's interpreter and certifi live; the extracted bundle
         is wired via EMUDHRA_DEFAULT_BUNDLE so the full check runs —
         stdlib store, mounted bundle, certifi — not the --bundle
         parse-only path)
    """
    import tempfile

    rc = 0

    # the chart-grounded expectation, computed ONCE (found by review,
    # 2026-11-24: step 2 always required clean, so a pre-fix GPU cluster
    # failed the runtime check while step 3 logged the same bundle as
    # "dirty as expected pre-fix" — the two steps contradicted each
    # other; the runtime bundle IS the image bundle for this add-on)
    cwa_fixed_now = _cwa_chart_is_fixed(kubeconfig, context)

    # 1. env override: the log-collector has none by design
    env = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "-n",
            namespace,
            "get",
            "ds",
            "crusoe-log-collector-amd",
            "-o",
            'jsonpath={.spec.template.spec.containers[?(@.name=="'
            + container
            + '")].env[?(@.name=="SSL_CERT_FILE")].value}',
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout.strip()
    if env:
        log.info("log-collector: SSL_CERT_FILE=%s (unexpected — chart has none)", env)
    else:
        log.info(
            "log-collector: no SSL_CERT_FILE override (by design) — its runtime "
            "bundle IS the image bundle; the fix path is the extended patch "
            "(certifi rewrite) or an image rebuild"
        )

    # 2. runtime bundle: only provable when a pod exists (GPU clusters).
    # Non-terminating Running pods only (found by review, 2026-11-24:
    # phase=Running does NOT exclude a Terminating pod — its phase
    # stays Running until the containers exit — so an old-generation
    # pod in its grace period handed back the pre-fix bundle).
    pod = _running_pod(kubeconfig, context, namespace, selector)
    if pod:
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "log-collector-runtime-bundle.crt")
            r = subprocess.run(
                [
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig,
                    "--context",
                    context,
                    "exec",
                    "-n",
                    namespace,
                    pod,
                    "-c",
                    container,
                    "--",
                    "cat",
                    "/etc/ssl/certs/ca-certificates.crt",
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                with open(dest, "w") as f:
                    f.write(r.stdout)
                expect_rt = (
                    ["--offline"]
                    if cwa_fixed_now
                    else ["--offline", "--expect-pre-fix"]
                )
                vrc = _run_python_verifier(verifier_py, image, expect_rt, dest)
                if vrc == 0:
                    log.info(
                        "log-collector (runtime bundle, pod %s): %s",
                        pod,
                        "clean — the fixed chart's image carries the fix"
                        if cwa_fixed_now
                        else "dirty as expected pre-fix (the CWA reinstall "
                        "is the fix path)",
                    )
                elif vrc == 2:
                    log.error(
                        "log-collector (runtime bundle, pod %s): NOT "
                        "CHECKED — the verifier could not run inside %s",
                        pod,
                        image,
                    )
                    rc = 1
                elif not cwa_fixed_now:
                    # rc 1 under --expect-pre-fix means NOT dirty (or
                    # unparseable) — the opposite of the dirty verdict
                    # (found by review, 2026-11-25: every rc 1 was
                    # logged as DIRTY, so a clean pre-fix bundle was
                    # reported as "the collector still trusts the
                    # distrusted roots")
                    log.error(
                        "log-collector (runtime bundle, pod %s): NOT DIRTY "
                        "as expected for a pre-fix chart (clean or "
                        "unparseable bundle) — the pre-fix control failed",
                        pod,
                    )
                    rc = 1
                else:
                    log.error(
                        "log-collector (runtime bundle, pod %s): DIRTY while "
                        "the chart is fixed — the collector trusts the "
                        "distrusted roots at runtime",
                        pod,
                    )
                    rc = 1
            else:
                log.error(
                    "log-collector: pod %s exists but its bundle could not be read",
                    pod,
                )
                rc = 1
    else:
        # the DS is GPU-only (amd-gpu=true node affinity): on the CPU e2e
        # clusters no pod can exist. NOT a silent skip — the image-bundle
        # check below still runs, and the absence is stated explicitly.
        log.info(
            "log-collector: no running pod (%s — the DaemonSet is GPU-only; "
            "CPU clusters cannot schedule it); validating the image bundle",
            selector,
        )

    # 3. image bundle: the verifier runs INSIDE the image (that is where
    #    the collector's interpreter and certifi live)
    with tempfile.TemporaryDirectory() as tmp:
        dest = os.path.join(tmp, "log-collector-image-bundle.crt")
        if extract_image_bundle(image, dest):
            # the image bundle is the runtime bundle here (no override,
            # no mount) — dirty IS the exposure, not an information
            # note. But the log-collector only gets the fix from the
            # CWA reinstall, so the expectation follows the chart THE
            # CLUSTER RUNS, not the --apply-upgrades flag (found by
            # review, 2026-11-24: the flag says the upgrade was
            # ATTEMPTED — a CMKv2 refusal or an already-fixed chart
            # left the image dirty or clean against the wrong
            # expectation, and this check fails the cell). The live
            # chart is read from the release; a fixed chart means the
            # image must be clean, anything else means pre-fix.
            expect = (
                ["--offline"] if cwa_fixed_now else ["--offline", "--expect-pre-fix"]
            )
            vrc = _run_python_verifier(verifier_py, image, expect, dest)
            if vrc == 0:
                log.info(
                    "log-collector (image bundle): %s",
                    "clean — the fixed chart's image carries the fix"
                    if cwa_fixed_now
                    else "dirty as expected pre-fix (the CWA reinstall is "
                    "the fix path)",
                )
            elif vrc == 2:
                log.error(
                    "log-collector (image bundle): NOT CHECKED — the "
                    "verifier could not run inside %s",
                    image,
                )
                rc = 1
            elif not cwa_fixed_now:
                # an ALREADY-CLEAN image is a pass, not a control
                # failure (found live, 2026-11-25: the log-collector
                # image v0.2.35+ ships a clean bundle — the pre-fix
                # control assumed the image was dirty, so every cell
                # on a pre-fix chart failed with "NOT DIRTY as
                # expected". The pre-fix control can only assert
                # dirt when the image actually predates the fix;
                # a clean image is the end state the fix aims for.
                # Distinguish the two: re-verify with the clean
                # expectation; clean passes, unparseable fails.)
                vrc_clean = _run_python_verifier(
                    verifier_py, image, ["--offline"], dest
                )
                if vrc_clean == 0:
                    log.info(
                        "log-collector (image bundle): already clean "
                        "(no pre-fix state to prove); the fix is a "
                        "no-op for this image"
                    )
                else:
                    log.error(
                        "log-collector (image bundle): neither pre-fix "
                        "nor clean — the pre-fix control failed on an "
                        "unparseable bundle"
                    )
                    rc = 1
            else:
                log.error(
                    "log-collector (image bundle): DIRTY while the chart "
                    "is fixed — the collector still trusts the distrusted "
                    "roots",
                )
                rc = 1
        else:
            log.error(
                "log-collector: could not extract the image bundle from %s", image
            )
            rc = 1

    return rc


def _shared_bundle_name(bundle_path: str) -> str:
    """A per-cell unique name in the shared e2e-tmp/ directory.

    Found by review, 2026-11-24: the fixed basenames (vector-runtime-
    bundle.crt etc.) raced across concurrent matrix cells — each cell
    overwrote the same file and could verify another cluster's bundle.
    The cell name (thread-local) makes the name unique per cell."""
    from e2e.lib.cmk_matrix import _cell

    cell = getattr(_cell, "name", None) or os.environ.get("E2E_CELL_NAME", "cell")
    return f"{cell}-{os.path.basename(bundle_path)}"


def _run_python_verifier(
    verifier_py: str, image: str, args: list[str], bundle_path: str
) -> int:
    """Run the python verifier inside the image against one bundle.

    The bundle is mounted from the docker-shared e2e-tmp/ (macOS Docker
    does not share python's default tempdir — same trap as the rust
    tier, found live 2026-11-21)."""
    shared = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "..",
        "..",
        "e2e-tmp",
    )
    os.makedirs(shared, exist_ok=True)
    shared_bundle = os.path.join(shared, _shared_bundle_name(bundle_path))
    with open(bundle_path) as src, open(shared_bundle, "w") as dst:
        dst.write(src.read())
    # the verifier runs INSIDE the image via a direct docker run: the
    # image's own python3 + certifi are what the collector uses at
    # runtime, so the check must exercise them, not the host's.
    # EMUDHRA_DEFAULT_BUNDLE (not --bundle) points the verifier at the
    # extracted file (found by review, 2026-11-25: --bundle made main()
    # take the bundle-only path, so the stdlib default-verify-paths and
    # certifi checks never ran and the log line claimed a coverage the
    # call did not have. With the env var the full in-image check runs:
    # the stdlib store (cafile + capath), the mounted bundle, and
    # certifi when the image ships it.)
    r = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            f"{os.path.dirname(verifier_py)}:/vpy:ro",
            "-v",
            f"{shared}:/vbundles:ro",
            "-e",
            "EMUDHRA_DEFAULT_BUNDLE=/vbundles/" + os.path.basename(shared_bundle),
            "--entrypoint",
            "python3",
            image,
            "/vpy/verify_trust.py",
            "--offline",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    # docker/loader failures are tooling, not verdicts (found by
    # review, 2026-11-25: an image without python3 exits 127, an OCI
    # exec failure 126, a docker pull/mount error 125 — all read as
    # the DIRTY verdict. This path fails closed, but the diagnosis was
    # wrong. Normalize to 2, the tooling code the rust tier uses.)
    if r.returncode in (125, 126, 127):
        log.error(
            "python verifier could not run inside %s (tooling, rc=%d): %s",
            image,
            r.returncode,
            (r.stderr or r.stdout).strip()[:200],
        )
        return 2
    return r.returncode


def _validate_vector(
    kubeconfig: str,
    context: str,
    namespace: str,
    selector: str,
    container: str,
    image: str,
    rust_dir: str,
) -> int:
    """Vector's three checks: env override, runtime bundle, image bundle.

    The runtime bundle is extracted from the RUNNING pod (the chart's
    filtered /etc/crusoe-ca-trust bundle, what SSL_CERT_FILE resolves
    to) — found live, 2026-11-21: checking only the image bundle
    misread the exposure, because vector never reads the image bundle
    at runtime when the override is present."""
    import tempfile

    rc = 0

    # 1. the env override must be present and point at the chart bundle
    env = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "-n",
            namespace,
            "get",
            "pods",
            "-l",
            selector,
            "-o",
            'jsonpath={.items[0].spec.containers[?(@.name=="'
            + container
            + '")].env[?(@.name=="SSL_CERT_FILE")].value}',
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    ).stdout.strip()
    if not env:
        log.error(
            "vector: SSL_CERT_FILE env override MISSING — vector reads the "
            "dirty image bundle at runtime; the chart's filter is not engaged"
        )
        rc = 1
    else:
        log.info("vector: SSL_CERT_FILE=%s (the chart's filtered bundle)", env)

    # 2. the runtime bundle (from the running pod) must be clean.
    # Non-terminating Running pods only: same stale-pod risk as the
    # post-fix proof.
    pod = _running_pod(kubeconfig, context, namespace, selector)
    if pod and env:
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "vector-runtime-bundle.crt")
            r = subprocess.run(
                [
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig,
                    "--context",
                    context,
                    "exec",
                    "-n",
                    namespace,
                    pod,
                    "-c",
                    container,
                    "--",
                    "cat",
                    env,
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip():
                with open(dest, "w") as f:
                    f.write(r.stdout)
                # run the rust verifier against the RUNTIME bundle
                # (offline → the host-side runner; the distroless
                # vector image has no openssl for the in-image parse)
                vrc = _run_rust_verifier(rust_dir, image, ["--offline"], dest)
                if vrc == 0:
                    log.info(
                        "vector (runtime bundle %s): clean — the exposure "
                        "contract holds",
                        env,
                    )
                elif vrc == 2:
                    log.error(
                        "vector (runtime bundle %s): NOT CHECKED — the "
                        "verifier could not run inside the image; the "
                        "exposure contract is unverified",
                        env,
                    )
                    rc = 1
                else:
                    log.error(
                        "vector (runtime bundle %s): DIRTY — vector trusts "
                        "the distrusted roots at runtime",
                        env,
                    )
                    rc = 1
            else:
                # distroless: no cat. Fall back to the init container's
                # report — the same proof extract_pod_bundle uses for
                # the other distroless add-ons (found by review,
                # 2026-11-25: the vector image has no shell, so the
                # exec cat always failed and every cell with the Watch
                # Agent failed at the language stage for tooling
                # reasons. The filter-ca-certs init logs 'ca-certs: ok,
                # installed N certificates' after writing the filtered
                # bundle the main container mounts — that line IS the
                # runtime-bundle proof.)
                init_log = subprocess.run(
                    [
                        "kubectl",
                        "--kubeconfig",
                        kubeconfig,
                        "--context",
                        context,
                        "logs",
                        "-n",
                        namespace,
                        pod,
                        "-c",
                        "filter-ca-certs",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if init_log.returncode == 0 and "ca-certs: ok" in init_log.stdout:
                    log.info(
                        "vector (runtime bundle): the filter-ca-certs init "
                        "container proved the filtered bundle: %s",
                        init_log.stdout.strip(),
                    )
                else:
                    log.error(
                        "vector: could not read the runtime bundle %s from "
                        "pod %s (no cat in the image, and the init container "
                        "report is unavailable)",
                        env,
                        pod,
                    )
                    rc = 1
    if not pod:
        log.error("vector: no running pod found (%s)", selector)
        rc = 1

    # 3. the image bundle — informational: expected dirty pre-upgrade
    #    (the override is what protects the runtime), clean after the
    #    CWA upgrade
    with tempfile.TemporaryDirectory() as tmp:
        dest = os.path.join(tmp, "vector-image-bundle.crt")
        # The expectation follows the chart the cluster RUNS, not
        # the --apply-upgrades flag (found by review, 2026-11-24:
        # the flag says the upgrade was ATTEMPTED — a CMKv2 refusal
        # or an already-fixed chart left the image against the wrong
        # expectation; the log-collector check beside us already
        # made this switch). The stage runs AFTER the upgrades, so
        # the live chart is the ground truth.
        cwa_fixed_vec = _cwa_chart_is_fixed(kubeconfig, context)
        # extract_image_bundle, not docker run --entrypoint cat (found
        # by review, 2026-11-25: the vector image is distroless — no
        # cat — so the read failed, the else branch only warned, and
        # the cell passed with the image-bundle check never run. The
        # log-collector check beside us already reads the bundle this
        # way and fails the cell when it cannot.)
        if not extract_image_bundle(image, dest):
            if cwa_fixed_vec:
                log.error(
                    "vector: could not read the image bundle from %s while "
                    "the chart is fixed — the image-bundle check did not "
                    "run; the env override remains the only verified "
                    "runtime protection",
                    image,
                )
                rc = 1
            else:
                log.warning(
                    "vector: could not read the image bundle from %s "
                    "(pre-fix chart; the env override remains the runtime "
                    "protection)",
                    image,
                )
            return rc
        expect = ["--offline"] if cwa_fixed_vec else ["--offline", "--expect-pre-fix"]
        vrc = _run_rust_verifier(rust_dir, image, expect, dest)
        if vrc == 0:
            log.info(
                "vector (image bundle): %s",
                "clean — the fixed chart's image carries the fix"
                if cwa_fixed_vec
                else "dirty as expected pre-upgrade (the env override "
                "protects the runtime)",
            )
        elif vrc == 2:
            log.error(
                "vector (image bundle): NOT CHECKED — the verifier could "
                "not run inside %s; the image-bundle check did not run",
                image,
            )
            rc = 1
        elif not cwa_fixed_vec:
            # rc 1 under --expect-pre-fix means NOT dirty (or
            # unparseable) — the old code logged it as the expected
            # "still dirty" and PASSED the cell (found by review,
            # 2026-11-25)
            log.error(
                "vector (image bundle): NOT DIRTY as expected for a "
                "pre-fix chart (clean or unparseable bundle) — the "
                "pre-fix control failed",
            )
            rc = 1
        else:
            # informational: the image bundle is not the runtime
            # exposure when the override is present
            if cwa_fixed_vec:
                # the fixed chart still templates the UPSTREAM vector
                # image (found live, 2026-11-25: chart 0.3.43 runs
                # ghcr.io/vectordotdev/vector:0.55.0-debian, whose
                # bundle carries the distrusted roots — the CWA
                # reinstall does NOT rebuild the vector image; the
                # chart's filter-ca-certs init + SSL_CERT_FILE
                # override are the protection, and the runtime-bundle
                # check above already gates them. A dirty image
                # bundle on a fixed chart is the EXPECTED state, not
                # a regression — report it informationally)
                log.info(
                    "vector (image bundle): still dirty — the fixed "
                    "chart keeps the upstream image; the env override "
                    "remains the runtime protection (verified clean "
                    "above)"
                )
            else:
                log.info(
                    "vector (image bundle): still dirty — the chart is "
                    "pre-fix; the env override remains the runtime "
                    "protection"
                )

    return rc


def _run_rust_verifier(
    rust_dir: str, image: str, args: list[str], bundle_path: str
) -> int:
    """Build (containerized, once) and run the rust verifier against one
    bundle, inside the image. Returns the verifier's rc."""
    # ABSOLUTE paths: docker -v requires them; a relative rust_dir makes
    # the mount fail with rc=125 (found live, 2026-11-21)
    rust_dir = os.path.abspath(rust_dir)
    binary = os.path.join(
        rust_dir,
        "target",
        "x86_64-unknown-linux-gnu",
        "release",
        "verify-trust",
    )
    global _RUST_BUILD_FAILED
    # fast path WITHOUT the lock (found by review, 2026-11-24: the Go
    # build got an unlocked exists-check but the rust path took the lock
    # on every call — twice per cell, up to 4 cells — blocking behind
    # another cell's Go build for up to 300s to do one os.path.exists)
    if os.path.exists(binary):
        # OFFLINE runs go to the host-side runner (found by review,
        # 2026-11-25: --offline only parses the bundle, which needs
        # openssl the distroless add-on images do not ship)
        if "--offline" in args:
            return _run_rust_offline_on_host(rust_dir, binary, args, bundle_path)
        return _run_rust_in_image(rust_dir, binary, image, args, bundle_path)
    with _BUILD_LOCK:
        if not os.path.exists(binary) and not _RUST_BUILD_FAILED:
            log.info("rust verifier not built; building in a linux/amd64 container")
            r = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/amd64",
                    "-v",
                    f"{rust_dir}:/src",
                    "-w",
                    "/src",
                    "rust:1-slim",
                    "sh",
                    "-c",
                    (
                        "apt-get update -qq >/dev/null 2>&1; "
                        "apt-get install -y -qq libssl-dev pkg-config "
                        "build-essential >/dev/null 2>&1; "
                        "cargo build --release --target "
                        "x86_64-unknown-linux-gnu"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=900,
                check=False,
            )
            if r.returncode != 0:
                _RUST_BUILD_FAILED = True
                log.error(
                    "rust verifier build failed (rc=%d); not retrying this run: %s",
                    r.returncode,
                    (r.stderr or r.stdout).strip()[:200],
                )
    if not os.path.exists(binary):
        log.error(
            "rust verifier could not be built (container build failed); "
            "cannot validate %s",
            image,
        )
        # 2 = tooling (found by review, 2026-11-25: returning 1 here
        # read as the DIRTY verdict — a wrong diagnosis on the runtime
        # check, and a silent pass on the pre-fix image-bundle path)
        return 2
    if "--offline" in args:
        return _run_rust_offline_on_host(rust_dir, binary, args, bundle_path)
    return _run_rust_in_image(rust_dir, binary, image, args, bundle_path)


def _run_rust_offline_on_host(
    rust_dir: str, binary: str, args: list[str], bundle_path: str
) -> int:
    """Run the verifier's OFFLINE (bundle-parsing) checks in rust:1-slim,
    not inside the add-on image (found by review, 2026-11-25: the vector
    image is distroless — no openssl, no shell, sometimes no glibc for
    the binary — so the in-image run always exited 2 and every cell with
    the Watch Agent failed at the language stage for tooling reasons.
    With --offline the verifier only parses certificate subjects, which
    tests nothing about the target image's TLS stack; the image's own
    userland is irrelevant to that check. rust:1-slim is the image the
    binary was BUILT in, so its glibc/libssl always match. The ONLINE
    TLS-stack checks stay inside the add-on image — they are what is
    under test.)"""
    shared = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "..",
        "..",
        "e2e-tmp",
    )
    os.makedirs(shared, exist_ok=True)
    shared_bundle = os.path.join(shared, _shared_bundle_name(bundle_path))
    with open(bundle_path) as src, open(shared_bundle, "w") as dst:
        dst.write(src.read())
    r = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            f"{os.path.dirname(binary)}:/vbin:ro",
            "-v",
            f"{shared}:/vbundles:ro",
            "-e",
            "EMUDHRA_DEFAULT_BUNDLE=/vbundles/" + os.path.basename(shared_bundle),
            "--entrypoint",
            "/vbin/verify-trust",
            "rust:1-slim",
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if r.returncode in (2, 125, 126, 127):
        log.error(
            "rust verifier could not run in rust:1-slim (tooling, rc=%d): %s",
            r.returncode,
            (r.stderr or r.stdout).strip()[:200],
        )
        return 2
    return r.returncode


def _run_rust_in_image(
    rust_dir: str, binary: str, image: str, args: list[str], bundle_path: str
) -> int:
    """Run the built verifier inside the image. The bundle must live
    under a DOCKER-SHARED path: python's default tempdir
    (/var/folders/...) is NOT in macOS Docker's file-sharing allowlist —
    mounts come up empty or dir-ified (found live, 2026-11-21: the
    verifier read an empty dir and reported the clean runtime bundle as
    DIRTY). The repo's e2e-tmp/ (gitignored) is shared like the rest of
    the workspace. Parent dirs are mounted (not single files) because
    macOS Docker dir-ifies file mounts."""
    shared = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "..",
        "..",
        "e2e-tmp",
    )
    os.makedirs(shared, exist_ok=True)
    shared_bundle = os.path.join(shared, _shared_bundle_name(bundle_path))
    with open(bundle_path) as src, open(shared_bundle, "w") as dst:
        dst.write(src.read())
    r = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            f"{os.path.dirname(binary)}:/vbin:ro",
            "-v",
            f"{shared}:/vbundles:ro",
            "-e",
            "EMUDHRA_DEFAULT_BUNDLE=/vbundles/" + os.path.basename(shared_bundle),
            "--entrypoint",
            "/vbin/verify-trust",
            image,
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    # rc 2 = the verifier could not RUN (no openssl CLI in the image,
    # or the image cannot load the binary) — a tooling failure, not a
    # verdict (found by review, 2026-11-25: the vector image is
    # distroless, so every bundle "failed to parse" and the checks
    # below reported a confident DIRTY diagnosis for a bundle that was
    # never read). docker/loader failures are tooling too (found by
    # review, 2026-11-25: a missing shared library or ELF interpreter
    # exits 127, an OCI exec failure 126, a docker pull/mount error
    # 125 — none of which the binary produced, but all of which
    # reached the callers as a DIRTY verdict). Normalize them all to
    # 2 so the callers can tell tooling from exposure.
    if r.returncode in (2, 125, 126, 127):
        log.error(
            "rust verifier could not run inside %s (tooling, rc=%d): %s",
            image,
            r.returncode,
            (r.stderr or r.stdout).strip()[:200],
        )
        return 2
    return r.returncode


def verify_language_stores(kubeconfig: str, context: str) -> int:
    """Run the Python and Rust trust-store verifiers inside the images
    of the add-ons THIS SCRIPT upgrades — the Watch Agent stack (the
    CWA reinstall recreates it), the way those runtimes read trust:
    stdlib ssl for the log-collector, native-tls + rustls for vector.
    The Go verifier already covered the Go add-ons (coredns, konnectivity,
    kube-state-metrics, CSI driver, autoscaler) in the pre/post-fix
    phases; cert-manager is not installed on a fresh cluster.

    Scoped to the script's add-ons only: fluent-bit (C) and the
    extended-coverage images are NOT targeted here — they belong to the
    staging work. The Python check covers the system bundle only (the
    file MR 24's mount replaces); certifi is the extended patch's job.
    A missing docker, an unbuilt verifier, or a failed check is an
    ERROR (escalated 2026-11-21: the rust skip hid that vector's image
    bundle still carries the distrusted roots — the validation is the
    only tier that exercises the Rust TLS stacks).

    VECTOR gets THREE checks (found live, 2026-11-21: the image-bundle
    check alone misread the exposure — vector's runtime reads the
    chart's filtered bundle via SSL_CERT_FILE, not the image bundle):
      1. the ENV OVERRIDE is present (SSL_CERT_FILE points at the
         chart's /etc/crusoe-ca-trust bundle) — if it were dropped,
         vector would silently read the dirty image bundle. ERROR.
      2. the RUNTIME bundle (the pod's /etc/crusoe-ca-trust, what
         SSL_CERT_FILE resolves to) is clean — the exposure contract.
         ERROR if dirty.
      3. the IMAGE bundle is reported informationally: expected dirty
         pre-upgrade (the override is what protects the runtime). This
         stage runs BEFORE the upgrades stage, so it never claims a
         post-upgrade state — it only notes whether the image already
         carries the fix.
    """
    import shutil

    language_rc = 0
    if not shutil.which("docker"):
        log.error("docker not found; cannot run the language validations")
        return 1

    # (image selector, container, runtime name, verifier command)
    targets = [
        (
            "crusoe-system",
            "app=crusoe-log-collector-amd",
            "log-collector",
            "python3",
            [
                "/verify_trust.py",
                "--offline",
                "--bundle",
                "/etc/ssl/certs/ca-certificates.crt",
            ],
        ),
        (
            "crusoe-system",
            "app.kubernetes.io/name=crusoe-watch-agent",
            "vector",
            "verify-trust",
            [],
        ),
    ]
    verifier_py = os.path.join(VERIFIERS, "python-verifier", "verify_trust.py")
    rust_dir = os.path.join(VERIFIERS, "rust-verifier")

    for namespace, selector, container, runtime, args in targets:
        # the image comes from a NON-TERMINATING RUNNING POD when one
        # exists (found by review, 2026-11-24: .items[0] right after
        # the CWA uninstall can be an old-generation pod in its grace
        # period — the same stale-pod risk _running_pod was added for —
        # and its dirty image then failed the cell with "DIRTY while
        # the chart is fixed"), else from the DaemonSet (the
        # log-collector is GPU-only: no pod on CPU clusters, but its
        # DS still names the image — found live, 2026-11-21: the
        # pod-only lookup silently skipped the tier)
        live_pod = _running_pod(kubeconfig, context, namespace, selector)
        image = ""
        if live_pod:
            image = subprocess.run(
                [
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig,
                    "--context",
                    context,
                    "-n",
                    namespace,
                    "get",
                    "pod",
                    live_pod,
                    "-o",
                    'jsonpath={.spec.containers[?(@.name=="' + container + '")].image}',
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            ).stdout.strip()
        if not image:
            image = subprocess.run(
                [
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig,
                    "--context",
                    context,
                    "-n",
                    namespace,
                    "get",
                    "ds",
                    "-l",
                    selector,
                    "-o",
                    'jsonpath={.items[0].spec.template.spec.containers[?(@.name=="'
                    + container
                    + '")].image}',
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            ).stdout.strip()
        if not image:
            # an absent add-on is NOT a defect (found by review,
            # 2026-11-25: clusters running the legacy telemetry agent
            # have no crusoe-watch-agent release — the script's
            # documented "legacy crusoe-telemetry-agent" WARN, which
            # every other stage treats as expected — but this stage
            # failed the cell for it. Probe the release: absent means
            # nothing to validate, not a failure; present-but-unreadable
            # keeps the hard failure.)
            rel_r = subprocess.run(
                [
                    "helm",
                    "--kubeconfig",
                    kubeconfig,
                    "--kube-context",
                    context,
                    "-n",
                    namespace,
                    "list",
                    "-q",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            # a FAILED probe is a hard failure, not "not installed"
            # (found by review, 2026-11-25: an API blip or expired exec
            # credentials made stdout empty, the release read as
            # absent, and the cell passed without validating anything)
            if rel_r.returncode != 0:
                log.error(
                    "%s: the release probe failed (helm list rc=%d): %s — "
                    "cannot tell whether it is installed",
                    container,
                    rel_r.returncode,
                    (rel_r.stderr or "").strip()[:200],
                )
                language_rc = 1
                continue
            rel = rel_r.stdout.split()
            if "crusoe-watch-agent" not in rel:
                log.info(
                    "%s not installed in %s (no release, no %s workload) — "
                    "nothing to validate",
                    container,
                    namespace,
                    selector,
                )
                continue
            log.error(
                "%s is installed (release present) but not found (%s) — "
                "neither a pod nor a DaemonSet names its image; cannot "
                "validate",
                container,
                selector,
            )
            language_rc = 1
            continue

        if runtime == "verify-trust":
            language_rc |= _validate_vector(
                kubeconfig, context, namespace, selector, container, image, rust_dir
            )
            continue

        if runtime == "python3":
            language_rc |= _validate_log_collector(
                kubeconfig, context, namespace, selector, container, image, verifier_py
            )
            continue

        # every known runtime dispatched above; an unknown one is a bug
        log.error("%s: unknown runtime %r — cannot validate", container, runtime)
        language_rc = 1
    return language_rc


def patch_fingerprint(kubeconfig: str, context: str) -> str:
    """A hash over ONLY the CA-bundle targets — the add-ons the
    idempotent re-run applies. The full fingerprint() also covers the
    upgrade targets, whose specs the re-run never touches; hashing them
    there would trip on control-plane reconciles of add-ons the re-run
    has nothing to do with (the same scoping lesson fingerprint()'s own
    docstring records)."""
    import hashlib
    import json as _json

    targets = [deploy for _ns, deploy, _sel, _ctr, _only in CA_BUNDLE_ADDONS]
    # FAIL CLOSED (found by review, 2026-11-24: check=False plus a
    # ValueError -> "" made both sides of the idempotency comparison
    # equal on a failed read — expired exec credentials, the DNS flap,
    # RBAC — and the gate passed silently. The sibling fingerprint()
    # already raises; this must too.)
    out = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "get",
            "deployments",
            "-A",
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    items = _json.loads(out.stdout).get("items", [])
    specs = [
        _json.dumps(i.get("spec", {}), sort_keys=True)
        for i in items
        if i.get("metadata", {}).get("name") in targets
    ]
    return hashlib.sha256("".join(sorted(specs)).encode()).hexdigest()


def fingerprint(kubeconfig: str, context: str) -> str:
    """A hash over the specs of the workloads THE SCRIPT TARGETS —
    its CA-bUNDLE_ADDONS plus the upgrade add-ons' workloads.

    Scoped on purpose (found live: a control-plane reconcile of an
    untargeted Deployment tripped the check on a fresh cluster): the
    whole-namespace hash saw writes the script had nothing to do
    with. Only the script's own targets can move this fingerprint.
    """
    import hashlib
    import json as _json

    # the CA-bundle targets plus the upgrade targets: the dry-run
    # inertness check (before any apply) and the upgrade stages both
    # rely on it seeing their targets. The idempotent re-run compares
    # its own before/after with a SCOPED fingerprint (the re-run only
    # applies the CA-bundle patches, so hashing the upgrade targets
    # there would trip on control-plane reconciles of add-ons the
    # re-run never touched).
    targets = [deploy for _ns, deploy, _sel, _ctr, _only in CA_BUNDLE_ADDONS]
    targets += [
        "cluster-autoscaler",
        "crusoe-csi-driver-fs-controller",
        "crusoe-csi-driver-ssd-controller",
        "crusoe-watch-agent",
    ]
    out = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "get",
            "deployments,daemonsets",
            "-A",
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout
    docs = _json.loads(out)
    # hash the SPEC only (found live, twice: a fresh cluster's DaemonSets
    # settle for minutes after STATE_RUNNING — status fields, generation
    # and managedFields move with no spec change, tripping the check).
    # A dry-run that changes anything moves the spec; nothing else may.
    items = sorted(
        _json.dumps(
            {
                "name": item["metadata"]["name"],
                "spec": item.get("spec", {}),
            },
            sort_keys=True,
        )
        for item in docs.get("items", [])
        if item["metadata"]["name"] in targets
    )
    return hashlib.sha256("\n".join(items).encode()).hexdigest()


# one stable private working directory per cluster/context (found by
# review, 2026-11-25: a fresh mkdtemp per run_script call meant the
# kept-on-failure directory was never reused — the script finds its
# recovery state only through CWD-relative paths, so a kept cluster's
# next run started in an empty directory, read "not installed", and
# passed as clean while the watch agent was gone. The stable dir is
# created once per cell and passed to every call, so the recovery
# state survives between runs against the same cluster.)
_CELL_CWD: dict[str, str] = {}


def cwa_ondelete_strategies(kubeconfig: str, context: str) -> dict[str, str] | None:
    """name -> updateStrategy.type for every DaemonSet of the
    crusoe-watch-agent helm release, or None when the listing fails.

    The rollback-validation stage compares this map before and after
    the script's --rollback: the downgrade's reinstall recreates the
    release's DaemonSets with the chart-default RollingUpdate, and the
    restore loop must put OnDelete back on every DaemonSet that had it
    (found by review, 2026-12-01: the apply path restored, the
    rollback path did not — the exact gap this stage exists to catch
    regressing)."""
    import json as _json

    r = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "get",
            "daemonsets",
            "-n",
            "crusoe-system",
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if r.returncode != 0:
        return None
    try:
        docs = _json.loads(r.stdout)
    except ValueError:
        return None
    out: dict[str, str] = {}
    for item in docs.get("items", []):
        ann = item.get("metadata", {}).get("annotations", {}) or {}
        if ann.get("meta.helm.sh/release-name") != "crusoe-watch-agent":
            continue
        out[item["metadata"]["name"]] = (
            item.get("spec", {}).get("updateStrategy", {}).get("type", "")
        )
    return out


def cell_cwd(kubeconfig: str, context: str) -> str:
    """One stable private directory per CLUSTER, not per process (found
    by review, 2026-11-25: the key was the temp kubeconfig path, which
    credentials() recreates on every run, and the value was a fresh
    mkdtemp — so a kept cluster's next run started in an empty
    directory again and read 'not installed' as clean. The directory
    is now derived from the cluster name the thread-local carries
    (the same name CmkCluster uses), so the recovery state survives
    across runs and processes.)"""
    from e2e.lib.cmk_matrix import _cell

    name = getattr(_cell, "name", "") or os.environ.get("EMUDHRA_E2E_CMK_NAME", "")
    if not name:
        # a direct scenario() call with no matrix context: fall back
        # to a per-process directory (nothing to be stable across)
        name = f"adhoc-{os.getpid()}"
    key = name
    d = _CELL_CWD.get(key)
    base = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "..",
        "..",
        "e2e-tmp",
    )
    os.makedirs(base, exist_ok=True)
    d = os.path.join(base, f"cmk-fleet-cell.{name}")
    # exist_ok (found by review, 2026-11-25: concurrent workers can
    # both pass the isdir check and the loser raised FileExistsError
    # through fut.result(), aborting the scenario)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    _CELL_CWD[key] = d
    return d


def run_script(
    kubeconfig: str, context: str, *args: str, _subdir: str = "main"
) -> subprocess.CompletedProcess[str]:
    """Run the fix script against the throwaway cluster, pinned.

    The script's stdout/stderr lands in the per-cell LOG FILE too, not
    just the live stdout pane: the script's own OK/FAIL/SKIP report and its
    Summary line are the primary evidence for a cell's verdict, and a
    kept-cluster re-run or a post-mortem reads the log file, not the
    terminal scrollback. Logged verbatim (log.info, one line each) so
    the file keeps the script's exact formatting."""
    # --log-level debug: the e2e wants the full trace (per-step progress
    # lines) in the per-cell logs; a human run stays at the info default
    # PRIVATE cwd (found by review, 2026-11-25: without cwd= the script
    # ran in the developer's checkout, where the CWA reinstall's
    # cwd_trusted gate can FAIL (a group-writable directory, umask 002)
    # for a reason unrelated to the script under test — and the backup
    # and recovery files (which may contain credentials) landed in the
    # developer's tree, shared by up to 4 concurrent cells. The offline
    # tier already runs the script in a mkdtemp 0700 for the same
    # reason.)
    # a PER-ADD-ON subdirectory (found by review, 2026-11-25: the
    # upgrades stage runs four run_script calls in parallel against one
    # shared cell directory, and any successful call's cleanup wiped
    # the CWA run's values backup mid-reinstall — the exact recovery
    # state the stable directory exists to keep. Each call gets its own
    # subdirectory, reused across runs for the same add-on, so the
    # recovery state survives AND no concurrent cleanup can touch it.)
    workdir = os.path.join(cell_cwd(kubeconfig, context), _subdir)
    # explicit 0700 (found by review, 2026-11-25: makedirs' mode is
    # masked by the umask, so umask 002 left the subdirectory 0775 —
    # group-writable — and the script's cwd_trusted gate refused the
    # CWA reinstall on the exact hosts the private cwd exists for)
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    os.chmod(workdir, 0o700)
    r = None
    try:
        r = subprocess.run(
            [
                "bash",
                SCRIPT,
                "--log-level",
                "debug",
                "--kubeconfig",
                kubeconfig,
                "--context",
                context,
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
            # stdin CLOSED (found by review, 2026-11-24: the script inherited
            # the terminal's fd 0, so its interactive confirm gates saw -t 0,
            # printed the prompt into the captured stderr where nobody sees
            # it, and blocked on read until the 1800s timeout — several
            # matrix cells could hang on the same TTY at once. With no stdin
            # the gates take their non-interactive path and refuse cleanly.)
            stdin=subprocess.DEVNULL,
            cwd=workdir,
        )
    finally:
        # KEEP the directory when the run failed (found by review,
        # 2026-11-25: the script's cwd is the only place it stores
        # reinstall-recovery state — the values backup and the
        # ./crusoe-emudhra-recovery.XXXXXX/ directory the FAIL line
        # names. Deleting it on failure destroyed the recovery files
        # and the post-mortem evidence, and a kept cluster's next run
        # read "not installed" and passed as clean. The directory is
        # 0700, so a kept one passes the script's cwd_trusted /
        # trusted_backup gates on a re-run that reuses it.)
        # r is None when subprocess.run raised (found by review,
        # 2026-11-25: a TimeoutExpired ran this finally with r unbound,
        # and the UnboundLocalError replaced the timeout in the cell's
        # failure detail — hiding the real cause and skipping the
        # kept-directory log line, exactly when a half-done CWA
        # reinstall needs it most)
        if r is not None and r.returncode == 0:
            # success: clear the recovery state (a completed recovery
            # leaves nothing to keep), but keep the directory itself —
            # the next call for this cluster reuses it.
            # NEVER in --dry-run mode (found live, 2026-11-25: the
            # dry-run's "would complete the interrupted reinstall"
            # exits 0, and this cleanup then DELETED the values backup
            # the apply/upgrade stages needed to actually complete the
            # recovery — the upgrade then read "not installed" and the
            # cell passed while the cluster had lost its watch agent.
            # A dry run changes nothing; it must keep nothing changed
            # here either.)
            # KEEP the script's values backups (found live, 2026-12-01:
            # the script deliberately KEEPS
            # <addon>-values-backup-<id>.yaml after a successful apply —
            # it is the --rollback's input, not recovery state — and
            # this cleanup deleted it, so the rollback-validation stage
            # read "no values backup from that run is present" and the
            # cell failed on a healthy cluster. The backup is 0600 and
            # cluster-scoped by name; the README tells the operator to
            # delete it once satisfied.)
            if "--dry-run" in args:
                log.debug("dry-run: keeping the working directory as-is")
            else:
                for f in os.listdir(workdir):
                    if "-values-backup-" in f:
                        continue
                    p = os.path.join(workdir, f)
                    try:
                        if os.path.isdir(p) and not os.path.islink(p):
                            shutil.rmtree(p, ignore_errors=True)
                        else:
                            os.unlink(p)
                    except FileNotFoundError:
                        pass
        else:
            log.error(
                "script failed or timed out; its working directory "
                "(values backup, recovery files) is kept for recovery: %s",
                workdir,
            )
    if r.stdout:
        for line in r.stdout.rstrip("\n").splitlines():
            log.info("script: %s", line)
    if r.stderr:
        for line in r.stderr.rstrip("\n").splitlines():
            log.error("script stderr: %s", line)
    return r


# The script's DOCUMENTED refusals: FAIL lines that are the script working
# as designed on a cluster with platform-managed gaps, not bugs (found
# live, 2026-11-20 on us-west1-a: the CMKv2 watch-agent refusal and the
# GB/AMD cilium 1.19.6 cap both exit 1 by design — they need platform
# action, not a script fix).
DOCUMENTED_REFUSALS = (
    # Narrow, refusal-SPECIFIC substrings (found by review, 2026-11-24:
    # the broad "Manual action needed" also matched the od_failed line —
    # "updateStrategy OnDelete could not be set back on: … Manual
    # action needed: see the list below" — which is a real failure of
    # the script's own remediation, not a platform gap, so a failed
    # kubectl patch after the CWA reinstall was recorded as a pass).
    "managed by the Crusoe control plane",
    # the OnDelete-behind refusals: the chart has the fix but the pods
    # move only when someone deletes them (CRUSOE-76856) — platform
    # policy, not a script failure
    "use updateStrategy OnDelete and still run the old version",
    # the platform-gap ADVISORY for any minor (found by review,
    # 2026-11-24: the hard-coded 1.36 form stopped matching once the
    # CLI's newest minor moved past 1.36 — the WARN then read as an
    # unexpected failure and failed the cell. A REGEX entry ("re:"
    # prefix): the "yet" wording still excludes the below-1.33 FAIL,
    # which says "none is planned".)
    re.compile(r"no fixed autoscaler image for Kubernetes 1\.\d+ yet"),
    # the operator advisories: the operators manage their own
    # DaemonSets, so the script cannot patch or upgrade them
    "this script cannot patch or upgrade it",
    # the cilium advisories: the host-bundle procedure / multi-hop
    # upgrade is runbook territory
    "the host-bundle procedure",
    "upgrade Cilium yourself per the CMK runbook",
    # the legacy telemetry-agent advisory: the agent is gone from the
    # catalog, so the script can only advise
    "legacy crusoe-telemetry-agent",
    # the interrupted-reinstall recovery PENDING state (found live,
    # 2026-11-25: a mid-run network blip failed the CWA install after
    # the uninstall; the next run's --list correctly reports the
    # pending recovery as a FAIL — but the harness's survey gate read
    # it as an unexpected failure and returned before the upgrades
    # stage could COMPLETE the recovery. The recovery is the script
    # working as designed: the pending state is real, and the same
    # run's upgrade stage finishes it.)
    # NOT "the upgrade stage finishes it" (found by review,
    # 2026-11-26: the script's recovery branch only installs when
    # stdin is a terminal — run_script always closes stdin, so the
    # upgrade stage takes the non-interactive refusal instead, whose
    # FAIL line ("an unconfirmed values file exists ... non-
    # interactive") is NOT in this list and failed the cell. A pending
    # recovery needs a human to confirm the values file; the harness
    # treats BOTH lines as the documented pending state and the cell
    # fails only if the recovery is still pending after the upgrades.)
    "an interrupted reinstall left its values",
    "an unconfirmed values file exists",
    # the FAILED-RELEASE branch's non-interactive refusal (found live,
    # 2026-12-02: a timed-out CWA install left a 'failed' release
    # record holding the name; the next run's survey correctly reports
    # the stuck release, and the branch that would remove the dead
    # record asks y/N — run_script closes stdin, so it takes this
    # refusal instead. Same class as the two above: a pending
    # recovery state the harness must recognize as designed.)
    "the failed release was left in place and this run is non-interactive",
    # the stuck-release line the SURVEY prints (found live, 2026-12-02:
    # the failed-release branch above is apply-mode-only, so under
    # --list the script reports the stuck release with this line and
    # the survey gate failed the cell before the upgrades stage could
    # take the whitelisted non-interactive branch. The stuck state IS
    # the documented pending recovery under --list.)
    "its helm release is in state 'failed'",
)


def apply_upgrades() -> bool:
    """Whether this run will perform the version upgrades.

    ONE predicate for the env var (found by review, 2026-11-24: the
    vector check tested truthiness while scenario() tested == "1", so
    EMUDHRA_E2E_CM_APPLY_UPGRADES=0 read as "upgrades will run")."""
    return os.environ.get("EMUDHRA_E2E_CM_APPLY_UPGRADES") == "1"


def unexpected_failures(stdout: str, stderr: str = "") -> list[str]:
    """Lines proving a run FAILED for an undocumented reason.

    FAIL = the script's remediation was blocked (patch rejected, stuck
    release, version floor) — unexpected unless documented. WARN = an
    advisory (platform-owned, operator-managed, runbook-manual) — the
    script exits 0 when only advisories fired, so a WARN reaching this
    gate means rc!=0 anyway: verify it is a documented one.

    stderr is checked too (found by review, 2026-11-24: the script's
    fatal exits — unreachable API, kubectl not found, unknown --only —
    print only to stderr, so a stdout-only check saw no FAIL line and
    the gate counted the failure as a pass).

    A run with NO FAIL/WARN line at all is a CRASH or usage error, not
    a pass (found by review, 2026-11-24: most fatal exits print without
    the prefix — 'kubectl not found in PATH', 'unknown add-on for
    --only', 'unknown option', an unbound-variable bash error — all
    exit non-zero with no result line, so the filter returned [] and
    every caller recorded a pass). The caller passes rc!=0 runs here;
    an empty result means "every line is documented", so a prefixless
    output must NOT read as clean."""
    lines = list(stdout.splitlines()) + list(stderr.splitlines())
    flagged = [ln for ln in lines if ln.startswith(("FAIL", "WARN"))]
    bad = [
        ln
        for ln in flagged
        if not any(
            d.search(ln) if isinstance(d, re.Pattern) else d in ln
            for d in DOCUMENTED_REFUSALS
        )
    ]
    if bad:
        return bad
    # the script ALWAYS ends with a Summary line; its absence means it
    # died mid-run (found by review, 2026-11-24: a documented refusal
    # followed by a crash — set -u abort, timeout kill — left `flagged`
    # non-empty and all documented, so the gate returned [] and the
    # add-ons after the crash point went unchecked with a pass)
    if not any(ln.startswith("Summary:") for ln in stdout.splitlines()):
        crash = [ln for ln in stderr.splitlines() if ln.strip()]
        return crash or ["(no Summary line; the script died mid-run)"]
    return []


def _addon_rollouts_settled(kubeconfig: str, context: str) -> bool:
    """Every Deployment and DaemonSet in the add-on namespaces has
    finished its rollout (found live, 2026-11-25: create() returns at
    STATE_RUNNING but the add-ons' INITIAL rollout continues for
    minutes after — the survey then hit the script's rollout_complete
    gate while the CSI controllers were genuinely mid-rollout and
    failed 3 of 4 fresh cells. The script is right to refuse; the
    harness must let a fresh cluster settle before surveying.)

    Scoped to the ADD-ON namespaces, and OnDelete DaemonSets are
    skipped (found by review, 2026-11-26: the probe read -A, so any
    stuck DaemonSet anywhere blocked the gate — and CMK's OnDelete
    DaemonSets (the CSI node plugin, the log collector) sit at
    updatedNumberScheduled != desiredNumberScheduled after every
    chart change until someone deletes their pods, the state the
    harness itself documents as expected. On a kept cluster after a
    CSI upgrade the gate then waited the full 600s every run. An
    OnDelete DaemonSet's updated count only moves on pod deletion,
    which is the script's documented manual step, not a rollout to
    wait out.)"""
    # the namespaces the script's add-ons live in (CA-bundle add-ons
    # in kube-system/cert-manager, the upgrades in crusoe-system)
    addon_namespaces = ["kube-system", "cert-manager", "crusoe-system"]
    r = subprocess.run(
        [
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--context",
            context,
            "get",
            "deployments,daemonsets",
            "-n",
            ",".join(addon_namespaces),
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if r.returncode != 0:
        return False
    import json as _json

    try:
        d = _json.loads(r.stdout)
    except ValueError:
        return False
    for item in d.get("items", []):
        kind = item.get("kind", "")
        st = item.get("status", {})
        spec = item.get("spec", {})
        # every workload must be settled; a mid-rollout add-on is
        # exactly what we wait out.
        if kind == "Deployment":
            want = spec.get("replicas", 1)
            if (
                st.get("updatedReplicas") != want
                or st.get("availableReplicas", 0) < want
                or st.get("observedGeneration") != item["metadata"].get("generation")
            ):
                return False
        elif kind == "DaemonSet":
            # OnDelete DaemonSets only update on pod deletion (the
            # script's documented manual step) — their updated count
            # is not a rollout to wait out
            if (
                spec.get("updateStrategy", {}).get("type", "RollingUpdate")
                == "OnDelete"
            ):
                continue
            want = st.get("desiredNumberScheduled", 0)
            if want and st.get("updatedNumberScheduled") != want:
                return False
    return True


def scenario(kubeconfig: str, context: str) -> int:
    # reset the stage counter per cell (found by review, 2026-11-24: a
    # reused matrix worker thread kept the previous cell's count and
    # printed [9/8], [10/8] — the same broken-counter symptom the
    # thread-local was added to fix)
    _stage.n = 0
    # let a FRESH cluster's initial add-on rollouts finish before the
    # survey (found live, 2026-11-25: the survey ran 14s before the CSI
    # controllers went Available and the script's rollout gate —
    # correctly — failed the cell)
    # TWO CONSECUTIVE settled polls (found live, 2026-12-02: a single
    # settled snapshot raced the provisioner — the CSI chart install
    # finished BETWEEN the gate's last poll and the survey, started a
    # fresh rollout seconds after the gate returned, and the script's
    # own rollout gate — correctly — failed 3 of 4 fresh cells. A
    # rollout that begins after one settled poll is caught by the
    # second; only a cluster settled across a full poll interval is
    # actually done.)
    from e2e.lib.waits import wait_until

    _stable = {"n": 0}

    def _settled_twice() -> bool:
        if _addon_rollouts_settled(kubeconfig, context):
            _stable["n"] += 1
        else:
            _stable["n"] = 0
        return _stable["n"] >= 2

    settled = wait_until(
        lambda: _settled_twice() or None,
        attempts=60,
        delay=10.0,
        message="add-on rollouts did not settle within 600s",
    )
    if not settled:
        log.error(
            "add-on rollouts did not settle within 600s; surveying anyway "
            "— the script's rollout gates will report what they see"
        )
    phase("cluster survey")
    # the CWA subdir (found by review, 2026-11-25: the survey ran in
    # the "main" subdir while the upgrades stage keeps the recovery
    # state in "crusoe-watch-agent" — so a kept cluster with a lost
    # watch agent read "not installed" and passed as clean. Every
    # invocation that can see the recovery branch runs where the
    # recovery state lives.)
    r = run_script(kubeconfig, context, "--list", _subdir="crusoe-watch-agent")
    print(r.stdout)
    if r.returncode != 0:
        # rc=1 with only DOCUMENTED refusals is the script working as
        # designed on a cluster with platform-managed gaps (found live,
        # 2026-11-20 on us-west1-a: the CMKv2 watch-agent refusal and
        # the GB/AMD cilium 1.19.6 cap both count as failures by
        # design — they need platform action, not a script fix). Any
        # FAIL line that is not one of these is a real failure.
        # the shared gate, not a local copy of it (found by review,
        # 2026-11-24: this filter read stdout only and matched FAIL only,
        # so the script's fatal exits — unreachable API, kubectl not
        # found, unknown --only — print to stderr and the gate counted
        # them as documented refusals. It also duplicated the constants.)
        unexpected = unexpected_failures(r.stdout, r.stderr)
        if unexpected:
            log.error("--list exited %d with unexpected failures", r.returncode)
            for ln in unexpected:
                log.error("unexpected: %s", ln)
            return 1
        log.info(
            "--list rc=%d: only documented refusals (expected on CMK)", r.returncode
        )

    phase("pre-fix proof: the live image bundles carry the distrusted roots")
    binary = build_verifier()

    with tempfile.TemporaryDirectory() as tmp:
        for namespace, deploy, _selector, _container, _only in CA_BUNDLE_ADDONS:
            image = subprocess.run(
                [
                    "kubectl",
                    "--kubeconfig",
                    kubeconfig,
                    "--context",
                    context,
                    "-n",
                    namespace,
                    "get",
                    "deployment",
                    deploy,
                    "-o",
                    "jsonpath={.spec.template.spec.containers[0].image}",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            ).stdout.strip()
            if not image:
                log.info("%s: not installed; nothing to prove", deploy)
                continue
            pre = os.path.join(tmp, f"{deploy}-pre-fix.crt")
            if extract_image_bundle(image, pre):
                # an ALREADY-CLEAN image is a pass, not a raise (found
                # by review, 2026-11-24: verify_bundle raises on the
                # pre-fix expectation when no distrusted root is
                # present, but a fresh cluster may already ship a fixed
                # image — the end state the fix aims for — and the cell
                # died at stage 2 before anything ran. The pre-fix
                # proof is evidence, not a gate: record which state
                # the image is in and move on.)
                try:
                    verify_bundle(
                        binary, "pre-fix", pre, label=f"{deploy} (image, pre-fix)"
                    )
                except AssertionError:
                    try:
                        verify_bundle(
                            binary, "clean", pre, label=f"{deploy} (image, clean)"
                        )
                        log.info(
                            "%s: image already clean (no pre-fix state to "
                            "prove); the fix is a no-op for this add-on",
                            deploy,
                        )
                    except AssertionError:
                        log.error(
                            "%s: image bundle is neither pre-fix nor clean",
                            deploy,
                        )
                        return 1
            else:
                log.warning("%s: could not extract the image bundle", deploy)

    phase("--dry-run: every present add-on accepted, nothing changed")
    before = fingerprint(kubeconfig, context)
    r = run_script(kubeconfig, context, "--dry-run", _subdir="crusoe-watch-agent")
    print(r.stdout)
    if r.returncode != 0:
        unexpected = unexpected_failures(r.stdout, r.stderr)
        if unexpected:
            log.error("--dry-run exited %d with unexpected failures", r.returncode)
            for ln in unexpected:
                log.error("unexpected: %s", ln)
            return 1
        log.info(
            "--dry-run rc=%d: only documented refusals (expected on CMK)", r.returncode
        )
    after = fingerprint(kubeconfig, context)
    if before != after:
        log.error("DRY-RUN MOVED CLUSTER STATE: %s -> %s", before[:12], after[:12])
        return 1
    log.info("dry-run inert: cluster fingerprint unchanged (%s)", before[:12])

    phase("apply: the CA-bundle fix (advisory-mandated end state)")
    # The script applies add-ons serially by design (safe for customers);
    # the HARNESS runs the per-add-on applies concurrently instead — the
    # rolling restarts are the long pole, and they are independent (found
    # live: coredns + konnectivity each burned a 5m timeout back to back).
    # The script is idempotent and --only-scoped, so parallel runs are safe.
    # A 2m rollout timeout: a fresh cluster's roll either finishes fast or
    # is worth investigating, not worth waiting out the customer default.
    apply_targets = [only for _ns, _deploy, _sel, _ctr, only in CA_BUNDLE_ADDONS]
    apply_rc = 0
    apply_stdout_capture = ""
    cell_log_name = _cell_logger_name()
    from e2e.lib.cmk_matrix import _cell

    cell_cluster_name = getattr(_cell, "name", "")

    def _apply_one(deploy: str):
        _bind_cell_logger(cell_log_name, cell_cluster_name)
        # 5m, the script's own default (found live, 2026-11-25: a fresh
        # cluster's konnectivity 3-replica rolling restart exceeded the
        # old 2m — the 2m was tuned for a settled cluster's fast roll)
        return run_script(
            kubeconfig, context, "--only", deploy, "--timeout", "5m", _subdir=deploy
        )

    with ThreadPoolExecutor(max_workers=len(apply_targets)) as pool:
        futs = {pool.submit(_apply_one, deploy): deploy for deploy in apply_targets}
        for fut in as_completed(futs):
            deploy = futs[fut]
            r = fut.result()
            print(r.stdout)
            apply_stdout_capture += r.stdout
            if r.returncode != 0:
                # documented refusals (OnDelete manual action, CMKv2,
                # GB/AMD cap) are the expected shape; anything else fails
                if unexpected_failures(r.stdout, r.stderr):
                    log.error("apply --only %s exited %d", deploy, r.returncode)
                    apply_rc = 1
                else:
                    log.info("%s: documented refusal — expected on CMK", deploy)
    if apply_rc:
        return 1

    phase("post-fix proof: the bundles the fleet now runs are clean")
    # The double-check, strict: every add-on the script reported as fixed
    # must show a clean bundle in its RUNNING pod. A present add-on whose
    # bundle can't be read is a FAILURE, not a warning — a silent skip here
    # would let a broken mount pass the run. EXCEPTION: an add-on the
    # script itself skipped as control-plane-managed (CMKv2 konnectivity
    # on us-west1-a, found live 2026-11-20) has no fix to prove — the
    # script never touched it, by design.
    post_rc = 0
    # what did the apply stage actually report? SKIP lines name the
    # add-ons it deliberately left alone
    apply_stdout = apply_stdout_capture
    skipped_by_script = {
        ln.split(":")[0].split("SKIP ", 1)[-1].strip()
        for ln in apply_stdout.splitlines()
        if ln.startswith("SKIP") and "managed by the Crusoe control plane" in ln
    }
    with tempfile.TemporaryDirectory() as tmp:
        for namespace, deploy, selector, container, only_name in CA_BUNDLE_ADDONS:
            if container in skipped_by_script or deploy in skipped_by_script:
                log.info(
                    "%s: skipped by the script (control-plane managed); "
                    "nothing to prove",
                    container,
                )
                continue
            post = os.path.join(tmp, f"{container}-post-fix.crt")
            ok, mode = extract_pod_bundle(
                kubeconfig, context, namespace, selector, container, post
            )
            if ok and mode == "bundle":
                # a dirty bundle sets post_rc, not an exception (found
                # by review, 2026-11-24: verify_bundle raises, which
                # stopped the proof stage at the FIRST dirty add-on —
                # the rest were never checked, and a standalone run
                # ended in a traceback without the verdict or the
                # kept-cluster instructions)
                try:
                    verify_bundle(
                        binary,
                        "clean",
                        post,
                        label=f"{container} (running pod, post-fix)",
                    )
                except AssertionError:
                    post_rc = 1
                    continue
                log.info(
                    "%s: double-check passed — running pod's bundle is clean", container
                )
            elif ok:
                # distroless: the init container's own report is the
                # proof (same line the script's verification uses)
                with open(post) as f:
                    lines = [ln for ln in f.read().strip().splitlines() if ln]
                report = lines[-1] if lines else "ca-certs: ok"
                log.info(
                    "%s: double-check passed — init container reported: %s",
                    container,
                    report,
                )
            else:
                # absent add-ons are fine (the script skipped them too);
                # present-but-unreadable is not
                present = subprocess.run(
                    [
                        "kubectl",
                        "--kubeconfig",
                        kubeconfig,
                        "--context",
                        context,
                        "get",
                        "deployment",
                        "-n",
                        namespace,
                        deploy,
                        "-o",
                        "name",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                if present.returncode == 0 and present.stdout.strip():
                    log.error(
                        "%s: present but its running pod's bundle could not be read",
                        deploy,
                    )
                    post_rc = 1
                else:
                    log.info("%s: not installed; nothing to prove", deploy)
    if post_rc:
        return 1

    # the language stage runs AFTER the upgrades (found by review,
    # 2026-11-24: it ran first and its log-collector check treats a dirty
    # image bundle as a hard failure — but the log-collector only gets
    # the fix from the CWA reinstall in the upgrades stage, so on any
    # cluster still running the old chart the run died before the
    # upgrade could run, and --apply-upgrades could never exercise it)
    if apply_upgrades():
        phase("upgrades: the four version upgrades")
        # same concurrency as the apply phase: the helm upgrade and the
        # reinstall are independent add-ons
        upgrade_targets = [
            "crusoe-csi-driver",
            "crusoe-watch-agent",
            "cluster-autoscaler",
            "crusoe-lb-controller",
        ]
        upgrade_rc = 0
        cell_log_name = _cell_logger_name()
        from e2e.lib.cmk_matrix import _cell

        cell_cluster_name = getattr(_cell, "name", "")

        def _upgrade_one(addon: str):
            _bind_cell_logger(cell_log_name, cell_cluster_name)
            return run_script(
                kubeconfig, context, "--only", addon, "--timeout", "5m", _subdir=addon
            )

        with ThreadPoolExecutor(max_workers=len(upgrade_targets)) as pool:
            futs = {
                pool.submit(_upgrade_one, addon): addon for addon in upgrade_targets
            }
            for fut in as_completed(futs):
                addon = futs[fut]
                r = fut.result()
                print(r.stdout)
                if r.returncode != 0 and unexpected_failures(r.stdout, r.stderr):
                    log.error("upgrade --only %s exited %d", addon, r.returncode)
                    upgrade_rc = 1
        if upgrade_rc:
            return 1

        # ROLLBACK VALIDATION (found by review, 2026-12-01: the
        # rollback's OnDelete restore had zero live coverage — the
        # scenario never ran --rollback, so the restore loop could
        # regress silently). The stage runs ONLY when the CWA upgrade
        # actually happened (a CMKv2 cluster's control plane pins the
        # chart, the upgrade is a WARN, and there is nothing to roll
        # back); it downgrades to 0.3.41, verifies the OnDelete
        # strategies survived the reinstall, then re-applies the fixed
        # chart so the cluster ends in the advisory-mandated state.
        phase("rollback validation: CWA downgrade + OnDelete restore")
        # the upgrade stage's per-addon outputs were printed, not
        # captured; read the live release instead — the rollback needs
        # the release AT the fixed chart with a values backup
        cwa_release = subprocess.run(
            [
                "helm",
                "--kubeconfig",
                kubeconfig,
                "--kube-context",
                context,
                "-n",
                "crusoe-system",
                "list",
                "--deployed",
                "--filter",
                "^crusoe-watch-agent$",
                "-o",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        cwa_at_fixed = False
        try:
            import json as _json

            rel = _json.loads(cwa_release.stdout or "[]")
            cwa_at_fixed = bool(rel) and rel[0].get("chart", "").endswith("0.3.43")
        except ValueError:
            cwa_at_fixed = False
        # the rollback needs a values backup FROM THE RUN THAT APPLIED THE
        # FIX (found live, 2026-12-01: a re-run against an already-fixed
        # cluster reads "already on chart 0.3.43" and writes NO backup —
        # the rollback then correctly reports N/A, and the stage must
        # not fail the cell for it. The backup name is the script's own:
        # ./crusoe-watch-agent-values-backup-<cksum of the API URL>.yaml,
        # in the CWA subdir the upgrade ran in.)
        cwa_workdir = os.path.join(cell_cwd(kubeconfig, context), "crusoe-watch-agent")
        api_url = subprocess.run(
            [
                "kubectl",
                "--kubeconfig",
                kubeconfig,
                "--context",
                context,
                "config",
                "view",
                "--minify",
                "-o",
                "jsonpath={.clusters[0].cluster.server}",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        ).stdout.strip()
        cluster_id = subprocess.run(
            ["cksum"],
            input=api_url.replace(" ", ""),
            capture_output=True,
            text=True,
            check=False,
        ).stdout.split()[0]
        backup_file = os.path.join(
            cwa_workdir, f"crusoe-watch-agent-values-backup-{cluster_id}.yaml"
        )
        if not cwa_at_fixed:
            log.info(
                "crusoe-watch-agent is not at the fixed chart (CMKv2 pin or "
                "not upgraded); the rollback validation is a no-op here"
            )
        elif not os.path.isfile(backup_file):
            # the release is at the fixed chart but THIS run did not
            # apply it (an earlier run did, and its backup is gone) —
            # the script's rollback correctly reports N/A; there is
            # nothing to validate. Re-applying first would defeat the
            # point: the downgrade needs the backup the APPLY wrote.
            log.info(
                "crusoe-watch-agent is at the fixed chart but no values "
                "backup from this run is present (an earlier run applied "
                "it); the rollback validation is a no-op here"
            )
        else:
            before = cwa_ondelete_strategies(kubeconfig, context)
            if before is None:
                log.error(
                    "cannot list the CWA DaemonSets; the rollback validation failed"
                )
                return 1
            od_before = {n: s for n, s in before.items() if s == "OnDelete"}
            log.info(
                "pre-rollback updateStrategies: %s",
                before or "(no CWA DaemonSets)",
            )
            r = run_script(
                kubeconfig,
                context,
                "--rollback",
                "--only",
                "crusoe-watch-agent",
                "--timeout",
                "5m",
                _subdir="crusoe-watch-agent",
            )
            print(r.stdout)
            if r.returncode != 0:
                log.error("rollback --only crusoe-watch-agent exited %d", r.returncode)
                return 1
            if "rolled back to chart 0.3.41" not in r.stdout:
                log.error("the rollback did not report the downgrade:\n%s", r.stdout)
                return 1
            after = cwa_ondelete_strategies(kubeconfig, context)
            if after is None:
                log.error("cannot list the CWA DaemonSets after the rollback")
                return 1
            # every DaemonSet that had OnDelete before must still have it
            lost = {
                n: after.get(n, "(gone)")
                for n, s in od_before.items()
                if after.get(n) != "OnDelete"
            }
            if lost:
                log.error(
                    "the rollback's reinstall LOST updateStrategy OnDelete: %s",
                    lost,
                )
                return 1
            log.info(
                "rollback validation: OnDelete preserved on %s",
                sorted(od_before) or "(none had OnDelete)",
            )
            # re-apply the fixed chart: the cluster must end in the
            # advisory-mandated state (and the idempotent re-run stage
            # below expects a fixed cluster)
            r = run_script(
                kubeconfig,
                context,
                "--only",
                "crusoe-watch-agent",
                "--timeout",
                "5m",
                _subdir="crusoe-watch-agent",
            )
            print(r.stdout)
            if r.returncode != 0 and unexpected_failures(r.stdout, r.stderr):
                log.error("re-apply of the fixed chart exited %d", r.returncode)
                return 1
            if "fixed: chart 0.3.43" not in r.stdout:
                log.error("the re-apply did not report the fixed chart:\n%s", r.stdout)
                return 1
            # the re-apply's reinstall ALSO drops OnDelete; the restore
            # loop must have put it back (the same check, forward path)
            final = cwa_ondelete_strategies(kubeconfig, context)
            if final is None:
                log.error("cannot list the CWA DaemonSets after the re-apply")
                return 1
            lost2 = {
                n: final.get(n, "(gone)")
                for n, s in od_before.items()
                if final.get(n) != "OnDelete"
            }
            if lost2:
                log.error(
                    "the re-apply's reinstall LOST updateStrategy OnDelete: %s",
                    lost2,
                )
                return 1
            log.info("re-apply validation: OnDelete preserved after the forward path")
    else:
        phase("upgrades: SKIPPED (EMUDHRA_E2E_CM_APPLY_UPGRADES=1 to run them)")
        log.info(
            "a fresh cluster's add-ons may be control-plane managed; "
            "the --list output above shows which paths are live"
        )

    phase("language validations: each stack reads a clean store")
    if verify_language_stores(kubeconfig, context):
        return 1

    # A REAL re-apply (found by review, 2026-11-24: the stage ran
    # --list, which never mutates, so a second apply that re-patched or
    # re-rolled would still pass — the exact regression the stage exists
    # to catch). The re-run applies again and asserts the cluster state
    # is unchanged: every line is an already-applied OK or a documented
    # refusal, and the fingerprint does not move.
    #
    # SCOPED to the CA-bundle add-ons (found by review, 2026-11-24: a
    # bare apply also ran the UPGRADES and BUMPS — the version upgrades
    # the EMUDHRA_E2E_CM_APPLY_UPGRADES gate exists to make opt-in —
    # and their spec changes then tripped the fingerprint check for a
    # reason that is not a bug). The re-run proves the PATCH path is
    # idempotent; the upgrade path has its own stage.
    # NOT in the crusoe-watch-agent subdir (found by review,
    # 2026-11-26: this re-run passes only CA-bundle --only names, so
    # it never touches the watch agent — but its success cleanup still
    # wiped the CWA subdir's values backup and recovery directory, the
    # only copy of a pending recovery's values. The re-run runs in
    # the "main" subdir: its cleanup can only ever clear CA-bundle
    # state, and the CWA recovery state survives it.)
    phase("idempotent re-run")
    before = patch_fingerprint(kubeconfig, context)
    only_args: list[str] = []
    for _ns, _deploy, _sel, _ctr, only in CA_BUNDLE_ADDONS:
        only_args += ["--only", only]
    r = run_script(kubeconfig, context, *only_args, "--timeout", "2m", _subdir="main")
    print(r.stdout)
    after = patch_fingerprint(kubeconfig, context)
    if before != after:
        log.error(
            "IDEMPOTENT RE-RUN MOVED CLUSTER STATE: %s -> %s",
            before[:12],
            after[:12],
        )
        return 1
    # same tolerance as every other gate: documented refusals exit 1
    if r.returncode != 0 and unexpected_failures(r.stdout, r.stderr):
        log.error("idempotent re-run exited %d with unexpected failures", r.returncode)
        return 1
    # a re-apply must report already-applied, not re-apply: any line
    # claiming a fresh change is a non-idempotent apply
    changed = [
        ln
        for ln in r.stdout.splitlines()
        if ln.startswith("OK")
        and any(w in ln for w in ("fixed:", "patched", "would set image"))
        and "already" not in ln
    ]
    if changed:
        for ln in changed:
            log.error("non-idempotent re-apply: %s", ln)
        return 1
    return 0


def main(argv: list[str]) -> int:
    # None unless --delete was given, so the documented
    # EMUDHRA_E2E_CMK_DELETE=1 applies when the flag is absent (found
    # by review, 2026-11-24: passing a bool always made the env var
    # dead — the same bug fixed for E2E_CMK_MATRIX_DELETE)
    keep: bool | None = False if "--delete" in argv else None
    cluster = CmkCluster(keep=keep)
    # the run log lands in <repo>/e2e-logs/ without tee; stdout stays live
    from e2e.lib.logging_setup import _log_dir, set_log_file

    run_log = os.path.join(
        _log_dir(), f"cmk-fleet-{cluster.name}-{time.strftime('%Y%m%d-%H%M%S')}.log"
    )
    set_log_file(run_log)
    log.info("run log: %s", run_log)
    log.info("cluster: %s (%s x %d)", cluster.name, cluster.vm_type, cluster.node_count)
    # bind the cluster name for cell_cwd (found by review, 2026-11-25:
    # the standalone path sets no matrix thread-local and the env var
    # is usually unset, so cell_cwd fell to adhoc-<pid> — a new
    # directory every run, and a kept cluster's recovery state was
    # never found. The name is the same one CmkCluster uses.)
    from e2e.lib.cmk_matrix import _cell

    _cell.name = cluster.name
    rc = cluster.test(scenario)
    print(f"\ncmk-fleet: {'PASS' if rc == 0 else 'FAIL'}")
    if cluster.keep:
        print(f"\ncluster kept for inspection: {cluster.name}")
        print("  get credentials:")
        print(f"    crusoe kubernetes clusters get-credentials {cluster.name} -y")
        print("  then, with that context current:")
        print("    kubectl get deployments,daemonsets -A -o wide")
        print("  delete when done (the pool first — the API refuses a")
        print("  cluster delete while pools are attached, and clusters")
        print("  delete has no -y; it prompts on stdin):")
        print(f"    crusoe kubernetes nodepools delete {cluster.name}-pool -y")
        print(f"    crusoe kubernetes clusters delete {cluster.name}")
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
