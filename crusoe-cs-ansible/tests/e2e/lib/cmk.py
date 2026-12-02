"""A throwaway CMK cluster: create → credentials → delete.

The fleet-facing twin of cluster.Cluster (the kubectl-facing surface):
where that module queries a cluster that already exists, this one owns
the lifecycle of a cluster that exists only for an e2e run. Shared by
every validation that needs a fresh, unmodified CMK cluster — emudhra
today, future CVEs next.

Safety rules (each found live somewhere, preserved as code):

  - PREFIX-GUARDED TEARDOWN: delete() refuses any cluster whose name
    does not start with the harness prefix. A typo, a default, or a
    shared account must never be able to name a real fleet cluster
    into deletion (vms.py's rule, found live for VMs).
  - TEARDOWN IS OPT-IN: test() keeps the cluster by default and reuses
    it on the next run (create() skips provisioning when the cluster
    and pool are already RUNNING); EMUDHRA_E2E_CMK_DELETE=1 tears it
    down on any exit instead.
  - BOUNDED WAITS: readiness is wait_until on the CLI's STATE_RUNNING,
    never a sleep chain (the no-sleep rule). Terminal error states
    fail fast (ClusterStateError) instead of burning the timeout.
  - RETRIES: every crusoe CLI call goes through runner.run — the API
    blips mid-create are real (found live: DNS i/o timeouts during
    reboot windows).
  - EXPLICIT CONTEXT: credentials() returns the kubeconfig path AND
    the context name; callers pin the context rather than inheriting
    whatever kubectl would pick (found live: context resolution bit
    twice in one session).

Env contract (all optional; defaults live in the DEFAULT_* constants
below — ONE source of truth; this list only names the env vars):
  EMUDHRA_E2E_CMK_NAME        cluster name (default: <prefix><suffix>)
  EMUDHRA_E2E_CMK_PREFIX      name prefix
  EMUDHRA_E2E_CMK_LOCATION    location
  EMUDHRA_E2E_CMK_VERSION     cluster version (default: discovered, the
                              newest the CLI offers)
  EMUDHRA_E2E_CMK_ADDONS      comma-separated add-ons
  EMUDHRA_E2E_CMK_VM_TYPE     node type
  EMUDHRA_E2E_CMK_NODE_COUNT  nodes (3 — a rolling restart of a
                              2-replica anti-affinity Deployment
                              deadlocks on 2 nodes: both nodes host
                              an old pod, the new pod can never
                              schedule. Found live, 2026-11-20 on
                              1.33/1.34 coredns)
  EMUDHRA_E2E_CMK_KEYFILE     ssh public key for the node pool
  EMUDHRA_E2E_CMK_TIMEOUT     seconds to wait for RUNNING
  EMUDHRA_E2E_CMK_DELETE=1    delete the cluster after test() (default:
                              KEEP — a kept cluster is reused by the
                              next run's create(), skipping the 10-15
                              min provisioning window; delete explicitly
                              or run the sweep when done with it)

Requires: the crusoe CLI, authenticated (CRUSOE_ACCESS_KEY_ID /
CRUSOE_SECRET_KEY or its config file).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from typing import TypeVar

from .logging_setup import get_logger
from .runner import retry_transient, run
from .waits import wait_until

T = TypeVar("T")

log = get_logger("cmk")

# -- the ONE source of truth for cluster shape --------------------------
# Every default the harness uses lives here; the docstring above names
# the env vars but deliberately does NOT repeat these values (found
# live: the docstring said c1a.2x / 2 nodes / "four add-ons" long after
# the constants said c1a.4x / 3 nodes / two add-ons — three readers were
# misled in one session). Change a default HERE; the env var of the same
# name overrides it at runtime.
DEFAULT_PREFIX = "emudhra-e2e-cmk-"
DEFAULT_LOCATION = "us-southcentral1-a"
# c1a.4x minimum (found live, 2026-11-18: on 2x c1a.2x — 2 vCPU/node —
# both nodes sat at 97-100% CPU allocated, and the 3-replica add-ons'
# rolling restarts starved: the new pods stayed Pending for 17h with
# "Insufficient cpu", so the apply timed out. A rolling restart needs
# headroom for the new pod before the old one dies; 4 vCPU/node gives it.)
DEFAULT_VM_TYPE = "c1a.4x"
# 3 nodes minimum (found live, 2026-11-20: a rolling restart of a
# 2-replica anti-affinity Deployment deadlocks on 2 nodes — both nodes
# host an old pod, so the new pod can never schedule; 1.33/1.34 coredns
# sat Pending for hours until the pool was scaled to 3).
DEFAULT_NODE_COUNT = 3
# The nvidia add-ons are included (2026-11-23): the script's advisories
# cover them, and the matrix must prove the WARN path on clusters that
# actually HAVE the operators — the SKIP path (not installed) was the only
# one the old add-on set could exercise.
DEFAULT_ADDONS = (
    "crusoe_csi,cluster_autoscaler,nvidia_gpu_operator,nvidia_network_operator"
)
DEFAULT_TIMEOUT = 900


class ReuseRefusedError(RuntimeError):
    """create() refused to reuse a pre-existing cluster (version or
    location mismatch). The cluster predates this run, so teardown must
    NOT delete it — the refusal message tells the user to delete it
    themselves."""


class ClusterStateError(RuntimeError):
    """A cluster or node pool reached a terminal error state while
    waiting (STATE_RUNNING_WITH_ERROR etc.) — fail fast instead of
    burning the full timeout on a resource that will never come up."""


def _env(key: str, default: str) -> str:
    v = os.environ.get(key, "").strip()
    return v or default


class CmkCluster:
    """One throwaway CMK cluster, created and deleted by this harness."""

    def __init__(
        self,
        *,
        name: str | None = None,
        location: str | None = None,
        version: str | None = None,
        addons: str | None = None,
        vm_type: str | None = None,
        node_count: int | None = None,
        prefix: str | None = None,
        keep: bool | None = None,
    ) -> None:
        """Explicit overrides win over the env contract, so a matrix
        runner can build one cluster per (version, location) per thread
        without mutating process-global env."""
        self.prefix = prefix or _env("EMUDHRA_E2E_CMK_PREFIX", DEFAULT_PREFIX)
        self.name = name or _env("EMUDHRA_E2E_CMK_NAME", self.prefix + "run")
        self.location = location or _env("EMUDHRA_E2E_CMK_LOCATION", DEFAULT_LOCATION)
        self.version = version or _env("EMUDHRA_E2E_CMK_VERSION", "")
        self.vm_type = vm_type or _env("EMUDHRA_E2E_CMK_VM_TYPE", DEFAULT_VM_TYPE)
        self.node_count = (
            node_count
            if node_count is not None
            else int(_env("EMUDHRA_E2E_CMK_NODE_COUNT", str(DEFAULT_NODE_COUNT)))
        )
        self.addons = addons or _env("EMUDHRA_E2E_CMK_ADDONS", DEFAULT_ADDONS)
        self.keyfile = _env(
            "EMUDHRA_E2E_CMK_KEYFILE",
            os.path.expanduser("~/.ssh/id_ed25519.pub"),
        )
        self.timeout = int(_env("EMUDHRA_E2E_CMK_TIMEOUT", str(DEFAULT_TIMEOUT)))
        # keep is an INSTANCE flag, never re-read from the env at teardown
        # time: a matrix runs cells concurrently in one process, and a
        # process-global env write from one cell must not change another
        # cell's teardown (found live: the matrix wrote KEEP globally).
        # KEEP IS THE DEFAULT now: a kept cluster is REUSED by the next
        # run (create() skips provisioning when the cluster+pool are
        # already RUNNING), so repeated validation runs pay the 10-15
        # min bootstrap once, not per run. EMUDHRA_E2E_CMK_DELETE=1 (or
        # keep=False) opts back into delete-on-exit.
        self.keep = (
            keep
            if keep is not None
            else os.environ.get("EMUDHRA_E2E_CMK_DELETE") != "1"
        )
        self._kubeconfig: str | None = None

    # -- guards ---------------------------------------------------------

    def _check_name(self) -> None:
        """The prefix guard: delete() must never be reachable for a
        cluster this harness did not name."""
        if not self.name.startswith(self.prefix):
            raise ValueError(
                f"refusing to operate on {self.name!r}: it does not start "
                f"with the harness prefix {self.prefix!r}"
            )

    # -- lifecycle ------------------------------------------------------

    def create(self) -> None:
        """Create the cluster and its single node pool, then wait for
        both to be RUNNING. Idempotent: a cluster+pool with this name
        already RUNNING is reused as-is (a kept cluster from a prior
        run skips the 10-15 min provisioning window entirely).

        A cluster in ANY state (found by review, 2026-11-24: a kept
        cluster in STATE_PROVISIONING or a kept error-state cluster
        made the re-run re-issue `clusters create` on the existing
        name, which the API rejects) is never re-created: the create
        call is skipped and the existing cluster's pool is handled —
        created only when missing, then waited on."""
        self._check_name()
        entry = self._cluster_entry()
        cluster_state = entry.get("state", "") if entry else ""
        # a half-deleted cluster must not be reused (found by review,
        # 2026-11-24: a --delete teardown followed by a re-run saw the
        # still-DELETING entry, skipped clusters create, and burned the
        # 900s timeout in wait_ready — DELETING contains no ERROR, so
        # the fast-fail check did not catch it)
        if "DELETING" in cluster_state:
            log.info(
                "%s is %s; waiting for it to disappear before creating",
                self.name,
                cluster_state,
            )
            ok = wait_until(
                lambda: self._cluster_entry() is None or None,
                attempts=40,
                delay=15,
                message=f"{self.name} still deleting after 600s",
            )
            if not ok:
                raise TimeoutError(
                    f"{self.name} stuck in {cluster_state} for 600s; "
                    "check its state before re-running"
                )
            entry, cluster_state = None, ""
        # REUSE MUST MATCH on ANY existing entry (found by review,
        # 2026-11-24: the check only ran when cluster AND pool were both
        # RUNNING, so a kept cluster with a different version whose pool
        # was still provisioning skipped it — the same silent-wrong-
        # version PASS, one interrupted provisioning away)
        if entry is not None:
            self._verify_reuse(entry)
        pool_state = self._pool_state()
        if cluster_state == "STATE_RUNNING" and pool_state == "STATE_RUNNING":
            return
        if entry is None:
            # the branch is on EXISTENCE, not state (found by review,
            # 2026-11-24: an entry with no state key — a record created
            # a moment ago — read as absent, and the create ran against
            # a name that already exists; the docstring's "any state is
            # never re-created" is now literally what the code does).
            # The version lookup happens ONLY on this path (found by
            # review, 2026-11-24: it ran before the branch, so a kept
            # cluster that was still provisioning paid a versions-list
            # call — and a blip on that unrelated API call aborted the
            # reuse path after _newest_version's retries)
            version = self.version or self._newest_version()
            run(
                [
                    "crusoe",
                    "kubernetes",
                    "clusters",
                    "create",
                    "--name",
                    self.name,
                    "--location",
                    self.location,
                    "--cluster-version",
                    version,
                    "--add-ons",
                    self.addons,
                    "--json",
                ],
                # retries=1 (found by review, 2026-11-24: run() defaults
                # to 3 attempts, and a create whose API call SUCCEEDED
                # but whose CLI read failed — the DNS i/o blip the
                # module docstring names — re-issued `clusters create`
                # on a name that now exists; attempts 2 and 3 then
                # failed with a misleading "already exists" instead of
                # the real cause)
                retries=1,
            )
        if "DELETING" in pool_state:
            # a pool mid-deletion must not burn the timeout (found by
            # review, 2026-11-24: delete() raises after its 600s detach
            # wait with the pool still DELETING; the next run then saw
            # pool_state non-empty, called wait_ready(), and burned the
            # full 900s — DELETING contains no ERROR so the fast-fail
            # did not catch it, and when the pool finally vanished
            # _pool_state() returned "" which is never STATE_RUNNING)
            log.info(
                "%s-pool is %s; waiting for it to disappear before re-creating it",
                self.name,
                pool_state,
            )
            ok = wait_until(
                lambda: self._pool_state() == "" or None,
                attempts=40,
                delay=15,
                message=f"{self.name}-pool still deleting after 600s",
            )
            if not ok:
                raise TimeoutError(
                    f"{self.name}-pool stuck in {pool_state} for 600s; "
                    "check its state before re-running"
                )
            pool_state = ""
        if pool_state:
            # the pool exists (any state): never re-create it, just wait
            self.wait_ready()
            return
        run(
            [
                "crusoe",
                "kubernetes",
                "nodepools",
                "create",
                "--cluster-name",
                self.name,
                "--name",
                f"{self.name}-pool",
                "--count",
                str(self.node_count),
                "--type",
                self.vm_type,
                "--keyfile",
                self.keyfile,
                "--json",
            ],
            # retries=1, same rule as the cluster create above
            retries=1,
        )
        self.wait_ready()

    def _verify_reuse(self, entry: dict) -> None:
        """A kept cluster must match what this run asked for.

        The version is compared by MINOR (the listing reports the full
        resolved version, e.g. 1.35.10-cmk.4, while the request is a
        minor like 1.35); location is exact. Add-ons and shape are NOT
        checked: the CLI does not report them in a comparable form, and
        the version+location identity is what the scenario's verdict
        depends on.

        Only the VERSION check is gated on self.version (found by
        review, 2026-11-24: the early return skipped the location check
        too, and an unset version is the normal single-cluster setup —
        so a kept cluster in a different location was silently reused
        against the run's EMUDHRA_E2E_CMK_LOCATION)."""
        if self.version:
            # BOTH sides normalize to major.minor (found by review,
            # 2026-11-24: `want` kept a full version like 1.35.10-cmk.4
            # — the docstring calls it "cluster version" and it goes
            # straight to --cluster-version — so a matching cluster was
            # refused)
            want = ".".join(self.version.lstrip("v").split("-")[0].split(".")[:2])
            have_full = str(entry.get("version", "")).lstrip("v")
            have = ".".join(have_full.split("-")[0].split(".")[:2])
            if have and have != want:
                raise ReuseRefusedError(
                    f"refusing to reuse {self.name!r}: it runs Kubernetes "
                    f"{have_full}, but this run asked for {want}. Delete "
                    "it (or set EMUDHRA_E2E_CMK_NAME) before testing a "
                    "different version"
                )
        loc = str(entry.get("location", ""))
        if loc and loc != self.location:
            raise ReuseRefusedError(
                f"refusing to reuse {self.name!r}: it is in {loc}, but "
                f"this run asked for {self.location}. Delete it (or set "
                "EMUDHRA_E2E_CMK_NAME) first"
            )

    def wait_ready(self, timeout: int | None = None) -> None:
        """Block until the cluster AND its node pool are STATE_RUNNING.

        Error states are terminal (found live, 2026-11-18: EU pools sat
        in STATE_RUNNING_WITH_ERROR for the full 900s timeout — the
        wait only matched STATE_RUNNING, so a failed cell burned 15
        minutes on a pool that would never come up)."""
        limit = timeout or self.timeout
        ok = wait_until(
            lambda: self._wait_state() or None,
            attempts=max(1, limit // 15),
            delay=15,
            message=f"{self.name} not RUNNING after {limit}s",
        )
        if not ok:
            states = self._states()
            raise TimeoutError(
                f"{self.name} not RUNNING after {limit}s "
                f"(cluster={states[0]}, pool={states[1]})"
            )

    def _wait_state(self) -> bool | None:
        """True when both RUNNING; raises ClusterStateError on a
        terminal error state (fail fast, don't burn the timeout)."""
        cluster, pool = self._states()
        for state, what in ((cluster, "cluster"), (pool, "node pool")):
            if state and "ERROR" in state:
                raise ClusterStateError(
                    f"{self.name}: {what} reached terminal state {state}"
                )
        return cluster == "STATE_RUNNING" and pool == "STATE_RUNNING"

    def _states(self) -> tuple[str, str]:
        """(cluster state, node-pool state) — ('', '') when absent.

        Fail-loud on a list error (found by review, 2026-11-24: with
        check=False, one API blip returned [] and create() treated a
        KEPT cluster as absent — then re-issued clusters create on the
        existing name. A blip must raise, not read as "missing")."""
        c, pool = self._cluster_entry(), self._pool_state()
        return (c.get("state", "") if c else ""), pool

    def _cluster_entry(self) -> dict | None:
        """This cluster's entry from the listing (None when absent).

        Fail-loud, same rule as _states()."""
        clusters = self._get_json("clusters", "list")
        if not isinstance(clusters, list):
            raise RuntimeError(
                f"cannot list clusters to check {self.name!r}: the API "
                "returned no JSON — retry, or check credentials"
            )
        for c in clusters:
            if c.get("name") == self.name:
                return c
        return None

    def _pool_state(self) -> str:
        """The pool's state, or "" when the pool is absent.

        Same fail-loud rule as _states(): a list blip must raise, not
        read as "no pool" — delete() would then skip the detach wait
        and create() would re-issue nodepools create on a live pool."""
        pools = self._get_json("nodepools", "list")
        if not isinstance(pools, list):
            raise RuntimeError(
                f"cannot list nodepools to check {self.name!r}: the API "
                "returned no JSON — retry, or check credentials"
            )
        for p in pools:
            if p.get("name") == f"{self.name}-pool":
                return p.get("state", "")
        return ""

    def _get_json(self, group: str, action: str) -> object:
        """A list call's JSON — retried, then fail-loud.

        Two rules, both found by review (2026-11-24):

          - RETRY FIRST. run(check=False) does NOT retry (check=False
            forces retries=1), so a single DNS/i-o blip aborted the
            whole provisioning wait: wait_ready polls two list calls
            every 15s for up to 900s, and wait_until does not catch
            exceptions. The same blip in delete() raised before
            `clusters delete` ran, leaking the cluster even with
            keep=False. The blip is transient — retry it.
          - THEN FAIL LOUD. A persistent non-JSON response must raise,
            never read as "the cluster is absent": create() would
            re-issue `clusters create` on a live name.
        """

        def once() -> object:
            r = run(
                ["crusoe", "kubernetes", group, action, "--format", "json"],
                check=False,
            )
            try:
                parsed = json.loads(r.stdout)
            except ValueError as e:
                raise RuntimeError(
                    f"cannot list {group} (rc={r.returncode}): the API "
                    f"returned no JSON — {(r.stderr or r.stdout).strip()[:120]}"
                ) from e
            # a JSON null IS an empty list (found by review, 2026-11-24:
            # Go CLIs marshal a nil slice as null, and treating it as a
            # failure made the detach wait raise the moment the last
            # pool disappeared — clusters delete never ran and the
            # cluster leaked even with keep=False)
            if parsed is None:
                return []
            return parsed

        return retry_transient(once, attempts=3, delay=2.0)

    def _newest_version(self) -> str:
        """The newest cluster version OFFERED IN self.location.

        The catalog is per location group (found by review, 2026-11-24:
        the JSON has one section per group — 'resolved' covers the EU/US
        locations with plain major.minor entries, 'images' covers
        us-east2/us-southcentral1 with full -cmk.N version strings —
        and the two groups offer DIFFERENT minors; the old code read
        versions[0] of whatever came first and silently defaulted to
        "1.35" on a shape mismatch, which could name a version this
        location does not offer)."""
        catalog = self._get_json("versions", "list")
        if not isinstance(catalog, dict):
            raise RuntimeError(
                "cannot pick a cluster version: the versions list has an "
                f"unexpected shape ({type(catalog).__name__})"
            )
        minors: list[str] = []
        for group in catalog.get("cluster_versions", {}).values():
            locations = group.get("locations", [])
            if self.location not in locations:
                continue
            versions = group.get("versions", {})
            # the two group shapes: 'resolved' holds a LIST of
            # {major_minor_version, resolved_version}; 'images' holds a
            # DICT keyed by minor with full -cmk.N version strings
            if isinstance(versions, dict):
                minors.extend(str(m) for m in versions)
            elif isinstance(versions, list):
                minors.extend(
                    str(v["major_minor_version"])
                    for v in versions
                    if isinstance(v, dict) and "major_minor_version" in v
                )
        if not minors:
            raise RuntimeError(
                f"no cluster versions offered in {self.location}; pass "
                "EMUDHRA_E2E_CMK_VERSION explicitly"
            )
        return max(minors, key=lambda m: tuple(int(p) for p in m.split(".")))

    def credentials(self) -> tuple[str, str]:
        """Fetch the kubeconfig; returns (kubeconfig path, context name).

        The kubeconfig goes to a harness-owned temp file, NOT the user's
        ~/.kube/config: an e2e run must never leave a context behind in
        someone's real config, and the context name is returned so
        callers pin it explicitly.

        DNS-REACHABILITY PIN (found live, 2026-11-23: fresh clusters can
        sit in STATE_RUNNING while their API endpoint DNS flaps across
        public resolvers for tens of minutes — the e2e failed with
        'no such host' long after wait_ready passed). When the endpoint
        does not resolve via the system resolver, resolve it via public
        resolvers (retrying — the records flap) and REWRITE the
        kubeconfig to connect by IP, with tls-server-name preserving
        certificate validation against the real hostname. Rootless —
        no /etc/hosts edit needed.
        """
        if self._kubeconfig is None:
            self._kubeconfig = os.path.join(
                tempfile.mkdtemp(prefix="emudhra-e2e-cmk-"), "kubeconfig"
            )
        run(
            [
                "crusoe",
                "kubernetes",
                "clusters",
                "get-credentials",
                self.name,
                "--kubeconfig-path",
                self._kubeconfig,
                "-y",
            ]
        )
        self._pin_endpoint_if_unreachable()
        # the context name must EXIST (found by review, 2026-11-24: the
        # CLI may name the context something other than the cluster
        # name — the same way it may name the cluster entry — and every
        # caller pinning --context <self.name> then failed with
        # 'context does not exist' after a successful provision. When
        # the expected name is absent, fall back to the ONLY context in
        # this run's own temp kubeconfig; more than one is ambiguous and
        # fails loudly.)
        #
        # The check runs ONLY when the quick scan fails (found by
        # review, 2026-11-24: the unconditional yaml import undid the
        # lazy-import guard one function up — a machine without
        # PyYAML failed every credentials() call after a successful
        # provision. The scan handles the common case with the stdlib;
        # the yaml parse is the fallback for the layouts the scan
        # cannot read.)
        import re as _re

        raw = open(self._kubeconfig).read()
        contexts = _re.findall(r"current-context:\s*(\S+)", raw)
        # EXACT match only (found by review, 2026-11-24: the substring
        # half also matched a context that merely STARTS with the
        # cluster name — <cluster>-admin, <cluster>@user — returning
        # early with a context that does not exist, so the yaml
        # fallback never ran and every --context call failed)
        if self.name in contexts:
            return self._kubeconfig, self.name
        import yaml

        cfg = yaml.safe_load(raw) or {}
        contexts = [
            str(c.get("name", ""))
            for c in (cfg.get("contexts") or [])
            if isinstance(c, dict)
        ]
        if self.name not in contexts:
            if len(contexts) == 1:
                log.warning(
                    "kubeconfig context is %r, not %r; pinning the existing one",
                    contexts[0],
                    self.name,
                )
                return self._kubeconfig, str(contexts[0])
            raise RuntimeError(
                f"no context {self.name!r} in the kubeconfig (found: "
                f"{contexts}); cannot pin the context safely"
            )
        return self._kubeconfig, self.name

    def _pin_endpoint_if_unreachable(self) -> None:
        """Rewrite the kubeconfig to connect by IP when DNS is flaky.

        The DNS probe runs BEFORE the yaml import (found by review,
        2026-11-24: the import was the first statement, so a missing
        PyYAML failed EVERY credentials() call — including runs where
        DNS resolves and the rewrite never happens. The laptop tier is
        documented as needing only the crusoe CLI; PyYAML is now needed
        only on the degraded path.)
        """
        import socket

        assert self._kubeconfig is not None
        with open(self._kubeconfig) as f:
            raw = f.read()
        # the endpoint host, without a YAML parser: the server line is
        # the only field needed before the DNS probe decides anything
        m = re.search(r"server:\s*(\S+)", raw)
        if not m:
            return  # no server line; the run will fail loudly later
        server = m.group(1)
        host = server.removeprefix("https://").split(":")[0]
        try:
            socket.gethostbyname(host)
            return  # DNS resolves — nothing to do
        except socket.gaierror:
            pass
        import yaml

        cfg = yaml.safe_load(raw)
        # match by SERVER, not by entry name (found by review, 2026-11-24:
        # the CLI may name the entry something other than the cluster
        # name — a prefix, the cluster ID, a <user>@<cluster> form — and
        # next() without a default raised a bare StopIteration, whose
        # empty message reached failure_detail as a useless cell
        # verdict. The regex already found the server without the name;
        # match on it, and leave the kubeconfig unchanged when nothing
        # matches — the run fails loudly on the connect, as before.)
        cluster = next(
            (
                c
                for c in cfg["clusters"]
                if c.get("cluster", {}).get("server") == server
            ),
            None,
        )
        if cluster is None:
            return
        ip = self._resolve_via_public(host)
        if not ip:
            return  # leave the kubeconfig as-is; the run will fail loudly
        cluster["cluster"]["server"] = server.replace(host, ip)
        cluster["cluster"]["tls-server-name"] = host
        with open(self._kubeconfig, "w") as f:
            yaml.safe_dump(cfg, f, default_flow_style=False)

    @staticmethod
    def _resolve_via_public(host: str) -> str:
        """Resolve via public resolvers with retries (the records flap)."""
        import subprocess as sp
        import time

        for _ in range(12):
            for resolver in ("1.1.1.1", "8.8.8.8", "208.67.222.222", "9.9.9.9"):
                # +time=3 +tries=1 caps dig's OWN wait (found by review,
                # 2026-11-24: dig's defaults are +time=5 +tries=3, ~15s
                # against a blackholed resolver — longer than the 10s
                # subprocess timeout, so TimeoutExpired escaped and
                # aborted the run instead of trying the next resolver).
                # A failed probe means "try the next one": this is the
                # degraded-network fallback, so a blocked port 53 or a
                # missing dig must not be fatal.
                try:
                    r = sp.run(
                        ["dig", "+short", "+time=3", "+tries=1", host, f"@{resolver}"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                except sp.TimeoutExpired:
                    continue
                except FileNotFoundError:
                    # a missing binary will not fix itself between
                    # rounds (found by review, 2026-11-24: the loop
                    # still ran all 12 rounds with 5s sleeps — ~60s of
                    # waiting on an attempt that can never succeed)
                    return ""
                for line in r.stdout.splitlines():
                    # an ADDRESS, not a CNAME target (found by review,
                    # 2026-11-24: dig +short prints the CNAME chain
                    # before the A record, and a target like
                    # 1a2b3c.lb.example.net. passes the digit check —
                    # written into the kubeconfig it still does not
                    # resolve. ipaddress validates; a hostname raises.)
                    try:
                        import ipaddress

                        ipaddress.ip_address(line.strip())
                        return line.strip()
                    except ValueError:
                        continue
            time.sleep(5)
        return ""

    def delete(self) -> None:
        """Delete the cluster and its node pool. Refuses names outside
        the harness prefix.

        Pool first (found live, 2026-11-20: the API refuses cluster
        delete while pools are attached — 'one or more nodepool(s)
        are still attached'). The cluster delete prompts on stdin —
        the CLI has no -y flag for it (found live: the old code passed
        -y, which errored 'unknown shorthand flag' with check=False
        silently swallowing it — the exact reason 4 clusters leaked
        and exhausted the project's pool quota).

        The pool delete is WAITED ON (found by review, 2026-11-24: it
        is async — the cluster delete ran immediately after and was
        refused while the pool was still detaching, check=False hid
        the error, and the cluster leaked). The cluster delete's
        failure is RAISED, not swallowed: a refused delete must be
        reported, not ignored."""
        self._check_name()
        # idempotent: a re-run after a partial teardown must not fail on
        # an already-absent cluster or pool (the CLI errors "not found").
        # The cluster check also keeps a FAILED create() from being
        # masked (found by review, 2026-11-24: create() runs inside
        # test()'s try, so a quota/version rejection — no cluster ever
        # created — still reached this delete, whose own CommandError
        # replaced the real cause in MatrixResult.detail).
        entry = self._cluster_entry()
        if entry is None:
            return
        if "DELETING" in (entry.get("state", "")):
            # the cluster is already going away (found by review,
            # 2026-11-24: re-issuing clusters delete at a DELETING
            # cluster with check=True can error, and sweep() would then
            # abort the whole matrix run for a cluster that is
            # disappearing on its own). Wait for it instead.
            ok = wait_until(
                lambda: self._cluster_entry() is None or None,
                attempts=40,
                delay=15,
                message=f"{self.name} still deleting after 600s",
            )
            if not ok:
                raise TimeoutError(
                    f"{self.name} stuck in DELETING for 600s; check its "
                    "state before re-running"
                )
            return
        pool_state = self._pool_state()
        if pool_state and "DELETING" not in pool_state:
            # do not re-issue the delete at an already-DELETING pool
            # (found by review, 2026-11-24: a re-run after delete()'s own
            # 600s detach timeout sent nodepools delete at an already-
            # deleting pool with check=True; if the API refuses, sweep
            # collects the error and the whole matrix run aborts before
            # discover() even though the pool is going away by itself)
            # retries=1 (found by review, 2026-11-24: a delete whose API
            # call succeeded but whose CLI read failed re-issued the
            # delete against a pool now DELETING — the call the module's
            # own comment says can error, aborting sweep() for a pool
            # going away by itself; same rule as the creates)
            run(
                [
                    "crusoe",
                    "kubernetes",
                    "nodepools",
                    "delete",
                    f"{self.name}-pool",
                    "-y",
                ],
                check=True,
                retries=1,
            )
        if pool_state:
            # the detach wait runs for BOTH cases (found by review,
            # 2026-11-24: the DELETING branch skipped it, so the cluster
            # delete ran while the pool was still attached — the exact
            # 'one or more nodepool(s) are still attached' refusal, now
            # with check=True so it raises and sweep() aborts)
            ok = wait_until(
                lambda: self._pool_state() == "" or None,
                attempts=40,
                delay=15,
                message=f"{self.name}-pool still attached after 600s",
            )
            if not ok:
                raise TimeoutError(
                    f"{self.name}-pool still attached after 600s — the "
                    "cluster delete would be refused; check the pool state"
                )
        # retries=1, same rule as the pool delete above
        run(
            ["crusoe", "kubernetes", "clusters", "delete", self.name],
            check=True,
            stdin="y\n",
            retries=1,
        )
        # wait until the CLUSTER is gone too (found by review,
        # 2026-11-24: the delete is async like the pool's; a --delete
        # teardown followed by a re-run saw the still-DELETING entry,
        # counted it as a kept cluster to reuse, and create() then
        # waited out the 900s timeout on a cluster that would never
        # come up)
        ok = wait_until(
            lambda: self._cluster_entry() is None or None,
            attempts=40,
            delay=15,
            message=f"{self.name} still listed after 600s",
        )
        if not ok:
            raise TimeoutError(
                f"{self.name} is still listed 600s after its delete — a "
                "re-run would try to reuse a half-deleted cluster; "
                "check its state"
            )

    # -- the one-command lifecycle ---------------------------------------

    def test(self, scenario: Callable[[str, str], T]) -> T:
        """up → scenario(kubeconfig, context) → down (opt-in).

        The cluster is KEPT by default (reused by the next run's
        create()); EMUDHRA_E2E_CMK_DELETE=1 or keep=False tears it down
        on any exit. The scenario receives the kubeconfig path and
        context name and must not switch either. With keep, a failed
        scenario still deletes nothing — the cluster is left for
        debugging or reuse, and the scenario's exception propagates.
        """
        # create() INSIDE the try (found by review, 2026-11-24: outside it,
        # a failed provision — wait_ready error state, timeout, quota —
        # skipped the finally and leaked a billed cluster even with
        # keep=False, the exact leak this module documents preventing)
        try:
            self.create()
            kubeconfig, context = self.credentials()
            return scenario(kubeconfig, context)
        finally:
            if not self.keep:
                # a teardown failure must never REPLACE the in-flight
                # exception (found by review, 2026-11-24: the caller
                # then reports "clusters delete failed" instead of the
                # quota/version/scenario error that actually happened).
                # The in-flight exception is read HERE, at the top of the
                # finally — inside the except below, sys.exc_info() is
                # always the teardown error itself, so the check would
                # never fire and a lone teardown failure would be
                # swallowed.
                in_flight = sys.exc_info()[1]
                # a REUSE REFUSAL must not delete the cluster (found by
                # review, 2026-11-24: _verify_reuse raises BEFORE this
                # run has created anything, but the finally still tore
                # down the pre-existing kept cluster — the one the
                # refusal explicitly told the user to delete
                # themselves; it may be in use by another session)
                if isinstance(in_flight, ReuseRefusedError):
                    # no delete; the in-flight refusal propagates
                    log.warning(
                        "keeping %s: this run refused to reuse it, so it "
                        "was not torn down — delete it yourself if it is "
                        "no longer needed",
                        self.name,
                    )
                else:
                    try:
                        self.delete()
                    except Exception:  # noqa: BLE001 — never mask
                        if in_flight is None:
                            raise
                        log.warning(
                            "teardown of %s failed while handling another "
                            "error; the cluster may still be billed",
                            self.name,
                            exc_info=True,
                        )
