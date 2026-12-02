"""A concurrent matrix of throwaway CMK clusters: one per (version,
location), created and run in parallel.

The unit of concurrency is the whole per-cluster lifecycle —
provisioning is the long pole (~10-15 min of STATE_RUNNING waiting),
so N clusters in parallel take one provisioning window, not N. The
work is subprocess calls waiting on remote APIs (I/O bound), so a
bounded thread pool is the right tool; the lib's synchronous
primitives (runner.run, waits.wait_until) work unchanged in threads.

Version discovery over hardcoding: `crusoe kubernetes versions list`
returns SEPARATE catalogs per location group (found live: 1.33's full
line exists only in us-east2-a/us-southcentral1-a, while the other
locations carry different 1.33 patch builds). The matrix maps each
requested version to a location that actually offers it, spreading
distinct locations where possible — so the matrix survives the
catalogs shifting as versions deprecate.

Safety rules (inherited from CmkCluster, preserved here):
  - every cluster the matrix creates is prefix-guarded at teardown
  - teardown on any exit, per cluster — one failure never orphans the
    others' clusters
  - bounded pool (default 4): unbounded creation risks project quota
    rejections and API rate limits

Env contract (all optional):
  E2E_CMK_MATRIX_LOCATIONS  comma-separated candidate locations
                           (the DEFAULT is the curated KNOWN_GOOD list
                           below, not every location the CLI reports —
                           a version offered only outside the curated
                           list needs this variable or --locations),
                            spread round-robin (default: every
                            location the CLI reports)
  E2E_CMK_MATRIX_PARALLEL   concurrent clusters (default 4)
  E2E_CMK_MATRIX_DELETE=1   delete every cluster after the run (default:
                            KEEP — kept clusters are reused by the next
                            run, skipping provisioning)

Requires: the crusoe CLI, authenticated; go/docker only if the
scenario itself needs them.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time as _time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import TypeVar

from .cmk import CmkCluster
from .runner import retry_transient, run

T = TypeVar("T")


def _env_int(key: str, default: int) -> int:
    """An int env var, or the default when unset or unparseable."""
    raw = os.environ.get(key, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _env_flag(key: str) -> bool:
    """A flag env var: '1' means true (the documented contract)."""
    return os.environ.get(key, "").strip() == "1"


def failure_detail(exc: BaseException, limit: int = 200) -> str:
    """One line describing a cell's failure.

    splitlines()[0] raises IndexError on an empty message (found by
    review, 2026-11-24: a bare AssertionError or StopIteration has
    str() == "", and the IndexError escaped one() and re-raised in the
    as_completed loop — losing every sibling cell's verdict)."""
    lines = str(exc).splitlines()
    return lines[0][:limit] if lines else type(exc).__name__


@dataclass
class MatrixResult:
    """One (version, location) cell's outcome."""

    version: str
    location: str
    ok: bool
    detail: str = ""


def _version_catalogs() -> dict[str, set[str]]:
    """location -> the version minors it offers, from the CLI.

    The output has one section per location group:
        Locations: us-east2-a, us-southcentral1-a
        1.33   1.33.13-cmk.2   stable
    A minor counts as offered when any of its rows is stable.
    """

    out = run(["crusoe", "kubernetes", "versions", "list"]).stdout
    catalogs: dict[str, set[str]] = {}
    locations: list[str] = []
    minor = ""
    for line in out.splitlines():
        header = re.match(r"^Locations:\s*(.+)$", line.strip())
        if header:
            locations = [loc.strip() for loc in header.group(1).split(",")]
            for loc in locations:
                catalogs.setdefault(loc, set())
            continue
        # section 1 rows: "1.36   1.36.6" (no labels column — every
        # row there is offered); section 2 rows: "1.33   1.33.13-cmk.2   stable"
        row = re.match(r"^(\d+\.\d+)\s+(\S+)(?:\s+(.*))?$", line.strip())
        if row:
            minor, labels = row.group(1), row.group(3) or ""
            # the STABLE label as a whole word (found by review,
            # 2026-11-24: "deprecated not in labels" also accepted
            # preview/beta/rc rows, and the substring check matched
            # "unstable" — so discover() could send a version to a
            # location that only lists a non-stable build, and the
            # cell failed at clusters create or ran an unintended
            # build). Section-1 rows carry NO labels column at all
            # and are offered by design (found by review, 2026-11-24:
            # the first fix's stable-only check dropped them entirely,
            # so every unlabelled location got an empty catalog and
            # 1.36 raised "no candidate location offers Kubernetes
            # 1.36" — the whole matrix aborted).
            if row.group(3) is None or (
                re.search(r"\bstable\b", labels) and "deprecated" not in labels
            ):
                for loc in locations:
                    catalogs[loc].add(minor)
            continue
        cont = re.match(r"^(\S+)\s+(.*)$", line.strip())
        if cont and minor and cont.group(1).startswith(f"{minor}."):
            if re.search(
                r"\bstable\b", cont.group(2)
            ) and "deprecated" not in cont.group(2):
                for loc in locations:
                    catalogs[loc].add(minor)
    return catalogs


# Locations where c1a.2x node pools are KNOWN to provision (found live,
# 2026-11-18: eu-iceland2-a and eu-norway1-a pools came up
# STATE_RUNNING_WITH_ERROR with zero instances — no c1a capacity there;
# eu-iceland1-a and the US regions provisioned fine). The default
# candidate list avoids the known-bad pair so a default matrix run
# does not burn 15 minutes rediscovering this.
KNOWN_GOOD_LOCATIONS = [
    "us-east2-a",
    "us-southcentral1-a",
    "us-west1-a",
    "us-east1-a",
    "eu-iceland1-a",
]


# per-cell identity for the scenario's logger/prefix: THREAD-LOCAL, not
# os.environ (found live: the env var is process-global, so four
# concurrent cells raced — the last cell's value won for every reader)
_cell = threading.local()


class CmkMatrix:
    """N throwaway clusters, one per requested version, run in
    parallel. Scenario is the same callable CmkCluster.test takes:
    (kubeconfig, context) -> result."""

    def __init__(
        self,
        versions: list[str],
        *,
        locations: list[str] | None = None,
        parallel: int | None = None,
        prefix: str = "e2e-cmk-matrix-",
        keep: bool | None = None,
    ) -> None:
        """Explicit args win over the env contract (found by review,
        2026-11-24: E2E_CMK_MATRIX_PARALLEL and E2E_CMK_MATRIX_DELETE
        were documented but never read, so exporting the documented
        DELETE=1 silently kept — and kept billing — every cluster)."""
        self.versions = versions
        self.locations = locations
        self.parallel = (
            parallel if parallel is not None else _env_int("E2E_CMK_MATRIX_PARALLEL", 4)
        )
        self.prefix = prefix
        # NOT the flag: keep is the inverse of delete (found by review,
        # 2026-11-24: reading the flag straight into keep made
        # E2E_CMK_MATRIX_DELETE=1 KEEP every cluster — the exact leak
        # the variable documents preventing — and the unset default
        # DELETE everything, defeating discover()'s reuse)
        self.keep = keep if keep is not None else not _env_flag("E2E_CMK_MATRIX_DELETE")

    def discover(self) -> list[tuple[str, str]]:
        """Map each version to a location that offers it, spreading
        distinct locations where possible. Raises when a version is
        offered nowhere.

        Reuse first (found live, 2026-11-20: the spread sent 1.35 to
        us-east2-a while a kept 1.35 cluster sat in us-west1-a — the
        duplicate create bounced off the project's node-pool quota).
        A location that already hosts a kept cluster of this version
        wins over the spread, so re-runs reuse instead of duplicating."""
        catalogs = _version_catalogs()
        if not self.locations:
            env = os.environ.get("E2E_CMK_MATRIX_LOCATIONS", "").strip()
            self.locations = (
                [loc.strip() for loc in env.split(",") if loc.strip()]
                if env
                else [loc for loc in KNOWN_GOOD_LOCATIONS if loc in catalogs]
            )

        # kept clusters from prior runs, BY VERSION: name is
        # <prefix><version with dots as dashes>-<location>, so the
        # version is the middle segment. A kept 1.33 in us-east2-a must
        # not make 1.35 reuse us-east2-a (found live: the location-only
        # set did exactly that, and the duplicate create bounced off
        # the project's node-pool quota).
        # fail loud on a blipped listing (found by review, 2026-11-24:
        # check=False means NO retries, and the swallowed ValueError
        # read as "no kept clusters" — the spread then sent a version to
        # a DIFFERENT location than its kept cluster, and create()
        # provisioned a duplicate, the exact quota bounce this reuse
        # logic exists to prevent). Same contract as _get_json: retry,
        # then raise.
        def list_once() -> list:
            r = run(
                ["crusoe", "kubernetes", "clusters", "list", "--format", "json"],
                check=False,
            )
            try:
                parsed = json.loads(r.stdout)
            except ValueError as e:
                raise RuntimeError(
                    f"cannot list clusters (rc={r.returncode}): the API "
                    f"returned no JSON — {(r.stderr or r.stdout).strip()[:120]}"
                ) from e
            # a JSON null IS an empty list (found by review, 2026-11-24:
            # Go CLIs marshal a nil slice as null — the first matrix run
            # in a clean project, or the run after a --delete run,
            # aborted on the shape check; CmkCluster._get_json already
            # has this guard)
            if parsed is None:
                return []
            if not isinstance(parsed, list):
                raise RuntimeError(
                    f"cannot list clusters: unexpected shape ({type(parsed).__name__})"
                )
            return parsed

        existing = retry_transient(list_once, attempts=3, delay=2.0)
        kept: dict[str, set[str]] = {}
        for c in existing if isinstance(existing, list) else []:
            name = c.get("name", "")
            loc = c.get("location", "")
            if not (name.startswith(self.prefix) and loc and name.endswith(f"-{loc}")):
                continue
            version = name[len(self.prefix) : -(len(loc) + 1)]
            kept.setdefault(version, set()).add(loc)
        pairs: list[tuple[str, str]] = []
        used: set[str] = set()
        for version in self.versions:
            offering = [
                loc for loc in self.locations if version in catalogs.get(loc, set())
            ]
            if not offering:
                raise ValueError(
                    f"no candidate location offers Kubernetes {version}; "
                    f"candidates: {self.locations}"
                )
            # a kept cluster of THIS version beats the spread: reuse it
            # (the kept key uses dashes: 1.35 -> 1-35)
            reused = [
                loc
                for loc in kept.get(version.replace(".", "-"), set())
                if loc in offering
            ]
            if reused:
                loc = reused[0]
            else:
                fresh = [loc for loc in offering if loc not in used]
                loc = fresh[0] if fresh else offering[0]
            used.add(loc)
            pairs.append((version, loc))
        return pairs

    def sweep(
        self,
        only_versions: set[str] | None = None,
        exclude: set[str] | None = None,
    ) -> list[str]:
        """Delete leftover clusters from crashed prior runs (prefix-
        guarded). Returns the names it deleted.

        `only_versions` scopes the sweep to those Kubernetes minors
        (found by review, 2026-11-24: excluding only the run's own
        pairs still deleted every other prefixed cluster — a concurrent
        run on a different --versions set lost its cluster
        mid-provisioning. A cluster name is
        <prefix><version with dots as dashes>-<location>, so the
        version is the middle segment; anything outside this run's
        versions is another run's, and not ours to delete).

        `exclude` names are never swept (found by review, 2026-11-24:
        the version scoping alone made the sweep delete the kept
        clusters discover() had just picked for reuse — the run then
        provisioned them from scratch, defeating the --delete
        optimization. The caller passes the run's own pairs; test()'s
        teardown deletes the reused ones after the run.)"""
        """Delete leftover clusters from crashed prior runs (prefix-
        guarded). Returns the names it deleted.

        Found live, 2026-11-20: a crashed matrix run leaked 4 clusters
        that silently exhausted the project's node-pool quota — every
        later create failed with 'quota exceeded' until a manual sweep.
        Running this before create() makes the harness self-healing:
        quota is per-project and shared with real clusters, so leaked
        test clusters block real work."""

        # fail loud, same as discover(): a blip must not read as
        # "nothing to sweep" — the leaked clusters then stay and block
        # the project's quota (found by review, 2026-11-24)
        def list_once() -> list:
            r = run(
                ["crusoe", "kubernetes", "clusters", "list", "--format", "json"],
                check=False,
            )
            try:
                parsed = json.loads(r.stdout)
            except ValueError as e:
                raise RuntimeError(
                    f"cannot list clusters (rc={r.returncode}): the API "
                    f"returned no JSON — {(r.stderr or r.stdout).strip()[:120]}"
                ) from e
            # a JSON null IS an empty list (found by review, 2026-11-24:
            # Go CLIs marshal a nil slice as null — the first matrix run
            # in a clean project, or the run after a --delete run,
            # aborted on the shape check; CmkCluster._get_json already
            # has this guard)
            if parsed is None:
                return []
            if not isinstance(parsed, list):
                raise RuntimeError(
                    f"cannot list clusters: unexpected shape ({type(parsed).__name__})"
                )
            return parsed

        clusters = retry_transient(list_once, attempts=3, delay=2.0)
        # None = no scoping; an EMPTY set = sweep nothing (found by
        # review, 2026-11-24: `only_versions or set()` treated the empty
        # set as "no scoping", so --versions "" --delete swept EVERY
        # prefixed cluster — the exact concurrent-run loss the scoping
        # exists to prevent)
        want = only_versions
        skip = exclude or set()
        targets = []
        for c in clusters:
            name = c.get("name", "")
            if not name.startswith(self.prefix):
                continue
            if name in skip:
                continue
            if want is not None:
                # the version is the segment between the prefix and the
                # LOCATION (found by review, 2026-11-24: rsplit("-", 1)
                # on a dashed location like us-east2-a yielded
                # "1-35-us-east2", which never matched, so the sweep
                # deleted nothing and leaked clusters kept billing.
                # discover() already strips -{loc} via the location
                # field; the sweep does the same.)
                loc = c.get("location", "")
                if not (loc and name.endswith(f"-{loc}")):
                    continue
                middle = name[len(self.prefix) : -(len(loc) + 1)]
                if middle not in want:
                    continue
            targets.append(name)
        if not targets:
            return []
        # PARALLEL teardown (found by review, 2026-11-24: the serial
        # loop waited out each cluster's pool-detach window one at a
        # time — 4 leaked clusters meant up to ~40 minutes before
        # discover() even started; run() parallelises provisioning for
        # the same reason). A failed delete must not hide the others:
        # collect the errors and raise AFTER every target was tried.
        errors: list[str] = []

        def _delete_one(name: str) -> str:
            try:
                CmkCluster(name=name, prefix=self.prefix, keep=False).delete()
            except Exception as exc:  # noqa: BLE001 — sweep the rest
                errors.append(f"{name}: {failure_detail(exc)}")
            return name

        with ThreadPoolExecutor(max_workers=max(1, self.parallel)) as pool:
            deleted = list(pool.map(_delete_one, targets))
        if errors:
            raise RuntimeError(
                "sweep failed for "
                + "; ".join(errors)
                + " — these clusters are still billed; re-run the sweep"
            )
        return deleted

    def run(
        self,
        scenario: Callable[[str, str], T],
        pairs: list[tuple[str, str]] | None = None,
    ) -> list[MatrixResult]:
        """Create one cluster per (version, location), run the scenario
        concurrently, tear down on any exit. Returns one result per
        pair; a failed pair never aborts the others.

        `pairs` overrides discover() (found by review, 2026-11-24: a
        caller that logs the pairs then calls run() paid the catalog and
        cluster-list API calls twice, and the logged pairs could differ
        from the ones that actually ran if the catalog changed between
        the two calls)."""
        if pairs is None:
            pairs = self.discover()
        results: list[MatrixResult] = []

        def one(version: str, location: str) -> MatrixResult:
            # the setup is INSIDE the try (found by review, 2026-11-24:
            # _log_dir/set_log_file/CmkCluster ran before it, so an
            # unwritable E2E_LOG_DIR or a malformed env var raised out
            # of fut.result() in the as_completed loop and discarded
            # every other cell's verdict — the exact failure
            # failure_detail's docstring says it fixed)
            try:
                from .logging_setup import _log_dir, set_log_file

                name = f"{self.prefix}{version.replace('.', '-')}-{location}"
                # per-cell log file on a PER-CELL LOGGER (found live: a
                # shared logging root races under threads — the last
                # set_log_file won and every cell's lines landed in one
                # file). The scenario uses the same per-cell logger
                # name, so its lines land in its file.
                cell_log = os.path.join(
                    _log_dir(), f"{name}-{_time.strftime('%Y%m%d-%H%M%S')}.log"
                )
                # FLAT name (found by review, 2026-11-24: a dotted name
                # made the cell logger a CHILD of 'e2e.cmk-fleet' — the
                # logger the _CellLogger fallback creates — so once that
                # parent existed, every per-cell line printed twice to
                # stdout: once from the cell's handler, once from the
                # parent's. A flat name parents directly at 'e2e', which
                # has no stdout handler.)
                cell_logger = f"cmk-fleet-{name}"
                set_log_file(cell_log, logger_name=f"e2e.{cell_logger}")
                # the scenario reads this to build the same logger name and
                # to prefix its stage lines (written once at cell start)
                # THREAD-LOCAL, not os.environ (found live: the env var is
                # process-global, so four concurrent cells raced — the
                # last cell's value won and every cell's lines landed in
                # its log)
                _cell.name = name
                _cell.logger = cell_logger
                cluster = CmkCluster(
                    name=name,
                    location=location,
                    version=version,
                    prefix=self.prefix,
                    keep=self.keep,
                )
                rc = cluster.test(scenario)
                # the scenario's return code IS the verdict (found live:
                # a cell whose scenario returned 1 was marked PASS because
                # the return value was discarded)
                if isinstance(rc, int) and rc != 0:
                    return MatrixResult(version, location, False, f"scenario rc={rc}")
                return MatrixResult(version, location, True)
            except Exception as exc:  # noqa: BLE001 — report, don't abort siblings
                return MatrixResult(version, location, False, failure_detail(exc))

        with ThreadPoolExecutor(max_workers=max(1, self.parallel)) as pool:
            futures = {
                pool.submit(one, version, loc): (version, loc) for version, loc in pairs
            }
            for fut in as_completed(futures):
                r = fut.result()
                results.append(r)
                # each cell's verdict prints the moment it completes —
                # no cell's report waits on any other cell
                mark = "PASS" if r.ok else "FAIL"
                print(f"[cmk-matrix] {mark}  {r.version:6} {r.location:22} {r.detail}")
        return sorted(results, key=lambda r: (r.version, r.location))
