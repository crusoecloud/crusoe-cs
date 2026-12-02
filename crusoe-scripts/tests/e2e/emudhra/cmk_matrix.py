#!/usr/bin/env python3
"""The version-matrix adapter: one throwaway CMK cluster per Kubernetes
version (1.33-1.36 by default), created and run CONCURRENTLY, each in a
location that offers that version (discovered from the CLI — the
version catalogs differ per location group).

LAPTOP ONLY — never in CI: this creates several billed clusters at
once. The unit of concurrency is the whole per-cluster lifecycle, so
the matrix takes one provisioning window (~15-20 min), not four.

Why the matrix matters for THIS script: the autoscaler's fixed image
is per Kubernetes minor (1.33 has its own line; 1.34/1.35 share one;
1.36 may have none yet — its refusal is itself a valid path to test).

Per cluster, the full cmk-fleet scenario runs, INCLUDING the language
validations:
  - Go verifier: the live coredns image's bundle pre-fix, and the
    bundle a running pod sees post-fix (crypto/x509 — the stack the
    CA-bundle add-ons and the CSI driver / autoscaler use)
  - Python verifier (ssl + certifi) and Rust verifier (native-tls +
    rustls): the Watch Agent stack's images, run inside the image via
    docker — the CWA reinstall recreates those workloads

Usage: python3 run.py cmk-matrix [--versions 1.33,1.34,1.35,1.36]
                                 [--locations a,b,...] [--parallel 4]
                                 [--delete] [--apply-upgrades]

    --versions        comma-separated minors (default 1.33,1.34,1.35,1.36)
    --locations       candidate locations, spread round-robin
                     (default: the curated known-good list, not every
                      location the CLI reports)
    --parallel N     concurrent clusters (default 4)
    --delete        delete every cluster after the run (default: KEEP —
                    kept clusters are reused by the next run, skipping
                    provisioning; delete explicitly or run the sweep)
    --apply-upgrades also run the four version upgrades
                     (EMUDHRA_E2E_CM_APPLY_UPGRADES=1)
"""

from __future__ import annotations

import os
import sys
import time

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

from e2e.lib.cmk_matrix import CmkMatrix
from e2e.lib.logging_setup import get_logger

log = get_logger("cmk-matrix")

DEFAULT_VERSIONS = ["1.33", "1.34", "1.35", "1.36"]


def main(argv: list[str]) -> int:
    versions = DEFAULT_VERSIONS
    locations: list[str] | None = None
    # None = not given on the command line: CmkMatrix then reads the
    # documented env vars (E2E_CMK_MATRIX_PARALLEL / _DELETE), so both
    # surfaces work (found by review, 2026-11-24)
    parallel: int | None = None
    keep: bool | None = None

    it = iter(argv)
    for arg in it:
        # a value option without its value must not crash with a bare
        # StopIteration (found by review, 2026-11-24) — name the option
        def value(opt: str) -> str:
            try:
                return next(it)
            except StopIteration:
                raise SystemExit(f"{opt} requires a value\n{__doc__}")

        if arg == "--versions":
            versions = [v.strip() for v in value(arg).split(",") if v.strip()]
        elif arg == "--locations":
            locations = [loc.strip() for loc in value(arg).split(",") if loc.strip()]
        elif arg == "--parallel":
            parallel = int(value(arg))
        elif arg == "--delete":
            keep = False
        elif arg == "--apply-upgrades":
            os.environ["EMUDHRA_E2E_CM_APPLY_UPGRADES"] = "1"
        else:
            print(f"unknown option: {arg}\n{__doc__}")
            return 2

    # lazy: the adapter imports the scenario only when actually running
    # (same pattern as run.py's adapters), which also keeps the top-level
    # import block single-source
    import cmk_fleet

    # a ROOT file sink (found by review, 2026-11-24: only the per-cell
    # loggers got file handlers, so this adapter's own lines and each
    # cell's CmkCluster lifecycle logging — the main evidence for
    # provisioning or quota failures — reached stdout only and were
    # lost without tee)
    from e2e.lib.logging_setup import _log_dir, set_log_file

    run_log = os.path.join(
        _log_dir(), f"cmk-matrix-{time.strftime('%Y%m%d-%H%M%S')}.log"
    )
    set_log_file(run_log)
    log.info("matrix run log: %s", run_log)

    matrix = CmkMatrix(versions, locations=locations, parallel=parallel, keep=keep)
    # sweep leftovers from crashed runs FIRST: leaked clusters exhaust the
    # project's node-pool quota and every create fails (found live 2026-11-20).
    # matrix.keep is the RESOLVED value (found by review, 2026-11-24:
    # `not keep` was true for the None default too, so a plain run swept
    # — deleted — every kept cluster before discover() could reuse them).
    #
    # The sweep EXCLUDES the clusters this run is about to reuse (found
    # by review, 2026-11-24: --delete swept every prefixed cluster
    # BEFORE discover(), so the natural "last run, clean up after
    # yourself" deleted the kept clusters it was about to reuse and
    # re-provisioned them from scratch — and a concurrent run in the
    # same project lost its cluster. The pairs are computed first; the
    # sweep takes everything else, and test()'s own teardown deletes
    # the reused ones AFTER the run.)
    pairs = matrix.discover()
    if matrix.keep is False:
        # the sweep is scoped to THIS run's versions AND excludes the
        # pairs discover() just picked (found by review, 2026-11-24:
        # the version scoping alone made the sweep delete the kept
        # clusters the run was about to reuse — the run then provisioned
        # them from scratch, defeating the --delete optimization; and
        # before that, excluding only the pairs still deleted every
        # other prefixed cluster, so a concurrent run on a different
        # --versions set lost its cluster. Both scopes together: this
        # run's versions, minus this run's own clusters.)
        owned = {v.replace(".", "-") for v in versions}
        reused = {f"{matrix.prefix}{v.replace('.', '-')}-{loc}" for v, loc in pairs}
        leaked = matrix.sweep(only_versions=owned, exclude=reused)
        for name in leaked:
            log.info("swept leftover cluster: %s", name)
    log.info("matrix:")
    for version, loc in pairs:
        log.info("  %s -> %s", version, loc)

    results = matrix.run(cmk_fleet.scenario, pairs)

    print("\n== matrix results ==")
    failed = 0
    for r in results:
        mark = "PASS" if r.ok else "FAIL"
        print(f"  {mark}  {r.version:6} {r.location:22} {r.detail}")
        failed += 0 if r.ok else 1
    print(f"\ncmk-matrix: {len(results) - failed}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
