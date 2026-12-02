#!/usr/bin/env python3
"""The emudhra e2e harness: offline scenarios here, real-cmk adapters
by hand.

Usage: python3 run.py <scenario>       # one scenario
       python3 run.py offline-all       # every offline scenario (the CI tier)
       python3 run.py list

Tiers:
  offline-*   stubbed helm/kubectl, no cluster — what CI runs.
  cmk-fleet   a real throwaway CMK cluster (laptop only: costs money,
              needs the crusoe CLI). NOT in offline-all.
  cmk-matrix  one throwaway cluster per Kubernetes version, run
              concurrently (laptop only). NOT in offline-all.

The offline scenarios pin the behaviors the review cycles established:
refusals, fail-closed paths, OnDelete handling, the manual-action
block, and the from → to message formats.
"""

from __future__ import annotations

import os
import sys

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


import scenarios_emudhra

REGISTRY = scenarios_emudhra.REGISTRY

# The real-cmk adapter: laptop-only, never in offline-all.
ADAPTERS = ("cmk-fleet", "cmk-matrix")


def main() -> int:
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "list"):
        print(__doc__)
        print("scenarios:")
        for name, sc in sorted(REGISTRY.scenarios.items()):
            print(f"  {name:28} {sc.help_note}")
        print("adapters (laptop only, not in offline-all):")
        notes = {
            "cmk-fleet": "real throwaway CMK cluster",
            "cmk-matrix": "one cluster per k8s version, concurrent",
        }
        for name in ADAPTERS:
            print(f"  {name:28} {notes[name]}")
        return 0

    name = args[0]
    if name == "offline-all":
        failed = []
        for sc_name, sc in sorted(REGISTRY.scenarios.items()):
            print(f"== {sc_name} ==")
            try:
                sc.fn()
            except Exception as exc:  # noqa: BLE001 — report and continue
                failed.append((sc_name, exc))
                print(f"  FAIL: {exc}")
        if failed:
            print(f"\n{len(failed)} scenario(s) failed:")
            for sc_name, exc in failed:
                # same empty-message guard as the matrix handler: a bare
                # AssertionError has str() == "" and splitlines()[0]
                # would raise IndexError while REPORTING the failure
                lines = str(exc).splitlines()
                print(f"  {sc_name}: {lines[0] if lines else type(exc).__name__}")
            return 1
        print("\nall offline scenarios passed")
        return 0

    if name in ("cmk-fleet", "cmk-matrix"):
        # Imported lazily: the adapters need the crusoe CLI and a
        # real cluster budget; importing them must not break offline use.
        if name == "cmk-fleet":
            import cmk_fleet

            return cmk_fleet.main(args[1:])
        import cmk_matrix

        return cmk_matrix.main(args[1:])

    if name not in REGISTRY.scenarios:
        print(f"unknown scenario: {name}\nrun.py list for the registry")
        return 2
    REGISTRY.scenarios[name].fn()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
