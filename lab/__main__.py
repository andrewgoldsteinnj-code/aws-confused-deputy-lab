"""Run every attack and normal flow in both modes and print a table.

    python -m lab            # both modes
    python -m lab fixed      # one mode
"""

from __future__ import annotations

import sys

from .attacks import run_all
from .world import MODES


def _verdict(r) -> str:
    if r.kind == "attack":
        return "LEAKED" if r.succeeded else "blocked"
    return "works" if r.succeeded else "BROKEN"


def main(argv: list[str]) -> int:
    modes = argv or list(MODES)
    for m in modes:
        if m not in MODES:
            print(f"unknown mode {m!r}; use one of {MODES}", file=sys.stderr)
            return 2
    results = {m: run_all(m) for m in modes}
    width = max(len(r.title) for r in next(iter(results.values())))
    print(f"{'ID':<4} {'What':<{width}} " + " ".join(f"{m:<10}" for m in modes))
    for i, r in enumerate(next(iter(results.values()))):
        cells = " ".join(f"{_verdict(results[m][i]):<10}" for m in modes)
        print(f"{r.id:<4} {r.title:<{width}} {cells}")
    if "fixed" in results:
        print("\nWhy each attack fails in fixed mode:")
        for r in results["fixed"]:
            if r.kind == "attack":
                print(f"  {r.id}: {r.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
