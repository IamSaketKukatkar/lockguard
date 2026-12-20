"""Measure how often the typosquat check flags legitimate packages.

Usage: python scripts/measure_typosquat_fp.py top-pypi-packages.min.json

Feed it the full Top PyPI Packages JSON (15,000 names). It takes the first
10,000 packages ranked below 5,000 that are NOT in lockguard's bundled list.
They are real, fairly popular projects, so every flag on them is a false
positive (or a real near-collision worth a look). Prints the rate, the time
taken and examples.
"""

from __future__ import annotations

import json
import sys
import time

from lockguard.typosquat import check_name, default_index


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    with open(sys.argv[1], encoding="utf-8") as fh:
        rows = json.load(fh)["rows"]
    idx = default_index()  # build once, outside the timing
    names = [r["project"] for r in rows[5000:] if r["project"].lower().replace("_", "-") not in idx.ranks][
        :10000
    ]
    start = time.perf_counter()
    flagged = [(n, s) for n in names if (s := check_name(n))]
    elapsed = time.perf_counter() - start
    print(f"checked {len(names):,} names in {elapsed:.2f} s ({len(names) / elapsed:,.0f} names/s)")
    print(f"flagged {len(flagged)} ({100 * len(flagged) / len(names):.1f}%)")
    for _, s in flagged[:25]:
        print("  " + s.explain())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
