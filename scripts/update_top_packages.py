"""Refresh lockguard/data/top_packages.json from the Top PyPI Packages list.

Usage: python scripts/update_top_packages.py [--count 5000] [--exclude-file FILE]

Downloads https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json
(it redirects to hugovk.dev), keeps the first N names in rank order and
records the source URL and today's date in the file. Names containing any
word listed in --exclude-file (one per line) are left out; their ranks are
recorded in "skipped_ranks" so the other names keep their true rank.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import urllib.parse
import urllib.request
from pathlib import Path

SOURCE = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
ALLOWED = {"hugovk.github.io", "hugovk.dev"}
OUT = Path(__file__).resolve().parent.parent / "lockguard" / "data" / "top_packages.json"


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        if parts.scheme != "https" or parts.hostname not in ALLOWED:
            raise urllib.error.URLError(f"refusing redirect to {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=5000)
    ap.add_argument("--exclude-file", help="file with one word per line; names containing one are left out")
    args = ap.parse_args()
    words: list[str] = []
    if args.exclude_file:
        with open(args.exclude_file, encoding="utf-8") as fh:
            words = [w.strip().lower() for w in fh if w.strip()]
    opener = urllib.request.build_opener(_Redirects)
    req = urllib.request.Request(SOURCE, headers={"User-Agent": "lockguard-data-update/0.1"})
    # Fixed https URL; _Redirects only follows https redirects to ALLOWED hosts.
    with opener.open(req, timeout=60) as resp:
        data = json.loads(resp.read(50 * 1024 * 1024))
    names: list[str] = []
    skipped: list[int] = []
    for rank, row in enumerate(data["rows"], start=1):
        if len(names) == args.count:
            break
        if any(w in row["project"].lower() for w in words):
            skipped.append(rank)
        else:
            names.append(row["project"])
    out = {
        "source": SOURCE,
        "downloaded": dt.date.today().isoformat(),
        "list_last_update": data.get("last_update", ""),
        "note": (
            "Top PyPI projects by downloads over the last 30 days (names only, in rank order), from the "
            "Top PyPI Packages project by Hugo van Kemenade (data from the public PyPI BigQuery dataset). "
            "A few vendor SDK names were left out when this file was built; their ranks are listed in "
            "skipped_ranks so every other name keeps its true rank. Refresh with "
            "scripts/update_top_packages.py."
        ),
        "count": len(names),
        "skipped_ranks": skipped,
        "packages": names,
    }
    OUT.write_text(json.dumps(out, indent=0) + "\n", encoding="utf-8")
    print(f"wrote {len(names)} names to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
