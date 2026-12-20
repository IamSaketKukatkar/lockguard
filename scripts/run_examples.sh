#!/usr/bin/env bash
# Re-run every example in examples/ against the live OSV.dev and PyPI APIs.
# Usage: scripts/run_examples.sh [CACHE_DIR]
# Pass a fresh CACHE_DIR to measure a cold run. Exit code 1 from lockguard just
# means "findings at or above the gate", so it does not stop this script.
set -u
cd "$(dirname "$0")/../examples"
CACHE="${1:-$(mktemp -d)}"
mkdir -p out
run() { name="$1"; shift; lockguard scan "$@" --cache-dir "$CACHE" > "out/$name.txt"; echo "$name: exit $?"; }

run flask-2.0.0 inputs/flask-2.0.0-requirements-dev.txt \
    --json out/flask-2.0.0.json --sarif out/flask-2.0.0.sarif --html out/flask-2.0.0.html
run owner-repos-floor inputs/owner-repos/*/pyproject.toml --unpinned floor \
    --json out/owner-repos-floor.json --sarif out/owner-repos-floor.sarif --html out/owner-repos-floor.html
run owner-repos-latest inputs/owner-repos/*/pyproject.toml --unpinned latest --json out/owner-repos-latest.json
run typo-demo inputs/typo-demo.txt --min-severity info \
    --json out/typo-demo.json --sarif out/typo-demo.sarif --html out/typo-demo.html
run locks inputs/pydantic-uv.lock inputs/poetry-poetry.lock --json out/locks.json --sarif out/locks.sarif
