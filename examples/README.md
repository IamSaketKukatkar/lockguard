# Examples

Real runs from 20 December 2026 (Apple M5, macOS 26.6, Python 3.12.16) against
the live OSV.dev and PyPI APIs. Re-run with `scripts/run_examples.sh`; results
will drift as new advisories are published.

## Inputs (`inputs/`)

| File | Where it comes from |
|---|---|
| `flask-2.0.0-requirements-dev.txt` | `requirements/dev.txt` from https://github.com/pallets/flask at tag `2.0.0`, commit `2f0c62f5e6e290843f03c1fa70817c7a3c7fd661` (11 May 2021), unchanged |
| `owner-repos/*/pyproject.toml` | `pyproject.toml` of my own public projects receipts, veil, retrace and perfgate, copied 20 Dec 2026 |
| `pydantic-uv.lock` | `uv.lock` from https://github.com/pydantic/pydantic at commit `779f9c03144d2732b0d7ec792b6a6507525ae098` |
| `poetry-poetry.lock` | `poetry.lock` from https://github.com/python-poetry/poetry at commit `3e3f1827b91d1c9b11be8fe6a8bcdb59732d2bfe` |
| `typo-demo.txt` | synthetic: written for this demo to show the typosquat and PyPI checks |

## Outputs (`out/`)

Each run has a `.txt` (terminal output), `.json`, and most have `.sarif` and
`.html`. Summary of the runs:

| Run | Dependencies | Findings (crit/high/med/low/info) | Packages with advisories | Advisories |
|---|---|---|---|---|
| `flask-2.0.0` | 55 | 2 / 22 / 30 / 25 / 1 | 10 | 79 |
| `owner-repos-floor` (`--unpinned floor`) | 30 | 0 / 27 / 53 / 9 / 30 | 8 entries (5 packages) | 89 |
| `owner-repos-latest` (`--unpinned latest`) | 30 | 0 / 0 / 0 / 0 / 30 | 0 | 0 |
| `typo-demo` | 8 | 0 / 12 / 2 / 6 / 2 | 1 | 2 |
| `locks` (pydantic uv.lock + poetry poetry.lock) | 244 | 0 / 3 / 8 / 27 / 1 | 3 | 36 |
