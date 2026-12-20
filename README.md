# lockguard

**Find risky Python dependencies before they reach production: known
vulnerabilities, typosquats, yanked and brand-new packages, in one
CI-friendly command.**

![CI](https://github.com/IamSaketKukatkar/lockguard/actions/workflows/ci.yml/badge.svg)

lockguard reads your dependency files (requirements.txt, pyproject.toml,
`pip freeze` output, poetry.lock, uv.lock), asks OSV.dev and PyPI about every
package, and tells you what is wrong, on which line, and the smallest upgrade
that fixes it. It writes a terminal table, JSON, SARIF for GitHub code
scanning, and a self-contained HTML report. It can fail a CI build.

It has **no runtime dependencies**: about 3,500 lines of standard-library
Python, including its own small PEP 440 version parser and CVSS calculator.

## Why this exists

A Python project usually installs dozens of packages written by strangers.
Three different things can go wrong, and they need three different checks:

1. **A package has a published security bug.** Someone pinned
   `urllib3==1.26.4` in 2021 and never touched it again.
2. **A package is not the one you meant.** You typed `reqeusts` instead of
   `requests`, and someone registered that name.
3. **A package is suspicious in itself.** It was uploaded last week, has one
   release, no source link, or its pinned version was withdrawn.

Public sources this project builds on (each sentence says only what the page
says):

* **OSV.dev** (https://google.github.io/osv.dev/): its documentation says OSV
  lets developers identify known vulnerabilities in third-party open-source
  dependencies, and that OSV.dev aggregates and indexes vulnerability data from
  databases that use the OSV schema. lockguard queries its
  `POST /v1/querybatch` and `GET /v1/vulns/<id>` APIs.
* **SLSA** (https://slsa.dev): describes itself as a security framework, a
  checklist of standards whose levels look at builds, sources and
  dependencies; its FAQ mentions lessons learned deploying security controls
  at Google, and its community page says it is now organised within the
  OpenSSF. Checking the dependencies you declare, which is what lockguard
  does, is only one small part of that picture.
* **PyPI blog, "Inbound Malware Volume Report"** (18 Sep 2023,
  https://blog.pypi.org/posts/2023-09-18-inbound-malware-reporting/): quotes
  a PyPI admin saying the PyPI team removed more than 12,000 unique projects
  in 2022 that were spam, typosquatting, dependency confusion, exfiltration
  and/or malware.
* **PyPI blog, "Project Quarantine"** (30 Dec 2024,
  https://blog.pypi.org/posts/2024-12-30-quarantine/): calls malware on PyPI
  "a persistent problem" and notes that malware projects usually have one
  release with one or two files. That is why lockguard flags single-release
  and brand-new packages.

## Quick start

```bash
git clone https://github.com/IamSaketKukatkar/lockguard
cd lockguard
pip install -e .

lockguard scan requirements.txt
lockguard scan pyproject.toml --unpinned floor      # also check the oldest version your ranges allow
lockguard scan uv.lock --sarif lockguard.sarif --html report.html --fail-on high
pip freeze | lockguard scan - --format freeze
lockguard name reqeusts colourama                  # typosquat check only, no network
```

lockguard is not on PyPI. Install it from GitHub. (A real-world note: because
the name `lockguard` is free on PyPI, anyone could register it. lockguard's
own `not-on-pypi` check exists for exactly this kind of dependency-confusion
risk.)

## Real example runs

All runs on **20 Dec 2026**, MacBook with Apple M5, macOS 26.6, Python 3.12.16,
against the live OSV.dev and PyPI APIs. Inputs and full outputs (text, JSON,
SARIF, HTML) are in [`examples/`](examples/); `scripts/run_examples.sh`
re-runs them. OSV data changes every day, so a re-run will not match exactly.

### 1. An old pinned file from a well-known project: Flask 2.0.0

Input: `requirements/dev.txt` from the [pallets/flask](https://github.com/pallets/flask)
repository at tag `2.0.0`, commit `2f0c62f5e6e290843f03c1fa70817c7a3c7fd661`
(11 May 2021). It is a pip-compile output with 55 exact pins and no hashes,
copied unchanged to `examples/inputs/flask-2.0.0-requirements-dev.txt`.

```
$ lockguard scan inputs/flask-2.0.0-requirements-dev.txt
lockguard 0.1.0: 1 input(s), 55 dependencies, 80 findings (9.904 s)
  inputs/flask-2.0.0-requirements-dev.txt [requirements] 55 dependencies

CRITICAL (2)
  inputs/flask-2.0.0-requirements-dev.txt:19  certifi 2020.12.5          GHSA-6q48-6c7w-9gw2 (CVE-2026-144304)
      certifi bundles emSign root CAs with compromised intermediate CA keys
  inputs/flask-2.0.0-requirements-dev.txt:142 virtualenv 20.4.6          GHSA-rqc4-2hc7-8c8v (CVE-2024-53899, CVSS 9.8)
      virtualenv allows command injection through activation scripts for a virtual environment

HIGH (22)
  inputs/flask-2.0.0-requirements-dev.txt:47  jinja2 2.11.3              GHSA-q2x7-8rv6-6q7h (CVE-2024-56326, CVSS 7.8)
      Jinja has a sandbox breakout through indirect reference to format method
  inputs/flask-2.0.0-requirements-dev.txt:140 urllib3 1.26.4             GHSA-q2q7-5pp4-w6pg (CVE-2021-33503, CVSS 7.5)
      Catastrophic backtracking in URL authority parser when passed URL containing many @ characters
  ... (trimmed)

Upgrades that fix every advisory found:
  inputs/flask-2.0.0-requirements-dev.txt:33  filelock 3.0.12: upgrade to 4.3.0 (29 advisories, worst medium)
  inputs/flask-2.0.0-requirements-dev.txt:142 virtualenv 20.4.6: upgrade to 21.14.10 (21 advisories, worst critical)
  inputs/flask-2.0.0-requirements-dev.txt:140 urllib3 1.26.4: upgrade to 2.8.0 (11 advisories, worst high)
  inputs/flask-2.0.0-requirements-dev.txt:19  certifi 2020.12.5: upgrade to 2026.10.18 (4 advisories, worst critical)
  inputs/flask-2.0.0-requirements-dev.txt:47  jinja2 2.11.3: upgrade to 3.1.6 (4 advisories, worst high)
  inputs/flask-2.0.0-requirements-dev.txt:95  requests 2.25.1: upgrade to 2.33.0 (4 advisories, worst medium)
  inputs/flask-2.0.0-requirements-dev.txt:41  idna 2.10: upgrade to 3.15 (2 advisories, worst high)
  inputs/flask-2.0.0-requirements-dev.txt:81  pygments 2.9.0: upgrade to 2.20.0 (2 advisories, worst medium)
  inputs/flask-2.0.0-requirements-dev.txt:87  pytest 6.2.4: upgrade to 9.0.3 (1 advisory, worst medium)
  inputs/flask-2.0.0-requirements-dev.txt:89  python-dotenv 0.17.1: upgrade to 1.2.2 (1 advisory, worst medium)

Summary: critical 2, high 22, medium 30, low 25, info 1
```

Real numbers: 10 of the 55 pinned packages have known advisories, 79 advisories
after merging duplicates (a GitHub `GHSA-` and a PyPA `PYSEC-` record for the
same bug count once). The first run made 180 HTTP requests and took 9.9 s; a
repeat run served from the cache took 0.5 s. The SARIF file passed validation
against the SARIF 2.1.0 JSON schema from schemastore.org (checked with
`jsonschema`, 80 results, 0 errors).

### 2. My own projects' pyproject.toml files

Inputs: the `pyproject.toml` of four of my public projects, receipts, veil,
retrace and perfgate (copies in `examples/inputs/owner-repos/`). Like most
libraries, they use ranges such as `pypdf>=4.0`, not exact pins, so lockguard
cannot know which version you will get. Two modes answer two questions:

* `--unpinned latest`: *would a fresh install today be safe?* **Yes: 0
  vulnerabilities** (30 dependencies, only 30 "loosely pinned" info notes).
* `--unpinned floor`: *do my lower bounds still allow a vulnerable release?*
  **Yes, for 5 packages (8 lines):**

```
$ lockguard scan inputs/owner-repos/*/pyproject.toml --unpinned floor
lockguard 0.1.0: 4 input(s), 30 dependencies, 119 findings (12.781 s)
...
Upgrades that fix every advisory found:
  inputs/owner-repos/retrace/pyproject.toml:28  pypdf 4.0.0: raise the lower bound to >=6.21.4 (67 advisories, worst high)
  inputs/owner-repos/veil/pyproject.toml:27     cryptography 42.0.0: raise the lower bound to >=49.0.0 (9 advisories, worst high)
  inputs/owner-repos/retrace/pyproject.toml:30  python-multipart 0.0.9: raise the lower bound to >=0.0.31 (8 advisories, worst high)
  inputs/owner-repos/perfgate/pyproject.toml:25 pytest 8.0.0: raise the lower bound to >=9.0.3 (1 advisory, worst medium)
  inputs/owner-repos/receipts/pyproject.toml:27 pytest 8.0.0: raise the lower bound to >=9.0.3 (1 advisory, worst medium)
  inputs/owner-repos/retrace/pyproject.toml:34  pytest 8.0.0: raise the lower bound to >=9.0.3 (1 advisory, worst medium)
  inputs/owner-repos/veil/pyproject.toml:31     pytest 8.0.0: raise the lower bound to >=9.0.3 (1 advisory, worst medium)
  inputs/owner-repos/retrace/pyproject.toml:27  scikit-learn 1.4.0: raise the lower bound to >=1.5.0 (1 advisory, worst medium)

Summary: critical 0, high 27, medium 53, low 9, info 30
```

In plain words: anyone who installs retrace into an environment that already
has `pypdf 4.0.0` gets a version with 67 known advisories, because `>=4.0`
allows it. The fix is to raise the lower bounds. (pytest is only a dev
dependency in all four, so that one matters less.)

### 3. Typosquats and missing packages (synthetic input, real answers)

`examples/inputs/typo-demo.txt` is a small file I wrote with six misspellings
of popular packages. The answers from PyPI and OSV are real:

```
HIGH (12)
  inputs/typo-demo.txt:5  reqeusts                   not-on-pypi
      reqeusts does not exist on PyPI
  inputs/typo-demo.txt:5  reqeusts                   typosquat
      reqeusts looks like a misspelling of requests
  inputs/typo-demo.txt:8  djang0                     typosquat
      djang0 looks like a misspelling of django
  ...
MEDIUM (2)
  inputs/typo-demo.txt:4  requests 2.32.3            GHSA-9hjg-9r4m-mvj7 (CVE-2024-47081, CVSS 5.3)
      Requests vulnerable to .netrc credentials leak via malicious URLs
```

The JSON explains each typosquat flag, for example:
*"'reqeusts' looks like 'requests' (#8 most downloaded on PyPI): letters 'ue'
swapped to 'eu'. The name is not on PyPI, so someone may be able to register
it."*

### 4. Lock files from two large public projects

`uv.lock` from [pydantic/pydantic](https://github.com/pydantic/pydantic) at
commit `779f9c03144d2732b0d7ec792b6a6507525ae098` (167 packages) and
`poetry.lock` from [python-poetry/poetry](https://github.com/python-poetry/poetry)
at commit `3e3f1827b91d1c9b11be8fe6a8bcdb59732d2bfe` (77 packages). Even
these fresh, well-maintained lock files had 3 packages with advisories:
`filelock 4.2.9` (30 advisories, fixed in 4.3.0), `soupsieve 2.9` (4, two
rated high) and `virtualenv 21.14.9` (2, high). 244 dependencies, 172 HTTP
requests, 12.2 s on a cold cache.

### Speed

Measured on the same machine. Network time dominates a cold run; everything
else is small.

| What | Result |
|---|---|
| Cold scan, Flask file (55 deps, 180 requests) | 9.9 s |
| Same scan, cached | 0.5 s (most of it is building the typosquat index) |
| Parse pydantic `uv.lock` (590 KB, 167 packages) | 98 ms, 6.1 MB/s |
| Parse synthetic 100,000-line requirements file (2.2 MB) | 1.2 s, 83,000 lines/s |
| Typosquat check | 9,992 names in 0.8 s |

## Use it in GitHub Actions

Copy this into `.github/workflows/lockguard.yml`. Findings appear in the
repository's **Security > Code scanning** tab and on the changed lines of pull
requests.

```yaml
name: lockguard

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "0 6 * * 1"   # every Monday: new advisories appear even if your code does not change

permissions:
  contents: read

jobs:
  dependencies:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # needed to upload SARIF
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: "3.12"
      - name: Install lockguard
        run: pip install "lockguard @ git+https://github.com/IamSaketKukatkar/lockguard@main"
      - name: Scan dependencies
        run: lockguard scan requirements.txt --sarif lockguard.sarif --fail-on high
      - name: Upload results to code scanning
        if: always()   # upload even when the gate failed
        uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          sarif_file: lockguard.sarif
          category: lockguard
```

## How it works

1. **Parse.** `parsers.py` reads each file into `Dependency` objects that
   remember their file and line. It follows `-r`/`-c` includes relative to the
   including file, detects include cycles, joins `\` continuation lines, strips
   comments without breaking `#egg=` URLs, handles CRLF and a UTF-8 BOM, keeps
   extras, environment markers and `--hash` values, and turns URL, path and
   `-e` lines into "not checked" notes. A bad line becomes a finding, not a
   crash. Names are normalised per PEP 503 (`Py_YAML` and `pyyaml` are the same).
2. **Hygiene.** `hygiene.py` flags requirements with no version, ranges instead
   of pins, files with no `--hash` values, and files where only some lines have
   hashes (pip would refuse to install them).
3. **PyPI.** `pypi.py` downloads `https://pypi.org/pypi/<name>/json` once per
   package (8 in parallel) and keeps a small summary: every release with its
   first upload time and yanked flag, plus the project links. From that it
   reports: package not on PyPI (possible dependency confusion), pinned version
   not on PyPI, pinned version yanked (with the maintainer's reason), first
   release under 30 days ago, only one release, and no homepage or source link.
4. **Pick a version for ranges.** For `>=` style requirements, `--unpinned
   floor` picks the oldest release the range allows and `--unpinned latest`
   the newest (using `pep440.py`). The default, `skip`, just says "cannot check
   exactly, pin it".
5. **Vulnerabilities.** `osv.py` sends all (name, version) pairs to
   `POST /v1/querybatch` (up to 1,000 per request, following `next_page_token`
   pages), then downloads each new advisory with `GET /v1/vulns/<id>`.
   Advisories that list each other as aliases are merged with a small
   union-find. Severity comes from the CVSS v3 vector (`cvss.py` computes the
   base score), or from the advisory's own label when only a CVSS v4 vector
   exists. The suggested fix is the smallest published "fixed" version above
   yours that none of the advisories affect, so it stays on your release branch
   when it can (`urllib3 1.26.4` for one advisory gets `1.26.17`, not `2.0.6`).
6. **Typosquats.** `typosquat.py` compares each name with 5,000 of the most-downloaded PyPI
   packages (`lockguard/data/top_packages.json`, downloaded 20 Dec 2026 from
   https://hugovk.github.io/top-pypi-packages/, source and date stored in the
   file). Rules: same letters with different separators, a `py`/`python-`
   prefix or `-python` suffix added or removed, look-alike characters
   (`rn`/`m`, `1`/`l`, `0`/`o`), or a Damerau-Levenshtein distance of 1 (names
   of 5-8 letters, target in the top 2,000) or 2 (9+ letters, target in the top
   500). A popular package is never flagged. The severity uses the PyPI data:
   *high* if the look-alike is not on PyPI or is young, *low* if it has existed
   for years with many releases (probably a real, separate project).
7. **Report.** Findings are sorted worst first and written as text, JSON,
   SARIF 2.1.0 and HTML. `--fail-on` decides the exit code.

**How many false alarms does the typosquat check give?** I ran it on the
9,992 packages ranked 5,001 to 15,000 on PyPI that are not in the bundled list
(all real projects): **172 were flagged (1.7%)**, for example `pytest-timeouts`
(looks like `pytest-timeout`) and `willow` (looks like `pillow`). In a real
scan lockguard lowers such a flag to *low* when PyPI shows the package is
more than two years old with at least 10 releases.
`scripts/measure_typosquat_fp.py` reproduces this.

## Design decisions and trade-offs

* **Zero runtime dependencies.** A security tool that pulls in dependencies is
  itself a supply-chain risk, and it should install anywhere. The cost: I wrote
  a PEP 440 subset (`pep440.py`, about 280 lines) instead of using
  `packaging`, and a CVSS v3 calculator. Both are tested against known values.
* **OSV.dev instead of one advisory database.** OSV merges GitHub advisories,
  the PyPA database and others in one schema with machine-readable version
  ranges, which is what "smallest fixing upgrade" needs.
* **Trust OSV's answer of which advisories apply**, but compute fixes locally
  from the ranges. If OSV's data is wrong, lockguard repeats the mistake; it
  links to the advisory so a human can check.
* **Markers are recorded, not evaluated.** `pywin32; sys_platform == "win32"`
  is still checked on Linux, because the same file is installed on Windows
  machines too. That can add findings you will never install on one platform.
* **One PyPI request per package.** The project page contains every release,
  so yanked status, age and release count come from one call. The
  per-version endpoint is only used when a pinned version is missing from the
  page.
* **Careful networking** (`netclient.py`): https only, a host allowlist
  (`api.osv.dev`, `pypi.org`), 15 s timeout, 3 retries with exponential
  backoff for timeouts, 429 and 5xx, `Retry-After` honoured (capped at 30 s),
  and a 32 MB response cap (the same as OSV's documented HTTP/1.1 response
  limit). A failed lookup is never silent: the report lists it and the exit
  code is 3.
* **Cache.** sqlite in the user cache folder, 24 h TTL. Only small summaries
  are stored, never whole API pages. `--offline` uses the cache even when it is
  expired, and reports whatever is missing.
* **Untrusted text is treated as hostile.** Package names and advisory
  summaries come from the internet. The terminal output strips control
  characters (no escape-sequence tricks), the HTML escapes everything, has no
  scripts, and a Content-Security-Policy that only allows its one inline
  stylesheet by SHA-256 hash. Links are emitted only for https URLs on
  `osv.dev` and `pypi.org`. SQL is parameterised.
* **SARIF rules per advisory.** Each advisory becomes its own rule with a
  `security-severity` score, so GitHub shows its own severity, title and link.
  Fingerprints leave out the line number, so an alert survives lines moving.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (default `high`) and every lookup worked |
| 1 | At least one finding at or above `--fail-on` (for `lockguard name`: a suspicious name) |
| 2 | Usage or input error: bad option, missing or unreadable file, cannot write an output |
| 3 | Some lookups failed (network error, or `--offline` with a cache miss). Use `--allow-incomplete` to get 0 instead |
| 130 | Interrupted with Ctrl-C |

Errors are one plain line on stderr, never a traceback for expected problems.

## Limitations

* It only knows what OSV.dev and PyPI know. A brand-new vulnerability that has
  no advisory yet, or malware that has not been reported, is invisible to the
  vulnerability check (the age and release-count checks still help there).
* The bundled popular-name list has 5,000 names taken from the top 5,008;
  8 vendor SDK names were left out when the file was built (their ranks are
  recorded in `skipped_ranks`), so look-alikes of those 8 are not detected.
* Typosquat detection is a heuristic. It produced 1.7% false alarms on real
  packages in my measurement, and it can miss clever names that are far from
  any popular package.
* For ranges, lockguard does not resolve your whole dependency tree. Scan a
  lock file (or `pip freeze`) to check what is actually installed, including
  indirect dependencies. Scanning only `pyproject.toml` checks direct
  dependencies.
* `[tool.poetry.dependencies]` (Poetry's own syntax) is not read; scan
  `poetry.lock` instead. `setup.py`, `setup.cfg` and Pipfile are not supported.
* Environment markers are not evaluated (see above).
* Packages from private indexes are reported as "not on PyPI". That is
  deliberate (it is the dependency-confusion risk), but it is noisy if you use
  a private index on purpose.
* CVSS v4 vectors are not scored; the advisory's label (for example GitHub's
  `MODERATE`) is used instead, or *medium* when there is no label.
* Advisory data quality varies: in the Flask run, one PyPA record
  (PYSEC-2026-4372) describes "21.14.8 until 21.14.10" in its text but its
  machine-readable range starts at 20.0.6, so lockguard reports it for 20.4.6.

## Project layout

```
lockguard/
  cli.py          argparse commands: scan, name, cache
  scanner.py      runs every check and builds the report
  parsers.py      requirements / freeze / pyproject / poetry.lock / uv.lock
  pep440.py       versions and specifiers (PEP 440 subset)
  osv.py          OSV.dev queries, alias merging, smallest fix
  cvss.py         CVSS v3.x base score
  pypi.py         PyPI metadata checks
  typosquat.py    look-alike name detection
  hygiene.py      pinning and hash checks
  netclient.py    https client: allowlist, retries, Retry-After, size cap
  cache.py        sqlite cache with TTL
  models.py       Dependency, Finding, Severity
  reports/        text.py, json_out.py, sarif.py, html.py
  data/top_packages.json   5,000 most-downloaded PyPI names (source, date, skipped ranks inside)
tests/            202 tests; fixtures/ holds real, trimmed API responses
examples/         real inputs and outputs from the runs above
scripts/          run_examples.sh, update_top_packages.py, measure_typosquat_fp.py
docs/WALKTHROUGH.md   file-by-file explanation and interview questions
```

## Running tests

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
```

Tests never use the network: OSV and PyPI answers come from real responses
saved in `tests/fixtures/` (captured 20 Dec 2026, trimmed; see
`tests/fixtures/README.md`). They cover parsing edge cases (markers, extras,
include cycles, CRLF, BOM, comments, URLs, invalid lines, huge files),
typosquat true and false positives, 429/timeout/Retry-After handling, the
SARIF structure, and HTML escaping of hostile package names and summaries.

## License

MIT, see [LICENSE](LICENSE).
