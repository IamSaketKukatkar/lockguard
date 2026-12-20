# Walkthrough

How lockguard works, file by file, in the order a scan flows through it. Use
this to explain the project in an interview.

## The big picture

```
files -> parsers.py -> [Dependency, ...]
                          |
          hygiene.py  ----+----  pypi.py (one request per package)
                          |          |
                          |      pep440.py picks a version for ranges
                          |          |
                          +----  osv.py (querybatch, then advisory details)
                          |
                       typosquat.py
                          |
                   scanner.py -> ScanReport -> reports/ (text, JSON, SARIF, HTML)
                                                   |
                                     cli.py turns it into an exit code
```

Two data types carry everything (`models.py`):

* `Dependency`: one requirement, with `name`, `file`, `line`, `specifier`
  (`>=1.4,<2`), `version` (only if it is pinned exactly), `extras`, `marker`,
  `hashes` and `kind` (`registry`, `url`, `editable` or `project`).
  `normalized` gives the PEP 503 name: lower case, and runs of `-`, `_`, `.`
  become one `-`. That is how PyPI compares names, so `Py_YAML` and `pyyaml`
  are the same package.
* `Finding`: one problem: which check found it, a stable `rule` id, a
  `Severity` (an `IntEnum` from INFO=0 to CRITICAL=4 so they sort and compare),
  the package, file and line, a title, a detail, a fix, and for
  vulnerabilities the ids, CVSS score and advisory URL.

## 1. `parsers.py`: reading dependency files

**`read_text(path)`** opens the file in binary mode and reads at most 10 MB + 1
byte, so a huge file cannot fill memory, then **`decode_text`** refuses binary
files (a NUL byte in the first 4 KB) and decodes with `utf-8-sig`, which
silently drops a UTF-8 byte-order mark. Without that, Windows Notepad files
would make the first package name `﻿requests`. Missing files, folders and
permission errors become an `InputError` with one plain sentence.

**`split_lines`** splits only on `\r\n`, `\r` or `\n`. Python's
`str.splitlines` also splits on form feeds and Unicode line separators, which
would make line numbers disagree with your editor.

**`_logical_lines`** joins lines that end in `\` (pip's continuation) and
removes comments. pip's rule is that `#` starts a comment only at the start of
a line or after whitespace, so `git+https://...#egg=name` is kept. Each joined
line keeps the number of its *first* physical line, which is what the report
points at.

**`_parse_req_line`** handles one logical line:

* Lines starting with `-` are options. `_split_option` accepts every spelling
  pip accepts: `-r file`, `-rfile`, `--requirement file`, `--requirement=file`.
  `-r`/`-c` go to `_include`; `-e` becomes an editable dependency;
  `--extra-index-url` and `--trusted-host` become hygiene findings because they
  weaken security; unknown options become an info finding.
* Otherwise the line is split into the requirement and trailing per-line
  options such as `--hash=sha256:...`.
* URLs, paths and wheel file names become `kind="url"` dependencies, with the
  name taken from `#egg=` or the wheel file name when possible. They are
  reported as "not checked".
* Everything else goes to **`parse_requirement`**, a small PEP 508 parser: a
  name, optional `[extras]`, then either `@ url` or a version specifier, then
  an optional `; marker`. The specifier is validated with `pep440.py`, and the
  marker is checked by a tiny tokenizer (`_check_marker`) that knows the
  official marker variable names and balanced parentheses. A bad line becomes
  an `unparseable-line` finding instead of an exception, so one typo does not
  hide 300 other results.

**`_include`** resolves `-r other.txt` relative to *the file that contains the
line* (that is what pip does). It keeps two sets of real paths: `stack` (files
currently being read) and `done` (files already read). A file already on the
stack is a cycle: reported once and skipped. A file already done is a diamond
(two files include the same base file): skipped silently so dependencies are
not counted twice. Depth is capped at 20. URL includes and includes with
`${VARIABLES}` are reported as not followed.

**`parse_pyproject`** uses the standard library's `tomllib`. It reads
`[project.dependencies]`, `[project.optional-dependencies]` and PEP 735
`[dependency-groups]`. TOML parsers do not return line numbers, so
`_find_line` searches for the quoted requirement string, starting from the
section header, to point at the right line.

**`parse_poetry_lock` / `parse_uv_lock`** read `[[package]]` tables.
`_lock_lines` scans the text once to map (name, version) to the line of
`name = "..."`. Git, URL and path sources become `kind="url"`; uv's
`editable`/`virtual` entries are the project itself (`kind="project"`).
Hashes come from `files` (Poetry) or `sdist`/`wheels` (uv).

**`detect_format`** chooses by file name (`pyproject.toml`, `poetry.lock`,
`uv.lock`) and, for stdin or other `.toml`/`.lock` names, by looking at the
parsed TOML (`lock-version` means Poetry, `requires-python` at the top level
means uv).

## 2. `pep440.py`: versions and specifiers

The standard library cannot compare versions, and `packaging` would be a
runtime dependency, so this file implements what lockguard needs.

* **`Version.parse`** uses one regex from PEP 440's grammar: epoch (`1!`),
  release (`2.0.1`), pre-release (`a1`, `b2`, `rc1`, with spellings like
  `alpha`, `c`, `preview`), post-release (`.post1` or `-1`), dev release
  (`.dev3`) and local label (`+ubuntu1`).
* **`_key`** builds a tuple that sorts correctly: trailing zeros removed
  (`1.0 == 1.0.0`), a dev-only release sorts before pre-releases, a final
  release sorts after its pre-releases, and no-post sorts before post.
  `@total_ordering` gives all comparison operators from `__lt__` and `__eq__`.
* **`SpecifierSet`** parses `>=1.4,<2` into `Clause`s. **`contains`** applies
  PEP 440's rules, including the surprising ones: `==1.2.*` is a prefix match,
  `~=1.4.2` means `>=1.4.2,==1.4.*`, `<3` does not allow `3.0rc1`, `>3` does
  not allow `3.post1`, and pre-releases are excluded unless the specifier
  mentions one.
* **`oldest_allowed` / `newest_allowed`** pick a version from PyPI's release
  list for `--unpinned floor` / `latest`.

## 3. `netclient.py`: the only code that touches the network

`HttpClient._request` does, for every call:

1. `check_url`: https only, and the host must be `api.osv.dev` or `pypi.org`.
2. A `urllib.request.Request` with `User-Agent: lockguard/0.1.0` and a timeout.
3. `resp.read(max_bytes + 1)`: read one byte more than the cap (32 MB) so it
   can tell "exactly at the limit" from "too big".
4. On `HTTPError 404`, return `(404, None)`: "not found" is an answer, not a
   failure. Other 4xx errors fail at once (retrying will not help). 429 and 5xx,
   timeouts and connection errors are retried.
5. Between tries it sleeps `backoff * 2**attempt` (0.5 s, 1 s, 2 s), or longer
   if the server sent `Retry-After` (seconds or an HTTP date), capped at 30 s
   so a hostile server cannot make it hang for a day.

`opener` and `sleep` are constructor arguments, so tests replace them and run
instantly without a network.

## 4. `cache.py`: sqlite with a TTL

One table: `key`, JSON `value`, `stored` timestamp. `get` returns `None` if the
row is older than the TTL, unless `allow_stale=True` (used by `--offline`).
All SQL uses `?` placeholders, so a strange package name cannot change the
query. A `threading.Lock` protects the connection because PyPI and OSV
lookups run in a thread pool. The cache folder follows each OS's convention
(`~/Library/Caches` on macOS, `%LOCALAPPDATA%` on Windows, `$XDG_CACHE_HOME`
on Linux).

## 5. `pypi.py`: metadata checks

`fetch_projects` downloads `https://pypi.org/pypi/<name>/json` for each unique
name with a `ThreadPoolExecutor` (8 workers by default; the work is waiting on
the network, so threads are the right tool despite the GIL).
`summarize_project` keeps only, per release: earliest upload time, whether all
files are yanked, and the yank reason; plus the project's links. Releases with
zero files are ignored (a version number registered with nothing uploaded).

`check_dependency` turns a summary into findings: `not-on-pypi` (high),
`version-not-found`, `yanked` (with the reason), `new-package` (< 30 days),
`single-release`, `no-source-url`. Versions are compared parsed, so a pin of
`2.31` matches PyPI's `2.31.0`.

## 6. `osv.py` and `cvss.py`: vulnerabilities

* **`query_versions`** sends up to 1,000 queries per `POST /v1/querybatch`
  (OSV's limit). The answer only has ids. If a result carries a
  `next_page_token`, `_more_pages` asks `POST /v1/query` for the rest. If the
  number of results does not match the number of queries, the whole chunk is
  treated as failed rather than guessed.
* **`fetch_vulns`** downloads each new advisory, in parallel, and caches a
  summary (`summarize_vuln`): aliases, one-line summary, CVSS vectors, the
  advisory's own severity label, and the affected ranges for PyPI only.
* **`_intervals`** turns OSV range events (`introduced`, `fixed`,
  `last_affected`) into intervals after sorting them by version.
  **`is_affected`** checks a version against those intervals and the explicit
  `versions` list.
* **`smallest_fix`** collects every `fixed` version from the advisories and
  returns the smallest one above the current version that *none* of the
  advisories affect. Example: urllib3 advisory GHSA-v845 has two ranges
  (`<1.26.17` and `2.0.0-2.0.5`), so `1.26.4` gets `1.26.17` and `2.0.2` gets
  `2.0.6`.
* **`group_advisories`** is a union-find over ids and aliases: GitHub's
  `GHSA-cpwx-...` and PyPA's `PYSEC-2026-1471` list each other, so they become
  one finding.
* **`cvss.base_score_v3`** implements the CVSS v3.1 base-score formula
  (impact, exploitability, scope change, and the spec's special `Roundup`
  that avoids floating-point surprises). Tests check it against NVD's
  published scores (9.8, 7.5, 5.4).

## 7. `typosquat.py`: look-alike names

`default_index()` loads the bundled top-5,000 list once (`lru_cache`) and
builds a **deletion index**: for every popular name, all strings you get by
deleting up to 2 characters. Two names within edit distance 2 always share at
least one such string, so looking up the deletions of the *query* finds every
candidate without comparing against all 5,000 names. Each candidate is then
verified with **`osa_distance`** (Damerau-Levenshtein, optimal string
alignment: insert, delete, substitute, or swap two neighbours, each costs 1),
which stops early once the distance must exceed the limit.

`check_name` also tries exact rules first (separators, `py`/`python-`
prefixes and suffixes, `rn`/`m`, `1`/`l`, `0`/`o`, `vv`/`w`). It skips
popular names, short names (< 5 letters) for the fuzzy rule, differences only
in digits (`pyqt5`/`pyqt6`) and one short word in a plugin family
(`mypy-boto3-iot`/`mypy-boto3-iam`). `describe_edit` writes the human
explanation ("letters 'ue' swapped to 'eu'").

## 8. `hygiene.py`

`check_pinning`: no specifier at all is *low* ("unpinned"), a range is *info*
("loose-pin"). `check_hashes`, for requirements files only: no hashes in the
file is one *info* note; some lines with hashes and some without is *low*,
because pip switches to hash-checking mode as soon as one line has a hash and
then refuses the others.

## 9. `scanner.py`: putting it together

`scan()` parses every input, adds hygiene and "not checked" notes, fetches PyPI
summaries for all unique names, picks a version per dependency (pinned, or
floor/latest for ranges), queries OSV, builds vulnerability findings
(`_vuln_findings`, which also records one "upgrade to X fixes all of them"
entry per package), adds PyPI and typosquat findings (`_typo_finding` adjusts
severity using the PyPI age and release count), collects network errors, and
sorts findings worst first. It returns a `ScanReport` with `counts()`,
`fails(threshold)` and `to_dict()`.

## 10. `reports/`

* `text.py`: grouped by severity, one or two lines per finding, then the
  upgrade summary. `clean()` removes control characters from every
  network-supplied string, so an advisory summary containing `\x1b[2J` cannot
  clear your terminal.
* `json_out.py`: `ScanReport.to_dict()` as JSON.
* `sarif.py`: SARIF 2.1.0. One rule per advisory or check, with a
  `security-severity` (CVSS if known, otherwise the middle of GitHub's band)
  that GitHub uses to label alerts critical/high/medium/low. Each result has
  a relative, forward-slash, percent-encoded file URI and a `startLine`, plus a
  fingerprint without the line number.
* `html.py`: one page, no JavaScript. Every value goes through
  `html.escape(..., quote=True)`. The CSP is `default-src 'none'` plus
  `style-src 'sha256-...'`, the hash of the exact inline stylesheet, computed
  at render time. `safe_link` only makes links for https URLs on `osv.dev` and
  `pypi.org`.

## 11. `cli.py`

argparse with `scan`, `name` and `cache` subcommands. Custom `type=` functions
reject bad values (`--workers 0`, `--timeout -1`, `--ttl nan`) with exit 2.
`main()` maps `InputError` to exit 2 with one line on stderr, `KeyboardInterrupt`
to 130, a failed gate to 1 and incomplete lookups to 3.

## Interview questions

**1. Why check for typosquats when OSV already lists vulnerabilities?**
They catch different problems. OSV lists *known bugs in real packages*: it
answers "is urllib3 1.26.4 vulnerable?". A typosquat is usually a malicious
package with no advisory at all. PyPI's blog says that in 2022 the PyPI team
removed more than 12,000 projects that were spam, typosquatting, dependency
confusion or malware: such projects are mostly dealt with by removal, and
until someone reports one it is just an innocent-looking name. If you type `reqeusts`,
OSV has nothing to say, but the name is one swap away from the 8th most
downloaded package. The typosquat check is a heuristic, though: in my
measurement 172 of 9,992 real packages ranked 5,001-15,000 (1.7%) were flagged, so
lockguard explains every flag and lowers the severity for old, established
projects.

**2. How do you pick the "smallest fixing upgrade"?**
From every advisory affecting the package I collect the `fixed` versions, then
choose the smallest one above the current version that is not inside any
advisory's affected ranges. Checking all advisories together matters: fixing
one advisory with 1.26.5 is useless if another needs 1.26.17. Because I
choose among fixed versions, it stays on the current release branch when the
maintainers backported a fix.

**3. What happens when the network fails or OSV rate-limits you?**
The client retries timeouts, 429 and 5xx up to 3 times with exponential
backoff and respects `Retry-After` (capped at 30 s). If it still fails, those
lookups are marked "not checked", the report lists the error, and the exit
code is 3, so CI does not quietly pass a scan that did not happen. Successful
answers are cached for 24 h, and `--offline` can run from the cache.

**4. Why no dependencies, and what did that cost?**
A supply-chain tool with its own dependency tree adds the risk it is meant to
reduce, and it should install anywhere Python runs. The cost was writing a
PEP 440 subset and a CVSS calculator, and accepting a simpler marker check
(markers are validated but not evaluated). I tested both against known values
(PEP 440 ordering examples, NVD CVSS scores).

**5. What are the limits of this approach?**
It only knows what OSV and PyPI know, so unreported malware or a zero-day is
invisible to the vulnerability check (age and release-count checks help a
little). For ranges it does not resolve the full dependency tree, so you
should scan a lock file. Environment markers are not evaluated, so you may see
findings for packages that are only installed on other platforms. And advisory
data is sometimes wrong: in my Flask run one record's machine-readable range
did not match its own description, and lockguard repeats what the data says.

**6. Why SARIF, and what does GitHub need from it?**
SARIF is the standard format GitHub code scanning reads. GitHub needs a tool
name, rules, and results with a location (relative file path and line). It
uses each rule's `security-severity` number to label the alert and
`partialFingerprints` to recognise the same alert across runs. I validated the
output against the SARIF 2.1.0 JSON schema.
