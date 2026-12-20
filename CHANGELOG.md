# Changelog

## 0.1.0 - 2026-12-20

First release.

- Inputs: requirements.txt (with `-r`/`-c` includes, markers, extras, hashes,
  continuation lines, CRLF, BOM), `pip freeze` output, pyproject.toml (PEP 621
  and PEP 735), poetry.lock, uv.lock, and stdin.
- Checks: known vulnerabilities from OSV.dev with alias merging, CVSS v3
  scoring and smallest fixing upgrade; typosquat suspicion against the top
  5,000 PyPI packages; PyPI metadata (not on PyPI, version not on PyPI,
  yanked, brand-new, single release, no source link); pinning and hash hygiene.
- `--unpinned skip|floor|latest` for requirements that are ranges.
- Outputs: terminal table grouped by severity, JSON, SARIF 2.1.0, and a
  self-contained HTML report with a strict Content-Security-Policy.
- `--fail-on` gate, `--offline`, sqlite cache with TTL, exit codes 0/1/2/3/130.
