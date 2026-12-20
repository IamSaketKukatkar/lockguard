# Test fixtures

Real API responses captured on 2026-12-20 with `curl -A "lockguard/0.1.0"`,
then trimmed so the files stay small. Trimming only removed data (maintainer names and e-mail addresses, long
`versions` lists, most PyPI releases and files, long descriptions); nothing
was edited or invented.

| File | Source |
|---|---|
| `osv_querybatch.json` | `POST https://api.osv.dev/v1/querybatch` for jinja2 2.11.3, urllib3 1.26.4, requests 2.32.3 |
| `osv_vuln_<id>.json` | `GET https://api.osv.dev/v1/vulns/<id>` (`affected[].versions` cut to 6 entries) |
| `pypi_requests_trimmed.json` | `GET https://pypi.org/pypi/requests/json` (5 releases kept, 2 files each) |
| `pypi_requests_2.32.0.json` | `GET https://pypi.org/pypi/requests/2.32.0/json` (a real yanked release) |
| `pypi_404.json` | body of the 404 answer for a name that does not exist |

Inputs written inline in the tests (requirements files, hostile names, the
"brand-new package" release dates) are synthetic test inputs and are labelled
as such where they are defined.
