"""End-to-end scans with a fake network. Requirement files are synthetic test inputs."""

import datetime as dt

from conftest import JINJA2_PAGE, FakeClient, load, osv_batch_answer

from lockguard import osv, pypi
from lockguard.models import Severity
from lockguard.netclient import NetworkError
from lockguard.scanner import ScanOptions, scan

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.UTC)


def routes(extra=None):
    r = {
        "POST " + osv.OSV_BATCH_URL: osv_batch_answer(
            {("jinja2", "2.11.3"): ["GHSA-h5c8-rqwp-cp95", "GHSA-cpwx-vrp4-4pq7", "PYSEC-2026-1471"]}
        ),
        osv.OSV_VULN_URL + "GHSA-h5c8-rqwp-cp95": (200, load("osv_vuln_GHSA-h5c8-rqwp-cp95.json")),
        osv.OSV_VULN_URL + "GHSA-cpwx-vrp4-4pq7": (200, load("osv_vuln_GHSA-cpwx-vrp4-4pq7.json")),
        osv.OSV_VULN_URL + "PYSEC-2026-1471": (200, load("osv_vuln_PYSEC-2026-1471.json")),
        pypi.PYPI_URL + "requests/json": (200, load("pypi_requests_trimmed.json")),
        pypi.PYPI_URL + "jinja2/json": (200, JINJA2_PAGE),
    }
    r.update(extra or {})
    return r


def test_full_scan(write, mem_cache):
    p = write(
        "requirements.txt",
        "requests==2.32.0\njinja2==2.11.3\nreqeusts==1.0\n-e ./local\nflask>=2\n",
    )
    client = FakeClient(routes())
    report = scan([p], ScanOptions(), client=client, cache=mem_cache, now=NOW)
    by_rule = {}
    for f in report.findings:
        by_rule.setdefault(f.rule, []).append(f)
    # jinja2: GHSA-cpwx + PYSEC-2026-1471 are one bug, GHSA-h5c8 another -> 2 findings
    vulns = [f for f in report.findings if f.check == "vulnerability"]
    assert sorted(f.rule for f in vulns) == ["GHSA-cpwx-vrp4-4pq7", "GHSA-h5c8-rqwp-cp95"]
    assert all(f.package == "jinja2" and f.line == 2 for f in vulns)
    assert {f.fix for f in vulns} == {"Upgrade to 3.1.6 or later.", "Upgrade to 3.1.3 or later."}
    (up,) = report.upgrades
    assert (up["package"], up["version"], up["line"], up["advisories"], up["fix_version"]) == (
        "jinja2",
        "2.11.3",
        2,
        2,
        "3.1.6",
    )
    assert by_rule["yanked"][0].package == "requests"
    typo = by_rule["typosquat"][0]
    assert typo.package == "reqeusts" and typo.severity == Severity.HIGH  # not on PyPI -> high
    assert by_rule["not-on-pypi"][0].package == "reqeusts"
    assert by_rule["not-checked"][0].line == 4
    assert by_rule["loose-pin"][0].package == "flask"
    assert by_rule["no-hashes"]
    assert report.errors == []
    # sorted worst first
    sevs = [int(f.severity) for f in report.findings]
    assert sevs == sorted(sevs, reverse=True)
    assert report.fails(Severity.HIGH) and not report.fails(Severity.CRITICAL)


def test_unpinned_floor_and_latest(write, mem_cache):
    p = write("requirements.txt", "jinja2>=2.11\n")
    client = FakeClient(routes())
    floor = scan([p], ScanOptions(unpinned="floor"), client=client, cache=mem_cache, now=NOW)
    vulns = [f for f in floor.findings if f.check == "vulnerability"]
    assert vulns and all(f.version == "2.11.3" for f in vulns)
    assert "oldest allowed" in vulns[0].title
    assert vulns[0].fix.startswith("Raise the lower bound to >=")
    latest = scan([p], ScanOptions(unpinned="latest"), client=client, cache=mem_cache, now=NOW)
    assert not [f for f in latest.findings if f.check == "vulnerability"]  # 3.1.6 is clean
    skip = scan([p], ScanOptions(), client=client, cache=mem_cache, now=NOW)
    assert not [f for f in skip.findings if f.check == "vulnerability"]


def test_network_failure_is_reported_not_hidden(write, mem_cache):
    p = write("requirements.txt", "jinja2==2.11.3\n")
    client = FakeClient(
        routes({"POST " + osv.OSV_BATCH_URL: NetworkError("api.osv.dev: HTTP 429 after 4 tries")})
    )
    report = scan([p], ScanOptions(), client=client, cache=mem_cache, now=NOW)
    assert any("429" in e for e in report.errors)
    assert not [f for f in report.findings if f.check == "vulnerability"]


def test_offline_with_empty_cache(write, mem_cache):
    p = write("requirements.txt", "jinja2==2.11.3\n")
    report = scan([p], ScanOptions(offline=True), cache=mem_cache, now=NOW)
    assert report.stats["http_requests"] == 0
    assert any("offline" in e for e in report.errors)


def test_offline_after_online_run_gives_same_findings(write, mem_cache):
    p = write("requirements.txt", "jinja2==2.11.3\nrequests==2.32.0\n")
    online = scan([p], ScanOptions(), client=FakeClient(routes()), cache=mem_cache, now=NOW)
    offline = scan([p], ScanOptions(offline=True), cache=mem_cache, now=NOW)
    assert [f.rule for f in online.findings] == [f.rule for f in offline.findings]
    assert offline.errors == []


def test_checks_can_be_switched_off(write, mem_cache):
    p = write("requirements.txt", "reqeusts==1.0\n")
    client = FakeClient(routes())
    report = scan(
        [p], ScanOptions(osv=False, pypi=False, typosquat=False), client=client, cache=mem_cache, now=NOW
    )
    assert {f.check for f in report.findings} <= {"hygiene", "input"}


def test_stdin_input(mem_cache):
    report = scan(
        ["-"],
        ScanOptions(osv=False, pypi=False),
        client=FakeClient({}),
        cache=mem_cache,
        stdin_text="numpi==1.0\n",
        now=NOW,
    )
    assert report.inputs[0]["path"] == "<stdin>"
    assert report.findings[0].rule == "typosquat"


def test_report_dict_shape(write, mem_cache):
    p = write("requirements.txt", "requests==2.32.3\n")
    report = scan([p], ScanOptions(), client=FakeClient(routes()), cache=mem_cache, now=NOW)
    d = report.to_dict()
    assert d["tool"] == "lockguard" and d["summary"]["complete"] is True
    assert d["generated_at"] == "2026-12-20T00:00:00Z"
    assert set(d["summary"]["by_severity"]) == {"critical", "high", "medium", "low", "info"}


def test_unusable_cache_folder_falls_back_to_memory(write, tmp_path):
    p = write("requirements.txt", "requests==2.32.3\n")
    blocker = write("not-a-folder", "x")  # a file where the cache folder should be
    opts = ScanOptions(cache_dir=str(tmp_path / "not-a-folder" / "sub"), osv=False, pypi=False)
    report = scan([p], opts, client=FakeClient({}), now=NOW)
    assert report.stats["cache"].startswith("memory") and blocker
