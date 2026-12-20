import datetime as dt

from conftest import FakeClient, load

from lockguard import pypi
from lockguard.models import Dependency
from lockguard.osv import Stats

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.UTC)


def dep(name="requests", version="2.32.0", **kw):
    return Dependency(
        name=name,
        file="requirements.txt",
        line=3,
        specifier=f"=={version}" if version else "",
        version=version,
        **kw,
    )


def requests_meta():
    return pypi.summarize_project(load("pypi_requests_trimmed.json"))


def rules(findings):
    return sorted(f.rule for f in findings)


def test_summary_from_real_page():
    m = requests_meta()
    assert set(m["releases"]) == {"2.25.1", "2.31.0", "2.32.0", "2.32.3"}  # 0.0.1 has no files
    assert m["releases"]["2.32.0"]["yanked"] is True
    assert "CVE-2024-35195" in m["releases"]["2.32.0"]["reason"]
    assert m["links"]


def test_yanked_pinned_version_is_reported_with_reason():
    findings = pypi.check_dependency(dep(), requests_meta(), NOW)
    assert rules(findings) == ["yanked"]
    assert "CVE-2024-35195" in findings[0].detail


def test_version_spelling_is_normalised():
    assert pypi.check_dependency(dep(version="2.31"), requests_meta(), NOW) == []
    assert rules(pypi.check_dependency(dep(version="2.31.0.0"), requests_meta(), NOW)) == []


def test_healthy_pin_has_no_findings():
    assert pypi.check_dependency(dep(version="2.32.3"), requests_meta(), NOW) == []


def test_unknown_version():
    findings = pypi.check_dependency(dep(version="9.9.9"), requests_meta(), NOW)
    assert rules(findings) == ["version-not-found"]
    # ...unless the per-version endpoint said it exists
    assert pypi.check_dependency(dep(version="9.9.9"), requests_meta(), NOW, version_known=True) == []


def test_not_on_pypi_mentions_dependency_confusion():
    f = pypi.check_dependency(dep(name="acme-internal"), {"exists": False}, NOW)
    assert rules(f) == ["not-on-pypi"] and "dependency confusion" in f[0].detail


def test_brand_new_single_release_without_links():
    # Synthetic metadata: one upload 4.6 days before NOW, no links.
    meta = {
        "exists": True,
        "releases": {"0.0.1": {"time": "2026-12-15T10:00:00Z", "yanked": False}},
        "links": [],
    }
    findings = pypi.check_dependency(dep(name="shiny", version="0.0.1"), meta, NOW)
    assert rules(findings) == ["new-package", "no-source-url", "single-release"]
    assert "4 days ago" in next(f.title for f in findings if f.rule == "new-package")


def test_fetch_projects_404_and_cache(mem_cache):
    client = FakeClient({pypi.PYPI_URL + "requests/json": (200, load("pypi_requests_trimmed.json"))})
    stats = Stats()
    out = pypi.fetch_projects(["requests", "nope-zz"], client, mem_cache, False, stats, workers=2)
    assert out["requests"]["exists"] and out["nope-zz"] == {"exists": False}
    pypi.fetch_projects(["requests", "nope-zz"], client, mem_cache, False, stats)
    assert len(client.calls) == 2 and stats.cache_hits == 2


def test_fetch_projects_network_error_is_not_cached(mem_cache):
    from lockguard.netclient import NetworkError

    client = FakeClient({pypi.PYPI_URL + "x/json": NetworkError("pypi.org: HTTP 503 after 4 tries")})
    stats = Stats()
    assert pypi.fetch_projects(["x"], client, mem_cache, False, stats) == {"x": None}
    assert mem_cache.get("pypi:x") is None and "503" in stats.network_errors[0]


def test_version_exists_endpoint(mem_cache):
    client = FakeClient({pypi.PYPI_URL + "requests/2.32.0/json": (200, load("pypi_requests_2.32.0.json"))})
    assert pypi.version_exists("requests", "2.32.0", client, mem_cache, False) is True
    assert pypi.version_exists("requests", "0.0.0", client, mem_cache, False) is False
    assert pypi.version_exists("requests", "1.0", None, mem_cache, True) is None
