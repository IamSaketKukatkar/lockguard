from conftest import FakeClient, load, osv_batch_answer

from lockguard import osv
from lockguard.models import Severity
from lockguard.netclient import NetworkError


def summaries(*ids):
    return [osv.summarize_vuln(load(f"osv_vuln_{i}.json")) for i in ids]


def test_summarize_keeps_needed_fields():
    s = summaries("GHSA-h5c8-rqwp-cp95")[0]
    assert s["aliases"] == ["CVE-2024-22195", "PYSEC-2026-1473"]
    assert s["db_severity"] == "MODERATE"
    assert s["affected"][0]["name"] == "jinja2"
    assert s["affected"][0]["ranges"] == [[{"introduced": "0"}, {"fixed": "3.1.3"}]]


def test_is_affected_with_two_ranges():
    v = summaries("GHSA-v845-jxx5-vc9f")[0]  # urllib3: <1.26.17 and 2.0.0 - 2.0.5
    assert osv.is_affected("1.26.4", v, "urllib3")
    assert not osv.is_affected("1.26.17", v, "urllib3")
    assert osv.is_affected("2.0.3", v, "urllib3")
    assert not osv.is_affected("2.0.6", v, "urllib3")
    assert not osv.is_affected("1.26.4", v, "requests")  # other package


def test_last_affected_is_inclusive():
    v = {
        "affected": [
            {"name": "x", "ranges": [[{"introduced": "1.0"}, {"last_affected": "1.4"}]], "versions": []}
        ]
    }
    assert osv.is_affected("1.4", v, "x") and not osv.is_affected("1.4.1", v, "x")
    assert not osv.is_affected("0.9", v, "x")


def test_smallest_fix_stays_on_branch_when_possible():
    v = summaries("GHSA-v845-jxx5-vc9f")
    assert osv.smallest_fix("1.26.4", v, "urllib3") == "1.26.17"
    assert osv.smallest_fix("2.0.2", v, "urllib3") == "2.0.6"


def test_smallest_fix_across_several_advisories():
    vulns = summaries("GHSA-h5c8-rqwp-cp95", "GHSA-cpwx-vrp4-4pq7")
    assert osv.smallest_fix("2.11.3", vulns, "jinja2") == "3.1.6"


def test_alias_groups_merge_ghsa_and_pysec():
    vulns = summaries("GHSA-cpwx-vrp4-4pq7", "PYSEC-2026-1471", "GHSA-h5c8-rqwp-cp95")
    groups = osv.group_advisories(vulns)
    assert sorted(len(g) for g in groups) == [1, 2]
    merged = next(g for g in groups if len(g) == 2)
    d = osv.describe_group(merged)
    assert d["primary"] == "GHSA-cpwx-vrp4-4pq7"
    assert d["cves"] == ["CVE-2025-27516"]
    # CVSS v4 only, so the GitHub label (MODERATE) decides the severity.
    assert d["severity"] == Severity.MEDIUM and d["score"] is None


def test_cvss_v3_score_wins_over_label():
    # GitHub labels this HIGH, but its CVSS 3.1 vector scores 5.9: the number decides.
    d = osv.describe_group(summaries("GHSA-v845-jxx5-vc9f"))
    assert d["score"] == 5.9 and d["severity"] == Severity.MEDIUM


def test_query_versions_uses_batch_and_cache(mem_cache):
    batch = load("osv_querybatch.json")
    client = FakeClient({"POST " + osv.OSV_BATCH_URL: (200, batch)})
    stats = osv.Stats()
    pairs = [("jinja2", "2.11.3"), ("urllib3", "1.26.4"), ("requests", "2.32.3")]
    out = osv.query_versions(pairs, client, mem_cache, False, stats)
    assert "GHSA-h5c8-rqwp-cp95" in out[("jinja2", "2.11.3")]
    assert out[("requests", "2.32.3")] == sorted(v["id"] for v in batch["results"][2].get("vulns", []))
    # Second call is served from the cache: no new request.
    out2 = osv.query_versions(pairs, client, mem_cache, False, stats)
    assert out2 == out and len(client.calls) == 1 and stats.cache_hits == 3


def test_query_versions_follows_next_page_token(mem_cache):
    client = FakeClient(
        {
            "POST " + osv.OSV_BATCH_URL: (
                200,
                {"results": [{"vulns": [{"id": "A-1"}], "next_page_token": "t1"}]},
            ),
            "POST " + osv.OSV_QUERY_URL: (200, {"vulns": [{"id": "A-2"}]}),
        }
    )
    out = osv.query_versions([("x", "1.0")], client, mem_cache, False, osv.Stats())
    assert out[("x", "1.0")] == ["A-1", "A-2"]
    assert client.calls[1][1]["page_token"] == "t1"


def test_query_versions_network_failure_marks_unchecked(mem_cache):
    client = FakeClient({"POST " + osv.OSV_BATCH_URL: NetworkError("api.osv.dev: timed out after 4 tries")})
    stats = osv.Stats()
    out = osv.query_versions([("x", "1.0")], client, mem_cache, False, stats)
    assert out == {("x", "1.0"): None}
    assert "timed out" in stats.network_errors[0]


def test_mismatched_result_count_is_an_error(mem_cache):
    client = FakeClient({"POST " + osv.OSV_BATCH_URL: (200, {"results": []})})
    stats = osv.Stats()
    out = osv.query_versions([("x", "1.0")], client, mem_cache, False, stats)
    assert out[("x", "1.0")] is None and stats.network_errors


def test_offline_uses_stale_cache_only(mem_cache):
    mem_cache.ttl = -1  # everything is expired
    mem_cache.set("osv:q:x@1.0", ["A-1"])
    stats = osv.Stats()
    out = osv.query_versions([("x", "1.0"), ("y", "2.0")], None, mem_cache, True, stats)
    assert out == {("x", "1.0"): ["A-1"], ("y", "2.0"): None}
    assert stats.offline_misses == 1


def test_fetch_vulns_handles_missing_and_errors(mem_cache):
    client = FakeClient(
        {
            osv.OSV_VULN_URL + "GHSA-h5c8-rqwp-cp95": (200, load("osv_vuln_GHSA-h5c8-rqwp-cp95.json")),
            osv.OSV_VULN_URL + "BAD-1": NetworkError("boom"),
        }
    )
    stats = osv.Stats()
    out = osv.fetch_vulns(
        ["GHSA-h5c8-rqwp-cp95", "BAD-1", "GONE-1"], client, mem_cache, False, stats, workers=2
    )
    assert list(out) == ["GHSA-h5c8-rqwp-cp95"]
    assert len(stats.network_errors) == 2


def test_batch_helper_round_trip():
    respond = osv_batch_answer({("a", "1"): ["X-1"]})
    status, body = respond({"queries": [{"package": {"name": "a"}, "version": "1"}]})
    assert status == 200 and body["results"][0]["vulns"][0]["id"] == "X-1"
