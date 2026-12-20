"""Output formats, including hostile names and summaries (synthetic test inputs)."""

import json
import re
from html.parser import HTMLParser

from lockguard.models import Dependency, Finding, Severity
from lockguard.reports import html as html_report
from lockguard.reports import sarif, text
from lockguard.scanner import ScanReport

HOSTILE_NAME = '<script>alert("x")</script>'
HOSTILE_SUMMARY = "\x1b[2J\x1b[31mPWNED</td><img src=x onerror=alert(1)> \"quotes\" & 'apostrophes'"


def report(findings, errors=None):
    deps = [Dependency(name="x", file="requirements.txt", line=1)]
    return ScanReport(
        generated_at="2026-12-20T00:00:00Z",
        inputs=[
            {
                "path": "requirements.txt",
                "format": "requirements",
                "files": ["requirements.txt"],
                "dependencies": 1,
            }
        ],
        dependencies=deps,
        findings=findings,
        errors=errors or [],
        stats={"seconds": 0.1},
    )


def vuln(**kw):
    base = dict(
        check="vulnerability",
        rule="GHSA-h5c8-rqwp-cp95",
        severity=Severity.MEDIUM,
        package="jinja2",
        version="2.11.3",
        file="reqs/requirements dev.txt",
        line=47,
        title="jinja2 2.11.3: Jinja vulnerable to HTML attribute injection",
        detail="Jinja vulnerable to HTML attribute injection",
        fix="Upgrade to 3.1.3 or later.",
        ids=["GHSA-h5c8-rqwp-cp95", "CVE-2024-22195"],
        cvss=5.4,
        url="https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95",
    )
    base.update(kw)
    return Finding(**base)


def hostile():
    return Finding(
        check="typosquat",
        rule="typosquat",
        severity=Severity.HIGH,
        package=HOSTILE_NAME,
        version=None,
        file="requirements.txt",
        line=2,
        title=HOSTILE_SUMMARY,
        detail=HOSTILE_SUMMARY,
        fix=HOSTILE_SUMMARY,
        url="javascript:alert(1)",
    )


# --------------------------------------------------------------------------- SARIF


def test_sarif_structure():
    doc = sarif.build(report([vuln(), hostile()]))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "lockguard" and driver["version"]
    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == ["GHSA-h5c8-rqwp-cp95", "typosquat"]
    for r in driver["rules"]:
        assert r["shortDescription"]["text"] and r["fullDescription"]["text"]
        assert float(r["properties"]["security-severity"]) > 0
    assert driver["rules"][0]["properties"]["security-severity"] == "5.4"
    assert driver["rules"][0]["helpUri"].startswith("https://osv.dev/")
    assert "helpUri" not in driver["rules"][1]  # javascript: URL dropped
    res = run["results"][0]
    assert res["ruleId"] == "GHSA-h5c8-rqwp-cp95" and res["ruleIndex"] == 0
    assert res["level"] == "warning"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"] == {"uri": "reqs/requirements%20dev.txt", "uriBaseId": "%SRCROOT%"}
    assert loc["region"] == {"startLine": 47}
    assert "CVE-2024-22195" in res["message"]["text"]
    assert run["results"][1]["level"] == "error"
    assert len(res["partialFingerprints"]["lockguard/v1"]) == 64
    json.dumps(doc)  # serialisable


def test_sarif_fingerprint_ignores_line_moves():
    a = sarif.build(report([vuln(line=10)]))["runs"][0]["results"][0]["partialFingerprints"]
    b = sarif.build(report([vuln(line=99)]))["runs"][0]["results"][0]["partialFingerprints"]
    assert a == b


def test_sarif_uris_for_windows_and_stdin(tmp_path):
    assert sarif.artifact_uri("reqs\\dev.txt") == "reqs/dev.txt"
    assert sarif.artifact_uri("./requirements.txt") == "requirements.txt"
    assert sarif.artifact_uri("<stdin>") == "stdin"
    inside = tmp_path / "a" / "r.txt"
    assert sarif.artifact_uri(str(inside), base=str(tmp_path)) == "a/r.txt"


def test_sarif_errors_become_notifications():
    doc = sarif.build(report([], errors=["api.osv.dev: timed out after 4 tries"]))
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert "timed out" in inv["toolExecutionNotifications"][0]["message"]["text"]
    assert doc["runs"][0]["results"] == []


def test_sarif_line_is_never_zero():
    doc = sarif.build(report([vuln(line=0)]))
    assert doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


# --------------------------------------------------------------------------- HTML


class TagCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.attrs = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend(attrs)


def test_html_escapes_hostile_names_and_summaries():
    page = html_report.render(report([hostile(), vuln()]))
    p = TagCollector()
    p.feed(page)
    assert "script" not in p.tags and "img" not in p.tags
    assert not any(name.startswith("on") for name, _ in p.attrs)
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "javascript:" not in page  # unsafe link dropped, not rendered
    assert 'href="https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95"' in page


def test_html_has_strict_csp_matching_the_inline_style():
    page = html_report.render(report([vuln()]))
    m = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page)
    assert m
    policy = m.group(1)
    assert "default-src &#x27;none&#x27;" in policy and "script-src &#x27;none&#x27;" in policy
    import base64
    import hashlib

    style = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"sha256-{digest}" in policy
    assert "<script" not in page and "http://" not in page


def test_safe_link_allowlist():
    assert html_report.safe_link("https://pypi.org/project/x/", "x").startswith("<a ")
    for bad in ["http://pypi.org/x", "https://evil.com/x", "javascript:alert(1)", "https://user@pypi.org/"]:
        assert not html_report.safe_link(bad, "x").startswith("<a ")


def test_html_with_no_findings():
    assert "No findings." in html_report.render(report([]))


# --------------------------------------------------------------------------- text


def test_text_strips_terminal_escape_sequences():
    out = text.render(report([hostile()]))
    assert "\x1b" not in out
    assert "PWNED" in out


def test_text_groups_by_severity_and_lists_upgrades():
    r = report([vuln(), hostile(), vuln(severity=Severity.INFO, rule="loose-pin", check="hygiene")])
    r.upgrades = [
        {
            "package": "jinja2",
            "version": "2.11.3",
            "how": "pinned",
            "file": "r.txt",
            "line": 4,
            "advisories": 2,
            "fix_version": "3.1.6",
            "worst": "medium",
        }
    ]
    out = text.render(r)
    assert out.index("HIGH (1)") < out.index("MEDIUM (1)")
    assert "INFO" not in out and "below 'low' not shown" in out
    assert "jinja2 2.11.3: upgrade to 3.1.6 (2 advisories, worst medium)" in out
    colored = text.render(r, color=True, min_severity=Severity.INFO)
    assert "\033[" in colored and "INFO (1)" in colored
