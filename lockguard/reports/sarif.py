"""SARIF 2.1.0 output for GitHub code scanning and other SARIF viewers.

GitHub reads: ``runs[].tool.driver.rules`` (one per kind of problem, with a
``security-severity`` number that sets the alert's severity), and
``runs[].results`` (one per finding, pointing at a file and line). Paths are
written relative to the repository root with forward slashes, so the alert
lands on the right line in a pull request.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
from pathlib import Path

from .. import __version__
from ..models import Finding, Severity
from ..scanner import ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/IamSaketKukatkar/lockguard"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# Middle of each GitHub band: >=9 critical, 7-8.9 high, 4-6.9 medium, 0.1-3.9 low.
_DEFAULT_SCORE = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 2.0,
}

_RULE_TEXT = {
    "typosquat": ("Possible typosquat", "The name is very close to a popular package but is not it."),
    "not-on-pypi": (
        "Package not on PyPI",
        "The package does not exist on PyPI: possible dependency confusion.",
    ),
    "version-not-found": ("Version not on PyPI", "The pinned version is not a PyPI release."),
    "yanked": ("Yanked release", "The pinned release was withdrawn by its maintainers."),
    "new-package": ("Brand-new package", "The package first appeared on PyPI less than 30 days ago."),
    "single-release": ("Single release", "The package has only one release on PyPI."),
    "no-source-url": ("No source link", "The package lists no homepage or source code link."),
    "unpinned": ("Unpinned requirement", "The requirement has no version constraint."),
    "loose-pin": ("Loosely pinned requirement", "The requirement is a range, not an exact version."),
    "no-hashes": ("No hashes", "Requirements have no --hash values."),
    "partial-hashes": ("Some hashes missing", "Some requirements have --hash values and some do not."),
    "extra-index-url": ("Extra index URL", "--extra-index-url mixes package indexes."),
    "trusted-host": ("Trusted host", "--trusted-host turns off certificate checks."),
    "not-checked": ("Not checked", "URL, path or editable requirement that lockguard cannot check."),
}


def artifact_uri(path: str, base: str | None = None) -> str:
    """Relative, forward-slash, percent-encoded URI for a file path."""
    if path in ("<stdin>", "-"):
        return "stdin"
    base = base or os.getcwd()
    p = path.replace("\\", "/")
    if os.path.isabs(path) or (len(p) > 2 and p[1] == ":"):
        try:
            rel = os.path.relpath(path, base)
        except ValueError:
            return Path(path).as_uri()
        if rel.startswith(".."):
            return Path(path).resolve().as_uri()
        p = rel.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return urllib.parse.quote(p, safe="/")


def _rule_for(f: Finding) -> dict:
    if f.check == "vulnerability":
        name, desc = f.rule, (f.detail or f.title)
        tags = ["security", "vulnerability", "dependency"]
    else:
        name, desc = _RULE_TEXT.get(f.rule, (f.rule.replace("-", " ").capitalize(), f.title))
        tags = ["security", "supply-chain", f.check]
    rule: dict = {
        "id": f.rule,
        "name": "".join(w.capitalize() for w in name.replace("-", " ").split()) or f.rule,
        "shortDescription": {"text": (f.title if f.check == "vulnerability" else name)[:1000]},
        "fullDescription": {"text": desc[:2000]},
        "defaultConfiguration": {"level": _LEVEL[f.severity]},
        "help": {"text": (f.fix or desc)[:2000]},
        "properties": {"tags": tags, "precision": "high" if f.check == "vulnerability" else "medium"},
    }
    if f.url.startswith("https://"):
        rule["helpUri"] = f.url
    score = f.cvss if f.cvss is not None else _DEFAULT_SCORE.get(f.severity)
    if score is not None:
        rule["properties"]["security-severity"] = f"{score:.1f}"
    return rule


def _message(f: Finding) -> str:
    parts = [f.title]
    if f.detail and f.detail != f.title:
        parts.append(f.detail)
    if f.ids:
        parts.append("IDs: " + ", ".join(f.ids))
    if f.fix:
        parts.append("Fix: " + f.fix)
    return " ".join(p.strip() for p in parts if p.strip())


def _fingerprint(f: Finding) -> str:
    # No line number: the alert should survive lines moving around the file.
    key = "|".join([f.rule, f.package.lower(), f.version or "", f.file.replace("\\", "/")])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def build(report: ScanReport, base: str | None = None) -> dict:
    rules: list[dict] = []
    index: dict[str, int] = {}
    results = []
    for f in report.findings:
        if f.rule not in index:
            index[f.rule] = len(rules)
            rules.append(_rule_for(f))
        results.append(
            {
                "ruleId": f.rule,
                "ruleIndex": index[f.rule],
                "level": _LEVEL[f.severity],
                "message": {"text": _message(f)[:4000]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri(f.file, base), "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
                "partialFingerprints": {"lockguard/v1": _fingerprint(f)},
                "properties": {"severity": f.severity.label, "package": f.package, "check": f.check},
            }
        )
    for r in results:
        uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        if uri.startswith("file:"):
            del r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lockguard",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": "lockguard/"},
                "invocations": [
                    {
                        "executionSuccessful": not report.errors,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": e}} for e in report.errors
                        ],
                    }
                ],
                "results": results,
            }
        ],
    }


def render(report: ScanReport, base: str | None = None) -> str:
    return json.dumps(build(report, base), indent=2, ensure_ascii=False) + "\n"
