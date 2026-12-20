"""Run every check over a set of input files and collect the findings."""

from __future__ import annotations

import datetime as dt
import sqlite3
import time
import urllib.parse
from dataclasses import asdict, dataclass, field

from . import __version__, hygiene, osv, pypi, typosquat
from .cache import Cache
from .models import Dependency, Finding, ParseResult, Severity
from .netclient import HttpClient
from .parsers import display_path, parse_file
from .pep440 import InvalidSpecifier, InvalidVersion, SpecifierSet, newest_allowed, oldest_allowed

UNPINNED_MODES = ("skip", "floor", "latest")


@dataclass
class ScanOptions:
    fmt: str = "auto"
    offline: bool = False
    use_cache: bool = True
    cache_dir: str | None = None
    ttl_hours: float = 24.0
    unpinned: str = "skip"
    osv: bool = True
    pypi: bool = True
    typosquat: bool = True
    timeout: float = 15.0
    retries: int = 3
    workers: int = 8


@dataclass
class ScanReport:
    generated_at: str
    inputs: list[dict]
    dependencies: list[Dependency]
    findings: list[Finding]
    errors: list[str] = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    options: dict = field(default_factory=dict)
    upgrades: list[dict] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def fails(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "tool": "lockguard",
            "version": __version__,
            "generated_at": self.generated_at,
            "inputs": self.inputs,
            "summary": {
                "dependencies": len(self.dependencies),
                "findings": len(self.findings),
                "by_severity": self.counts(),
                "complete": not self.errors,
            },
            "upgrades": self.upgrades,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "stats": self.stats,
            "options": self.options,
            "dependencies": [d.to_dict() for d in self.dependencies],
        }


def _vuln_url(vid: str) -> str:
    return "https://osv.dev/vulnerability/" + urllib.parse.quote(vid, safe="-")


def scan(
    paths: list[str],
    options: ScanOptions | None = None,
    client: HttpClient | None = None,
    cache: Cache | None = None,
    stdin_text: str | None = None,
    now: dt.datetime | None = None,
) -> ScanReport:
    opts = options or ScanOptions()
    started = time.perf_counter()
    now = now or dt.datetime.now(dt.UTC)
    if cache is not None:
        return _scan(paths, opts, client, cache, "disk" if cache.path else "memory", stdin_text, now, started)
    cache = Cache(None, opts.ttl_hours * 3600)
    cache_note = "memory"
    if opts.use_cache:
        try:
            cache = Cache.open_default(opts.ttl_hours * 3600, opts.cache_dir)
            cache_note = "disk"
        except (OSError, sqlite3.Error) as exc:
            cache_note = f"memory (could not open the cache folder: {exc})"
    try:
        return _scan(paths, opts, client, cache, cache_note, stdin_text, now, started)
    finally:
        cache.close()


def _scan(
    paths: list[str],
    opts: ScanOptions,
    client: HttpClient | None,
    cache: Cache,
    cache_note: str,
    stdin_text: str | None,
    now: dt.datetime,
    started: float,
) -> ScanReport:
    if client is None and not opts.offline:
        client = HttpClient(timeout=opts.timeout, retries=opts.retries)
    stats = osv.Stats()

    # 1. parse
    results: list[ParseResult] = []
    for p in paths:
        results.append(parse_file(p, opts.fmt, text=stdin_text if p == "-" else None))
    deps: list[Dependency] = [d for r in results for d in r.dependencies]
    findings: list[Finding] = [f for r in results for f in r.findings]
    for d in deps:
        d.file = display_path(d.file)
    for f in findings:
        f.file = display_path(f.file)

    # 2. hygiene and "not checked"
    for r in results:
        for f in hygiene.check_hashes(r):
            f.file = display_path(f.file)
            findings.append(f)
    for d in deps:
        h = hygiene.check_pinning(d)
        if h:
            findings.append(h)
        if d.kind in ("url", "editable"):
            findings.append(
                Finding(
                    check="input",
                    rule="not-checked",
                    severity=Severity.INFO,
                    package=d.name or d.source[:80],
                    version=None,
                    file=d.file,
                    line=d.line,
                    title=f"{'Editable' if d.kind == 'editable' else 'URL / path'} requirement not checked",
                    detail=f"lockguard only checks packages that come from PyPI. Source: {d.source[:200]}",
                )
            )

    checkable = [d for d in deps if d.checkable]
    names = list(dict.fromkeys(d.normalized for d in checkable))

    # 3. PyPI metadata (also needed to pick a version for unpinned requirements)
    meta: dict[str, dict | None] = {}
    need_meta = opts.pypi or opts.typosquat or (opts.osv and opts.unpinned != "skip")
    if names and need_meta:
        meta = pypi.fetch_projects(names, client, cache, opts.offline, stats, opts.workers)

    # 4. choose which version to check for each dependency
    check_version: dict[int, tuple[str, str]] = {}  # id(dep) -> (version, how)
    for d in checkable:
        if d.version:
            check_version[id(d)] = (d.version, "pinned")
            continue
        m = meta.get(d.normalized)
        if opts.unpinned == "skip" or not m or not m.get("exists"):
            continue
        try:
            spec = SpecifierSet.parse(d.specifier)
        except (InvalidSpecifier, InvalidVersion):
            continue
        versions = [v for v, r in m.get("releases", {}).items() if not r.get("yanked")]
        pick = oldest_allowed(spec, versions) if opts.unpinned == "floor" else newest_allowed(spec, versions)
        if pick:
            check_version[id(d)] = (pick, opts.unpinned)

    # 5. vulnerabilities
    upgrades: list[dict] = []
    if opts.osv and check_version:
        pairs = []
        for d in checkable:
            if id(d) in check_version:
                pairs.append((d.normalized, check_version[id(d)][0]))
        answers = osv.query_versions(pairs, client, cache, opts.offline, stats)
        all_ids = sorted({i for ids in answers.values() if ids for i in ids})
        details = osv.fetch_vulns(all_ids, client, cache, opts.offline, stats, opts.workers)
        for d in checkable:
            if id(d) not in check_version:
                continue
            version, how = check_version[id(d)]
            ids = answers.get((d.normalized, version))
            if not ids:
                continue
            vf, upgrade = _vuln_findings(d, version, how, ids, details)
            findings.extend(vf)
            if upgrade:
                upgrades.append(upgrade)

    # 6. PyPI metadata findings
    if opts.pypi:
        for d in checkable:
            m = meta.get(d.normalized)
            if not m:
                continue
            known = None
            if m.get("exists") and d.version and d.version not in m.get("releases", {}):
                known = pypi.version_exists(d.normalized, d.version, client, cache, opts.offline)
            findings.extend(pypi.check_dependency(d, m, now, known))

    # 7. typosquats
    if opts.typosquat:
        index = typosquat.default_index()
        seen: set[tuple[str, str, int]] = set()
        for d in checkable:
            sus = typosquat.check_name(d.normalized, index)
            if not sus or (d.normalized, d.file, d.line) in seen:
                continue
            seen.add((d.normalized, d.file, d.line))
            findings.append(_typo_finding(d, sus, meta.get(d.normalized), now))

    errors = list(dict.fromkeys(stats.network_errors))
    if stats.offline_misses:
        errors.append(
            f"offline: {stats.offline_misses} lookups were not in the cache, so those checks did not run"
        )

    findings.sort(key=lambda f: (-int(f.severity), f.file, f.line, f.package.lower(), f.rule))
    elapsed = time.perf_counter() - started
    return ScanReport(
        generated_at=now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        inputs=[
            {
                "path": display_path(r.path),
                "format": r.format,
                "files": [display_path(f) for f in r.files],
                "dependencies": len(r.dependencies),
            }
            for r in results
        ],
        dependencies=deps,
        findings=findings,
        errors=errors,
        stats={
            "dependencies": len(deps),
            "unique_packages": len(names),
            "versions_checked_for_vulnerabilities": len(check_version),
            "packages_with_vulnerabilities": len(upgrades),
            "advisories": sum(u["advisories"] for u in upgrades),
            "http_requests": client.requests_made if client else 0,
            "cache_hits": stats.cache_hits,
            "seconds": round(elapsed, 3),
            "cache": cache_note,
        },
        options={k: v for k, v in asdict(opts).items() if k not in ("cache_dir",)},
        upgrades=upgrades,
    )


def _vuln_findings(
    d: Dependency, version: str, how: str, ids: list[str], details: dict[str, dict]
) -> tuple[list[Finding], dict | None]:
    known = [details[i] for i in ids if i in details and not details[i].get("withdrawn")]
    missing = [i for i in ids if i not in details]
    out: list[Finding] = []
    overall_fix = osv.smallest_fix(version, known, d.normalized) if known else None
    if how == "pinned":
        prefix = f"{d.name} {version}"
    elif how == "floor":
        prefix = f"{d.name}{d.specifier} allows {version}, the oldest allowed release, which"
    else:
        prefix = f"{d.name}{d.specifier} resolves to {version} today, which"
    groups = osv.group_advisories(known)
    for group in groups:
        g = osv.describe_group(group)
        fix = osv.smallest_fix(version, group, d.normalized)
        if fix:
            if how == "pinned":
                fix_text = f"Upgrade to {fix} or later."
            else:
                fix_text = f"Raise the lower bound to >={fix}."
        else:
            fix_text = "No fixed release is listed for this advisory."
        detail = g["summary"]
        if overall_fix and len(groups) > 1:
            detail += f" ({d.name} {overall_fix} fixes all {len(groups)} advisories found for {version}.)"
        if not g["severity_known"]:
            detail += " Severity is not published; shown as medium."
        out.append(
            Finding(
                check="vulnerability",
                rule=g["primary"],
                severity=g["severity"],
                package=d.name,
                version=version,
                file=d.file,
                line=d.line,
                title=(
                    f"{prefix}: {g['summary'] or g['primary']}"
                    if how == "pinned"
                    else f"{prefix} has a known vulnerability: {g['summary'] or g['primary']}"
                ),
                detail=detail.strip(),
                fix=fix_text,
                ids=g["ids"],
                cvss=g["score"],
                url=_vuln_url(g["primary"]),
                summary=g["summary"],
            )
        )
    for vid in missing:
        out.append(
            Finding(
                check="vulnerability",
                rule=vid,
                severity=Severity.MEDIUM,
                package=d.name,
                version=version,
                file=d.file,
                line=d.line,
                title=f"{prefix}: advisory {vid} (details could not be downloaded)",
                detail="OSV lists this advisory for this version, but its details were unavailable.",
                ids=[vid],
                url=_vuln_url(vid),
            )
        )
    upgrade = {
        "package": d.name,
        "version": version,
        "how": how,
        "file": d.file,
        "line": d.line,
        "advisories": len(groups) + len(missing),
        "fix_version": overall_fix,
        "worst": max((f.severity for f in out), default=Severity.INFO).label,
    }
    return out, upgrade


def _typo_finding(d: Dependency, sus: typosquat.Suspicion, meta: dict | None, now: dt.datetime) -> Finding:
    sev = Severity.MEDIUM
    note = ""
    if meta and meta.get("exists"):
        releases = meta.get("releases", {})
        times = sorted(t for t in (pypi.parse_time(r.get("time", "")) for r in releases.values()) if t)
        if times:
            age_days = (now - times[0]).days
            if age_days < 90 or len(releases) <= 2:
                sev = Severity.HIGH
                note = (
                    f" It is also young ({age_days} days, {len(releases)} releases), which raises the risk."
                )
            elif age_days > 730 and len(releases) >= 10:
                sev = Severity.LOW
                note = (
                    f" It has existed for {age_days // 365} years with {len(releases)} releases, so it is "
                    "probably a real, separate project: just confirm it is the one you meant."
                )
    elif meta is not None and not meta.get("exists"):
        note = " The name is not on PyPI, so someone may be able to register it."
        sev = Severity.HIGH
    return Finding(
        check="typosquat",
        rule="typosquat",
        severity=sev,
        package=d.name,
        version=d.version,
        file=d.file,
        line=d.line,
        title=f"{d.name} looks like a misspelling of {sus.target}",
        detail=sus.explain() + note,
        fix=f"If you meant {sus.target}, change the name. Otherwise, check this package before trusting it.",
        url=f"https://pypi.org/project/{urllib.parse.quote(sus.target)}/",
    )
