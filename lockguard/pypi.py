"""PyPI metadata checks: yanked versions, brand-new packages, missing source links.

One request per package: ``GET https://pypi.org/pypi/<name>/json`` lists every
release with its upload times and yanked flag. lockguard caches a small summary
of that page, not the page itself. ``/pypi/<name>/<version>/json`` is used only
when the pinned version is missing from the project page, to tell "version
does not exist" apart from a page that was cut short.
"""

from __future__ import annotations

import datetime as dt
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .cache import Cache
from .models import Dependency, Finding, Severity
from .netclient import HttpClient, NetworkError
from .osv import Stats
from .pep440 import try_parse

PYPI_URL = "https://pypi.org/pypi/"
NEW_PACKAGE_DAYS = 30


def summarize_project(raw: dict) -> dict:
    """Reduce PyPI's project JSON to what the checks need."""
    info = raw.get("info") or {}
    releases = {}
    for ver, files in (raw.get("releases") or {}).items():
        if not files:
            continue  # a version number registered with no files uploaded
        times = [f.get("upload_time_iso_8601") or f.get("upload_time") or "" for f in files]
        times = [t for t in times if t]
        yanked = all(f.get("yanked") for f in files)
        reason = next((f.get("yanked_reason") for f in files if f.get("yanked_reason")), "") or ""
        releases[ver] = {"time": min(times) if times else "", "yanked": yanked, "reason": reason}
    urls = info.get("project_urls") or {}
    links = [u for u in urls.values() if isinstance(u, str) and u.strip()] if isinstance(urls, dict) else []
    if isinstance(info.get("home_page"), str) and info["home_page"].strip():
        links.append(info["home_page"].strip())
    return {
        "exists": True,
        "name": info.get("name", ""),
        "summary": (info.get("summary") or "")[:300],
        "releases": releases,
        "links": links[:10],
    }


def fetch_projects(
    names: list[str],
    client: HttpClient | None,
    cache: Cache,
    offline: bool,
    stats: Stats,
    workers: int = 8,
) -> dict[str, dict | None]:
    """Summary per normalised name. ``{"exists": False}`` for 404, None if not checked."""
    out: dict[str, dict | None] = {}
    todo = []
    for name in dict.fromkeys(names):
        hit = cache.get(f"pypi:{name}", allow_stale=offline)
        if hit is not None:
            out[name] = hit
            stats.cache_hits += 1
        elif offline or client is None:
            out[name] = None
            stats.offline_misses += 1
        else:
            todo.append(name)

    def one(name: str) -> tuple[str, dict | None, str | None]:
        url = PYPI_URL + urllib.parse.quote(name, safe="") + "/json"
        try:
            status, data = client.get_json(url)
        except NetworkError as exc:
            return name, None, str(exc)
        if status == 404:
            return name, {"exists": False}, None
        if not isinstance(data, dict):
            return name, None, f"unexpected PyPI answer for {name}"
        return name, summarize_project(data), None

    if todo:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for name, summary, err in pool.map(one, todo):
                if summary is None:
                    stats.network_errors.append(f"PyPI: {err}")
                    out[name] = None
                    continue
                out[name] = summary
                cache.set(f"pypi:{name}", summary)
    return out


def version_exists(
    name: str, version: str, client: HttpClient | None, cache: Cache, offline: bool
) -> bool | None:
    key = f"pypi:v:{name}@{version}"
    hit = cache.get(key, allow_stale=offline)
    if hit is not None:
        return bool(hit)
    if offline or client is None:
        return None
    url = PYPI_URL + urllib.parse.quote(name, safe="") + "/" + urllib.parse.quote(version, safe="") + "/json"
    try:
        status, _ = client.get_json(url)
    except NetworkError:
        return None
    exists = status != 404
    cache.set(key, exists)
    return exists


def parse_time(text: str) -> dt.datetime | None:
    if not text:
        return None
    try:
        t = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)


def check_dependency(
    dep: Dependency,
    meta: dict,
    now: dt.datetime,
    version_known: bool | None = None,
) -> list[Finding]:
    """PyPI-metadata findings for one dependency, given its project summary."""
    findings: list[Finding] = []

    def add(rule: str, sev: Severity, title: str, detail: str = "", fix: str = "") -> None:
        findings.append(
            Finding(
                check="pypi",
                rule=rule,
                severity=sev,
                package=dep.name,
                version=dep.version,
                file=dep.file,
                line=dep.line,
                title=title,
                detail=detail,
                fix=fix,
                url=f"https://pypi.org/project/{urllib.parse.quote(dep.normalized)}/",
            )
        )

    if not meta.get("exists"):
        if dep.source:
            detail = (
                f"It is installed from {dep.source}. If that index is ever skipped, or PyPI is also "
                "searched, a package with this name uploaded to PyPI by someone else could be installed instead (dependency confusion)."
            )
        else:
            detail = (
                "Either the name is misspelled, the package was removed, or it lives on a private "
                "index. If it is private, reserve the name on PyPI or pin the index, otherwise "
                "someone else may upload a package with this name (dependency confusion)."
            )
        add("not-on-pypi", Severity.HIGH, f"{dep.name} does not exist on PyPI", detail)
        return findings

    releases: dict = meta.get("releases", {})
    if dep.version:
        rel = releases.get(dep.version)
        if rel is None:
            # Versions can be written differently (1.0 vs 1.0.0); compare parsed.
            want = try_parse(dep.version)
            for k, v in releases.items():
                kv = try_parse(k)
                if want is not None and kv is not None and kv == want:
                    rel = v
                    break
        if rel is None and version_known is not True:
            add(
                "version-not-found",
                Severity.MEDIUM,
                f"{dep.name} {dep.version} is not a release on PyPI",
                "pip cannot install this version from PyPI. It may come from another index or be a typo.",
            )
        elif rel is not None and rel.get("yanked"):
            reason = rel.get("reason") or "no reason given"
            add(
                "yanked",
                Severity.MEDIUM,
                f"{dep.name} {dep.version} was yanked from PyPI",
                f"The maintainers withdrew this release. Reason: {reason}",
                "Pin a release that is not yanked.",
            )

    times = sorted(t for t in (parse_time(r.get("time", "")) for r in releases.values()) if t)
    if times:
        age = now - times[0]
        if age < dt.timedelta(days=NEW_PACKAGE_DAYS):
            add(
                "new-package",
                Severity.MEDIUM,
                f"{dep.name} first appeared on PyPI {max(age.days, 0)} days ago",
                "Most malicious packages are removed within days of upload, so very new "
                "packages deserve a manual look before you trust them.",
            )
    if len(releases) == 1:
        add(
            "single-release",
            Severity.LOW,
            f"{dep.name} has only one release on PyPI",
            "A package with a single upload has no track record yet.",
        )
    if not meta.get("links"):
        add(
            "no-source-url",
            Severity.LOW,
            f"{dep.name} lists no homepage or source code link",
            "Without a source link it is hard to check who maintains it or what the code does.",
        )
    return findings
