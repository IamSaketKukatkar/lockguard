"""Known-vulnerability lookups against the OSV.dev database.

Two API calls are used:
1. ``POST /v1/querybatch`` with up to 1,000 (name, version) pairs. It answers
   with only the advisory ids that affect each pair.
2. ``GET /v1/vulns/<id>`` for each new id, to get the summary, aliases (CVE
   numbers), CVSS vector and the version ranges that are affected and fixed.

The same problem is often published twice (a GitHub ``GHSA-`` advisory and a
PyPA ``PYSEC-`` advisory that list each other as aliases), so advisories that
share an alias are merged into one finding.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .cache import Cache
from .cvss import base_score_v3, severity_from_score
from .models import Severity, normalize_name
from .netclient import HttpClient, NetworkError
from .pep440 import Version, try_parse

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
BATCH_SIZE = 1000  # OSV's documented limit per querybatch call
MAX_PAGES = 20

_DB_SEVERITY = {
    "LOW": Severity.LOW,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


@dataclass
class Stats:
    network_errors: list[str] = field(default_factory=list)
    offline_misses: int = 0
    cache_hits: int = 0


# --------------------------------------------------------------------------- fetching


def query_versions(
    pairs: list[tuple[str, str]],
    client: HttpClient | None,
    cache: Cache,
    offline: bool,
    stats: Stats,
) -> dict[tuple[str, str], list[str] | None]:
    """Advisory ids for each (normalised name, version). ``None`` means not checked."""
    out: dict[tuple[str, str], list[str] | None] = {}
    todo: list[tuple[str, str]] = []
    for pair in dict.fromkeys(pairs):
        hit = cache.get(f"osv:q:{pair[0]}@{pair[1]}", allow_stale=offline)
        if hit is not None:
            out[pair] = hit
            stats.cache_hits += 1
        elif offline or client is None:
            out[pair] = None
            stats.offline_misses += 1
        else:
            todo.append(pair)
    for start in range(0, len(todo), BATCH_SIZE):
        chunk = todo[start : start + BATCH_SIZE]
        body = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in chunk]}
        try:
            _, data = client.post_json(OSV_BATCH_URL, body)
            results = data.get("results", []) if isinstance(data, dict) else []
            if len(results) != len(chunk):
                raise NetworkError("OSV returned a different number of results than queries")
        except NetworkError as exc:
            stats.network_errors.append(f"OSV: {exc}")
            for pair in chunk:
                out[pair] = None
            continue
        for pair, res in zip(chunk, results, strict=True):
            ids = [v["id"] for v in (res or {}).get("vulns", []) if isinstance(v, dict) and "id" in v]
            token = (res or {}).get("next_page_token")
            try:
                ids += _more_pages(client, pair, token)
            except NetworkError as exc:
                stats.network_errors.append(f"OSV: {exc}")
                out[pair] = None
                continue
            ids = sorted(set(ids))
            out[pair] = ids
            cache.set(f"osv:q:{pair[0]}@{pair[1]}", ids)
    return out


def _more_pages(client: HttpClient, pair: tuple[str, str], token: str | None) -> list[str]:
    ids: list[str] = []
    pages = 0
    while token and pages < MAX_PAGES:
        pages += 1
        body = {
            "package": {"name": pair[0], "ecosystem": "PyPI"},
            "version": pair[1],
            "page_token": token,
        }
        _, data = client.post_json(OSV_QUERY_URL, body)
        data = data if isinstance(data, dict) else {}
        ids += [v["id"] for v in data.get("vulns", []) if isinstance(v, dict) and "id" in v]
        token = data.get("next_page_token")
    return ids


def summarize_vuln(raw: dict) -> dict:
    """Keep only the advisory fields lockguard uses (this is what gets cached)."""
    affected = []
    for a in raw.get("affected", []) or []:
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") != "PyPI":
            continue
        ranges = [
            r.get("events", []) for r in a.get("ranges", []) or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")
        ]
        affected.append(
            {
                "name": normalize_name(str(pkg.get("name", ""))),
                "ranges": ranges,
                "versions": a.get("versions", []),
            }
        )
    vectors = [s.get("score", "") for s in raw.get("severity", []) or [] if isinstance(s, dict)]
    db = raw.get("database_specific") or {}
    return {
        "id": raw.get("id", ""),
        "aliases": raw.get("aliases", []) or [],
        "summary": (raw.get("summary") or raw.get("details") or "").strip().split("\n")[0][:300],
        "vectors": vectors,
        "db_severity": str(db.get("severity", "")).upper() if isinstance(db, dict) else "",
        "published": raw.get("published", ""),
        "withdrawn": raw.get("withdrawn", ""),
        "affected": affected,
    }


def fetch_vulns(
    ids: list[str],
    client: HttpClient | None,
    cache: Cache,
    offline: bool,
    stats: Stats,
    workers: int = 8,
) -> dict[str, dict]:
    out: dict[str, dict] = {}
    todo = []
    for vid in dict.fromkeys(ids):
        hit = cache.get(f"osv:v:{vid}", allow_stale=offline)
        if hit is not None:
            out[vid] = hit
            stats.cache_hits += 1
        elif offline or client is None:
            stats.offline_misses += 1
        else:
            todo.append(vid)

    def one(vid: str) -> tuple[str, dict | None, str | None]:
        try:
            status, data = client.get_json(OSV_VULN_URL + vid)
        except NetworkError as exc:
            return vid, None, str(exc)
        if status == 404 or not isinstance(data, dict):
            return vid, None, f"advisory {vid} not found"
        return vid, summarize_vuln(data), None

    if todo:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for vid, summary, err in pool.map(one, todo):
                if summary is None:
                    stats.network_errors.append(f"OSV: {err}")
                    continue
                out[vid] = summary
                cache.set(f"osv:v:{vid}", summary)
    return out


# --------------------------------------------------------------------------- analysis


def _intervals(events: list[dict]) -> list[tuple[Version, Version | None, bool]]:
    """Turn OSV range events into (start, end, end_inclusive) intervals."""
    parsed = []
    for ev in events:
        for kind in ("introduced", "fixed", "last_affected"):
            if kind in ev:
                text = str(ev[kind])
                v = Version.parse("0") if (kind == "introduced" and text == "0") else try_parse(text)
                if v is not None:
                    parsed.append((v, kind))
    order = {"introduced": 0, "last_affected": 1, "fixed": 2}
    parsed.sort(key=lambda p: (p[0], order[p[1]]))
    out = []
    start: Version | None = None
    for v, kind in parsed:
        if kind == "introduced":
            if start is None:
                start = v
        elif start is not None:
            out.append((start, v, kind == "last_affected"))
            start = None
    if start is not None:
        out.append((start, None, False))
    return out


def is_affected(version: str, vuln: dict, name: str) -> bool:
    """Does ``vuln`` affect ``name`` at ``version``?"""
    v = try_parse(version)
    for a in vuln.get("affected", []):
        if a.get("name") != name:
            continue
        if version in a.get("versions", []):
            return True
        if v is None:
            continue
        for events in a.get("ranges", []):
            for start, end, inclusive in _intervals(events):
                if v < start:
                    continue
                if end is None or v < end or (inclusive and v == end):
                    return True
    return False


def fixed_versions(vuln: dict, name: str) -> list[str]:
    out = []
    for a in vuln.get("affected", []):
        if a.get("name") != name:
            continue
        for events in a.get("ranges", []):
            out += [str(e["fixed"]) for e in events if "fixed" in e]
    return out


def smallest_fix(version: str, vulns: list[dict], name: str) -> str | None:
    """Smallest published fixed version above ``version`` not affected by any of ``vulns``."""
    current = try_parse(version)
    candidates = set()
    for vuln in vulns:
        candidates.update(fixed_versions(vuln, name))
    best: Version | None = None
    for text in candidates:
        cand = try_parse(text)
        if cand is None or (current is not None and cand <= current):
            continue
        if any(is_affected(text, vuln, name) for vuln in vulns):
            continue
        if best is None or cand < best:
            best = cand
    return best.text if best else None


def vuln_severity(vuln: dict) -> tuple[Severity | None, float | None]:
    best_score = None
    for vector in vuln.get("vectors", []):
        score = base_score_v3(vector)
        if score is not None and (best_score is None or score > best_score):
            best_score = score
    if best_score is not None:
        return Severity.from_label(severity_from_score(best_score)), best_score
    sev = _DB_SEVERITY.get(vuln.get("db_severity", ""))
    return sev, None


def group_advisories(vulns: list[dict]) -> list[list[dict]]:
    """Merge advisories that name each other (GHSA/PYSEC/CVE for one bug)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for v in vulns:
        for alias in v.get("aliases", []):
            union(v["id"], alias)
    groups: dict[str, list[dict]] = {}
    for v in vulns:
        groups.setdefault(find(v["id"]), []).append(v)
    return list(groups.values())


def _primary_id(group: list[dict]) -> str:
    ids = sorted(v["id"] for v in group)
    for prefix in ("GHSA-", "PYSEC-"):
        for i in ids:
            if i.startswith(prefix):
                return i
    return ids[0]


def describe_group(group: list[dict]) -> dict:
    """Combined view of one merged advisory group."""
    ids: set[str] = set()
    for v in group:
        ids.add(v["id"])
        ids.update(v.get("aliases", []))
    sev: Severity | None = None
    score: float | None = None
    for v in group:
        s, sc = vuln_severity(v)
        if sc is not None and (score is None or sc > score):
            score = sc
        if s is not None and (sev is None or s > sev):
            sev = s
    if score is not None:
        sev = Severity.from_label(severity_from_score(score))
    summary = next((v["summary"] for v in group if v.get("summary")), "")
    primary = _primary_id(group)
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    others = sorted(i for i in ids if not i.startswith("CVE-") and i != primary)
    return {
        "primary": primary,
        "ids": [primary, *cves, *others],
        "cves": cves,
        "severity": sev if sev is not None else Severity.MEDIUM,
        "severity_known": sev is not None,
        "score": score,
        "summary": summary,
    }


__all__ = [
    "Stats",
    "describe_group",
    "fetch_vulns",
    "fixed_versions",
    "group_advisories",
    "is_affected",
    "query_versions",
    "smallest_fix",
    "summarize_vuln",
    "vuln_severity",
]
