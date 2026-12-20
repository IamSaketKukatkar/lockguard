"""Self-contained HTML report.

Safety rules: every value is escaped with ``html.escape`` (package names and
advisory summaries come from the internet and could contain markup); the page
has no scripts at all; a Content-Security-Policy meta tag allows only the one
inline stylesheet, by its SHA-256 hash; links are only emitted for https URLs
on an allowlist of hosts.
"""

from __future__ import annotations

import base64
import hashlib
import html
import urllib.parse

from .. import __version__
from ..models import Finding, Severity
from ..scanner import ScanReport

LINK_HOSTS = frozenset({"osv.dev", "pypi.org"})

_CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#59636e;--line:#d1d9e0;--card:#f6f8fa;
--critical:#82071e;--high:#cf222e;--medium:#9a6700;--low:#0969da;--info:#59636e}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;
--line:#3d444d;--card:#151b23;--critical:#ff7b72;--high:#f85149;--medium:#d29922;--low:#4493f8;--info:#9198a1}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:24px;margin:0 0 4px}
h2{font-size:18px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.muted{color:var(--muted)}.cards{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:110px}
.card b{display:block;font-size:22px;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:14px}.tw{overflow-x:auto}th,td{text-align:left;vertical-align:top;overflow-wrap:anywhere;
padding:8px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:600}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}
.sev{font-weight:700;text-transform:uppercase;font-size:12px}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}
.low{color:var(--low)}.info{color:var(--info)}.fix{margin-top:4px}
.warn{background:var(--card);border-left:4px solid var(--medium);padding:8px 12px;margin:12px 0}
a{color:var(--low)}footer{margin:32px 0 8px;font-size:13px}
""".strip()


def csp() -> str:
    digest = base64.b64encode(hashlib.sha256(_CSS.encode("utf-8")).digest()).decode("ascii")
    return (
        "default-src 'none'; "
        f"style-src 'sha256-{digest}'; "
        "img-src 'none'; script-src 'none'; base-uri 'none'; form-action 'none'"
    )


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def safe_link(url: str, text: str) -> str:
    """An <a> tag only for https URLs on the allowlist; plain escaped text otherwise."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return e(text)
    if parts.scheme == "https" and parts.hostname in LINK_HOSTS and not parts.username:
        return f'<a href="{e(url)}" rel="noopener noreferrer">{e(text)}</a>'
    return e(text)


def _row(f: Finding) -> str:
    ident = safe_link(f.url, f.rule) if f.url else e(f.rule)
    aliases = [i for i in f.ids if i != f.rule]
    alias_html = f'<div class="muted">{e(", ".join(aliases))}</div>' if aliases else ""
    cvss = f'<div class="muted">CVSS {f.cvss:.1f}</div>' if f.cvss is not None else ""
    detail = f'<div class="muted">{e(f.detail)}</div>' if f.detail else ""
    fix = f'<div class="fix"><b>Fix:</b> {e(f.fix)}</div>' if f.fix else ""
    pkg = e(f"{f.package} {f.version or ''}".strip()) or "&ndash;"
    return (
        "<tr>"
        f'<td><span class="sev {f.severity.label}">{e(f.severity.label)}</span></td>'
        f"<td><code>{pkg}</code></td>"
        f"<td><div>{e(f.title)}</div>{detail}{fix}</td>"
        f"<td>{ident}{alias_html}{cvss}</td>"
        f"<td><code>{e(f.file)}:{e(f.line)}</code></td>"
        "</tr>"
    )


def render(report: ScanReport) -> str:
    counts = report.counts()
    cards = "".join(
        f'<div class="card"><span class="sev {k}">{e(k)}</span><b>{v}</b></div>' for k, v in counts.items()
    )
    inputs = "".join(
        f"<li><code>{e(i['path'])}</code> ({e(i['format'])}, {e(i['dependencies'])} dependencies)</li>"
        for i in report.inputs
    )
    warnings = "".join(f'<div class="warn">{e(w)}</div>' for w in report.errors)
    sections = []
    for sev in sorted(Severity, reverse=True):
        items = [f for f in report.findings if f.severity == sev]
        if not items:
            continue
        rows = "".join(_row(f) for f in items)
        sections.append(
            f'<h2 class="{sev.label}">{e(sev.name.capitalize())} ({len(items)})</h2>'
            "<div class=tw><table><thead><tr><th>Severity</th><th>Package</th><th>Problem</th>"
            "<th>Advisory / rule</th><th>Where</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div>"
        )
    if not sections:
        sections.append("<p>No findings.</p>")
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{e(csp())}">'
        '<meta name="referrer" content="no-referrer">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>lockguard report</title>"
        f"<style>{_CSS}</style></head><body><main>"
        "<h1>lockguard report</h1>"
        f'<p class="muted">Generated {e(report.generated_at)} by lockguard {e(__version__)}. '
        f"{e(len(report.dependencies))} dependencies, {e(len(report.findings))} findings.</p>"
        f"<ul>{inputs}</ul>{warnings}"
        f'<div class="cards">{cards}</div>'
        f"{''.join(sections)}"
        '<footer class="muted">Vulnerability data: OSV.dev. Package data: PyPI. '
        "Typosquat list: top PyPI packages (hugovk.dev).</footer>"
        "</main></body></html>\n"
    )
