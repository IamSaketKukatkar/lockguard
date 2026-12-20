"""Terminal report: findings grouped by severity, worst first."""

from __future__ import annotations

import re

from .. import __version__
from ..models import Severity
from ..scanner import ScanReport

# Package names and advisory text come from the network. Strip control
# characters so a hostile summary cannot move the cursor or recolour the terminal.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"


def clean(text: object) -> str:
    return _CONTROL_RE.sub("", str(text)).replace("\n", " ").strip()


def _short(text: str, width: int) -> str:
    text = clean(text)
    return text if len(text) <= width else text[: width - 3].rstrip() + "..."


def render(report: ScanReport, color: bool = False, min_severity: Severity = Severity.LOW) -> str:
    def paint(sev: Severity, text: str) -> str:
        return f"{_COLORS[sev]}{text}{_RESET}" if color else text

    lines: list[str] = []
    st = report.stats
    lines.append(
        f"lockguard {__version__}: {len(report.inputs)} input(s), {len(report.dependencies)} dependencies, "
        f"{len(report.findings)} findings ({st.get('seconds', 0)} s)"
    )
    for inp in report.inputs:
        extra = f" (+{len(inp['files']) - 1} included)" if len(inp.get("files", [])) > 1 else ""
        lines.append(f"  {clean(inp['path'])} [{inp['format']}] {inp['dependencies']} dependencies{extra}")
    shown = [f for f in report.findings if f.severity >= min_severity]
    wide = min(
        48,
        max(
            [len(f"{clean(f.file)}:{f.line}") for f in shown]
            + [len(f"{clean(u['file'])}:{u['line']}") for u in report.upgrades]
            + [10]
        ),
    )
    for sev in sorted(Severity, reverse=True):
        items = [f for f in report.findings if f.severity == sev]
        if not items or sev < min_severity:
            continue
        lines.append("")
        lines.append(paint(sev, f"{sev.name} ({len(items)})"))
        for f in items:
            where = f"{clean(f.file)}:{f.line}"
            pkg = clean(f"{f.package} {f.version or ''}".strip()) or "-"
            if f.check == "vulnerability":
                tags = [i for i in f.ids if i.startswith("CVE-")][:1]
                if f.cvss is not None:
                    tags.append(f"CVSS {f.cvss:.1f}")
                tag = f" ({', '.join(tags)})" if tags else ""
                summary = f.summary or f.title
                lines.append(f"  {where:<{wide}} {pkg:<26} {clean(f.rule)}{tag}")
                lines.append(f"      {_short(summary, 110)}")
            else:
                lines.append(f"  {where:<{wide}} {pkg:<26} {clean(f.rule)}")
                lines.append(f"      {_short(f.title, 110)}")
                if f.fix:
                    lines.append(f"      fix: {_short(f.fix, 105)}")
    if report.upgrades:
        lines.append("")
        lines.append("Upgrades that fix every advisory found:")
        for u in sorted(report.upgrades, key=lambda u: (-u["advisories"], u["package"].lower())):
            where = f"{clean(u['file'])}:{u['line']}"
            if u["fix_version"]:
                action = (
                    f"upgrade to {u['fix_version']}"
                    if u["how"] == "pinned"
                    else f"raise the lower bound to >={u['fix_version']}"
                )
            else:
                action = "no single fixed release covers all of them"
            n = u["advisories"]
            lines.append(
                f"  {where:<{wide}} {clean(u['package'])} {clean(u['version'])}: {action} "
                f"({n} advisor{'y' if n == 1 else 'ies'}, worst {u['worst']})"
            )
    hidden = sum(1 for f in report.findings if f.severity < min_severity)
    lines.append("")
    lines.append("Summary: " + ", ".join(f"{k} {v}" for k, v in report.counts().items()))
    if hidden:
        lines.append(f"({hidden} finding(s) below '{min_severity.label}' not shown; use --min-severity info)")
    for err in report.errors:
        lines.append(f"warning: {clean(err)}")
    return "\n".join(lines) + "\n"
