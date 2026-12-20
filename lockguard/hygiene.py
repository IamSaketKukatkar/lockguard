"""Hygiene checks: how well each dependency is pinned, and whether hashes are used."""

from __future__ import annotations

from .models import Dependency, Finding, ParseResult, Severity


def check_pinning(dep: Dependency) -> Finding | None:
    """Unpinned (no version at all) or loosely pinned (a range) requirements."""
    if not dep.checkable or dep.pinned:
        return None
    if not dep.specifier:
        return Finding(
            check="hygiene",
            rule="unpinned",
            severity=Severity.LOW,
            package=dep.name,
            version=None,
            file=dep.file,
            line=dep.line,
            title=f"{dep.name} has no version constraint",
            detail=(
                "Any future release, including a broken or malicious one, will be installed. "
                "lockguard cannot check vulnerabilities exactly without a pinned version."
            ),
            fix=f"Pin it, for example {dep.name}==<version you tested>, in a lock file.",
        )
    return Finding(
        check="hygiene",
        rule="loose-pin",
        severity=Severity.INFO,
        package=dep.name,
        version=None,
        file=dep.file,
        line=dep.line,
        title=f"{dep.name}{dep.specifier} is a range, not a pinned version",
        detail=(
            "Ranges are normal in a library's pyproject.toml, but an application should "
            "install from a lock file. lockguard cannot check this one exactly: pin it, or use "
            "--unpinned floor/latest to check a version the range allows."
        ),
    )


def check_hashes(result: ParseResult) -> list[Finding]:
    """For requirements files: are ``--hash`` values used, and used everywhere?"""
    if result.format not in ("requirements", "freeze"):
        return []
    findings: list[Finding] = []
    by_file: dict[str, list[Dependency]] = {}
    for dep in result.dependencies:
        if dep.kind in ("registry", "url"):
            by_file.setdefault(dep.file, []).append(dep)
    for file, deps in by_file.items():
        with_hash = [d for d in deps if d.hashes]
        without = [d for d in deps if not d.hashes]
        if not without:
            continue
        if with_hash:
            first = without[0]
            findings.append(
                Finding(
                    check="hygiene",
                    rule="partial-hashes",
                    severity=Severity.LOW,
                    package=first.name,
                    version=first.version,
                    file=file,
                    line=first.line,
                    title=f"{len(without)} of {len(deps)} requirements have no --hash",
                    detail=(
                        "Once any line has a hash, pip switches to hash-checking mode and "
                        "refuses to install lines without one. First line without a hash: "
                        f"{first.name}."
                    ),
                    fix="Regenerate the file with pip-compile --generate-hashes or uv pip compile --generate-hashes.",
                )
            )
        else:
            findings.append(
                Finding(
                    check="hygiene",
                    rule="no-hashes",
                    severity=Severity.INFO,
                    package="",
                    version=None,
                    file=file,
                    line=deps[0].line,
                    title=f"None of the {len(deps)} requirements in this file have --hash values",
                    detail=(
                        "Hashes make pip refuse a file that differs from the one you tested, "
                        "even if the index or a mirror is compromised."
                    ),
                    fix="pip-compile --generate-hashes or uv pip compile --generate-hashes adds them.",
                )
            )
    return findings
