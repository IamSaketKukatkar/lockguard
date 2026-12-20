"""Shared data types: a parsed dependency and a finding about it."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from enum import IntEnum

_NORMALIZE_RE = re.compile(r"[-_.]+")


def normalize_name(name: str) -> str:
    """PEP 503 normalised project name: lower case, runs of ``-_.`` become ``-``."""
    return _NORMALIZE_RE.sub("-", name).lower()


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def from_label(cls, text: str) -> Severity:
        return cls[text.strip().upper()]


@dataclass
class Dependency:
    """One requirement found in an input file.

    ``kind`` is one of:
      * ``registry`` - a normal name from PyPI (pinned or not);
      * ``url`` - a direct URL / VCS / local path reference (not checked);
      * ``editable`` - an ``-e`` line (not checked);
      * ``project`` - the project itself inside a lock file (not checked).
    """

    name: str
    file: str
    line: int
    raw: str = ""
    specifier: str = ""
    version: str | None = None  # exact pinned version, if any
    extras: tuple[str, ...] = ()
    marker: str = ""
    hashes: tuple[str, ...] = ()
    kind: str = "registry"
    group: str = ""  # e.g. optional-dependency group or lock-file category
    source: str = ""  # URL or index for non-default sources

    @property
    def normalized(self) -> str:
        return normalize_name(self.name)

    @property
    def pinned(self) -> bool:
        return self.version is not None

    @property
    def checkable(self) -> bool:
        return self.kind == "registry" and bool(self.name)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["normalized"] = self.normalized
        d["extras"] = list(self.extras)
        d["hashes"] = len(self.hashes)
        return d


@dataclass
class Finding:
    """One problem lockguard wants a human to look at."""

    check: str  # vulnerability | typosquat | pypi | hygiene | input
    rule: str  # stable id, e.g. "yanked" or "GHSA-xxxx-xxxx-xxxx"
    severity: Severity
    package: str
    version: str | None
    file: str
    line: int
    title: str
    detail: str = ""
    fix: str = ""
    ids: list[str] = field(default_factory=list)
    cvss: float | None = None
    url: str = ""
    summary: str = ""  # one-line advisory summary (vulnerability findings)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class ParseResult:
    path: str
    format: str
    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
