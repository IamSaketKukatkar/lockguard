"""A small, dependency-free subset of PEP 440 (versions and specifiers).

lockguard needs to compare versions ("is 2.11.3 below the fixed 3.1.3?") and
to check whether a version is allowed by a specifier such as ">=1.4,<2". The
`packaging` library does this, but the project has no runtime dependencies, so
this module implements the parts of PEP 440 that are needed:

* public versions with epoch, release, pre, post and dev parts, plus a local
  label (``1!2.0.0rc1.post2.dev3+ubuntu1``);
* the comparison operators ``== != <= >= < > ~= ===`` and ``==1.2.*``.

Anything that is not a valid PEP 440 version raises ``InvalidVersion``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import total_ordering

_VERSION_RE = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)

_PRE_NAMES = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc"}
_PRE_NAMES.update({"pre": "rc", "preview": "rc"})
_PRE_ORDER = {"a": 0, "b": 1, "rc": 2}


class InvalidVersion(ValueError):
    """Raised when a string is not a PEP 440 version."""


class InvalidSpecifier(ValueError):
    """Raised when a string is not a PEP 440 specifier."""


@total_ordering
@dataclass(frozen=True)
class Version:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[str, int] | None
    post: int | None
    dev: int | None
    local: str | None
    text: str = field(compare=False)

    @classmethod
    def parse(cls, text: str) -> Version:
        m = _VERSION_RE.match(text)
        if not m:
            raise InvalidVersion(f"not a valid version: {text!r}")
        pre = None
        if m.group("pre_l"):
            pre = (_PRE_NAMES[m.group("pre_l").lower()], int(m.group("pre_n") or 0))
        post = None
        if m.group("post_n1") is not None:
            post = int(m.group("post_n1"))
        elif m.group("post_l"):
            post = int(m.group("post_n2") or 0)
        dev = int(m.group("dev_n") or 0) if m.group("dev_l") else None
        local = m.group("local").lower().replace("-", ".").replace("_", ".") if m.group("local") else None
        return cls(
            epoch=int(m.group("epoch") or 0),
            release=tuple(int(p) for p in m.group("release").split(".")),
            pre=pre,
            post=post,
            dev=dev,
            local=local,
            text=text.strip(),
        )

    @property
    def is_prerelease(self) -> bool:
        return self.pre is not None or self.dev is not None

    @property
    def public(self) -> Version:
        return Version(self.epoch, self.release, self.pre, self.post, self.dev, None, self.text)

    def _key(self) -> tuple:
        release = list(self.release)
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        # A dev release with no pre/post sorts before every pre-release.
        if self.pre is None and self.post is None and self.dev is not None:
            pre_key: tuple = (-1, 0)
        elif self.pre is None:
            pre_key = (3, 0)  # final release sorts after its pre-releases
        else:
            pre_key = (_PRE_ORDER[self.pre[0]], self.pre[1])
        post_key = (-1,) if self.post is None else (self.post,)
        dev_key = (float("inf"),) if self.dev is None else (self.dev,)
        local_key: tuple = ()
        if self.local:
            local_key = tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in self.local.split("."))
        return (self.epoch, tuple(release), pre_key, post_key, dev_key, local_key)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() < other._key()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:
        return self.text


def parse_version(text: str) -> Version:
    return Version.parse(text)


def try_parse(text: str) -> Version | None:
    try:
        return Version.parse(text)
    except InvalidVersion:
        return None


_CLAUSE_RE = re.compile(r"^\s*(===|==|!=|<=|>=|~=|<|>)\s*([^\s,;]+)\s*$")


@dataclass(frozen=True)
class Clause:
    op: str
    version: str

    def __str__(self) -> str:
        return f"{self.op}{self.version}"


def _pad(release: tuple[int, ...], n: int) -> tuple[int, ...]:
    return release + (0,) * (n - len(release))


def _clause_allows(clause: Clause, v: Version) -> bool:
    op, text = clause.op, clause.version
    if op == "===":
        return v.text.lower() == text.lower()
    if op in ("==", "!=") and text.endswith(".*"):
        prefix = Version.parse(text[:-2])
        n = len(prefix.release)
        match = v.epoch == prefix.epoch and _pad(v.release, n)[:n] == prefix.release
        if prefix.pre is not None or prefix.post is not None or prefix.dev is not None:
            match = match and v.public == prefix
        return match if op == "==" else not match
    target = Version.parse(text)
    # "==1.0" matches "1.0+local"; a specifier with a local label must match exactly.
    cand = v if target.local else v.public
    if op == "==":
        return cand == target
    if op == "!=":
        return cand != target
    if op == "<=":
        return cand <= target
    if op == ">=":
        return cand >= target
    if op == "<":
        # "<3" does not allow 3.0.dev1 or other pre-releases of 3.0.
        if not target.is_prerelease and v.is_prerelease and v.public.release == target.release:
            return False
        return cand < target
    if op == ">":
        # ">3" does not allow 3.post1 unless the specifier is itself a post-release.
        if target.post is None and v.post is not None and v.release == target.release:
            return False
        return cand > target
    if op == "~=":
        if len(target.release) < 2:
            raise InvalidSpecifier(f"~= needs at least two release parts: {text!r}")
        prefix_rel = target.release[:-1]
        n = len(prefix_rel)
        return cand >= target and v.epoch == target.epoch and _pad(v.release, n)[:n] == prefix_rel
    raise InvalidSpecifier(f"unknown operator {op!r}")  # pragma: no cover


@dataclass(frozen=True)
class SpecifierSet:
    clauses: tuple[Clause, ...] = ()

    @classmethod
    def parse(cls, text: str) -> SpecifierSet:
        text = text.strip()
        if text.startswith("(") and text.endswith(")"):
            text = text[1:-1]
        if not text:
            return cls(())
        clauses = []
        for part in text.split(","):
            m = _CLAUSE_RE.match(part)
            if not m:
                raise InvalidSpecifier(f"not a valid version specifier: {part.strip()!r}")
            op, ver = m.group(1), m.group(2)
            if op != "===":
                check = ver[:-2] if ver.endswith(".*") else ver
                if ver.endswith(".*") and op not in ("==", "!="):
                    raise InvalidSpecifier(f"'.*' only works with == and !=: {part.strip()!r}")
                parsed = Version.parse(check)
                if op == "~=" and len(parsed.release) < 2:
                    raise InvalidSpecifier(f"~= needs at least two release parts: {part.strip()!r}")
            clauses.append(Clause(op, ver))
        return cls(tuple(clauses))

    def __str__(self) -> str:
        return ",".join(str(c) for c in self.clauses)

    def __bool__(self) -> bool:
        return bool(self.clauses)

    def pinned_version(self) -> str | None:
        """The exact version if this specifier pins one (``==1.2.3`` or ``===x``)."""
        if len(self.clauses) == 1:
            c = self.clauses[0]
            if c.op == "===" or (c.op == "==" and not c.version.endswith(".*")):
                return c.version
        return None

    def contains(self, v: Version, prereleases: bool | None = None) -> bool:
        if prereleases is None:
            # Pre-releases are allowed only if a clause mentions one explicitly.
            prereleases = any(
                c.op != "===" and not c.version.endswith(".*") and Version.parse(c.version).is_prerelease
                for c in self.clauses
            )
        if v.is_prerelease and not prereleases:
            return False
        return all(_clause_allows(c, v) for c in self.clauses)

    def lower_bound(self) -> str | None:
        """The smallest version named by a ``>=``, ``~=`` or ``==X.*`` clause, if any."""
        best: tuple[Version, str] | None = None
        for c in self.clauses:
            text = None
            if c.op in (">=", "~="):
                text = c.version
            elif c.op == "==" and c.version.endswith(".*"):
                text = c.version[:-2]
            if text is not None:
                v = Version.parse(text)
                if best is None or v > best[0]:
                    best = (v, text)
        return best[1] if best else None


def newest_allowed(spec: SpecifierSet, versions: list[str]) -> str | None:
    """Newest version in ``versions`` allowed by ``spec`` (pre-releases skipped)."""
    best: Version | None = None
    for text in versions:
        v = try_parse(text)
        if v is not None and spec.contains(v) and (best is None or v > best):
            best = v
    return best.text if best else None


def oldest_allowed(spec: SpecifierSet, versions: list[str]) -> str | None:
    """Oldest version in ``versions`` allowed by ``spec`` (pre-releases skipped)."""
    best: Version | None = None
    for text in versions:
        v = try_parse(text)
        if v is not None and spec.contains(v) and (best is None or v < best):
            best = v
    return best.text if best else None
