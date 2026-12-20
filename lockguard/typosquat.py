"""Typosquat suspicion: names that look like a popular package but are not it.

Attackers upload packages called ``reqeusts`` or ``python-dateutils`` and wait
for someone to mistype. lockguard compares every dependency name against the
5,000 most-downloaded PyPI packages (bundled in ``data/top_packages.json``) and flags a
name when it is *not* popular itself but is very close to one that is:

* the same name once separators are removed (``py-yaml`` vs ``pyyaml``);
* a ``py`` / ``python-`` prefix or ``-python`` suffix added or removed;
* a look-alike swap (``rn`` <-> ``m``, ``1`` <-> ``l``, ``0`` <-> ``o``,
  ``vv`` -> ``w``);
* a small edit distance (Damerau-Levenshtein, optimal string alignment) to
  one of the top 2,000: at most 1 edit for names of 5-8 characters, and 2 for
  names of 9 or more when the target is in the top 500. Names shorter than 5
  characters are only checked with the exact rules above, because nearly
  every short name is one edit away from some popular short name. Differences
  only in digits (``pyqt5``/``pyqt6``) or in one short word of a plugin family
  (``mypy-boto3-iot``/``mypy-boto3-iam``) are not flagged.

A popular package is never flagged. Every flag carries a plain explanation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

from .models import normalize_name

_HOMOGLYPHS = [("rn", "m"), ("m", "rn"), ("1", "l"), ("l", "1"), ("0", "o"), ("o", "0"), ("vv", "w")]
_PREFIXES = ("python-", "python", "py-", "py")
_SUFFIXES = ("-python", "-py", "python", "py")


@dataclass(frozen=True)
class Suspicion:
    name: str
    target: str
    rank: int
    reason: str

    def explain(self) -> str:
        return f"'{self.name}' looks like '{self.target}' (#{self.rank:,} most downloaded on PyPI): {self.reason}."


@dataclass
class PopularIndex:
    ranks: dict[str, int]
    collapsed: dict[str, str]
    deletes: dict[str, list[str]]
    source: str
    downloaded: str

    @property
    def size(self) -> int:
        return len(self.ranks)


def _deletes(word: str, depth: int) -> set[str]:
    out = {word}
    frontier = {word}
    for _ in range(depth):
        nxt = set()
        for w in frontier:
            for i in range(len(w)):
                nxt.add(w[:i] + w[i + 1 :])
        out |= nxt
        frontier = nxt
    return out


def build_index(
    names: list[str], source: str = "", downloaded: str = "", skipped_ranks: list[int] | None = None
) -> PopularIndex:
    """Index names given in rank order. ``skipped_ranks`` are ranks left out of ``names``."""
    ranks: dict[str, int] = {}
    skip = set(skipped_ranks or ())
    rank = 0
    for n in names:
        rank += 1
        while rank in skip:
            rank += 1
        ranks.setdefault(normalize_name(n), rank)
    collapsed: dict[str, str] = {}
    deletes: dict[str, list[str]] = {}
    for name in ranks:
        collapsed.setdefault(name.replace("-", ""), name)
        if len(name) >= 5:
            for d in _deletes(name, 2):
                deletes.setdefault(d, []).append(name)
    return PopularIndex(ranks, collapsed, deletes, source, downloaded)


@lru_cache(maxsize=1)
def default_index() -> PopularIndex:
    text = resources.files("lockguard").joinpath("data/top_packages.json").read_text("utf-8")
    data = json.loads(text)
    return build_index(
        data["packages"], data.get("source", ""), data.get("downloaded", ""), data.get("skipped_ranks", [])
    )


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance (Damerau-Levenshtein without repeated edits).

    Stops early and returns ``limit + 1`` once the distance must exceed ``limit``.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def describe_edit(a: str, b: str) -> str:
    """Short description of how ``a`` differs from ``b`` (best for 1-2 edits)."""
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]]
            and a[diff[1]] == b[diff[0]]
        ):
            return f"letters '{b[diff[0]]}{b[diff[1]]}' swapped to '{a[diff[0]]}{a[diff[1]]}'"
        if len(diff) == 1:
            i = diff[0]
            return f"'{b[i]}' replaced by '{a[i]}' at position {i + 1}"
    if len(a) == len(b) + 1:
        for i in range(len(a)):
            if a[:i] + a[i + 1 :] == b:
                return f"extra '{a[i]}' at position {i + 1}"
    if len(a) + 1 == len(b):
        for i in range(len(b)):
            if b[:i] + b[i + 1 :] == a:
                return f"missing '{b[i]}' at position {i + 1}"
    return f"{osa_distance(a, b)} small edits apart"


_DIGITS = re.compile(r"\d+")


def _only_digits_differ(a: str, b: str) -> bool:
    """``pyqt5`` vs ``pyqt6`` or ``cupy-cuda12x`` vs ``cupy-cuda13x`` are separate projects."""
    return _DIGITS.sub("", a) == _DIGITS.sub("", b) and a != b


def _short_token_swap(a: str, b: str) -> bool:
    """``mypy-boto3-iot`` vs ``mypy-boto3-iam``: one whole short word differs, a family of plugins."""
    ta, tb = a.split("-"), b.split("-")
    if len(ta) < 2 or len(ta) != len(tb):
        return False
    diff = [(x, y) for x, y in zip(ta, tb, strict=True) if x != y]
    return len(diff) == 1 and max(len(diff[0][0]), len(diff[0][1])) <= 3


# Typosquatters copy names people actually type, so edit-distance matches only
# count against the most popular names. Exact look-alike rules use the full list.
EDIT1_MAX_RANK = 2000
EDIT2_MAX_RANK = 500


def max_edits(length: int) -> int:
    if length < 5:
        return 0
    if length <= 8:
        return 1
    return 2


def check_name(name: str, index: PopularIndex | None = None) -> Suspicion | None:
    """Return why ``name`` looks like a typosquat of a popular package, or None."""
    idx = index or default_index()
    norm = normalize_name(name.strip())
    if not norm or norm in idx.ranks:
        return None
    found: list[Suspicion] = []

    def hit(target: str, reason: str) -> None:
        if target != norm and target in idx.ranks:
            found.append(Suspicion(norm, target, idx.ranks[target], reason))

    # 1. separators only
    col = norm.replace("-", "")
    if col in idx.collapsed:
        hit(idx.collapsed[col], "same letters, only the '-', '_' or '.' separators differ")

    # 2. py / python prefix and suffix swaps
    if len(norm) >= 4:
        for p in _PREFIXES:
            if norm.startswith(p) and len(norm) - len(p) >= 3:
                hit(norm[len(p) :].lstrip("-"), f"same name with a '{p}' prefix added")
            hit(p + norm, f"same name with the '{p}' prefix removed")
        for s in _SUFFIXES:
            if norm.endswith(s) and len(norm) - len(s) >= 3:
                hit(norm[: -len(s)].rstrip("-"), f"same name with a '{s}' suffix added")
            hit(norm + s, f"same name with the '{s}' suffix removed")

    # 3. look-alike characters
    for src, dst in _HOMOGLYPHS:
        start = norm.find(src)
        while start != -1:
            variant = norm[:start] + dst + norm[start + len(src) :]
            hit(variant, f"'{dst}' written as look-alike '{src}'")
            start = norm.find(src, start + 1)

    # 4. small edit distance (candidates from the deletion index, then verified)
    limit = max_edits(len(norm))
    if limit:
        candidates: set[str] = set()
        for d in _deletes(norm, 2):
            candidates.update(idx.deletes.get(d, ()))
        for target in candidates:
            rank = idx.ranks[target]
            if rank > EDIT1_MAX_RANK or max_edits(len(target)) == 0:
                continue
            if _only_digits_differ(norm, target) or _short_token_swap(norm, target):
                continue
            dist = osa_distance(norm, target, limit)
            if dist <= limit and (dist == 1 or rank <= EDIT2_MAX_RANK):
                hit(target, describe_edit(norm, target))

    if not found:
        return None
    return min(found, key=lambda s: s.rank)
