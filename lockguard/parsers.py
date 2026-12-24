"""Read dependency files into a list of ``Dependency`` objects.

Supported inputs: requirements.txt (pip format, including ``-r`` includes),
``pip freeze`` output, pyproject.toml (PEP 621 and PEP 735), poetry.lock and
uv.lock. Every dependency remembers the file and line it came from, so reports
(including SARIF for GitHub code scanning) can point at the exact line.

Parsing never raises for a bad line: it records an ``input`` finding and moves
on, because one odd line should not hide problems in the other 300.
"""

from __future__ import annotations

import os
import re
import tomllib

from .models import Dependency, Finding, ParseResult, Severity, normalize_name
from .pep440 import InvalidSpecifier, InvalidVersion, SpecifierSet

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB: far bigger than any real dependency file
MAX_INCLUDE_DEPTH = 20

FORMATS = ("requirements", "freeze", "pyproject", "poetry-lock", "uv-lock")


class InputError(Exception):
    """A dependency file could not be read at all (missing, too big, not text)."""


# --------------------------------------------------------------------------- reading


def read_text(path: str, max_bytes: int = MAX_FILE_BYTES) -> str:
    """Read a text file with a size cap. Handles a UTF-8 BOM and reports clear errors."""
    # Windows raises PermissionError (not IsADirectoryError) when a folder is opened.
    if os.path.isdir(path):
        raise InputError(f"expected a file but got a folder: {path}")
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except IsADirectoryError:
        raise InputError(f"expected a file but got a folder: {path}") from None
    except PermissionError:
        raise InputError(f"permission denied reading {path}") from None
    except OSError as exc:
        raise InputError(f"could not read {path}: {exc.strerror or exc}") from None
    return decode_text(data, path, max_bytes)


def decode_text(data: bytes, label: str, max_bytes: int = MAX_FILE_BYTES) -> str:
    if len(data) > max_bytes:
        raise InputError(f"{label} is larger than {max_bytes // (1024 * 1024)} MB; refusing to read it")
    if b"\x00" in data[:4096]:
        raise InputError(f"{label} looks like a binary file, not a dependency list")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError(f"{label} is not valid UTF-8 text") from None


_LINE_SPLIT_RE = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> list[str]:
    """Split on CRLF, CR or LF only (``str.splitlines`` also splits on rarer characters)."""
    lines = _LINE_SPLIT_RE.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


# --------------------------------------------------------------------------- detection


def detect_format(path: str, text: str | None = None) -> str:
    base = os.path.basename(path.replace("\\", "/")).lower()
    if base == "pyproject.toml":
        return "pyproject"
    if base == "poetry.lock":
        return "poetry-lock"
    if base == "uv.lock":
        return "uv-lock"
    if text is not None and (base.endswith((".toml", ".lock")) or path == "-"):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return "requirements"
        if "project" in data or "build-system" in data or "dependency-groups" in data:
            return "pyproject"
        if isinstance(data.get("package"), list):
            meta = data.get("metadata")
            if isinstance(meta, dict) and ("lock-version" in meta or "content-hash" in meta):
                return "poetry-lock"
            if "requires-python" in data or isinstance(data.get("version"), int):
                return "uv-lock"
            return "poetry-lock"
    return "requirements"


# --------------------------------------------------------------------------- PEP 508

_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*")
_EXTRAS_RE = re.compile(r"^\[([^\]]*)\]\s*")
_URL_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)")
_WHEEL_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._]*?)-\d[^/\\]*\.(?:whl|tar\.gz|zip|tar\.bz2)$")


class RequirementError(ValueError):
    pass


def parse_requirement(text: str) -> dict:
    """Parse one PEP 508 requirement string.

    Returns a dict with ``name``, ``extras``, ``specifier``, ``url`` and ``marker``.
    Raises ``RequirementError`` with a short reason if the string is not valid.
    """
    m = _NAME_RE.match(text)
    if not m:
        raise RequirementError("does not start with a package name")
    name = m.group(1)
    rest = text[m.end() :]
    extras: tuple[str, ...] = ()
    em = _EXTRAS_RE.match(rest)
    if em:
        extras = tuple(e.strip() for e in em.group(1).split(",") if e.strip())
        for e in extras:
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", e):
                raise RequirementError(f"bad extra name {e!r}")
        rest = rest[em.end() :]
    elif rest.startswith("["):
        raise RequirementError("unclosed '[' in extras")
    url = ""
    marker = ""
    if rest.startswith("@"):
        rest = rest[1:].strip()
        # In PEP 508 a URL ends at whitespace; a marker must follow " ;".
        parts = re.split(r"\s+;", rest, maxsplit=1)
        url = parts[0].strip()
        if len(parts) == 2:
            marker = parts[1].strip()
        if not url or " " in url:
            raise RequirementError("'@' must be followed by a URL")
        spec = ""
    else:
        spec, sep, marker = rest.partition(";")
        spec = spec.strip()
        marker = marker.strip()
        if sep and not marker:
            raise RequirementError("empty environment marker after ';'")
        try:
            SpecifierSet.parse(spec)
        except (InvalidSpecifier, InvalidVersion) as exc:
            raise RequirementError(str(exc)) from None
        if spec.startswith("(") and spec.endswith(")"):
            spec = spec[1:-1].strip()
    if marker:
        _check_marker(marker)
    return {"name": name, "extras": extras, "specifier": spec, "url": url, "marker": marker}


_MARKER_VARS = {
    "python_version",
    "python_full_version",
    "os_name",
    "sys_platform",
    "platform_release",
    "platform_system",
    "platform_version",
    "platform_machine",
    "platform_python_implementation",
    "implementation_name",
    "implementation_version",
    "extra",
    "os.name",
    "sys.platform",
    "platform.version",
    "platform.machine",
    "platform.python_implementation",
    "python_implementation",
    "dependency_groups",
}
_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<str>'[^']*'|"[^"]*")|(?P<op>===|==|!=|<=|>=|~=|<|>|\(|\))|(?P<word>[A-Za-z_.]+))"""
)


def _check_marker(marker: str) -> None:
    """Light validation: markers are recorded, not evaluated (see README)."""
    pos = 0
    depth = 0
    saw_var = False
    while pos < len(marker):
        if marker[pos:].strip() == "":
            break
        m = _MARKER_TOKEN_RE.match(marker, pos)
        if not m:
            raise RequirementError(f"bad environment marker near {marker[pos : pos + 15]!r}")
        if m.group("op") == "(":
            depth += 1
        elif m.group("op") == ")":
            depth -= 1
            if depth < 0:
                raise RequirementError("unbalanced ')' in environment marker")
        word = m.group("word")
        if word:
            if word in _MARKER_VARS:
                saw_var = True
            elif word not in ("and", "or", "in", "not"):
                raise RequirementError(f"unknown environment marker {word!r}")
        pos = m.end()
    if depth != 0:
        raise RequirementError("unbalanced '(' in environment marker")
    if not saw_var:
        raise RequirementError("environment marker has no variable")


def _exact_version(spec: str) -> str | None:
    try:
        return SpecifierSet.parse(spec).pinned_version()
    except (InvalidSpecifier, InvalidVersion):
        return None


def _name_from_url(url: str) -> str:
    m = _EGG_RE.search(url)
    if m:
        return m.group(1)
    m = _WHEEL_RE.search(url.split("#")[0].split("?")[0])
    if m:
        return m.group(1)
    return ""


# --------------------------------------------------------------------------- requirements.txt

_COMMENT_RE = re.compile(r"(^|\s+)#.*$")
_OPT_SPLIT_RE = re.compile(r"\s+(?=--?[A-Za-z])")
_HASH_RE = re.compile(r"^--hash[=\s]\s*(\S+)$")

# Options that take a value, in their short and long forms.
_VALUE_OPTS = {
    "-r": "requirement",
    "--requirement": "requirement",
    "-c": "constraint",
    "--constraint": "constraint",
    "-e": "editable",
    "--editable": "editable",
    "-i": "index-url",
    "--index-url": "index-url",
    "--extra-index-url": "extra-index-url",
    "-f": "find-links",
    "--find-links": "find-links",
    "--trusted-host": "trusted-host",
    "--no-binary": "ignore",
    "--only-binary": "ignore",
    "--use-feature": "ignore",
    "--config-settings": "ignore",
    "--global-option": "ignore",
    "--progress-bar": "ignore",
}
_FLAG_OPTS = {"--pre", "--no-index", "--prefer-binary", "--require-hashes", "--no-deps"}


def _logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Join backslash-continued lines and strip comments. Returns (first line no, text)."""
    out: list[tuple[int, str]] = []
    buf = ""
    start = 0
    for i, raw in enumerate(lines, start=1):
        if not buf:
            start = i
        line = raw
        if line.endswith("\\") and not _COMMENT_RE.search(line[:-1]):
            buf += line[:-1] + " "
            continue
        buf += line
        text = _COMMENT_RE.sub("", buf).strip()
        if text:
            out.append((start, text))
        buf = ""
    if buf:
        text = _COMMENT_RE.sub("", buf).strip()
        if text:
            out.append((start, text))
    return out


def _split_option(text: str) -> tuple[str, str] | None:
    """Split ``-r file``, ``-rfile``, ``--requirement=file`` into (canonical, value)."""
    for opt, canon in _VALUE_OPTS.items():
        if opt.startswith("--"):
            if text == opt or text.startswith(opt + "=") or text.startswith(opt + " "):
                value = text[len(opt) :].lstrip("= ").strip()
                return canon, value
        elif text.startswith(opt):
            value = text[len(opt) :].strip()
            if value.startswith("="):
                value = value[1:].strip()
            return canon, value
    return None


def _input_finding(rule: str, sev: Severity, file: str, line: int, title: str, detail: str = "") -> Finding:
    return Finding(
        check="input",
        rule=rule,
        severity=sev,
        package="",
        version=None,
        file=file,
        line=line,
        title=title,
        detail=detail,
    )


def parse_requirements(
    path: str,
    text: str | None = None,
    fmt: str = "requirements",
    follow_includes: bool = True,
) -> ParseResult:
    """Parse a pip requirements file (and anything it includes with -r / -c)."""
    result = ParseResult(path=path, format=fmt)
    done: set[str] = set()
    _parse_req_file(path, text, result, stack=[], done=done, follow=follow_includes, group="")
    return result


def _real(path: str) -> str:
    try:
        return os.path.realpath(path)
    except OSError:  # pragma: no cover - realpath rarely fails
        return os.path.abspath(path)


def _parse_req_file(
    path: str,
    text: str | None,
    result: ParseResult,
    stack: list[str],
    done: set[str],
    follow: bool,
    group: str,
) -> None:
    real = _real(path) if path != "-" else "<stdin>"
    if text is None:
        text = read_text(path)
    stack.append(real)
    done.add(real)
    result.files.append(path)
    try:
        for lineno, line in _logical_lines(split_lines(text)):
            _parse_req_line(path, lineno, line, result, stack, done, follow, group)
    finally:
        stack.pop()


def _parse_req_line(
    path: str,
    lineno: int,
    line: str,
    result: ParseResult,
    stack: list[str],
    done: set[str],
    follow: bool,
    group: str,
) -> None:
    if line.startswith("-"):
        opt = _split_option(line)
        if opt is None:
            first = line.split()[0]
            if first.split("=")[0] in _FLAG_OPTS:
                return
            result.findings.append(
                _input_finding(
                    "unknown-option",
                    Severity.INFO,
                    path,
                    lineno,
                    f"Unknown pip option {first!r} was ignored",
                )
            )
            return
        canon, value = opt
        if canon in ("requirement", "constraint"):
            _include(path, lineno, canon, value, result, stack, done, follow)
        elif canon == "editable":
            result.dependencies.append(
                Dependency(
                    name=_name_from_url(value) or os.path.basename(value.rstrip("/\\")),
                    file=path,
                    line=lineno,
                    raw=line,
                    kind="editable",
                    source=value,
                    group=group,
                )
            )
        elif canon == "extra-index-url":
            result.findings.append(
                Finding(
                    check="hygiene",
                    rule="extra-index-url",
                    severity=Severity.LOW,
                    package="",
                    version=None,
                    file=path,
                    line=lineno,
                    title="--extra-index-url mixes two package indexes",
                    detail=(
                        "pip picks the highest version from either index, so anyone who "
                        "uploads a package with the same name to PyPI can win "
                        "(dependency confusion). Prefer --index-url pointing at a proxy that "
                        "serves both."
                    ),
                )
            )
        elif canon == "trusted-host":
            result.findings.append(
                Finding(
                    check="hygiene",
                    rule="trusted-host",
                    severity=Severity.LOW,
                    package="",
                    version=None,
                    file=path,
                    line=lineno,
                    title=f"--trusted-host {value} turns off HTTPS certificate checks",
                    detail="Packages from this host can be swapped in transit. Use a valid certificate.",
                )
            )
        return

    # A requirement, possibly followed by per-line options such as --hash.
    parts = _OPT_SPLIT_RE.split(line)
    req_text, options = parts[0].strip(), parts[1:]
    hashes: list[str] = []
    for o in options:
        hm = _HASH_RE.match(o.strip())
        if hm:
            hashes.append(hm.group(1))

    if _looks_like_url_or_path(req_text):
        result.dependencies.append(
            Dependency(
                name=_name_from_url(req_text),
                file=path,
                line=lineno,
                raw=line,
                kind="url",
                source=req_text,
                hashes=tuple(hashes),
                group=group,
            )
        )
        return
    try:
        req = parse_requirement(req_text)
    except RequirementError as exc:
        result.findings.append(
            _input_finding(
                "unparseable-line",
                Severity.LOW,
                path,
                lineno,
                "Line is not a valid requirement and was not checked",
                f"{exc}: {req_text[:200]}",
            )
        )
        return
    result.dependencies.append(
        Dependency(
            name=req["name"],
            file=path,
            line=lineno,
            raw=line,
            specifier=req["specifier"],
            version=_exact_version(req["specifier"]) if not req["url"] else None,
            extras=req["extras"],
            marker=req["marker"],
            hashes=tuple(hashes),
            kind="url" if req["url"] else "registry",
            source=req["url"],
            group=group,
        )
    )


def _looks_like_url_or_path(text: str) -> bool:
    if _URL_START_RE.match(text):
        return True
    if text.startswith((".", "/", "~", "\\")) or re.match(r"^[A-Za-z]:[\\/]", text):
        return True
    return text.lower().endswith((".whl", ".tar.gz", ".zip", ".tar.bz2"))


def _include(
    path: str,
    lineno: int,
    kind: str,
    value: str,
    result: ParseResult,
    stack: list[str],
    done: set[str],
    follow: bool,
) -> None:
    group = "constraints" if kind == "constraint" else ""
    if not value:
        result.findings.append(
            _input_finding("bad-include", Severity.LOW, path, lineno, f"-{kind[0]} has no file name")
        )
        return
    if not follow:
        result.findings.append(
            _input_finding(
                "include-not-followed",
                Severity.INFO,
                path,
                lineno,
                f"Include {value!r} was not followed",
            )
        )
        return
    if _URL_START_RE.match(value) or "${" in value:
        result.findings.append(
            _input_finding(
                "include-not-followed",
                Severity.INFO,
                path,
                lineno,
                f"Include {value!r} is a URL or uses a variable, so it was not checked",
            )
        )
        return
    base = os.path.dirname(path) if path != "-" else os.getcwd()
    target = os.path.normpath(os.path.join(base, value.replace("\\", os.sep)))
    real = _real(target)
    if real in stack:
        chain = " -> ".join(os.path.basename(p) for p in [*stack, real])
        result.findings.append(
            _input_finding(
                "include-cycle",
                Severity.LOW,
                path,
                lineno,
                f"Include cycle skipped: {chain}",
            )
        )
        return
    if real in done:
        return  # already read through another include (a diamond), nothing new
    if len(stack) >= MAX_INCLUDE_DEPTH:
        result.findings.append(
            _input_finding(
                "include-too-deep",
                Severity.LOW,
                path,
                lineno,
                f"Includes nested more than {MAX_INCLUDE_DEPTH} deep; {value!r} skipped",
            )
        )
        return
    try:
        text = read_text(target)
    except InputError as exc:
        result.findings.append(
            _input_finding("bad-include", Severity.MEDIUM, path, lineno, f"Included file unreadable: {exc}")
        )
        return
    _parse_req_file(target, text, result, stack, done, follow=True, group=group)


# --------------------------------------------------------------------------- pyproject.toml


def _find_line(lines: list[str], needle: str, start: int = 0) -> int:
    """1-based line of the first quoted occurrence of ``needle`` at or after ``start``."""
    quoted = (f'"{needle}"', f"'{needle}'")
    for idx in list(range(start, len(lines))) + list(range(0, start)):
        if quoted[0] in lines[idx] or quoted[1] in lines[idx]:
            return idx + 1
    return 1


def _section_line(lines: list[str], header: str) -> int:
    for idx, line in enumerate(lines):
        if line.strip().replace(" ", "") == header:
            return idx
    return 0


def parse_pyproject(path: str, text: str | None = None) -> ParseResult:
    if text is None:
        text = read_text(path)
    result = ParseResult(path=path, format="pyproject", files=[path])
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        result.findings.append(
            _input_finding("bad-toml", Severity.MEDIUM, path, 1, "File is not valid TOML", str(exc))
        )
        return result
    lines = split_lines(text)
    project = data.get("project") if isinstance(data.get("project"), dict) else {}

    groups: list[tuple[str, list, int]] = []
    deps = project.get("dependencies", [])
    groups.append(("", deps if isinstance(deps, list) else [], _section_line(lines, "[project]")))
    opt = project.get("optional-dependencies", {})
    if isinstance(opt, dict):
        start = _section_line(lines, "[project.optional-dependencies]")
        for name, items in opt.items():
            groups.append((f"extra:{name}", items if isinstance(items, list) else [], start))
    dg = data.get("dependency-groups", {})
    if isinstance(dg, dict):
        start = _section_line(lines, "[dependency-groups]")
        for name, items in dg.items():
            groups.append((f"group:{name}", items if isinstance(items, list) else [], start))

    for group, items, start in groups:
        for item in items:
            if not isinstance(item, str):
                continue  # e.g. {include-group = "test"} in dependency-groups
            lineno = _find_line(lines, item, start)
            _add_pep508(result, path, lineno, item, group)

    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict) and poetry.get("dependencies"):
        result.findings.append(
            _input_finding(
                "poetry-section",
                Severity.INFO,
                path,
                _section_line(lines, "[tool.poetry.dependencies]") + 1,
                "[tool.poetry.dependencies] uses Poetry's own syntax and was not read; scan poetry.lock instead",
            )
        )
    if not result.dependencies and not result.findings:
        result.findings.append(
            _input_finding("no-dependencies", Severity.INFO, path, 1, "No PEP 621 dependencies found")
        )
    return result


def _add_pep508(result: ParseResult, path: str, lineno: int, item: str, group: str) -> None:
    try:
        req = parse_requirement(item)
    except RequirementError as exc:
        result.findings.append(
            _input_finding(
                "unparseable-line",
                Severity.LOW,
                path,
                lineno,
                "Dependency string is not valid PEP 508 and was not checked",
                f"{exc}: {item[:200]}",
            )
        )
        return
    result.dependencies.append(
        Dependency(
            name=req["name"],
            file=path,
            line=lineno,
            raw=item,
            specifier=req["specifier"],
            version=_exact_version(req["specifier"]) if not req["url"] else None,
            extras=req["extras"],
            marker=req["marker"],
            kind="url" if req["url"] else "registry",
            source=req["url"],
            group=group,
        )
    )


# --------------------------------------------------------------------------- lock files


def _lock_lines(lines: list[str]) -> dict[tuple[str, str], int]:
    """Map (normalised name, version) to the line of ``name = ...`` in each [[package]]."""
    out: dict[tuple[str, str], int] = {}
    in_pkg = False
    name = None
    name_line = 0
    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if s == "[[package]]":
            in_pkg, name = True, None
            continue
        if s.startswith("[") and not s.startswith("[[package]]"):
            in_pkg = s.startswith("[package.") or s.startswith("[[package.")
            if not in_pkg:
                name = None
            continue
        if not in_pkg:
            continue
        m = re.match(r'^name\s*=\s*["\']([^"\']+)["\']', s)
        if m and name is None:
            name, name_line = m.group(1), idx
            continue
        m = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', s)
        if m and name is not None:
            out.setdefault((normalize_name(name), m.group(1)), name_line)
            name = "\0done"
    return out


def _load_lock(path: str, text: str | None, fmt: str) -> tuple[ParseResult, dict | None, list[str]]:
    if text is None:
        text = read_text(path)
    result = ParseResult(path=path, format=fmt, files=[path])
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        result.findings.append(
            _input_finding("bad-toml", Severity.MEDIUM, path, 1, "Lock file is not valid TOML", str(exc))
        )
        return result, None, []
    return result, data, split_lines(text)


def parse_poetry_lock(path: str, text: str | None = None) -> ParseResult:
    result, data, lines = _load_lock(path, text, "poetry-lock")
    if data is None:
        return result
    where = _lock_lines(lines)
    old_files = data.get("metadata", {}).get("files", {}) if isinstance(data.get("metadata"), dict) else {}
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name, version = str(pkg["name"]), str(pkg.get("version", ""))
        source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
        stype = source.get("type", "")
        files = pkg.get("files") or old_files.get(name, [])
        hashes = tuple(f.get("hash", "") for f in files if isinstance(f, dict))
        kind = "registry"
        src = ""
        if stype in ("git", "url", "file", "directory"):
            kind, src = "url", str(source.get("url", ""))
        elif stype == "legacy":
            src = str(source.get("url", ""))
        groups = pkg.get("groups") or [pkg.get("category", "")]
        result.dependencies.append(
            Dependency(
                name=name,
                file=path,
                line=where.get((normalize_name(name), version), 1),
                raw=f"{name}=={version}",
                specifier=f"=={version}" if version else "",
                version=version or None,
                hashes=hashes,
                kind=kind,
                source=src,
                group=",".join(str(g) for g in groups if g),
            )
        )
    return result


def parse_uv_lock(path: str, text: str | None = None) -> ParseResult:
    result, data, lines = _load_lock(path, text, "uv-lock")
    if data is None:
        return result
    where = _lock_lines(lines)
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name, version = str(pkg["name"]), str(pkg.get("version", ""))
        source = pkg.get("source") if isinstance(pkg.get("source"), dict) else {}
        kind, src = "registry", ""
        if "registry" in source:
            reg = str(source["registry"])
            src = "" if reg.rstrip("/") == "https://pypi.org/simple" else reg
        elif "editable" in source or "virtual" in source:
            kind = "project"
        elif source:
            kind = "url"
            src = str(next(iter(source.values())))
        hashes: list[str] = []
        sdist = pkg.get("sdist")
        if isinstance(sdist, dict) and sdist.get("hash"):
            hashes.append(str(sdist["hash"]))
        for w in pkg.get("wheels", []) or []:
            if isinstance(w, dict) and w.get("hash"):
                hashes.append(str(w["hash"]))
        result.dependencies.append(
            Dependency(
                name=name,
                file=path,
                line=where.get((normalize_name(name), version), 1),
                raw=f"{name}=={version}" if version else name,
                specifier=f"=={version}" if version else "",
                version=version or None,
                hashes=tuple(hashes),
                kind=kind,
                source=src,
            )
        )
    return result


# --------------------------------------------------------------------------- entry point


def parse_file(path: str, fmt: str = "auto", text: str | None = None) -> ParseResult:
    """Parse one input. ``path`` may be ``-`` (then ``text`` must be given)."""
    if text is None and path != "-":
        text = read_text(path)
    if fmt == "auto":
        fmt = detect_format(path, text)
    if fmt not in FORMATS:
        raise InputError(f"unknown format {fmt!r}; choose one of: {', '.join(FORMATS)}")
    if fmt == "pyproject":
        return parse_pyproject(path, text)
    if fmt == "poetry-lock":
        return parse_poetry_lock(path, text)
    if fmt == "uv-lock":
        return parse_uv_lock(path, text)
    return parse_requirements(path, text, fmt=fmt, follow_includes=(fmt == "requirements"))


def display_path(path: str) -> str:
    """Path as shown to people: relative to the current folder when possible."""
    if path == "-":
        return "<stdin>"
    try:
        rel = os.path.relpath(path)
    except ValueError:  # different drive on Windows
        return path
    return path if rel.startswith("..") else rel


__all__ = [
    "FORMATS",
    "InputError",
    "RequirementError",
    "detect_format",
    "display_path",
    "parse_file",
    "parse_poetry_lock",
    "parse_pyproject",
    "parse_requirement",
    "parse_requirements",
    "parse_uv_lock",
    "read_text",
    "split_lines",
]
