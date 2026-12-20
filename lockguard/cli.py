"""Command line interface.

    lockguard scan requirements.txt --sarif lockguard.sarif --fail-on high
    lockguard name reqeusts
    lockguard cache info

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 usage or input error,
3 some checks could not run (network failure or offline cache miss),
130 interrupted.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .cache import Cache
from .models import Severity
from .parsers import FORMATS, InputError, decode_text
from .scanner import UNPINNED_MODES, ScanOptions, scan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3
EXIT_INTERRUPTED = 130


def _positive_float(text: str) -> float:
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not (v > 0 and v < 3600):
        raise argparse.ArgumentTypeError(f"must be between 0 and 3600: {text!r}")
    return v


def _non_negative_float(text: str) -> float:
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if v < 0 or v != v:
        raise argparse.ArgumentTypeError(f"must be 0 or more: {text!r}")
    return v


def _workers(text: str) -> int:
    try:
        v = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if not 1 <= v <= 32:
        raise argparse.ArgumentTypeError("must be between 1 and 32")
    return v


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lockguard",
        description=(
            "Find risky Python dependencies before they reach production: known vulnerabilities, "
            "typosquats, yanked and brand-new packages."
        ),
    )
    p.add_argument("--version", action="version", version=f"lockguard {__version__}")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    s = sub.add_parser("scan", help="check one or more dependency files")
    s.add_argument(
        "paths",
        nargs="+",
        metavar="PATH",
        help="requirements.txt, pyproject.toml, poetry.lock, uv.lock or '-' for stdin",
    )
    s.add_argument(
        "--format", choices=("auto", *FORMATS), default="auto", help="input format (default: detect)"
    )
    s.add_argument("--json", nargs="?", const="-", metavar="FILE", help="write JSON (to stdout if no FILE)")
    s.add_argument("--sarif", metavar="FILE", help="write SARIF 2.1.0 for GitHub code scanning")
    s.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    s.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="exit 1 if any finding is at least this severe (default: high)",
    )
    s.add_argument(
        "--min-severity",
        choices=("info", "low", "medium", "high", "critical"),
        default="low",
        help="lowest severity shown in the terminal table (files always get everything)",
    )
    s.add_argument(
        "--unpinned",
        choices=UNPINNED_MODES,
        default="skip",
        help="for requirements without an exact pin: skip (default), check the oldest allowed "
        "release (floor) or the newest allowed release (latest)",
    )
    s.add_argument("--offline", action="store_true", help="use only the local cache, no network")
    s.add_argument("--no-cache", action="store_true", help="do not read or write the on-disk cache")
    s.add_argument("--cache-dir", metavar="DIR", help="cache folder (default: the user cache folder)")
    s.add_argument(
        "--ttl", type=_non_negative_float, default=24.0, metavar="HOURS", help="cache lifetime (default 24)"
    )
    s.add_argument(
        "--timeout", type=_positive_float, default=15.0, metavar="SECONDS", help="per-request timeout"
    )
    s.add_argument("--workers", type=_workers, default=8, help="parallel PyPI/OSV requests (1-32, default 8)")
    s.add_argument("--no-osv", action="store_true", help="skip the vulnerability check")
    s.add_argument("--no-pypi", action="store_true", help="skip PyPI metadata checks")
    s.add_argument("--no-typosquat", action="store_true", help="skip the typosquat check")
    s.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="exit 0 instead of 3 when some lookups failed (the report still lists them)",
    )
    s.add_argument(
        "--color", choices=("auto", "always", "never"), default="auto", help="colour the terminal table"
    )

    n = sub.add_parser("name", help="check package names for typosquat suspicion only (no network)")
    n.add_argument("names", nargs="+", metavar="NAME")

    c = sub.add_parser("cache", help="show or clear the local cache")
    c.add_argument("action", choices=("info", "clear"))
    c.add_argument("--cache-dir", metavar="DIR")
    return p


def _write(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
        return
    try:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    except OSError as exc:
        raise InputError(f"could not write {path}: {exc.strerror or exc}") from None


def _use_color(choice: str) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def cmd_scan(args: argparse.Namespace) -> int:
    from .reports import html as html_report
    from .reports import json_out, sarif, text

    stdin_text = None
    if "-" in args.paths:
        if args.paths.count("-") > 1:
            raise InputError("'-' (stdin) can only be given once")
        stdin_text = decode_text(sys.stdin.buffer.read(10 * 1024 * 1024 + 1), "stdin")
    opts = ScanOptions(
        fmt=args.format,
        offline=args.offline,
        use_cache=not args.no_cache,
        cache_dir=args.cache_dir,
        ttl_hours=args.ttl,
        unpinned=args.unpinned,
        osv=not args.no_osv,
        pypi=not args.no_pypi,
        typosquat=not args.no_typosquat,
        timeout=args.timeout,
        workers=args.workers,
    )
    report = scan(args.paths, opts, stdin_text=stdin_text)
    if args.sarif:
        _write(args.sarif, sarif.render(report))
    if args.html:
        _write(args.html, html_report.render(report))
    if args.json:
        _write(args.json, json_out.render(report))
    if args.json != "-":
        sys.stdout.write(
            text.render(
                report, color=_use_color(args.color), min_severity=Severity.from_label(args.min_severity)
            )
        )
    for err in report.errors:
        print(f"lockguard: warning: {err}", file=sys.stderr)
    if report.fails(Severity.from_label(args.fail_on)):
        return EXIT_FINDINGS
    if report.errors and not args.allow_incomplete:
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_name(args: argparse.Namespace) -> int:
    from .reports.text import clean
    from .typosquat import check_name

    flagged = 0
    for name in args.names:
        sus = check_name(name)
        if sus:
            flagged += 1
            print(f"SUSPICIOUS  {clean(sus.explain())}")
        else:
            print(f"ok          {clean(name)}")
    return EXIT_FINDINGS if flagged else EXIT_OK


def cmd_cache(args: argparse.Namespace) -> int:
    cache = Cache.open_default(24 * 3600, args.cache_dir)
    try:
        if args.action == "clear":
            print(f"removed {cache.clear()} cached entries from {cache.path}")
        else:
            st = cache.stats()
            print(f"cache: {st['path']}\nentries: {st['entries']}\nsize: {st['bytes']:,} bytes")
    finally:
        cache.close()
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            # A Windows console may not be able to show every character in a package name.
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    try:
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "name":
            return cmd_name(args)
        return cmd_cache(args)
    except InputError as exc:
        print(f"lockguard: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("lockguard: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
