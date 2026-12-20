"""Parsing edge cases. All requirement files here are synthetic test inputs."""

from __future__ import annotations

import os

import pytest

from lockguard.parsers import (
    InputError,
    RequirementError,
    detect_format,
    parse_file,
    parse_requirement,
    read_text,
    split_lines,
)


def names(result):
    return [d.name for d in result.dependencies]


def rules(result):
    return [f.rule for f in result.findings]


# --------------------------------------------------------------------------- PEP 508


@pytest.mark.parametrize(
    "text,name,extras,spec,marker",
    [
        ("requests==2.31.0", "requests", (), "==2.31.0", ""),
        ("Requests [security, socks] >= 2.0, <3", "Requests", ("security", "socks"), ">= 2.0, <3", ""),
        ('pywin32==306; sys_platform == "win32"', "pywin32", (), "==306", 'sys_platform == "win32"'),
        ("foo (>=1.0)", "foo", (), ">=1.0", ""),
        ("zope.interface", "zope.interface", (), "", ""),
        (
            "a_b-c.d[x]~=1.4.2 ; python_version >= '3.8' and (os_name == 'nt' or extra == \"t\")",
            "a_b-c.d",
            ("x",),
            "~=1.4.2",
            "python_version >= '3.8' and (os_name == 'nt' or extra == \"t\")",
        ),
    ],
)
def test_parse_requirement_valid(text, name, extras, spec, marker):
    r = parse_requirement(text)
    assert (r["name"], r["extras"], r["specifier"], r["marker"]) == (name, extras, spec, marker)


def test_parse_requirement_direct_url_with_marker():
    r = parse_requirement("pkg @ https://example.com/pkg-1.0.tar.gz ; python_version < '3.12'")
    assert r["url"] == "https://example.com/pkg-1.0.tar.gz"
    assert r["marker"] == "python_version < '3.12'"


@pytest.mark.parametrize(
    "text",
    [
        "==1.0",  # no name
        "foo[bar",  # unclosed extras
        "foo >= banana",  # bad version
        "foo ==1.0 ;",  # empty marker
        "foo; bogus_var == '1'",  # unknown marker variable
        "foo; (python_version > '3'",  # unbalanced paren
        "foo @",  # missing URL
        "foo ~= 1",  # ~= needs two parts
        "foo >=1.*",  # wildcard with >=
    ],
)
def test_parse_requirement_invalid(text):
    with pytest.raises(RequirementError):
        parse_requirement(text)


# --------------------------------------------------------------------------- requirements.txt


def test_pins_comments_and_blank_lines(write):
    p = write(
        "requirements.txt",
        "# top comment\n\nrequests==2.31.0  # inline comment\n   \nflask>=2\nclick\n",
    )
    r = parse_file(p)
    assert names(r) == ["requests", "flask", "click"]
    req, flask, click = r.dependencies
    assert req.version == "2.31.0" and req.line == 3
    assert flask.version is None and flask.specifier == ">=2"
    assert click.specifier == "" and click.line == 6


def test_crlf_and_bom(write):
    p = write("requirements.txt", b"\xef\xbb\xbfrequests==2.31.0\r\nidna==3.7\r\n")
    r = parse_file(p)
    assert names(r) == ["requests", "idna"]  # BOM does not stick to the first name
    assert [d.line for d in r.dependencies] == [1, 2]
    assert r.dependencies[1].version == "3.7"


def test_old_mac_cr_line_endings(write):
    p = write("requirements.txt", b"a==1\rb==2\r")
    assert names(parse_file(p)) == ["a", "b"]


def test_markers_extras_and_hashes(write):
    p = write(
        "requirements.txt",
        'uvicorn[standard]==0.30.0 ; python_version >= "3.8" \\\n'
        "    --hash=sha256:aaa \\\n"
        "    --hash=sha256:bbb\n"
        "colorama==0.4.6; sys_platform == 'win32'\n",
    )
    r = parse_file(p)
    uv, col = r.dependencies
    assert uv.extras == ("standard",)
    assert uv.marker == 'python_version >= "3.8"'
    assert uv.hashes == ("sha256:aaa", "sha256:bbb")
    assert uv.line == 1  # continuation keeps the first line number
    assert col.line == 4 and col.marker == "sys_platform == 'win32'"


def test_url_editable_and_path_lines_are_not_checked(write):
    p = write(
        "requirements.txt",
        "-e git+https://github.com/org/proj.git@v1#egg=proj\n"
        "pkg @ https://example.com/pkg-1.0-py3-none-any.whl\n"
        "https://files.example.com/thing-2.0.tar.gz\n"
        "./local/package\n"
        "C:\\wheels\\winpkg-1.0-py3-none-any.whl\n",
    )
    r = parse_file(p)
    kinds = [(d.name, d.kind) for d in r.dependencies]
    assert kinds == [
        ("proj", "editable"),
        ("pkg", "url"),
        ("thing", "url"),
        ("", "url"),
        ("winpkg", "url"),
    ]
    assert not any(d.checkable for d in r.dependencies)


def test_url_fragment_is_not_a_comment(write):
    p = write("requirements.txt", "git+https://example.com/x.git#egg=xpkg\n")
    assert parse_file(p).dependencies[0].name == "xpkg"


def test_invalid_lines_become_findings_not_crashes(write):
    p = write("requirements.txt", "good==1.0\nthis is not valid!!\n==2\nalso-good\n")
    r = parse_file(p)
    assert names(r) == ["good", "also-good"]
    assert rules(r) == ["unparseable-line", "unparseable-line"]
    assert [f.line for f in r.findings] == [2, 3]


def test_index_options(write):
    p = write(
        "requirements.txt",
        "--index-url https://pypi.org/simple\n"
        "--extra-index-url https://private.example.com/simple\n"
        "--trusted-host private.example.com\n"
        "--pre\n--weird-option\nrequests\n",
    )
    r = parse_file(p)
    assert names(r) == ["requests"]
    assert sorted(rules(r)) == ["extra-index-url", "trusted-host", "unknown-option"]


def test_includes_relative_to_including_file(write, tmp_path):
    write("reqs/base.txt", "idna==3.7\n")
    write("reqs/sub/extra.txt", "-r ../base.txt\nflask==3.0.0\n")
    top = write("requirements.txt", "-r reqs/sub/extra.txt\n--requirement=reqs/base.txt\nclick==8.1.7\n")
    r = parse_file(top)
    assert names(r) == ["idna", "flask", "click"]  # base.txt read once despite two includes
    assert r.dependencies[0].file.endswith(os.path.join("reqs", "base.txt"))
    assert len(r.files) == 3


def test_include_cycle_is_reported_and_stops(write):
    a = write("a.txt", "-r b.txt\nalpha==1\n")
    write("b.txt", "-r a.txt\nbeta==1\n")
    r = parse_file(a)
    assert names(r) == ["beta", "alpha"]
    cycle = [f for f in r.findings if f.rule == "include-cycle"]
    assert len(cycle) == 1 and "a.txt -> b.txt -> a.txt" in cycle[0].title


def test_self_include(write):
    p = write("self.txt", "-r self.txt\nx==1\n")
    r = parse_file(p)
    assert names(r) == ["x"]
    assert rules(r) == ["include-cycle"]


def test_missing_and_url_includes(write):
    p = write("r.txt", "-r nope.txt\n-r https://example.com/r.txt\n-c ${CONSTRAINTS}\n-r\nok==1\n")
    r = parse_file(p)
    assert names(r) == ["ok"]
    assert rules(r) == ["bad-include", "include-not-followed", "include-not-followed", "bad-include"]


def test_constraint_file_entries_are_grouped(write):
    write("c.txt", "urllib3==1.26.4\n")
    p = write("r.txt", "-c c.txt\nrequests\n")
    r = parse_file(p)
    assert [(d.name, d.group) for d in r.dependencies] == [("urllib3", "constraints"), ("requests", "")]


def test_freeze_format_does_not_follow_includes(write):
    write("other.txt", "x==1\n")
    p = write("freeze.txt", "-r other.txt\ncertifi==2024.8.30\n")
    r = parse_file(p, fmt="freeze")
    assert names(r) == ["certifi"]
    assert rules(r) == ["include-not-followed"]


def test_pip_freeze_output(write):
    text = (
        "# Editable install with no version control (mypkg==0.1)\n"
        "-e /home/user/mypkg\n"
        "attrs==23.2.0\n"
        "mylib @ file:///tmp/mylib-1.0-py3-none-any.whl\n"
        "urllib3===1.26.4\n"
    )
    r = parse_file(write("freeze.txt", text), fmt="freeze")
    assert [(d.name, d.kind, d.version) for d in r.dependencies] == [
        ("mypkg", "editable", None),
        ("attrs", "registry", "23.2.0"),
        ("mylib", "url", None),
        ("urllib3", "registry", "1.26.4"),
    ]


def test_unicode_and_emoji_lines(write):
    p = write("r.txt", "# dépendances 🚀\nrequests==2.31.0 # ✓ ok\nnümpy==1.0\n")
    r = parse_file(p)
    assert names(r) == ["requests"]
    assert rules(r) == ["unparseable-line"]


def test_empty_and_comment_only_files(write):
    assert parse_file(write("empty.txt", "")).dependencies == []
    assert parse_file(write("c.txt", "# nothing\n\n   \n")).dependencies == []


def test_huge_file_parses_quickly(write):
    lines = "".join(f"package-{i}=={i % 50}.{i % 7}.0\n" for i in range(20000))
    r = parse_file(write("big.txt", lines))
    assert len(r.dependencies) == 20000
    assert r.dependencies[-1].line == 20000


def test_trailing_backslash_at_end_of_file(write):
    r = parse_file(write("r.txt", "requests==2.31.0 \\"))
    assert names(r) == ["requests"]


# --------------------------------------------------------------------------- reading errors


def test_missing_file():
    with pytest.raises(InputError, match="file not found"):
        read_text("definitely/not/here.txt")


def test_directory_is_rejected(tmp_path):
    with pytest.raises(InputError, match="folder"):
        read_text(str(tmp_path))


def test_binary_file_is_rejected(write):
    with pytest.raises(InputError, match="binary"):
        read_text(write("x.txt", b"\x00\x01\x02PK"))


def test_non_utf8_is_rejected(write):
    with pytest.raises(InputError, match="UTF-8"):
        read_text(write("x.txt", b"caf\xe9==1\n"))


def test_size_cap(write):
    with pytest.raises(InputError, match="larger than"):
        read_text(write("x.txt", b"a==1\n" * 1000), max_bytes=100)


@pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="POSIX non-root only"
)
def test_permission_denied(write):
    p = write("secret.txt", "a==1\n")
    os.chmod(p, 0)
    try:
        with pytest.raises(InputError, match="permission denied"):
            read_text(p)
    finally:
        os.chmod(p, 0o600)


def test_split_lines_only_on_real_newlines():
    assert split_lines("a\x0cb\nc\r\nd\re") == ["a\x0cb", "c", "d", "e"]


# --------------------------------------------------------------------------- pyproject / locks


PYPROJECT = """\
[project]
name = "demo"
dependencies = [
    "fastapi>=0.110",
    'httpx[http2]>=0.27; python_version >= "3.11"',
    "not a valid dep !!",
]

[project.optional-dependencies]
dev = ["pytest>=8", "ruff==0.6.0"]

[dependency-groups]
docs = ["sphinx", {include-group = "dev"}]

[tool.poetry.dependencies]
python = "^3.11"
"""


def test_pyproject(write):
    r = parse_file(write("pyproject.toml", PYPROJECT, newline="\r\n"))
    got = [(d.name, d.group, d.line, d.version) for d in r.dependencies]
    assert got == [
        ("fastapi", "", 4, None),
        ("httpx", "", 5, None),
        ("pytest", "extra:dev", 10, None),
        ("ruff", "extra:dev", 10, "0.6.0"),
        ("sphinx", "group:docs", 13, None),
    ]
    assert r.dependencies[1].extras == ("http2",)
    assert sorted(rules(r)) == ["poetry-section", "unparseable-line"]


def test_pyproject_invalid_toml(write):
    r = parse_file(write("pyproject.toml", "[project\nname = 1\n"))
    assert rules(r) == ["bad-toml"]


def test_pyproject_without_dependencies(write):
    r = parse_file(write("pyproject.toml", "[project]\nname = 'x'\n"))
    assert r.dependencies == [] and rules(r) == ["no-dependencies"]


POETRY_LOCK = """\
# This file is automatically @generated by Poetry 1.8.3 and should not be changed by hand.

[[package]]
name = "certifi"
version = "2024.8.30"
description = "Python package for providing Mozilla's CA Bundle."
optional = false
python-versions = ">=3.6"
files = [
    {file = "certifi-2024.8.30-py3-none-any.whl", hash = "sha256:922820b53db7a7257ffbda3f597266d435245903d80737e34f8a45ff3e3230d8"},
]

[[package]]
name = "mylib"
version = "0.1.0"
description = ""
optional = false
python-versions = "*"
files = []

[package.source]
type = "git"
url = "https://github.com/org/mylib.git"
reference = "HEAD"
resolved_reference = "abc"

[[package]]
name = "Jinja2"
version = "2.11.3"
description = ""
optional = false
python-versions = "*"
files = []

[metadata]
lock-version = "2.0"
python-versions = "^3.11"
content-hash = "deadbeef"
"""


def test_poetry_lock(write):
    r = parse_file(write("poetry.lock", POETRY_LOCK))
    got = [(d.name, d.version, d.kind, d.line, len(d.hashes)) for d in r.dependencies]
    assert got == [
        ("certifi", "2024.8.30", "registry", 4, 1),
        ("mylib", "0.1.0", "url", 14, 0),
        ("Jinja2", "2.11.3", "registry", 28, 0),
    ]


UV_LOCK = """\
version = 1
revision = 2
requires-python = ">=3.11"

[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "idna" }]

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/idna-3.7.tar.gz", hash = "sha256:028ff3aadf0609c1fd278d8ea3089299412a7a8b9bd005dd08b9f8285bcb5cfc", size = 1 }
wheels = [
    { url = "https://files.pythonhosted.org/idna-3.7-py3-none-any.whl", hash = "sha256:82fee1fc78add43492d3a1898bfa6d8a904cc97d8427f683ed8e798d07761aa0", size = 1 },
]

[[package]]
name = "internal-lib"
version = "1.2.0"
source = { registry = "https://pkgs.example.com/simple" }
"""


def test_uv_lock(write):
    r = parse_file(write("uv.lock", UV_LOCK))
    got = [(d.name, d.version, d.kind, d.line, len(d.hashes), d.source) for d in r.dependencies]
    assert got == [
        ("demo", "0.1.0", "project", 6, 0, ""),
        ("idna", "3.7", "registry", 12, 2, ""),
        ("internal-lib", "1.2.0", "registry", 21, 0, "https://pkgs.example.com/simple"),
    ]


def test_detect_format_by_name_and_content():
    assert detect_format("x/pyproject.toml") == "pyproject"
    assert detect_format("C:\\proj\\poetry.lock") == "poetry-lock"
    assert detect_format("uv.lock") == "uv-lock"
    assert detect_format("requirements-dev.txt") == "requirements"
    assert detect_format("-", UV_LOCK) == "uv-lock"
    assert detect_format("-", POETRY_LOCK) == "poetry-lock"
    assert detect_format("-", PYPROJECT) == "pyproject"
    assert detect_format("-", "requests==1\n") == "requirements"


def test_unknown_format_is_an_input_error(write):
    with pytest.raises(InputError, match="unknown format"):
        parse_file(write("r.txt", "a==1\n"), fmt="setup.py")
