"""CLI behaviour and exit codes. Network is replaced by a fake client."""

import io
import json
import sys

import pytest
from conftest import JINJA2_PAGE, FakeClient, load, osv_batch_answer

from lockguard import cli, osv, pypi, scanner


@pytest.fixture
def fake_net(monkeypatch, tmp_path):
    routes = {
        "POST " + osv.OSV_BATCH_URL: osv_batch_answer({("jinja2", "2.11.3"): ["GHSA-h5c8-rqwp-cp95"]}),
        osv.OSV_VULN_URL + "GHSA-h5c8-rqwp-cp95": (200, load("osv_vuln_GHSA-h5c8-rqwp-cp95.json")),
        pypi.PYPI_URL + "requests/json": (200, load("pypi_requests_trimmed.json")),
        pypi.PYPI_URL + "jinja2/json": (200, JINJA2_PAGE),
    }
    client = FakeClient(routes)
    real_scan = scanner.scan

    def fake_scan(paths, opts=None, **kw):
        kw.setdefault("client", None if opts.offline else client)
        return real_scan(paths, opts, **kw)

    monkeypatch.setattr(cli, "scan", fake_scan)
    monkeypatch.setenv("LOCKGUARD_CACHE_DIR", str(tmp_path / "cache"))
    return client


def run(capsys, *argv):
    code = cli.main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and "lockguard 0.1.0" in capsys.readouterr().out


def test_no_command_is_usage_error(capsys):
    assert cli.main([]) == 2


def test_clean_scan_exits_zero(fake_net, write, capsys):
    p = write("requirements.txt", "requests==2.32.3\n")
    code, out, err = run(capsys, "scan", p)
    assert code == 0 and "Summary:" in out and err == ""


def test_fail_on_gate(fake_net, write, capsys):
    p = write("requirements.txt", "jinja2==2.11.3\n")  # one MEDIUM advisory (CVSS 5.4)
    assert run(capsys, "scan", p)[0] == 0  # default gate: high
    assert run(capsys, "scan", p, "--fail-on", "medium")[0] == 1
    assert run(capsys, "scan", p, "--fail-on", "critical")[0] == 0


def test_outputs_written(fake_net, write, tmp_path, capsys):
    p = write("requirements.txt", "jinja2==2.11.3\n")
    s, h, j = tmp_path / "o.sarif", tmp_path / "o.html", tmp_path / "o.json"
    code, _out, _ = run(capsys, "scan", p, "--sarif", str(s), "--html", str(h), "--json", str(j))
    assert code == 0
    assert json.loads(s.read_text())["version"] == "2.1.0"
    assert h.read_text().startswith("<!DOCTYPE html>")
    assert json.loads(j.read_text())["findings"]


def test_json_to_stdout_replaces_table(fake_net, write, capsys):
    p = write("requirements.txt", "requests==2.32.3\n")
    _code, out, _ = run(capsys, "scan", p, "--json")
    assert json.loads(out)["tool"] == "lockguard"


def test_missing_file_is_exit_2_with_one_line(fake_net, capsys):
    code, _out, err = run(capsys, "scan", "nope/requirements.txt")
    assert code == 2 and err.strip() == "lockguard: error: file not found: nope/requirements.txt"
    assert "Traceback" not in err


def test_unwritable_output_is_exit_2(fake_net, write, tmp_path, capsys):
    p = write("requirements.txt", "requests==2.32.3\n")
    code, _, err = run(capsys, "scan", p, "--sarif", str(tmp_path / "no" / "such" / "dir" / "x.sarif"))
    assert code == 2 and "could not write" in err


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "r.txt", "--fail-on", "severe"],
        ["scan", "r.txt", "--workers", "0"],
        ["scan", "r.txt", "--workers", "lots"],
        ["scan", "r.txt", "--timeout", "-1"],
        ["scan", "r.txt", "--ttl", "nan"],
        ["scan", "r.txt", "--format", "setup.py"],
        ["scan"],
    ],
)
def test_invalid_cli_values(args, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(args)
    assert e.value.code == 2


def test_offline_cache_miss_is_exit_3(fake_net, write, capsys):
    p = write("requirements.txt", "jinja2==2.11.3\n")
    code, _, err = run(capsys, "scan", p, "--offline")
    assert code == 3 and "offline" in err
    assert run(capsys, "scan", p, "--offline", "--allow-incomplete")[0] == 0


def test_offline_after_online_run(fake_net, write, capsys):
    p = write("requirements.txt", "jinja2==2.11.3\n")
    assert run(capsys, "scan", p)[0] == 0
    code, out, err = run(capsys, "scan", p, "--offline", "--fail-on", "medium")
    assert code == 1 and "GHSA-h5c8-rqwp-cp95" in out and err == ""


def test_stdin(fake_net, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"reqeusts==1.0\r\n")))
    code, out, _ = run(capsys, "scan", "-", "--no-pypi", "--no-osv", "--fail-on", "medium")
    assert code == 1 and "looks like a misspelling of requests" in out


def test_keyboard_interrupt_is_130(monkeypatch, capsys, write):
    def boom(*a, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan", boom)
    assert cli.main(["scan", write("r.txt", "a==1\n")]) == 130


def test_name_command(capsys):
    code, out, _ = run(capsys, "name", "requests", "reqeusts")
    assert code == 1
    assert out.splitlines()[0].startswith("ok") and "SUSPICIOUS" in out.splitlines()[1]


def test_cache_info_and_clear(tmp_path, capsys):
    code, out, _ = run(capsys, "cache", "info", "--cache-dir", str(tmp_path))
    assert code == 0 and "entries: 0" in out
    code, out, _ = run(capsys, "cache", "clear", "--cache-dir", str(tmp_path))
    assert code == 0 and "removed 0" in out


def test_stdin_twice_is_usage_error(fake_net, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"a==1\n")))
    code, _, err = run(capsys, "scan", "-", "-")
    assert code == 2 and "only be given once" in err
