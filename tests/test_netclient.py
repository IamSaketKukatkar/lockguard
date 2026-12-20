import io
import json
import urllib.error
from email.message import Message

import pytest

from lockguard.netclient import USER_AGENT, HttpClient, NetworkError, _parse_retry_after


class Resp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def http_error(code, retry_after=None):
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://pypi.org/x", code, "err", headers, io.BytesIO(b""))


def scripted(*answers):
    seen = []

    def opener(req, timeout):
        seen.append((req, timeout))
        a = answers[len(seen) - 1]
        if isinstance(a, BaseException):
            raise a
        return Resp(a)

    return opener, seen


def test_success_sends_user_agent_and_timeout():
    opener, seen = scripted(json.dumps({"ok": 1}).encode())
    c = HttpClient(timeout=7, opener=opener, sleep=lambda s: None)
    assert c.get_json("https://pypi.org/pypi/x/json") == (200, {"ok": 1})
    req, timeout = seen[0]
    assert timeout == 7 and req.get_header("User-agent") == USER_AGENT
    assert USER_AGENT.startswith("lockguard/")


def test_429_honours_retry_after_then_succeeds():
    sleeps = []
    opener, _seen = scripted(http_error(429, "3"), b'{"a": 2}')
    c = HttpClient(opener=opener, sleep=sleeps.append, backoff=0.5)
    assert c.get_json("https://api.osv.dev/v1/vulns/X") == (200, {"a": 2})
    assert sleeps == [3.0]


def test_retry_after_is_capped():
    sleeps = []
    opener, _ = scripted(http_error(429, "86400"), b"{}")
    HttpClient(opener=opener, sleep=sleeps.append).get_json("https://pypi.org/a")
    assert sleeps == [30.0]


def test_timeouts_retry_with_backoff_then_fail():
    sleeps = []
    opener, seen = scripted(
        TimeoutError(), TimeoutError(), urllib.error.URLError(TimeoutError()), TimeoutError()
    )
    c = HttpClient(retries=3, backoff=0.5, opener=opener, sleep=sleeps.append)
    with pytest.raises(NetworkError, match="timed out after 4 tries"):
        c.get_json("https://pypi.org/a")
    assert sleeps == [0.5, 1.0, 2.0] and len(seen) == 4


def test_5xx_retries_but_4xx_does_not():
    opener, seen = scripted(http_error(503), b"{}")
    assert HttpClient(opener=opener, sleep=lambda s: None).get_json("https://pypi.org/a")[0] == 200
    opener, seen = scripted(http_error(403))
    with pytest.raises(NetworkError, match="HTTP 403"):
        HttpClient(opener=opener, sleep=lambda s: None).get_json("https://pypi.org/a")
    assert len(seen) == 1


def test_404_is_an_answer_not_an_error():
    opener, _seen = scripted(http_error(404))
    assert HttpClient(opener=opener).get_json("https://pypi.org/pypi/nope/json") == (404, None)


def test_allowlist_and_https_only():
    c = HttpClient(opener=lambda *a, **k: pytest.fail("must not connect"))
    with pytest.raises(NetworkError, match="non-https"):
        c.get_json("http://pypi.org/pypi/x/json")
    with pytest.raises(NetworkError, match="allowlist"):
        c.get_json("https://evil.example.com/pypi/x/json")
    with pytest.raises(NetworkError, match="allowlist"):
        c.get_json("https://pypi.org.evil.com/x")


def test_response_size_cap():
    opener, _ = scripted(b"x" * 101)
    with pytest.raises(NetworkError, match="larger than"):
        HttpClient(max_bytes=100, opener=opener).get_json("https://pypi.org/a")


def test_invalid_json():
    opener, _ = scripted(b"<html>oops</html>")
    with pytest.raises(NetworkError, match="not valid JSON"):
        HttpClient(opener=opener).get_json("https://pypi.org/a")


def test_connection_errors_retry():
    opener, seen = scripted(ConnectionResetError("reset"), urllib.error.URLError("dns fail"))
    with pytest.raises(NetworkError, match="dns fail"):
        HttpClient(retries=1, opener=opener, sleep=lambda s: None).post_json(
            "https://api.osv.dev/v1/querybatch", {}
        )
    assert seen[0][0].get_header("Content-type") == "application/json"


def test_parse_retry_after_http_date():
    assert _parse_retry_after("Wed, 21 Oct 2015 07:28:10 GMT", now=1445412480.0) == 10.0
    assert _parse_retry_after("soon") is None
    assert _parse_retry_after(None) is None
