"""A careful HTTPS JSON client built on ``urllib``.

Rules it enforces on every request:
* https only, and only to hosts in ``ALLOWED_HOSTS``;
* a timeout on every request;
* a cap on response size (so a broken server cannot fill memory);
* bounded retries with exponential backoff for timeouts, 429 and 5xx,
  honouring the server's ``Retry-After`` header (capped).
"""

from __future__ import annotations

import email.utils
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from . import __version__

ALLOWED_HOSTS = frozenset({"api.osv.dev", "pypi.org"})
USER_AGENT = f"lockguard/{__version__}"
MAX_RESPONSE_BYTES = 32 * 1024 * 1024  # biggest PyPI project JSON pages are a few MB
MAX_RETRY_AFTER = 30.0


class NetworkError(Exception):
    """A request failed for good (after retries) or was not allowed."""


def _parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    return max(0.0, when.timestamp() - (now if now is not None else time.time()))


class HttpClient:
    def __init__(
        self,
        timeout: float = 15.0,
        retries: int = 3,
        backoff: float = 0.5,
        max_bytes: int = MAX_RESPONSE_BYTES,
        opener: Callable | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.max_bytes = max_bytes
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep
        self.requests_made = 0

    @staticmethod
    def check_url(url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            raise NetworkError(f"refusing non-https URL: {url}")
        if parts.hostname not in ALLOWED_HOSTS:
            raise NetworkError(f"refusing request to host not on the allowlist: {parts.hostname}")

    def get_json(self, url: str) -> tuple[int, object]:
        return self._request(url, None)

    def post_json(self, url: str, body: object) -> tuple[int, object]:
        return self._request(url, json.dumps(body).encode("utf-8"))

    def _request(self, url: str, data: bytes | None) -> tuple[int, object]:
        """Return (status, parsed JSON). 404 returns (404, None) without retrying."""
        self.check_url(url)
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        last_error = "unknown error"
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers)
            wait: float | None = None
            try:
                self.requests_made += 1
                # check_url above has already enforced https and the host allowlist.
                with self._open(req, timeout=self.timeout) as resp:
                    status = getattr(resp, "status", 200)
                    body = resp.read(self.max_bytes + 1)
                if len(body) > self.max_bytes:
                    raise NetworkError(f"response from {url} is larger than {self.max_bytes} bytes")
                try:
                    return status, json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise NetworkError(f"response from {url} is not valid JSON") from None
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return 404, None
                last_error = f"HTTP {exc.code}"
                if exc.code != 429 and exc.code < 500:
                    raise NetworkError(f"{url} answered HTTP {exc.code}") from None
                wait = _parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            except TimeoutError:
                last_error = "timed out"
            except urllib.error.URLError as exc:
                reason = exc.reason
                last_error = "timed out" if isinstance(reason, TimeoutError) else str(reason)
            except ConnectionError as exc:
                last_error = str(exc) or exc.__class__.__name__
            if attempt == self.retries:
                break
            delay = self.backoff * (2**attempt)
            if wait is not None:
                delay = max(delay, min(wait, MAX_RETRY_AFTER))
            self._sleep(delay)
        raise NetworkError(
            f"{urllib.parse.urlsplit(url).hostname}: {last_error} after {self.retries + 1} tries"
        )
