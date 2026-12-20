"""Shared helpers. Tests never touch the network: FakeClient serves saved fixtures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lockguard.cache import Cache
from lockguard.netclient import HttpClient, NetworkError

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return json.loads((FIXTURES / name).read_text("utf-8"))


class FakeClient(HttpClient):
    """An HttpClient whose answers come from a dict instead of the internet.

    ``routes`` maps a URL (GET) or ``"POST " + URL`` to either a (status, body)
    tuple, an Exception to raise, or a callable taking the request body.
    """

    def __init__(self, routes: dict):
        super().__init__(retries=0)
        self.routes = routes
        self.calls: list[tuple[str, object]] = []

    def _answer(self, key: str, body):
        self.calls.append((key, body))
        self.requests_made += 1
        self.check_url(key.split(" ", 1)[-1])
        if key not in self.routes:
            return 404, None
        value = self.routes[key]
        if callable(value) and not isinstance(value, Exception):
            value = value(body)
        if isinstance(value, Exception):
            raise value
        return value

    def get_json(self, url):
        return self._answer(url, None)

    def post_json(self, url, body):
        return self._answer("POST " + url, body)


# Synthetic, hand-written minimal PyPI project page for jinja2 (two releases).
JINJA2_PAGE = {
    "info": {"name": "Jinja2", "project_urls": {"Source": "https://github.com/pallets/jinja/"}},
    "releases": {
        "2.11.3": [{"upload_time_iso_8601": "2021-01-31T16:33:09Z", "yanked": False}],
        "3.1.6": [{"upload_time_iso_8601": "2025-03-05T20:05:00Z", "yanked": False}],
    },
}


def osv_batch_answer(mapping: dict):
    """Build a querybatch responder from {(name, version): [ids]}."""

    def respond(body):
        results = []
        for q in body["queries"]:
            ids = mapping.get((q["package"]["name"], q["version"]), [])
            results.append(
                {"vulns": [{"id": i, "modified": "2026-12-01T00:00:00Z"} for i in ids]} if ids else {}
            )
        return 200, {"results": results}

    return respond


@pytest.fixture
def mem_cache():
    c = Cache(None, ttl_seconds=3600)
    yield c
    c.close()


@pytest.fixture
def write(tmp_path):
    """Write a file (bytes or text) under tmp_path and return its path as str."""

    def _write(name: str, content, newline: str | None = None) -> str:
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            if newline:
                content = content.replace("\n", newline)
            p.write_bytes(content.encode("utf-8"))
        return str(p)

    return _write


__all__ = ["FIXTURES", "JINJA2_PAGE", "FakeClient", "NetworkError", "load", "osv_batch_answer"]
