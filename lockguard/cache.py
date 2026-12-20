"""A tiny sqlite key/value cache with a time-to-live.

Network answers (OSV advisories, PyPI metadata) are stored as JSON text so a
second run is fast and ``--offline`` can work from the cache alone. Only the
small summaries lockguard needs are stored, not whole API responses.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path


def default_cache_dir() -> Path:
    """The per-user cache folder for this operating system."""
    env = os.environ.get("LOCKGUARD_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "lockguard" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "lockguard"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "lockguard"


class Cache:
    """sqlite-backed cache. ``get`` returns None for missing or expired keys."""

    def __init__(self, path: Path | str | None, ttl_seconds: float = 24 * 3600) -> None:
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        if path is None:
            self._db = sqlite3.connect(":memory:", check_same_thread=False)
            self.path = None
        else:
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(str(p), check_same_thread=False, timeout=10)
            self.path = p
        with self._lock:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS cache ("
                " key TEXT PRIMARY KEY, value TEXT NOT NULL, stored REAL NOT NULL)"
            )
            self._db.commit()

    @classmethod
    def open_default(cls, ttl_seconds: float, cache_dir: Path | str | None = None) -> Cache:
        folder = Path(cache_dir) if cache_dir else default_cache_dir()
        return cls(folder / "cache.sqlite3", ttl_seconds)

    def get(self, key: str, allow_stale: bool = False):
        with self._lock:
            row = self._db.execute("SELECT value, stored FROM cache WHERE key = ?", (key,)).fetchone()
        if row is None:
            return None
        value, stored = row
        if not allow_stale and time.time() - stored > self.ttl:
            return None
        return json.loads(value)

    def set(self, key: str, value) -> None:
        text = json.dumps(value, separators=(",", ":"), sort_keys=True)
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO cache (key, value, stored) VALUES (?, ?, ?)",
                (key, text, time.time()),
            )
            self._db.commit()

    def clear(self) -> int:
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
            self._db.execute("DELETE FROM cache")
            self._db.commit()
        return int(n)

    def stats(self) -> dict:
        with self._lock:
            n, oldest, newest = self._db.execute(
                "SELECT COUNT(*), MIN(stored), MAX(stored) FROM cache"
            ).fetchone()
        size = self.path.stat().st_size if self.path and self.path.exists() else 0
        return {
            "path": str(self.path) if self.path else ":memory:",
            "entries": int(n),
            "oldest": oldest,
            "newest": newest,
            "bytes": size,
        }

    def close(self) -> None:
        with self._lock:
            self._db.close()
