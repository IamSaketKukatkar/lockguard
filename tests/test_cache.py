import time

from lockguard.cache import Cache, default_cache_dir


def test_round_trip_and_ttl(tmp_path):
    c = Cache(tmp_path / "c.sqlite3", ttl_seconds=60)
    c.set("k", {"a": [1, 2], "u": "ünïcode ✓"})
    assert c.get("k") == {"a": [1, 2], "u": "ünïcode ✓"}
    c.ttl = -1
    assert c.get("k") is None  # expired
    assert c.get("k", allow_stale=True) == {"a": [1, 2], "u": "ünïcode ✓"}
    assert c.stats()["entries"] == 1
    assert c.clear() == 1 and c.get("k", allow_stale=True) is None
    c.close()


def test_persists_between_instances(tmp_path):
    a = Cache(tmp_path / "c.sqlite3")
    a.set("x", 1)
    a.close()
    b = Cache(tmp_path / "c.sqlite3")
    assert b.get("x") == 1
    b.close()


def test_hostile_keys_are_parameterised(tmp_path):
    c = Cache(tmp_path / "c.sqlite3")
    key = "pypi:x'); DROP TABLE cache; --"
    c.set(key, True)
    assert c.get(key) is True and c.stats()["entries"] == 1
    c.close()


def test_default_dir_respects_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCKGUARD_CACHE_DIR", str(tmp_path))
    assert default_cache_dir() == tmp_path


def test_stored_time_is_recent(tmp_path):
    c = Cache(tmp_path / "c.sqlite3")
    c.set("t", 0)
    assert time.time() - c.stats()["newest"] < 5
    c.close()
