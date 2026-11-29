"""Tests for ThreadLocalConnectionCache — LRU eviction, FD lifecycle, thread isolation."""

import socket
import sys
import threading
from unittest.mock import patch

import pytest

from snaffler.utils.connection_cache import ThreadLocalConnectionCache, default_max_size


# --------------- helpers ---------------

def _make_cache(max_size=0, health_ok=True, disconnect_log=None):
    """Build a cache with fake connect/health/disconnect functions."""
    counter = [0]

    def connect(key):
        counter[0] += 1
        return f"conn-{key}-{counter[0]}"

    def health_check(conn):
        if not health_ok:
            raise ConnectionError("dead")

    disconnected = disconnect_log if disconnect_log is not None else []

    cache = ThreadLocalConnectionCache(
        connect_fn=connect,
        health_check_fn=health_check,
        disconnect_fn=lambda conn: disconnected.append(conn),
        max_size=max_size,
    )
    return cache, disconnected


class _FakeConn:
    """Wraps a real socket so disconnect_fn can close the FD."""

    def __init__(self):
        self._a, self._b = socket.socketpair()
        self._b.close()

    def close(self):
        self._a.close()

    def fileno(self):
        return self._a.fileno()

    def __hash__(self):
        return id(self)


# --------------- LRU eviction ---------------

def test_evicts_oldest_when_max_size_exceeded():
    cache, disconnected = _make_cache(max_size=3)
    cache.get("a")
    cache.get("b")
    cache.get("c")
    assert len(disconnected) == 0

    cache.get("d")
    assert len(disconnected) == 1
    assert "conn-a-" in disconnected[0]


def test_disconnect_called_on_eviction():
    cache, disconnected = _make_cache(max_size=2)
    cache.get("x")
    cache.get("y")
    cache.get("z")
    assert len(disconnected) == 1
    assert "conn-x-" in disconnected[0]


def test_access_refreshes_lru_position():
    cache, disconnected = _make_cache(max_size=3)
    cache.get("a")
    cache.get("b")
    cache.get("c")
    cache.get("a")  # refresh a
    cache.get("d")  # should evict b, not a
    assert len(disconnected) == 1
    assert "conn-b-" in disconnected[0]


def test_eviction_with_max_size_one():
    cache, disconnected = _make_cache(max_size=1)
    cache.get("a")
    cache.get("b")
    cache.get("c")
    assert len(disconnected) == 2
    assert "conn-a-" in disconnected[0]
    assert "conn-b-" in disconnected[1]


# --------------- FD verification ---------------

def _assert_fd_closed(conn):
    """Verify socket FD is released — fileno() returns -1 or raises OSError."""
    try:
        fd = conn.fileno()
        assert fd == -1, f"Expected closed socket (fileno=-1), got {fd}"
    except OSError:
        pass


def test_evicted_connection_fd_is_closed():
    """Real sockets verify the FD is actually freed on eviction."""
    conns = {}

    def connect(key):
        c = _FakeConn()
        conns[key] = c
        return c

    cache = ThreadLocalConnectionCache(
        connect_fn=connect,
        health_check_fn=lambda c: None,
        disconnect_fn=lambda c: c.close(),
        max_size=2,
    )
    cache.get("a")
    cache.get("b")
    cache.get("c")  # evicts a

    _assert_fd_closed(conns["a"])


def test_close_all_closes_all_fds():
    """All tracked FDs freed after close_all()."""
    conns = []

    def connect(key):
        c = _FakeConn()
        conns.append(c)
        return c

    cache = ThreadLocalConnectionCache(
        connect_fn=connect,
        health_check_fn=lambda c: None,
        disconnect_fn=lambda c: c.close(),
        max_size=0,
    )
    for i in range(5):
        cache.get(f"server-{i}")

    cache.close_all()

    for c in conns:
        _assert_fd_closed(c)


def test_invalidated_connection_fd_is_closed():
    conns = {}

    def connect(key):
        c = _FakeConn()
        conns[key] = c
        return c

    cache = ThreadLocalConnectionCache(
        connect_fn=connect,
        health_check_fn=lambda c: None,
        disconnect_fn=lambda c: c.close(),
        max_size=0,
    )
    cache.get("target")
    cache.invalidate("target")

    _assert_fd_closed(conns["target"])


# --------------- unlimited mode ---------------

def test_unlimited_when_max_size_zero():
    cache, disconnected = _make_cache(max_size=0)
    for i in range(100):
        cache.get(f"key-{i}")
    assert len(disconnected) == 0
    assert len(cache) == 100


# --------------- ordering ---------------

def test_move_to_end_on_cache_hit():
    cache, disconnected = _make_cache(max_size=3)
    cache.get("a")
    cache.get("b")
    cache.get("c")
    cache.get("b")  # refresh b
    cache.get("d")  # evicts a (oldest after b's refresh)
    assert "conn-a-" in disconnected[0]


# --------------- health check ---------------

def test_health_check_failure_evicts_and_reconnects():
    fail = [False]

    def health(conn):
        if fail[0]:
            raise ConnectionError("stale")

    disconnected = []
    counter = [0]

    def connect(key):
        counter[0] += 1
        return f"conn-{key}-{counter[0]}"

    cache = ThreadLocalConnectionCache(
        connect_fn=connect,
        health_check_fn=health,
        disconnect_fn=lambda c: disconnected.append(c),
        max_size=0,
    )

    first = cache.get("server")
    assert first == "conn-server-1"

    fail[0] = True
    second = cache.get("server")
    assert second == "conn-server-2"
    assert first in disconnected


# --------------- thread isolation ---------------

def test_thread_isolation():
    cache, disconnected = _make_cache(max_size=2)
    barrier = threading.Barrier(2)
    results = {}

    def worker(name, keys):
        for k in keys:
            cache.get(k)
        barrier.wait()
        results[name] = cache.get(keys[0])

    t1 = threading.Thread(target=worker, args=("t1", ["a", "b", "c"]))
    t2 = threading.Thread(target=worker, args=("t2", ["a", "b"]))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    # t1 evicted "a" (max_size=2, inserted a,b,c), re-get creates new conn
    # t2 kept "a" (only 2 keys, within limit), re-get returns cached
    assert "conn-a-" in results["t1"]
    assert "conn-a-" in results["t2"]
    assert results["t1"] != results["t2"]


# --------------- global tracking ---------------

def test_all_connections_tracks_additions():
    cache, _ = _make_cache(max_size=0)
    cache.get("a")
    cache.get("b")
    assert len(cache) == 2


def test_all_connections_removes_on_eviction():
    cache, _ = _make_cache(max_size=2)
    cache.get("a")
    cache.get("b")
    cache.get("c")
    assert len(cache) == 2


def test_close_all_clears_tracking():
    cache, _ = _make_cache(max_size=0)
    for i in range(5):
        cache.get(f"k-{i}")
    assert len(cache) == 5
    cache.close_all()
    assert len(cache) == 0


# --------------- default_max_size helper ---------------

@pytest.mark.skipif(sys.platform == "win32", reason="resource module is Unix-only")
def test_default_max_size_basic():
    with patch("snaffler.utils.connection_cache.resource") as mock_res:
        mock_res.getrlimit.return_value = (1024, 65536)
        mock_res.RLIMIT_NOFILE = 7
        result = default_max_size(60, num_caches=3)
        assert result == (1024 - 64) // (3 * 60)
        assert result == 5


@pytest.mark.skipif(sys.platform == "win32", reason="resource module is Unix-only")
def test_default_max_size_high_ulimit():
    with patch("snaffler.utils.connection_cache.resource") as mock_res:
        mock_res.getrlimit.return_value = (65536, 65536)
        mock_res.RLIMIT_NOFILE = 7
        result = default_max_size(60, num_caches=3)
        assert result == (65536 - 64) // (3 * 60)
        assert result == 363


@pytest.mark.skipif(sys.platform == "win32", reason="resource module is Unix-only")
def test_default_max_size_floor():
    with patch("snaffler.utils.connection_cache.resource") as mock_res:
        mock_res.getrlimit.return_value = (64, 64)
        mock_res.RLIMIT_NOFILE = 7
        result = default_max_size(60, num_caches=3)
        assert result == 2


def test_default_max_size_returns_zero_on_windows():
    with patch("snaffler.utils.connection_cache.sys") as mock_sys:
        mock_sys.platform = "win32"
        assert default_max_size(60) == 0
