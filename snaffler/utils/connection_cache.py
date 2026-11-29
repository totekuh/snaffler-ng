"""Generic thread-local connection cache with health checks and LRU eviction.

Replaces the duplicated connection caching pattern across SMBFileAccessor,
SMBTreeWalker, ShareFinder, FTPFileAccessor, and FTPTreeWalker.
"""

import sys
import threading
from collections import OrderedDict
from typing import Any, Callable

if sys.platform != "win32":
    import resource


def default_max_size(total_threads: int, num_caches: int = 3) -> int:
    """Auto-compute per-thread cache size from the OS file descriptor limit."""
    try:
        threads = int(total_threads)
    except (TypeError, ValueError):
        return 0
    if sys.platform == "win32":
        return 0
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    overhead = 64
    return max(2, (soft - overhead) // (num_caches * max(1, threads)))


class ThreadLocalConnectionCache:
    """Thread-local connection cache with health checks, LRU eviction, and bulk close.

    Each worker thread maintains its own OrderedDict keyed by *key*.
    Before returning a cached connection, the health check is run; stale
    connections are evicted and replaced transparently.  When ``max_size``
    is positive, inserting a new connection evicts the least-recently-used
    entry to keep FD usage bounded.

    Parameters:
        connect_fn: ``(key) -> connection`` — creates a new connection.
        health_check_fn: ``(conn) -> None`` — raises on dead connection.
        disconnect_fn: ``(conn) -> None`` — cleanup (close / quit).
        cache_attr: Name of the thread-local attribute storing the cache dict.
        max_size: Max connections per thread.  0 means unlimited.
    """

    def __init__(
        self,
        connect_fn: Callable[[Any], Any],
        health_check_fn: Callable[[Any], None],
        disconnect_fn: Callable[[Any], None],
        cache_attr: str = "cache",
        max_size: int = 0,
    ) -> None:
        self._connect_fn = connect_fn
        self._health_check_fn = health_check_fn
        self._disconnect_fn = disconnect_fn
        self._cache_attr = cache_attr
        self._max_size = max_size

        self._thread_local = threading.local()
        self._all_connections: set[Any] = set()
        self._conn_lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._all_connections)

    def get(self, key: Any) -> Any:
        """Return a cached connection for *key*, creating one if needed."""
        cache: OrderedDict[Any, Any] | None = getattr(self._thread_local, self._cache_attr, None)
        if cache is None:
            cache = OrderedDict()
            setattr(self._thread_local, self._cache_attr, cache)

        conn = cache.get(key)
        if conn is not None:
            try:
                self._health_check_fn(conn)
                cache.move_to_end(key)
                return conn
            except Exception:
                self._evict(cache, key, conn)

        conn = self._connect_fn(key)
        cache[key] = conn
        with self._conn_lock:
            self._all_connections.add(conn)

        if self._max_size > 0 and len(cache) > self._max_size:
            _, oldest_conn = cache.popitem(last=False)
            with self._conn_lock:
                self._all_connections.discard(oldest_conn)
            try:
                self._disconnect_fn(oldest_conn)
            except Exception:
                pass

        return conn

    def invalidate(self, key: Any) -> None:
        """Disconnect and remove a cached connection for *key*."""
        cache: OrderedDict[Any, Any] | None = getattr(self._thread_local, self._cache_attr, None)
        if cache is None:
            return
        conn = cache.pop(key, None)
        if conn is not None:
            with self._conn_lock:
                self._all_connections.discard(conn)
            try:
                self._disconnect_fn(conn)
            except Exception:
                pass

    def close_all(self) -> None:
        """Close all cached connections across all threads."""
        with self._conn_lock:
            for conn in self._all_connections:
                try:
                    self._disconnect_fn(conn)
                except Exception:
                    pass
            self._all_connections.clear()

    def _evict(self, cache: OrderedDict[Any, Any], key: Any, conn: Any) -> None:
        """Remove a stale connection from the cache and global set."""
        with self._conn_lock:
            self._all_connections.discard(conn)
        try:
            self._disconnect_fn(conn)
        except Exception:
            pass
        cache.pop(key, None)
