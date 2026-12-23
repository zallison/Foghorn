"""Brief: Transient lock-retry tests for the SQLite3TTLCache backend.

Inputs:
  - None.

Outputs:
  - None (pytest assertions).

Notes:
  - SQLite is embedded, so there is no server connection to lose; the only
    transient failure is lock contention ("database is locked"). The backend
    retries decorated methods a bounded number of times with short backoff.
    These tests inject lock errors through a proxy connection and assert
    retry-then-succeed, bounded-failure re-raise, and that non-lock errors
    pass through immediately without retrying.
"""

from __future__ import annotations

import sqlite3
from typing import Any, List, Optional, Tuple

import pytest

import foghorn.plugins.cache.backends.sqlite_ttl as sqlite_mod


class _LockCursor:
    """Brief: Cursor proxy that injects transient lock errors before delegating.

    Inputs:
      - proxy: owning _LockProxy (shares the lock-error budget).

    Outputs:
      - Cursor wrapping a real sqlite3 cursor.
    """

    def __init__(self, proxy: "_LockProxy") -> None:
        self._proxy = proxy
        self._real: Optional[Any] = None

    def _ensure_real(self) -> Any:
        """Brief: Lazily create the underlying real cursor."""
        if self._real is None:
            self._real = self._proxy._real.cursor()
        return self._real

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> "_LockCursor":
        """Brief: Inject the shared lock/hard error, then delegate to sqlite3."""
        self._proxy._count_execute()
        self._proxy._maybe_raise()
        self._ensure_real().execute(sql, params)
        return self

    def fetchone(self) -> Optional[tuple]:
        """Brief: Delegate fetchone to the real cursor."""
        return self._ensure_real().fetchone()

    def fetchall(self) -> List[tuple]:
        """Brief: Delegate fetchall to the real cursor."""
        return self._ensure_real().fetchall()

    @property
    def rowcount(self) -> int:
        """Brief: Delegate rowcount to the real cursor."""
        return self._ensure_real().rowcount

    def close(self) -> None:
        """Brief: Close the real cursor if it was created."""
        if self._real is not None:
            self._real.close()

    def __iter__(self):  # noqa: D401
        """Iterate the real cursor's rows."""
        return iter(self._ensure_real())


class _LockProxy:
    """Brief: Connection proxy injecting a bounded number of lock errors.

    Inputs:
      - real: the real sqlite3 connection being wrapped.
      - lock_errors: how many upcoming executes raise "database is locked".
      - hard_error: when set, every execute raises this (non-lock) error.

    Outputs:
      - Connection-like object delegating to sqlite3 after the injected errors.
    """

    def __init__(
        self,
        real: Any,
        lock_errors: int = 0,
        hard_error: Optional[BaseException] = None,
    ) -> None:
        self._real = real
        self._lock_errors = lock_errors
        self._hard_error = hard_error
        self.execute_calls = 0

    def _count_execute(self) -> None:
        """Brief: Count one execute attempt (used to assert no retry happened)."""
        self.execute_calls += 1

    def _maybe_raise(self) -> None:
        """Brief: Raise the hard error, or a lock error while the budget lasts."""
        if self._hard_error is not None:
            raise self._hard_error
        if self._lock_errors > 0:
            self._lock_errors -= 1
            raise sqlite3.OperationalError("database is locked")

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> Any:
        """Brief: Inject the shared error, then delegate to the real connection."""
        self._count_execute()
        self._maybe_raise()
        return self._real.execute(sql, params)

    def cursor(self) -> _LockCursor:
        """Brief: Return a lock-injecting cursor proxy."""
        return _LockCursor(self)

    def commit(self) -> None:
        """Brief: Delegate commit to the real connection."""
        self._real.commit()

    def rollback(self) -> None:
        """Brief: Delegate rollback to the real connection."""
        self._real.rollback()

    def close(self) -> None:
        """Brief: Delegate close to the real connection."""
        self._real.close()

    def __enter__(self) -> "_LockProxy":
        """Brief: Enter the real connection's transaction context."""
        self._real.__enter__()
        return self

    def __exit__(self, *args: Any) -> Any:
        """Brief: Exit the real connection's transaction context."""
        return self._real.__exit__(*args)


def _make_cache_with_proxy(
    lock_errors: int = 0, hard_error: Optional[BaseException] = None
) -> Tuple[sqlite_mod.SQLite3TTLCache, _LockProxy]:
    """Brief: Build an in-memory cache seeded with data, wrapped in a lock proxy.

    Inputs:
      - lock_errors: number of upcoming executes that raise "database is locked".
      - hard_error: when set, every execute raises this error instead.

    Outputs:
      - Tuple of (cache, proxy); the cache's _conn is the proxy.
    """
    cache = sqlite_mod.SQLite3TTLCache(":memory:")
    # Seed a valid unexpired entry and an already-expired entry before wrapping.
    cache.set(("example.com", 1), 60, b"wire")
    cache.set(("expired.example", 1), 0, b"old")
    proxy = _LockProxy(cache._conn, lock_errors=lock_errors, hard_error=hard_error)
    cache._conn = proxy  # type: ignore[assignment]
    return cache, proxy


def test_get_retries_then_succeeds_on_lock() -> None:
    """Brief: A cache get that hits transient locks retries and returns the hit.

    Inputs:
      - None (proxy injects two lock errors before delegating).

    Outputs:
      - None; asserts the decoded value is returned after retries.
    """
    cache, proxy = _make_cache_with_proxy(lock_errors=2)

    value = cache.get(("example.com", 1))

    assert value == b"wire"
    assert cache.cache_hits == 1
    # Two raised attempts plus the successful third attempt.
    assert proxy.execute_calls == 3


def test_get_with_meta_retries_then_succeeds_on_lock() -> None:
    """Brief: get_with_meta retries through transient locks and returns metadata.

    Inputs:
      - None (proxy injects two lock errors before delegating).

    Outputs:
      - None; asserts value, remaining and ttl are returned.
    """
    cache, _proxy = _make_cache_with_proxy(lock_errors=2)

    value, remaining, ttl = cache.get_with_meta(("example.com", 1))

    assert value == b"wire"
    assert isinstance(remaining, float)
    assert remaining > 0
    assert ttl == 60


def test_set_retries_then_succeeds_on_lock() -> None:
    """Brief: A cache set that hits transient locks retries and commits.

    Inputs:
      - None (proxy injects two lock errors before delegating).

    Outputs:
      - None; asserts set completes and the row is present in the real DB.
    """
    cache, proxy = _make_cache_with_proxy(lock_errors=2)

    cache.set(("example.com", 1), 90, b"updated")

    assert proxy.execute_calls == 3  # two raises + one successful insert
    rows = proxy._real.execute("SELECT value_blob FROM ttl_cache").fetchall()
    assert any(bytes(row[0]) == b"updated" for row in rows)


def test_delete_retries_then_succeeds_on_lock() -> None:
    """Brief: A cache delete that hits transient locks retries and removes the row.

    Inputs:
      - None (proxy injects two lock errors before delegating).

    Outputs:
      - None; asserts delete returns 1 (the seeded row was removed).
    """
    cache, proxy = _make_cache_with_proxy(lock_errors=2)

    removed = cache.delete(("example.com", 1))

    assert removed == 1
    assert proxy.execute_calls == 3


def test_purge_retries_then_succeeds_on_lock() -> None:
    """Brief: A cache purge that hits transient locks retries and deletes expired rows.

    Inputs:
      - None (proxy injects two lock errors before delegating); the seeded
        ttl=0 entry is expired by the time purge runs.

    Outputs:
      - None; asserts purge returns the number of expired rows removed.
    """
    cache, proxy = _make_cache_with_proxy(lock_errors=2)

    removed = cache.purge()

    assert removed == 1  # the ttl=0 entry is expired
    assert proxy.execute_calls == 3


def test_bounded_failure_raises_after_max_attempts() -> None:
    """Brief: A persistent lock raises once the bounded retry budget is exhausted.

    Inputs:
      - None (proxy injects more lock errors than the retry budget allows).

    Outputs:
      - None; asserts sqlite3.OperationalError propagates after the capped retries.
    """
    # More lock errors than _SQLITE_LOCK_RETRY_ATTEMPTS so every attempt fails.
    cache, proxy = _make_cache_with_proxy(lock_errors=10)

    with pytest.raises(sqlite3.OperationalError):
        cache.get(("example.com", 1))

    # Exactly the bounded number of attempts, no more.
    assert proxy.execute_calls == sqlite_mod._SQLITE_LOCK_RETRY_ATTEMPTS


def test_non_lock_error_passes_through_immediately() -> None:
    """Brief: A non-lock error is re-raised immediately without retrying.

    Inputs:
      - None (proxy raises a hard, non-lock error on every execute).

    Outputs:
      - None; asserts the error propagates and the execute was attempted once.
    """
    cache, proxy = _make_cache_with_proxy(hard_error=RuntimeError("boom"))

    with pytest.raises(RuntimeError):
        cache.get(("example.com", 1))

    # No retry: the first execute raised a non-lock error and propagated.
    assert proxy.execute_calls == 1
