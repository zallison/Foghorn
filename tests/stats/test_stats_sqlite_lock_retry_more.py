"""Brief: Transient lock-retry tests for the SQLite StatsSQLiteStore.

Inputs:
  - None.

Outputs:
  - None (pytest assertions).

Notes:
  - SQLite is embedded, so there is no server connection to lose; the only
    transient failure is lock contention ("database is locked"). The store
    retries writes a bounded number of times with short backoff. The synchronous
    (non-batch) path logs-and-drops a final failure so one bad write cannot
    wedge the store; the batched flush path retains pending ops for a later
    flush. These tests inject lock errors through a proxy connection.
"""

from __future__ import annotations

import logging
import sqlite3
from typing import Any, List, Optional, Tuple

import pytest

from foghorn.stats.sqlite_store.store import StatsSQLiteStore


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
        """Brief: Exit the real connection's transaction context (commit/rollback)."""
        return self._real.__exit__(*args)


def _make_store(
    lock_errors: int = 0,
    hard_error: Optional[BaseException] = None,
    **kwargs: Any,
) -> Tuple[StatsSQLiteStore, _LockProxy]:
    """Brief: Build an in-memory stats store wrapped in a lock proxy.

    Inputs:
      - lock_errors: number of upcoming executes that raise "database is locked".
      - hard_error: when set, every execute raises this error instead.
      - **kwargs: extra StatsSQLiteStore constructor kwargs (batching, ...).

    Outputs:
      - Tuple of (store, proxy); the store's _conn is the proxy.
    """
    store = StatsSQLiteStore(":memory:", **kwargs)
    proxy = _LockProxy(store._conn, lock_errors=lock_errors, hard_error=hard_error)
    store._conn = proxy  # type: ignore[assignment]
    return store, proxy


def _counter_value(store: StatsSQLiteStore, scope: str, key: str) -> Optional[int]:
    """Brief: Read a counter straight from the real DB behind the proxy."""
    proxy = store._conn  # type: ignore[assignment]
    row = proxy._real.execute(  # type: ignore[attr-defined]
        "SELECT value FROM counts WHERE scope = ? AND key = ?", (scope, key)
    ).fetchone()
    return int(row[0]) if row else None


def test_execute_retries_then_succeeds_on_lock() -> None:
    """Brief: A synchronous write that hits transient locks retries and commits.

    Inputs:
      - None (proxy injects two lock errors before delegating).

    Outputs:
      - None; asserts the counter landed and no exception propagated.
    """
    store, proxy = _make_store(lock_errors=2)

    store.increment_count("totals", "queries", 5)

    assert _counter_value(store, "totals", "queries") == 5
    # Two raised attempts plus the successful third attempt.
    assert proxy.execute_calls == 3


def test_execute_bounded_failure_logs_and_drops(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: A persistent lock on the sync path logs the failure and drops the write.

    Inputs:
      - None (proxy injects more lock errors than the retry budget allows).
      - caplog: log capture fixture.

    Outputs:
      - None; asserts no exception, the write is dropped and the error is logged.
    """
    store, proxy = _make_store(lock_errors=10)

    with caplog.at_level(logging.ERROR, logger="foghorn.stats"):
        store.increment_count("totals", "queries", 5)

    # No exception: the final failure is logged and the write dropped.
    assert _counter_value(store, "totals", "queries") is None
    assert proxy.execute_calls == 5  # exactly the bounded attempts
    assert any("execute error" in r.getMessage() for r in caplog.records)


def test_flush_retries_then_succeeds_on_lock() -> None:
    """Brief: A batched flush that hits transient locks retries and clears pending.

    Inputs:
      - None (proxy injects two lock errors before delegating); batch_max_size=1
        forces an immediate flush on the single queued op.

    Outputs:
      - None; asserts pending is cleared and the counter landed.
    """
    store, proxy = _make_store(lock_errors=2, batch_writes=True, batch_max_size=1)

    store.increment_count("totals", "queries", 5)

    assert store._pending_ops == []  # type: ignore[attr-defined]
    assert _counter_value(store, "totals", "queries") == 5
    assert proxy.execute_calls == 3


def test_flush_bounded_failure_retains_pending(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: A persistent lock during flush retains pending ops for a later flush.

    Inputs:
      - None (proxy injects more lock errors than the retry budget allows).
      - caplog: log capture fixture.

    Outputs:
      - None; asserts the pending op is retained, the error is logged and no
        exception propagates.
    """
    store, proxy = _make_store(lock_errors=10, batch_writes=True, batch_max_size=1)

    with caplog.at_level(logging.ERROR, logger="foghorn.stats"):
        store.increment_count("totals", "queries", 5)

    # The op is retained so a later flush can retry it.
    assert len(store._pending_ops) == 1  # type: ignore[attr-defined]
    assert _counter_value(store, "totals", "queries") is None
    assert proxy.execute_calls == 5
    assert any("flush error" in r.getMessage() for r in caplog.records)


def test_non_lock_error_is_logged_and_dropped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Brief: A non-lock error on the sync path is logged and dropped without retry.

    Inputs:
      - None (proxy raises a hard, non-lock error on every execute).
      - caplog: log capture fixture.

    Outputs:
      - None; asserts the write is dropped, the error is logged and the execute
        was attempted only once (no retry).
    """
    store, proxy = _make_store(hard_error=RuntimeError("boom"))

    with caplog.at_level(logging.ERROR, logger="foghorn.stats"):
        store.increment_count("totals", "queries", 5)

    assert _counter_value(store, "totals", "queries") is None
    # No retry: a non-lock error is logged and dropped on the first attempt.
    assert proxy.execute_calls == 1
    assert any("execute error" in r.getMessage() for r in caplog.records)
