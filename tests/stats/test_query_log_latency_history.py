"""Tests for per-query latency storage and latency aggregation in query_log.

Covers:
  - sqlite plugin store: latency_ms column, insert round-trip, NULL legacy
    rows, per-bucket avg/max aggregation, status group-by, old-DB migration.
  - legacy StatsSQLiteStore: latency_ms accepted and stored.
  - group_by allowlist includes "status".
  - StatsCollector.record_query_result passes latency_ms through.
"""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest

from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS
from foghorn.stats import StatsCollector, StatsSQLiteStore


def _insert_row(
    store: SqliteStatsStore,
    *,
    ts: float,
    latency_ms: float | None = None,
    status: str = "ok",
) -> None:
    store._insert_query_log(
        ts=ts,
        client_ip="127.0.0.1",
        name="example.com",
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status=status,
        error=None,
        first=None,
        result_json="{}",
        latency_ms=latency_ms,
    )


def test_sqlite_latency_column_and_roundtrip(tmp_path: Any) -> None:
    """Brief: latency_ms persists and reads back; NULL stays None.

    Outputs:
      - None; asserts select_query_log items carry latency_ms values.
    """

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    _insert_row(store, ts=100.0, latency_ms=12.5)
    _insert_row(store, ts=101.0, latency_ms=None)

    res = store.select_query_log(page=1, page_size=10)
    items = res["items"]
    assert len(items) == 2
    by_ts = {item["ts"]: item for item in items}
    assert by_ts[101.0]["latency_ms"] is None
    assert by_ts[100.0]["latency_ms"] == 12.5


def test_sqlite_aggregate_avg_max_latency(tmp_path: Any) -> None:
    """Brief: dense aggregate buckets carry avg/max latency per bucket.

    Outputs:
      - None; asserts avg/max computed and NULL-only buckets stay None.
    """

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    # Bucket 0 (ts 0..30): two rows with latency.
    _insert_row(store, ts=5.0, latency_ms=10.0)
    _insert_row(store, ts=6.0, latency_ms=30.0)
    # Bucket 1 (ts 30..60): one row without latency.
    _insert_row(store, ts=40.0, latency_ms=None)

    res = store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=60.0, interval_seconds=30
    )
    items = res["items"]
    assert [item["bucket"] for item in items] == [0, 1]
    b0, b1 = items
    assert b0["count"] == 2
    assert b0["avg_latency_ms"] == 20.0
    assert b0["max_latency_ms"] == 30.0
    assert b1["count"] == 1
    assert b1["avg_latency_ms"] is None
    assert b1["max_latency_ms"] is None


def test_sqlite_group_by_status(tmp_path: Any) -> None:
    """Brief: status is an allowlisted group_by dimension.

    Outputs:
      - None; asserts cache_hit rows group separately from ok rows.
    """

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    _insert_row(store, ts=5.0, latency_ms=1.0, status="cache_hit")
    _insert_row(store, ts=6.0, latency_ms=25.0, status="ok")
    _insert_row(store, ts=7.0, latency_ms=None, status="cache_hit")

    res = store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=30.0, interval_seconds=30, group_by="status"
    )
    items = res["items"]
    assert {item["group"] for item in items} == {"cache_hit", "ok"}
    hits = [item for item in items if item["group"] == "cache_hit"]
    assert sum(item["count"] for item in hits) == 2
    assert all(item["group_by"] == "status" for item in items)


def test_sqlite_migration_adds_latency_column(tmp_path: Any) -> None:
    """Brief: an old database without latency_ms gains the column in place.

    Outputs:
      - None; asserts pre-existing rows read back with latency_ms None.
    """

    db_path = str(tmp_path / "legacy.db")
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE query_log (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           REAL NOT NULL,
            client_ip    TEXT NOT NULL,
            name         TEXT NOT NULL,
            qtype        TEXT NOT NULL,
            upstream_id  TEXT,
            rcode        TEXT,
            status       TEXT,
            error        TEXT,
            first        TEXT,
            result_json  TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO query_log (ts, client_ip, name, qtype, result_json) "
        "VALUES (1.0, '127.0.0.1', 'legacy.example', 'A', '{}')"
    )
    conn.commit()
    conn.close()

    store = SqliteStatsStore(db_path, async_logging=False)
    res = store.select_query_log(page=1, page_size=10)
    assert res["total"] == 1
    assert res["items"][0]["latency_ms"] is None

    # New rows can still be written with latency.
    _insert_row(store, ts=2.0, latency_ms=5.0)
    res2 = store.select_query_log(page=1, page_size=10)
    latest = res2["items"][0]
    assert latest["ts"] == 2.0
    assert latest["latency_ms"] == 5.0


def test_status_in_group_by_allowlist() -> None:
    """Brief: the group-by allowlist exposes status for hit-rate queries."""

    assert DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS.get("status") == "status"


def test_legacy_sqlite_store_accepts_latency(tmp_path: Any) -> None:
    """Brief: StatsSQLiteStore.insert_query_log stores latency_ms.

    Outputs:
      - None; asserts the stored row includes the latency value.
    """

    store = StatsSQLiteStore(str(tmp_path / "stats.db"))
    store.insert_query_log(
        ts=10.0,
        client_ip="127.0.0.1",
        name="example.com",
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status="cache_hit",
        error=None,
        first=None,
        result_json="{}",
        latency_ms=3.25,
    )
    with store._lock:
        row = store._conn.execute(
            "SELECT latency_ms FROM query_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    assert row[0] == 3.25


def test_collector_passes_latency_to_store(tmp_path: Any) -> None:
    """Brief: record_query_result threads latency_ms to insert_query_log."""

    class _RecordingStore:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def insert_query_log(self, **kwargs: Any) -> None:
            self.calls.append(kwargs)

    store = _RecordingStore()
    collector = StatsCollector(stats_store=store)
    collector.record_query_result(
        client_ip="127.0.0.1",
        qname="example.com",
        qtype="A",
        rcode="NOERROR",
        upstream_id=None,
        status="cache_hit",
        error=None,
        first=None,
        result={},
        latency_ms=8.5,
    )
    assert len(store.calls) == 1
    assert store.calls[0]["latency_ms"] == 8.5


def test_collector_latency_defaults_to_none(tmp_path: Any) -> None:
    """Brief: record_query_result without latency passes None through."""

    class _RecordingStore:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def insert_query_log(self, **kwargs: Any) -> None:
            self.calls.append(kwargs)

    store = _RecordingStore()
    collector = StatsCollector(stats_store=store)
    collector.record_query_result(
        client_ip="127.0.0.1",
        qname="example.com",
        qtype="A",
        rcode="NOERROR",
        upstream_id=None,
        status="ok",
        error=None,
        first=None,
        result={},
    )
    assert len(store.calls) == 1
    assert store.calls[0]["latency_ms"] is None


@pytest.mark.parametrize("latency_ms", [0.0, 1.5, 1234.567])
def test_sqlite_latency_value_precision(tmp_path: Any, latency_ms: float) -> None:
    """Brief: latency values round-trip through storage unchanged (3dp)."""

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    _insert_row(store, ts=10.0, latency_ms=latency_ms)
    res = store.select_query_log(page=1, page_size=10)
    assert res["items"][0]["latency_ms"] == pytest.approx(latency_ms, abs=0.001)
