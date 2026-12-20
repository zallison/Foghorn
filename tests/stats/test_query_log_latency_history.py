"""Tests for per-query latency storage and latency aggregation in query_log.

Covers:
  - sqlite plugin store: latency_ms column, insert round-trip, NULL legacy
    rows, per-bucket avg/max aggregation, status group-by, old-DB fail-closed
    startup and the offline migration script.
  - legacy StatsSQLiteStore: latency_ms accepted and stored; fail-closed on
    pre-latency databases.
  - group_by allowlist includes "status".
  - StatsCollector.record_query_result passes latency_ms through.
"""

from __future__ import annotations

import importlib.util
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from foghorn.plugins.querylog.common import QueryLogSchemaError
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS
from foghorn.stats import StatsCollector, StatsSQLiteStore

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MIGRATE_SCRIPT = _REPO_ROOT / "scripts" / "migrate_query_log_client_host.py"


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


def test_sqlite_aggregate_percentiles(tmp_path: Any) -> None:
    """Brief: dense aggregate buckets carry nearest-rank p50/p90/p99.

    Outputs:
      - None; asserts nearest-rank percentiles and single-sample buckets.
    """

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    # Bucket 0 (ts 0..30): five samples 10..50 ms. Nearest ranks for n=5:
    # p50 -> ceil(2.5) = 3rd (30 ms), p90 -> ceil(4.5) = 5th, p99 -> 5th.
    for i, latency in enumerate([10.0, 20.0, 30.0, 40.0, 50.0]):
        _insert_row(store, ts=1.0 + i, latency_ms=latency)
    # Bucket 1 (ts 30..60): a single sample -> every percentile is it.
    _insert_row(store, ts=35.0, latency_ms=7.0)

    res = store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=60.0, interval_seconds=30
    )
    b0, b1 = res["items"]
    assert b0["p50_ms"] == 30.0
    assert b0["p90_ms"] == 50.0
    assert b0["p99_ms"] == 50.0
    assert b1["p50_ms"] == 7.0
    assert b1["p90_ms"] == 7.0
    assert b1["p99_ms"] == 7.0


def test_legacy_store_aggregate_percentiles(tmp_path: Any) -> None:
    """Brief: legacy StatsSQLiteStore dense buckets carry avg/max and percentiles.

    Outputs:
      - None; asserts avg/max and nearest-rank percentiles on dense items.
    """

    store = StatsSQLiteStore(str(tmp_path / "stats.db"))
    for i, latency in enumerate([10.0, 20.0, 30.0, 40.0, 50.0]):
        store.insert_query_log(
            ts=1.0 + i,
            client_ip="127.0.0.1",
            name="example.com",
            qtype="A",
            upstream_id=None,
            rcode="NOERROR",
            status="ok",
            error=None,
            first=None,
            result_json="{}",
            latency_ms=latency,
        )

    res = store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=30.0, interval_seconds=30
    )
    item = res["items"][0]
    assert item["count"] == 5
    assert item["avg_latency_ms"] == 30.0
    assert item["max_latency_ms"] == 50.0
    assert item["p50_ms"] == 30.0
    assert item["p90_ms"] == 50.0
    assert item["p99_ms"] == 50.0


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


def test_sqlite_old_database_fails_closed_then_migrates(tmp_path: Any) -> None:
    """Brief: an old database fails closed, then the offline script fixes it.

    Outputs:
      - None; asserts init raises QueryLogSchemaError naming the missing
        columns, and after scripts/migrate_query_log_client_host.py runs,
        pre-existing rows read back with latency_ms None and new rows carry
        latency.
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

    # Fail closed: a pre-latency schema refuses to start, naming every
    # column the offline migration adds.
    with pytest.raises(QueryLogSchemaError) as excinfo:
        SqliteStatsStore(db_path, async_logging=False)
    message = str(excinfo.value)
    assert "latency_ms" in message
    assert "client_host" in message
    assert "server_id" in message
    assert "migrate_query_log_client_host.py" in message

    # The offline migration brings the database up to the current schema.
    spec = importlib.util.spec_from_file_location(
        "migrate_query_log_client_host", _MIGRATE_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.migrate(db_path) == 0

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


def test_legacy_store_old_database_fails_closed(tmp_path: Any) -> None:
    """Brief: StatsSQLiteStore fails closed on a pre-latency database.

    Outputs:
      - None; asserts QueryLogSchemaError names latency_ms and the offline
        migration script, and the database is left untouched (no auto-ALTER).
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
    conn.commit()
    conn.close()

    with pytest.raises(QueryLogSchemaError) as excinfo:
        StatsSQLiteStore(db_path)
    message = str(excinfo.value)
    assert "latency_ms" in message
    assert "migrate_query_log_client_host.py" in message

    conn = sqlite3.connect(db_path)
    try:
        cols = [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
    finally:
        conn.close()
    assert "latency_ms" not in cols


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


def _seed_latency_rows(store: SqliteStatsStore) -> None:
    """Brief: Insert rows with known latencies plus one NULL-latency row."""

    _insert_row(store, ts=10.0, latency_ms=1.0)
    _insert_row(store, ts=11.0, latency_ms=10.0)
    _insert_row(store, ts=12.0, latency_ms=100.0)
    _insert_row(store, ts=13.0, latency_ms=None)


def test_sqlite_select_latency_bounds(tmp_path: Any) -> None:
    """Brief: min/max latency bounds filter inclusively; NULL never matches.

    Outputs:
      - None; asserts bound filtering and NULL exclusion on the plugin store.
    """

    store = SqliteStatsStore(str(tmp_path / "query.db"), async_logging=False)
    _seed_latency_rows(store)

    res_min = store.select_query_log(min_latency_ms=10.0, page=1, page_size=10)
    assert res_min["total"] == 2
    assert {item["latency_ms"] for item in res_min["items"]} == {10.0, 100.0}

    res_max = store.select_query_log(max_latency_ms=10.0, page=1, page_size=10)
    assert res_max["total"] == 2
    assert {item["latency_ms"] for item in res_max["items"]} == {1.0, 10.0}

    res_both = store.select_query_log(
        min_latency_ms=10.0, max_latency_ms=10.0, page=1, page_size=10
    )
    assert res_both["total"] == 1
    assert res_both["items"][0]["latency_ms"] == 10.0

    # Bounds arriving as strings (JSON filter maps) coerce the same way.
    res_str = store.select_query_log(
        min_latency_ms="10", max_latency_ms="10", page=1, page_size=10
    )
    assert res_str["total"] == 1

    # No bounds -> every row, NULL included.
    res_all = store.select_query_log(page=1, page_size=10)
    assert res_all["total"] == 4


def test_legacy_store_select_latency_bounds(tmp_path: Any) -> None:
    """Brief: StatsSQLiteStore.select_query_log honors latency bounds.

    Outputs:
      - None; asserts bound filtering and NULL exclusion on the legacy store.
    """

    store = StatsSQLiteStore(str(tmp_path / "stats.db"))
    for ts, latency in ((10.0, 1.0), (11.0, 10.0), (12.0, 100.0), (13.0, None)):
        store.insert_query_log(
            ts=ts,
            client_ip="127.0.0.1",
            name="example.com",
            qtype="A",
            upstream_id=None,
            rcode="NOERROR",
            status="ok",
            error=None,
            first=None,
            result_json="{}",
            latency_ms=latency,
        )

    res_min = store.select_query_log(min_latency_ms=10.0, page=1, page_size=10)
    assert res_min["total"] == 2
    assert {item["latency_ms"] for item in res_min["items"]} == {10.0, 100.0}

    res_max = store.select_query_log(max_latency_ms=10.0, page=1, page_size=10)
    assert res_max["total"] == 2
    assert {item["latency_ms"] for item in res_max["items"]} == {1.0, 10.0}

    res_all = store.select_query_log(page=1, page_size=10)
    assert res_all["total"] == 4


def test_query_log_list_params_latency_bounds() -> None:
    """Brief: QueryLogListParams validates latency bounds as non-negative.

    Outputs:
      - None; asserts accepted bounds and rejection of negative values.
    """

    from pydantic import ValidationError

    from foghorn.servers.webserver.request_models import QueryLogListParams

    params = QueryLogListParams(min_latency_ms=5, max_latency_ms="250")
    assert params.min_latency_ms == 5.0
    assert params.max_latency_ms == 250.0

    with pytest.raises(ValidationError):
        QueryLogListParams(min_latency_ms=-1)
    with pytest.raises(ValidationError):
        QueryLogListParams(max_latency_ms=-0.5)
