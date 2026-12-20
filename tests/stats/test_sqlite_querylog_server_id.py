"""Brief: Tests for server_id stamping in the sqlite query-log backend.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import json
import socket
import sqlite3
import time
from pathlib import Path

import pytest

from foghorn.plugins.querylog.common import QueryLogSchemaError
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import resolve_query_log_group_column
from foghorn.servers.webserver.admin_logic import execute_query_log_export


def _insert(store: SqliteStatsStore) -> None:
    """Brief: Insert one query-log row.

    Inputs:
      - store: SqliteStatsStore under test.

    Outputs:
      - None
    """

    store.insert_query_log(
        ts=time.time(),
        client_ip="192.168.88.30",
        name="lemur.zaa",
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status="ok",
        error=None,
        first=None,
        result_json="{}",
        latency_ms=1.25,
    )


def test_new_schema_has_server_id(tmp_path: Path) -> None:
    """Brief: Fresh databases create query_log with server_id.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts the column exists on a brand-new store.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"))
    try:
        conn = sqlite3.connect(tmp_path / "stats.db")
        try:
            cols = [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
        finally:
            conn.close()
    finally:
        store.close()

    assert "server_id" in cols


def test_legacy_database_fails_closed_naming_server_id(tmp_path: Path) -> None:
    """Brief: Store init fails closed on a database missing server_id.

    Inputs:
      - tmp_path: pre-existing database with the old schema (latency_ms and
        client_host present, server_id absent).

    Outputs:
      - Asserts QueryLogSchemaError names server_id and the migration
        script, and the database is left untouched (no auto-ALTER).
    """

    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            """
            CREATE TABLE query_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL, client_ip TEXT NOT NULL, name TEXT NOT NULL,
                qtype TEXT NOT NULL, upstream_id TEXT, rcode TEXT, status TEXT,
                error TEXT, first TEXT, result_json TEXT NOT NULL,
                latency_ms REAL, client_host TEXT
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(QueryLogSchemaError) as excinfo:
        SqliteStatsStore(db_path=str(db))

    message = str(excinfo.value)
    assert "server_id" in message
    assert "migrate_query_log_client_host.py" in message

    # Fail closed: the failed init must not have altered the database.
    conn = sqlite3.connect(db)
    try:
        cols = [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
    finally:
        conn.close()
    assert "server_id" not in cols


def test_explicit_server_id_stamped_and_selected(tmp_path: Path) -> None:
    """Brief: A configured server_id is stamped on rows and returned.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts select_query_log carries the configured identifier.
    """

    store = SqliteStatsStore(
        db_path=str(tmp_path / "stats.db"),
        batch_writes=False,
        server_id="front-a",
    )
    try:
        _insert(store)
        time.sleep(0.8)

        result = store.select_query_log(page=1, page_size=10)
    finally:
        store.close()

    items = result.get("items", [])
    assert len(items) == 1
    assert items[0]["server_id"] == "front-a"


def test_default_server_id_is_hostname(tmp_path: Path, monkeypatch) -> None:
    """Brief: Without configuration the host name stamps every row.

    Inputs:
      - tmp_path: pytest temporary directory.
      - monkeypatch: pytest monkeypatch fixture replacing socket.gethostname.

    Outputs:
      - Asserts the stamped value equals the patched host name.
    """

    monkeypatch.setattr(socket, "gethostname", lambda: "foghorn-node-1")
    store = SqliteStatsStore(
        db_path=str(tmp_path / "stats.db"),
        batch_writes=False,
    )
    try:
        _insert(store)
        time.sleep(0.8)

        result = store.select_query_log(page=1, page_size=10)
    finally:
        store.close()

    items = result.get("items", [])
    assert len(items) == 1
    assert items[0]["server_id"] == "foghorn-node-1"


def test_blank_server_id_falls_back_to_hostname(tmp_path: Path, monkeypatch) -> None:
    """Brief: Empty configured identifiers fall back to the host name.

    Inputs:
      - tmp_path: pytest temporary directory.
      - monkeypatch: pytest monkeypatch fixture replacing socket.gethostname.

    Outputs:
      - Asserts a whitespace-only server_id does not stamp empty strings.
    """

    monkeypatch.setattr(socket, "gethostname", lambda: "foghorn-node-2")
    store = SqliteStatsStore(
        db_path=str(tmp_path / "stats.db"),
        batch_writes=False,
        server_id="   ",
    )
    try:
        _insert(store)
        time.sleep(0.8)

        result = store.select_query_log(page=1, page_size=10)
    finally:
        store.close()

    items = result.get("items", [])
    assert len(items) == 1
    assert items[0]["server_id"] == "foghorn-node-2"


def test_csv_and_jsonl_exports_carry_server_id(tmp_path: Path) -> None:
    """Brief: Export formats include the server_id column/field.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts CSV has a server_id column with the stamped value and
        jsonl records expose server_id.
    """

    store = SqliteStatsStore(
        db_path=str(tmp_path / "stats.db"),
        batch_writes=False,
        server_id="front-a",
    )
    try:
        _insert(store)
        time.sleep(0.8)

        csv_exp = execute_query_log_export(
            store=store, filters={}, export_format="csv", limit=100
        )
        jsonl_exp = execute_query_log_export(
            store=store, filters={}, export_format="jsonl", limit=100
        )
    finally:
        store.close()

    lines = csv_exp["data"].splitlines()
    header = lines[0].split(",")
    assert "server_id" in header
    col = header.index("server_id")
    values = {row.split(",")[col] for row in lines[1:]}
    assert values == {"front-a"}

    records = [json.loads(line) for line in jsonl_exp["data"].splitlines()]
    assert records[0]["server_id"] == "front-a"


def test_server_id_is_group_by_allowlisted() -> None:
    """Brief: server_id resolves through the aggregate group-by allowlist.

    Inputs:
      - None.

    Outputs:
      - Asserts the resolver maps "server_id" to the server_id column.
    """

    assert resolve_query_log_group_column("server_id") == ("server_id", "server_id")


def test_aggregate_groups_by_server_id(tmp_path: Path) -> None:
    """Brief: Grouped aggregation splits rows by server_id, NULLs included.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts per-server counts, with pre-stamping NULL rows under None.
    """

    store = SqliteStatsStore(
        db_path=str(tmp_path / "stats.db"),
        batch_writes=False,
        server_id="front-a",
    )
    try:
        for _ in range(3):
            _insert(store)
        time.sleep(0.8)

        # Re-stamp the newest row as front-b; make the oldest row NULL to
        # model rows recorded before stamping existed.
        conn = sqlite3.connect(tmp_path / "stats.db")
        try:
            conn.execute(
                "UPDATE query_log SET server_id = 'front-b' "
                "WHERE id = (SELECT MAX(id) FROM query_log)"
            )
            conn.execute(
                "UPDATE query_log SET server_id = NULL "
                "WHERE id = (SELECT MIN(id) FROM query_log)"
            )
            conn.commit()
        finally:
            conn.close()

        now = time.time()
        result = store.aggregate_query_log_counts(
            start_ts=now - 60.0,
            end_ts=now + 60.0,
            interval_seconds=60,
            group_by="server_id",
        )
    finally:
        store.close()

    counts: dict[str | None, int] = {}
    for item in result.get("items", []):
        assert item["group_by"] == "server_id"
        counts[item["group"]] = counts.get(item["group"], 0) + int(item["count"])

    assert counts == {"front-a": 1, "front-b": 1, None: 1}
