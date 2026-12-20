"""Brief: Tests for client_host in the sqlite query-log backend and exports.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from foghorn.plugins.querylog.common import QueryLogSchemaError
from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.servers.webserver.admin_logic import execute_query_log_export


def _insert(store: SqliteStatsStore, client_ip: str, host=None) -> None:
    """Brief: Insert one query-log row with an optional client_host.

    Inputs:
      - store: SqliteStatsStore under test.
      - client_ip: Client IP string.
      - host: Optional hostname hint.

    Outputs:
      - None
    """

    store.insert_query_log(
        ts=time.time(),
        client_ip=client_ip,
        name="lemur.zaa",
        qtype="A",
        upstream_id=None,
        rcode="NOERROR",
        status="ok",
        error=None,
        first=None,
        result_json="{}",
        latency_ms=1.25,
        client_host=host,
    )


def test_new_schema_has_client_host(tmp_path: Path) -> None:
    """Brief: Fresh databases create query_log with client_host.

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

    assert "client_host" in cols


def test_stale_database_fails_closed_naming_missing_columns(tmp_path: Path) -> None:
    """Brief: Store init fails closed on a database missing client_host/server_id.

    Inputs:
      - tmp_path: pre-existing database with the old schema (latency_ms only).

    Outputs:
      - Asserts QueryLogSchemaError names both missing columns and the
        migration script, and the database is left untouched (no auto-ALTER).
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
                latency_ms REAL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(QueryLogSchemaError) as excinfo:
        SqliteStatsStore(db_path=str(db))

    message = str(excinfo.value)
    assert "client_host" in message
    assert "server_id" in message
    assert "migrate_query_log_client_host.py" in message

    # Fail closed: the failed init must not have altered the database.
    conn = sqlite3.connect(db)
    try:
        cols = [str(row[1]) for row in conn.execute("PRAGMA table_info(query_log)")]
    finally:
        conn.close()
    assert "client_host" not in cols
    assert "server_id" not in cols


def test_insert_and_select_carry_client_host(tmp_path: Path) -> None:
    """Brief: insert_query_log persists client_host; select returns it.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts stamped and NULL rows round-trip through select_query_log.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"), batch_writes=False)
    try:
        _insert(store, "192.168.88.30", host="lemur.zaa")
        _insert(store, "192.168.88.99", host=None)
        time.sleep(0.8)

        result = store.select_query_log(page=1, page_size=10)
    finally:
        store.close()

    items = result.get("items", [])
    assert len(items) == 2
    by_ip = {item["client_ip"]: item for item in items}
    assert by_ip["192.168.88.30"]["client_host"] == "lemur.zaa"
    assert by_ip["192.168.88.99"]["client_host"] is None


def test_csv_and_jsonl_exports_carry_client_host(tmp_path: Path) -> None:
    """Brief: Export formats include the client_host column/field.

    Inputs:
      - tmp_path: pytest temporary directory.

    Outputs:
      - Asserts CSV has a client_host column with the stamped value and
        jsonl records expose client_host.
    """

    store = SqliteStatsStore(db_path=str(tmp_path / "stats.db"), batch_writes=False)
    try:
        _insert(store, "192.168.88.30", host="lemur.zaa")
        _insert(store, "192.168.88.99", host=None)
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
    assert "client_host" in header
    col = header.index("client_host")
    values = {row.split(",")[3]: row.split(",")[col] for row in lines[1:]}
    assert values["192.168.88.30"] == "lemur.zaa"
    assert values["192.168.88.99"] == ""

    records = [json.loads(line) for line in jsonl_exp["data"].splitlines()]
    by_ip = {rec["client_ip"]: rec for rec in records}
    assert by_ip["192.168.88.30"]["client_host"] == "lemur.zaa"
    assert by_ip["192.168.88.99"]["client_host"] is None
