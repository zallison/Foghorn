"""Brief: Regression tests for allowlisted query-log SQL WHERE building.

Inputs:
  - None (pure builder tests plus mocked backend execute capture).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

from typing import Any, List, Tuple
from unittest.mock import MagicMock

import pytest

from foghorn.plugins.querylog.sqlite import SqliteStatsStore
from foghorn.plugins.sql_safety import (
    QueryLogWhereBuilder,
    build_query_log_aggregate_where,
    build_query_log_clear_where,
    build_query_log_select_where,
)


INJECTION = "1; DROP TABLE query_log--'"
INJECTION_QNAME = "evil.com'; DROP--"


def test_builder_rejects_unknown_predicate() -> None:
    """Brief: Unknown predicate ids raise ValueError.

    Inputs:
      - predicate_id: "not_a_real_predicate".

    Outputs:
      - None (pytest.raises).
    """

    b = QueryLogWhereBuilder("?")
    with pytest.raises(ValueError, match="unknown query-log SQL predicate"):
        b.add("not_a_real_predicate", "x")


def test_builder_rejects_wrong_arity() -> None:
    """Brief: Wrong bind arity raises ValueError.

    Inputs:
      - client_ip_eq with zero params.

    Outputs:
      - None (pytest.raises).
    """

    b = QueryLogWhereBuilder("?")
    with pytest.raises(ValueError, match="expects 1 param"):
        b.add("client_ip_eq")


def test_builder_rejects_bad_placeholder() -> None:
    """Brief: Non-allowlisted placeholder tokens raise ValueError.

    Inputs:
      - placeholder: ":name".

    Outputs:
      - None (pytest.raises).
    """

    with pytest.raises(ValueError, match="placeholder must be one of"):
        QueryLogWhereBuilder(":name")


def test_malicious_filter_values_only_in_params() -> None:
    """Brief: Injection-like filter text stays out of SQL clause text.

    Inputs:
      - select where with malicious client_ip/qname/status/source strings.

    Outputs:
      - None; SQL has only allowlisted structure, params hold payloads.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain",
        client_ip=INJECTION,
        qname=INJECTION_QNAME,
        status=INJECTION,
        source=INJECTION,
        qtype="A",
        rcode="NOERROR",
    )

    assert "DROP" not in where_sql
    assert INJECTION not in where_sql
    assert INJECTION_QNAME not in where_sql
    assert "client_ip = ?" in where_sql
    assert "qtype = ?" in where_sql
    assert any(INJECTION in str(p) for p in params)
    assert any(INJECTION_QNAME in str(p) for p in params)


def test_qname_mode_exact_vs_subdomain() -> None:
    """Brief: qname_mode selects exact vs subdomain predicate templates.

    Inputs:
      - qname "example.com" with exact and subdomain modes.

    Outputs:
      - None; asserts clause shape and param counts.
    """

    exact_sql, exact_params = build_query_log_select_where(
        placeholder="%s",
        qname_mode="exact",
        qname="example.com",
    )
    assert "name = %s" in exact_sql
    assert "LIKE" not in exact_sql
    assert exact_params == ["example.com"]

    sub_sql, sub_params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain",
        qname="example.com",
    )
    assert "name = ?" in sub_sql
    assert "name LIKE ?" in sub_sql
    assert sub_params == ["example.com", "%.example.com"]


def test_clear_and_aggregate_builders_bind_values() -> None:
    """Brief: clear/aggregate builders bind filter values, not SQL text.

    Inputs:
      - clear filters and aggregate window with injection client_ip.

    Outputs:
      - None; asserts payloads only in params.
    """

    clear_sql, clear_params = build_query_log_clear_where(
        {"client_ip": INJECTION, "before_ts": 1.5},
        placeholder="?",
        qname_mode="subdomain",
    )
    assert INJECTION not in clear_sql
    assert "ts < ?" in clear_sql
    assert INJECTION in clear_params

    agg_sql, agg_params = build_query_log_aggregate_where(
        placeholder="%s",
        qname_mode="exact",
        start_ts=1.0,
        end_ts=2.0,
        client_ip=INJECTION,
    )
    assert INJECTION not in agg_sql
    assert agg_sql.startswith(" WHERE ")
    assert INJECTION in agg_params


def test_sqlite_select_execute_keeps_injection_in_params_only() -> None:
    """Brief: SqliteStatsStore select_query_log never embeds injection in SQL.

    Inputs:
      - In-memory store with mocked connection.execute capturing (sql, params).

    Outputs:
      - None; every executed SQL lacks the payload string; params contain it.
    """

    store = SqliteStatsStore(":memory:")
    calls: List[Tuple[str, Tuple[Any, ...]]] = []
    real_conn = store._conn

    class _CaptureConn:
        def execute(self, sql: str, params: Any = ()) -> Any:
            calls.append((str(sql), tuple(params) if params is not None else ()))
            return real_conn.execute(sql, params)

        def __getattr__(self, name: str) -> Any:
            return getattr(real_conn, name)

    store._conn = _CaptureConn()  # type: ignore[assignment]

    store.select_query_log(
        client_ip=INJECTION,
        qname=INJECTION_QNAME,
        status=INJECTION,
        source="cache",
        page=1,
        page_size=10,
    )

    assert calls, "expected at least one execute call"
    for sql, params in calls:
        assert INJECTION not in sql
        assert INJECTION_QNAME not in sql
        assert "DROP TABLE" not in sql
        # Filter values (or normalized forms) must be bound.
        joined = " ".join(str(p) for p in params)
        assert INJECTION in joined or INJECTION_QNAME in joined or "cache" in joined


def test_sqlite_clear_execute_keeps_injection_in_params_only() -> None:
    """Brief: SqliteStatsStore clear_query_log binds malicious filters.

    Inputs:
      - In-memory store; clear with injection client_ip, dry_run=True.

    Outputs:
      - None; SQL lacks payload; params contain it.
    """

    store = SqliteStatsStore(":memory:")
    calls: List[Tuple[str, Tuple[Any, ...]]] = []
    real_conn = store._conn

    class _CaptureConn:
        def execute(self, sql: str, params: Any = ()) -> Any:
            calls.append((str(sql), tuple(params) if params is not None else ()))
            return real_conn.execute(sql, params)

        def __getattr__(self, name: str) -> Any:
            return getattr(real_conn, name)

    store._conn = _CaptureConn()  # type: ignore[assignment]

    store.clear_query_log(filters={"client_ip": INJECTION}, dry_run=True)

    assert calls
    for sql, params in calls:
        assert INJECTION not in sql
        assert INJECTION in params


def test_postgres_and_mysql_select_use_builder_via_mock() -> None:
    """Brief: PG/MySQL select paths pass injection only as bound params.

    Inputs:
      - Lightweight fake stores with mocked cursors (no live DB).

    Outputs:
      - None; captured SQL lacks payload strings present in params.
    """

    from foghorn.plugins.querylog import mysql_mariadb as mysql_mod
    from foghorn.plugins.querylog import postgresql as pg_mod

    def _run_select(store: Any, ph_label: str) -> None:
        calls: List[Tuple[str, Tuple[Any, ...]]] = []

        class Cur:
            def execute(self, sql: str, params: Any = ()) -> None:
                calls.append((str(sql), tuple(params) if params is not None else ()))

            def fetchone(self) -> tuple[int]:
                return (0,)

            def __iter__(self):  # noqa: D401
                return iter(())

        class Conn:
            def cursor(self) -> Cur:
                return Cur()

        store._conn = Conn()
        store._flush_pending_writes = MagicMock()
        if hasattr(store, "_placeholder"):
            store._placeholder = "?" if ph_label == "?" else "%s"

        store.select_query_log(
            client_ip=INJECTION, qname=INJECTION_QNAME, page=1, page_size=5
        )
        assert calls
        for sql, params in calls:
            assert INJECTION not in sql
            assert INJECTION_QNAME not in sql
            assert any(INJECTION in str(p) or INJECTION_QNAME in str(p) for p in params)

    pg = pg_mod.PostgresStatsStore.__new__(pg_mod.PostgresStatsStore)
    _run_select(pg, "%s")

    my = mysql_mod.MySqlStatsStore.__new__(mysql_mod.MySqlStatsStore)
    my._placeholder = "%s"
    _run_select(my, "%s")
