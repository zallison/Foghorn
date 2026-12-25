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
    MAX_QUERY_LOG_FILTER_LENGTH,
    MAX_QUERY_LOG_STATUS_IN_SIZE,
    QueryLogWhereBuilder,
    build_query_log_aggregate_where,
    build_query_log_clear_where,
    build_query_log_select_where,
    like_escape,
)
from foghorn.utils import dns_names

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
        qname_mode="subdomain_escaped",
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


def test_qname_mode_exact_vs_subdomain_escaped() -> None:
    """Brief: qname_mode selects exact vs escaped-subdomain predicate shapes.

    Inputs:
      - qname "example.com" with exact and subdomain_escaped modes.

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
        qname_mode="subdomain_escaped",
        qname="example.com",
    )
    assert "name = ?" in sub_sql
    assert "name LIKE ?" in sub_sql
    assert sub_params == ["example.com", "%.example.com"]


def test_subdomain_escaped_mode_escapes_like_wildcards() -> None:
    """Brief: The subdomain pattern escapes %/_ so they match literally.

    Inputs:
      - qname "a%.com" (contains a % wildcard) with subdomain_escaped mode.

    Outputs:
      - None; asserts the bound LIKE pattern backslash-escapes the %.
    """

    _, params = build_query_log_select_where(
        placeholder="?",
        qname_mode="subdomain_escaped",
        qname="a%.com",
    )
    # The pattern param must be '%.a\%.com' — the % escaped, not a wildcard.
    assert params == ["a%.com", "%.a\\%.com"]


def test_qname_mode_subdomain_removed_fail_closed() -> None:
    """Brief: The removed unescaped "subdomain" mode raises ValueError.

    Inputs:
      - qname_mode="subdomain" (audit #17 removed it: raw '%.<name>' let
        caller %/_ act as LIKE wildcards).

    Outputs:
      - None (pytest.raises).
    """

    with pytest.raises(ValueError, match="unknown qname_mode"):
        build_query_log_select_where(
            placeholder="?",
            qname_mode="subdomain",  # type: ignore[arg-type]
            qname="example.com",
        )


def test_like_escape_escapes_metacharacters() -> None:
    """Brief: like_escape backslash-escapes \\, % and _ (audit #18 unit).

    Inputs:
      - "a%b_c\\d" (all three metacharacters present).

    Outputs:
      - None; asserts the exact escaped text.
    """

    assert like_escape("a%b_c\\d") == "a\\%b\\_c\\\\d"
    # No metacharacters: identity.
    assert like_escape("example.com") == "example.com"
    # Empty input: empty output.
    assert like_escape("") == ""


def test_source_filter_like_patterns() -> None:
    """Brief: source filter binds compact and spaced JSON LIKE patterns.

    Inputs:
      - select where with source="up1" (audit #73 unit item).

    Outputs:
      - None; asserts the two bound patterns and that the SQL only has
        allowlisted structure.
    """

    where_sql, params = build_query_log_select_where(
        placeholder="%s",
        qname_mode="exact",
        source="up1",
    )
    assert '%"source":"up1"%' in params
    assert '%"source": "up1"%' in params
    assert "up1" not in where_sql
    assert "result_json" in where_sql


def test_select_builder_filter_length_cap() -> None:
    """Brief: Over-length select filters raise; the 255 boundary passes.

    Inputs:
      - client_ip of MAX_QUERY_LOG_FILTER_LENGTH + 1 and + 0 chars (audit #26).

    Outputs:
      - None; pytest.raises beyond the cap, no raise at the boundary.
    """

    with pytest.raises(ValueError, match="client_ip filter must be"):
        build_query_log_select_where(
            placeholder="?",
            qname_mode="exact",
            client_ip="1" * (MAX_QUERY_LOG_FILTER_LENGTH + 1),
        )
    build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        client_ip="1" * MAX_QUERY_LOG_FILTER_LENGTH,
    )


def test_clear_builder_filter_length_cap() -> None:
    """Brief: Over-length clear filters raise (audit #26).

    Inputs:
      - qname of MAX_QUERY_LOG_FILTER_LENGTH + 1 chars.

    Outputs:
      - None (pytest.raises).
    """

    with pytest.raises(ValueError, match="qname filter must be"):
        build_query_log_clear_where(
            {"qname": "x" * (MAX_QUERY_LOG_FILTER_LENGTH + 1)},
            placeholder="?",
            qname_mode="subdomain_escaped",
        )


def test_status_in_list_size_cap() -> None:
    """Brief: add_status_in rejects empty and oversized IN-lists (audit #25).

    Inputs:
      - [], one item, MAX_QUERY_LOG_STATUS_IN_SIZE items, and +1 items.

    Outputs:
      - None; pytest.raises for empty/oversized, success at the boundary.
    """

    with pytest.raises(ValueError, match="non-empty"):
        QueryLogWhereBuilder("?").add_status_in([])
    with pytest.raises(ValueError, match="must have <="):
        QueryLogWhereBuilder("?").add_status_in(["s"] * (MAX_QUERY_LOG_STATUS_IN_SIZE + 1))
    b = QueryLogWhereBuilder("?")
    b.add_status_in(["s"] * MAX_QUERY_LOG_STATUS_IN_SIZE)
    where_sql, params = b.as_pair()
    assert where_sql.count("?") == MAX_QUERY_LOG_STATUS_IN_SIZE
    assert len(params) == MAX_QUERY_LOG_STATUS_IN_SIZE


def test_status_filter_lowercased_in_builders() -> None:
    """Brief: status_eq_lower binds lowercase values (audit #31).

    Inputs:
      - select and clear builders with mixed-case status "NoError".

    Outputs:
      - None; asserts the bound param is "noerror" in both builders.
    """

    _, select_params = build_query_log_select_where(
        placeholder="?",
        qname_mode="exact",
        status="NoError",
    )
    assert "noerror" in select_params
    _, clear_params = build_query_log_clear_where(
        {"status": "NoError"},
        placeholder="?",
        qname_mode="subdomain_escaped",
    )
    assert "noerror" in clear_params


def test_negative_ede_code_raises() -> None:
    """Brief: A negative ede_code fails closed in the builder (audit #19).

    Inputs:
      - ede_code=-5 with has_ede_code_filter=True.

    Outputs:
      - None (pytest.raises). Callers mark negatives ede_code_invalid
        before building, so this guard is not reachable via normal paths.
    """

    with pytest.raises(ValueError, match="non-negative"):
        build_query_log_select_where(
            placeholder="?",
            qname_mode="exact",
            ede_code=-5,
            has_ede_code_filter=True,
        )


def test_clear_builder_requires_qname_mode() -> None:
    """Brief: build_query_log_clear_where demands an explicit qname_mode.

    Inputs:
      - No qname_mode argument (audit #24 removed the implicit default).

    Outputs:
      - None (pytest.raises TypeError).
    """

    with pytest.raises(TypeError):
        build_query_log_clear_where({}, placeholder="?")  # type: ignore[call-arg]


def test_builder_rejects_bad_like_escape_sql() -> None:
    """Brief: Escape literals outside the dialect allowlist raise ValueError.

    Inputs:
      - QueryLogWhereBuilder with like_escape_sql="''".

    Outputs:
      - None (pytest.raises).
    """

    with pytest.raises(ValueError, match="like_escape_sql must be one of"):
        QueryLogWhereBuilder("%s", like_escape_sql="''")


def test_like_escape_sql_is_dialect_aware() -> None:
    """Brief: Default emits ESCAPE '\\'; None omits the clause entirely.

    Inputs:
      - select where with source and subdomain_escaped qname built with the
        default (SQLite/PostgreSQL) escape literal and with None (MySQL).

    Outputs:
      - None; asserts the default mode embeds ESCAPE '\', the None mode has
        no ESCAPE clause, and bound params are identical.
    """

    std_sql, std_params = build_query_log_select_where(
        placeholder="%s",
        qname_mode="subdomain_escaped",
        qname="example.com",
        source="up1",
    )
    # SQLite/PostgreSQL have no default LIKE escape character.
    assert "ESCAPE '\\'" in std_sql

    my_sql, my_params = build_query_log_select_where(
        placeholder="%s",
        qname_mode="subdomain_escaped",
        qname="example.com",
        source="up1",
        like_escape_sql=None,
    )
    # MySQL/MariaDB: backslash is the default LIKE escape character, so the
    # clause is omitted; a backslash-adjacent quote literal would also make
    # the mariadb connector swallow every placeholder after it.
    assert "ESCAPE" not in my_sql
    assert my_params == std_params


def test_clear_builder_like_escape_sql_is_dialect_aware() -> None:
    """Brief: Clear builder honors like_escape_sql like the select builder.

    Inputs:
      - clear where with a qname filter built with the default (SQLite/
        PostgreSQL) escape literal and with None (MySQL/MariaDB).

    Outputs:
      - None; asserts the default mode embeds ESCAPE '\', the None mode has
        no ESCAPE clause and no backslashes, and bound params are identical.
        Regression guard: MariaDB's default sql_mode reads `'\\'` as an
        unterminated string (1064 near the statement tail), so the MySQL
        clear path must omit the clause.
    """

    std_sql, std_params = build_query_log_clear_where(
        {"qname": "example.com"},
        placeholder="%s",
        qname_mode="subdomain_escaped",
    )
    # SQLite/PostgreSQL have no default LIKE escape character.
    assert "ESCAPE '\\'" in std_sql

    my_sql, my_params = build_query_log_clear_where(
        {"qname": "example.com"},
        placeholder="%s",
        qname_mode="subdomain_escaped",
        like_escape_sql=None,
    )
    assert "ESCAPE" not in my_sql
    assert "\\" not in my_sql
    assert my_params == std_params
    assert my_params == ["example.com", "%.example.com"]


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
        qname_mode="subdomain_escaped",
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

        store.select_query_log(client_ip=INJECTION, qname=INJECTION_QNAME, page=1, page_size=5)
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


def test_mysql_clear_execute_omits_like_escape_clause() -> None:
    """Brief: MySQL clear_query_log emits no ESCAPE clause for qname filters.

    Regression guard: the clear path built its WHERE with the standard
    ESCAPE '\\' literal, which MariaDB's default sql_mode parses as an
    unterminated string (1064 near the statement tail), breaking every
    filtered clear. The MySQL backend must build the clear WHERE with
    like_escape_sql=None, exactly like select_query_log already does.

    Inputs:
      - Fake MySQL store (no live DB) with a mocked cursor capturing
        (sql, params); clear with a qname filter, dry_run=True.

    Outputs:
      - None; captured SQL has no ESCAPE clause and no backslashes; the
        bound params carry the name and the escaped subdomain pattern.
    """

    from foghorn.plugins.querylog import mysql_mariadb as mysql_mod

    calls: List[Tuple[str, Tuple[Any, ...]]] = []

    class Cur:
        rowcount = 0

        def execute(self, sql: str, params: Any = ()) -> None:
            calls.append((str(sql), tuple(params) if params is not None else ()))

        def fetchone(self) -> tuple[int]:
            return (0,)

    class Conn:
        def cursor(self) -> Cur:
            return Cur()

    store = mysql_mod.MySqlStatsStore.__new__(mysql_mod.MySqlStatsStore)
    store._conn = Conn()
    store._placeholder = "?"
    store._flush_pending_writes = MagicMock()

    result = store.clear_query_log(filters={"qname": "example.com"}, dry_run=True)

    assert result["dry_run"] is True
    assert calls
    for sql, params in calls:
        assert "ESCAPE" not in sql
        assert "\\" not in sql
        assert "name LIKE ?" in sql
        assert "example.com" in params
        assert "%.example.com" in params


def test_aggregate_where_like_escape_sql_omits_clause() -> None:
    """Brief: aggregate WHERE honors like_escape_sql=None like select/clear.

    The aggregate builder gained the same ESCAPE control as the select and
    clear builders: None omits the ESCAPE clause (MySQL/MariaDB treat
    backslash as the default LIKE escape character), while the standard
    literal renders it for SQLite/PostgreSQL.

    Inputs:
      - qname filter with subdomain_escaped mode under both escape settings.

    Outputs:
      - None; SQL shapes and bound params asserted for both settings.
    """

    common: dict[str, Any] = {
        "placeholder": "?",
        "qname_mode": "subdomain_escaped",
        "start_ts": 0.0,
        "end_ts": 3600.0,
        "qname": "example.com",
    }

    sql_none, params_none = build_query_log_aggregate_where(like_escape_sql=None, **common)
    assert "ESCAPE" not in sql_none
    assert "name LIKE ?" in sql_none
    assert "example.com" in params_none
    assert "%.example.com" in params_none

    sql_std, params_std = build_query_log_aggregate_where(**common)
    assert "name LIKE ? ESCAPE '\\'" in sql_std
    assert params_std == params_none


def test_mysql_select_and_aggregate_omit_like_escape_clause() -> None:
    """Brief: MySQL select+aggregate emit no ESCAPE clause for qname filters.

    Regression guard: both paths now match name + subdomains
    (subdomain_escaped). MariaDB's default sql_mode reads the standard
    ESCAPE '\\' literal as an unterminated string (1064 near the statement
    tail), so the backend must pass like_escape_sql=None on both paths —
    exactly like the clear path already does.

    Inputs:
      - Fake MySQL store with mocked cursors (no live DB); select and
        aggregate, each with a qname filter.

    Outputs:
      - None; captured SQL has no ESCAPE clause and no backslashes; binds
        carry the name and the escaped subdomain pattern.
    """

    from foghorn.plugins.querylog import mysql_mariadb as mysql_mod

    calls: List[Tuple[str, Tuple[Any, ...]]] = []

    class Cur:
        rowcount = 0

        def execute(self, sql: str, params: Any = ()) -> None:
            calls.append((str(sql), tuple(params) if params is not None else ()))

        def fetchone(self) -> tuple[int]:
            return (0,)

        def __iter__(self):
            return iter(())

    class Conn:
        def cursor(self) -> Cur:
            return Cur()

    store = mysql_mod.MySqlStatsStore.__new__(mysql_mod.MySqlStatsStore)
    store._conn = Conn()
    store._placeholder = "?"
    store._flush_pending_writes = MagicMock()

    store.select_query_log(qname="example.com", page=1, page_size=5)
    select_calls = list(calls)
    calls.clear()
    store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=3600.0, interval_seconds=60, qname="example.com"
    )
    aggregate_calls = list(calls)

    assert select_calls
    for sql, params in select_calls:
        assert "ESCAPE" not in sql
        assert "\\" not in sql
        assert "name LIKE ?" in sql
        assert "example.com" in params
        assert "%.example.com" in params

    assert aggregate_calls
    for sql, params in aggregate_calls:
        assert "ESCAPE" not in sql
        assert "\\" not in sql
        assert "name LIKE ?" in sql
        assert "example.com" in params
        assert "%.example.com" in params


def test_pg_select_and_aggregate_emit_escaped_subdomain_clause() -> None:
    """Brief: PG select+aggregate match name+subdomains with ESCAPE clause.

    PostgreSQL has no default LIKE escape character, so the standard
    ESCAPE '\\' literal is required and valid there; both paths bind the
    escaped subdomain pattern as a parameter.

    Inputs:
      - Fake PG store with mocked cursors (no live DB); select and
        aggregate, each with a qname filter.

    Outputs:
      - None; every captured SQL carries the escaped-subdomain predicate.
    """

    from foghorn.plugins.querylog import postgresql as pg_mod

    calls: List[Tuple[str, Tuple[Any, ...]]] = []

    class Cur:
        def execute(self, sql: str, params: Any = ()) -> None:
            calls.append((str(sql), tuple(params) if params is not None else ()))

        def fetchone(self) -> tuple[int]:
            return (0,)

        def __iter__(self):
            return iter(())

    class Conn:
        def cursor(self) -> Cur:
            return Cur()

    store = pg_mod.PostgresStatsStore.__new__(pg_mod.PostgresStatsStore)
    store._conn = Conn()
    store._flush_pending_writes = MagicMock()

    store.select_query_log(qname="example.com", page=1, page_size=5)
    select_calls = list(calls)
    calls.clear()
    store.aggregate_query_log_counts(
        start_ts=0.0, end_ts=3600.0, interval_seconds=60, qname="example.com"
    )
    aggregate_calls = list(calls)

    for group in (select_calls, aggregate_calls):
        assert group
        for sql, params in group:
            assert "name LIKE %s ESCAPE '\\'" in sql
            assert "example.com" in params
            assert "%.example.com" in params


def test_normalize_qname_filter_strips_dot_suffix() -> None:
    """Brief: _normalize_qname_filter accepts the ".suffix" spelling.

    Inputs:
      - Raw filter values: None, bare, dotted, trailing-dot, mixed case,
        whitespace-only and dot-only.

    Outputs:
      - None; normalized results asserted (dot stripped, empty -> None).
    """

    from foghorn.plugins.querylog.base import BaseStatsStore

    norm = BaseStatsStore._normalize_qname_filter
    kwargs = {"qname_normalizer": dns_names.normalize_name}
    assert norm(None, **kwargs) is None
    assert norm("example.com", **kwargs) == "example.com"
    assert norm(".example.com", **kwargs) == "example.com"
    assert norm("example.com.", **kwargs) == "example.com"
    assert norm("  .EXAMPLE.COM  ", **kwargs) == "example.com"
    assert norm(".", **kwargs) is None
    assert norm("", **kwargs) is None
    assert norm("   ", **kwargs) is None


def test_select_and_clear_normalizers_accept_dot_suffix() -> None:
    """Brief: Base select/clear filter normalizers strip one leading dot.

    Inputs:
      - qname=".example.com" through both shared normalizers.

    Outputs:
      - None; both yield the bare normalized name.
    """

    from foghorn.plugins.querylog.base import BaseStatsStore

    args = BaseStatsStore._normalize_query_log_select_args(
        client_ip=None,
        qtype=None,
        qname=".example.com",
        rcode=None,
        status=None,
        source=None,
        ede_code=None,
        start_ts=None,
        end_ts=None,
        page=1,
        page_size=100,
        qname_normalizer=dns_names.normalize_name,
    )
    assert args["qname"] == "example.com"

    normalized = BaseStatsStore._normalize_query_log_clear_filters(
        {"qname": ".example.com"},
        qname_normalizer=dns_names.normalize_name,
    )
    assert normalized["qname"] == "example.com"
