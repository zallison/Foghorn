"""MySQL/MariaDB-backed implementation of the BaseStatsStore interface.

Inputs:
  - Constructed via a configuration mapping passed through StatsStoreBackendConfig
    with backend-specific fields such as host, port, user, password, and
    database.

Outputs:
  - Concrete backend instance that can be passed to StatsCollector and
    StatsReporter for persistent statistics and query-log storage using a
    MariaDB/MySQL database instead of SQLite.

Notes:
  - This backend intentionally mirrors the logical schema and behaviour of the
    SqliteStatsStore so callers remain backend-agnostic.
  - The underlying DB driver (mariadb or mysql-connector-python) is imported
    lazily so that Foghorn does not require it unless this backend is used.
  - Config may specify:
      - driver: auto|mariadb|mysql-connector-python (or mysql)
      - driver_fallback: auto|none|<driver>|[<driver>, ...]
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from foghorn.plugins.db_drivers import (
    import_mysql_driver,
)
from foghorn.plugins.querylog.common import (
    BLOCKED_QUERY_STATUSES,
    ensure_query_log_columns,
)
from foghorn.plugins.sql_safety import (
    resolve_query_log_group_column,
    validate_sql_placeholder,
)
from foghorn.security_limits import (
    MAX_QUERY_LOG_AGG_GROUPED_RESULTS,
    MAX_QUERY_LOG_LATENCY_SAMPLES,
    enforce_query_log_aggregate_bucket_limit,
)
from foghorn.utils import dns_names

from .base import BaseStatsStore, QueryLogAggregateResult, QueryLogSelectResult

logger = logging.getLogger(__name__)

# MariaDB/MySQL errors that mean "retry the transaction": concurrent row
# changes under snapshot isolation (1020), deadlocks (1213), and lock waits
# (1205). Message matching covers drivers that omit errno.
_RETRIABLE_MYSQL_ERRNOS = frozenset({1020, 1205, 1213})
_FLUSH_MAX_ATTEMPTS = 5

# Columns the current query_log schema requires beyond the pre-upgrade
# baseline (client_host is accepted for signature parity but not persisted by
# this backend). Existing databases missing any of them fail closed at
# startup until the offline migration script runs; fresh installs create the
# full schema and are unaffected.
QUERY_LOG_REQUIRED_COLUMNS: tuple[str, ...] = ("latency_ms", "server_id")

# Offline migration script for this backend's query_log schema.
QUERY_LOG_MIGRATION_SCRIPT = "scripts/migrate_query_log_mysql.py"


def _is_retriable_mysql_error(exc: BaseException) -> bool:
    """Brief: Return True when a MySQL/MariaDB error should be retried.

    Inputs:
      - exc: Exception raised by the DB driver.

    Outputs:
      - bool: True for concurrent-update / deadlock / lock-wait failures.
    """

    errno = getattr(exc, "errno", None)
    try:
        if errno is not None and int(errno) in _RETRIABLE_MYSQL_ERRNOS:
            return True
    except (TypeError, ValueError):
        pass

    msg = str(exc).lower()
    return (
        "try restarting transaction" in msg
        or "record has changed since last read" in msg
        or "deadlock" in msg
        or "lock wait timeout" in msg
    )


def _retry_log_level(attempt: int, max_attempts: int) -> int:
    """Brief: Map a retry attempt number to the conflict log level.

    Inputs:
      - attempt: The 1-based attempt that just failed.
      - max_attempts: Total attempts for this operation.

    Outputs:
      - logging level: DEBUG on the first attempt, INFO on the second,
        WARNING from the third onward, ERROR on the final attempt.
    """

    if attempt >= max_attempts:
        return logging.ERROR
    if attempt == 1:
        return logging.DEBUG
    if attempt == 2:
        return logging.INFO
    return logging.WARNING


def _nearest_rank_ms(samples: List[float], numerator: int, denominator: int) -> float:
    """Brief: Nearest-rank percentile over ascending-sorted latency samples.

    Inputs:
      - samples: sample values sorted ascending; must be non-empty.
      - numerator/denominator: the percentile as the fraction num/den
        (1/2, 9/10, 99/100), computed with integer math so bucket boundaries
        do not drift with float rounding.

    Outputs:
      - The sample at 1-based rank ceil(n * numerator / denominator), matching
        the nearest-rank semantics of the SQLite window-function and Postgres
        percentile_disc backends.
    """
    n = len(samples)
    rank = (n * numerator + denominator - 1) // denominator
    if rank < 1:
        rank = 1
    elif rank > n:
        rank = n
    return float(samples[rank - 1])


class MySqlStatsStore(BaseStatsStore):
    """MySQL/MariaDB-backed persistent statistics and query-log backend.

    This backend stores the same logical ``counts`` and ``query_log`` tables as
    the SQLite implementation, but in a MariaDB/MySQL database.

    Inputs (constructor):
        host: Database host (default "127.0.0.1").
        port: Database port (default 3306).
        user: Database username.
        password: Database password.
        database: Database name.
        connect_kwargs: Optional mapping of additional keyword arguments passed
            through to the underlying driver's ``connect`` function
            (for example, ssl, unix_socket).
        driver: Preferred DB driver (auto|mariadb|mysql-connector-python or mysql).
        driver_fallback: Fallback policy for driver import:
            - auto (default): try the other driver as a fallback.
            - none: do not fall back.
            - <driver> or [<driver>, ...]: explicit fallback list.

    Outputs:
        Initialized MySqlStatsStore instance with ensured schema.
    """

    # Aliases used by the stats backend registry.
    aliases = ("mysql", "mariadb")

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 3306,
        user: Optional[str] = None,
        password: Optional[str] = None,
        database: str = "foghorn_stats",
        server_id: Optional[str] = None,
        connect_kwargs: Optional[Dict[str, Any]] = None,
        async_logging: bool = True,
        max_logging_queue: int = 16384,
        batch_writes: bool = False,
        batch_time_sec: float = 15.0,
        batch_max_size: int = 1000,
        retention_max_records: Optional[int] = None,
        retention_days: Optional[float] = None,
        retention_max_bytes: Optional[int] = None,
        retention_prune_interval_seconds: Optional[float] = None,
        retention_prune_every_n_inserts: Optional[int] = None,
        retention_optimize_on_prune: bool = False,
        retention_optimize_interval_seconds: Optional[float] = None,
        driver: Optional[str] = None,
        driver_fallback: object = None,
        **_: Any,
    ) -> None:
        """Initialize connection, batching, and retention state for this backend.

        Inputs:
            host: Database host.
            port: Database port.
            user: Optional database username.
            password: Optional database password.
            database: Target database name.
            server_id: Stable identifier of the answering Foghorn instance,
                stamped on every query-log row (defaults to the host name).
            connect_kwargs: Optional extra driver ``connect`` kwargs.
            async_logging: Whether to route writes through BaseStatsStore queue.
            max_logging_queue: Maximum queued async operations.
            batch_writes: Whether SQL writes are buffered before flush.
            batch_time_sec: Max age of a pending batch before flush.
            batch_max_size: Max queued SQL statements before flush.
            retention_max_records: Optional query_log row-count cap.
            retention_days: Optional query_log age cap in days.
            retention_max_bytes: Optional estimated query_log byte cap.
            retention_prune_interval_seconds: Optional prune interval gate.
            retention_prune_every_n_inserts: Optional prune insert cadence.
            retention_optimize_on_prune: Whether to run OPTIMIZE TABLE post-prune.
            retention_optimize_interval_seconds: Optional optimize interval gate.
            driver: Preferred driver selector.
            driver_fallback: Fallback driver selector.

        Outputs:
            None.
        """
        driver_mod, param_style = import_mysql_driver(
            driver=driver,
            driver_fallback=driver_fallback,
            consumer_name="MySqlStatsStore",
        )

        kwargs: Dict[str, Any] = {
            "host": host,
            "port": int(port),
            "database": database,
        }
        if user is not None:
            kwargs["user"] = user
        if password is not None:
            kwargs["password"] = password
        if connect_kwargs:
            kwargs.update(dict(connect_kwargs))

        self._driver = driver_mod
        self._placeholder = validate_sql_placeholder(
            "%s" if param_style == "format" else "?",
            allowed_placeholders={"%s", "?"},
        )
        self._server_id = BaseStatsStore._resolve_server_id(server_id)
        self._conn = driver_mod.connect(**kwargs)

        # Use async logging by default for SQL stats backends.
        self._async_logging = bool(async_logging)
        # BaseStatsStore worker queue capacity
        try:
            self._max_logging_queue = int(max_logging_queue)
        except Exception:
            self._max_logging_queue = 16384
        self._batch_writes = bool(batch_writes)
        self._batch_time_sec = float(batch_time_sec)
        self._batch_max_size = int(batch_max_size)
        self._lock = threading.RLock()
        self._pending_ops: List[Tuple[str, Tuple[Any, ...]]] = []
        self._pending_retention = False
        self._last_flush = time.time()
        self._query_log_retention_max_records = (
            BaseStatsStore._normalize_retention_max_records(retention_max_records)
        )
        self._query_log_retention_days = BaseStatsStore._normalize_retention_days(
            retention_days
        )
        self._query_log_retention_max_bytes = (
            BaseStatsStore._normalize_retention_max_bytes(retention_max_bytes)
        )
        self._query_log_retention_prune_interval_seconds = (
            BaseStatsStore._normalize_retention_prune_interval_seconds(
                retention_prune_interval_seconds
            )
        )
        normalized_prune_every_n_inserts = (
            BaseStatsStore._normalize_retention_prune_every_n_inserts(
                retention_prune_every_n_inserts
            )
        )
        (
            self._query_log_retention_prune_interval_seconds,
            self._query_log_retention_prune_every_n_inserts,
        ) = BaseStatsStore._normalize_retention_prune_cadence_defaults(
            retention_max_records=self._query_log_retention_max_records,
            retention_max_bytes=self._query_log_retention_max_bytes,
            retention_prune_interval_seconds=self._query_log_retention_prune_interval_seconds,
            retention_prune_every_n_inserts=normalized_prune_every_n_inserts,
        )
        self._query_log_retention_seen_inserts = 0
        self._query_log_retention_last_prune_ts = 0.0
        self._retention_optimize_on_prune = bool(retention_optimize_on_prune)
        self._retention_optimize_interval_seconds = (
            BaseStatsStore._normalize_retention_prune_interval_seconds(
                retention_optimize_interval_seconds
            )
        )
        self._retention_last_optimize_ts = 0.0

        self._ensure_schema()

    # ------------------------------------------------------------------
    # Schema and connection helpers
    # ------------------------------------------------------------------
    def _ensure_schema(self) -> None:
        """Ensure counts and query_log tables and indexes exist.

        Fresh databases get the full current schema. An existing query_log
        table missing required columns raises QueryLogSchemaError naming them
        and pointing at the offline migration script; existing databases are
        never auto-ALTERed.

        Inputs:
            None.

        Outputs:
            None; creates tables/indexes if they do not already exist.

        Raises:
            QueryLogSchemaError: When an existing database predates the
                current query_log schema.
        """

        conn = self._conn
        cur = conn.cursor()

        # counts table mirrors the SQLite schema: primary key on (scope, key).
        # `key` is a reserved word in MySQL/MariaDB, so it must be backtick-
        # quoted everywhere it appears as a column identifier.
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS counts (
                scope VARCHAR(255) NOT NULL,
                `key` VARCHAR(255) NOT NULL,
                value BIGINT NOT NULL DEFAULT 1,
                PRIMARY KEY (scope, `key`)
            ) ENGINE=InnoDB
            """
        )

        # query_log table mirrors the SQLite schema closely.
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS query_log (
                id           BIGINT NOT NULL AUTO_INCREMENT,
                ts           DOUBLE NOT NULL,
                client_ip    VARCHAR(64) NOT NULL,
                name         VARCHAR(255) NOT NULL,
                qtype        VARCHAR(16) NOT NULL,
                upstream_id  VARCHAR(255) NULL,
                rcode        VARCHAR(32) NULL,
                status       VARCHAR(32) NULL,
                error        TEXT NULL,
                first        TEXT NULL,
                result_json  MEDIUMTEXT NOT NULL,
                latency_ms   DOUBLE NULL,
                server_id    VARCHAR(64) NULL,
                PRIMARY KEY (id),
                INDEX idx_query_log_ts (ts),
                INDEX idx_query_log_name_ts (name, ts),
                INDEX idx_query_log_client_ts (client_ip, ts),
                INDEX idx_query_log_upstream_ts (upstream_id, ts)
            ) ENGINE=InnoDB
            """
        )

        # Fail closed on databases that predate the current query_log schema:
        # the CREATE TABLE above only creates fresh tables; stale tables must
        # be migrated offline via QUERY_LOG_MIGRATION_SCRIPT before startup.
        cur.execute(
            "SELECT COLUMN_NAME FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'query_log'"
        )
        present = {str(row[0]) for row in cur}
        ensure_query_log_columns(
            backend="mysql",
            required=QUERY_LOG_REQUIRED_COLUMNS,
            present=present,
            migration_script=QUERY_LOG_MIGRATION_SCRIPT,
        )

        conn.commit()

    # ------------------------------------------------------------------
    # Health and lifecycle
    # ------------------------------------------------------------------
    def _flush_pending_writes(self) -> None:
        """Flush pending batched operations, if batching is enabled.

        Inputs:
            None.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        with self._lock:
            self._flush_locked()

    def _flush_pending_writes_if_needed(self) -> None:
        """Flush batched SQL writes so subsequent reads are consistent.

        Inputs:
            None.

        Outputs:
            None.
        """

        self._flush_pending_writes()

    def _rollback_quiet(self) -> None:
        """Brief: Best-effort rollback to clear aborted or leftover transactions.

        Inputs:
            None.

        Outputs:
            None; connection is rolled back when the driver supports it.
        """

        conn = getattr(self, "_conn", None)
        if conn is None:
            return
        try:
            conn.rollback()
        except Exception:  # pragma: no cover - defensive
            pass

    def _execute(
        self,
        sql: str,
        params: Tuple[Any, ...],
        *,
        mark_query_log_retention: bool = False,
    ) -> None:
        """Execute SQL immediately or queue it for a batched flush.

        Inputs:
            sql: SQL statement text.
            params: SQL parameters tuple.
            mark_query_log_retention: When True, retention prune is evaluated
                once after the current batched flush succeeds.

        Outputs:
            None.
        """

        if not self._batch_writes:
            last_exc: Optional[BaseException] = None
            for attempt in range(1, _FLUSH_MAX_ATTEMPTS + 1):
                try:
                    # Drop any leftover read snapshot before mutating rows so
                    # concurrent writers cannot trip error 1020 on a stale view.
                    self._rollback_quiet()
                    cur = self._conn.cursor()
                    cur.execute(sql, params)
                    self._conn.commit()
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    self._rollback_quiet()
                    if attempt < _FLUSH_MAX_ATTEMPTS and _is_retriable_mysql_error(exc):
                        logger.warning(
                            "MySqlStatsStore write conflict (attempt %s/%s): %s",
                            attempt,
                            _FLUSH_MAX_ATTEMPTS,
                            exc,
                        )
                        time.sleep(min(0.05 * (2 ** (attempt - 1)), 0.5))
                        continue
                    raise
            if last_exc is not None:  # pragma: no cover - loop always breaks or raises
                raise last_exc
            if mark_query_log_retention:
                self._apply_query_log_retention()
            return

        with self._lock:
            self._pending_ops.append((sql, params))
            if mark_query_log_retention:
                self._pending_retention = True
            self._maybe_flush_locked()

    def _maybe_flush_locked(self) -> None:
        """Flush queued SQL operations when batch thresholds are reached.

        Inputs:
            None. Caller must hold ``self._lock``.

        Outputs:
            None.
        """

        if not self._batch_writes:
            return
        ops_len = len(self._pending_ops)
        if ops_len == 0:
            return

        now = time.time()
        age = now - self._last_flush
        if ops_len >= self._batch_max_size or age >= self._batch_time_sec:
            self._flush_locked()

    def _flush_locked(self) -> None:
        """Flush all pending SQL operations in a single commit.

        Retries the whole batch on concurrent-update / deadlock errors that
        MariaDB surfaces as "Record has changed since last read ... try
        restarting transaction". Always rolls back before retry so the
        connection is not left in an aborted transaction.

        Inputs:
            None. Caller must hold ``self._lock``.

        Outputs:
            None.
        """

        if not self._pending_ops:
            return

        pending_ops = list(self._pending_ops)
        run_retention = bool(self._pending_retention)

        flushed = False
        for attempt in range(1, _FLUSH_MAX_ATTEMPTS + 1):
            try:
                # End any open read snapshot before the write batch.
                self._rollback_quiet()
                cur = self._conn.cursor()
                for sql, params in pending_ops:
                    cur.execute(sql, params)
                self._conn.commit()
                self._pending_ops.clear()
                self._pending_retention = False
                self._last_flush = time.time()
                flushed = True
                break
            except Exception as exc:  # pragma: no cover - defensive
                self._rollback_quiet()
                if _is_retriable_mysql_error(exc):
                    logger.log(
                        _retry_log_level(attempt, _FLUSH_MAX_ATTEMPTS),
                        "MySqlStatsStore batched flush conflict (attempt %s/%s): %s",
                        attempt,
                        _FLUSH_MAX_ATTEMPTS,
                        exc,
                        exc_info=attempt >= _FLUSH_MAX_ATTEMPTS,
                    )
                    if attempt < _FLUSH_MAX_ATTEMPTS:
                        time.sleep(min(0.05 * (2 ** (attempt - 1)), 0.5))
                        continue
                    return
                logger.error(
                    "MySqlStatsStore batched flush failed: %s",
                    exc,
                    exc_info=True,
                )
                return

        if flushed and run_retention:
            self._apply_query_log_retention()

    def health_check(self) -> bool:
        """Return True when the underlying MySQL/MariaDB store is usable.

        Inputs:
            None.

        Outputs:
            bool: True when a trivial connectivity probe succeeds, else False.
        """

        try:
            cur = self._conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
            return True
        except Exception:  # pragma: no cover - defensive
            return False

    def validate_connection(self) -> bool:
        """Brief: Return True when the configured backend is reachable.

        Inputs:
          - None.

        Outputs:
          - bool: Result of the driver-level connectivity probe.
        """

        return self.health_check()

    def close(self) -> None:
        """Close the underlying connection.

        Inputs:
            None.

        Outputs:
            None; connection is closed if open.
        """

        try:
            self._flush_pending_writes()
            conn = getattr(self, "_conn", None)
            if conn is not None:
                conn.close()
        except Exception:  # pragma: no cover - defensive
            logger.exception("Error while closing MySqlStatsStore connection")

    # ------------------------------------------------------------------
    # Counter API
    # ------------------------------------------------------------------
    def increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Dispatch aggregate counter increments synchronously or via worker.

        Inputs:
            scope: Logical scope (e.g. "totals").
            key: Counter key within the scope.
            delta: Increment value (may be negative).

        Outputs:
            None; increments immediately when async_logging is False, otherwise
            enqueues the operation on the BaseStatsStore worker queue.
        """

        if getattr(self, "_async_logging", False):
            super().increment_count(scope, key, delta)
        else:
            self._increment_count(scope, key, delta)

    def _increment_count(self, scope: str, key: str, delta: int = 1) -> None:
        """Increment an aggregate counter in the counts table.

        Inputs:
            scope: Logical scope (e.g. "totals").
            key: Counter key within the scope.
            delta: Increment value (may be negative).

        Outputs:
            None.
        """

        ph = self._placeholder
        sql = (
            f"INSERT INTO counts(scope, `key`, value) VALUES({ph}, {ph}, {ph}) "
            "ON DUPLICATE KEY UPDATE value = value + VALUES(value)"
        )
        self._execute(sql, (scope, key, int(delta)))

    def set_count(self, scope: str, key: str, value: int) -> None:
        """Set an aggregate counter in the counts table.

        Inputs:
            scope: Logical scope.
            key: Counter key within the scope.
            value: New integer value to set.

        Outputs:
            None.
        """

        ph = self._placeholder
        sql = (
            f"INSERT INTO counts(scope, `key`, value) VALUES({ph}, {ph}, {ph}) "
            "ON DUPLICATE KEY UPDATE value = VALUES(value)"
        )
        self._execute(sql, (scope, key, int(value)))

    def has_counts(self) -> bool:
        """Return True if the counts table contains at least one row.

        Inputs:
            None.

        Outputs:
            bool indicating whether counts has rows.
        """

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT 1 FROM counts LIMIT 1")
        return cur.fetchone() is not None

    def export_counts(self) -> Dict[str, Dict[str, int]]:
        """Export all aggregate counters from the counts table.

        Inputs:
            None.

        Outputs:
            Mapping of scope -> {key -> value} for all rows in counts.
        """

        result: Dict[str, Dict[str, int]] = {}
        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT scope, `key`, value FROM counts")
        for scope, key, value in cur:
            scope_map = result.setdefault(str(scope), {})
            try:
                scope_map[str(key)] = int(value)
            except (TypeError, ValueError):  # pragma: no cover - defensive
                continue
        return result

    # ------------------------------------------------------------------
    # Query-log API
    # ------------------------------------------------------------------
    def insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: Optional[str],
        rcode: Optional[str],
        status: Optional[str],
        error: Optional[str],
        first: Optional[str],
        result_json: str,
        latency_ms: Optional[float] = None,
        client_host: Optional[str] = None,
    ) -> None:
        """Dispatch a DNS query entry synchronously or via async worker.

        Inputs:
            ts: Unix timestamp (float seconds).
            client_ip: Client IP address string.
            name: Normalized query name.
            qtype: Query type string.
            upstream_id: Optional upstream identifier.
            rcode: Optional DNS response code.
            status: Optional high-level status string.
            error: Optional error summary.
            first: Optional first answer value.
            result_json: JSON-encoded result payload.
            latency_ms: Optional end-to-end latency in milliseconds.
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).


        Outputs:
            None; appends immediately when async_logging is False, otherwise
            enqueues the operation on the BaseStatsStore worker queue.
        """

        if getattr(self, "_async_logging", False):
            super().insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
            )
        else:
            self._insert_query_log(
                ts,
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                latency_ms,
                client_host,
            )

    def _insert_query_log(
        self,
        ts: float,
        client_ip: str,
        name: str,
        qtype: str,
        upstream_id: Optional[str],
        rcode: Optional[str],
        status: Optional[str],
        error: Optional[str],
        first: Optional[str],
        result_json: str,
        latency_ms: Optional[float] = None,
        client_host: Optional[str] = None,
    ) -> None:
        """Append a DNS query entry to the query_log table.

        Inputs:
            ts: Unix timestamp (float seconds).
            client_ip: Client IP address string.
            name: Normalized query name.
            qtype: Query type string.
            upstream_id: Optional upstream identifier.
            rcode: Optional DNS response code.
            status: Optional high-level status string.
            error: Optional error summary.
            first: Optional first answer value.
            result_json: JSON-encoded result payload.
            latency_ms: Optional end-to-end latency in milliseconds (NULL when
                the caller has no timing).
            client_host: Optional hostname hint for client_ip (accepted for
            signature parity; not persisted by this backend).


        Outputs:
            None.
        """

        ph = self._placeholder
        sql = (
            "INSERT INTO query_log (ts, client_ip, name, qtype, upstream_id, rcode, "  # noqa: S608 - placeholder token validated in __init__
            "status, error, first, result_json, latency_ms, server_id) "
            f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph}, {ph})"  # noqa: S608 - placeholder token validated in __init__
        )
        self._execute(
            sql,
            (
                float(ts),
                client_ip,
                name,
                qtype,
                upstream_id,
                rcode,
                status,
                error,
                first,
                result_json,
                float(latency_ms) if latency_ms is not None else None,
                self._server_id,
            ),
            mark_query_log_retention=True,
        )

    def _apply_query_log_retention(self) -> None:
        """Brief: Enforce configured query-log retention limits.

        Inputs:
            None.

        Outputs:
            None; applies any configured retention limits by age, max-records,
            and/or estimated total bytes, then optionally optimizes query_log
            when pruning changed table contents.
        """

        cutoff_ts = BaseStatsStore._retention_cutoff_ts(
            self._query_log_retention_days,
            now_ts=time.time(),
        )
        max_records = self._query_log_retention_max_records
        max_bytes = self._query_log_retention_max_bytes
        now_ts = time.time()
        if cutoff_ts is None and max_records is None and max_bytes is None:
            return
        if not self._should_run_query_log_retention_prune(now_ts=now_ts):
            return

        ph = self._placeholder
        cur = self._conn.cursor()

        try:
            changed = False
            if cutoff_ts is not None:
                cur.execute(
                    f"DELETE FROM query_log WHERE ts < {ph}",  # noqa: S608 - placeholder token validated in __init__
                    (float(cutoff_ts),),
                )
                changed = changed or bool(getattr(cur, "rowcount", 0))

            if max_records is not None:
                changed = (
                    self._prune_query_log_to_max_records(int(max_records)) or changed
                )

            if max_bytes is not None:
                changed = self._prune_query_log_to_max_bytes(int(max_bytes)) or changed

            self._conn.commit()
            if changed:
                self._maybe_optimize_query_log_table(now_ts=now_ts)
        except Exception as exc:  # pragma: no cover - defensive
            logger.error(
                "MySqlStatsStore retention prune failed: %s", exc, exc_info=True
            )

    def _prune_query_log_to_max_records(self, max_records: int) -> bool:
        """Brief: Remove oldest rows beyond a max-record retention boundary.

        Inputs:
            max_records: Maximum rows to retain in query_log.

        Outputs:
            bool: True when one or more rows were deleted.
        """

        if max_records <= 0:  # pragma: nocover - invalid cap already normalized out
            return False

        ph = self._placeholder
        cur_cutoff = self._conn.cursor()
        cutoff_sql = f"SELECT ts, id FROM query_log ORDER BY ts DESC, id DESC LIMIT 1 OFFSET {ph}"  # noqa: S608 - placeholder token validated in __init__
        cur_cutoff.execute(
            cutoff_sql,
            (int(max_records),),
        )
        cutoff_row = cur_cutoff.fetchone()
        if cutoff_row is None:
            return False

        cutoff_ts = float(cutoff_row[0])
        cutoff_id = int(cutoff_row[1])
        cur = self._conn.cursor()
        delete_sql = f"DELETE FROM query_log WHERE ts < {ph} OR (ts = {ph} AND id <= {ph})"  # noqa: S608 - placeholder token validated in __init__
        cur.execute(
            delete_sql,
            (cutoff_ts, cutoff_ts, cutoff_id),
        )
        return bool(getattr(cur, "rowcount", 0))

    def _prune_query_log_to_max_bytes(self, max_bytes: int) -> bool:
        """Brief: Remove oldest rows until estimated query_log bytes fit a cap.

        Inputs:
            max_bytes: Maximum estimated bytes to retain in query_log.

        Outputs:
            bool: True when one or more rows were deleted.
        """

        if max_bytes <= 0:  # pragma: nocover - invalid cap already normalized out
            return False

        ph = self._placeholder
        changed = False
        max_passes = 32
        for _ in range(max_passes):
            cur = self._conn.cursor()
            cur.execute(
                """
                SELECT
                    COALESCE(
                        SUM(
                            OCTET_LENGTH(client_ip)
                            + OCTET_LENGTH(name)
                            + OCTET_LENGTH(qtype)
                            + OCTET_LENGTH(COALESCE(upstream_id, ''))
                            + OCTET_LENGTH(COALESCE(rcode, ''))
                            + OCTET_LENGTH(COALESCE(status, ''))
                            + OCTET_LENGTH(COALESCE(error, ''))
                            + OCTET_LENGTH(COALESCE(first, ''))
                            + OCTET_LENGTH(result_json)
                            + 64
                        ),
                        0
                    ),
                    COUNT(1)
                FROM query_log
                """
            )
            row = cur.fetchone()
            total_bytes = int(row[0] or 0) if row else 0
            total_rows = int(row[1] or 0) if row else 0
            if total_bytes <= max_bytes or total_rows <= 0:
                break

            over = max(1, total_bytes - int(max_bytes))
            ratio = float(over) / float(max(total_bytes, 1))
            rows_to_delete = max(1, min(total_rows, int(math.ceil(ratio * total_rows))))

            cur_del = self._conn.cursor()
            prune_sql = (
                "DELETE FROM query_log WHERE id IN ("  # noqa: S608 - placeholder token validated in __init__
                "SELECT id FROM ("
                f"SELECT id FROM query_log ORDER BY ts ASC, id ASC LIMIT {ph}"  # noqa: S608 - placeholder token validated in __init__
                ") AS doomed"
                ")"
            )
            cur_del.execute(
                prune_sql,
                (int(rows_to_delete),),
            )
            if not bool(getattr(cur_del, "rowcount", 0)):
                break
            changed = True

        return changed

    def _maybe_optimize_query_log_table(self, *, now_ts: float) -> None:
        """Brief: Run optional MySQL table optimization after retention pruning.

        Inputs:
            now_ts: Current Unix timestamp used for interval gating.

        Outputs:
            None.
        """

        if not self._retention_optimize_on_prune:
            return

        interval = self._retention_optimize_interval_seconds
        if interval is not None:
            try:
                last = float(getattr(self, "_retention_last_optimize_ts", 0.0) or 0.0)
            except Exception:
                last = 0.0
            if last > 0.0 and (float(now_ts) - last) < float(interval):
                return

        try:
            cur = self._conn.cursor()
            cur.execute("OPTIMIZE TABLE query_log")
            self._conn.commit()
            self._retention_last_optimize_ts = float(now_ts)
        except Exception:  # pragma: no cover - defensive
            logger.exception("MySqlStatsStore optimize table failed")

    def has_query_log(self) -> bool:
        """Return True if the query_log table contains at least one row.

        Inputs:
            None.

        Outputs:
            bool indicating whether query_log has rows.
        """

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute("SELECT 1 FROM query_log LIMIT 1")
        return cur.fetchone() is not None

    def supports_query_log_clear(self) -> bool:
        """Brief: Return True because MySQL backend supports filtered clears.

        Inputs:
            None.

        Outputs:
            bool: Always True.
        """

        return True

    @staticmethod
    def _append_optional_text_filter(
        raw_filters: Dict[str, Any],
        key: str,
        *,
        where: List[str],
        params: List[Any],
        normalized: Dict[str, Any],
        clause: str,
        normalizer: Callable[[str], str],
    ) -> None:
        """Brief: Add a normalized text filter to SQL fragments when present.

        Inputs:
            raw_filters: Raw filter mapping provided by the caller.
            key: Filter key to inspect in ``raw_filters``.
            where: Mutable list of SQL WHERE fragments.
            params: Mutable SQL bind-parameter list.
            normalized: Mutable normalized-filter output mapping.
            clause: SQL clause with one placeholder for the filter value.
            normalizer: Callable applied to the stripped filter text.

        Outputs:
            None.
        """

        raw_value = raw_filters.get(key)
        if raw_value is None:
            return
        value_text = str(raw_value).strip()
        if not value_text:
            return
        value = normalizer(value_text)
        where.append(clause)
        params.append(value)
        normalized[key] = value

    def clear_query_log(
        self,
        *,
        filters: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Brief: Delete query-log rows matching optional filters.

        Inputs:
            filters: Optional filter mapping supporting before_ts, client_ip,
                qname, qtype, rcode, and status.
            dry_run: When True, only return match counts.

        Outputs:
            Dict with keys matched/deleted/dry_run/filters.
        """

        raw = dict(filters or {})
        normalized = BaseStatsStore._normalize_query_log_clear_filters(
            raw,
            qname_normalizer=dns_names.normalize_name,
        )
        where: List[str] = []
        params: List[Any] = []
        ph = self._placeholder
        if "before_ts" in normalized:
            where.append(f"ts < {ph}")
            params.append(float(normalized["before_ts"]))
        if "client_ip" in normalized:
            where.append(f"client_ip = {ph}")
            params.append(normalized["client_ip"])
        if "qname" in normalized:
            qname = str(normalized["qname"])
            where.append(f"(name = {ph} OR name LIKE {ph})")
            params.extend([qname, f"%.{qname}"])
        if "qtype" in normalized:
            where.append(f"qtype = {ph}")
            params.append(normalized["qtype"])
        if "rcode" in normalized:
            where.append(f"rcode = {ph}")
            params.append(normalized["rcode"])
        if "status" in normalized:
            where.append(f"LOWER(COALESCE(status, '')) = {ph}")
            params.append(normalized["status"])

        where_sql = (" WHERE " + " AND ".join(where)) if where else ""

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute(
            f"SELECT COUNT(1) FROM query_log{where_sql}",  # noqa: S608 - where_sql contains only fixed allowlisted clauses with bound params
            tuple(params),
        )
        row = cur.fetchone()
        matched = int(row[0]) if row else 0

        deleted = 0
        if not dry_run and matched > 0:
            cur_del = self._conn.cursor()
            cur_del.execute(
                f"DELETE FROM query_log{where_sql}",  # noqa: S608 - where_sql contains only fixed allowlisted clauses with bound params
                tuple(params),
            )
            self._conn.commit()
            deleted = int(getattr(cur_del, "rowcount", 0) or 0)

        return {
            "matched": int(matched),
            "deleted": int(0 if dry_run else deleted),
            "dry_run": bool(dry_run),
            "filters": normalized,
        }

    def select_query_log(
        self,
        client_ip: Optional[str] = None,
        qtype: Optional[str] = None,
        qname: Optional[str] = None,
        rcode: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        ede_code: Optional[str] = None,
        min_latency_ms: Optional[float] = None,
        max_latency_ms: Optional[float] = None,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        page: int = 1,
        page_size: int = 100,
    ) -> QueryLogSelectResult:
        """Select query_log rows with basic filtering and pagination.

        Inputs:
            client_ip: Optional client IP filter.
            qtype: Optional qtype filter.
            qname: Optional qname filter.
            rcode: Optional rcode filter.
            status: Optional status filter.
            source: Optional result.source filter.
            ede_code: Optional result.ede_code filter.
            min_latency_ms: Optional inclusive lower bound for per-query
                latency (milliseconds); rows without recorded latency (NULL)
                never match when a bound is set.
            max_latency_ms: Optional inclusive upper bound for per-query
                latency (milliseconds); same NULL semantics as min_latency_ms.
            start_ts: Optional inclusive start timestamp.
            end_ts: Optional exclusive end timestamp.
            page: 1-based page index.
            page_size: Max rows per page.

        Outputs:
            Dictionary with total, page, page_size, total_pages, and items.
        """

        normalized_args = BaseStatsStore._normalize_query_log_select_args(
            client_ip=client_ip,
            qtype=qtype,
            qname=qname,
            rcode=rcode,
            status=status,
            source=source,
            ede_code=ede_code,
            min_latency_ms=min_latency_ms,
            max_latency_ms=max_latency_ms,
            start_ts=start_ts,
            end_ts=end_ts,
            page=page,
            page_size=page_size,
            qname_normalizer=dns_names.normalize_name,
        )
        page_i = int(normalized_args["page"])
        page_size_i = int(normalized_args["page_size"])

        where: List[str] = []
        params: List[Any] = []
        client_ip_s = normalized_args["client_ip"]
        qtype_s = normalized_args["qtype"]
        qname_s = normalized_args["qname"]
        rcode_s = normalized_args["rcode"]
        status_s = normalized_args["status"]
        source_s = normalized_args["source"]
        start_ts_f = normalized_args["start_ts"]
        end_ts_f = normalized_args["end_ts"]
        min_latency_f = normalized_args["min_latency_ms"]
        max_latency_f = normalized_args["max_latency_ms"]
        ede_code_i = normalized_args["ede_code"]
        ede_code_invalid = bool(normalized_args["ede_code_invalid"])
        has_ede_code_filter = bool(normalized_args["has_ede_code_filter"])

        if client_ip_s:
            where.append(f"client_ip = {self._placeholder}")
            params.append(client_ip_s)
        if qtype_s:
            where.append(f"qtype = {self._placeholder}")
            params.append(qtype_s)
        if qname_s:
            where.append(f"name = {self._placeholder}")
            params.append(qname_s)
        if rcode_s:
            where.append(f"rcode = {self._placeholder}")
            params.append(rcode_s)
        if status_s:
            where.append(f"LOWER(COALESCE(status, '')) = {self._placeholder}")
            params.append(status_s)
        if source_s:
            # Escape LIKE metacharacters so operator filters match literally.
            src_esc = (
                str(source_s)
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            ph = self._placeholder
            where.append(
                f"(LOWER(result_json) LIKE {ph} ESCAPE '\\' OR "
                f"LOWER(result_json) LIKE {ph} ESCAPE '\\')"
            )
            params.append(f'%"source":"{src_esc}"%')
            params.append(f'%"source": "{src_esc}"%')
        if has_ede_code_filter:
            if ede_code_invalid:
                where.append("1 = 0")
            else:
                ede_code_txt = str(ede_code_i)
                ph = self._placeholder
                where.append(
                    "("
                    f"LOWER(result_json) LIKE {ph} OR "
                    f"LOWER(result_json) LIKE {ph} OR "
                    f"LOWER(result_json) LIKE {ph} OR "
                    f"LOWER(result_json) LIKE {ph} OR "
                    f"LOWER(result_json) LIKE {ph} OR "
                    f"LOWER(result_json) LIKE {ph}"
                    ")"
                )
                params.append(f'%"ede_code":{ede_code_txt},%')
                params.append(f'%"ede_code":{ede_code_txt}' + "}%")
                params.append(f'%"ede_code": {ede_code_txt},%')
                params.append(f'%"ede_code": {ede_code_txt}' + "}%")
                params.append(f'%"ede_code":"{ede_code_txt}"%')
                params.append(f'%"ede_code": "{ede_code_txt}"%')
        if min_latency_f is not None:
            # Rows without recorded latency (NULL) never match a bound: SQL
            # comparisons against NULL are never true.
            where.append(f"latency_ms >= {self._placeholder}")
            params.append(min_latency_f)
        if max_latency_f is not None:
            where.append(f"latency_ms <= {self._placeholder}")
            params.append(max_latency_f)
        if start_ts_f is not None:
            where.append(f"ts >= {self._placeholder}")
            params.append(start_ts_f)
        if end_ts_f is not None:
            where.append(f"ts < {self._placeholder}")
            params.append(end_ts_f)

        where_sql = " WHERE " + " AND ".join(where) if where else ""

        self._flush_pending_writes()
        cur = self._conn.cursor()
        cur.execute(
            f"SELECT COUNT(1) FROM query_log{where_sql}",  # noqa: S608 - where_sql contains only fixed allowlisted clauses with bound params
            tuple(params),
        )
        row = cur.fetchone()
        total = int(row[0]) if row else 0

        offset = (page_i - 1) * page_size_i
        ph = self._placeholder
        sql = (
            "SELECT id, ts, client_ip, name, qtype, upstream_id, rcode, status, "  # noqa: S608 - where_sql clauses and placeholder token are validated
            "error, first, result_json, latency_ms, server_id "
            f"FROM query_log{where_sql} "
            f"ORDER BY ts DESC, id DESC LIMIT {ph} OFFSET {ph}"  # noqa: S608 - where_sql clauses and placeholder token are validated
        )
        cur2 = self._conn.cursor()
        cur2.execute(sql, tuple(params + [page_size_i, offset]))

        items: List[Dict[str, Any]] = []
        for (
            row_id,
            ts,
            client_ip_row,
            name_row,
            qtype_row,
            upstream_id,
            rcode_row,
            status_row,
            error_row,
            first_row,
            result_json,
            latency_ms_row,
            server_id_row,
        ) in cur2:
            try:
                result_obj = json.loads(result_json or "{}")
                if not isinstance(result_obj, dict):
                    result_obj = {"value": result_obj}
            except Exception:
                result_obj = {}

            items.append(
                {
                    "id": int(row_id),
                    "ts": float(ts),
                    "client_ip": str(client_ip_row),
                    "qname": str(name_row),
                    "qtype": str(qtype_row),
                    "upstream_id": (
                        str(upstream_id) if upstream_id is not None else None
                    ),
                    "rcode": str(rcode_row) if rcode_row is not None else None,
                    "status": str(status_row) if status_row is not None else None,
                    "error": str(error_row) if error_row is not None else None,
                    "first": str(first_row) if first_row is not None else None,
                    "result": result_obj,
                    "latency_ms": (
                        round(float(latency_ms_row), 3)
                        if latency_ms_row is not None
                        else None
                    ),
                    "server_id": (
                        str(server_id_row) if server_id_row is not None else None
                    ),
                }
            )

        if page_size_i > 0:
            total_pages = (total + page_size_i - 1) // page_size_i
        else:  # pragma: nocover - _normalize_page_args clamps page_size to >= 1
            total_pages = 0
        return {
            "total": total,
            "page": page_i,
            "page_size": page_size_i,
            "total_pages": total_pages,
            "items": items,
        }

    def aggregate_query_log_counts(
        self,
        start_ts: float,
        end_ts: float,
        interval_seconds: int,
        client_ip: Optional[str] = None,
        qtype: Optional[str] = None,
        qname: Optional[str] = None,
        rcode: Optional[str] = None,
        group_by: Optional[str] = None,
    ) -> QueryLogAggregateResult:
        """Aggregate query_log counts into fixed time buckets.

        Inputs:
            start_ts: Inclusive start timestamp.
            end_ts: Exclusive end timestamp.
            interval_seconds: Bucket size in seconds.
            client_ip: Optional client IP filter.
            qtype: Optional qtype filter.
            qname: Optional qname filter.
            rcode: Optional rcode filter.
            group_by: Optional grouping dimension (client_ip/qtype/qname/rcode).

        Outputs:
            Mapping with window metadata and aggregated bucket counts. Dense
            items carry avg/max latency plus nearest-rank p50/p90/p99
            percentiles (p50_ms/p90_ms/p99_ms) when latency samples exist and
            the range stays within MAX_QUERY_LOG_LATENCY_SAMPLES samples;
            percentile fields are None otherwise.
        """

        start_f, end_f, interval_i = BaseStatsStore._normalize_interval_args(
            start_ts, end_ts, interval_seconds
        )
        if interval_i <= 0 or end_f <= start_f:
            return {
                "start_ts": start_f,
                "end_ts": end_f,
                "interval_seconds": interval_i,
                "items": [],
            }

        where: List[str] = [
            f"ts >= {self._placeholder}",
            f"ts < {self._placeholder}",
        ]
        params: List[Any] = [start_f, end_f]

        if client_ip:
            where.append(f"client_ip = {self._placeholder}")
            params.append(client_ip.strip())
        if qtype:
            where.append(f"qtype = {self._placeholder}")
            params.append(qtype.strip().upper())
        if qname:
            where.append(f"name = {self._placeholder}")
            params.append(dns_names.normalize_name(qname))
        if rcode:
            where.append(f"rcode = {self._placeholder}")
            params.append(rcode.strip().upper())

        where_sql = " WHERE " + " AND ".join(where)

        group_col, group_label = resolve_query_log_group_column(group_by)

        self._flush_pending_writes()
        cur = self._conn.cursor()
        rows: List[Tuple[int, Optional[str], int]] = []
        # Dense (single-series) rows carry per-bucket latency summaries:
        # (bucket, count, avg_latency_ms, max_latency_ms). Percentiles come
        # from a capped raw-sample fetch into pct_by_bucket.
        lat_rows: List[Tuple[int, int, Optional[float], Optional[float]]] = []
        pct_by_bucket: Dict[
            int, Tuple[Optional[float], Optional[float], Optional[float]]
        ] = {}
        if group_col:
            ph = self._placeholder
            sql = (
                f"SELECT FLOOR((ts - {ph}) / {ph}) AS bucket, "  # noqa: S608 - group_col and where_sql are allowlisted; placeholder token validated
                f"{group_col} AS group_value, COUNT(1) AS c "
                f"FROM query_log{where_sql} "
                f"GROUP BY bucket, group_value ORDER BY bucket ASC LIMIT {ph}"  # noqa: S608 - group_col and where_sql are allowlisted; placeholder token validated
            )
            cur.execute(
                sql,
                tuple(
                    [start_f, interval_i]
                    + params
                    + [int(MAX_QUERY_LOG_AGG_GROUPED_RESULTS) + 1]
                ),
            )
            for bucket, group_value, c in cur:
                try:
                    b_i = int(bucket)
                    c_i = int(c)
                except Exception:
                    continue
                rows.append(
                    (b_i, str(group_value) if group_value is not None else None, c_i)
                )
        else:
            ph = self._placeholder
            sql = (
                f"SELECT FLOOR((ts - {ph}) / {ph}) AS bucket, COUNT(1) AS c, "  # noqa: S608 - where_sql contains only fixed allowlisted clauses
                "AVG(latency_ms) AS avg_latency_ms, MAX(latency_ms) AS max_latency_ms "
                f"FROM query_log{where_sql} "
                "GROUP BY bucket ORDER BY bucket ASC"  # noqa: S608 - where_sql contains only fixed allowlisted clauses
            )
            cur.execute(sql, tuple([start_f, interval_i] + params))
            for bucket, c, avg_ms, max_ms in cur:
                try:
                    b_i = int(bucket)
                    c_i = int(c)
                except Exception:
                    continue
                try:
                    avg_f = float(avg_ms) if avg_ms is not None else None
                except (TypeError, ValueError):
                    avg_f = None
                try:
                    max_f = float(max_ms) if max_ms is not None else None
                except (TypeError, ValueError):
                    max_f = None
                lat_rows.append((b_i, c_i, avg_f, max_f))

            # Per-bucket percentiles: MySQL/MariaDB has no percentile
            # aggregate (MariaDB also lacks the window functions SQLite
            # uses), so fetch raw latency samples under a row cap and
            # compute nearest-rank percentiles in Python. A range with
            # more samples than the cap omits the percentile fields
            # instead of bounding work by table size.
            #
            # This fetch must run on its own cursor, after the dense rows
            # above have been consumed: re-executing on `cur` while it is
            # still being iterated replaces its result set, which silently
            # truncates the dense buckets to the first row (the admin
            # throughput chart then reports zero for every later bucket).
            try:
                cap_i = int(MAX_QUERY_LOG_LATENCY_SAMPLES)
                pct_sql = (
                    f"SELECT FLOOR((ts - {ph}) / {ph}) AS bucket, latency_ms "  # noqa: S608 - where_sql contains only fixed allowlisted clauses
                    f"FROM query_log{where_sql} AND latency_ms IS NOT NULL "
                    f"ORDER BY bucket ASC, latency_ms ASC LIMIT {ph}"
                )
                pct_cur = self._conn.cursor()
                pct_cur.execute(
                    pct_sql,
                    tuple([start_f, interval_i] + params + [cap_i + 1]),
                )
                samples_by_bucket: Dict[int, List[float]] = {}
                fetched_i = 0
                truncated = False
                for bucket, latency_ms in pct_cur:
                    try:
                        b_key = int(bucket)
                        lat_f = float(latency_ms)
                    except (TypeError, ValueError):
                        continue
                    fetched_i += 1
                    if fetched_i > cap_i:
                        truncated = True
                        break
                    samples_by_bucket.setdefault(b_key, []).append(lat_f)
                if not truncated:
                    for b_key, vals in samples_by_bucket.items():
                        vals.sort()
                        pct_by_bucket[b_key] = (
                            _nearest_rank_ms(vals, 1, 2),
                            _nearest_rank_ms(vals, 9, 10),
                            _nearest_rank_ms(vals, 99, 100),
                        )
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(
                    "MySqlStatsStore aggregate_query_log_counts percentile fetch failed: %s",
                    exc,
                )
                pct_by_bucket = {}

        if not group_col:
            try:
                num = enforce_query_log_aggregate_bucket_limit(
                    start_f, end_f, interval_i
                )
            except ValueError as exc:
                logger.warning(
                    "MySqlStatsStore aggregate_query_log_counts rejected: %s", exc
                )
                return {
                    "start_ts": start_f,
                    "end_ts": end_f,
                    "interval_seconds": interval_i,
                    "items": [],
                }
            by_bucket = {b: (c, avg, mx) for (b, c, avg, mx) in lat_rows}
            items: List[Dict[str, Any]] = []
            for b in range(num):
                b_start = start_f + (b * interval_i)
                b_end = min(end_f, b_start + interval_i)
                count, avg_ms, max_ms = by_bucket.get(b, (0, None, None))
                p50, p90, p99 = pct_by_bucket.get(b, (None, None, None))
                items.append(
                    {
                        "bucket": b,
                        "bucket_start_ts": b_start,
                        "bucket_end_ts": b_end,
                        "count": int(count),
                        "avg_latency_ms": (
                            round(avg_ms, 3) if avg_ms is not None else None
                        ),
                        "max_latency_ms": (
                            round(max_ms, 3) if max_ms is not None else None
                        ),
                        "p50_ms": (round(p50, 3) if p50 is not None else None),
                        "p90_ms": (round(p90, 3) if p90 is not None else None),
                        "p99_ms": (round(p99, 3) if p99 is not None else None),
                    }
                )
            return {
                "start_ts": start_f,
                "end_ts": end_f,
                "interval_seconds": interval_i,
                "items": items,
            }

        items2: List[Dict[str, Any]] = []
        for b, g, c in rows:
            b_start = start_f + (b * interval_i)
            b_end = min(end_f, b_start + interval_i)
            items2.append(
                {
                    "bucket": int(b),
                    "bucket_start_ts": b_start,
                    "bucket_end_ts": b_end,
                    "group_by": group_label,
                    "group": g,
                    "count": int(c),
                }
            )

        return {
            "start_ts": start_f,
            "end_ts": end_f,
            "interval_seconds": interval_i,
            "items": items2,
        }

    # ------------------------------------------------------------------
    # Plugin activity
    # ------------------------------------------------------------------
    def plugin_query_activity(
        self,
        plugin_name: str,
        start_ts: float,
        end_ts: float,
        bucket_seconds: int,
        top_n: int = 10,
    ) -> Dict[str, Any]:
        """Brief: Per-plugin block activity from the raw query log.

        Inputs:
            plugin_name: Plugin name/label that result_json rows are
                attributed to (matched case-insensitively against the
                "source"/"plugin" keys of result_json).
            start_ts: Inclusive window start (Unix seconds).
            end_ts: Exclusive window end (Unix seconds).
            bucket_seconds: Bucket width in seconds (must be > 0).
            top_n: How many top blocked names to return (clamped 1-50).

        Outputs:
            Dict with keys window, blocks {window, all_time}, queries
            {window}, series (dense buckets across the window, each
            {t, blocks, queries}) and top_domains [{name, count}]. Same
            shape as the SQLite backend implementation.

        Notes:
            Attribution mirrors the resolve-pipeline telemetry: a row counts
            toward the plugin when result_json carries "source" or "plugin"
            equal to the plugin name. Rows without result_json never match.
            LIKE metacharacters in the name are escaped; backslash is MySQL's
            default LIKE escape character, so no ESCAPE clause is needed.
        """
        empty: Dict[str, Any] = {
            "window": {
                "start_ts": float(start_ts) if start_ts is not None else 0.0,
                "end_ts": float(end_ts) if end_ts is not None else 0.0,
                "bucket_seconds": (
                    int(bucket_seconds) if bucket_seconds is not None else 0
                ),
            },
            "blocks": {"window": 0, "all_time": 0},
            "queries": {"window": 0},
            "series": [],
            "top_domains": [],
        }
        try:
            start_f = float(start_ts)
            end_f = float(end_ts)
            bs_i = int(bucket_seconds)
            top_i = max(1, min(int(top_n), 50))
        except (TypeError, ValueError):
            return empty
        if bs_i <= 0 or end_f <= start_f:
            return empty

        name_s = str(plugin_name).strip().lower()
        if not name_s:
            return empty
        name_esc = name_s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        ph = self._placeholder
        attrib = (
            "("
            f"LOWER(result_json) LIKE {ph} OR "
            f"LOWER(result_json) LIKE {ph} OR "
            f"LOWER(result_json) LIKE {ph} OR "
            f"LOWER(result_json) LIKE {ph}"
            ")"
        )
        attrib_params: List[Any] = [
            f'%"source":"{name_esc}"%',
            f'%"source": "{name_esc}"%',
            f'%"plugin":"{name_esc}"%',
            f'%"plugin": "{name_esc}"%',
        ]

        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes()
            cur = self._conn.cursor()

            def _bucket_counts(sql: str, params: List[Any]) -> Dict[int, int]:
                cur.execute(sql, tuple(params))
                out: Dict[int, int] = {}
                for bucket_i, n in cur:
                    out[int(bucket_i)] = int(n)
                return out

            blk_rows = _bucket_counts(
                f"SELECT FLOOR(ts / {ph}) AS bucket, COUNT(1) AS c FROM query_log "  # noqa: S608 - placeholder token validated
                f"WHERE ts >= {ph} AND ts < {ph} AND {attrib} GROUP BY bucket",
                [bs_i, start_f, end_f] + attrib_params,
            )
            qry_rows = _bucket_counts(
                f"SELECT FLOOR(ts / {ph}) AS bucket, COUNT(1) AS c FROM query_log "  # noqa: S608 - placeholder token validated
                f"WHERE ts >= {ph} AND ts < {ph} GROUP BY bucket",
                [bs_i, start_f, end_f],
            )

            cur.execute(
                f"SELECT name, COUNT(1) AS c FROM query_log "  # noqa: S608 - attrib contains only fixed allowlisted LIKE clauses with bound params
                f"WHERE ts >= {ph} AND ts < {ph} AND {attrib} "
                f"GROUP BY name ORDER BY c DESC, name ASC LIMIT {ph}",
                tuple([start_f, end_f] + attrib_params + [top_i]),
            )
            top_domains = [{"name": str(r[0]), "count": int(r[1])} for r in cur]

            cur.execute(
                f"SELECT COUNT(1) FROM query_log WHERE {attrib}",  # noqa: S608 - attrib contains only fixed allowlisted LIKE clauses with bound params
                tuple(attrib_params),
            )
            row = cur.fetchone()
            all_time = int(row[0]) if row else 0

            k_start = int(start_f // bs_i)
            k_end = int(end_f // bs_i)
            # The end bound is exclusive: drop the bucket that starts at
            # (or beyond) end_ts. Integer comparison avoids float epsilon
            # issues at large timestamps.
            if k_end * bs_i >= end_f:
                k_end -= 1
            if k_end < k_start:
                k_end = k_start
            series: List[Dict[str, Any]] = []
            blocks_window = 0
            queries_window = 0
            for k in range(k_start, k_end + 1):
                b = int(blk_rows.get(k, 0))
                q = int(qry_rows.get(k, 0))
                blocks_window += b
                queries_window += q
                series.append({"t": k * bs_i, "blocks": b, "queries": q})

            return {
                "window": {
                    "start_ts": start_f,
                    "end_ts": end_f,
                    "bucket_seconds": bs_i,
                },
                "blocks": {"window": blocks_window, "all_time": all_time},
                "queries": {"window": queries_window},
                "series": series,
                "top_domains": top_domains,
            }
        except Exception as exc:
            logger.warning("plugin_query_activity failed: %s", exc, exc_info=True)
            return empty

    def top_blocked_query_log(
        self,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        """Brief: Top blocked names from the raw query log.

        Inputs:
            start_ts: Optional inclusive window start (Unix seconds).
            end_ts: Optional exclusive window end (Unix seconds).
            limit: How many names to return (clamped 1-100).

        Outputs:
            Dict with key items: {name, count} pairs for names whose logged
            rows carry a blocked status (BLOCKED_QUERY_STATUSES), ordered by
            count descending then name ascending. Same shape as the SQLite
            backend implementation.
        """
        try:
            limit_i = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            limit_i = 25
        ph = self._placeholder
        placeholders = ", ".join([ph] * len(BLOCKED_QUERY_STATUSES))
        where = [f"LOWER(COALESCE(status, '')) IN ({placeholders})"]
        params: List[Any] = list(BLOCKED_QUERY_STATUSES)
        if start_ts is not None:
            where.append(f"ts >= {ph}")
            params.append(float(start_ts))
        if end_ts is not None:
            where.append(f"ts < {ph}")
            params.append(float(end_ts))
        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes()
            cur = self._conn.cursor()
            sql = (
                "SELECT name, COUNT(1) AS c FROM query_log WHERE "  # noqa: S608 - fixed clauses with bound params
                + " AND ".join(where)
                + f" GROUP BY name ORDER BY c DESC, name ASC LIMIT {ph}"  # noqa: S608 - placeholder token validated
            )
            cur.execute(sql, tuple(params + [limit_i]))
            items = [{"name": str(r[0]), "count": int(r[1])} for r in cur]
        except Exception as exc:
            logger.warning("top_blocked_query_log failed: %s", exc, exc_info=True)
            return {"items": []}
        return {"items": items}

    def top_slow_query_log(
        self,
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        """Brief: Slowest recorded queries from the raw query log.

        Inputs:
            start_ts: Optional inclusive window start (Unix seconds).
            end_ts: Optional exclusive window end (Unix seconds).
            limit: How many rows to return (clamped 1-100).

        Outputs:
            Dict with key items: row dicts ({ts, name, qtype, client_ip,
            rcode, status, server_id, latency_ms}) ordered by latency_ms
            descending then ts descending. Rows without recorded latency are
            never included. Same shape as the SQLite backend implementation.
        """
        try:
            limit_i = max(1, min(int(limit), 100))
        except (TypeError, ValueError):
            limit_i = 25
        ph = self._placeholder
        where = ["latency_ms IS NOT NULL"]
        params: List[Any] = []
        if start_ts is not None:
            where.append(f"ts >= {ph}")
            params.append(float(start_ts))
        if end_ts is not None:
            where.append(f"ts < {ph}")
            params.append(float(end_ts))
        try:
            # Reads should include any queued batched ops.
            self._flush_pending_writes()
            cur = self._conn.cursor()
            sql = (
                "SELECT ts, name, qtype, client_ip, rcode, status, "  # noqa: S608 - fixed clauses with bound params
                "server_id, latency_ms FROM query_log WHERE "
                + " AND ".join(where)
                + f" ORDER BY latency_ms DESC, ts DESC LIMIT {ph}"  # noqa: S608 - placeholder token validated
            )
            cur.execute(sql, tuple(params + [limit_i]))
            items: List[Dict[str, Any]] = []
            for (
                ts_row,
                name_row,
                qtype_row,
                client_row,
                rcode_row,
                status_row,
                server_row,
                latency_row,
            ) in cur:
                items.append(
                    {
                        "ts": float(ts_row) if ts_row is not None else 0.0,
                        "name": str(name_row or ""),
                        "qtype": str(qtype_row or ""),
                        "client_ip": str(client_row or ""),
                        "rcode": str(rcode_row or ""),
                        "status": str(status_row or ""),
                        "server_id": server_row,
                        "latency_ms": (
                            float(latency_row) if latency_row is not None else None
                        ),
                    }
                )
        except Exception as exc:
            logger.warning("top_slow_query_log failed: %s", exc, exc_info=True)
            return {"items": []}
        return {"items": items}

    # ------------------------------------------------------------------
    # Count rebuild helpers
    # ------------------------------------------------------------------
    def _clear_counts_for_rebuild(self) -> None:
        """Clear counts table before shared rebuild flow runs.

        Inputs:
            None.

        Outputs:
            None.
        """

        cur = self._conn.cursor()
        cur.execute("DELETE FROM counts")
        self._conn.commit()

    def _iter_query_log_for_rebuild(self) -> List[Dict[str, Any]]:
        """Return query-log rows consumed by shared BaseStatsStore rebuild logic.

        Inputs:
            None.

        Outputs:
            List of row mappings with count-rebuild fields.
        """

        cur = self._conn.cursor()
        cur.execute(
            "SELECT client_ip, name, qtype, upstream_id, rcode, status, error, result_json "
            "FROM query_log"
        )
        rows: List[Dict[str, Any]] = []
        for (
            client_ip,
            name,
            qtype,
            upstream_id,
            rcode,
            status,
            _error,
            result_json,
        ) in cur:
            rows.append(
                {
                    "client_ip": client_ip,
                    "name": name,
                    "qtype": qtype,
                    "upstream_id": upstream_id,
                    "rcode": rcode,
                    "status": status,
                    "result_json": result_json,
                }
            )
        return rows

    def rebuild_counts_from_query_log(
        self,
        logger_obj: Optional[logging.Logger] = None,
    ) -> None:
        """Rebuild counts by aggregating over all rows in query_log.

        Inputs:
            logger_obj: Optional logger used for warnings and errors.

        Outputs:
            None; counts table is cleared and recomputed from query_log.
        """

        super().rebuild_counts_from_query_log(logger_obj=logger_obj)

    def rebuild_counts_if_needed(
        self,
        force_rebuild: bool = False,
        logger_obj: Optional[logging.Logger] = None,
    ) -> None:
        """Conditionally rebuild counts based on current DB state and flags.

        Inputs:
            force_rebuild: When True, always rebuild when query_log has rows.
            logger_obj: Optional logger used for informational messages.

        Outputs:
            None.
        """

        super().rebuild_counts_if_needed(
            force_rebuild=force_rebuild, logger_obj=logger_obj
        )
