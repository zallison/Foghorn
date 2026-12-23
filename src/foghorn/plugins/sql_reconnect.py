"""Shared helpers for SQL backends recovering from DB connection loss.

Brief:
    Detection predicates and a bounded reconnect loop shared by the
    MySQL/MariaDB and PostgreSQL SQL backends (query-log, cache, stats) so
    connection-loss recovery behaves consistently. Each backend supplies its
    driver-specific errno set and message fragments, because the two driver
    families report connection loss differently. The rate-limited outage
    warning lives here too so a persistent outage logs once per episode
    instead of once per queued write.

Notes:
    - SQLite backends use only the transient-lock predicate below: a local
      SQLite file has no "server has gone away" equivalent, so they never
      reconnect — they just retry lock contention with bounded backoff.
    - Nothing here opens connections directly; callers pass a zero-argument
      ``connect`` callable bound to their own driver and credentials.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, Iterable, Optional


def _errno_of(exc: BaseException) -> Optional[int]:
    """Brief: Best-effort integer errno from a driver exception.

    Inputs:
        exc: Exception raised by a DB driver.

    Outputs:
        int | None: The errno when present and integral, else None.
    """

    errno = getattr(exc, "errno", None)
    if errno is None:
        return None
    try:
        return int(errno)
    except (TypeError, ValueError):
        return None


def is_connection_lost_error(
    exc: BaseException,
    *,
    errnos: Iterable[int] = (),
    messages: Iterable[str] = (),
    error_names: Iterable[str] = (),
    sqlstate_prefixes: Iterable[str] = (),
) -> bool:
    """Brief: True when a driver exception indicates the connection was lost.

    Inputs:
        exc: Exception raised by the DB driver.
        errnos: Errno values that mean "connection gone" for this driver
            (e.g. MySQL 2002/2003/2006/2013).
        messages: Lowercased substrings matched against ``str(exc)``.
        error_names: Exception class names treated as connection errors as a
            last-resort fallback (e.g. InterfaceError/OperationalError).
        sqlstate_prefixes: SQLSTATE prefixes treated as connection errors
            (PostgreSQL class 08 = connection exception, 57P0 = operator
            intervention / crash shutdown). Checked when the driver exposes a
            ``sqlstate`` attribute.

    Outputs:
        bool: True when the exception should trigger a reconnect, else False.
    """

    errno = _errno_of(exc)
    if errno is not None and errno in set(errnos):
        return True

    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate:
        state = str(sqlstate)
        for prefix in sqlstate_prefixes:
            if prefix and state.startswith(prefix):
                return True

    msg = str(exc).lower()
    for fragment in messages:
        if fragment and fragment in msg:
            return True

    if type(exc).__name__ in set(error_names):
        return True

    return False


_SQLITE_LOCK_MESSAGES = ("database is locked", "database table is locked")


def is_transient_sqlite_lock_error(exc: BaseException) -> bool:
    """Brief: True for SQLite lock-contention errors worth retrying.

    Inputs:
        exc: Exception raised by the sqlite3 driver.

    Outputs:
        bool: True when the error is transient lock contention that a bounded
        retry can recover from, False otherwise.

    Notes:
        SQLite is embedded, so there is no server connection to lose; this is
        the only transient failure mode its backends need to survive.
    """

    msg = str(exc).lower()
    return any(fragment in msg for fragment in _SQLITE_LOCK_MESSAGES)


# MySQL/MariaDB errno values that mean the server connection is gone: 2002
# (connection server), 2003 (can't connect to server), 2006 (server has gone
# away), 2013 (lost connection to server).
MYSQL_CONNECTION_LOST_ERRNOS = frozenset({2002, 2003, 2006, 2013})
MYSQL_CONNECTION_LOST_MESSAGES = (
    "server has gone away",
    "lost connection",
    "connection was killed",
    "broken pipe",
    "connection reset by peer",
)
# Driver-level fallback: both mariadb and mysql-connector-python raise these
# for interface/connection faults. Checked last, after errno and message.
MYSQL_CONNECTION_LOST_ERROR_NAMES = ("InterfaceError", "OperationalError")

# MySQL errno 1153 (ER_NET_PACKET_TOO_LARGE) and message forms: the batch is
# bigger than max_allowed_packet.
MYSQL_PACKET_TOO_LARGE_ERRNOS = frozenset({1153})
MYSQL_PACKET_TOO_LARGE_MESSAGES = ("packet too large", "max_allowed_packet")


def is_mysql_connection_lost(exc: BaseException) -> bool:
    """Brief: True for MySQL/MariaDB connection-loss errors.

    Inputs:
        exc: Exception raised by a MySQL/MariaDB driver.

    Outputs:
        bool: True when the connection is gone and should be re-established.
    """

    return is_connection_lost_error(
        exc,
        errnos=MYSQL_CONNECTION_LOST_ERRNOS,
        messages=MYSQL_CONNECTION_LOST_MESSAGES,
        error_names=MYSQL_CONNECTION_LOST_ERROR_NAMES,
    )


def is_mysql_packet_too_large(exc: BaseException) -> bool:
    """Brief: True for MySQL/MariaDB max_allowed_packet overflow errors.

    Inputs:
        exc: Exception raised by a MySQL/MariaDB driver.

    Outputs:
        bool: True when a batch should be split and retried in halves.
    """

    return is_packet_too_large_error(
        exc,
        errnos=MYSQL_PACKET_TOO_LARGE_ERRNOS,
        messages=MYSQL_PACKET_TOO_LARGE_MESSAGES,
    )


# PostgreSQL reports connection loss via SQLSTATE, not MySQL errno: class 08
# (connection exception: 08000/08001/08003/08006/08S01) and 57P0 (operator
# intervention: 57P01 admin_shutdown, 57P02 crash_shutdown, 57P03
# cannot_connect_now). Message matching covers drivers that omit sqlstate.
POSTGRES_CONNECTION_LOST_SQLSTATE_PREFIXES = ("08", "57P0")
POSTGRES_CONNECTION_LOST_MESSAGES = (
    "server closed the connection",
    "connection done",
    "the connection server is gone",
    "could not connect to server",
    "the database system is starting up",
    "could not receive data from server",
)
# Driver-level fallback: psycopg and psycopg2 both raise these for
# interface/connection faults. Checked last, after sqlstate and message.
POSTGRES_CONNECTION_LOST_ERROR_NAMES = ("InterfaceError", "OperationalError")


def is_postgres_connection_lost(exc: BaseException) -> bool:
    """Brief: True for PostgreSQL connection-loss errors.

    Inputs:
        exc: Exception raised by a PostgreSQL driver (psycopg or psycopg2).

    Outputs:
        bool: True when the connection is gone and should be re-established.
    """

    return is_connection_lost_error(
        exc,
        messages=POSTGRES_CONNECTION_LOST_MESSAGES,
        error_names=POSTGRES_CONNECTION_LOST_ERROR_NAMES,
        sqlstate_prefixes=POSTGRES_CONNECTION_LOST_SQLSTATE_PREFIXES,
    )


def is_packet_too_large_error(
    exc: BaseException,
    *,
    errnos: Iterable[int] = (),
    messages: Iterable[str] = (),
) -> bool:
    """Brief: True when a statement exceeded the server's max_allowed_packet.

    Inputs:
        exc: Exception raised by the DB driver.
        errnos: Errno values meaning "packet too large" (MySQL 1153).
        messages: Lowercased substrings matched against ``str(exc)``.

    Outputs:
        bool: True when the batch should be split and retried in halves.
    """

    errno = _errno_of(exc)
    if errno is not None and errno in set(errnos):
        return True

    msg = str(exc).lower()
    for fragment in messages:
        if fragment and fragment in msg:
            return True

    return False


class OutageWarner:
    """Brief: Emits at most one warning per connection-outage episode.

    A persistent outage retries many queued writes; without rate limiting each
    retry logs an error. This warner logs once per ``interval`` per key and is
    reset when the connection is re-established, so a later outage warns again.

    Inputs:
        logger: Logger the warnings are emitted on.
        interval: Minimum seconds between warnings for the same key.
    """

    def __init__(self, logger: logging.Logger, interval: float = 30.0) -> None:
        self._logger = logger
        self._interval = float(interval)
        self._last_ts: Dict[str, float] = {}

    def warn(
        self,
        key: str,
        message: str,
        *args: Any,
        level: int = logging.WARNING,
    ) -> None:
        """Brief: Log ``message`` at most once per ``interval`` for ``key``.

        Inputs:
            key: Rate-limit bucket (e.g. "conn_lost", "flush_failed").
            message: Log format string.
            *args: Formatting arguments for ``message``.
            level: Logging level.

        Outputs:
            None.
        """

        now = time.time()
        if now - self._last_ts.get(key, 0.0) >= self._interval:
            self._last_ts[key] = now
            self._logger.log(level, message, *args)

    def reset(self) -> None:
        """Brief: Clear rate-limit state after a successful reconnect.

        Inputs:
            None.

        Outputs:
            None.
        """

        self._last_ts.clear()


def reconnect_connection(
    old_conn: Any,
    connect: Callable[[], Any],
    *,
    max_attempts: int = 3,
    backoff_base: float = 0.1,
    backoff_cap: float = 0.5,
    logger: Optional[logging.Logger] = None,
    context: str = "",
    sleep: Callable[[float], None] = time.sleep,
) -> Any:
    """Brief: Close a dead connection and retry ``connect`` with bounded backoff.

    Inputs:
        old_conn: The current (dead) connection, closed quietly when present.
        connect: Zero-argument callable establishing a fresh connection.
        max_attempts: Upper bound on connect attempts.
        backoff_base: First backoff delay in seconds; doubles per attempt.
        backoff_cap: Ceiling for any single backoff delay.
        logger: Logger for the final failure warning (optional).
        context: Prefix naming the backend in the final failure warning.
        sleep: Sleep function (injectable so tests avoid real delays).

    Outputs:
        Any: The fresh connection, or None when every attempt failed.

    Notes:
        The old connection is closed best-effort; a close failure is swallowed
        so a dead socket never masks the reconnect attempt.
    """

    if old_conn is not None:
        try:
            old_conn.close()
        except Exception:  # pragma: no cover - defensive
            pass

    last_exc: Optional[BaseException] = None
    for attempt in range(1, max_attempts + 1):
        try:
            return connect()
        except Exception as exc:
            last_exc = exc
            if attempt < max_attempts:
                sleep(min(backoff_base * (2 ** (attempt - 1)), backoff_cap))

    if logger is not None:
        logger.warning(
            "%s: reconnect failed after %s attempts: %s",
            context,
            max_attempts,
            last_exc,
        )
    return None
