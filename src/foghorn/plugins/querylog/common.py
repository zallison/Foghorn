from __future__ import annotations

"""Common helpers shared by querylog backend implementations.

Inputs:
  - Utility functions consume raw domain-name text.
  - Schema validation consumes the live column set detected per backend.

Outputs:
  - Normalized domain-name strings and subdomain classification booleans used by
    rebuild and query filtering logic across multiple backends.
  - Fail-closed schema validation so existing databases predating the current
    query_log schema abort startup instead of being silently auto-ALTERed.
"""

from typing import Iterable


def normalize_domain(domain: str) -> str:
    """Normalize domain name for statistics tracking.

    Inputs:
        domain: Raw domain name string (may have trailing dot, mixed case).

    Outputs:
        Normalized lowercase domain without trailing dot.
    """

    from foghorn.utils import dns_names

    return dns_names.normalize_name(domain)


def is_subdomain(domain: str) -> bool:
    """Return True if the name should be treated as a subdomain.

    Inputs:
        domain: Raw or normalized domain name string.

    Outputs:
        Boolean indicating whether the normalized name should be counted as a
        subdomain for statistics aggregation.
    """

    norm = normalize_domain(domain or "")
    if not norm:
        return False

    parts = norm.split(".")
    if len(parts) < 3:
        return False

    if len(parts) >= 3 and parts[-2:] == ["co", "uk"]:
        return len(parts) >= 4

    return True


# Query-log statuses that mean foghorn refused to resolve the query (a block):
# plugin denials, local-zone blocks, policy drops and refuse-any gates. The
# top-lists endpoint groups blocked names by these statuses across backends.
BLOCKED_QUERY_STATUSES: tuple[str, ...] = (
    "deny_pre",
    "local_blocked",
    "drop",
    "refuse_any",
)


class QueryLogSchemaError(RuntimeError):
    """Raised when a stats database predates the current query_log schema.

    Inputs:
        message: Human-readable description naming the backend, the missing
            columns and the offline migration script that adds them.

    Outputs:
        QueryLogSchemaError instance. Backend construction aborts on it so
        startup fails closed instead of silently auto-ALTERing existing
        databases; the offline migration script owns schema upgrades.
    """


# Offline migration script for SQLite query_log schemas, shared by the
# SqliteStatsStore plugin backend and the legacy StatsSQLiteStore. The script
# is idempotent and supports --dry-run.
SQLITE_QUERY_LOG_MIGRATION_SCRIPT = "scripts/migrate_query_log_client_host.py"


def ensure_query_log_columns(
    *,
    backend: str,
    required: Iterable[str],
    present: Iterable[str],
    migration_script: str,
) -> None:
    """Fail closed when the live query_log table lacks required columns.

    Inputs:
        backend: Logical stats backend label used in the error message.
        required: Column names the current schema requires.
        present: Column names detected in the live database (PRAGMA
            table_info for sqlite, information_schema for the SQL servers).
        migration_script: Path to the offline migration script that adds the
            missing columns; named in the error message.

    Outputs:
        None when every required column is present; raises QueryLogSchemaError
        naming the missing columns otherwise. Never alters the database —
        existing deployments migrate via the offline script, fresh installs
        create the full current schema and always pass.
    """

    missing = sorted(set(required) - set(present))
    if not missing:
        return
    raise QueryLogSchemaError(
        f"stats backend '{backend}': query_log table is missing required "
        f"column(s): {', '.join(missing)}. The database predates the current "
        f"schema; stop foghorn and run {migration_script} against the stats "
        f"database (idempotent; supports --dry-run), then restart."
    )
