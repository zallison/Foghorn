"""SQL safety helpers for validated identifier and placeholder composition.

Inputs:
  - Called by SQL-backed plugin modules before composing SQL that must include
    identifiers (for example table names) or driver-specific placeholders.
  - Query-log backends build WHERE fragments via QueryLogWhereBuilder so clause
    text can only come from a closed predicate map.

Outputs:
  - Validated identifier strings and group-by column mappings safe to embed
    into SQL text after value parameters are still bound separately.
  - (where_sql, params) pairs whose SQL text contains only allowlisted clauses
    and validated placeholder tokens.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any, Literal

_SQL_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS: dict[str, str] = {
    "client_ip": "client_ip",
    "qtype": "qtype",
    "qname": "name",
    "rcode": "rcode",
    "status": "status",
    "server_id": "server_id",
}

# Driver placeholders accepted by query-log SQL backends.
ALLOWED_QUERY_LOG_PLACEHOLDERS: frozenset[str] = frozenset({"%s", "?"})

QnameMode = Literal["exact", "subdomain", "subdomain_escaped"]

# Closed map: predicate id -> (SQL template with '{ph}' slots, expected arity).
# Templates must never embed caller-controlled text; only {ph} is substituted
# with a validated placeholder token.
_QUERY_LOG_PREDICATES: dict[str, tuple[str, int]] = {
    "client_ip_eq": ("client_ip = {ph}", 1),
    "qtype_eq": ("qtype = {ph}", 1),
    "rcode_eq": ("rcode = {ph}", 1),
    "name_eq": ("name = {ph}", 1),
    "name_eq_or_subdomain": ("(name = {ph} OR name LIKE {ph})", 2),
    "name_eq_or_subdomain_esc": (
        "(name = {ph} OR name LIKE {ph} ESCAPE '\\')",
        2,
    ),
    "status_eq_lower": ("LOWER(COALESCE(status, '')) = {ph}", 1),
    "source_in_result_json": (
        "(LOWER(result_json) LIKE {ph} ESCAPE '\\' OR "
        "LOWER(result_json) LIKE {ph} ESCAPE '\\')",
        2,
    ),
    "ede_code_in_result_json": (
        "("
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph} OR "
        "LOWER(result_json) LIKE {ph}"
        ")",
        6,
    ),
    "never_match": ("1 = 0", 0),
    "latency_ms_ge": ("latency_ms >= {ph}", 1),
    "latency_ms_le": ("latency_ms <= {ph}", 1),
    "latency_ms_not_null": ("latency_ms IS NOT NULL", 0),
    "ts_ge": ("ts >= {ph}", 1),
    "ts_lt": ("ts < {ph}", 1),
}


def validate_sql_identifier(
    identifier: object,
    *,
    field_name: str = "identifier",
    max_length: int = 63,
) -> str:
    """Brief: Validate an SQL identifier used in interpolated SQL text.

    Inputs:
      - identifier: Candidate identifier value (must be a non-empty string).
      - field_name: Human-readable field label used in ValueError messages.
      - max_length: Maximum permitted identifier length.

    Outputs:
      - str: Trimmed identifier validated against /^[A-Za-z_][A-Za-z0-9_]*$/.
    """

    if not isinstance(identifier, str):
        raise ValueError(f"{field_name} must be a string")

    value = identifier.strip()
    if not value:
        raise ValueError(f"{field_name} must be a non-empty string")

    if len(value) > int(max_length):
        raise ValueError(
            f"{field_name} must be <= {int(max_length)} characters (got {len(value)})"
        )

    if not _SQL_IDENTIFIER_PATTERN.fullmatch(value):
        raise ValueError(
            f"{field_name} must match ^[A-Za-z_][A-Za-z0-9_]*$; got {value!r}"
        )

    return value


def validate_sql_placeholder(
    placeholder: object,
    *,
    allowed_placeholders: Collection[str],
) -> str:
    """Brief: Validate a driver placeholder token used in SQL templates.

    Inputs:
      - placeholder: Candidate placeholder token (for example '%s' or '?').
      - allowed_placeholders: Collection of permitted placeholder tokens.

    Outputs:
      - str: Validated placeholder token.
    """

    if not isinstance(placeholder, str):
        raise ValueError("placeholder must be a string")

    token = placeholder.strip()
    allowed = {str(item).strip() for item in allowed_placeholders if str(item).strip()}
    if token not in allowed:
        allowed_sorted = ", ".join(sorted(allowed))
        raise ValueError(
            f"placeholder must be one of [{allowed_sorted}]; got {token!r}"
        )
    return token


def resolve_query_log_group_column(
    group_by: object,
    *,
    mapping: Mapping[str, str] | None = None,
) -> tuple[str | None, str | None]:
    """Brief: Resolve and validate an optional query-log aggregation group column.

    Inputs:
      - group_by: Requested grouping key from API input.
      - mapping: Optional key-to-column mapping override.

    Outputs:
      - tuple[str | None, str | None]:
          - Resolved SQL column name when group_by is allowlisted, else None.
          - Normalized group-by label when resolved, else None.
    """

    if group_by is None:
        return None, None

    requested = str(group_by).strip().lower()
    if not requested:
        return None, None

    lookup = mapping if mapping is not None else DEFAULT_QUERY_LOG_GROUP_BY_COLUMNS
    column = lookup.get(requested)
    if column is None:
        return None, None

    validated = validate_sql_identifier(
        column,
        field_name="group_by SQL column",
        max_length=63,
    )
    return validated, requested


def like_escape(value: str) -> str:
    """Brief: Escape LIKE metacharacters for use with ESCAPE '\\\\'.

    Inputs:
      - value: Raw string fragment to embed in a SQL LIKE pattern parameter.

    Outputs:
      - str: value with backslash, %, and _ escaped. Never used as SQL text.
    """

    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def source_like_params(source: str) -> list[str]:
    """Brief: Bound-parameter patterns matching result_json source key forms.

    Inputs:
      - source: Normalized (usually lowercased) source filter text.

    Outputs:
      - list[str]: Two LIKE patterns (compact and spaced JSON forms).
    """

    src_esc = like_escape(str(source))
    return [
        f'%"source":"{src_esc}"%',
        f'%"source": "{src_esc}"%',
    ]


def ede_code_like_params(ede_code: int) -> list[str]:
    """Brief: Bound-parameter patterns matching result_json ede_code forms.

    Inputs:
      - ede_code: Non-negative integer EDE info-code.

    Outputs:
      - list[str]: Six LIKE patterns covering numeric/string and spacing forms.
    """

    ede_code_txt = str(int(ede_code))
    return [
        f'%"ede_code":{ede_code_txt},%',
        f'%"ede_code":{ede_code_txt}' + "}%",
        f'%"ede_code": {ede_code_txt},%',
        f'%"ede_code": {ede_code_txt}' + "}%",
        f'%"ede_code":"{ede_code_txt}"%',
        f'%"ede_code": "{ede_code_txt}"%',
    ]


def sql_concat(*parts: str) -> str:
    """Brief: Join fixed SQL string fragments without f-string formatting.

    Inputs:
      - *parts: SQL text fragments (literals and previously validated pieces).

    Outputs:
      - str: Concatenated SQL text.
    """

    return "".join(parts)


def sql_with_where(base: str, where_sql: str) -> str:
    """Brief: Append a builder-produced WHERE clause to a fixed SQL base.

    Inputs:
      - base: Fixed SQL prefix (for example 'SELECT COUNT(1) FROM query_log').
      - where_sql: Output of QueryLogWhereBuilder.as_where_sql() ('' or ' WHERE ...').

    Outputs:
      - str: base + where_sql.
    """

    return sql_concat(base, where_sql)


def embed_validated_identifier(prefix: str, identifier: str, suffix: str) -> str:
    """Brief: Embed a validated SQL identifier between fixed SQL fragments.

    Inputs:
      - prefix: Fixed SQL text before the identifier.
      - identifier: Already-validated identifier (or pass through validate_sql_identifier).
      - suffix: Fixed SQL text after the identifier.

    Outputs:
      - str: prefix + identifier + suffix.

    Raises:
      - ValueError: When identifier fails validate_sql_identifier.
    """

    safe = validate_sql_identifier(identifier, field_name="SQL identifier")
    return sql_concat(prefix, safe, suffix)


class QueryLogWhereBuilder:
    """Brief: Build query_log WHERE fragments from allowlisted predicates only.

    Inputs (constructor):
      - placeholder: Driver bind token ('?' or '%s').

    Outputs:
      - Instance whose as_where_sql()/params() are safe to pass to execute().

    Example:
        b = QueryLogWhereBuilder('?')
        b.add('client_ip_eq', '********')
        sql, params = b.as_where_sql(), b.params()
    """

    def __init__(self, placeholder: object) -> None:
        """Brief: Create a builder with a validated placeholder token.

        Inputs:
          - placeholder: '?' or '%s'.

        Outputs:
          - None.
        """

        self._ph = validate_sql_placeholder(
            placeholder,
            allowed_placeholders=ALLOWED_QUERY_LOG_PLACEHOLDERS,
        )
        self._clauses: list[str] = []
        self._params: list[Any] = []

    @property
    def placeholder(self) -> str:
        """Brief: Return the validated placeholder token.

        Inputs:
          - None.

        Outputs:
          - str: '?' or '%s'.
        """

        return self._ph

    def add(self, predicate_id: str, *params: Any) -> None:
        """Brief: Append an allowlisted predicate and its bound parameters.

        Inputs:
          - predicate_id: Key in the closed predicate map.
          - *params: Bind values; length must match the predicate arity.

        Outputs:
          - None.

        Raises:
          - ValueError: Unknown predicate or wrong arity.
        """

        try:
            template, arity = _QUERY_LOG_PREDICATES[str(predicate_id)]
        except KeyError as exc:
            raise ValueError(
                f"unknown query-log SQL predicate: {predicate_id!r}"
            ) from exc

        if len(params) != int(arity):
            raise ValueError(
                f"predicate {predicate_id!r} expects {arity} param(s); "
                f"got {len(params)}"
            )

        clause = template.replace("{ph}", self._ph)
        self._clauses.append(clause)
        if params:
            self._params.extend(params)

    def add_status_in(self, statuses: Sequence[str]) -> None:
        """Brief: Append LOWER(status) IN (...) with bound status values.

        Inputs:
          - statuses: Non-empty sequence of status strings (bound, not inlined).

        Outputs:
          - None.

        Raises:
          - ValueError: When statuses is empty.
        """

        values = [str(item) for item in statuses]
        if not values:
            raise ValueError("statuses must be a non-empty sequence")
        placeholders = ", ".join([self._ph] * len(values))
        self._clauses.append("LOWER(COALESCE(status, '')) IN (" + placeholders + ")")
        self._params.extend(values)

    def as_where_sql(self, *, leading_where: bool = True) -> str:
        """Brief: Render the WHERE clause text from allowlisted fragments.

        Inputs:
          - leading_where: When True (default), prefix with ' WHERE ' if any
            clauses exist. When False, return 'a AND b' without WHERE.

        Outputs:
          - str: Empty string when no clauses; otherwise joined with AND.
        """

        if not self._clauses:
            return ""
        body = " AND ".join(self._clauses)
        if leading_where:
            return " WHERE " + body
        return body

    def params(self) -> list[Any]:
        """Brief: Return a copy of bound parameter values.

        Inputs:
          - None.

        Outputs:
          - list[Any]: Bind parameters in clause order.
        """

        return list(self._params)

    def as_pair(self, *, leading_where: bool = True) -> tuple[str, list[Any]]:
        """Brief: Return (where_sql, params) for execute().

        Inputs:
          - leading_where: Passed to as_where_sql().

        Outputs:
          - tuple[str, list[Any]]: WHERE SQL and bind list.
        """

        return self.as_where_sql(leading_where=leading_where), self.params()


def _add_qname(
    builder: QueryLogWhereBuilder,
    qname: str,
    *,
    qname_mode: QnameMode,
) -> None:
    """Brief: Add a qname predicate honoring dialect match mode.

    Inputs:
      - builder: Target WHERE builder.
      - qname: Normalized domain name.
      - qname_mode: exact | subdomain | subdomain_escaped.

    Outputs:
      - None.
    """

    name = str(qname)
    if qname_mode == "exact":
        builder.add("name_eq", name)
        return
    if qname_mode == "subdomain_escaped":
        builder.add("name_eq_or_subdomain_esc", name, f"%.{like_escape(name)}")
        return
    if qname_mode == "subdomain":
        builder.add("name_eq_or_subdomain", name, f"%.{name}")
        return
    raise ValueError(f"unknown qname_mode: {qname_mode!r}")


def build_query_log_select_where(
    *,
    placeholder: object,
    qname_mode: QnameMode,
    client_ip: str | None = None,
    qtype: str | None = None,
    qname: str | None = None,
    rcode: str | None = None,
    status: str | None = None,
    source: str | None = None,
    ede_code: int | None = None,
    ede_code_invalid: bool = False,
    has_ede_code_filter: bool = False,
    min_latency_ms: float | None = None,
    max_latency_ms: float | None = None,
    start_ts: float | None = None,
    end_ts: float | None = None,
) -> tuple[str, list[Any]]:
    """Brief: Build select_query_log WHERE SQL and bind params.

    Inputs:
      - placeholder: '?' or '%s'.
      - qname_mode: Dialect qname match mode.
      - client_ip/qtype/qname/rcode/status/source: Optional filter values.
      - ede_code/ede_code_invalid/has_ede_code_filter: EDE filter state.
      - min_latency_ms/max_latency_ms/start_ts/end_ts: Optional bounds.

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params) for execute().
    """

    b = QueryLogWhereBuilder(placeholder)
    if client_ip:
        b.add("client_ip_eq", client_ip)
    if qtype:
        b.add("qtype_eq", qtype)
    if qname:
        _add_qname(b, qname, qname_mode=qname_mode)
    if rcode:
        b.add("rcode_eq", rcode)
    if status:
        b.add("status_eq_lower", status)
    if source:
        b.add("source_in_result_json", *source_like_params(source))
    if has_ede_code_filter:
        if ede_code_invalid or ede_code is None:
            b.add("never_match")
        else:
            b.add("ede_code_in_result_json", *ede_code_like_params(int(ede_code)))
    if min_latency_ms is not None:
        b.add("latency_ms_ge", min_latency_ms)
    if max_latency_ms is not None:
        b.add("latency_ms_le", max_latency_ms)
    if start_ts is not None:
        b.add("ts_ge", start_ts)
    if end_ts is not None:
        b.add("ts_lt", end_ts)
    return b.as_pair()


def build_query_log_clear_where(
    normalized_filters: Mapping[str, Any],
    *,
    placeholder: object,
    qname_mode: QnameMode = "subdomain",
) -> tuple[str, list[Any]]:
    """Brief: Build clear_query_log WHERE SQL from normalized filters.

    Inputs:
      - normalized_filters: Mapping possibly containing before_ts, client_ip,
        qname, qtype, rcode, status.
      - placeholder: '?' or '%s'.
      - qname_mode: How qname filters match (clear paths use subdomain today).

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params).
    """

    b = QueryLogWhereBuilder(placeholder)
    if "before_ts" in normalized_filters:
        b.add("ts_lt", float(normalized_filters["before_ts"]))
    if "client_ip" in normalized_filters:
        b.add("client_ip_eq", normalized_filters["client_ip"])
    if "qname" in normalized_filters:
        _add_qname(b, str(normalized_filters["qname"]), qname_mode=qname_mode)
    if "qtype" in normalized_filters:
        b.add("qtype_eq", normalized_filters["qtype"])
    if "rcode" in normalized_filters:
        b.add("rcode_eq", normalized_filters["rcode"])
    if "status" in normalized_filters:
        b.add("status_eq_lower", normalized_filters["status"])
    return b.as_pair()


def build_query_log_aggregate_where(
    *,
    placeholder: object,
    qname_mode: QnameMode,
    start_ts: float,
    end_ts: float,
    client_ip: str | None = None,
    qtype: str | None = None,
    qname: str | None = None,
    rcode: str | None = None,
) -> tuple[str, list[Any]]:
    """Brief: Build aggregate_query_log_counts WHERE SQL and bind params.

    Inputs:
      - placeholder: '?' or '%s'.
      - qname_mode: Dialect qname match mode.
      - start_ts/end_ts: Inclusive/exclusive window bounds (always applied).
      - client_ip/qtype/qname/rcode: Optional filters.

    Outputs:
      - tuple[str, list[Any]]: (where_sql, params); where_sql always has WHERE.
    """

    b = QueryLogWhereBuilder(placeholder)
    b.add("ts_ge", float(start_ts))
    b.add("ts_lt", float(end_ts))
    if client_ip:
        b.add("client_ip_eq", client_ip)
    if qtype:
        b.add("qtype_eq", qtype)
    if qname:
        _add_qname(b, qname, qname_mode=qname_mode)
    if rcode:
        b.add("rcode_eq", rcode)
    return b.as_pair()
