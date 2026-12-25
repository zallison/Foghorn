"""Brief: Query-log qname filter validation accepts the ".suffix" spelling.

The admin UI advertises "name or .suffix" for the domain filter; the query-log
request models accept a single leading dot as an alias for the bare name (the
filter matches the domain and its subdomains on every backend). Real query-name
parameters (upstream-router evaluate) keep strict validation.

Inputs:
  - None (pure model validation tests).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from foghorn.servers.webserver.request_models import (
    AdminBody,
    QueryLogAggregateParams,
    QueryLogListParams,
    UpstreamRouterEvaluateParams,
)


def test_list_params_accept_dot_suffix() -> None:
    """Brief: QueryLogListParams.qname strips one leading dot.

    Inputs:
      - Dotted, trailing-dot, mixed-case, None and empty qname values.

    Outputs:
      - None; normalized values asserted.
    """

    assert QueryLogListParams(qname=".example.com").qname == "example.com"
    assert QueryLogListParams(qname="example.com.").qname == "example.com"
    assert QueryLogListParams(qname="EXAMPLE.COM").qname == "example.com"
    assert QueryLogListParams(qname=None).qname is None
    assert QueryLogListParams(qname="").qname is None
    # Dot alone is an empty filter after stripping.
    assert QueryLogListParams(qname=".").qname is None


def test_aggregate_params_accept_dot_suffix() -> None:
    """Brief: QueryLogAggregateParams.qname strips one leading dot.

    Inputs:
      - ".brave.com" (the spelling that previously returned HTTP 400) with
        the required window fields.

    Outputs:
      - None; normalized value asserted.
    """

    base = {
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-02T00:00:00Z",
        "interval": 60,
        "interval_units": "seconds",
    }
    assert QueryLogAggregateParams(qname=".brave.com", **base).qname == "brave.com"
    assert QueryLogAggregateParams(qname=None, **base).qname is None


def test_admin_body_accepts_dot_suffix() -> None:
    """Brief: AdminBody.qname strips one leading dot.

    Inputs:
      - ".example.com" (the clear path round-trips the current filter value).

    Outputs:
      - None; normalized value asserted.
    """

    assert AdminBody(qname=".example.com").qname == "example.com"
    assert AdminBody(qname=None).qname is None


def test_filter_params_still_reject_wildcards() -> None:
    """Brief: The dot-strip does not open a wildcard bypass.

    Inputs:
      - "*.example.com" and "*" through the list/aggregate models.

    Outputs:
      - None (pytest.raises); wildcard forms stay invalid.
    """

    with pytest.raises(ValidationError):
        QueryLogListParams(qname="*.example.com")
    with pytest.raises(ValidationError):
        QueryLogAggregateParams(
            qname="*",
            start="2026-01-01T00:00:00Z",
            end="2026-01-02T00:00:00Z",
            interval=60,
            interval_units="seconds",
        )
    # Leading dot + wildcard: strip then reject.
    with pytest.raises(ValidationError):
        QueryLogListParams(qname=". *.example.com")


def test_upstream_evaluate_keeps_strict_qname() -> None:
    """Brief: UpstreamRouterEvaluateParams.qname stays strict.

    Inputs:
      - ".example.com" (a real query name, not a filter: leading dot invalid)
        and a bare valid name.

    Outputs:
      - None; dotted form raises, bare form normalizes.
    """

    with pytest.raises(ValidationError):
        UpstreamRouterEvaluateParams(plugin_name="router", qname=".example.com")
    assert UpstreamRouterEvaluateParams(plugin_name="router", qname="example.com.").qname == (
        "example.com"
    )
