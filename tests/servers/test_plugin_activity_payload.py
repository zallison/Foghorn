"""Tests for admin_logic.build_plugin_activity_payload.

Inputs:
  - None (unittest.mock.Mock stores).

Outputs:
  - None (pytest assertions).
"""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from foghorn.servers.webserver.admin_logic import (
    AdminLogicHttpError,
    build_plugin_activity_payload,
)


def _store_with(res: dict) -> Mock:
    store = Mock()
    store.plugin_query_activity.return_value = res
    return store


def test_payload_computes_deny_rate_and_shape() -> None:
    """Rate is blocks/queries*100 rounded; store fields pass through."""
    store = _store_with(
        {
            "window": {"start_ts": 0.0, "end_ts": 2592000.0, "bucket_seconds": 21600},
            "blocks": {"window": 3, "all_time": 10},
            "queries": {"window": 120},
            "series": [{"t": 0, "blocks": 1, "queries": 40}],
            "top_domains": [{"name": "evil.example.com", "count": 3}],
        }
    )

    payload = build_plugin_activity_payload(
        store,
        plugin_name="malware_and_ads",
        start_ts=0.0,
        end_ts=2592000.0,
        bucket_seconds=21600,
        top_n=10,
    )

    assert payload["deny_rate_pct"] == 2.5
    assert payload["blocks"] == {"window": 3, "all_time": 10}
    assert payload["queries"] == {"window": 120}
    assert payload["series"] == [{"t": 0, "blocks": 1, "queries": 40}]
    assert payload["top_domains"] == [{"name": "evil.example.com", "count": 3}]
    store.plugin_query_activity.assert_called_once_with(
        plugin_name="malware_and_ads",
        start_ts=0.0,
        end_ts=2592000.0,
        bucket_seconds=21600,
        top_n=10,
    )


def test_payload_zero_queries_rate_zero() -> None:
    """No queries in the window means rate 0.0, not a division error."""
    store = _store_with(
        {
            "blocks": {"window": 0, "all_time": 0},
            "queries": {"window": 0},
            "series": [],
            "top_domains": [],
        }
    )

    payload = build_plugin_activity_payload(
        store,
        plugin_name="x",
        start_ts=0.0,
        end_ts=3600.0,
        bucket_seconds=600,
    )

    assert payload["deny_rate_pct"] == 0.0
    assert payload["series"] == []
    assert payload["top_domains"] == []


def test_payload_missing_store_fields_default() -> None:
    """A store returning an empty dict still yields a complete payload."""
    store = _store_with({})

    payload = build_plugin_activity_payload(
        store,
        plugin_name="x",
        start_ts=100.0,
        end_ts=3700.0,
        bucket_seconds=600,
    )

    assert payload["blocks"] == {"window": 0, "all_time": 0}
    assert payload["deny_rate_pct"] == 0.0
    assert payload["window"]["start_ts"] == 100.0


def test_payload_bucket_limit_raises_400() -> None:
    """Absurd bucket counts are rejected before touching the store."""
    store = _store_with({})

    with pytest.raises(AdminLogicHttpError) as exc_info:
        build_plugin_activity_payload(
            store,
            plugin_name="x",
            start_ts=0.0,
            end_ts=1_000_000_000.0,
            bucket_seconds=1,
        )

    assert exc_info.value.status_code == 400
    store.plugin_query_activity.assert_not_called()
