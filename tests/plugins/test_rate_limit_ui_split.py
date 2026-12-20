"""
Brief: Tests for the RateLimit admin UI split: the Settings section carries
configuration rows, a separate Activity section carries live measurements.

Inputs:
  - None (pytest fixtures: tmp_path).

Outputs:
  - None (pytest assertions).
"""

import json
from contextlib import closing

from foghorn.plugins.resolve.rate_limit import RateLimit

MEASUREMENT_KEYS = (
    "current_rps",
    "rps_1m",
    "rps_5m",
    "rps_10m",
    "total_avg_rps",
    "total_max_rps",
    "window_avg_rps",
    "window_max_rps",
)


def _plugin(tmp_path):
    plugin = RateLimit(db_path=str(tmp_path / "rl_ui.db"))
    plugin.setup()
    return plugin


def test_descriptor_splits_settings_and_activity(tmp_path):
    """Descriptor declares Settings and a separate Activity section."""
    plugin = _plugin(tmp_path)
    try:
        desc = plugin.get_admin_ui_descriptor()
        sections = desc["layout"]["sections"]
        by_id = {s["id"]: s for s in sections}
        assert "settings" in by_id and "activity" in by_id
        settings = by_id["settings"]
        activity = by_id["activity"]
        assert settings["path"] == "settings"
        assert activity["path"] == "activity"

        setting_keys = {r["key"] for r in settings["rows"]}
        activity_keys = {r["key"] for r in activity["rows"]}
        for key in MEASUREMENT_KEYS:
            assert key not in setting_keys
            assert key in activity_keys
        # Config knobs stay in Settings.
        assert {"mode", "window_seconds", "bootstrap_rps"} <= setting_keys
    finally:
        closing(plugin._conn)


def test_snapshot_moves_measurements_to_activity(tmp_path):
    """Snapshot settings carry config only; activity carries the measurements."""
    plugin = _plugin(tmp_path)
    try:
        snap = plugin.get_http_snapshot()
        settings = snap["settings"]
        activity = snap["activity"]
        for key in MEASUREMENT_KEYS:
            assert key not in settings
            assert key in activity
            assert isinstance(activity[key], float)
        # Config-derived values remain in settings.
        assert settings["mode"]
        assert "window_seconds" in settings
        # JSON-safe for admin UI transport.
        json.dumps(snap)
    finally:
        closing(plugin._conn)


def test_activity_zeroed_on_fresh_instance(tmp_path):
    """A freshly set-up plugin reports zeroed measurements, not missing keys."""
    plugin = _plugin(tmp_path)
    try:
        activity = plugin.get_http_snapshot()["activity"]
        assert all(activity[key] == 0.0 for key in MEASUREMENT_KEYS)
    finally:
        closing(plugin._conn)
