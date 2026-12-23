"""Brief: Additional coverage for config-dump redaction aligned with
SECRET_FIELD_KEYS (audit finding #76).

Inputs:
  - None (in-memory config mappings only; no files or sockets).

Outputs:
  - None (assertions on redaction of secret-bearing keys and on the
    operator-supplied server.http.redact_keys extension behaviour).
"""

from __future__ import annotations

from foghorn.config import config_dump
from foghorn.plugins.secrets.base import SECRET_FIELD_KEYS


def test_default_display_redact_keys_cover_secret_field_keys() -> None:
    """Brief: The default display redact list covers every SECRET_FIELD_KEYS entry.

    Inputs:
      - None.

    Outputs:
      - None; asserts SECRET_FIELD_KEYS is a subset of the default redact list
        and the historic token/password/secret defaults are retained.
    """

    default_keys = set(config_dump._DEFAULT_DISPLAY_REDACT_KEYS)
    missing = set(SECRET_FIELD_KEYS) - default_keys
    assert not missing
    assert {"token", "password", "secret"} <= default_keys


def test_display_dump_redacts_every_secret_field_key() -> None:
    """Brief: Nested secret-bearing keys are redacted wherever they appear.

    Inputs:
      - cfg with a probe block holding one sentinel value per
        SECRET_FIELD_KEYS entry (including a None value and deeper nesting).

    Outputs:
      - None; asserts every sentinel becomes '***' and the input is untouched.
    """

    probe: dict = {key: f"sentinel-{key}" for key in sorted(SECRET_FIELD_KEYS)}
    probe["value_file"] = None
    probe["nested"] = {"token": "deep-token", "items": [{"password": "deep-pw"}]}
    cfg = {"server": {}, "probe": probe}

    out = config_dump.build_effective_config_for_display(cfg)

    for key in SECRET_FIELD_KEYS:
        assert out["probe"][key] == "***"
    assert out["probe"]["nested"]["token"] == "***"
    assert out["probe"]["nested"]["items"][0]["password"] == "***"
    # Deep-copy: the input keeps its sentinel values.
    assert cfg["probe"]["token"] == "sentinel-token"


def test_operator_redact_keys_extend_the_default_set() -> None:
    """Brief: server.http.redact_keys extends (never shrinks) the redaction set.

    Inputs:
      - cfg variants supplying redact_keys as a list (with blank and duplicate
        entries) and as a single string.

    Outputs:
      - None; asserts custom keys are redacted, defaults still apply, and
        blank entries are ignored.
    """

    cfg_list = {
        "server": {
            "http": {
                "redact_keys": ["session_id", "  ", "session_id"],
                "auth": {"session_id": "sess", "token": "tok"},
            }
        }
    }
    out_list = config_dump.build_effective_config_for_display(cfg_list)
    auth = out_list["server"]["http"]["auth"]
    assert auth["session_id"] == "***"
    assert auth["token"] == "***"

    cfg_str = {
        "server": {
            "http": {
                "redact_keys": "api_token",
                "auth": {"api_token": "at"},
            }
        }
    }
    out_str = config_dump.build_effective_config_for_display(cfg_str)
    assert out_str["server"]["http"]["auth"]["api_token"] == "***"

    # A custom redact_keys list never removes the aligned defaults.
    cfg_only_custom = {
        "server": {"http": {"redact_keys": ["session_id"], "auth": {}}},
        "probe": {"password": "pw"},
    }
    out_only = config_dump.build_effective_config_for_display(cfg_only_custom)
    assert out_only["probe"]["password"] == "***"


def test_redaction_survives_malformed_server_block() -> None:
    """Brief: A non-mapping server block still redacts secret-bearing keys.

    Inputs:
      - cfg with server="not-a-dict" and a probe block of secret keys.

    Outputs:
      - None; asserts secret values are redacted despite the malformed block
        and that the effective server block is still a dict.
    """

    cfg = {"server": "not-a-dict", "probe": {"secret": "s", "key": "k"}}
    out = config_dump.build_effective_config_for_display(cfg)
    assert isinstance(out["server"], dict)
    assert out["probe"]["secret"] == "***"
    assert out["probe"]["key"] == "***"
