"""Brief: Coverage gap tests for foghorn.config.config_parser helpers.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

import importlib
import inspect
import ssl
from types import SimpleNamespace
from typing import Any

import pytest

from foghorn.config import config_parser as cp
from foghorn.plugins.resolve.base import BasePlugin


def test_coerce_bool_flag_value_shapes() -> None:
    """Brief: _coerce_bool_flag handles None, bool, numeric and string values.

    Inputs:
      - None.

    Outputs:
      - None; asserts coercion results for every supported value shape.
    """

    assert cp._coerce_bool_flag(None, default=True) is True
    assert cp._coerce_bool_flag(None, default=False) is False
    assert cp._coerce_bool_flag(True, default=False) is True
    assert cp._coerce_bool_flag(False, default=True) is False
    assert cp._coerce_bool_flag(1, default=False) is True
    assert cp._coerce_bool_flag(0, default=True) is False
    assert cp._coerce_bool_flag(0.5, default=False) is True
    assert cp._coerce_bool_flag(0.0, default=True) is False
    assert cp._coerce_bool_flag("TRUE", default=False) is True
    assert cp._coerce_bool_flag(" On ", default=False) is True
    assert cp._coerce_bool_flag("yes", default=False) is True
    assert cp._coerce_bool_flag("1", default=False) is True
    assert cp._coerce_bool_flag("Off", default=True) is False
    assert cp._coerce_bool_flag("no", default=True) is False
    assert cp._coerce_bool_flag("0", default=True) is False
    assert cp._coerce_bool_flag("maybe", default=True) is True
    assert cp._coerce_bool_flag("maybe", default=False) is False


def test_resolve_abort_on_fail_flag_precedence() -> None:
    """Brief: _resolve_abort_on_fail_flag prefers abort_on_fail over abort_on_failure.

    Inputs:
      - None.

    Outputs:
      - None; asserts precedence, coercion and default fallback.
    """

    container: dict[str, Any] = {"abort_on_fail": "off"}
    assert cp._resolve_abort_on_fail_flag(container, default=True) is False
    container = {"abort_on_failure": "on"}
    assert cp._resolve_abort_on_fail_flag(container, default=False) is True
    container = {"abort_on_fail": None}
    assert cp._resolve_abort_on_fail_flag(container, default=True) is True
    assert cp._resolve_abort_on_fail_flag({}, default=False) is False


def test_iter_tls_ca_file_checks_edge_shapes() -> None:
    """Brief: _iter_tls_ca_file_checks skips malformed entries and reads backups.

    Inputs:
      - None.

    Outputs:
      - None; asserts empty results for bad shapes and collected checks for
        well-formed endpoints including the backup block.
    """

    assert cp._iter_tls_ca_file_checks({}) == []
    assert cp._iter_tls_ca_file_checks({"upstreams": "nope"}) == []
    assert cp._iter_tls_ca_file_checks({"upstreams": {"endpoints": "nope"}}) == []

    checks = cp._iter_tls_ca_file_checks(
        {
            "upstreams": {
                "endpoints": [
                    42,
                    {"tls": "nope"},
                    {"tls": {}},
                    {"tls": {"ca_file": "   "}},
                    {"abort_on_fail": "off", "tls": {"ca_file": " /a.pem "}},
                ]
            }
        }
    )
    assert checks == [("/a.pem", "upstreams.endpoints[4].tls.ca_file", False)]

    checks = cp._iter_tls_ca_file_checks(
        {
            "upstreams": {
                "endpoints": [],
                "backup": {
                    "endpoints": [
                        {"tls": {"ca_file": "/b.pem", "abort_on_failure": "no"}},
                        {
                            "abort_on_fail": "false",
                            "tls": {"ca_file": "/c.pem", "abort_on_failure": "on"},
                        },
                    ]
                },
            }
        }
    )
    assert checks == [
        ("/b.pem", "upstreams.backup.endpoints[0].tls.ca_file", False),
        ("/c.pem", "upstreams.backup.endpoints[1].tls.ca_file", True),
    ]


def test_validate_tls_ca_file_failure_modes(tmp_path, monkeypatch) -> None:
    """Brief: _validate_tls_ca_file reports missing, directory, unreadable and invalid bundles.

    Inputs:
      - tmp_path: temporary directory for fixture paths.
      - monkeypatch: used to force open()/TLS-context failures deterministically.

    Outputs:
      - None; asserts ValueError for each failure mode.
    """

    missing = tmp_path / "missing.pem"
    with pytest.raises(ValueError, match="does not exist"):
        cp._validate_tls_ca_file(str(missing), location="upstreams.endpoints[0]")

    with pytest.raises(ValueError, match="not a regular file"):
        cp._validate_tls_ca_file(str(tmp_path), location="server.http")

    ca = tmp_path / "ca.pem"
    ca.write_text("junk", encoding="utf-8")

    def _boom_open(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("denied")

    with monkeypatch.context() as m:
        m.setattr("builtins.open", _boom_open)
        with pytest.raises(ValueError, match="is not readable"):
            cp._validate_tls_ca_file(str(ca), location="server.http")

    def _boom_ctx(*args: Any, **kwargs: Any) -> Any:
        raise ssl.SSLError("bad data")

    with monkeypatch.context() as m:
        m.setattr(cp.ssl, "create_default_context", _boom_ctx)
        with pytest.raises(ValueError, match="not a valid TLS CA bundle"):
            cp._validate_tls_ca_file(str(ca), location="server.http")


def test_validate_http_auth_config_non_mapping_shapes() -> None:
    """Brief: _validate_http_auth_config returns quietly for non-mapping shapes.

    Inputs:
      - None.

    Outputs:
      - None; asserts None is returned when server/http mappings are absent or
        malformed.
    """

    assert cp._validate_http_auth_config({}) is None
    assert cp._validate_http_auth_config(None) is None
    assert cp._validate_http_auth_config({"server": "nope"}) is None
    assert cp._validate_http_auth_config({"server": {"http": "nope"}}) is None


class _FakeYamlError(Exception):
    """Brief: Stand-in for yaml.YAMLError with settable attributes.

    Inputs:
      - problem/context: strings exposed as attributes.
      - mark: optional problem-mark stand-in.

    Outputs:
      - Exception instance.
    """

    def __init__(
        self,
        problem: str = "",
        context: str = "",
        mark: object = None,
    ) -> None:
        super().__init__(problem)
        self.problem = problem
        self.context = context
        self.problem_mark = mark


class _BoomMark:
    """Brief: Mark whose attribute access raises, to exercise the fallback.

    Inputs:
      - None.

    Outputs:
      - Properties that raise RuntimeError on access.
    """

    @property
    def line(self) -> int:
        raise RuntimeError("mark boom")

    @property
    def column(self) -> int:
        raise RuntimeError("mark boom")


def test_format_yaml_load_error_branches() -> None:
    """Brief: _format_yaml_load_error covers marks, alias hints and context suffixes.

    Inputs:
      - None.

    Outputs:
      - None; asserts message shape for each formatting branch.
    """

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(
            problem="mapping values are not allowed here",
            mark=SimpleNamespace(line=2, column=4),
        ),
    )
    assert "cfg.yml:3:5" in msg

    msg = cp._format_yaml_load_error(
        "cfg.yml", _FakeYamlError(problem="bad", mark=_BoomMark())
    )
    assert msg == "YAML error in cfg.yml: bad"

    msg = cp._format_yaml_load_error(
        "cfg.yml", _FakeYamlError(problem="undefined alias 'foo'")
    )
    assert "undefined alias *foo" in msg
    assert "&foo" in msg

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(problem="undefined alias 'foo'", context="check anchors"),
    )
    assert msg.endswith("(check anchors)")

    msg = cp._format_yaml_load_error(
        "cfg.yml",
        _FakeYamlError(
            problem="found character that cannot start any token", context="tab"
        ),
    )
    assert msg.endswith("(tab)")

    msg = cp._format_yaml_load_error("cfg.yml", _FakeYamlError(problem="bad indent"))
    assert msg == "YAML error in cfg.yml: bad indent"

    msg = cp._format_yaml_load_error("cfg.yml", _FakeYamlError())
    assert msg == "YAML error in cfg.yml: _FakeYamlError"


def test_parse_config_variables_legacy_vars_and_env_skips() -> None:
    """Brief: parse_config_variables merges legacy 'vars' and skips bad env keys.

    Inputs:
      - None.

    Outputs:
      - None; asserts legacy mapping merge, filtering and env skip behavior.
    """

    with pytest.raises(ValueError, match="config.vars must be a mapping"):
        cp.parse_config_variables({"vars": "nope"}, environ={"FOO": "1"})

    cfg: dict[str, Any] = {"vars": {"TTL": 100, "lower": 5}}
    merged = cp.parse_config_variables(cfg, environ={"FOO": "1"})
    assert merged == {"TTL": 100, "FOO": 1}
    assert cfg["variables"] == merged
    assert cfg["vars"] == merged
    # Schema-tracking keys reflect config-file variables only, not env.
    assert cfg["__schema_validation_config_var_keys"] == ["TTL"]

    cfg = {}
    merged = cp.parse_config_variables(
        cfg,
        environ={7: "x", "bad-key": "y", "OK_TEST_KEY": "42"},  # type: ignore[dict-item]
    )
    assert merged == {"OK_TEST_KEY": 42}


def test_parse_config_file_oserror_raises(tmp_path) -> None:
    """Brief: parse_config_file wraps OSError (e.g. directory path) in ValueError.

    Inputs:
      - tmp_path: temporary directory used as a config path.

    Outputs:
      - None; asserts ValueError with the cannot-read message.
    """

    with pytest.raises(ValueError, match="Cannot read configuration file"):
        cp.parse_config_file(str(tmp_path))


def test_parse_yaml_value_warns_names_variable_not_value(caplog) -> None:
    """Brief: _parse_yaml_value warns naming the variable, never the value.

    Inputs:
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts the raw string is returned on parse failure, the warning
        names the variable, and the value itself is never logged.
    """

    with caplog.at_level("WARNING", logger="foghorn.config.variables"):
        result = cp._parse_yaml_value("[1, 2", name="SECRET_TOKEN")

    assert result == "[1, 2"
    assert any(
        "SECRET_TOKEN" in r.message and "not valid YAML" in r.message
        for r in caplog.records
    )
    # The value itself must never appear in logs (it may carry a secret).
    assert all("[1, 2" not in r.message for r in caplog.records)

    # Without a name the fallback stays silent.
    caplog.clear()
    with caplog.at_level("WARNING", logger="foghorn.config.variables"):
        result = cp._parse_yaml_value("[1, 2")
    assert result == "[1, 2"
    assert caplog.records == []


def test_parse_config_variables_parse_failure_warns_for_env_and_cli(caplog) -> None:
    """Brief: Env/CLI variable parse failures warn naming the variable (#56).

    Inputs:
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts malformed env/CLI values fall back to raw strings with
        per-variable warnings, valid values parse without warnings.
    """

    cfg: dict[str, Any] = {}
    with caplog.at_level("WARNING", logger="foghorn.config.variables"):
        merged = cp.parse_config_variables(
            cfg,
            environ={"MY_SECRET": "[1, 2"},
            cli_vars=["MY_TOKEN=[1, 2", "TTL=300"],
        )

    assert merged["MY_SECRET"] == "[1, 2"
    assert merged["MY_TOKEN"] == "[1, 2"
    assert merged["TTL"] == 300
    messages = [r.message for r in caplog.records]
    assert any("MY_SECRET" in m and "not valid YAML" in m for m in messages)
    assert any("MY_TOKEN" in m and "not valid YAML" in m for m in messages)
    assert not any("[1, 2" in m for m in messages)


def test_is_security_critical_plugin_recognizes_modules_and_aliases() -> None:
    """Brief: _is_security_critical_plugin matches modules, dotted paths, aliases.

    Inputs:
      - None.

    Outputs:
      - None; asserts True for every security-critical module/alias form and
        False for unrelated or lookalike identifiers.
    """

    assert cp._is_security_critical_plugin("rate_limit")
    assert cp._is_security_critical_plugin("ratelimit")
    assert cp._is_security_critical_plugin("rate")
    assert cp._is_security_critical_plugin("acl")
    assert cp._is_security_critical_plugin("access_control")
    assert cp._is_security_critical_plugin("dns_rebinding")
    assert cp._is_security_critical_plugin("no_rebinding")
    assert cp._is_security_critical_plugin("rebinding")
    assert cp._is_security_critical_plugin(
        "foghorn.plugins.resolve.rate_limit.RateLimit"
    )
    assert cp._is_security_critical_plugin("foghorn.plugins.resolve.dns_rebinding")

    assert not cp._is_security_critical_plugin("etc_hosts")
    assert not cp._is_security_critical_plugin("dummy")
    assert not cp._is_security_critical_plugin("")
    assert not cp._is_security_critical_plugin(None)
    # Lookalike prefix must not match the dotted module paths.
    assert not cp._is_security_critical_plugin(
        "foghorn.plugins.resolve.rate_limit_evil.RateLimit"
    )


def test_load_plugins_security_critical_import_failure_aborts(monkeypatch) -> None:
    """Brief: Security-critical plugin import failure aborts by default (#57).

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture stubbing plugin discovery.

    Outputs:
      - None; asserts RuntimeError for every alias/dotted form of the
        security-critical plugins when get_plugin_class raises.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)

    def _boom(ident, reg=None):
        raise ModuleNotFoundError("No module named 'boom'")

    monkeypatch.setattr(cp, "get_plugin_class", _boom)

    for module_path in (
        "rate_limit",
        "ratelimit",
        "rate",
        "acl",
        "access_control",
        "dns_rebinding",
        "no_rebinding",
        "rebinding",
        "foghorn.plugins.resolve.access_control.AccessControl",
        "foghorn.plugins.resolve.dns_rebinding",
        "foghorn.plugins.resolve.rate_limit",
    ):
        with pytest.raises(RuntimeError, match="security-critical plugin"):
            cp.load_plugins([{"type": module_path}])


def test_load_plugins_security_critical_explicit_optout_skips_loudly(
    monkeypatch, caplog
) -> None:
    """Brief: abort_on_failure=false on a security plugin skips with loud warning.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture stubbing plugin discovery.
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts the plugin is skipped and the warning flags the missing
        security protections.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)

    def _boom(ident, reg=None):
        raise ModuleNotFoundError("No module named 'boom'")

    monkeypatch.setattr(cp, "get_plugin_class", _boom)

    with caplog.at_level("WARNING", logger="foghorn.config.plugins"):
        plugins = cp.load_plugins(
            [{"type": "rate_limit", "config": {"abort_on_failure": False}}]
        )

    assert plugins == []
    assert any("SECURITY-CRITICAL" in r.message for r in caplog.records)


def test_load_plugins_non_security_import_failure_keeps_warn_and_skip(
    monkeypatch, caplog
) -> None:
    """Brief: Non-security plugin import failure keeps the warn+skip default.

    Inputs:
      - monkeypatch: Pytest monkeypatch fixture stubbing plugin discovery.
      - caplog: pytest log-capture fixture.

    Outputs:
      - None; asserts the plugin is skipped with the ordinary warning only.
    """

    monkeypatch.setattr(cp, "discover_plugins", dict)

    def _boom(ident, reg=None):
        raise ModuleNotFoundError("No module named 'boom'")

    monkeypatch.setattr(cp, "get_plugin_class", _boom)

    with caplog.at_level("WARNING", logger="foghorn.config.plugins"):
        plugins = cp.load_plugins([{"type": "dummy_plugin"}])

    assert plugins == []
    assert any(
        "Skipping plugin dummy_plugin" in r.message
        and "SECURITY-CRITICAL" not in r.message
        for r in caplog.records
    )


def test_security_critical_plugin_aliases_match_real_plugins() -> None:
    """Brief: The fail-closed map stays in sync with the plugins' real aliases.

    Inputs:
      - None.

    Outputs:
      - None; imports each security-critical plugin module and asserts every
        alias its plugin class declares is recognized as security-critical.
    """

    for modname, _aliases in cp._SECURITY_CRITICAL_PLUGINS.items():
        module = importlib.import_module(modname)
        found = False
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if not issubclass(obj, BasePlugin) or obj is BasePlugin:
                continue
            found = True
            for alias in obj.get_aliases():
                missing = f"{modname}: alias {alias!r} missing from fail-closed map"
                assert cp._is_security_critical_plugin(alias), missing
        assert found, f"{modname} declares no BasePlugin subclass"
