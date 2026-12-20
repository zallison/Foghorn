"""Brief: Tests for the main.py client-host provider builder.

Inputs:
  - None

Outputs:
  - None
"""

from __future__ import annotations

from typing import List

from foghorn.main import _build_client_host_provider


class _FakePlugin:
    """Brief: Plugin stub with a configurable client_host_for_ip result.

    Inputs (constructor):
      - result: Hostname to return, or an exception instance to raise.

    Outputs:
      - _FakePlugin instance usable in the plugin list.
    """

    def __init__(self, result: object = None) -> None:
        self._result = result

    def client_host_for_ip(self, client_ip: str):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class _NoHookPlugin:
    """Brief: Plugin stub without the client_host_for_ip capability.

    Inputs (constructor):
      - None

    Outputs:
      - _NoHookPlugin instance.
    """


def test_provider_first_non_empty_wins() -> None:
    """Brief: Plugins are consulted in order; first non-empty result wins.

    Inputs:
      - None

    Outputs:
      - Asserts a None-returning plugin is skipped and later plugins win
        when earlier ones return nothing.
    """

    plugins: List[object] = [_FakePlugin(None), _FakePlugin("second.zaa")]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("192.168.88.30") == "second.zaa"

    plugins = [_FakePlugin("first.zaa"), _FakePlugin("second.zaa")]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("192.168.88.30") == "first.zaa"


def test_provider_exception_is_isolated() -> None:
    """Brief: A raising plugin does not prevent later plugins from answering.

    Inputs:
      - None

    Outputs:
      - Asserts the exception-isolated fallback returns the next plugin's
        hostname.
    """

    plugins: List[object] = [
        _FakePlugin(RuntimeError("boom")),
        _FakePlugin("lemur.zaa"),
    ]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("192.168.88.30") == "lemur.zaa"


def test_provider_private_ip_gate() -> None:
    """Brief: Only private-range IPs are stamped, regardless of plugin data.

    Inputs:
      - None

    Outputs:
      - Asserts public IPs return None even when a plugin would answer, and
        private ranges (IPv4 + IPv6 ULA) are stamped.
    """

    plugins: List[object] = [_FakePlugin("any.zaa")]
    resolve = _build_client_host_provider(lambda: plugins)

    assert resolve("8.8.8.8") is None
    assert resolve("192.168.88.30") == "any.zaa"
    assert resolve("10.0.0.5") == "any.zaa"
    assert resolve("fd00::1") == "any.zaa"


def test_provider_invalid_ip_returns_none() -> None:
    """Brief: Non-IP client strings never reach plugins.

    Inputs:
      - None

    Outputs:
      - Asserts garbage and empty input return None.
    """

    plugins: List[object] = [_FakePlugin("any.zaa")]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("not-an-ip") is None
    assert resolve("") is None


def test_provider_skips_plugins_without_hook() -> None:
    """Brief: Plugins lacking the capability are skipped silently.

    Inputs:
      - None

    Outputs:
      - Asserts a hook-less plugin before a capable one still resolves.
    """

    plugins: List[object] = [_NoHookPlugin(), _FakePlugin("lemur.zaa")]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("192.168.88.30") == "lemur.zaa"


def test_provider_sees_rebound_plugin_list() -> None:
    """Brief: The provider follows config-reload plugin rebinding.

    Inputs:
      - None

    Outputs:
      - Asserts swapping the captured list (as SIGUSR1 reload does via a
        closure over the live variable) changes resolution results.
    """

    plugins: List[object] = [_FakePlugin(None)]
    resolve = _build_client_host_provider(lambda: plugins)
    assert resolve("192.168.88.30") is None

    plugins.append(_FakePlugin("new.zaa"))
    assert resolve("192.168.88.30") == "new.zaa"

    plugins.clear()
    assert resolve("192.168.88.30") is None
