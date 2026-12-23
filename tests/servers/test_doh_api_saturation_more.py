"""
Brief: Saturation and threaded-fallback hardening tests for the DoH server (#20/#21).

Inputs:
  - None

Outputs:
  - None; exercises the bounded resolver offload pool (503 on saturation)
    and the threaded DoH fallback's idle timeout + connection cap.
"""

from __future__ import annotations

import base64
import socket
import threading
import time

import pytest

try:  # FastAPI is an optional dependency; skip these tests if unavailable.
    from fastapi.testclient import TestClient
except (
    ModuleNotFoundError
):  # pragma: no cover - environment-dependent optional dependency
    TestClient = None
    pytest.skip(
        "fastapi not installed; skipping DoH saturation tests",
        allow_module_level=True,
    )

from dnslib import DNSRecord

from foghorn.servers import doh_api


def _b64q(query: bytes) -> str:
    return base64.urlsafe_b64encode(query).decode("ascii").rstrip("=")


def _dns_wire(name: str = "example.com", qtype: str = "A") -> bytes:
    """Brief: Build DNS query wire bytes (dnslib returns bytearray; httpx needs bytes)."""
    return bytes(DNSRecord.question(name, qtype).pack())


def _free_port() -> int:
    """Brief: Bind an ephemeral port and release it for server binding."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_until(predicate, timeout: float = 5.0) -> bool:
    """Brief: Poll predicate until true or timeout elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


# ---------------------------------------------------------------------------
# #20: bounded resolver offload
# ---------------------------------------------------------------------------


def test_doh_get_sheds_503_when_pool_saturated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Brief: GET /dns-query returns 503 when the resolver pool is saturated.

    Inputs:
      - Pool size forced to 1; first request's resolver blocks on an event.

    Outputs:
      - None; asserts the second request gets an immediate 503 (event loop
        stays responsive), the first completes with 200 after release, the
        pool drains, and the resolver ran off the caller's thread.
    """
    monkeypatch.setattr(doh_api, "_derive_doh_resolver_pool_size", lambda: 1)

    release = threading.Event()
    started = threading.Event()
    resolver_threads: list[int] = []

    def blocking_resolver(q: bytes, ip: str) -> bytes:
        resolver_threads.append(threading.get_ident())
        started.set()
        release.wait(timeout=5.0)
        return q

    app = doh_api.create_doh_app(blocking_resolver)
    client = TestClient(app)
    pool = app.state.doh_resolver_pool
    assert pool.max_concurrent == 1

    q = _dns_wire()
    param = _b64q(q)

    results: dict[str, int] = {}

    def first_request() -> None:
        resp = client.get(f"/dns-query?dns={param}")
        results["first"] = resp.status_code

    t = threading.Thread(target=first_request, daemon=True)
    t.start()

    assert started.wait(timeout=5.0)
    # The event loop must stay responsive while the resolver is blocked: the
    # second request is shed with 503 instead of queueing behind it. If the
    # resolver ran on the event loop, this call would hang instead.
    resp2 = client.get(f"/dns-query?dns={param}")
    assert resp2.status_code == 503

    release.set()
    t.join(timeout=5.0)
    assert results["first"] == 200
    assert pool.inflight == 0
    # Resolver work was offloaded to a worker thread, not the caller's thread.
    assert resolver_threads[0] != threading.get_ident()


def test_doh_post_sheds_503_when_pool_saturated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: POST /dns-query returns 503 when the resolver pool is saturated.

    Inputs:
      - Pool size forced to 1; first request's resolver blocks on an event.

    Outputs:
      - None; asserts the second request gets 503 and the first completes 200.
    """
    monkeypatch.setattr(doh_api, "_derive_doh_resolver_pool_size", lambda: 1)

    release = threading.Event()
    started = threading.Event()

    def blocking_resolver(q: bytes, ip: str) -> bytes:
        started.set()
        release.wait(timeout=5.0)
        return q

    app = doh_api.create_doh_app(blocking_resolver)
    client = TestClient(app)

    q = _dns_wire()

    results: dict[str, int] = {}

    def first_request() -> None:
        resp = client.post(
            "/dns-query",
            content=q,
            headers={"Content-Type": "application/dns-message"},
        )
        results["first"] = resp.status_code

    t = threading.Thread(target=first_request, daemon=True)
    t.start()

    assert started.wait(timeout=5.0)
    resp2 = client.post(
        "/dns-query",
        content=q,
        headers={"Content-Type": "application/dns-message"},
    )
    assert resp2.status_code == 503

    release.set()
    t.join(timeout=5.0)
    assert results["first"] == 200


def test_doh_resolver_error_returns_400_and_releases_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Resolver exceptions still yield 400 and free the pool slot.

    Inputs:
      - Pool size 1; resolver raises on the first call, echoes on the second.

    Outputs:
      - None; asserts first request 400, pool drains, second request 200.
    """
    monkeypatch.setattr(doh_api, "_derive_doh_resolver_pool_size", lambda: 1)

    state = {"calls": 0}

    def flaky_resolver(q: bytes, ip: str) -> bytes:
        state["calls"] += 1
        if state["calls"] == 1:
            raise ValueError("boom")
        return q

    app = doh_api.create_doh_app(flaky_resolver)
    client = TestClient(app)
    pool = app.state.doh_resolver_pool

    q = _dns_wire()
    param = _b64q(q)

    resp1 = client.get(f"/dns-query?dns={param}")
    assert resp1.status_code == 400
    assert pool.inflight == 0

    resp2 = client.get(f"/dns-query?dns={param}")
    assert resp2.status_code == 200
    assert pool.inflight == 0


def test_doh_empty_resolver_response_returns_504_offloaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: Empty resolver response (explicit drop) still maps to HTTP 504.

    Inputs:
      - Resolver returns b"" through the offloaded path.

    Outputs:
      - None; asserts 504 and that the pool slot was released.
    """
    monkeypatch.setattr(doh_api, "_derive_doh_resolver_pool_size", lambda: 4)

    app = doh_api.create_doh_app(lambda q, ip: b"")
    client = TestClient(app)
    pool = app.state.doh_resolver_pool

    q = _dns_wire()
    resp = client.get(f"/dns-query?dns={_b64q(q)}")
    assert resp.status_code == 504
    assert pool.inflight == 0


# ---------------------------------------------------------------------------
# #21: threaded DoH fallback hardening
# ---------------------------------------------------------------------------


def test_threaded_doh_idle_timeout_constant_and_cap_derivation() -> None:
    """Brief: Idle timeout constant and connection cap derivation are sane.

    Inputs:
      - None

    Outputs:
      - None; asserts the 15s idle timeout default and bounded derivation.
    """
    assert doh_api._DOH_THREADED_IDLE_TIMEOUT_SECONDS == 15.0
    cap = doh_api._derive_doh_threaded_max_connections()
    assert 32 <= cap <= 256


def test_threaded_doh_idle_timeout_disconnects_stalled_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Brief: A client that stalls mid-request is disconnected after the idle timeout.

    Inputs:
      - Idle timeout patched to 0.3s; raw socket sends partial headers only.

    Outputs:
      - None; asserts the server closes the stalled connection (recv -> b"").
    """
    monkeypatch.setattr(doh_api, "_DOH_THREADED_IDLE_TIMEOUT_SECONDS", 0.3)
    port = _free_port()
    handle = doh_api._start_doh_server_threaded("127.0.0.1", port, lambda q, ip: q)
    assert handle is not None
    try:
        assert doh_api._ThreadedDoHRequestHandler.timeout == 0.3

        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            # Partial request line + headers, no terminating blank line:
            # the handler blocks in readline until the timeout fires.
            sock.sendall(b"GET /dns-query?dns=AAAA HTTP/1.1\r\nHost: x\r\n")
            sock.settimeout(5)
            data = sock.recv(4096)
            assert data == b""  # server closed the stalled connection
        finally:
            sock.close()
    finally:
        handle.stop(timeout=5)


def test_threaded_doh_connection_cap_refuses_excess() -> None:
    """Brief: Connections beyond the cap are closed without a response.

    Inputs:
      - max_connections forced to 1; first connection's resolver blocks.

    Outputs:
      - None; asserts the second connection is refused (closed, no HTTP data)
        while the first still completes after release.
    """
    port = _free_port()
    release = threading.Event()
    started = threading.Event()

    def blocking_resolver(q: bytes, ip: str) -> bytes:
        started.set()
        release.wait(timeout=5.0)
        return q

    handle = doh_api._start_doh_server_threaded("127.0.0.1", port, blocking_resolver)
    assert handle is not None
    server = handle._server
    server.max_connections = 1
    try:
        q = _dns_wire()
        c1 = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            c1.sendall(
                b"GET /dns-query?dns="
                + _b64q(q).encode()
                + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            assert started.wait(timeout=5.0)

            # Wait until the server accounts for the first connection.
            assert _wait_until(lambda: server._active_connections >= 1)

            # Second connection must be refused: closed without any response.
            c2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                c2.settimeout(5)
                assert c2.recv(4096) == b""
            finally:
                c2.close()

            release.set()
            c1.settimeout(5)
            body = c1.recv(65536)
            assert body  # first request completed with a response
        finally:
            c1.close()
    finally:
        release.set()
        handle.stop(timeout=5)
