"""
Brief: Tests for the threaded UDP overload guards on DNSUDPHandler (#22).

Inputs:
  - None

Outputs:
  - None; exercises the class-level inflight caps, overload shedding, and
    counter accounting in DNSUDPHandler.handle.
"""

from __future__ import annotations

import pytest
from dnslib import RCODE, DNSRecord

import foghorn.servers.server as srv_mod
from foghorn.servers.udp_server import DNSUDPHandler


class FakeSock:
    """Brief: Socket-like object capturing sendto calls.

    Inputs:
      - None

    Outputs:
      - None; use .calls to inspect sent (data, addr) pairs.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[bytes, tuple[str, int]]] = []

    def sendto(self, data: bytes, addr: tuple[str, int]) -> None:
        self.calls.append((data, addr))


def _mk_query(name: str = "example.com", qtype: str = "A") -> tuple[DNSRecord, bytes]:
    rec = DNSRecord.question(name, qtype)
    return rec, rec.pack()


def _mk_handler(data: bytes, sock: FakeSock, client_ip: str = "1.2.3.4"):
    """Brief: Build a DNSUDPHandler instance without BaseRequestHandler.__init__."""
    h = object.__new__(DNSUDPHandler)
    h.request = (data, sock)
    h.client_address = (client_ip, 12345)
    return h


@pytest.fixture
def reset_inflight_state():
    """Brief: Save/restore DNSUDPHandler class-level knobs and counters.

    Inputs:
      - None

    Outputs:
      - None; yields with zeroed counters and restores originals after.

    Notes:
      - conftest does not reset these class attributes, so tests that mutate
        the caps must isolate them here.
    """
    saved = (
        DNSUDPHandler.max_inflight,
        DNSUDPHandler.max_inflight_per_ip,
        DNSUDPHandler.overload_response,
        DNSUDPHandler._inflight_total,
        dict(DNSUDPHandler._inflight_per_ip),
    )
    DNSUDPHandler._inflight_total = 0
    DNSUDPHandler._inflight_per_ip = {}
    yield
    (
        DNSUDPHandler.max_inflight,
        DNSUDPHandler.max_inflight_per_ip,
        DNSUDPHandler.overload_response,
        DNSUDPHandler._inflight_total,
        DNSUDPHandler._inflight_per_ip,
    ) = saved


def _assert_overload_rcode(wire: bytes, query: bytes, rcode: int) -> None:
    """Brief: Assert a minimal overload header echoes the query ID with the rcode."""
    assert len(wire) == 12
    assert wire[0:2] == query[0:2]
    assert wire[2] & 0x80  # QR=1 (response)
    assert (wire[3] & 0x0F) == rcode


def test_handle_total_inflight_cap_sheds_servfail(
    monkeypatch, reset_inflight_state
) -> None:
    """Brief: Global inflight cap sheds excess queries with SERVFAIL without resolving.

    Inputs:
      - max_inflight=1 with the single slot already held by another IP.

    Outputs:
      - None; asserts one minimal SERVFAIL is sent and the resolver never runs.
    """
    DNSUDPHandler.max_inflight = 1
    DNSUDPHandler.max_inflight_per_ip = 64
    DNSUDPHandler.overload_response = "servfail"

    def boom(*_a: object, **_k: object) -> bytes:
        raise AssertionError("resolver must not run when the query is shed")

    monkeypatch.setattr(srv_mod, "resolve_query_bytes", boom)

    holder = _mk_handler(b"", FakeSock(), client_ip="9.9.9.9")
    assert holder._try_acquire_inflight("9.9.9.9") is True

    _, data = _mk_query("shed.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()

    assert len(sock.calls) == 1
    _assert_overload_rcode(sock.calls[0][0], data, int(RCODE.SERVFAIL))
    # The shed query did not consume a slot; only the holder remains.
    assert DNSUDPHandler._inflight_total == 1
    assert DNSUDPHandler._inflight_per_ip == {"9.9.9.9": 1}

    holder._release_inflight("9.9.9.9")
    assert DNSUDPHandler._inflight_total == 0
    assert DNSUDPHandler._inflight_per_ip == {}


def test_handle_per_ip_cap_sheds_but_other_ip_passes(
    monkeypatch, reset_inflight_state
) -> None:
    """Brief: Per-IP cap sheds one source IP while another still resolves.

    Inputs:
      - max_inflight_per_ip=1 with the slot held for 1.2.3.4.

    Outputs:
      - None; asserts the same-IP query is shed and a different IP resolves.
    """
    DNSUDPHandler.max_inflight = 1024
    DNSUDPHandler.max_inflight_per_ip = 1
    DNSUDPHandler.overload_response = "servfail"

    reply = DNSRecord.question("ok.example").reply()
    monkeypatch.setattr(srv_mod, "resolve_query_bytes", lambda *_a, **_k: reply.pack())

    holder = _mk_handler(b"", FakeSock(), client_ip="1.2.3.4")
    assert holder._try_acquire_inflight("1.2.3.4") is True

    _, data = _mk_query("shed.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()
    assert len(sock.calls) == 1
    _assert_overload_rcode(sock.calls[0][0], data, int(RCODE.SERVFAIL))

    _, data2 = _mk_query("ok.example")
    sock2 = FakeSock()
    _mk_handler(data2, sock2, client_ip="5.6.7.8").handle()
    assert len(sock2.calls) == 1
    assert DNSRecord.parse(sock2.calls[0][0]).header.id == reply.header.id

    # Holder still occupied; the resolved query released its slot.
    assert DNSUDPHandler._inflight_total == 1
    assert DNSUDPHandler._inflight_per_ip == {"1.2.3.4": 1}
    holder._release_inflight("1.2.3.4")
    assert DNSUDPHandler._inflight_total == 0


@pytest.mark.parametrize(
    ("policy", "rcode"),
    [("servfail", int(RCODE.SERVFAIL)), ("refused", int(RCODE.REFUSED))],
)
def test_handle_overload_policy_rcode(
    policy: str, rcode: int, reset_inflight_state
) -> None:
    """Brief: Overload policy selects the shed response rcode.

    Inputs:
      - policy: 'servfail' or 'refused'; per-IP slot already held.

    Outputs:
      - None; asserts the minimal shed response carries the policy rcode.
    """
    DNSUDPHandler.max_inflight = 1024
    DNSUDPHandler.max_inflight_per_ip = 1
    DNSUDPHandler.overload_response = policy

    holder = _mk_handler(b"", FakeSock(), client_ip="1.2.3.4")
    assert holder._try_acquire_inflight("1.2.3.4") is True

    _, data = _mk_query("shed.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()

    assert len(sock.calls) == 1
    _assert_overload_rcode(sock.calls[0][0], data, rcode)
    holder._release_inflight("1.2.3.4")


def test_handle_overload_drop_sends_nothing(reset_inflight_state) -> None:
    """Brief: 'drop' overload policy sheds silently (client observes a timeout).

    Inputs:
      - policy 'drop'; per-IP slot already held.

    Outputs:
      - None; asserts no response bytes are sent.
    """
    DNSUDPHandler.max_inflight = 1024
    DNSUDPHandler.max_inflight_per_ip = 1
    DNSUDPHandler.overload_response = "drop"

    holder = _mk_handler(b"", FakeSock(), client_ip="1.2.3.4")
    assert holder._try_acquire_inflight("1.2.3.4") is True

    _, data = _mk_query("shed.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()

    assert sock.calls == []
    holder._release_inflight("1.2.3.4")


def test_handle_under_cap_resolves_and_counters_balance(
    monkeypatch, reset_inflight_state
) -> None:
    """Brief: Under-cap queries resolve normally and leave counters at zero.

    Inputs:
      - Default caps; three sequential queries from two IPs.

    Outputs:
      - None; asserts all three get responses and inflight bookkeeping drains.
    """
    reply = DNSRecord.question("ok.example").reply()
    monkeypatch.setattr(srv_mod, "resolve_query_bytes", lambda *_a, **_k: reply.pack())

    for ip in ("1.1.1.1", "2.2.2.2", "1.1.1.1"):
        _, data = _mk_query("ok.example")
        sock = FakeSock()
        _mk_handler(data, sock, client_ip=ip).handle()
        assert len(sock.calls) == 1

    assert DNSUDPHandler._inflight_total == 0
    assert DNSUDPHandler._inflight_per_ip == {}


def test_handle_empty_resolver_response_releases_slot(
    monkeypatch, reset_inflight_state
) -> None:
    """Brief: An empty resolver response (explicit drop) sends nothing but frees the slot.

    Inputs:
      - resolve_query_bytes returns b"" (drop sentinel).

    Outputs:
      - None; asserts no response sent and inflight counters return to zero.
    """
    monkeypatch.setattr(srv_mod, "resolve_query_bytes", lambda *_a, **_k: b"")

    _, data = _mk_query("drop.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()

    assert sock.calls == []
    assert DNSUDPHandler._inflight_total == 0
    assert DNSUDPHandler._inflight_per_ip == {}


def test_handle_resolver_exception_sends_servfail_and_releases(
    monkeypatch, reset_inflight_state
) -> None:
    """Brief: Resolver exceptions still produce SERVFAIL and free the inflight slot.

    Inputs:
      - resolve_query_bytes raises ValueError.

    Outputs:
      - None; asserts one parseable SERVFAIL is sent and counters drain.
    """

    def boom(*_a: object, **_k: object) -> bytes:
        raise ValueError("boom")

    monkeypatch.setattr(srv_mod, "resolve_query_bytes", boom)

    _, data = _mk_query("boom.example")
    sock = FakeSock()
    _mk_handler(data, sock, client_ip="1.2.3.4").handle()

    assert len(sock.calls) == 1
    resp = DNSRecord.parse(sock.calls[0][0])
    assert resp.header.rcode == RCODE.SERVFAIL
    assert DNSUDPHandler._inflight_total == 0
    assert DNSUDPHandler._inflight_per_ip == {}
