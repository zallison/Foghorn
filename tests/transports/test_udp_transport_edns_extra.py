"""
Brief: Unit tests for EDNS-aware UDP receive buffer sizing in
foghorn.servers.transports.udp (audit finding #58).

Inputs:
  - None

Outputs:
  - None
"""

import socket
import threading
import time

from dnslib import EDNS0, RR, DNSRecord

from foghorn.servers.transports.udp import (
    _DEFAULT_RECV_BUFFER_BYTES,
    _advertised_edns_payload,
    udp_query,
)


class _FixedSizeResponder:
    """Brief: UDP stub answering every datagram with a fixed-size payload.

    Inputs:
      - size: Response payload size in bytes.

    Outputs:
      - None
    """

    def __init__(self, size: int):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self.response = b"\x5a" * size
        self._stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()
        time.sleep(0.02)

    def _loop(self):
        while not self._stop:
            try:
                self.sock.settimeout(0.2)
                data, peer = self.sock.recvfrom(65535)
            except Exception:
                continue
            try:
                self.sock.sendto(self.response, peer)
            except Exception:  # pragma: no cover
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass


def _query_with_edns(payload_size: int) -> bytes:
    """Brief: Build a wire query advertising the given EDNS payload size.

    Inputs:
      - payload_size: EDNS(0) udp_len value to advertise.

    Outputs:
      - bytes: Packed DNS query with an OPT record.
    """
    q = DNSRecord.question("example.com.", "A")
    q.add_ar(EDNS0(udp_len=payload_size))
    return q.pack()


def test_advertised_edns_payload_reads_opt_rdata():
    """Brief: The helper parses the advertised payload from the OPT record.

    Inputs:
      - None

    Outputs:
      - Asserts parsed sizes for representative EDNS advertisements.
    """
    assert _advertised_edns_payload(_query_with_edns(512)) == 512
    assert _advertised_edns_payload(_query_with_edns(1232)) == 1232
    assert _advertised_edns_payload(_query_with_edns(4096)) == 4096
    assert _advertised_edns_payload(_query_with_edns(65535)) == 65535


def test_advertised_edns_payload_falls_back_without_usable_opt():
    """Brief: Missing, zero, unparsable or non-OPT additional data yields 0.

    Inputs:
      - None

    Outputs:
      - Asserts the 0 fallback for queries without a usable EDNS advertisement.
    """
    plain = DNSRecord.question("example.com.", "A").pack()
    assert _advertised_edns_payload(plain) == 0
    # Unparseable wire bytes must not raise; they fall back to 0.
    assert _advertised_edns_payload(b"\x00\x01") == 0
    # A zero advertisement means "no preference"; treat as unusable.
    assert _advertised_edns_payload(_query_with_edns(0)) == 0
    # Additional section present but without an OPT record.
    q = DNSRecord.question("example.com.", "A")
    q.add_ar(RR.fromZone("example.com. 300 IN A 192.0.2.1")[0])
    assert _advertised_edns_payload(q.pack()) == 0


def test_udp_query_receives_response_beyond_default_buffer():
    """Brief: A large response advertised via EDNS arrives untruncated.

    Inputs:
      - None

    Outputs:
      - Asserts the full 5000-byte response is received (would truncate at
        the old hard 4096 cap without EDNS-aware sizing).
    """
    responder = _FixedSizeResponder(5000)
    responder.start()
    try:
        resp = udp_query(
            responder.addr[0],
            responder.addr[1],
            _query_with_edns(5000),
            timeout_ms=2000,
        )
        assert len(resp) == 5000
        assert resp == responder.response
    finally:
        responder.close()


def test_udp_query_without_edns_still_roundtrips():
    """Brief: Plain queries keep the default buffer behavior.

    Inputs:
      - None

    Outputs:
      - Asserts a small response round-trips for a query without EDNS.
    """
    responder = _FixedSizeResponder(64)
    responder.start()
    try:
        plain = DNSRecord.question("example.com.", "A").pack()
        resp = udp_query(
            responder.addr[0],
            responder.addr[1],
            plain,
            timeout_ms=2000,
        )
        assert resp == responder.response
        assert len(resp) <= _DEFAULT_RECV_BUFFER_BYTES
    finally:
        responder.close()
