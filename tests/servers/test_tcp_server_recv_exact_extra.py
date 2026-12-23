"""Brief: Tests for _recv_exact in foghorn.servers.tcp_server (audit #68).

Pins the documented behavior: the helper returns None when the peer closes
before all bytes arrive (it never raises RuntimeError).

Inputs:
  - None

Outputs:
  - None
"""

import socket

from foghorn.servers.tcp_server import _recv_exact


def test_recv_exact_returns_requested_bytes():
    """Brief: A full read returns exactly the requested bytes.

    Inputs:
      - None

    Outputs:
      - None
    """
    a, b = socket.socketpair()
    try:
        b.sendall(b"abcde")
        assert _recv_exact(a, 5) == b"abcde"
    finally:
        a.close()
        b.close()


def test_recv_exact_returns_none_when_peer_closes_early():
    """Brief: Peer close mid-transfer returns None, not RuntimeError.

    Inputs:
      - None

    Outputs:
      - None
    """
    a, b = socket.socketpair()
    try:
        b.sendall(b"ab")
        b.close()
        assert _recv_exact(a, 5) is None
    finally:
        a.close()


def test_recv_exact_returns_none_when_peer_closes_immediately():
    """Brief: Immediate peer close returns None for any positive length.

    Inputs:
      - None

    Outputs:
      - None
    """
    a, b = socket.socketpair()
    try:
        b.close()
        assert _recv_exact(a, 2) is None
    finally:
        a.close()


def test_recv_exact_zero_length_returns_empty():
    """Brief: A zero-length request returns b"" without touching the socket.

    Inputs:
      - None

    Outputs:
      - None
    """
    a, b = socket.socketpair()
    try:
        assert _recv_exact(a, 0) == b""
    finally:
        a.close()
        b.close()
