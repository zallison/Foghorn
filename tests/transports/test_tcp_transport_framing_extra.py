"""
Brief: Response-frame validation tests for foghorn.servers.transports.tcp
(audit finding #59).

Inputs:
  - None

Outputs:
  - None
"""

import socket
import threading
import time

import pytest

from foghorn.servers.transports.tcp import TCPError, _TCPConn, tcp_query


def _read_exactly(sock: socket.socket, n: int) -> bytes:
    """Brief: Read exactly n bytes from a socket, stopping at EOF.

    Inputs:
      - sock: Connected socket.
      - n: Number of bytes to read.

    Outputs:
      - bytes: Up to n bytes received before EOF.
    """
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


class _CannedFrameServer:
    """Brief: TCP stub sending one canned length-prefixed response frame.

    Inputs:
      - frame: Raw bytes to send after accepting a connection.

    Outputs:
      - None
    """

    def __init__(self, frame: bytes):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.addr = self.sock.getsockname()
        self._frame = frame
        self._stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self.thread.start()
        time.sleep(0.02)

    def _loop(self):
        while not self._stop:
            try:
                self.sock.settimeout(0.2)
                conn, _ = self.sock.accept()
            except Exception:
                continue
            try:
                conn.settimeout(1.0)
                hdr = _read_exactly(conn, 2)
                if len(hdr) == 2:
                    ln = int.from_bytes(hdr, "big")
                    _read_exactly(conn, ln)
                conn.sendall(self._frame)
            except Exception:  # pragma: no cover
                pass
            finally:
                try:
                    conn.close()
                except Exception:  # pragma: no cover
                    pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass


def test_tcp_query_rejects_zero_length_response_frame():
    """Brief: A zero-length response frame raises TCPError.

    Inputs:
      - None

    Outputs:
      - Asserts tcp_query rejects the frame instead of returning b"".
    """
    server = _CannedFrameServer(b"\x00\x00")
    server.start()
    try:
        with pytest.raises(TCPError, match="invalid response frame length 0"):
            tcp_query(
                server.addr[0],
                server.addr[1],
                b"\x12\x34query",
                connect_timeout_ms=1000,
                read_timeout_ms=1000,
            )
    finally:
        server.close()


def test_tcp_query_rejects_frame_shorter_than_dns_header():
    """Brief: An 11-byte response frame raises TCPError.

    Inputs:
      - None

    Outputs:
      - Asserts frames below the 12-byte DNS header size are rejected.
    """
    server = _CannedFrameServer(b"\x00\x0b" + b"K" * 11)
    server.start()
    try:
        with pytest.raises(TCPError, match="invalid response frame length 11"):
            tcp_query(
                server.addr[0],
                server.addr[1],
                b"\x12\x34query",
                connect_timeout_ms=1000,
                read_timeout_ms=1000,
            )
    finally:
        server.close()


def test_tcp_query_accepts_minimum_valid_frame():
    """Brief: A 12-byte response frame is accepted and returned.

    Inputs:
      - None

    Outputs:
      - Asserts the 12-byte body round-trips (boundary of the new check).
    """
    body = b"K" * 12
    server = _CannedFrameServer(b"\x00\x0c" + body)
    server.start()
    try:
        resp = tcp_query(
            server.addr[0],
            server.addr[1],
            b"\x12\x34query",
            connect_timeout_ms=1000,
            read_timeout_ms=1000,
        )
        assert resp == body
    finally:
        server.close()


def test_tcp_conn_send_rejects_zero_length_response_frame():
    """Brief: The pooled _TCPConn.send path rejects zero-length frames too.

    Inputs:
      - None

    Outputs:
      - Asserts _TCPConn.send raises TCPError for a zero-length frame.
    """
    server = _CannedFrameServer(b"\x00\x00")
    server.start()
    try:
        conn = _TCPConn(server.addr[0], server.addr[1])
        conn.connect(1000)
        try:
            with pytest.raises(TCPError, match="invalid response frame length 0"):
                conn.send(b"\x12\x34query", 1000)
        finally:
            conn.close()
    finally:
        server.close()
