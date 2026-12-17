"""
framing.py - sending whole messages over TCP.

TCP is a stream of bytes, not of messages. If you call sock.send() twice,
the other side might receive both pieces glued together in one recv(), or
one piece split across two recv() calls. So every message ("frame") is sent
as:

    [ 4-byte length (big-endian) ][ payload bytes ]

and the receiver first reads exactly 4 bytes, then reads exactly that many
payload bytes.

Used by: channel.py (SecureChannel) and Person 1's handshake.
Needs: nothing but the socket module.
"""
import struct

MAX_FRAME_SIZE = 10 * 1024 * 1024   # 10 MB, so a bad length can't make us allocate GBs


def send_frame(sock, payload: bytes) -> None:
    """Send one frame: 4-byte length followed by the payload."""
    header = struct.pack(">I", len(payload))      # ">I" = big-endian unsigned 32-bit int
    sock.sendall(header + payload)                # sendall loops until everything is sent


def recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes, calling recv() as many times as needed."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:                              # empty = the other side closed the connection
            raise ConnectionError("connection closed by peer")
        data += chunk
    return data


def recv_frame(sock) -> bytes:
    """Receive one frame and return its payload."""
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME_SIZE:
        raise ValueError("frame too large")
    return recv_exact(sock, length)
