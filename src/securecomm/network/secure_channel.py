"""Encrypted, authenticated message exchange over TCP.

Planned handshake: exchange RSA public keys, wrap a fresh AES session key with RSA-OAEP,
then send AES-GCM encrypted frames.
"""

import socket


class SecureChannel:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.session_key: bytes | None = None

    def handshake(self, is_server: bool) -> None:
        raise NotImplementedError

    def send(self, message: bytes) -> None:
        raise NotImplementedError

    def recv(self) -> bytes:
        raise NotImplementedError


def serve(host: str, port: int) -> None:
    raise NotImplementedError


def connect(host: str, port: int) -> SecureChannel:
    raise NotImplementedError
