"""
client.py - the secure client.

SecureClient wraps the whole flow so the rest of the code (or the demo, or
the tests) just calls connect(), login(), chat(), upload(), download().

Run (after `securecomm pki init` and `securecomm server`):  securecomm client [username]
"""
import base64
import binascii
import socket

from securecomm.hashing.sha256 import verify_integrity
from securecomm.network.handshake import Certificate, client_handshake, sign_challenge


def _hash_matches(data: bytes, hex_digest) -> bool:
    """Constant-time check (hashing module) that data has the SHA-256 the server reported."""
    try:
        return verify_integrity(data, bytes.fromhex(hex_digest))
    except (TypeError, ValueError, binascii.Error):
        return False


class SecureClient:
    def __init__(self, host, port, ca_public_key: bytes, ca_name: str, server_name: str = "server"):
        self.host, self.port = host, port
        self.ca_public_key = ca_public_key      # the CA we trust to vouch for the server
        self.ca_name = ca_name
        self.server_name = server_name          # the certificate subject we expect
        self.channel = None

    def connect(self):
        sock = socket.create_connection((self.host, self.port))
        try:
            # Checks the server certificate and agrees on the session key.
            self.channel = client_handshake(sock, self.ca_public_key, self.ca_name, self.server_name)
        except Exception:
            sock.close()
            raise

    def login(self, certificate: Certificate, private_key_pem: bytes) -> bool:
        self.channel.send({"type": "login", "certificate": certificate.to_json()})
        msg = self.channel.recv()                       # {"type": "challenge", ...}
        if msg.get("type") != "challenge":
            return False                                # certificate rejected
        challenge = bytes.fromhex(msg["challenge"])
        signature = sign_challenge(private_key_pem, challenge)
        self.channel.send({"type": "challenge_response", "signature": signature.hex()})
        return self.channel.recv()["type"] == "login_ok"

    def _request(self, msg: dict) -> dict:
        self.channel.send(msg)
        return self.channel.recv()

    def chat(self, text: str) -> str:
        return self._request({"type": "chat", "text": text})["text"]

    def upload(self, filename: str, data: bytes) -> bool:
        reply = self._request({"type": "upload", "filename": filename,
                               "data": base64.b64encode(data).decode()})
        # The server tells us the hash of what it stored; it must match ours.
        return _hash_matches(data, reply.get("sha256"))

    def download(self, filename: str) -> bytes:
        reply = self._request({"type": "download", "filename": filename})
        if reply["type"] != "file":
            raise RuntimeError(reply.get("reason"))
        data = base64.b64decode(reply["data"])
        if not _hash_matches(data, reply.get("sha256")):
            raise RuntimeError("hash mismatch - file corrupted")
        return data

    def list_files(self) -> list:
        return self._request({"type": "list"})["files"]

    def close(self):
        self.channel.send({"type": "quit"})
        self.channel.close()

