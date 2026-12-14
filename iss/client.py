"""
client.py - the secure client.

SecureClient wraps the whole flow so the rest of the code (or the demo, or
the tests) just calls connect(), login(), chat(), upload(), download().

Run (after starting server.py):  python client.py
"""
import base64
import socket

from storage import sha256_hex
# TODO: when Person 1 is done, import these from their module instead.
from person1_stubs import client_handshake, sign_challenge

HOST, PORT = "127.0.0.1", 5000


class SecureClient:
    def __init__(self, host, port, ca_public_key=None, server_name="server"):
        self.host, self.port = host, port
        self.ca_public_key = ca_public_key
        self.server_name = server_name
        self.channel = None

    def connect(self):
        sock = socket.create_connection((self.host, self.port))
        # Person 1's handshake checks the server certificate and sets up the key.
        self.channel = client_handshake(sock, self.ca_public_key, self.server_name)

    def login(self, certificate: dict, private_key) -> bool:
        self.channel.send({"type": "login", "certificate": certificate})
        msg = self.channel.recv()                       # {"type": "challenge", ...}
        challenge = bytes.fromhex(msg["challenge"])
        signature = sign_challenge(private_key, challenge)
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
        return reply.get("sha256") == sha256_hex(data)

    def download(self, filename: str) -> bytes:
        reply = self._request({"type": "download", "filename": filename})
        if reply["type"] != "file":
            raise RuntimeError(reply.get("reason"))
        data = base64.b64decode(reply["data"])
        if sha256_hex(data) != reply["sha256"]:
            raise RuntimeError("hash mismatch - file corrupted")
        return data

    def list_files(self) -> list:
        return self._request({"type": "list"})["files"]

    def close(self):
        self.channel.send({"type": "quit"})
        self.channel.close()


if __name__ == "__main__":
    client = SecureClient(HOST, PORT)
    client.connect()
    # With the stubs any certificate works; with Person 1's code this will be
    # a real certificate and RSA private key loaded from disk.
    print("login ok:", client.login({"subject": "alice"}, private_key=None))
    print("commands: chat <text> | upload <path> | download <name> | list | quit")
    while True:
        cmd, _, arg = input("> ").partition(" ")
        if cmd == "chat":
            print(client.chat(arg))
        elif cmd == "upload":
            with open(arg, "rb") as f:
                print("uploaded, hash verified:", client.upload(arg, f.read()))
        elif cmd == "download":
            data = client.download(arg)
            with open("downloaded_" + arg, "wb") as f:
                f.write(data)
            print(f"saved downloaded_{arg} ({len(data)} bytes, hash verified)")
        elif cmd == "list":
            print(client.list_files())
        elif cmd == "quit":
            client.close()
            break
