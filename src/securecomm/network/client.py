"""
client.py - the secure client.

SecureClient wraps the whole flow so the rest of the code (or the demo, or
the tests) just calls connect(), login(), chat(), upload(), download().

Run (after python pki.py and starting server.py):  python client.py [username]
"""
import base64
import socket
import sys
from getpass import getpass

from securecomm.network.storage import sha256_hex
from securecomm.network.handshake import Certificate, client_handshake, sign_challenge

HOST, PORT = "127.0.0.1", 5000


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
    from securecomm.network import pki
    user = sys.argv[1] if len(sys.argv) > 1 else "alice"
    private_key = pki.load_private_key(user, getpass(f"Passphrase for {user}'s key: "))
    client = SecureClient(HOST, PORT, pki.load_ca_public_key(), pki.CA_NAME, pki.SERVER_NAME)
    client.connect()
    if not client.login(pki.load_certificate(user), private_key):
        sys.exit("login failed")
    print("logged in as", user)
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
