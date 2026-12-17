"""
server.py - the secure server.

For each client that connects, a new thread runs handle_client():
    1. handshake  (handshake.py) -> server certificate + RSA key exchange -> SecureChannel
    2. login      (Person 1's Authenticator: certificate + signed challenge)
    3. command loop: chat / upload / download / list / quit
If anything security-related goes wrong (bad tag, replay, failed login)
we log it and drop that client. Other clients are not affected.

Messages are dicts, for example:
    client -> {"type": "chat", "text": "hello"}
    server -> {"type": "chat_reply", "text": "server got: hello"}

Run:  python pki.py      (once, creates the certificates)
      python server.py
"""
import base64
import socket
import threading
from getpass import getpass

from securecomm.network.channel import SecurityError
from securecomm.network.storage import SecureStorage, sha256_hex
from securecomm.network.handshake import Authenticator, AuthenticationError, server_handshake

HOST, PORT = "127.0.0.1", 5000


class SecureServer:
    def __init__(self, host, port, storage, server_cert, server_private_key, authenticator):
        self.host, self.port = host, port
        self.storage = storage
        self.server_cert = server_cert                  # Person 1 Certificate, sent in the handshake
        self.server_private_key = server_private_key    # PEM, unwraps the session key
        self.auth = authenticator                       # Person 1 Authenticator (trusts our CA)
        self.sock = None

    # --- step 2: login ------------------------------------------------------
    def login(self, channel) -> str:
        """Challenge-response login. Returns the username or raises SecurityError.

        The username comes from the CA-signed certificate, never from the client's
        own words, and only after the client proved it holds the matching private key.
        """
        msg = channel.recv()
        if msg.get("type") != "login":
            raise SecurityError("expected login message")
        try:
            challenge = self.auth.start_login(msg["certificate"])   # checks CA signature, dates, revocation
            channel.send({"type": "challenge", "challenge": challenge.hex()})
            reply = channel.recv()
            username = self.auth.finish_login(challenge, bytes.fromhex(reply["signature"]))
        except (AuthenticationError, ValueError, TypeError, KeyError) as e:
            channel.send({"type": "login_failed"})
            raise SecurityError(f"login failed: {e}") from None

        channel.send({"type": "login_ok", "user": username})
        return username

    # --- step 3: commands ---------------------------------------------------
    def handle_command(self, user, msg) -> dict:
        """Turn one request dict into one response dict."""
        kind = msg.get("type")

        if kind == "chat":
            print(f"[{user}] {msg['text']}")
            return {"type": "chat_reply", "text": "server got: " + msg["text"]}

        if kind == "upload":
            data = base64.b64decode(msg["data"])
            digest = self.storage.save(msg["filename"], data)      # encrypted on disk
            return {"type": "ok", "sha256": digest}

        if kind == "download":
            try:
                data = self.storage.load(msg["filename"])
            except FileNotFoundError:
                return {"type": "error", "reason": "no such file"}
            except ValueError:
                return {"type": "error", "reason": "stored file was tampered with"}
            return {"type": "file", "data": base64.b64encode(data).decode(),
                    "sha256": sha256_hex(data)}

        if kind == "list":
            return {"type": "ok", "files": self.storage.list_files()}

        return {"type": "error", "reason": "unknown command"}

    # --- one thread per client ---------------------------------------------
    def handle_client(self, conn, addr):
        user = "?"
        try:
            channel = server_handshake(conn, self.server_cert, self.server_private_key)
            user = self.login(channel)
            print(f"[+] {user} logged in from {addr}")
            while True:
                msg = channel.recv()
                if msg.get("type") == "quit":
                    break
                channel.send(self.handle_command(user, msg))
        except SecurityError as e:
            print(f"[!] SECURITY: dropping {user}@{addr}: {e}")
        except (ConnectionError, ValueError, KeyError, TypeError) as e:
            print(f"[-] {user}@{addr} disconnected: {e}")
        finally:
            conn.close()

    def start(self):
        """Open the listening socket. Returns the real port (useful when port=0)."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port))
        self.sock.listen()
        self.port = self.sock.getsockname()[1]
        return self.port

    def serve_forever(self):
        while True:
            try:
                conn, addr = self.sock.accept()
            except OSError:            # socket closed by stop()
                break
            threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()

    def stop(self):
        self.sock.close()


if __name__ == "__main__":
    from securecomm.network import pki
    passphrase = getpass("Server key passphrase: ")
    storage = SecureStorage("server_files", password=getpass("Storage password: "))
    authenticator = Authenticator(pki.load_ca_public_key(), pki.CA_NAME)
    server = SecureServer(HOST, PORT, storage, pki.load_certificate(pki.SERVER_NAME),
                          pki.load_private_key(pki.SERVER_NAME, passphrase), authenticator)
    server.start()
    print(f"Secure server listening on {HOST}:{server.port}")
    server.serve_forever()
