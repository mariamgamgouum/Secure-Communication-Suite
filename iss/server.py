"""
server.py - the secure server.

For each client that connects, a new thread runs handle_client():
    1. handshake  (Person 1)  -> gives us a SecureChannel
    2. login      (challenge-response, using Person 1's functions)
    3. command loop: chat / upload / download / list / quit
If anything security-related goes wrong (bad tag, replay, failed login)
we log it and drop that client. Other clients are not affected.

Messages are dicts, for example:
    client -> {"type": "chat", "text": "hello"}
    server -> {"type": "chat_reply", "text": "server got: hello"}

Run:  python server.py
"""
import base64
import socket
import threading

from channel import SecurityError
from storage import SecureStorage, sha256_hex
# TODO: when Person 1 is done, import these from their module instead.
from person1_stubs import server_handshake, make_challenge, verify_challenge

HOST, PORT = "127.0.0.1", 5000


class SecureServer:
    def __init__(self, host, port, storage, server_cert=None, server_private_key=None):
        self.host, self.port = host, port
        self.storage = storage
        self.server_cert = server_cert
        self.server_private_key = server_private_key
        self.sock = None

    # --- step 2: login ------------------------------------------------------
    def login(self, channel) -> str:
        """Challenge-response login. Returns the username or raises SecurityError."""
        msg = channel.recv()
        if msg.get("type") != "login":
            raise SecurityError("expected login message")
        cert = msg["certificate"]

        challenge = make_challenge()                    # fresh random bytes every login
        channel.send({"type": "challenge", "challenge": challenge.hex()})

        reply = channel.recv()
        signature = bytes.fromhex(reply["signature"])
        if not verify_challenge(cert, challenge, signature):
            channel.send({"type": "login_failed"})
            raise SecurityError("login failed for " + str(cert.get("subject")))

        username = cert["subject"]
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
        except (ConnectionError, ValueError, KeyError) as e:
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
    storage = SecureStorage("server_files", password="change-me-storage-password")
    server = SecureServer(HOST, PORT, storage)
    server.start()
    print(f"Secure server listening on {HOST}:{server.port}")
    server.serve_forever()
