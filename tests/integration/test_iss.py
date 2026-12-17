"""
test_iss.py - tests for the ISS module and its integration with Person 1's
certificate-based authentication, including the attack cases.

Run:  python -m unittest test_iss -v
"""
import os
import shutil
import socket
import tempfile
import threading
import unittest

from Crypto.Random import get_random_bytes

from securecomm.network.framing import send_frame, recv_frame
from securecomm.network.channel import SecureChannel, TamperError, ReplayError
from securecomm.network.storage import SecureStorage
from securecomm.network.server import SecureServer
from securecomm.network.client import SecureClient
from securecomm.network.handshake import (Authenticator, CertificateAuthority, HandshakeError, client_handshake,
                       generate_keypair, make_key_exchange, server_handshake)


def make_pair():
    """A connected client channel and server channel sharing one key (no network needed)."""
    a, b = socket.socketpair()
    key = get_random_bytes(32)
    return SecureChannel(a, key, is_client=True), SecureChannel(b, key, is_client=False)


def capture_and_inject():
    """
    Simulates an attacker sitting between client and server.
    Returns (client_channel, server_channel, attacker_in, attacker_out):
    whatever the client sends arrives at attacker_in; whatever the attacker
    writes to attacker_out reaches the server.
    """
    key = get_random_bytes(32)
    c_sock, attacker_in = socket.socketpair()
    attacker_out, s_sock = socket.socketpair()
    return (SecureChannel(c_sock, key, True), SecureChannel(s_sock, key, False),
            attacker_in, attacker_out)


class TestChannel(unittest.TestCase):
    def test_round_trip(self):
        client, server = make_pair()
        client.send({"type": "chat", "text": "hi"})
        self.assertEqual(server.recv(), {"type": "chat", "text": "hi"})
        server.send({"type": "chat_reply", "text": "hello"})
        self.assertEqual(client.recv()["text"], "hello")

    def test_ciphertext_hides_plaintext(self):
        client, _, attacker_in, _ = capture_and_inject()
        client.send({"type": "chat", "text": "secret password 1234"})
        raw = recv_frame(attacker_in)
        self.assertNotIn(b"secret", raw)

    def test_tampering_is_detected(self):
        client, server, attacker_in, attacker_out = capture_and_inject()
        client.send({"type": "chat", "text": "pay 100 EGP"})
        raw = bytearray(recv_frame(attacker_in))
        raw[12] ^= 0x01                                  # flip one bit of the ciphertext
        send_frame(attacker_out, bytes(raw))
        with self.assertRaises(TamperError):
            server.recv()

    def test_replay_is_detected(self):
        client, server, attacker_in, attacker_out = capture_and_inject()
        client.send({"type": "chat", "text": "pay 100 EGP"})
        raw = recv_frame(attacker_in)
        send_frame(attacker_out, raw)                    # deliver it once (fine)
        send_frame(attacker_out, raw)                    # ...and again (replay)
        self.assertEqual(server.recv()["text"], "pay 100 EGP")
        with self.assertRaises(ReplayError):
            server.recv()

    def test_changing_sequence_number_is_detected(self):
        client, server, attacker_in, attacker_out = capture_and_inject()
        client.send({"type": "chat", "text": "first"})
        recv_frame(attacker_in)                          # attacker drops message #0
        client.send({"type": "chat", "text": "second"})
        raw = bytearray(recv_frame(attacker_in))
        raw[7] = 0                                       # relabel #1 as #0
        send_frame(attacker_out, bytes(raw))
        with self.assertRaises(TamperError):             # seq is authenticated (AAD)
            server.recv()

    def test_reflection_is_detected(self):
        # Attacker sends the server's own message back to it.
        key = get_random_bytes(32)
        s1, s2 = socket.socketpair()
        server = SecureChannel(s1, key, is_client=False)
        server.send({"type": "chat_reply", "text": "ok"})
        raw = recv_frame(s2)
        send_frame(s2, raw)
        with self.assertRaises(TamperError):
            server.recv()


class TestStorage(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = SecureStorage(self.dir, "storage-password")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_save_and_load(self):
        self.store.save("notes.txt", b"hello")
        self.assertEqual(self.store.load("notes.txt"), b"hello")

    def test_file_is_encrypted_on_disk(self):
        self.store.save("notes.txt", b"top secret")
        with open(os.path.join(self.dir, "notes.txt.enc"), "rb") as f:
            self.assertNotIn(b"top secret", f.read())

    def test_tampered_file_is_rejected(self):
        self.store.save("notes.txt", b"hello")
        path = os.path.join(self.dir, "notes.txt.enc")
        with open(path, "rb") as f:
            data = bytearray(f.read())
        data[-1] ^= 0x01                                 # flip one bit on disk
        with open(path, "wb") as f:
            f.write(bytes(data))
        with self.assertRaises(ValueError):
            self.store.load("notes.txt")

    def test_wrong_storage_password_fails(self):
        self.store.save("notes.txt", b"hello")
        other = SecureStorage(self.dir, "wrong-password")
        with self.assertRaises(ValueError):
            other.load("notes.txt")

    def test_path_traversal_blocked(self):
        self.store.save("../../evil.txt", b"x")          # stored as evil.txt inside the folder
        self.assertEqual(self.store.list_files(), ["evil.txt"])


CA_NAME = "SecureComm CA"


def setUpModule():
    """One real CA (Person 1's code) plus a rogue CA with the same name. RSA keys are slow, so make them once."""
    global CA, ROGUE_CA, SERVER_KEY, SERVER_CERT, ALICE_KEY, ALICE_CERT
    global MALLORY_KEY, MALLORY_CERT, ROGUE_SERVER_CERT, OTHER_NAME_CERT
    CA, ROGUE_CA = CertificateAuthority(CA_NAME), CertificateAuthority(CA_NAME)
    SERVER_KEY, server_pub = generate_keypair()
    ALICE_KEY, alice_pub = generate_keypair()
    MALLORY_KEY, mallory_pub = generate_keypair()
    SERVER_CERT = CA.issue_certificate("server", server_pub)
    ALICE_CERT = CA.issue_certificate("alice", alice_pub)
    MALLORY_CERT = ROGUE_CA.issue_certificate("alice", mallory_pub)        # forged "alice"
    ROGUE_SERVER_CERT = ROGUE_CA.issue_certificate("server", server_pub)   # forged "server"
    OTHER_NAME_CERT = CA.issue_certificate("not-the-server", server_pub)   # real, wrong name


class TestEndToEnd(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.auth = Authenticator(CA.public_key_pem, CA_NAME)

    def tearDown(self):
        shutil.rmtree(self.folder)

    def start_server(self, cert=None):
        server = SecureServer("127.0.0.1", 0, SecureStorage(self.folder, "pw"),
                              cert or SERVER_CERT, SERVER_KEY, self.auth)
        port = server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.stop)
        return SecureClient("127.0.0.1", port, CA.public_key_pem, CA_NAME, "server")

    def test_full_session(self):
        client = self.start_server()
        client.connect()
        self.assertTrue(client.login(ALICE_CERT, ALICE_KEY))
        self.assertEqual(client.chat("hello"), "server got: hello")
        self.assertTrue(client.upload("report.txt", b"file contents"))
        self.assertEqual(client.list_files(), ["report.txt"])
        self.assertEqual(client.download("report.txt"), b"file contents")
        client.close()

    def test_certificate_from_another_ca_is_rejected(self):
        client = self.start_server()
        client.connect()
        self.assertFalse(client.login(MALLORY_CERT, MALLORY_KEY))

    def test_stolen_certificate_without_private_key_is_rejected(self):
        client = self.start_server()
        client.connect()
        self.assertFalse(client.login(ALICE_CERT, MALLORY_KEY))     # alice's cert, wrong key

    def test_revoked_certificate_is_rejected(self):
        self.auth.revoked.add(ALICE_CERT.serial)
        client = self.start_server()
        client.connect()
        self.assertFalse(client.login(ALICE_CERT, ALICE_KEY))

    def test_client_rejects_server_cert_from_another_ca(self):
        client = self.start_server(cert=ROGUE_SERVER_CERT)
        with self.assertRaises(HandshakeError):
            client.connect()

    def test_client_rejects_certificate_for_another_name(self):
        client = self.start_server(cert=OTHER_NAME_CERT)
        with self.assertRaises(HandshakeError):
            client.connect()


class TestHandshake(unittest.TestCase):
    def run_server(self, sock):
        """Run server_handshake in a thread; returns a list that will hold the server's channel."""
        result = []
        t = threading.Thread(target=lambda: result.append(server_handshake(sock, SERVER_CERT, SERVER_KEY)))
        t.start()
        return t, result

    def test_both_sides_agree_on_key(self):
        c, s = socket.socketpair()
        t, result = self.run_server(s)
        client = client_handshake(c, CA.public_key_pem, CA_NAME, "server")
        t.join()
        client.send({"type": "chat", "text": "hi"})
        self.assertEqual(result[0].recv()["text"], "hi")

    def test_key_exchange_is_encrypted(self):
        c, s = socket.socketpair()
        t, result = self.run_server(s)
        hello = recv_frame(c)
        reply, session_key = make_key_exchange(hello, CA.public_key_pem, CA_NAME, "server")
        send_frame(c, reply)
        t.join()
        self.assertNotIn(session_key.hex().encode(), reply)
        self.assertEqual(result[0].key, session_key)

    def test_replayed_key_exchange_gives_a_new_key(self):
        # An attacker records a client's key-exchange message and replays it later.
        c1, s1 = socket.socketpair()
        t, first = self.run_server(s1)
        reply, _ = make_key_exchange(recv_frame(c1), CA.public_key_pem, CA_NAME, "server")
        send_frame(c1, reply)
        t.join()

        c2, s2 = socket.socketpair()
        t, second = self.run_server(s2)
        recv_frame(c2)                                   # new server_random
        send_frame(c2, reply)                            # the old message
        t.join()
        self.assertNotEqual(first[0].key, second[0].key)


if __name__ == "__main__":
    unittest.main()
