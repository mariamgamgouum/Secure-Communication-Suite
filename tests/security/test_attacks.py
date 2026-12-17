"""Security tests: an attacker on the network between client and server.

The attacker can read, change, drop, replay and inject frames, and can send
anything it likes to the server, but has no private key that a trusted CA
certified. Each test plays one attack and checks the suite stops it.
"""

import json
import socket
import threading

import pytest

from securecomm.network.channel import SecureChannel, TamperError
from securecomm.network.framing import MAX_FRAME_SIZE, recv_frame, send_frame
from securecomm.network.handshake import (
    CertificateAuthority,
    HandshakeError,
    client_handshake,
    generate_keypair,
    make_key_exchange,
    server_handshake,
)
from securecomm.public_key import rsa_cipher

CA_NAME = "Test CA"


@pytest.fixture(scope="module")
def identities():
    ca = CertificateAuthority(CA_NAME)
    server_key, server_pub = generate_keypair()
    return ca, ca.issue_certificate("server", server_pub), server_key


def run_server(sock, cert, key):
    result = []
    thread = threading.Thread(target=lambda: result.append(server_handshake(sock, cert, key)))
    thread.start()
    return thread, result


def test_bad_rsa_padding_gives_no_handshake_error(identities):
    """Bleichenbacher: the server must not reveal whether the wrapped key's padding was valid."""
    ca, cert, key = identities
    c, s = socket.socketpair()
    thread, result = run_server(s, cert, key)
    hello = json.loads(recv_frame(c))
    garbage = bytes(256)  # not a valid PKCS #1 v1.5 block
    send_frame(c, json.dumps({"wrapped_key": garbage.hex(), "client_random": "00" * 32}).encode())
    thread.join()
    assert result, "server raised instead of carrying on with a random secret"

    # The server now holds a key the attacker cannot know: any message it sends fails.
    attacker = SecureChannel(c, bytes(32), is_client=True)
    attacker.send({"type": "login"})
    with pytest.raises(TamperError):
        result[0].recv()
    assert "certificate" in hello


def test_valid_and_invalid_padding_look_the_same(identities):
    """Both cases end in the same state: a channel whose first message fails the tag."""
    ca, cert, key = identities
    outcomes = []
    for wrapped in (rsa_cipher.encrypt(cert.public_key_pem, b"x" * 5), bytes(256)):  # wrong length / bad pad
        c, s = socket.socketpair()
        thread, result = run_server(s, cert, key)
        recv_frame(c)
        send_frame(c, json.dumps({"wrapped_key": wrapped.hex(), "client_random": "00" * 32}).encode())
        thread.join()
        outcomes.append(type(result[0]).__name__)
    assert outcomes == ["SecureChannel", "SecureChannel"]


def test_man_in_the_middle_with_own_certificate_is_refused(identities):
    """An attacker with a certificate from its own CA cannot pose as the server."""
    ca, _, _ = identities
    rogue_ca = CertificateAuthority(CA_NAME)  # same name, different key
    key, pub = generate_keypair()
    rogue_cert = rogue_ca.issue_certificate("server", pub)
    c, s = socket.socketpair()

    def rogue_server():
        try:
            server_handshake(s, rogue_cert, key)
        except ConnectionError:  # the client hangs up after refusing the certificate
            pass

    thread = threading.Thread(target=rogue_server)
    thread.start()
    with pytest.raises(HandshakeError):
        client_handshake(c, ca.public_key_pem, CA_NAME, "server")
    c.close()
    thread.join()


def test_session_keys_differ_per_connection(identities):
    ca, cert, key = identities
    keys = []
    for _ in range(2):
        c, s = socket.socketpair()
        thread, result = run_server(s, cert, key)
        reply, session_key = make_key_exchange(recv_frame(c), ca.public_key_pem, CA_NAME, "server")
        send_frame(c, reply)
        thread.join()
        assert result[0].key == session_key
        keys.append(session_key)
    assert keys[0] != keys[1]


def test_truncated_frame_is_rejected():
    key = bytes(range(32))
    a, b = socket.socketpair()
    receiver = SecureChannel(b, key, is_client=False)
    send_frame(a, b"\x00" * 10)
    with pytest.raises(TamperError):
        receiver.recv()


def test_oversized_frame_length_is_refused():
    a, b = socket.socketpair()
    a.sendall((MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
    with pytest.raises(ValueError):
        recv_frame(b)


def test_injected_frame_under_another_key_is_rejected():
    a, b = socket.socketpair()
    receiver = SecureChannel(b, bytes(32), is_client=False)
    forger = SecureChannel(a, bytes([1]) * 32, is_client=True)
    forger.send({"type": "upload", "filename": "evil", "data": ""})
    with pytest.raises(TamperError):
        receiver.recv()
