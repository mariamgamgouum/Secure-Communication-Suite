"""
person1_stubs.py - TEMPORARY placeholders for Person 1's functions.

!!! NOT SECURE. Only here so Person 2 can build and test today. !!!

When Person 1 finishes, delete this file and change the imports in
server.py and client.py to point at their real modules. As long as the
function names and arguments stay the same, nothing else has to change.

What the real versions will do:
  client_handshake  - receive the server certificate, verify it with the CA,
                      make a random AES session key, encrypt it with the
                      server's RSA public key, send it, return a SecureChannel
  server_handshake  - send the certificate, receive the wrapped key, decrypt
                      it with the server's RSA private key, return a SecureChannel
  make_challenge    - 32 random bytes
  sign_challenge    - RSA-PSS signature of the challenge with the user's private key
  verify_challenge  - check the user's certificate, then check the signature
"""
import os
from Crypto.Random import get_random_bytes

from framing import send_frame, recv_frame
from channel import SecureChannel


def client_handshake(sock, ca_public_key=None, server_name=None) -> SecureChannel:
    # STUB: sends the session key in the clear (the real one wraps it with RSA).
    session_key = get_random_bytes(32)
    send_frame(sock, session_key)
    return SecureChannel(sock, session_key, is_client=True)


def server_handshake(sock, server_cert=None, server_private_key=None) -> SecureChannel:
    # STUB: receives the session key in the clear.
    session_key = recv_frame(sock)
    return SecureChannel(sock, session_key, is_client=False)


def make_challenge() -> bytes:
    return os.urandom(32)          # this one is already the real thing


def sign_challenge(private_key, challenge: bytes) -> bytes:
    return b"stub-signature"       # STUB


def verify_challenge(cert, challenge: bytes, signature: bytes) -> bool:
    return True                    # STUB: accepts everyone
