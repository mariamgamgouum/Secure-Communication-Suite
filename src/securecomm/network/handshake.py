"""
handshake.py - connects the ISS module to the certificate-based
authentication module (securecomm.authentication.cert_auth) and the public
key module (securecomm.public_key.rsa_cipher). Two jobs:

1. The handshake, which runs once per connection before anything is encrypted.
   It checks the server's certificate and agrees on a fresh AES session key.

       server -> client   {"certificate": <server cert JSON>, "server_random": <32 bytes hex>}

       client: verify the certificate with the CA's public key (issuer, CA
               signature, validity dates) and check that its subject is the
               server we meant to reach.
               secret  = 32 random bytes
               wrapped = RSA-encrypt(server public key from the certificate, secret)
                         (public key module, PKCS #1 v1.5 framing)

       client -> server   {"wrapped_key": <hex>, "client_random": <32 bytes hex>}

       server: secret = RSA-decrypt with the server's private key. If the
               padding is wrong the server does NOT say so: it carries on
               with a random secret instead ("implicit rejection", as TLS 1.2
               does). The keys then differ and the client's first message
               fails like any other wrong key, so the server cannot be used
               as a padding oracle (Bleichenbacher's attack).

       both:   session_key = HKDF-SHA256(secret, salt = client_random + server_random)

   Only the real server can unwrap the secret, so a fake server cannot
   decrypt anything, and the client's first encrypted message fails on its
   side. The server's fresh random value means that an attacker who replays
   an old key-exchange message still produces a brand new session key. The
   server therefore never reuses an old key, which matters because reusing
   an AES-GCM key with the same nonces would break its security.

2. Login over the encrypted channel, re-exported from the authentication module:
   Authenticator (server side) and sign_challenge (client side).

The handshake messages are plain JSON frames: they hold nothing secret (a
certificate, random values and an RSA-encrypted secret).
"""
import json
import secrets

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from securecomm.config import AES_KEY_SIZE
from securecomm.public_key import rsa_cipher
from securecomm.network.channel import SecureChannel, SecurityError
from securecomm.network.framing import send_frame, recv_frame

from securecomm.authentication import cert_auth

# The authentication module's API, re-exported so server.py and client.py import from one place.
Certificate = cert_auth.Certificate
CertificateAuthority = cert_auth.CertificateAuthority
Authenticator = cert_auth.Authenticator
AuthenticationError = cert_auth.AuthenticationError
generate_keypair = cert_auth.generate_keypair
sign_challenge = cert_auth.sign_challenge

RANDOM_SIZE = 32
SECRET_SIZE = 32
SESSION_KEY_SIZE = AES_KEY_SIZE           # AES-256, what SecureChannel expects
HKDF_INFO = b"securecomm-iss-session-v1"


class HandshakeError(SecurityError):
    """The handshake failed: untrusted certificate, wrong server or malformed message."""


def derive_session_key(secret: bytes, client_random: bytes, server_random: bytes) -> bytes:
    return HKDF(secret, SESSION_KEY_SIZE, client_random + server_random, SHA256, context=HKDF_INFO)


def _parse(frame: bytes, *fields: str) -> list:
    """Decode a handshake frame and return the requested fields; raise HandshakeError if malformed."""
    try:
        msg = json.loads(frame)
        values = [msg[f] for f in fields]
    except (ValueError, TypeError, KeyError):
        raise HandshakeError("malformed handshake message") from None
    if not all(isinstance(v, str) for v in values):
        raise HandshakeError("malformed handshake message")
    return values


def _from_hex(text: str, size: int | None = None) -> bytes:
    try:
        data = bytes.fromhex(text)
    except ValueError:
        raise HandshakeError("malformed handshake message") from None
    if size is not None and len(data) != size:
        raise HandshakeError("handshake value has the wrong length")
    return data


# --- client side -------------------------------------------------------------

def make_key_exchange(hello: bytes, ca_public_key_pem: bytes, ca_name: str,
                      server_name: str) -> tuple[bytes, bytes]:
    """Check the server's hello and build our reply. Returns (reply_frame, session_key)."""
    cert_json, server_random_hex = _parse(hello, "certificate", "server_random")
    server_random = _from_hex(server_random_hex, RANDOM_SIZE)

    try:
        cert = Certificate.from_json(cert_json)
        cert_auth.verify_certificate(cert, ca_public_key_pem, ca_name)
    except (AuthenticationError, TypeError, ValueError) as e:
        raise HandshakeError(f"server certificate rejected: {e}") from None
    if cert.subject != server_name:
        raise HandshakeError(f"certificate is for {cert.subject!r}, expected {server_name!r}")

    secret = secrets.token_bytes(SECRET_SIZE)
    client_random = secrets.token_bytes(RANDOM_SIZE)
    wrapped = rsa_cipher.encrypt(cert.public_key_pem, secret)

    reply = json.dumps({"wrapped_key": wrapped.hex(), "client_random": client_random.hex()}).encode()
    return reply, derive_session_key(secret, client_random, server_random)


def client_handshake(sock, ca_public_key_pem: bytes, ca_name: str, server_name: str) -> SecureChannel:
    reply, session_key = make_key_exchange(recv_frame(sock), ca_public_key_pem, ca_name, server_name)
    send_frame(sock, reply)
    return SecureChannel(sock, session_key, is_client=True)


# --- server side -------------------------------------------------------------

def server_handshake(sock, server_cert: Certificate, server_private_key_pem: bytes) -> SecureChannel:
    server_random = secrets.token_bytes(RANDOM_SIZE)
    send_frame(sock, json.dumps({"certificate": server_cert.to_json(),
                                 "server_random": server_random.hex()}).encode())

    wrapped_hex, client_random_hex = _parse(recv_frame(sock), "wrapped_key", "client_random")
    wrapped = _from_hex(wrapped_hex)
    client_random = _from_hex(client_random_hex, RANDOM_SIZE)

    try:
        secret = rsa_cipher.decrypt(server_private_key_pem, wrapped)
    except rsa_cipher.DecryptionError:
        secret = b""
    if len(secret) != SECRET_SIZE:
        # Implicit rejection: never reveal that unwrapping failed (no padding oracle).
        # The session keys will not match and the first message fails its GCM tag.
        secret = secrets.token_bytes(SECRET_SIZE)

    return SecureChannel(sock, derive_session_key(secret, client_random, server_random), is_client=False)
