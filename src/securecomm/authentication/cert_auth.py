"""Certificate-based authentication
implemented a small certificate authority (CA) to sign user certificates.
to log in, a user sends their certificate, the server sends back a random challenge,
and the user signs the challenge with their private key.
server accepts the user only if the certificate is valid and signature matches the public key inside it.

Keys come from the key management module and every signature (CA signatures on
certificates and the user's signature on the challenge) is made and checked by
the suite's own public key module, securecomm.public_key.rsa_cipher (RSA with
PKCS #1 v1.5 signature framing over SHA-256).
"""


from __future__ import annotations

import json
import secrets
import time
from dataclasses import asdict, dataclass

from Crypto.PublicKey import RSA

from securecomm.config import RSA_KEY_SIZE
from securecomm.key_management.keygen import generate_rsa_keypair
from securecomm.public_key import rsa_cipher

CHALLENGE_SIZE = 32  # bytes
CHALLENGE_TTL = 60  # seconds a challenge stays valid
AUTH_CONTEXT = b"securecomm-auth-v1:" 

class AuthenticationError(Exception):
    """Raised when authentication fails."""
    pass


# keys and signatures
def generate_keypair(bits: int = RSA_KEY_SIZE) -> tuple[bytes, bytes]:
    """Return (private_key_pem, public_key_pem) for a new RSA key pair.

    Uses the suite's key generator (key_management.keygen), so certificates
    and the rest of the suite share one RSA key generation path.
    """
    return generate_rsa_keypair(bits)

def sign(private_key_pem: bytes, data: bytes) -> bytes:
    """Sign data with the public key module (RSA, SHA-256)."""
    return rsa_cipher.sign(private_key_pem, data)


def verify_signature(public_key_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Return True if signature is a valid signature of data for public_key_pem."""
    try:
        return rsa_cipher.verify(public_key_pem, data, signature)
    except (ValueError, TypeError):  # unusable key (InvalidKeyError) or wrong types
        return False

 
# certificates class
@dataclass
class Certificate:
    serial: str
    subject: str  # the username this certificate belongs to
    issuer: str
    public_key_pem: str
    not_before: int  # Unix timestamps
    not_after: int
    signature: str = ""  # hex, filled in by the CA


    """RSA cant sign a Python object like Certificate directly, it signs a sequence of bytes.
    so before the CA signs a certificate, we have to turn the certificate's fields into bytes.
    signed_bytes function turns in into bytes except the signature field so it can be signed.
    """

    def signed_bytes(self) -> bytes:
        """The exact bytes the CA signs: every field except the signature, in a fixed order."""
        fields = asdict(self)
        fields.pop("signature")
        return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


    def to_json(self) -> str:
        """Return a JSON string representation of the certificate."""
        return json.dumps(asdict(self))


    @classmethod
    def from_json(cls, text: str) -> "Certificate":
        try:
            return cls(**json.loads(text))
        except (ValueError, TypeError) as exc:
            raise AuthenticationError("malformed certificate") from exc



class CertificateAuthority:
    """Issues and revokes user certificates."""

    def __init__(self, name: str, private_key_pem: bytes | None = None):
        self.name = name
        if private_key_pem is None:
            private_key_pem, _ = generate_keypair()
        self._private_key_pem = private_key_pem
        self.public_key_pem = rsa_cipher.public_key_from_private(private_key_pem)
        self.revoked: set[str] = set()


    def issue_certificate(self, subject: str, public_key_pem: bytes, valid_days: int = 365) -> Certificate:
        """Create a certificate binding subject to public_key_pem, signed by this CA."""
        now = int(time.time())
        cert = Certificate(
            serial=secrets.token_hex(16),
            subject=subject,
            issuer=self.name,
            public_key_pem=public_key_pem.decode(),
            not_before=now,
            not_after=now + valid_days * 86400,
        )
        cert.signature = sign(self._private_key_pem, cert.signed_bytes()).hex()
        return cert

    def revoke(self, serial: str) -> None:
        self.revoked.add(serial)


    def export_private_key(self, passphrase: str) -> bytes:
        """Export the CA key encrypted with a passphrase, for saving to disk."""
        key = RSA.import_key(self._private_key_pem)
        return key.export_key(passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC")


    @classmethod
    def load(cls, name: str, encrypted_key_pem: bytes, passphrase: str) -> "CertificateAuthority":
        key = RSA.import_key(encrypted_key_pem, passphrase=passphrase)
        return cls(name, key.export_key())



def verify_certificate(cert: Certificate, ca_public_key_pem: bytes, ca_name: str,
                       revoked: set[str] = frozenset(), now: int | None = None) -> None:
    """Raise AuthenticationError unless cert was issued by this CA, is in date and is not revoked."""
    now = int(time.time()) if now is None else now
    if cert.issuer != ca_name:
        raise AuthenticationError("unknown issuer")
    try:
        signature = bytes.fromhex(cert.signature)

    except ValueError as exc:
        raise AuthenticationError("malformed signature") from exc
    
    if not verify_signature(ca_public_key_pem, cert.signed_bytes(), signature):
        raise AuthenticationError("bad CA signature")
    
    if not cert.not_before <= now <= cert.not_after:
        raise AuthenticationError("certificate expired or not yet valid")
    
    if cert.serial in revoked:
        raise AuthenticationError("certificate revoked")



def sign_challenge(private_key_pem: bytes, challenge: bytes) -> bytes:
    """Client side: prove ownership of the private key by signing the server's challenge."""
    return sign(private_key_pem, AUTH_CONTEXT + challenge)


class Authenticator:
    """Server side of the login. One instance per server.

    Flow:
        challenge = auth.start_login(cert_json)                  # server -> client
        signature = sign_challenge(user_private_key, challenge)  # on the client
        username  = auth.finish_login(challenge, signature)      # server checks
    """

    def __init__(self, ca_public_key_pem: bytes, ca_name: str, revoked: set[str] | None = None):
        self.ca_public_key_pem = ca_public_key_pem
        self.ca_name = ca_name
        self.revoked = revoked if revoked is not None else set()
        self._pending: dict[bytes, tuple[Certificate, float]] = {}

    def start_login(self, cert_json: str) -> bytes:
        """Check the certificate and return a fresh random challenge for it."""
        cert = Certificate.from_json(cert_json)
        verify_certificate(cert, self.ca_public_key_pem, self.ca_name, self.revoked)
        challenge = secrets.token_bytes(CHALLENGE_SIZE)
        self._pending[challenge] = (cert, time.monotonic() + CHALLENGE_TTL)
        return challenge

    def finish_login(self, challenge: bytes, signature: bytes) -> str:
        """Check the signed challenge and return the authenticated username."""
        entry = self._pending.pop(challenge, None)  # pop: each challenge works only once
        if entry is None:
            raise AuthenticationError("unknown or already used challenge")
        cert, expires_at = entry

        if time.monotonic() > expires_at:
            raise AuthenticationError("challenge expired")
        
        if not verify_signature(cert.public_key_pem.encode(), AUTH_CONTEXT + challenge, signature):
            raise AuthenticationError("signature does not match certificate")
        
        return cert.subject