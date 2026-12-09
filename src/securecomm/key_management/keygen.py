"""Key generation and password-based key derivation."""

from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

AES_KEY_BITS = (128, 192, 256)
MIN_RSA_BITS = 2048

SCRYPT_N = 2**17
"""scrypt CPU/memory cost (about 128 MiB and 0.3 s per derivation). OWASP's recommended minimum."""

MIN_SCRYPT_N = 2**14
"""Lowest cost accepted. Only tests should go below SCRYPT_N, to stay fast."""

SCRYPT_R = 8
SCRYPT_P = 1
SALT_SIZE = 16
DERIVED_KEY_SIZE = 32


def generate_aes_key(bits: int = 256) -> bytes:
    """Return a random AES key of 128, 192 or 256 bits."""
    if bits not in AES_KEY_BITS:
        raise ValueError(f"AES key size must be one of {AES_KEY_BITS} bits, got {bits}")
    return get_random_bytes(bits // 8)


def generate_rsa_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Return (private_key_pem, public_key_pem) for a new RSA key pair.

    The private key is exported as PKCS#8 and the public key as
    SubjectPublicKeyInfo, both PEM. Sizes below 2048 bits are refused
    (NIST SP 800-57 minimum).
    """
    if bits < MIN_RSA_BITS:
        raise ValueError(f"RSA keys must be at least {MIN_RSA_BITS} bits, got {bits}")
    private_key = RSA.generate(bits)
    private_pem = private_key.export_key(format="PEM", pkcs=8)
    public_pem = private_key.public_key().export_key(format="PEM")
    return private_pem, public_pem


def derive_key(
    password: str | bytes, salt: bytes | None = None, *, n: int = SCRYPT_N
) -> tuple[bytes, bytes]:
    """Derive a 32-byte key from a password with scrypt and return (key, salt).

    A random 16-byte salt is generated when salt is None. Pass the same salt
    back in to derive the same key again. A str password is encoded as UTF-8.
    """
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        raise ValueError("password is empty")
    if salt is None:
        salt = get_random_bytes(SALT_SIZE)
    elif len(salt) < SALT_SIZE:
        raise ValueError(f"salt must be at least {SALT_SIZE} bytes, got {len(salt)}")
    if n < MIN_SCRYPT_N or n & (n - 1):
        raise ValueError(f"n must be a power of two of at least {MIN_SCRYPT_N}, got {n}")

    key = scrypt(password, salt, DERIVED_KEY_SIZE, N=n, r=SCRYPT_R, p=SCRYPT_P)
    return key, salt
