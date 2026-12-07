"""RSA key generation, encryption and signatures."""


def generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Return (private_key_pem, public_key_pem)."""
    raise NotImplementedError


def encrypt(public_key_pem: bytes, plaintext: bytes) -> bytes:
    """Encrypt with RSA-OAEP, e.g. to wrap an AES session key."""
    raise NotImplementedError


def decrypt(private_key_pem: bytes, ciphertext: bytes) -> bytes:
    raise NotImplementedError


def sign(private_key_pem: bytes, message: bytes) -> bytes:
    raise NotImplementedError


def verify(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    raise NotImplementedError
