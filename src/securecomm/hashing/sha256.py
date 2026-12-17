"""SHA-256 digests and integrity verification.

Convention for this module: every function takes bytes and returns bytes.
Call ``.hex()`` on a result when it needs to be shown to a user or written to a log.
"""

import hmac
from pathlib import Path

from Crypto.Hash import SHA256

DIGEST_SIZE = 32
"""Length of a SHA-256 digest in bytes (256 bits)."""

CHUNK_SIZE = 64 * 1024
"""How much of a file hash_file reads at a time."""


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""
    return SHA256.new(data).digest()


def hash_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> bytes:
    """Return the SHA-256 digest of a file's contents.

    The file is read in fixed-size chunks, so memory use stays the same
    no matter how large the file is.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive number of bytes")

    hasher = SHA256.new()
    with open(path, "rb") as file:
        while chunk := file.read(chunk_size):
            hasher.update(chunk)
    return hasher.digest()


def verify_integrity(data: bytes, expected_hash: bytes) -> bool:
    """Return True if data hashes to expected_hash.

    The comparison uses hmac.compare_digest, which takes the same time
    wherever the first differing byte is, so timing leaks nothing about
    how close a forged hash came.

    expected_hash must be the raw 32-byte digest. A hex string, or hex
    encoded as bytes, raises an error instead of quietly failing, so the
    mistake shows up at once. Use bytes.fromhex() to convert hex first.
    """
    if not isinstance(expected_hash, (bytes, bytearray, memoryview)):
        raise TypeError(
            "expected_hash must be bytes; use bytes.fromhex() to convert a hex string"
        )
    if len(expected_hash) != DIGEST_SIZE:
        raise ValueError(
            f"expected_hash must be {DIGEST_SIZE} bytes, got {len(expected_hash)}"
        )
    return hmac.compare_digest(sha256(data), expected_hash)


def fingerprint(key_bytes: bytes) -> bytes:
    """Return a SHA-256 key ID for key_bytes.

    Key management uses this to name and look up keys. Pass a fixed
    encoding of the key (for an RSA public key, its DER or PEM export) so
    the same key always gets the same ID.
    """
    if not key_bytes:
        raise ValueError("key_bytes is empty")
    return sha256(key_bytes)
