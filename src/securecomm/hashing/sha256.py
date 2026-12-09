"""SHA-256 digests and integrity verification.

Convention for this module: every function takes bytes and returns bytes.
Call ``.hex()`` on a result when it needs to be shown to a user or written to a log.
"""

import hashlib
from pathlib import Path

DIGEST_SIZE = 32
"""Length of a SHA-256 digest in bytes (256 bits)."""

CHUNK_SIZE = 64 * 1024
"""How much of a file hash_file reads at a time."""


def sha256(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of data."""
    return hashlib.sha256(data).digest()


def hash_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> bytes:
    """Return the SHA-256 digest of a file's contents.

    The file is read in fixed-size chunks, so memory use stays the same
    no matter how large the file is.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive number of bytes")

    hasher = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(chunk_size):
            hasher.update(chunk)
    return hasher.digest()
