"""SHA-256 digests and integrity verification."""

from pathlib import Path


def hash_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of data."""
    raise NotImplementedError


def hash_file(path: Path) -> str:
    raise NotImplementedError


def verify(data: bytes, expected_hex: str) -> bool:
    """Constant-time comparison of a digest against an expected value."""
    raise NotImplementedError
