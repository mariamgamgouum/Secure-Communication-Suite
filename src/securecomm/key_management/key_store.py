"""Generate, store and load keys under data/keys/."""

from pathlib import Path


def generate_symmetric_key(size: int = 32) -> bytes:
    raise NotImplementedError


def save_key(name: str, key: bytes, passphrase: str, directory: Path | None = None) -> Path:
    """Store a key encrypted with a passphrase-derived key."""
    raise NotImplementedError


def load_key(name: str, passphrase: str, directory: Path | None = None) -> bytes:
    raise NotImplementedError
