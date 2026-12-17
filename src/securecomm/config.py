"""Shared constants and paths."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
KEYS_DIR = DATA_DIR / "keys"

AES_KEY_SIZE = 32  # bytes (AES-256)
GCM_NONCE_SIZE = 12  # bytes (96 bits, recommended by NIST SP 800-38D)
GCM_TAG_SIZE = 16  # bytes
RSA_KEY_SIZE = 2048  # bits

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
