"""Password-protected keystore (keystore.json).

The master password is run through scrypt once when the keystore is opened.
Every key is then encrypted with AES-256-GCM under that master key, so no
plaintext key is ever written to disk.

Usage::

    ks = KeyStore.create(path, password)   # new keystore
    ks = KeyStore.open(path, password)     # existing one; wrong password fails here
    key_id = ks.store_key(key, {"label": "alice session", "expires": some_datetime})
    key = ks.load_key(key_id)

Metadata schema (one dict per key, returned by get_meta / list_keys)::

    {
        "id":          str,   # hex SHA-256 fingerprint, see compute_key_id()
        "type":        str,   # "aes" | "rsa-private" | "rsa-public"
        "created":     str,   # ISO 8601 UTC, e.g. "2026-12-09T10:44:44+00:00"
        "expires":     str | None,  # ISO 8601 UTC, None = never expires
        "status":      str,   # "active" | "rotated" | "revoked"
        "label":       str,   # free text, may be ""
        "replaced_by": str | None,  # id of the new key after rotation
    }

id, type and created are fixed when the key is stored. The others can be
changed with update_meta(), which the lifecycle functions (rotate / revoke /
expiry) use. Parse timestamps with datetime.fromisoformat().
"""

from datetime import datetime
from pathlib import Path

from securecomm.config import KEYS_DIR

DEFAULT_PATH = KEYS_DIR / "keystore.json"

KEY_TYPES = ("aes", "rsa-private", "rsa-public")
STATUSES = ("active", "rotated", "revoked")
MUTABLE_FIELDS = ("expires", "status", "label", "replaced_by")


class KeyStoreError(Exception):
    """Base class for keystore errors."""


class InvalidPasswordError(KeyStoreError):
    """The master password is wrong, or the keystore header was modified."""


class TamperedKeyStoreError(KeyStoreError):
    """A key entry failed its AES-GCM tag check: the file was modified."""


class KeyNotFoundError(KeyStoreError):
    """No key with that id is in the keystore."""


def compute_key_id(key: bytes) -> str:
    """Return the hex SHA-256 fingerprint used as a key's id.

    For an RSA key (PEM) the id is the fingerprint of the public key in DER
    form, so a private key and its public key have the same id and a peer can
    compute it from the public key alone. For an AES key it is the
    fingerprint of the raw key bytes.
    """
    raise NotImplementedError


class KeyStore:
    """An open keystore. Create one with KeyStore.create() or KeyStore.open()."""

    @classmethod
    def create(cls, password: str | bytes, path: str | Path = DEFAULT_PATH) -> "KeyStore":
        """Create a new, empty keystore at path. Fails if the file already exists."""
        raise NotImplementedError

    @classmethod
    def open(cls, password: str | bytes, path: str | Path = DEFAULT_PATH) -> "KeyStore":
        """Open an existing keystore. Raises InvalidPasswordError on a wrong password."""
        raise NotImplementedError

    def store_key(self, key: bytes, meta: dict | None = None) -> str:
        """Encrypt and save key, returning its id.

        meta may set "label" (str) and "expires" (datetime or None). The type
        is detected from the key, and created/status are filled in.
        """
        raise NotImplementedError

    def load_key(self, key_id: str) -> bytes:
        """Decrypt and return the key. Raises TamperedKeyStoreError if the entry was modified."""
        raise NotImplementedError

    def get_meta(self, key_id: str) -> dict:
        """Return a copy of the key's metadata, after checking it was not modified."""
        raise NotImplementedError

    def list_keys(self) -> list[dict]:
        """Return the metadata of every key, oldest first."""
        raise NotImplementedError

    def update_meta(self, key_id: str, **changes) -> dict:
        """Change mutable fields (expires, status, label, replaced_by) and save.

        expires may be a datetime or None. Returns the updated metadata.
        """
        raise NotImplementedError
