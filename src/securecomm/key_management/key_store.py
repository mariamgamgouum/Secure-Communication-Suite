"""Password-protected keystore (keystore.json).

The master password is run through scrypt once when the keystore is opened.
Every key is then encrypted with AES-256-GCM under that master key, so no
plaintext key is ever written to disk.

Usage::

    ks = KeyStore.create(password, path)   # new keystore
    ks = KeyStore.open(password, path)     # existing one; wrong password fails here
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
expiry) use. Parse timestamps with datetime.fromisoformat(). A revoked key
cannot be made active again.

File layout::

    {
        "version": 1,
        "kdf":   {"name": "scrypt", "salt": b64, "n": int},
        "check": {"nonce": b64, "ciphertext": b64, "tag": b64},
        "keys":  {"<id>": {"meta": {...}, "nonce": b64, "ciphertext": b64, "tag": b64}}
    }

Each entry's metadata is the GCM associated data for its key, so editing the
metadata in the file (for example un-revoking a key or moving an entry to
another id) makes the tag check fail.
"""

import base64
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from securecomm.config import KEYS_DIR
from securecomm.hashing.sha256 import fingerprint
from securecomm.key_management.keygen import SCRYPT_N, derive_key

DEFAULT_PATH = KEYS_DIR / "keystore.json"

FORMAT_VERSION = 1
NONCE_SIZE = 12
"""GCM nonce length in bytes; 96 bits is the length NIST SP 800-38D recommends."""

KEY_TYPES = ("aes", "rsa-private", "rsa-public")
STATUSES = ("active", "rotated", "revoked")
MUTABLE_FIELDS = ("expires", "status", "label", "replaced_by")
AES_KEY_SIZES = (16, 24, 32)

_CHECK_PLAINTEXT = b"securecomm keystore"
_CHECK_AAD = b"securecomm-keystore:check"
_ENTRY_AAD_PREFIX = b"securecomm-keystore:entry:"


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
    _, id_material = _classify(key)
    return fingerprint(id_material).hex()


class KeyStore:
    """An open keystore. Create one with KeyStore.create() or KeyStore.open()."""

    def __init__(self, path: Path, master_key: bytes, data: dict) -> None:
        self._path = path
        self._master_key = master_key
        self._data = data

    @property
    def path(self) -> Path:
        return self._path

    @classmethod
    def create(
        cls, password: str | bytes, path: str | Path = DEFAULT_PATH, *, scrypt_n: int = SCRYPT_N
    ) -> "KeyStore":
        """Create a new, empty keystore at path. Fails if the file already exists.

        scrypt_n only needs changing in tests, where a lower cost keeps them fast.
        """
        path = Path(path)
        if path.exists():
            raise FileExistsError(f"keystore already exists: {path}")

        master_key, salt = derive_key(password, n=scrypt_n)
        data = {
            "version": FORMAT_VERSION,
            "kdf": {"name": "scrypt", "salt": _b64encode(salt), "n": scrypt_n},
            "check": _seal(master_key, _CHECK_PLAINTEXT, _CHECK_AAD),
            "keys": {},
        }
        store = cls(path, master_key, data)
        store._save()
        return store

    @classmethod
    def open(cls, password: str | bytes, path: str | Path = DEFAULT_PATH) -> "KeyStore":
        """Open an existing keystore. Raises InvalidPasswordError on a wrong password."""
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            version = data["version"]
            kdf = data["kdf"]
            salt = _b64decode(kdf["salt"])
            n = kdf["n"]
            if kdf["name"] != "scrypt" or not isinstance(n, int):
                raise ValueError("unsupported key derivation settings")
            if not isinstance(data["keys"], dict):
                raise ValueError("keys must be an object")
        except (KeyError, TypeError, ValueError) as error:
            raise TamperedKeyStoreError(f"keystore file is malformed: {error}") from None
        if version != FORMAT_VERSION:
            raise KeyStoreError(f"unsupported keystore version {version}")

        master_key, _ = derive_key(password, salt, n=n)
        try:
            _unseal(master_key, data["check"], _CHECK_AAD)
        except ValueError:
            raise InvalidPasswordError("wrong password, or the keystore header was modified") from None
        return cls(path, master_key, data)

    def store_key(self, key: bytes, meta: dict | None = None) -> str:
        """Encrypt and save key, returning its id.

        meta may set "label" (str) and "expires" (timezone-aware datetime or
        None). The type is detected from the key, and created/status are
        filled in. Storing a key whose id is already present raises
        KeyStoreError.
        """
        meta = dict(meta or {})
        unknown = set(meta) - {"label", "expires"}
        if unknown:
            raise ValueError(f"store_key meta only accepts label and expires, got {sorted(unknown)}")

        key_type, id_material = _classify(key)
        key_id = fingerprint(id_material).hex()
        if key_id in self._data["keys"]:
            raise KeyStoreError(f"key {key_id} is already stored")

        record = {
            "id": key_id,
            "type": key_type,
            "created": _now(),
            "expires": _to_timestamp(meta.get("expires")),
            "status": "active",
            "label": _check_label(meta.get("label", "")),
            "replaced_by": None,
        }
        self._data["keys"][key_id] = self._seal_entry(bytes(key), record)
        self._save()
        return key_id

    def load_key(self, key_id: str) -> bytes:
        """Decrypt and return the key. Raises TamperedKeyStoreError if the entry was modified.

        This does not check status or expiry; the lifecycle code decides
        whether a revoked or expired key may be used.
        """
        key, _ = self._open_entry(key_id)
        return key

    def get_meta(self, key_id: str) -> dict:
        """Return a copy of the key's metadata, after checking it was not modified."""
        _, meta = self._open_entry(key_id)
        return meta

    def list_keys(self) -> list[dict]:
        """Return the metadata of every key, oldest first."""
        metas = [self.get_meta(key_id) for key_id in self._data["keys"]]
        return sorted(metas, key=lambda meta: (meta["created"], meta["id"]))

    def update_meta(self, key_id: str, **changes) -> dict:
        """Change mutable fields (expires, status, label, replaced_by) and save.

        expires may be a timezone-aware datetime or None. replaced_by must be
        the id of a key in this keystore, or None. Returns the updated metadata.
        """
        unknown = set(changes) - set(MUTABLE_FIELDS)
        if unknown:
            raise ValueError(f"only {MUTABLE_FIELDS} can be changed, got {sorted(unknown)}")

        key, meta = self._open_entry(key_id)
        if "status" in changes:
            if changes["status"] not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}, got {changes['status']!r}")
            if meta["status"] == "revoked" and changes["status"] != "revoked":
                raise KeyStoreError(f"key {key_id} is revoked and cannot be reactivated")
        if "expires" in changes:
            changes["expires"] = _to_timestamp(changes["expires"])
        if "label" in changes:
            _check_label(changes["label"])
        if changes.get("replaced_by") is not None and changes["replaced_by"] not in self._data["keys"]:
            raise KeyNotFoundError(changes["replaced_by"])

        meta.update(changes)
        self._data["keys"][key_id] = self._seal_entry(key, meta)
        self._save()
        return dict(meta)

    def _seal_entry(self, key: bytes, meta: dict) -> dict:
        return {"meta": meta, **_seal(self._master_key, key, _entry_aad(meta))}

    def _open_entry(self, key_id: str) -> tuple[bytes, dict]:
        entry = self._data["keys"].get(key_id)
        if entry is None:
            raise KeyNotFoundError(key_id)
        try:
            meta = entry["meta"]
            if meta["id"] != key_id:
                raise ValueError("entry id does not match its position")
            key = _unseal(self._master_key, entry, _entry_aad(meta))
        except (KeyError, TypeError, ValueError):
            raise TamperedKeyStoreError(f"key entry {key_id} was modified") from None
        return key, dict(meta)

    def _save(self) -> None:
        """Write the keystore atomically: a crash mid-write leaves the old file intact."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=self._path.parent, prefix=".keystore-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                json.dump(self._data, file, indent=2, sort_keys=True)
            os.replace(tmp_name, self._path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise


def _classify(key: bytes) -> tuple[str, bytes]:
    """Return (key type, bytes to fingerprint for the id)."""
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    if key.lstrip().startswith(b"-----BEGIN"):
        try:
            rsa_key = RSA.import_key(key)
        except (ValueError, IndexError, TypeError):
            raise ValueError("key looks like PEM but is not a valid RSA key") from None
        key_type = "rsa-private" if rsa_key.has_private() else "rsa-public"
        return key_type, rsa_key.public_key().export_key(format="DER")
    if len(key) in AES_KEY_SIZES:
        return "aes", key
    raise ValueError(f"key must be an RSA PEM or a {AES_KEY_SIZES}-byte AES key, got {len(key)} bytes")


def _seal(master_key: bytes, plaintext: bytes, aad: bytes) -> dict:
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
        "tag": _b64encode(tag),
    }


def _unseal(master_key: bytes, sealed: dict, aad: bytes) -> bytes:
    """Decrypt a sealed blob. Raises ValueError if it is malformed or the tag check fails."""
    try:
        nonce = _b64decode(sealed["nonce"])
        ciphertext = _b64decode(sealed["ciphertext"])
        tag = _b64decode(sealed["tag"])
    except (KeyError, TypeError) as error:
        raise ValueError("sealed blob is malformed") from error
    cipher = AES.new(master_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _entry_aad(meta: dict) -> bytes:
    canonical = json.dumps(meta, sort_keys=True, separators=(",", ":"))
    return _ENTRY_AAD_PREFIX + canonical.encode("utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _to_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("expires must be a timezone-aware datetime or None")
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


def _check_label(label: str) -> str:
    if not isinstance(label, str):
        raise TypeError("label must be a str")
    return label


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: str) -> bytes:
    return base64.b64decode(text, validate=True)
