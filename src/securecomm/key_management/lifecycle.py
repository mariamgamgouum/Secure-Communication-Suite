"""Key lifecycle: expiry, revocation and rotation.

These functions work on an open KeyStore and only change keys through its
public API (store_key, get_meta, update_meta), so every rule the keystore
enforces (revoked keys stay revoked, metadata is authenticated) still holds.

KeyStore.load_key returns a key whatever its status. Code that is about to
*use* a key (encrypt, wrap, sign) should call load_usable_key instead, which
refuses revoked, rotated and expired keys.

Usage::

    from securecomm.key_management import lifecycle

    lifecycle.set_expiry(ks, key_id, datetime.now(timezone.utc) + timedelta(days=30))
    key = lifecycle.load_usable_key(ks, key_id)     # raises KeyUnusableError if not usable
    new_id = lifecycle.rotate_key(ks, key_id)       # old key -> "rotated", new key active
    lifecycle.revoke_key(ks, new_id)                # permanent
"""

from datetime import datetime, timezone

from Crypto.PublicKey import RSA

from securecomm.key_management.key_store import KeyStore, KeyStoreError
from securecomm.key_management.keygen import generate_aes_key, generate_rsa_keypair


class KeyUnusableError(KeyStoreError):
    """The key exists but must not be used: it is revoked, rotated or expired."""


def is_expired(ks: KeyStore, key_id: str, now: datetime | None = None) -> bool:
    """Return True if the key has an expiry time and it has passed.

    A key with no expiry (expires is None) never expires. now defaults to the
    current UTC time and must be timezone-aware if given.
    """
    now = _check_now(now)
    expires = ks.get_meta(key_id)["expires"]
    return expires is not None and datetime.fromisoformat(expires) <= now


def set_expiry(ks: KeyStore, key_id: str, expires: datetime | None) -> dict:
    """Set or clear (None) a key's expiry time and return the updated metadata.

    A revoked key cannot be given a new expiry, so a revoked key cannot be
    made to look current again.
    """
    if ks.get_meta(key_id)["status"] == "revoked":
        raise KeyStoreError(f"key {key_id} is revoked; its expiry cannot be changed")
    return ks.update_meta(key_id, expires=expires)


def revoke_key(ks: KeyStore, key_id: str) -> dict:
    """Mark the key revoked and return the updated metadata.

    Revocation is permanent: the keystore refuses to make the key active or
    rotated again. Revoking an already revoked key does nothing.
    """
    return ks.update_meta(key_id, status="revoked")


def rotate_key(ks: KeyStore, key_id: str, *, expires: datetime | None = None) -> str:
    """Replace a key with a freshly generated one of the same kind and return the new id.

    - "aes": a new random AES key of the same length.
    - "rsa-private": a new RSA key pair with the same modulus size; the new
      private key is stored (its public key shares its id).
    - "rsa-public": refused, because only the owner of the private key can
      rotate it. Import the peer's new public key instead.

    The new key keeps the old label. Its expiry is expires if given;
    otherwise, if the old key had an expiry, the new key gets the same
    lifetime (expires - created) counted from now, so the rotation policy
    carries over. The old key is marked "rotated" with replaced_by set to
    the new id. It can still be loaded with load_usable_key(..., allow_rotated=True)
    to decrypt data that was protected with it, but not for new use.

    Revoked and already rotated keys cannot be rotated.
    """
    old = ks.get_meta(key_id)
    if old["status"] != "active":
        raise KeyUnusableError(f"key {key_id} is {old['status']} and cannot be rotated")

    if old["type"] == "aes":
        new_key = generate_aes_key(len(ks.load_key(key_id)) * 8)
    elif old["type"] == "rsa-private":
        bits = RSA.import_key(ks.load_key(key_id)).size_in_bits()
        new_key, _ = generate_rsa_keypair(bits)
    else:
        raise ValueError("a peer's public key cannot be rotated here; import their new key instead")

    if expires is None and old["expires"] is not None:
        lifetime = datetime.fromisoformat(old["expires"]) - datetime.fromisoformat(old["created"])
        expires = datetime.now(timezone.utc) + lifetime

    new_id = ks.store_key(new_key, {"label": old["label"], "expires": expires})
    ks.update_meta(key_id, status="rotated", replaced_by=new_id)
    return new_id


def current_key_id(ks: KeyStore, key_id: str) -> str:
    """Follow replaced_by links from key_id and return the id of the newest key.

    Useful when a message names an old key id: this finds the key that
    replaced it. Returns key_id itself if it was never rotated.
    """
    seen = {key_id}
    while (next_id := ks.get_meta(key_id)["replaced_by"]) is not None:
        if next_id in seen:
            raise KeyStoreError(f"rotation chain loops at key {next_id}")
        seen.add(next_id)
        key_id = next_id
    return key_id


def check_usable(
    ks: KeyStore, key_id: str, *, now: datetime | None = None, allow_rotated: bool = False
) -> dict:
    """Return the key's metadata if it may be used, else raise KeyUnusableError.

    A key is usable when its status is "active" (or "rotated", if
    allow_rotated is True) and it has not expired. Revoked keys are never
    usable. Use allow_rotated only to decrypt or verify old data, never to
    protect new data.
    """
    now = _check_now(now)
    meta = ks.get_meta(key_id)
    allowed = ("active", "rotated") if allow_rotated else ("active",)
    if meta["status"] not in allowed:
        hint = f"; use {meta['replaced_by']} instead" if meta["replaced_by"] else ""
        raise KeyUnusableError(f"key {key_id} is {meta['status']}{hint}")
    if meta["expires"] is not None and datetime.fromisoformat(meta["expires"]) <= now:
        raise KeyUnusableError(f"key {key_id} expired at {meta['expires']}")
    return meta


def load_usable_key(
    ks: KeyStore, key_id: str, *, now: datetime | None = None, allow_rotated: bool = False
) -> bytes:
    """Like KeyStore.load_key, but raise KeyUnusableError for revoked, rotated or expired keys.

    See check_usable for the rules and the meaning of allow_rotated.
    """
    check_usable(ks, key_id, now=now, allow_rotated=allow_rotated)
    return ks.load_key(key_id)


def usable_keys(ks: KeyStore, key_type: str | None = None, now: datetime | None = None) -> list[dict]:
    """Return the metadata of every active, unexpired key, oldest first.

    key_type ("aes", "rsa-private" or "rsa-public") narrows the list.
    """
    now = _check_now(now)
    result = []
    for meta in ks.list_keys():
        if key_type is not None and meta["type"] != key_type:
            continue
        if meta["status"] != "active":
            continue
        if meta["expires"] is not None and datetime.fromisoformat(meta["expires"]) <= now:
            continue
        result.append(meta)
    return result


def _check_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
    return now
