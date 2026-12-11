"""Key distribution: sharing public keys and session keys between users.

This module decides *which* keys are used and *how* they move between users.
The RSA operations themselves (RSA-OAEP encrypt/decrypt, RSA-PSS sign/verify)
come from the public key module, securecomm.public_key.rsa_cipher; nothing
here implements RSA.

Two jobs:

1. Session keys. A fresh AES key is wrapped (encrypted) with the recipient's
   RSA public key, so only the holder of the matching private key can
   unwrap it::

       session_key, wrapped = wrap_session_key(ks, bob_key_id)
       # send wrapped to Bob; on Bob's side:
       session_key = unwrap_session_key(bob_ks, bob_private_id, wrapped)

2. Public keys. A public key is shared as a signed "key bundle", so the
   receiver can check it was not swapped in transit (a man-in-the-middle
   attack)::

       bundle = create_key_bundle(alice_ks, alice_private_id, owner="alice")
       # on Bob's side, compare the fingerprint with Alice over another channel:
       key_id = import_key_bundle(bob_ks, bundle, expected_fingerprint=fp_from_alice)

   A bundle can be self-signed (proves the sender holds the private key) or
   signed by a trusted key such as the server's (a small certificate
   authority). A self-signed bundle does not prove *who* sent it, so its
   fingerprint must be checked out of band: format_fingerprint() prints it in
   a form people can read aloud.

Every key is checked with the lifecycle rules before use: revoked, rotated
and expired keys are refused for wrapping and signing.

Bundle format (UTF-8 JSON)::

    {
        "version":    1,
        "owner":      str,   # free text, e.g. a username
        "key_id":     str,   # hex SHA-256 fingerprint of the public key (DER)
        "public_key": str,   # PEM
        "created":    str,   # ISO 8601 UTC
        "expires":    str | None,
        "signer_id":  str,   # key_id of the signing key; equals key_id if self-signed
        "signature":  str    # base64 RSA-PSS signature over the other fields
    }

The signature covers the canonical JSON (sorted keys, no spaces) of every
field except "signature", prefixed with a fixed context string so a bundle
signature can never be confused with a signature on something else.
"""

import base64
import binascii
import hmac
import json
from datetime import datetime, timezone

from Crypto.PublicKey import RSA

from securecomm.key_management.key_store import KeyStore, KeyStoreError, compute_key_id
from securecomm.key_management.keygen import generate_aes_key
from securecomm.key_management.lifecycle import check_usable, load_usable_key
from securecomm.public_key import rsa_cipher

BUNDLE_VERSION = 1
AES_KEY_SIZES = (16, 24, 32)
_SIGNATURE_CONTEXT = b"securecomm-key-bundle:v1:"
_BUNDLE_FIELDS = ("version", "owner", "key_id", "public_key", "created", "expires", "signer_id")


class KeyDistributionError(KeyStoreError):
    """A session key or key bundle could not be wrapped, unwrapped or verified."""


class InvalidBundleError(KeyDistributionError):
    """A key bundle is malformed, its signature is wrong, or its fingerprint does not match."""


# --- public keys --------------------------------------------------------------


def export_public_key(ks: KeyStore, key_id: str) -> bytes:
    """Return the public key PEM for an RSA key in the keystore.

    Works for your own key pair (stored as "rsa-private"; only the public half
    is returned) and for a peer's stored public key. Revoked, rotated and
    expired keys are refused, so they are never handed out again.
    """
    meta = check_usable(ks, key_id)
    if meta["type"] not in ("rsa-private", "rsa-public"):
        raise KeyDistributionError(f"key {key_id} is {meta['type']}, not an RSA key")
    return RSA.import_key(ks.load_key(key_id)).public_key().export_key(format="PEM")


def format_fingerprint(key_id: str) -> str:
    """Format a hex key id for people to compare, e.g. "9FC8 CD84 1A2B ...".

    Uses the first 128 bits (32 hex digits) in groups of four, the usual way
    fingerprints are compared by phone or in person.
    """
    digits = _normalise_fingerprint(key_id).upper()
    return " ".join(digits[i : i + 4] for i in range(0, 32, 4))


# --- session keys -------------------------------------------------------------


def wrap_session_key(
    ks: KeyStore, recipient_key_id: str, session_key: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encrypt an AES session key for a recipient and return (session_key, wrapped).

    recipient_key_id names the recipient's RSA public key in the keystore
    (normally imported with import_key_bundle). The key must be usable:
    a revoked, rotated or expired key raises KeyUnusableError. A new 256-bit
    session key is generated unless one is passed in.
    """
    public_pem = export_public_key(ks, recipient_key_id)
    if session_key is None:
        session_key = generate_aes_key()
    elif len(session_key) not in AES_KEY_SIZES:
        raise ValueError(f"session key must be {AES_KEY_SIZES} bytes, got {len(session_key)}")
    wrapped = rsa_cipher.encrypt(public_pem, session_key)
    return session_key, wrapped


def unwrap_session_key(
    ks: KeyStore,
    private_key_id: str,
    wrapped: bytes,
    *,
    store: bool = False,
    label: str = "",
    expires: datetime | None = None,
) -> bytes:
    """Decrypt a wrapped session key with your RSA private key and return it.

    A rotated private key is still accepted, so session keys sent to you
    before a rotation can be opened; a revoked or expired one is not. If store
    is True the session key is also saved in the keystore (with label and
    expires), or left as is if it is already there.

    Raises KeyDistributionError if the result is not a valid AES key.
    Decryption failures from the public key module are passed on unchanged.
    """
    meta = check_usable(ks, private_key_id, allow_rotated=True)
    if meta["type"] != "rsa-private":
        raise KeyDistributionError(f"key {private_key_id} is {meta['type']}, not an RSA private key")
    private_pem = ks.load_key(private_key_id)
    session_key = rsa_cipher.decrypt(private_pem, wrapped)
    if len(session_key) not in AES_KEY_SIZES:
        raise KeyDistributionError("unwrapped data is not an AES key")
    if store:
        if compute_key_id(session_key) not in {m["id"] for m in ks.list_keys()}:
            ks.store_key(session_key, {"label": label, "expires": expires})
    return session_key


# --- key bundles --------------------------------------------------------------


def create_key_bundle(
    ks: KeyStore,
    signing_key_id: str,
    key_id: str | None = None,
    *,
    owner: str = "",
) -> bytes:
    """Return a signed key bundle (JSON bytes) for sharing a public key.

    signing_key_id is an RSA private key in the keystore that signs the
    bundle. key_id is the key being shared; if None, the signing key's own
    public key is shared (self-signed). A server can pass a user's public key
    id here to vouch for it with the server's key. Both keys must be usable.
    """
    signer_meta = check_usable(ks, signing_key_id)
    if signer_meta["type"] != "rsa-private":
        raise KeyDistributionError(f"signing key {signing_key_id} is not an RSA private key")
    if key_id is None:
        key_id = signing_key_id

    public_pem = export_public_key(ks, key_id)
    fields = {
        "version": BUNDLE_VERSION,
        "owner": owner,
        "key_id": key_id,
        "public_key": public_pem.decode("ascii"),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "expires": ks.get_meta(key_id)["expires"],
        "signer_id": signing_key_id,
    }
    signing_pem = load_usable_key(ks, signing_key_id)
    signature = rsa_cipher.sign(signing_pem, _signed_bytes(fields))
    fields["signature"] = base64.b64encode(signature).decode("ascii")
    return json.dumps(fields, sort_keys=True, indent=2).encode("utf-8")


def verify_key_bundle(
    bundle: bytes,
    *,
    signer_public_key: bytes | None = None,
    expected_fingerprint: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Check a key bundle and return its fields as a dict.

    - The key id must be the SHA-256 fingerprint of the public key in it.
    - Self-signed bundles are checked against their own public key.
      Bundles signed by someone else need signer_public_key (PEM), whose
      fingerprint must match the bundle's signer_id.
    - expected_fingerprint, if given (hex, with or without spaces, any case),
      must match the key id. Pass it for self-signed bundles: it is what ties
      the key to a person.
    - An expired bundle is refused.

    Raises InvalidBundleError on any failure.
    """
    fields = _parse_bundle(bundle)
    public_pem = fields["public_key"].encode("ascii")

    try:
        actual_id = compute_key_id(public_pem)
    except ValueError:
        raise InvalidBundleError("bundle does not contain a valid RSA public key") from None
    if RSA.import_key(public_pem).has_private():
        raise InvalidBundleError("bundle contains a private key; refusing it")
    if not hmac.compare_digest(actual_id, fields["key_id"]):
        raise InvalidBundleError("key_id does not match the public key in the bundle")

    if fields["signer_id"] == fields["key_id"]:
        signer_pem = public_pem
    elif signer_public_key is None:
        raise InvalidBundleError("bundle is signed by another key; pass signer_public_key")
    else:
        signer_pem = signer_public_key
        try:
            signer_id = compute_key_id(signer_pem)
        except ValueError:
            raise InvalidBundleError("signer_public_key is not a valid RSA key") from None
        if not hmac.compare_digest(signer_id, fields["signer_id"]):
            raise InvalidBundleError("bundle was not signed by the given signer key")

    try:
        signature = base64.b64decode(fields["signature"], validate=True)
    except (binascii.Error, ValueError):
        raise InvalidBundleError("signature is not valid base64") from None
    signed = {name: fields[name] for name in _BUNDLE_FIELDS}
    if not rsa_cipher.verify(signer_pem, _signed_bytes(signed), signature):
        raise InvalidBundleError("bundle signature is invalid")

    if expected_fingerprint is not None:
        expected = _normalise_fingerprint(expected_fingerprint)
        if not hmac.compare_digest(fields["key_id"][: len(expected)], expected):
            raise InvalidBundleError("fingerprint does not match the expected one")

    if fields["expires"] is not None:
        now = now or datetime.now(timezone.utc)
        if datetime.fromisoformat(fields["expires"]) <= now:
            raise InvalidBundleError(f"bundle key expired at {fields['expires']}")
    return fields


def import_key_bundle(
    ks: KeyStore,
    bundle: bytes,
    *,
    signer_public_key: bytes | None = None,
    expected_fingerprint: str | None = None,
    label: str | None = None,
) -> str:
    """Verify a key bundle and store its public key; return the key id.

    See verify_key_bundle for the checks. The key is labelled with label, or
    the bundle's owner if label is None, and keeps the bundle's expiry. If
    the key is already in the keystore its id is returned, unless it was
    revoked there, which raises KeyStoreError: a key revoked locally is not
    trusted again just because someone sends it.
    """
    fields = verify_key_bundle(
        bundle, signer_public_key=signer_public_key, expected_fingerprint=expected_fingerprint
    )
    key_id = fields["key_id"]
    existing = {meta["id"]: meta for meta in ks.list_keys()}
    if key_id in existing:
        if existing[key_id]["status"] == "revoked":
            raise KeyStoreError(f"key {key_id} was revoked here and will not be re-imported")
        return key_id

    expires = datetime.fromisoformat(fields["expires"]) if fields["expires"] else None
    return ks.store_key(
        fields["public_key"].encode("ascii"),
        {"label": fields["owner"] if label is None else label, "expires": expires},
    )


def _parse_bundle(bundle: bytes) -> dict:
    try:
        fields = json.loads(bundle)
    except (UnicodeDecodeError, ValueError):
        raise InvalidBundleError("bundle is not valid JSON") from None
    if not isinstance(fields, dict):
        raise InvalidBundleError("bundle must be a JSON object")
    expected = set(_BUNDLE_FIELDS) | {"signature"}
    if set(fields) != expected:
        raise InvalidBundleError(f"bundle fields must be exactly {sorted(expected)}")
    if fields["version"] != BUNDLE_VERSION:
        raise InvalidBundleError(f"unsupported bundle version {fields['version']!r}")
    for name in ("owner", "key_id", "public_key", "created", "signer_id", "signature"):
        if not isinstance(fields[name], str):
            raise InvalidBundleError(f"bundle field {name} must be a string")
    if fields["expires"] is not None and not isinstance(fields["expires"], str):
        raise InvalidBundleError("bundle field expires must be a string or null")
    try:
        datetime.fromisoformat(fields["created"])
        if fields["expires"] is not None:
            datetime.fromisoformat(fields["expires"])
    except ValueError:
        raise InvalidBundleError("bundle timestamps must be ISO 8601") from None
    return fields


def _normalise_fingerprint(text: str) -> str:
    """Return a fingerprint as lowercase hex without spaces; at least 32 digits are required."""
    digits = text.replace(" ", "").lower()
    if len(digits) < 32 or any(c not in "0123456789abcdef" for c in digits):
        raise ValueError("a fingerprint must be at least 32 hex digits")
    return digits


def _signed_bytes(fields: dict) -> bytes:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"))
    return _SIGNATURE_CONTEXT + canonical.encode("utf-8")
