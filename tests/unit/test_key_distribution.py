"""Tests for securecomm.key_management.distribution.

Key distribution uses the public key module (securecomm.public_key.rsa_cipher)
for RSA-OAEP and RSA-PSS. Tests marked with the needs_rsa fixture are skipped
while that module is still a stub, and run automatically once it is
implemented. The other tests check behaviour that does not reach RSA.
"""

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from Crypto.PublicKey import RSA

from securecomm.key_management import lifecycle
from securecomm.key_management.distribution import (
    InvalidBundleError,
    KeyDistributionError,
    create_key_bundle,
    export_public_key,
    format_fingerprint,
    import_key_bundle,
    unwrap_session_key,
    verify_key_bundle,
    wrap_session_key,
)
from securecomm.key_management.key_store import KeyStore, KeyStoreError, compute_key_id
from securecomm.key_management.keygen import generate_aes_key, generate_rsa_keypair
from securecomm.key_management.lifecycle import KeyUnusableError
from securecomm.public_key import rsa_cipher

PASSWORD = "correct horse battery staple"
FAST_N = 2**14  # lower scrypt cost so the tests run quickly


@pytest.fixture(scope="module")
def needs_rsa():
    """Skip the test until the public key module implements RSA-OAEP and RSA-PSS."""
    private_pem, public_pem = generate_rsa_keypair()
    try:
        rsa_cipher.decrypt(private_pem, rsa_cipher.encrypt(public_pem, b"probe"))
        rsa_cipher.verify(public_pem, b"probe", rsa_cipher.sign(private_pem, b"probe"))
    except NotImplementedError:
        pytest.skip("public key module (rsa_cipher) is not implemented yet")


@pytest.fixture(scope="module")
def alice_pair():
    return generate_rsa_keypair()


@pytest.fixture(scope="module")
def bob_pair():
    return generate_rsa_keypair()


@pytest.fixture(scope="module")
def server_pair():
    return generate_rsa_keypair()


def new_store(tmp_path, name):
    return KeyStore.create(PASSWORD, tmp_path / f"{name}.json", scrypt_n=FAST_N)


@pytest.fixture
def alice(tmp_path, alice_pair):
    ks = new_store(tmp_path, "alice")
    return ks, ks.store_key(alice_pair[0], {"label": "alice identity"})


@pytest.fixture
def bob(tmp_path, bob_pair):
    ks = new_store(tmp_path, "bob")
    return ks, ks.store_key(bob_pair[0], {"label": "bob identity"})


def edit_bundle(bundle, **changes):
    fields = json.loads(bundle)
    fields.update(changes)
    return json.dumps(fields).encode("utf-8")


# --- export_public_key and fingerprints (no RSA operations needed) -----------


def test_export_public_key_from_private_entry(alice, alice_pair):
    ks, key_id = alice
    exported = export_public_key(ks, key_id)
    assert not RSA.import_key(exported).has_private()
    assert compute_key_id(exported) == key_id
    assert RSA.import_key(exported) == RSA.import_key(alice_pair[1])


def test_export_public_key_from_peer_entry(alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    assert compute_key_id(export_public_key(ks, peer_id)) == peer_id


def test_export_refuses_aes_keys(alice):
    ks, _ = alice
    aes_id = ks.store_key(generate_aes_key())
    with pytest.raises(KeyDistributionError):
        export_public_key(ks, aes_id)


def test_export_refuses_revoked_keys(alice):
    ks, key_id = alice
    lifecycle.revoke_key(ks, key_id)
    with pytest.raises(KeyUnusableError):
        export_public_key(ks, key_id)


def test_format_fingerprint():
    key_id = "9fc8cd841a2b3c4d5e6f708192a3b4c5" + "0" * 32
    assert format_fingerprint(key_id) == "9FC8 CD84 1A2B 3C4D 5E6F 7081 92A3 B4C5"


@pytest.mark.parametrize("bad", ["", "abc", "z" * 64])
def test_format_fingerprint_rejects_non_hex(bad):
    with pytest.raises(ValueError):
        format_fingerprint(bad)


# --- checks that fail before any RSA operation -------------------------------


def test_wrap_refuses_revoked_recipient(alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    lifecycle.revoke_key(ks, peer_id)
    with pytest.raises(KeyUnusableError):
        wrap_session_key(ks, peer_id)


def test_wrap_refuses_expired_recipient(alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1], {"expires": datetime.now(timezone.utc) - timedelta(seconds=1)})
    with pytest.raises(KeyUnusableError):
        wrap_session_key(ks, peer_id)


def test_wrap_refuses_aes_recipient(alice):
    ks, _ = alice
    aes_id = ks.store_key(generate_aes_key())
    with pytest.raises(KeyDistributionError):
        wrap_session_key(ks, aes_id)


def test_unwrap_needs_a_private_key(alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    with pytest.raises(KeyDistributionError):
        unwrap_session_key(ks, peer_id, b"\x00" * 256)


def test_unwrap_refuses_revoked_private_key(alice):
    ks, key_id = alice
    lifecycle.revoke_key(ks, key_id)
    with pytest.raises(KeyUnusableError):
        unwrap_session_key(ks, key_id, b"\x00" * 256)


def test_create_bundle_refuses_non_private_signer(alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    with pytest.raises(KeyDistributionError):
        create_key_bundle(ks, peer_id)


def test_create_bundle_refuses_revoked_signer(alice):
    ks, key_id = alice
    lifecycle.revoke_key(ks, key_id)
    with pytest.raises(KeyUnusableError):
        create_key_bundle(ks, key_id)


@pytest.mark.parametrize(
    "bundle",
    [b"not json", b"[]", b"{}", json.dumps({"version": 1}).encode()],
)
def test_malformed_bundles_are_rejected(bundle):
    with pytest.raises(InvalidBundleError):
        verify_key_bundle(bundle)


def fake_bundle(public_pem, **changes):
    """A bundle with a placeholder signature, for checks that run before the signature."""
    fields = {
        "version": 1,
        "owner": "mallory",
        "key_id": compute_key_id(public_pem),
        "public_key": public_pem.decode("ascii"),
        "created": "2026-12-11T10:00:00+00:00",
        "expires": None,
        "signer_id": compute_key_id(public_pem),
        "signature": base64.b64encode(b"\x00" * 256).decode("ascii"),
    }
    fields.update(changes)
    return json.dumps(fields).encode("utf-8")


def test_bundle_with_wrong_key_id_is_rejected(alice_pair, bob_pair):
    bundle = fake_bundle(alice_pair[1], key_id=compute_key_id(bob_pair[1]))
    with pytest.raises(InvalidBundleError, match="key_id"):
        verify_key_bundle(bundle)


def test_bundle_with_private_key_is_rejected(alice_pair):
    bundle = fake_bundle(alice_pair[1], public_key=alice_pair[0].decode("ascii"))
    with pytest.raises(InvalidBundleError, match="private"):
        verify_key_bundle(bundle)


def test_bundle_with_unknown_version_is_rejected(alice_pair):
    with pytest.raises(InvalidBundleError, match="version"):
        verify_key_bundle(fake_bundle(alice_pair[1], version=2))


def test_bundle_with_extra_field_is_rejected(alice_pair):
    bundle = edit_bundle(fake_bundle(alice_pair[1]), trusted=True)
    with pytest.raises(InvalidBundleError):
        verify_key_bundle(bundle)


def test_bundle_signed_by_other_key_needs_signer(alice_pair, server_pair):
    bundle = fake_bundle(alice_pair[1], signer_id=compute_key_id(server_pair[1]))
    with pytest.raises(InvalidBundleError, match="signer_public_key"):
        verify_key_bundle(bundle)


def test_bundle_signer_must_match_signer_id(alice_pair, bob_pair, server_pair):
    bundle = fake_bundle(alice_pair[1], signer_id=compute_key_id(server_pair[1]))
    with pytest.raises(InvalidBundleError, match="signer"):
        verify_key_bundle(bundle, signer_public_key=bob_pair[1])


# --- session keys (need the public key module) --------------------------------


def test_wrap_and_unwrap_session_key(needs_rsa, alice, bob, bob_pair):
    alice_ks, _ = alice
    bob_ks, bob_id = bob
    peer_id = alice_ks.store_key(bob_pair[1])

    session_key, wrapped = wrap_session_key(alice_ks, peer_id)
    assert len(session_key) == 32 and wrapped != session_key
    assert unwrap_session_key(bob_ks, bob_id, wrapped) == session_key


def test_wrap_given_session_key(needs_rsa, alice, bob, bob_pair):
    alice_ks, _ = alice
    bob_ks, bob_id = bob
    peer_id = alice_ks.store_key(bob_pair[1])
    key = generate_aes_key(128)
    returned, wrapped = wrap_session_key(alice_ks, peer_id, key)
    assert returned == key
    assert unwrap_session_key(bob_ks, bob_id, wrapped) == key


def test_wrap_rejects_bad_session_key_size(needs_rsa, alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    with pytest.raises(ValueError):
        wrap_session_key(ks, peer_id, b"short")


def test_wrapping_twice_gives_different_ciphertexts(needs_rsa, alice, bob_pair):
    ks, _ = alice
    peer_id = ks.store_key(bob_pair[1])
    key = generate_aes_key()
    assert wrap_session_key(ks, peer_id, key)[1] != wrap_session_key(ks, peer_id, key)[1]


def test_wrong_private_key_cannot_unwrap(needs_rsa, alice, bob_pair):
    alice_ks, alice_id = alice
    peer_id = alice_ks.store_key(bob_pair[1])
    _, wrapped = wrap_session_key(alice_ks, peer_id)
    with pytest.raises(Exception):
        unwrap_session_key(alice_ks, alice_id, wrapped)


def test_unwrap_can_store_session_key(needs_rsa, alice, bob, bob_pair):
    alice_ks, _ = alice
    bob_ks, bob_id = bob
    peer_id = alice_ks.store_key(bob_pair[1])
    session_key, wrapped = wrap_session_key(alice_ks, peer_id)

    unwrap_session_key(bob_ks, bob_id, wrapped, store=True, label="from alice")
    unwrap_session_key(bob_ks, bob_id, wrapped, store=True)  # second time: no duplicate error
    meta = bob_ks.get_meta(compute_key_id(session_key))
    assert meta["type"] == "aes" and meta["label"] == "from alice"


def test_rotated_private_key_still_unwraps_old_session_keys(needs_rsa, alice, bob, bob_pair):
    alice_ks, _ = alice
    bob_ks, bob_id = bob
    peer_id = alice_ks.store_key(bob_pair[1])
    session_key, wrapped = wrap_session_key(alice_ks, peer_id)

    lifecycle.rotate_key(bob_ks, bob_id)
    assert unwrap_session_key(bob_ks, bob_id, wrapped) == session_key


# --- key bundles (need the public key module) ---------------------------------


def test_self_signed_bundle_round_trip(needs_rsa, alice, bob):
    alice_ks, alice_id = alice
    bob_ks, _ = bob
    bundle = create_key_bundle(alice_ks, alice_id, owner="alice")

    fields = verify_key_bundle(bundle, expected_fingerprint=alice_id)
    assert fields["owner"] == "alice" and fields["key_id"] == alice_id

    imported = import_key_bundle(bob_ks, bundle, expected_fingerprint=format_fingerprint(alice_id))
    assert imported == alice_id
    meta = bob_ks.get_meta(imported)
    assert meta["type"] == "rsa-public" and meta["label"] == "alice"


def test_imported_key_can_be_used_to_wrap(needs_rsa, alice, bob):
    alice_ks, alice_id = alice
    bob_ks, _ = bob
    peer_id = import_key_bundle(bob_ks, create_key_bundle(alice_ks, alice_id), expected_fingerprint=alice_id)
    session_key, wrapped = wrap_session_key(bob_ks, peer_id)
    assert unwrap_session_key(alice_ks, alice_id, wrapped) == session_key


def test_import_twice_returns_same_id(needs_rsa, alice, bob):
    alice_ks, alice_id = alice
    bob_ks, _ = bob
    bundle = create_key_bundle(alice_ks, alice_id)
    assert import_key_bundle(bob_ks, bundle) == import_key_bundle(bob_ks, bundle)


def test_locally_revoked_key_is_not_reimported(needs_rsa, alice, bob):
    alice_ks, alice_id = alice
    bob_ks, _ = bob
    bundle = create_key_bundle(alice_ks, alice_id)
    lifecycle.revoke_key(bob_ks, import_key_bundle(bob_ks, bundle))
    with pytest.raises(KeyStoreError):
        import_key_bundle(bob_ks, bundle)


@pytest.mark.parametrize("field, value", [("owner", "mallory"), ("expires", None), ("created", "2020-01-01T00:00:00+00:00")])
def test_edited_bundle_fails_signature(needs_rsa, alice, field, value):
    ks, key_id = alice
    lifecycle.set_expiry(ks, key_id, datetime.now(timezone.utc) + timedelta(days=30))
    bundle = edit_bundle(create_key_bundle(ks, key_id, owner="alice"), **{field: value})
    with pytest.raises(InvalidBundleError, match="signature"):
        verify_key_bundle(bundle)


def test_swapped_public_key_is_detected(needs_rsa, alice, bob_pair):
    """A man in the middle replaces the key and fixes key_id/signer_id, but cannot re-sign."""
    ks, key_id = alice
    mallory_id = compute_key_id(bob_pair[1])
    bundle = edit_bundle(
        create_key_bundle(ks, key_id),
        public_key=bob_pair[1].decode("ascii"),
        key_id=mallory_id,
        signer_id=mallory_id,
    )
    with pytest.raises(InvalidBundleError, match="signature"):
        verify_key_bundle(bundle)


def test_mallory_self_signed_bundle_fails_fingerprint_check(needs_rsa, alice, tmp_path, bob_pair):
    """A self-signed bundle from the attacker is valid, but the fingerprint check catches it."""
    _, alice_id = alice
    mallory_ks = new_store(tmp_path, "mallory")
    mallory_id = mallory_ks.store_key(bob_pair[0])
    bundle = create_key_bundle(mallory_ks, mallory_id, owner="alice")
    verify_key_bundle(bundle)  # signature alone is fine
    with pytest.raises(InvalidBundleError, match="fingerprint"):
        verify_key_bundle(bundle, expected_fingerprint=alice_id)


def test_corrupted_signature_is_rejected(needs_rsa, alice):
    ks, key_id = alice
    bundle = create_key_bundle(ks, key_id)
    signature = bytearray(base64.b64decode(json.loads(bundle)["signature"]))
    signature[0] ^= 1
    with pytest.raises(InvalidBundleError):
        verify_key_bundle(edit_bundle(bundle, signature=base64.b64encode(bytes(signature)).decode()))


def test_server_signed_bundle(needs_rsa, tmp_path, alice_pair, server_pair, bob):
    """The server vouches for Alice's key; Bob trusts the server's public key."""
    server_ks = new_store(tmp_path, "server")
    server_id = server_ks.store_key(server_pair[0])
    alice_on_server = server_ks.store_key(alice_pair[1])
    bundle = create_key_bundle(server_ks, server_id, alice_on_server, owner="alice")

    bob_ks, _ = bob
    imported = import_key_bundle(bob_ks, bundle, signer_public_key=server_pair[1])
    assert imported == compute_key_id(alice_pair[1])


def test_server_signed_bundle_with_wrong_signer_fails(needs_rsa, tmp_path, alice_pair, server_pair, bob_pair):
    server_ks = new_store(tmp_path, "server")
    server_id = server_ks.store_key(server_pair[0])
    alice_on_server = server_ks.store_key(alice_pair[1])
    bundle = create_key_bundle(server_ks, server_id, alice_on_server)
    with pytest.raises(InvalidBundleError):
        verify_key_bundle(bundle, signer_public_key=bob_pair[1])


def test_expired_bundle_is_rejected(needs_rsa, alice):
    ks, key_id = alice
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    lifecycle.set_expiry(ks, key_id, expires)
    bundle = create_key_bundle(ks, key_id)
    verify_key_bundle(bundle)
    with pytest.raises(InvalidBundleError, match="expired"):
        verify_key_bundle(bundle, now=expires + timedelta(seconds=1))


def test_imported_key_keeps_bundle_expiry(needs_rsa, alice, bob):
    alice_ks, alice_id = alice
    bob_ks, _ = bob
    expires = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=7)
    lifecycle.set_expiry(alice_ks, alice_id, expires)
    imported = import_key_bundle(bob_ks, create_key_bundle(alice_ks, alice_id))
    assert datetime.fromisoformat(bob_ks.get_meta(imported)["expires"]) == expires
