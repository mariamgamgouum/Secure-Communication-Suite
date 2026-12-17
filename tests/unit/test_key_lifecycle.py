from datetime import datetime, timedelta, timezone

import pytest
from Crypto.PublicKey import RSA

from securecomm.key_management import lifecycle
from securecomm.key_management.key_store import KeyStore, KeyStoreError
from securecomm.key_management.keygen import generate_aes_key, generate_rsa_keypair
from securecomm.key_management.lifecycle import KeyUnusableError

PASSWORD = "correct horse battery staple"
FAST_N = 2**14  # lower scrypt cost so the tests run quickly
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def rsa_pair():
    return generate_rsa_keypair()


@pytest.fixture
def store(tmp_path):
    return KeyStore.create(PASSWORD, tmp_path / "keystore.json", scrypt_n=FAST_N)


@pytest.fixture
def aes_id(store):
    return store.store_key(generate_aes_key(), {"label": "chat with bob"})


# --- expiry -----------------------------------------------------------------


def test_key_without_expiry_never_expires(store, aes_id):
    assert not lifecycle.is_expired(store, aes_id, now=NOW + timedelta(days=10_000))


def test_key_is_expired_from_its_expiry_time(store, aes_id):
    lifecycle.set_expiry(store, aes_id, NOW)
    assert not lifecycle.is_expired(store, aes_id, now=NOW - timedelta(seconds=1))
    assert lifecycle.is_expired(store, aes_id, now=NOW)
    assert lifecycle.is_expired(store, aes_id, now=NOW + timedelta(days=1))


def test_set_expiry_none_clears_it(store, aes_id):
    lifecycle.set_expiry(store, aes_id, NOW)
    meta = lifecycle.set_expiry(store, aes_id, None)
    assert meta["expires"] is None
    assert not lifecycle.is_expired(store, aes_id, now=NOW + timedelta(days=1))


def test_expiry_survives_reopening(tmp_path):
    path = tmp_path / "keystore.json"
    ks = KeyStore.create(PASSWORD, path, scrypt_n=FAST_N)
    key_id = ks.store_key(generate_aes_key())
    lifecycle.set_expiry(ks, key_id, NOW)
    reopened = KeyStore.open(PASSWORD, path)
    assert lifecycle.is_expired(reopened, key_id, now=NOW)


def test_naive_datetimes_are_refused(store, aes_id):
    with pytest.raises(ValueError):
        lifecycle.is_expired(store, aes_id, now=datetime(2026, 1, 1))
    with pytest.raises(ValueError):
        lifecycle.set_expiry(store, aes_id, datetime(2026, 1, 1))


def test_revoked_key_expiry_cannot_be_changed(store, aes_id):
    lifecycle.revoke_key(store, aes_id)
    with pytest.raises(KeyStoreError):
        lifecycle.set_expiry(store, aes_id, NOW + timedelta(days=30))


# --- revocation -------------------------------------------------------------


def test_revoke_marks_key_revoked(store, aes_id):
    assert lifecycle.revoke_key(store, aes_id)["status"] == "revoked"
    assert store.get_meta(aes_id)["status"] == "revoked"


def test_revoking_twice_is_harmless(store, aes_id):
    lifecycle.revoke_key(store, aes_id)
    assert lifecycle.revoke_key(store, aes_id)["status"] == "revoked"


def test_revoked_key_cannot_be_reactivated(store, aes_id):
    lifecycle.revoke_key(store, aes_id)
    with pytest.raises(KeyStoreError):
        store.update_meta(aes_id, status="active")


def test_revocation_survives_reopening(tmp_path):
    path = tmp_path / "keystore.json"
    ks = KeyStore.create(PASSWORD, path, scrypt_n=FAST_N)
    key_id = ks.store_key(generate_aes_key())
    lifecycle.revoke_key(ks, key_id)
    with pytest.raises(KeyUnusableError):
        lifecycle.load_usable_key(KeyStore.open(PASSWORD, path), key_id)


# --- usability checks -------------------------------------------------------


def test_active_key_is_usable(store, aes_id):
    assert lifecycle.load_usable_key(store, aes_id) == store.load_key(aes_id)


def test_revoked_key_is_not_usable(store, aes_id):
    lifecycle.revoke_key(store, aes_id)
    with pytest.raises(KeyUnusableError, match="revoked"):
        lifecycle.load_usable_key(store, aes_id)
    with pytest.raises(KeyUnusableError):
        lifecycle.load_usable_key(store, aes_id, allow_rotated=True)


def test_expired_key_is_not_usable(store, aes_id):
    lifecycle.set_expiry(store, aes_id, NOW)
    with pytest.raises(KeyUnusableError, match="expired"):
        lifecycle.load_usable_key(store, aes_id, now=NOW)
    assert lifecycle.load_usable_key(store, aes_id, now=NOW - timedelta(minutes=1))


def test_rotated_key_only_usable_when_allowed(store, aes_id):
    new_id = lifecycle.rotate_key(store, aes_id)
    with pytest.raises(KeyUnusableError, match=new_id):
        lifecycle.load_usable_key(store, aes_id)
    assert lifecycle.load_usable_key(store, aes_id, allow_rotated=True) == store.load_key(aes_id)


def test_unusable_key_error_is_a_keystore_error():
    assert issubclass(KeyUnusableError, KeyStoreError)


def test_usable_keys_filters_status_expiry_and_type(store, rsa_pair):
    keep = store.store_key(generate_aes_key())
    revoked = store.store_key(generate_aes_key())
    expired = store.store_key(generate_aes_key(), {"expires": NOW - timedelta(days=1)})
    rsa_id = store.store_key(rsa_pair[0])
    lifecycle.revoke_key(store, revoked)

    ids = [meta["id"] for meta in lifecycle.usable_keys(store, now=NOW)]
    assert keep in ids and rsa_id in ids
    assert revoked not in ids and expired not in ids
    assert [meta["id"] for meta in lifecycle.usable_keys(store, "rsa-private", now=NOW)] == [rsa_id]


# --- rotation ---------------------------------------------------------------


def test_rotate_aes_key(store, aes_id):
    old_key = store.load_key(aes_id)
    new_id = lifecycle.rotate_key(store, aes_id)

    assert new_id != aes_id
    new_key = store.load_key(new_id)
    assert new_key != old_key and len(new_key) == len(old_key)
    old_meta, new_meta = store.get_meta(aes_id), store.get_meta(new_id)
    assert old_meta["status"] == "rotated" and old_meta["replaced_by"] == new_id
    assert new_meta["status"] == "active" and new_meta["label"] == "chat with bob"


@pytest.mark.parametrize("bits", [128, 192])
def test_rotate_keeps_aes_key_size(store, bits):
    key_id = store.store_key(generate_aes_key(bits))
    new_id = lifecycle.rotate_key(store, key_id)
    assert len(store.load_key(new_id)) == bits // 8


def test_rotate_rsa_private_key(store, rsa_pair):
    old_id = store.store_key(rsa_pair[0], {"label": "my identity"})
    new_id = lifecycle.rotate_key(store, old_id)

    new_key = RSA.import_key(store.load_key(new_id))
    assert new_key.has_private()
    assert new_key.size_in_bits() == RSA.import_key(rsa_pair[0]).size_in_bits()
    assert store.get_meta(new_id)["type"] == "rsa-private"
    assert store.get_meta(old_id)["replaced_by"] == new_id


def test_peer_public_key_cannot_be_rotated(store, rsa_pair):
    peer_id = store.store_key(rsa_pair[1])
    with pytest.raises(ValueError):
        lifecycle.rotate_key(store, peer_id)
    assert store.get_meta(peer_id)["status"] == "active"


def test_rotation_carries_lifetime_over(store):
    key_id = store.store_key(generate_aes_key(), {"expires": datetime.now(timezone.utc) + timedelta(days=30)})
    new_id = lifecycle.rotate_key(store, key_id)
    expires = datetime.fromisoformat(store.get_meta(new_id)["expires"])
    expected = datetime.now(timezone.utc) + timedelta(days=30)
    assert abs(expires - expected) < timedelta(minutes=1)


def test_rotation_explicit_expiry_wins(store, aes_id):
    target = datetime(2030, 1, 1, tzinfo=timezone.utc)
    new_id = lifecycle.rotate_key(store, aes_id, expires=target)
    assert datetime.fromisoformat(store.get_meta(new_id)["expires"]) == target


def test_rotation_without_expiry_stays_without(store, aes_id):
    new_id = lifecycle.rotate_key(store, aes_id)
    assert store.get_meta(new_id)["expires"] is None


@pytest.mark.parametrize("make_unusable", ["revoke", "rotate"])
def test_only_active_keys_can_be_rotated(store, aes_id, make_unusable):
    if make_unusable == "revoke":
        lifecycle.revoke_key(store, aes_id)
    else:
        lifecycle.rotate_key(store, aes_id)
    with pytest.raises(KeyUnusableError):
        lifecycle.rotate_key(store, aes_id)


def test_current_key_id_follows_rotation_chain(store, aes_id):
    second = lifecycle.rotate_key(store, aes_id)
    third = lifecycle.rotate_key(store, second)
    assert lifecycle.current_key_id(store, aes_id) == third
    assert lifecycle.current_key_id(store, second) == third
    assert lifecycle.current_key_id(store, third) == third
