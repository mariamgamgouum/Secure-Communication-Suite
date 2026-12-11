import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from Crypto.PublicKey import RSA

from securecomm.hashing.sha256 import fingerprint
from securecomm.key_management.key_store import (
    InvalidPasswordError,
    KeyNotFoundError,
    KeyStore,
    KeyStoreError,
    TamperedKeyStoreError,
    compute_key_id,
)
from securecomm.key_management.keygen import (
    SALT_SIZE,
    derive_key,
    generate_aes_key,
    generate_rsa_keypair,
)

PASSWORD = "correct horse battery staple"
FAST_N = 2**14  # lower scrypt cost so the tests run quickly


@pytest.fixture(scope="module")
def rsa_pair():
    return generate_rsa_keypair()


@pytest.fixture
def path(tmp_path):
    return tmp_path / "keystore.json"


@pytest.fixture
def store(path):
    return KeyStore.create(PASSWORD, path, scrypt_n=FAST_N)


def read_file(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_file(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def flip_first_byte(b64_text):
    raw = bytearray(base64.b64decode(b64_text))
    raw[0] ^= 0x01
    return base64.b64encode(raw).decode("ascii")


# generate_aes_key

@pytest.mark.parametrize("bits", [128, 192, 256])
def test_generate_aes_key_sizes(bits):
    assert len(generate_aes_key(bits)) == bits // 8


def test_generate_aes_key_is_random():
    assert generate_aes_key() != generate_aes_key()


def test_generate_aes_key_rejects_bad_size():
    with pytest.raises(ValueError):
        generate_aes_key(100)


# generate_rsa_keypair

def test_generate_rsa_keypair_returns_matching_pem_pair(rsa_pair):
    private_pem, public_pem = rsa_pair
    assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    private_key = RSA.import_key(private_pem)
    assert private_key.size_in_bits() == 2048
    assert private_key.public_key() == RSA.import_key(public_pem)


def test_generate_rsa_keypair_rejects_small_keys():
    with pytest.raises(ValueError):
        generate_rsa_keypair(1024)


# derive_key

def test_derive_key_same_salt_gives_same_key():
    key, salt = derive_key(PASSWORD, n=FAST_N)
    assert len(key) == 32
    assert len(salt) == SALT_SIZE
    assert derive_key(PASSWORD, salt, n=FAST_N)[0] == key


def test_derive_key_new_salt_each_call():
    key1, salt1 = derive_key(PASSWORD, n=FAST_N)
    key2, salt2 = derive_key(PASSWORD, n=FAST_N)
    assert salt1 != salt2
    assert key1 != key2


def test_derive_key_different_password_gives_different_key():
    _, salt = derive_key(PASSWORD, n=FAST_N)
    assert derive_key("other", salt, n=FAST_N) != derive_key(PASSWORD, salt, n=FAST_N)


def test_derive_key_str_is_utf8():
    salt = bytes(SALT_SIZE)
    assert derive_key("pässword", salt, n=FAST_N) == derive_key("pässword".encode(), salt, n=FAST_N)


@pytest.mark.parametrize(
    "args, kwargs",
    [
        (("",), {}),
        ((PASSWORD, b"short"), {}),
        ((PASSWORD,), {"n": 1000}),
        ((PASSWORD,), {"n": 2**10}),
    ],
    ids=["empty-password", "short-salt", "n-not-power-of-two", "n-too-small"],
)
def test_derive_key_rejects_bad_input(args, kwargs):
    with pytest.raises(ValueError):
        derive_key(*args, **kwargs)


# key ids

def test_aes_key_id_is_sha256_fingerprint():
    key = generate_aes_key()
    assert compute_key_id(key) == fingerprint(key).hex()


def test_rsa_private_and_public_share_an_id(rsa_pair):
    private_pem, public_pem = rsa_pair
    assert compute_key_id(private_pem) == compute_key_id(public_pem)


def test_compute_key_id_rejects_unknown_key_format():
    with pytest.raises(ValueError):
        compute_key_id(b"not a key")


# keystore: round trip

def test_keys_round_trip(store, path, rsa_pair):
    aes_key = generate_aes_key()
    private_pem, _ = rsa_pair
    aes_id = store.store_key(aes_key, {"label": "session"})
    rsa_id = store.store_key(private_pem)

    reopened = KeyStore.open(PASSWORD, path)
    assert reopened.load_key(aes_id) == aes_key
    assert reopened.load_key(rsa_id) == private_pem


def test_peer_public_key_round_trips(store, rsa_pair):
    _, public_pem = rsa_pair
    key_id = store.store_key(public_pem)
    assert store.load_key(key_id) == public_pem
    assert store.get_meta(key_id)["type"] == "rsa-public"


def test_no_plaintext_key_on_disk(store, path, rsa_pair):
    aes_key = generate_aes_key()
    private_pem, _ = rsa_pair
    store.store_key(aes_key)
    store.store_key(private_pem)

    raw = path.read_bytes()
    assert aes_key not in raw
    assert base64.b64encode(aes_key) not in raw
    assert aes_key.hex().encode() not in raw
    assert b"PRIVATE KEY" not in raw


def test_metadata_schema(store):
    expires = datetime(2027, 1, 1, tzinfo=timezone.utc)
    key_id = store.store_key(generate_aes_key(), {"label": "alice", "expires": expires})
    meta = store.get_meta(key_id)
    assert set(meta) == {"id", "type", "created", "expires", "status", "label", "replaced_by"}
    assert meta["id"] == key_id
    assert meta["type"] == "aes"
    assert meta["status"] == "active"
    assert meta["label"] == "alice"
    assert meta["replaced_by"] is None
    assert datetime.fromisoformat(meta["expires"]) == expires
    assert datetime.fromisoformat(meta["created"]).tzinfo is not None


def test_list_keys_returns_every_key(store):
    ids = {store.store_key(generate_aes_key()) for _ in range(3)}
    assert {meta["id"] for meta in store.list_keys()} == ids


def test_store_key_rejects_duplicate(store):
    key = generate_aes_key()
    store.store_key(key)
    with pytest.raises(KeyStoreError):
        store.store_key(key)


def test_store_key_rejects_unknown_meta_field(store):
    with pytest.raises(ValueError):
        store.store_key(generate_aes_key(), {"status": "revoked"})


def test_store_key_rejects_naive_expiry(store):
    with pytest.raises(ValueError):
        store.store_key(generate_aes_key(), {"expires": datetime(2027, 1, 1)})


def test_load_unknown_key_raises(store):
    with pytest.raises(KeyNotFoundError):
        store.load_key("00" * 32)


def test_create_refuses_to_overwrite(store, path):
    with pytest.raises(FileExistsError):
        KeyStore.create(PASSWORD, path, scrypt_n=FAST_N)


# keystore: wrong password

def test_wrong_password_fails(store, path):
    store.store_key(generate_aes_key())
    with pytest.raises(InvalidPasswordError):
        KeyStore.open("wrong password", path)


# keystore: tampering (each case must fail the GCM tag check)

def test_tampered_ciphertext_rejected(store, path):
    key_id = store.store_key(generate_aes_key())
    data = read_file(path)
    data["keys"][key_id]["ciphertext"] = flip_first_byte(data["keys"][key_id]["ciphertext"])
    write_file(path, data)

    with pytest.raises(TamperedKeyStoreError):
        KeyStore.open(PASSWORD, path).load_key(key_id)


def test_tampered_tag_rejected(store, path):
    key_id = store.store_key(generate_aes_key())
    data = read_file(path)
    data["keys"][key_id]["tag"] = flip_first_byte(data["keys"][key_id]["tag"])
    write_file(path, data)

    with pytest.raises(TamperedKeyStoreError):
        KeyStore.open(PASSWORD, path).load_key(key_id)


def test_tampered_metadata_rejected(store, path):
    key_id = store.store_key(generate_aes_key())
    store.update_meta(key_id, status="revoked")
    data = read_file(path)
    data["keys"][key_id]["meta"]["status"] = "active"
    write_file(path, data)

    with pytest.raises(TamperedKeyStoreError):
        KeyStore.open(PASSWORD, path).get_meta(key_id)


def test_swapped_entries_rejected(store, path):
    first = store.store_key(generate_aes_key())
    second = store.store_key(generate_aes_key())
    data = read_file(path)
    data["keys"][first], data["keys"][second] = data["keys"][second], data["keys"][first]
    write_file(path, data)

    reopened = KeyStore.open(PASSWORD, path)
    with pytest.raises(TamperedKeyStoreError):
        reopened.load_key(first)


def test_tampered_header_rejected(store, path):
    data = read_file(path)
    data["kdf"]["salt"] = flip_first_byte(data["kdf"]["salt"])
    write_file(path, data)

    with pytest.raises(InvalidPasswordError):
        KeyStore.open(PASSWORD, path)


def test_malformed_file_rejected(store, path):
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(TamperedKeyStoreError):
        KeyStore.open(PASSWORD, path)


def test_other_keys_still_load_after_one_is_tampered(store, path):
    good_key = generate_aes_key()
    good_id = store.store_key(good_key)
    bad_id = store.store_key(generate_aes_key())
    data = read_file(path)
    data["keys"][bad_id]["ciphertext"] = flip_first_byte(data["keys"][bad_id]["ciphertext"])
    write_file(path, data)

    assert KeyStore.open(PASSWORD, path).load_key(good_id) == good_key


# update_meta

def test_update_meta_persists(store, path):
    key_id = store.store_key(generate_aes_key())
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    store.update_meta(key_id, status="rotated", expires=expires, label="old")

    meta = KeyStore.open(PASSWORD, path).get_meta(key_id)
    assert meta["status"] == "rotated"
    assert meta["label"] == "old"
    assert datetime.fromisoformat(meta["expires"]) == expires.replace(microsecond=0)


def test_update_meta_sets_replaced_by(store):
    old_id = store.store_key(generate_aes_key())
    new_id = store.store_key(generate_aes_key())
    assert store.update_meta(old_id, status="rotated", replaced_by=new_id)["replaced_by"] == new_id


def test_update_meta_replaced_by_must_exist(store):
    key_id = store.store_key(generate_aes_key())
    with pytest.raises(KeyNotFoundError):
        store.update_meta(key_id, replaced_by="00" * 32)


def test_revoked_key_cannot_be_reactivated(store):
    key_id = store.store_key(generate_aes_key())
    store.update_meta(key_id, status="revoked")
    with pytest.raises(KeyStoreError):
        store.update_meta(key_id, status="active")


@pytest.mark.parametrize(
    "changes",
    [{"id": "x"}, {"type": "aes"}, {"created": "x"}, {"status": "lost"}],
    ids=["id", "type", "created", "bad-status"],
)
def test_update_meta_rejects_fixed_fields_and_bad_values(store, changes):
    key_id = store.store_key(generate_aes_key())
    with pytest.raises(ValueError):
        store.update_meta(key_id, **changes)
