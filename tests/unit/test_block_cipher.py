import pytest
from Crypto.Random import get_random_bytes

from securecomm.block_cipher import aes_cipher
from securecomm.block_cipher.aes_cipher import (
    CHUNK_SIZE,
    OVERHEAD,
    decrypt,
    decrypt_file,
    encrypt,
    encrypt_file,
)

# Test cases 1, 2, 13, 14 and 16 from McGrew and Viega, "The Galois/Counter Mode
# of Operation (GCM)": key, nonce, plaintext, aad, ciphertext, tag.
GCM_VECTORS = [
    ("00" * 16, "00" * 12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
    (
        "00" * 16,
        "00" * 12,
        "00" * 16,
        "",
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf",
    ),
    ("00" * 32, "00" * 12, "", "", "", "530f8afbc74536b9a963b4f1c4cb738b"),
    (
        "00" * 32,
        "00" * 12,
        "00" * 16,
        "",
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    ),
    (
        "feffe9928665731c6d6a8f9467308308" * 2,
        "cafebabefacedbaddecaf888",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ),
]
GCM_VECTOR_IDS = ["case1-aes128", "case2-aes128", "case13-aes256", "case14-aes256", "case16-aad"]

FILE_SIZES = [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 17]


@pytest.fixture
def key():
    return get_random_bytes(32)


# encrypt / decrypt

@pytest.mark.parametrize("vector", GCM_VECTORS, ids=GCM_VECTOR_IDS)
def test_matches_published_gcm_vectors(monkeypatch, vector):
    key, nonce, plaintext, aad, ciphertext, tag = map(bytes.fromhex, vector)
    monkeypatch.setattr(aes_cipher, "get_random_bytes", lambda size: nonce)
    blob = nonce + ciphertext + tag
    assert encrypt(key, plaintext, aad) == blob
    assert decrypt(key, blob, aad) == plaintext


@pytest.mark.parametrize("key_size", [16, 24, 32])
@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 1000])
def test_round_trip(key_size, length):
    key = get_random_bytes(key_size)
    message = get_random_bytes(length)
    blob = encrypt(key, message)
    assert len(blob) == length + OVERHEAD
    assert decrypt(key, blob) == message


def test_same_message_encrypts_differently(key):
    first, second = encrypt(key, b"hello"), encrypt(key, b"hello")
    assert first[:12] != second[:12]
    assert first[12:] != second[12:]


def test_every_modified_byte_is_rejected(key):
    blob = encrypt(key, b"hello")
    for position in range(len(blob)):
        tampered = bytearray(blob)
        tampered[position] ^= 1
        with pytest.raises(ValueError):
            decrypt(key, bytes(tampered))


def test_every_truncation_is_rejected(key):
    blob = encrypt(key, b"hello")
    for length in range(len(blob)):
        with pytest.raises(ValueError):
            decrypt(key, blob[:length])


def test_wrong_key_is_rejected(key):
    with pytest.raises(ValueError):
        decrypt(get_random_bytes(32), encrypt(key, b"hello"))


def test_aad_must_match(key):
    blob = encrypt(key, b"hello", aad=b"alice")
    assert decrypt(key, blob, aad=b"alice") == b"hello"
    for wrong in (b"", b"bob"):
        with pytest.raises(ValueError):
            decrypt(key, blob, aad=wrong)


@pytest.mark.parametrize("size", [0, 15, 31, 33])
def test_invalid_key_size_is_rejected(size):
    with pytest.raises(ValueError, match="AES key"):
        encrypt(bytes(size), b"hello")
    with pytest.raises(ValueError, match="AES key"):
        decrypt(bytes(size), bytes(OVERHEAD))


def test_str_arguments_are_rejected(key):
    with pytest.raises(TypeError):
        encrypt("k" * 32, b"hello")
    with pytest.raises(TypeError):
        encrypt(key, "hello")


# encrypt_file / decrypt_file

@pytest.mark.parametrize("size", FILE_SIZES)
def test_file_round_trip(tmp_path, key, size):
    content = get_random_bytes(size) if size else b""
    plain, sealed, opened = tmp_path / "plain", tmp_path / "sealed", tmp_path / "opened"
    plain.write_bytes(content)
    encrypt_file(key, plain, sealed, aad=b"v1")
    decrypt_file(key, sealed, opened, aad=b"v1")
    assert opened.read_bytes() == content
    assert decrypt(key, sealed.read_bytes(), aad=b"v1") == content  # same layout as encrypt()


def test_file_can_be_processed_in_place(tmp_path, key):
    path = tmp_path / "file"
    path.write_bytes(b"hello")
    encrypt_file(key, path, path)
    assert path.read_bytes() != b"hello"
    decrypt_file(key, path, path)
    assert path.read_bytes() == b"hello"


@pytest.mark.parametrize("problem", ["tampered", "truncated", "too short", "wrong key", "wrong aad"])
def test_failed_file_decryption_leaves_no_plaintext(tmp_path, key, problem):
    sealed, opened = tmp_path / "sealed", tmp_path / "opened"
    blob = bytearray(encrypt(key, b"secret" * 20_000))
    aad = b""
    if problem == "tampered":
        blob[100] ^= 1
    elif problem == "truncated":
        del blob[-1]
    elif problem == "too short":
        del blob[OVERHEAD - 1 :]
    elif problem == "wrong key":
        key = get_random_bytes(32)
    else:
        aad = b"other"
    sealed.write_bytes(blob)
    opened.write_bytes(b"existing")

    with pytest.raises(ValueError):
        decrypt_file(key, sealed, opened, aad=aad)
    assert opened.read_bytes() == b"existing"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["opened", "sealed"]


def test_encrypting_a_missing_file_creates_nothing(tmp_path, key):
    with pytest.raises(FileNotFoundError):
        encrypt_file(key, tmp_path / "missing", tmp_path / "sealed")
    assert list(tmp_path.iterdir()) == []
