import pytest

from securecomm.hashing.sha256 import (
    DIGEST_SIZE,
    fingerprint,
    hash_file,
    sha256,
    verify_integrity,
)

# SHA-256 test vectors from NIST FIPS 180-2 (Appendix B) and the NIST CSRC
# "Examples with Intermediate Values".
NIST_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
    ),
]

NIST_VECTOR_IDS = ["empty", "abc", "448-bit", "896-bit"]

MILLION_A_DIGEST = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"


# sha256

@pytest.mark.parametrize("message, expected_hex", NIST_VECTORS, ids=NIST_VECTOR_IDS)
def test_sha256_matches_nist_vectors(message, expected_hex):
    assert sha256(message) == bytes.fromhex(expected_hex)


def test_sha256_million_a():
    assert sha256(b"a" * 1_000_000).hex() == MILLION_A_DIGEST


def test_sha256_returns_32_raw_bytes():
    digest = sha256(b"abc")
    assert isinstance(digest, bytes)
    assert len(digest) == DIGEST_SIZE


def test_sha256_rejects_str():
    with pytest.raises(TypeError):
        sha256("abc")


# hash_file

@pytest.mark.parametrize("message, expected_hex", NIST_VECTORS, ids=NIST_VECTOR_IDS)
def test_hash_file_matches_nist_vectors(tmp_path, message, expected_hex):
    path = tmp_path / "vector.bin"
    path.write_bytes(message)
    assert hash_file(path) == bytes.fromhex(expected_hex)


def test_hash_file_million_a_with_odd_chunk_size(tmp_path):
    # A chunk size that doesn't divide the file length checks that no bytes
    # are lost or repeated at chunk boundaries.
    path = tmp_path / "million_a.bin"
    path.write_bytes(b"a" * 1_000_000)
    assert hash_file(path, chunk_size=4099).hex() == MILLION_A_DIGEST


def test_hash_file_accepts_str_path(tmp_path):
    path = tmp_path / "abc.txt"
    path.write_bytes(b"abc")
    assert hash_file(str(path)) == sha256(b"abc")


def test_hash_file_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "missing.bin")


def test_hash_file_rejects_non_positive_chunk_size(tmp_path):
    path = tmp_path / "abc.txt"
    path.write_bytes(b"abc")
    with pytest.raises(ValueError):
        hash_file(path, chunk_size=0)


# verify_integrity

def test_verify_integrity_accepts_matching_hash():
    assert verify_integrity(b"abc", sha256(b"abc")) is True


def test_verify_integrity_rejects_one_flipped_bit():
    data = bytearray(b"transfer 100 EGP to account 42")
    expected = sha256(bytes(data))
    data[9] ^= 0x01
    assert verify_integrity(bytes(data), expected) is False


def test_verify_integrity_rejects_wrong_hash():
    assert verify_integrity(b"abc", sha256(b"abd")) is False


def test_verify_integrity_rejects_hex_string():
    with pytest.raises(TypeError):
        verify_integrity(b"abc", sha256(b"abc").hex())


def test_verify_integrity_rejects_wrong_length():
    hex_as_bytes = sha256(b"abc").hex().encode()
    with pytest.raises(ValueError):
        verify_integrity(b"abc", hex_as_bytes)


# fingerprint

def test_fingerprint_is_sha256_of_key():
    key = bytes(range(32))
    assert fingerprint(key) == sha256(key)


def test_fingerprint_is_deterministic_and_distinct():
    assert fingerprint(b"key one") == fingerprint(b"key one")
    assert fingerprint(b"key one") != fingerprint(b"key two")


def test_fingerprint_rejects_empty_key():
    with pytest.raises(ValueError):
        fingerprint(b"")
