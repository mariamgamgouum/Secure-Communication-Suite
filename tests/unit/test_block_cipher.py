import pytest
from Crypto.Random import get_random_bytes

from securecomm.block_cipher.aes_cipher import decrypt, encrypt


def test_round_trip():
    key = get_random_bytes(32)
    assert decrypt(key, encrypt(key, b"hello")) == b"hello"


def test_tampered_ciphertext_is_rejected():
    key = get_random_bytes(32)
    blob = bytearray(encrypt(key, b"hello"))
    blob[-1] ^= 1
    with pytest.raises(ValueError):
        decrypt(key, bytes(blob))
