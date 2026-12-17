"""AES-GCM encryption for messages and files.

GCM is authenticated encryption: it hides the data and also detects any change
to it, so decrypting with the wrong key or a modified ciphertext raises
ValueError instead of returning garbage.

Everything this module produces, in memory or on disk, has the same layout::

    nonce (12 bytes) || ciphertext (same length as the plaintext) || tag (16 bytes)

The key may be 16, 24 or 32 bytes (AES-128, AES-192 or AES-256). The suite uses
AES-256; create keys with securecomm.key_management.keygen.generate_aes_key().

Associated data (aad) is optional extra data that is authenticated but neither
encrypted nor stored in the output, such as a username or message number. The
same value must be passed to decrypt, or decryption fails.
"""

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from securecomm.config import GCM_NONCE_SIZE, GCM_TAG_SIZE

KEY_SIZES = (16, 24, 32)
"""Valid AES key lengths in bytes."""

OVERHEAD = GCM_NONCE_SIZE + GCM_TAG_SIZE
"""How many bytes longer the encrypted output is than the plaintext."""

CHUNK_SIZE = 64 * 1024
"""How much of a file is read at a time."""


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt plaintext and return nonce || ciphertext || tag.

    A new random nonce is generated on every call, so encrypting the same
    message twice gives different output.
    """
    nonce = get_random_bytes(GCM_NONCE_SIZE)
    ciphertext, tag = _new_cipher(key, nonce, aad).encrypt_and_digest(plaintext)
    return nonce + ciphertext + tag


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Check and decrypt the output of encrypt().

    Raises ValueError if the key or aad is wrong, or if blob was modified or
    cut short. No plaintext is returned in that case.
    """
    if len(blob) < OVERHEAD:
        raise ValueError(f"encrypted data must be at least {OVERHEAD} bytes, got {len(blob)}")
    nonce = blob[:GCM_NONCE_SIZE]
    ciphertext = blob[GCM_NONCE_SIZE:-GCM_TAG_SIZE]
    tag = blob[-GCM_TAG_SIZE:]
    return _new_cipher(key, nonce, aad).decrypt_and_verify(ciphertext, tag)


def encrypt_file(key: bytes, source: str | Path, destination: str | Path, aad: bytes = b"") -> None:
    """Encrypt the file source into destination, replacing destination if it exists.

    The file is processed in chunks, so memory use does not grow with its size.
    """
    nonce = get_random_bytes(GCM_NONCE_SIZE)
    cipher = _new_cipher(key, nonce, aad)
    with _atomic_write(destination) as output:
        output.write(nonce)
        with open(source, "rb") as file:
            while chunk := file.read(CHUNK_SIZE):
                output.write(cipher.encrypt(chunk))
        output.write(cipher.digest())


def decrypt_file(key: bytes, source: str | Path, destination: str | Path, aad: bytes = b"") -> None:
    """Check and decrypt a file made by encrypt_file().

    Raises ValueError in the same cases as decrypt(). The tag can only be
    checked after the whole file is read, so the plaintext goes to a temporary
    file that becomes destination only if the check passes. On failure it is
    deleted and any existing destination is left unchanged.
    """
    with _atomic_write(destination) as output:
        with open(source, "rb") as file:
            remaining = os.fstat(file.fileno()).st_size - OVERHEAD
            if remaining < 0:
                raise ValueError(f"encrypted file must be at least {OVERHEAD} bytes")
            cipher = _new_cipher(key, file.read(GCM_NONCE_SIZE), aad)
            while remaining > 0:
                chunk = file.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise ValueError("encrypted file ended unexpectedly")
                output.write(cipher.decrypt(chunk))
                remaining -= len(chunk)
            cipher.verify(file.read(GCM_TAG_SIZE))


def _new_cipher(key: bytes, nonce: bytes, aad: bytes):
    if not isinstance(key, (bytes, bytearray, memoryview)):
        raise TypeError("key must be bytes")
    if len(key) not in KEY_SIZES:
        raise ValueError(f"AES key must be one of {KEY_SIZES} bytes, got {len(key)}")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=GCM_TAG_SIZE)
    cipher.update(aad)
    return cipher


@contextmanager
def _atomic_write(destination: str | Path) -> Iterator[BinaryIO]:
    """Yield a temporary file that replaces destination only if the block succeeds."""
    destination = Path(destination)
    fd, temp_name = tempfile.mkstemp(dir=destination.parent, prefix=".aes-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as file:
            yield file
        os.replace(temp_name, destination)
    except BaseException:
        Path(temp_name).unlink(missing_ok=True)
        raise
