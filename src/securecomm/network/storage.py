"""
storage.py - encrypting uploaded files on the server's disk (data at rest).

If someone steals the server's disk or folder, they should only see
ciphertext. The storage key is derived from a password with PBKDF2, so the
key itself is never written to disk.

File format on disk:  [ 12-byte nonce ][ 16-byte tag ][ ciphertext ]
The file name is used as GCM associated data, so if an attacker swaps
two encrypted files (renames a.txt.enc to b.txt.enc), loading fails.

Also returns a SHA-256 hash of each file so the client can check that what
it downloads is exactly what it uploaded (integrity, the hashing module).

Needs: nothing from other files. (When your teammates finish the AES,
hashing and key-management modules, you can swap the PyCryptodome calls
here for their functions.)
"""
import os
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

PBKDF2_ITERATIONS = 600_000


def sha256_hex(data: bytes) -> str:
    return SHA256.new(data).hexdigest()


def safe_name(filename: str) -> str:
    """Stop path tricks like '../../etc/passwd': keep only the last part of the name."""
    name = os.path.basename(filename)
    if not name or name.startswith("."):
        raise ValueError("invalid file name")
    return name


class SecureStorage:
    def __init__(self, folder: str, password: str):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

        # The salt is not secret; it just has to stay the same so we get the same key.
        salt_path = os.path.join(folder, ".salt")
        if os.path.exists(salt_path):
            with open(salt_path, "rb") as f:
                salt = f.read()
        else:
            salt = get_random_bytes(16)
            with open(salt_path, "wb") as f:
                f.write(salt)

        self.key = PBKDF2(password, salt, 32, count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)

    def _path(self, name: str) -> str:
        return os.path.join(self.folder, safe_name(name) + ".enc")

    def save(self, name: str, data: bytes) -> str:
        """Encrypt and store a file. Returns its SHA-256 hash."""
        name = safe_name(name)
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=get_random_bytes(12))  # fresh 12-byte nonce
        cipher.update(name.encode())                      # bind the ciphertext to its name
        ciphertext, tag = cipher.encrypt_and_digest(data)
        with open(self._path(name), "wb") as f:
            f.write(cipher.nonce + tag + ciphertext)
        return sha256_hex(data)

    def load(self, name: str) -> bytes:
        """Read and decrypt a file. Raises ValueError if it was modified on disk."""
        name = safe_name(name)
        with open(self._path(name), "rb") as f:
            blob = f.read()
        nonce, tag, ciphertext = blob[:12], blob[12:28], blob[28:]
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        cipher.update(name.encode())
        return cipher.decrypt_and_verify(ciphertext, tag)

    def list_files(self) -> list:
        return sorted(f[:-4] for f in os.listdir(self.folder) if f.endswith(".enc"))
