"""
storage.py - encrypting uploaded files on the server's disk (data at rest).

If someone steals the server's disk or folder, they should only see
ciphertext. The storage key is derived from a password with the key
management module's scrypt KDF (keygen.derive_key), so the key itself is
never written to disk; only the random salt is.

Each file is encrypted with the block cipher module (aes_cipher.encrypt,
AES-256-GCM), so the format on disk is that module's:
    [ 12-byte nonce ][ ciphertext ][ 16-byte tag ]
The file name is used as GCM associated data, so if an attacker swaps
two encrypted files (renames a.txt.enc to b.txt.enc), loading fails.

save() also returns the SHA-256 of the file (hashing module) so the client
can check that what the server stored is exactly what it uploaded.
"""
import os

from securecomm.block_cipher import aes_cipher
from securecomm.hashing.sha256 import sha256
from securecomm.key_management.keygen import SALT_SIZE, SCRYPT_N, derive_key


def safe_name(filename: str) -> str:
    """Stop path tricks like '../../etc/passwd': keep only the last part of the name."""
    name = os.path.basename(filename)
    if not name or name.startswith("."):
        raise ValueError("invalid file name")
    return name


class SecureStorage:
    def __init__(self, folder: str, password: str, *, scrypt_n: int = SCRYPT_N):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

        # The salt is not secret; it just has to stay the same so we get the same key.
        salt_path = os.path.join(folder, ".salt")
        if os.path.exists(salt_path):
            with open(salt_path, "rb") as f:
                salt = f.read()
        else:
            salt = os.urandom(SALT_SIZE)
            with open(salt_path, "wb") as f:
                f.write(salt)

        self.key, _ = derive_key(password, salt, n=scrypt_n)

    def _path(self, name: str) -> str:
        return os.path.join(self.folder, safe_name(name) + ".enc")

    def save(self, name: str, data: bytes) -> bytes:
        """Encrypt and store a file. Returns its 32-byte SHA-256 digest."""
        name = safe_name(name)
        blob = aes_cipher.encrypt(self.key, data, aad=name.encode())  # bound to its name
        with open(self._path(name), "wb") as f:
            f.write(blob)
        return sha256(data)

    def load(self, name: str) -> bytes:
        """Read and decrypt a file. Raises ValueError if it was modified on disk."""
        name = safe_name(name)
        with open(self._path(name), "rb") as f:
            blob = f.read()
        return aes_cipher.decrypt(self.key, blob, aad=name.encode())

    def list_files(self) -> list:
        return sorted(f[:-4] for f in os.listdir(self.folder) if f.endswith(".enc"))
