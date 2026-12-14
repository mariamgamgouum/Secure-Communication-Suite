"""Block cipher module: AES symmetric encryption."""

from securecomm.block_cipher.aes_cipher import decrypt, decrypt_file, encrypt, encrypt_file

__all__ = ["encrypt", "decrypt", "encrypt_file", "decrypt_file"]
