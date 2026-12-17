"""
pki.py - creates and loads the certificates the demo server and client use.

Run once before the demo:   python pki.py
It uses Person 1's CertificateAuthority to make, in iss/pki/ (git-ignored):
    ca_key.pem         the CA's private key, encrypted with the passphrase
    ca_public.pem      the CA's public key: every client trusts this
    server_cert.json   server_key.pem    the server's certificate and private key
    alice_cert.json    alice_key.pem     a user's certificate and private key
All private keys are encrypted with the passphrase you type (scrypt + AES).
"""
import sys
from getpass import getpass
from pathlib import Path

from Crypto.PublicKey import RSA

from securecomm.config import DATA_DIR
from securecomm.network.handshake import Certificate, CertificateAuthority, generate_keypair

PKI_DIR = DATA_DIR / "pki"
CA_NAME = "SecureComm CA"
SERVER_NAME = "server"


def protect(private_key_pem: bytes, passphrase: str) -> bytes:
    return RSA.import_key(private_key_pem).export_key(
        passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC")


def load_private_key(name: str, passphrase: str) -> bytes:
    """Decrypt <name>_key.pem. Raises ValueError if the passphrase is wrong."""
    return RSA.import_key((PKI_DIR / f"{name}_key.pem").read_bytes(), passphrase=passphrase).export_key()


def load_certificate(name: str) -> Certificate:
    return Certificate.from_json((PKI_DIR / f"{name}_cert.json").read_text())


def load_ca_public_key() -> bytes:
    return (PKI_DIR / "ca_public.pem").read_bytes()


def create(users, passphrase: str) -> None:
    PKI_DIR.mkdir(exist_ok=True)
    ca = CertificateAuthority(CA_NAME)
    (PKI_DIR / "ca_key.pem").write_bytes(ca.export_private_key(passphrase))
    (PKI_DIR / "ca_public.pem").write_bytes(ca.public_key_pem)

    for name in [SERVER_NAME, *users]:
        private_pem, public_pem = generate_keypair()
        cert = ca.issue_certificate(name, public_pem)
        (PKI_DIR / f"{name}_cert.json").write_text(cert.to_json())
        (PKI_DIR / f"{name}_key.pem").write_bytes(protect(private_pem, passphrase))
        print(f"issued certificate for {name} (serial {cert.serial})")


if __name__ == "__main__":
    users = sys.argv[1:] or ["alice"]
    create(users, getpass("Passphrase to protect the private keys: "))
    print(f"done: files are in {PKI_DIR}")
