"""
pki.py - creates and loads the certificates the demo server and client use.

Run once before the demo:   securecomm pki init [user ...]
It uses the authentication module's CertificateAuthority to make, in
data/pki/ (git-ignored):

    ca_public.pem            the CA's public key: every client trusts this
    <name>_cert.json         a certificate signed by the CA ("server", "alice", ...)
    <name>.keystore.json     that identity's private key, in a key management
                             keystore (scrypt + AES-256-GCM) locked by a passphrase
    ca.keystore.json         the CA's private key, in the same kind of keystore
    revoked.json             serial numbers of revoked certificates

Private keys therefore never touch the disk unencrypted, and the key
management lifecycle rules apply: a key that is revoked or expired in its
keystore cannot be loaded for use.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from securecomm.config import DATA_DIR
from securecomm.key_management.key_store import KeyStore
from securecomm.key_management.lifecycle import load_usable_key, usable_keys
from securecomm.network.handshake import Certificate, CertificateAuthority, generate_keypair

PKI_DIR = DATA_DIR / "pki"
CA_NAME = "SecureComm CA"
SERVER_NAME = "server"
CA_KEY = "ca"
VALID_DAYS = 365


def _keystore_path(name: str, folder: Path) -> Path:
    return folder / f"{name}.keystore.json"


def save_private_key(name: str, private_pem: bytes, passphrase: str, folder: Path = PKI_DIR) -> str:
    """Store a private key in a new keystore for name. Returns the key id."""
    ks = KeyStore.create(passphrase, _keystore_path(name, folder))
    expires = None if name == CA_KEY else _now() + timedelta(days=VALID_DAYS)
    return ks.store_key(private_pem, {"label": f"{name} identity key", "expires": expires})


def load_private_key(name: str, passphrase: str, folder: Path = PKI_DIR) -> bytes:
    """Open name's keystore and return its active private key.

    Raises InvalidPasswordError on a wrong passphrase and KeyUnusableError
    (lifecycle) if the key has been revoked or has expired.
    """
    ks = KeyStore.open(passphrase, _keystore_path(name, folder))
    active = usable_keys(ks, "rsa-private")
    if not active:
        # No usable key: let the lifecycle module explain why (revoked / expired).
        keys = [k for k in ks.list_keys() if k["type"] == "rsa-private"]
        if not keys:
            raise FileNotFoundError(f"no private key in {ks.path}")
        return load_usable_key(ks, keys[0]["id"])
    return load_usable_key(ks, active[0]["id"])


def load_certificate(name: str, folder: Path = PKI_DIR) -> Certificate:
    return Certificate.from_json((folder / f"{name}_cert.json").read_text())


def load_ca_public_key(folder: Path = PKI_DIR) -> bytes:
    return (folder / "ca_public.pem").read_bytes()


def load_revoked(folder: Path = PKI_DIR) -> set:
    path = folder / "revoked.json"
    return set(json.loads(path.read_text())) if path.exists() else set()


def create(users, passphrase: str, folder: Path = PKI_DIR) -> None:
    """Create the CA and a certificate + keystore for the server and each user."""
    folder.mkdir(parents=True, exist_ok=True)
    if (folder / "ca_public.pem").exists():
        raise FileExistsError(f"a PKI already exists in {folder}; delete it to start again")
    ca_private_pem, _ = generate_keypair()
    ca = CertificateAuthority(CA_NAME, ca_private_pem)
    save_private_key(CA_KEY, ca_private_pem, passphrase, folder)
    (folder / "ca_public.pem").write_bytes(ca.public_key_pem)
    for name in [SERVER_NAME, *users]:
        _issue(ca, name, passphrase, folder)


def add_user(name: str, ca_passphrase: str, passphrase: str, folder: Path = PKI_DIR) -> Certificate:
    """Issue a certificate for a new user, signed by the existing CA."""
    if (folder / f"{name}_cert.json").exists():
        raise FileExistsError(f"{name} already has a certificate")
    ca = CertificateAuthority(CA_NAME, load_private_key(CA_KEY, ca_passphrase, folder))
    return _issue(ca, name, passphrase, folder)


def revoke(name: str, folder: Path = PKI_DIR) -> str:
    """Add name's certificate serial to revoked.json. Returns the serial."""
    serial = load_certificate(name, folder).serial
    revoked = load_revoked(folder) | {serial}
    (folder / "revoked.json").write_text(json.dumps(sorted(revoked), indent=2))
    return serial


def _issue(ca: CertificateAuthority, name: str, passphrase: str, folder: Path) -> Certificate:
    private_pem, public_pem = generate_keypair()
    cert = ca.issue_certificate(name, public_pem, valid_days=VALID_DAYS)
    (folder / f"{name}_cert.json").write_text(cert.to_json())
    save_private_key(name, private_pem, passphrase, folder)
    print(f"issued certificate for {name} (serial {cert.serial})")
    return cert


def _now() -> datetime:
    return datetime.now(timezone.utc)
