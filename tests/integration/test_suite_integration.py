"""Integration tests: the modules working together through the PKI, the CLI and the network.

Each test crosses at least one module boundary, for example a certificate
signed by cert_auth and checked directly with rsa_cipher, or a file stored by
the server and decrypted with aes_cipher and the key from keygen.derive_key.
"""

import hashlib
import json
import threading
from pathlib import Path

import pytest

from securecomm import cli
from securecomm.block_cipher import aes_cipher
from securecomm.hashing.sha256 import sha256
from securecomm.key_management.key_store import InvalidPasswordError, KeyStore
from securecomm.key_management.keygen import derive_key
from securecomm.key_management.lifecycle import KeyUnusableError, revoke_key
from securecomm.network import pki
from securecomm.network.client import SecureClient
from securecomm.network.handshake import Authenticator
from securecomm.network.server import SecureServer
from securecomm.network.storage import SecureStorage
from securecomm.public_key import rsa_cipher

PASSPHRASE = "demo passphrase"
FAST_N = 2**14  # lower scrypt cost for the server storage in tests


@pytest.fixture(scope="module")
def pki_dir(tmp_path_factory):
    """A full demo PKI (CA, server, alice, bob) made once: RSA key generation is slow."""
    folder = tmp_path_factory.mktemp("pki")
    pki.create(["alice", "bob"], PASSPHRASE, folder)
    return folder


@pytest.fixture
def running_server(pki_dir, tmp_path):
    """Start a server on a free port with the PKI identities; return (server, storage folder)."""
    storage_dir = tmp_path / "server_files"
    server = SecureServer(
        "127.0.0.1", 0,
        SecureStorage(str(storage_dir), "storage pw", scrypt_n=FAST_N),
        pki.load_certificate(pki.SERVER_NAME, pki_dir),
        pki.load_private_key(pki.SERVER_NAME, PASSPHRASE, pki_dir),
        Authenticator(pki.load_ca_public_key(pki_dir), pki.CA_NAME, pki.load_revoked(pki_dir)),
    )
    server.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server, storage_dir
    server.stop()


def connect(server, pki_dir, user="alice"):
    client = SecureClient("127.0.0.1", server.port, pki.load_ca_public_key(pki_dir),
                          pki.CA_NAME, pki.SERVER_NAME)
    client.connect()
    ok = client.login(pki.load_certificate(user, pki_dir), pki.load_private_key(user, PASSPHRASE, pki_dir))
    return client, ok


# --- PKI: authentication + public key + key management --------------------------


def test_pki_private_keys_are_in_encrypted_keystores(pki_dir):
    for name in ("ca", "server", "alice", "bob"):
        raw = (pki_dir / f"{name}.keystore.json").read_bytes()
        assert b"PRIVATE KEY" not in raw
    assert not list(pki_dir.glob("*.pem.key"))


def test_pki_key_matches_certificate(pki_dir):
    cert = pki.load_certificate("alice", pki_dir)
    private_pem = pki.load_private_key("alice", PASSPHRASE, pki_dir)
    assert rsa_cipher.public_key_from_private(private_pem) == cert.public_key_pem.encode()


def test_certificate_signature_checks_with_public_key_module(pki_dir):
    cert = pki.load_certificate("alice", pki_dir)
    ca_public = pki.load_ca_public_key(pki_dir)
    assert rsa_cipher.verify(ca_public, cert.signed_bytes(), bytes.fromhex(cert.signature))


def test_wrong_passphrase_cannot_load_a_key(pki_dir):
    with pytest.raises(InvalidPasswordError):
        pki.load_private_key("alice", "wrong", pki_dir)


def test_key_revoked_in_keystore_cannot_be_loaded(pki_dir, tmp_path):
    pem, _ = rsa_cipher.generate_keypair()
    pki.save_private_key("carol", pem, PASSPHRASE, tmp_path)
    ks = KeyStore.open(PASSPHRASE, tmp_path / "carol.keystore.json")
    revoke_key(ks, ks.list_keys()[0]["id"])
    with pytest.raises(KeyUnusableError):
        pki.load_private_key("carol", PASSPHRASE, tmp_path)


# --- end to end over TCP ----------------------------------------------------------


def test_full_session_with_pki_identities(running_server, pki_dir):
    server, _ = running_server
    client, ok = connect(server, pki_dir)
    assert ok
    assert client.chat("hello") == "server got: hello"
    assert client.upload("report.txt", b"quarterly numbers")
    assert client.list_files() == ["report.txt"]
    assert client.download("report.txt") == b"quarterly numbers"
    client.close()


def test_two_users_share_the_server(running_server, pki_dir):
    server, _ = running_server
    alice, ok_a = connect(server, pki_dir, "alice")
    bob, ok_b = connect(server, pki_dir, "bob")
    assert ok_a and ok_b
    alice.upload("a.txt", b"from alice")
    assert bob.download("a.txt") == b"from alice"
    alice.close()
    bob.close()


def test_stored_file_is_aes_cipher_format_under_the_scrypt_key(running_server, pki_dir):
    server, storage_dir = running_server
    client, _ = connect(server, pki_dir)
    client.upload("notes.txt", b"at rest")
    client.close()
    salt = (storage_dir / ".salt").read_bytes()
    key, _ = derive_key("storage pw", salt, n=FAST_N)
    blob = (storage_dir / "notes.txt.enc").read_bytes()
    assert b"at rest" not in blob
    assert aes_cipher.decrypt(key, blob, aad=b"notes.txt") == b"at rest"


def test_server_reports_tampered_file_on_disk(running_server, pki_dir):
    server, storage_dir = running_server
    client, _ = connect(server, pki_dir)
    client.upload("ledger.txt", b"balance: 100")
    path = storage_dir / "ledger.txt.enc"
    data = bytearray(path.read_bytes())
    data[20] ^= 0x01
    path.write_bytes(bytes(data))
    with pytest.raises(RuntimeError, match="tampered"):
        client.download("ledger.txt")
    client.close()


def test_revoked_certificate_is_refused_by_a_new_server(pki_dir, tmp_path):
    folder = tmp_path / "pki-copy"
    folder.mkdir()
    for f in pki_dir.iterdir():
        (folder / f.name).write_bytes(f.read_bytes())
    pki.revoke("bob", folder)
    assert pki.load_certificate("bob", folder).serial in json.loads((folder / "revoked.json").read_text())

    auth = Authenticator(pki.load_ca_public_key(folder), pki.CA_NAME, pki.load_revoked(folder))
    server = SecureServer("127.0.0.1", 0, SecureStorage(str(tmp_path / "s"), "pw", scrypt_n=FAST_N),
                          pki.load_certificate(pki.SERVER_NAME, folder),
                          pki.load_private_key(pki.SERVER_NAME, PASSPHRASE, folder), auth)
    server.start()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _, ok_bob = connect(server, folder, "bob")
        alice, ok_alice = connect(server, folder, "alice")
        assert not ok_bob and ok_alice
        alice.close()
    finally:
        server.stop()


# --- CLI ------------------------------------------------------------------------------


@pytest.fixture
def password(monkeypatch):
    monkeypatch.setattr(cli, "getpass", lambda prompt="": "cli password")


def test_cli_hash_matches_hashlib(tmp_path, capsys):
    f = tmp_path / "msg.txt"
    f.write_bytes(b"abc")
    assert cli.main(["hash", str(f)]) == 0
    assert capsys.readouterr().out.split()[0] == hashlib.sha256(b"abc").hexdigest()


def test_cli_encrypt_decrypt_round_trip(tmp_path, password):
    src, enc, out = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "b.txt"
    src.write_bytes(b"secret file")
    assert cli.main(["encrypt", str(src), str(enc)]) == 0
    assert b"secret file" not in enc.read_bytes()
    assert cli.main(["decrypt", str(enc), str(out)]) == 0
    assert out.read_bytes() == b"secret file"


def test_cli_decrypt_rejects_tampered_file(tmp_path, password, capsys):
    src, enc, out = tmp_path / "a.txt", tmp_path / "a.enc", tmp_path / "b.txt"
    src.write_bytes(b"secret file")
    cli.main(["encrypt", str(src), str(enc)])
    data = bytearray(enc.read_bytes())
    data[-1] ^= 1
    enc.write_bytes(bytes(data))
    assert cli.main(["decrypt", str(enc), str(out)]) == 1
    assert "modified" in capsys.readouterr().err
    assert not out.exists()


def test_cli_keygen_stores_keys_in_keystore(tmp_path, password):
    path = tmp_path / "ks.json"
    assert cli.main(["keygen", "aes", "--keystore", str(path), "--label", "session"]) == 0
    ks = KeyStore.open("cli password", path)
    (meta,) = ks.list_keys()
    assert meta["type"] == "aes" and meta["label"] == "session"
    assert len(ks.load_key(meta["id"])) == 32


def test_cli_without_command_prints_help():
    assert cli.main([]) == 0


def test_hash_reported_by_server_is_the_hashing_module_digest(running_server, pki_dir):
    server, _ = running_server
    client, _ = connect(server, pki_dir)
    reply = client._request({"type": "upload", "filename": "x.bin", "data": "AAEC"})
    assert reply["sha256"] == sha256(b"\x00\x01\x02").hex()
    client.close()
