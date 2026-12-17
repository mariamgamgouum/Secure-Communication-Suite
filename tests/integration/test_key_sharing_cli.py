"""Integration tests for sharing keys with a partner through the CLI (user story 2).

alice and bob each have a PKI keystore. alice exports her public key, bob
imports it (checked against alice's CA certificate or a fingerprint), and the
reverse. alice then sends bob a new AES session key wrapped with bob's public
key and signed with hers, and both encrypt/decrypt with it.
"""

import json
import shutil

import pytest

from securecomm import cli
from securecomm.key_management import distribution
from securecomm.key_management.key_store import KeyStore
from securecomm.network import pki

PASSPHRASE = "pki pass"


@pytest.fixture(scope="module")
def base_pki(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pki")
    pki.create(["alice", "bob", "mallory"], PASSPHRASE, folder)
    return folder


@pytest.fixture
def env(base_pki, tmp_path, monkeypatch):
    """A fresh copy of the PKI for each test, with the CLI pointed at it."""
    folder = tmp_path / "pki"
    shutil.copytree(base_pki, folder)
    monkeypatch.setattr(pki, "PKI_DIR", folder)
    monkeypatch.setattr(cli, "getpass", lambda prompt="": PASSPHRASE)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def run(*args):
    return cli.main([str(a) for a in args])


def exchange_public_keys():
    assert run("export-key", "alice") == 0
    assert run("export-key", "bob") == 0
    assert run("import-key", "bob", "alice.pubkey.json") == 0
    assert run("import-key", "alice", "bob.pubkey.json") == 0


def labels(user):
    ks = KeyStore.open(PASSPHRASE, pki.PKI_DIR / f"{user}.keystore.json")
    return {m["label"]: m for m in ks.list_keys()}


def test_full_key_sharing_flow(env, capsys):
    exchange_public_keys()
    assert run("send-key", "alice", "bob") == 0
    assert run("receive-key", "bob", "alice-to-bob.key.json") == 0

    alice_key, bob_key = labels("alice")["session with bob"], labels("bob")["session with alice"]
    assert alice_key["id"] == bob_key["id"]  # the same AES key, held by both

    (env / "msg.txt").write_bytes(b"meet at 10")
    assert run("encrypt", "msg.txt", "msg.enc", "--user", "alice", "--key", "session with bob") == 0
    assert b"meet at 10" not in (env / "msg.enc").read_bytes()
    assert run("decrypt", "msg.enc", "out.txt", "--user", "bob", "--key", "session with alice") == 0
    assert (env / "out.txt").read_bytes() == b"meet at 10"


def test_import_with_matching_fingerprint(env, capsys):
    run("export-key", "alice")
    fingerprint = capsys.readouterr().out.split("fingerprint: ")[1].splitlines()[0]
    assert run("import-key", "bob", "alice.pubkey.json", "--fingerprint", fingerprint) == 0


def test_import_with_wrong_fingerprint_is_refused(env, capsys):
    run("export-key", "alice")
    assert run("import-key", "bob", "alice.pubkey.json", "--fingerprint", "0" * 32) == 1
    assert "fingerprint" in capsys.readouterr().err
    assert "alice" not in labels("bob")


def test_edited_bundle_is_refused(env, capsys):
    run("export-key", "alice")
    bundle = json.loads((env / "alice.pubkey.json").read_text())
    bundle["owner"] = "admin"
    (env / "edited.json").write_text(json.dumps(bundle))
    assert run("import-key", "bob", "edited.json") == 1
    assert "signature" in capsys.readouterr().err


def test_validly_signed_bundle_claiming_another_owner_is_refused(env, capsys):
    """mallory signs a correct bundle for her own key but names alice as the owner.

    The bundle's signature is valid, so only the check against alice's CA
    certificate (a different key) can catch it.
    """
    ks = KeyStore.open(PASSPHRASE, pki.PKI_DIR / "mallory.keystore.json")
    mallory_id = cli._identity_key_id(ks)
    (env / "fake.json").write_bytes(distribution.create_key_bundle(ks, mallory_id, owner="alice"))
    assert distribution.verify_key_bundle((env / "fake.json").read_bytes())["owner"] == "alice"
    assert run("import-key", "bob", "fake.json") == 1
    assert "fingerprint does not match" in capsys.readouterr().err
    assert "alice" not in labels("bob")


def test_revoked_owner_key_is_refused(env, capsys):
    run("export-key", "alice")
    pki.revoke("alice", pki.PKI_DIR)
    assert run("import-key", "bob", "alice.pubkey.json") == 1
    assert "revoked" in capsys.readouterr().err


def test_receive_rejects_a_tampered_key_file(env, capsys):
    exchange_public_keys()
    run("send-key", "alice", "bob")
    transfer = json.loads((env / "alice-to-bob.key.json").read_text())
    transfer["from"] = "mallory"  # pretend someone else sent it
    (env / "alice-to-bob.key.json").write_text(json.dumps(transfer))
    assert run("receive-key", "bob", "alice-to-bob.key.json") == 1
    assert "session with mallory" not in labels("bob")


def test_receive_rejects_a_forged_signature(env, capsys):
    exchange_public_keys()
    run("send-key", "alice", "bob")
    transfer = json.loads((env / "alice-to-bob.key.json").read_text())
    signature = bytearray(transfer["signature"].encode())
    signature[10] = ord("A") if signature[10] != ord("A") else ord("B")
    transfer["signature"] = signature.decode()
    (env / "alice-to-bob.key.json").write_text(json.dumps(transfer))
    assert run("receive-key", "bob", "alice-to-bob.key.json") == 1
    assert "signature" in capsys.readouterr().err


def test_key_file_for_someone_else_is_refused(env, capsys):
    exchange_public_keys()
    run("send-key", "alice", "bob")
    assert run("receive-key", "alice", "alice-to-bob.key.json") == 1
    assert "sent to 'bob'" in capsys.readouterr().err


def test_send_needs_the_partner_key_first(env, capsys):
    assert run("send-key", "alice", "bob") == 1
    assert "no usable rsa-public key called 'bob'" in capsys.readouterr().err


def test_decrypt_with_the_wrong_key_fails(env, capsys):
    exchange_public_keys()
    run("send-key", "alice", "bob")
    run("receive-key", "bob", "alice-to-bob.key.json")
    run("send-key", "bob", "alice")  # a second, different session key
    (env / "m.txt").write_bytes(b"x")
    run("encrypt", "m.txt", "m.enc", "--user", "alice", "--key", "session with bob")
    assert run("decrypt", "m.enc", "o.txt", "--user", "bob", "--key", "session with alice") == 1
    assert "wrong key" in capsys.readouterr().err


def test_keys_lists_a_users_keystore(env, capsys):
    exchange_public_keys()
    capsys.readouterr()
    assert run("keys", "--user", "bob") == 0
    out = capsys.readouterr().out
    assert "rsa-private" in out and "rsa-public" in out and "alice" in out
