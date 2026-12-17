"""Command-line interface for the Secure Communication Suite.

Every command is a thin layer over the suite's modules:

    securecomm hash FILE                    hashing (SHA-256)
    securecomm encrypt SRC DST              key derivation (scrypt) + block cipher (AES-GCM)
    securecomm decrypt SRC DST              (or --user U --key K: a key from U's keystore)
    securecomm keygen {aes,rsa}             key generation + encrypted keystore
    securecomm keys                         list the keystore (key management)
    securecomm export-key USER              share USER's public key as a signed bundle
    securecomm import-key USER BUNDLE       check a partner's bundle and store their key
    securecomm send-key USER PEER           new AES session key, wrapped for PEER and signed
    securecomm receive-key USER FILE        check and unwrap a session key sent to USER
    securecomm pki init [USER ...]          certificate authority + user certificates
    securecomm pki add-user NAME
    securecomm pki revoke NAME
    securecomm server                       secure server (internet services security)
    securecomm client [USER]                secure client

Passwords are always read with getpass, never from the command line, so they
do not end up in the shell history or the process list.
"""

import argparse
import sys
from getpass import getpass
from pathlib import Path

from securecomm import __version__
from securecomm.config import DATA_DIR, DEFAULT_HOST, DEFAULT_PORT

ENCRYPTED_FILE_MAGIC = b"SCF1"
"""Header of password-encrypted files: magic || 16-byte salt || aes_cipher blob."""

KEY_FILE_MAGIC = b"SCK1"
"""Header of files encrypted with a stored key: magic || aes_cipher blob."""

KEY_TRANSFER_CONTEXT = b"securecomm-key-transfer:v1:"
"""Prefix of the sender's signature on a wrapped session key file."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securecomm", description="Secure Communication Suite")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("hash", help="print the SHA-256 of a file")
    p.add_argument("file")

    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name, help=f"{name} a file with AES-256-GCM, using a password "
                                      "or (--user/--key) a key from a user's keystore")
        p.add_argument("source")
        p.add_argument("destination")
        p.add_argument("--user", help="use a key from this user's keystore (data/pki/USER.keystore.json)")
        p.add_argument("--key", help="label or id of the AES key, e.g. 'session with bob'")

    p = sub.add_parser("keygen", help="generate a key and store it in an encrypted keystore")
    p.add_argument("type", choices=("aes", "rsa"))
    p.add_argument("--bits", type=int, help="key size (AES: 128/192/256, RSA: 2048+)")
    p.add_argument("--label", default="")
    p.add_argument("--keystore", type=Path, help="keystore file (default data/keys/keystore.json)")

    p = sub.add_parser("keys", help="list the keys in a keystore")
    p.add_argument("--keystore", type=Path)
    p.add_argument("--user", help="list USER's PKI keystore instead")

    p = sub.add_parser("export-key", help="write USER's public key as a signed key bundle")
    p.add_argument("user")
    p.add_argument("--out", type=Path, help="bundle file (default USER.pubkey.json)")

    p = sub.add_parser("import-key", help="verify a partner's key bundle and store it in USER's keystore")
    p.add_argument("user")
    p.add_argument("bundle", type=Path)
    p.add_argument("--fingerprint", help="fingerprint read out by the owner; "
                                         "without it the key must match the owner's CA certificate")

    p = sub.add_parser("send-key", help="create an AES session key for PEER, wrapped with PEER's public key")
    p.add_argument("user", help="you (the sender)")
    p.add_argument("peer", help="the recipient, whose key you imported with import-key")
    p.add_argument("--out", type=Path, help="file to send (default USER-to-PEER.key.json)")

    p = sub.add_parser("receive-key", help="verify and unwrap a session key sent to USER")
    p.add_argument("user", help="you (the recipient)")
    p.add_argument("file", type=Path)

    p = sub.add_parser("pki", help="manage the demo certificate authority")
    pki_sub = p.add_subparsers(dest="pki_command", required=True)
    q = pki_sub.add_parser("init", help="create the CA, the server certificate and user certificates")
    q.add_argument("users", nargs="*", default=["alice"])
    q = pki_sub.add_parser("add-user", help="issue a certificate for one more user")
    q.add_argument("name")
    q = pki_sub.add_parser("revoke", help="revoke a user's certificate")
    q.add_argument("name")

    p = sub.add_parser("server", help="run the secure server")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--storage", type=Path, default=DATA_DIR / "server_files",
                   help="folder for the server's encrypted files")

    p = sub.add_parser("client", help="connect to the secure server")
    p.add_argument("user", nargs="?", default="alice")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    from securecomm.key_management.key_store import KeyStoreError

    handler = COMMANDS[args.command]
    try:
        return handler(args) or 0
    except KeyboardInterrupt:
        print()
        return 130
    except (OSError, ValueError, KeyStoreError) as error:  # file, crypto, keystore and bundle errors
        print(f"error: {error}", file=sys.stderr)
        return 1


# --- hashing and file encryption ----------------------------------------------


def cmd_hash(args) -> int:
    from securecomm.hashing.sha256 import hash_file

    print(f"{hash_file(args.file).hex()}  {args.file}")
    return 0


def cmd_encrypt(args) -> int:
    from securecomm.block_cipher import aes_cipher
    from securecomm.key_management.keygen import derive_key

    if args.key or args.user:
        key = _stored_aes_key(args)
        data = Path(args.source).read_bytes()
        Path(args.destination).write_bytes(KEY_FILE_MAGIC + aes_cipher.encrypt(key, data, aad=KEY_FILE_MAGIC))
        print(f"encrypted {args.source} -> {args.destination} with key '{args.key}'")
        return 0

    password = _new_password("Password: ")
    key, salt = derive_key(password)
    data = Path(args.source).read_bytes()
    blob = aes_cipher.encrypt(key, data, aad=ENCRYPTED_FILE_MAGIC + salt)
    Path(args.destination).write_bytes(ENCRYPTED_FILE_MAGIC + salt + blob)
    print(f"encrypted {args.source} -> {args.destination}")
    return 0


def cmd_decrypt(args) -> int:
    from securecomm.block_cipher import aes_cipher
    from securecomm.key_management.keygen import SALT_SIZE, derive_key

    raw = Path(args.source).read_bytes()
    if raw[: len(KEY_FILE_MAGIC)] == KEY_FILE_MAGIC:
        if not (args.key and args.user):
            raise ValueError(f"{args.source} was encrypted with a stored key; pass --user and --key")
        try:
            data = aes_cipher.decrypt(_stored_aes_key(args), raw[len(KEY_FILE_MAGIC):], aad=KEY_FILE_MAGIC)
        except ValueError:
            raise ValueError("wrong key, or the file was modified") from None
        Path(args.destination).write_bytes(data)
        print(f"decrypted {args.source} -> {args.destination}")
        return 0

    header_size = len(ENCRYPTED_FILE_MAGIC) + SALT_SIZE
    if raw[: len(ENCRYPTED_FILE_MAGIC)] != ENCRYPTED_FILE_MAGIC or len(raw) < header_size:
        raise ValueError(f"{args.source} was not made by `securecomm encrypt`")
    salt = raw[len(ENCRYPTED_FILE_MAGIC) : header_size]
    key, _ = derive_key(getpass("Password: "), salt)
    try:
        data = aes_cipher.decrypt(key, raw[header_size:], aad=raw[:header_size])
    except ValueError:
        raise ValueError("wrong password, or the file was modified") from None
    Path(args.destination).write_bytes(data)
    print(f"decrypted {args.source} -> {args.destination}")
    return 0


# --- key management -------------------------------------------------------------


def _open_or_create_keystore(path: Path | None):
    from securecomm.key_management.key_store import DEFAULT_PATH, KeyStore

    path = path or DEFAULT_PATH
    if path.exists():
        return KeyStore.open(getpass("Keystore password: "), path)
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"creating a new keystore at {path}")
    return KeyStore.create(_new_password("New keystore password: "), path)


def cmd_keygen(args) -> int:
    from securecomm.key_management.keygen import generate_aes_key, generate_rsa_keypair

    ks = _open_or_create_keystore(args.keystore)
    if args.type == "aes":
        key = generate_aes_key(args.bits or 256)
    else:
        print("generating RSA key pair (hand-written RSA, a few seconds)...")
        key, _ = generate_rsa_keypair(args.bits or 2048)
    key_id = ks.store_key(key, {"label": args.label})
    print(f"stored {args.type} key {key_id}")
    return 0


def cmd_keys(args) -> int:
    from securecomm.key_management.key_store import DEFAULT_PATH, KeyStore

    if args.user:
        ks = _user_keystore(args.user)
    else:
        ks = KeyStore.open(getpass("Keystore password: "), args.keystore or DEFAULT_PATH)
    for meta in ks.list_keys():
        print(f"{meta['id'][:16]}  {meta['type']:<11}  {meta['status']:<7}  "
              f"expires={meta['expires'] or 'never'}  {meta['label']}")
    return 0


# --- sharing keys with a partner (key distribution) -----------------------------
#
# Each user's PKI keystore (data/pki/USER.keystore.json) holds their RSA identity
# key. A partner's public key is shared as a signed bundle and checked before it is
# stored; a session key is then wrapped with that public key and signed by the
# sender, so only the partner can unwrap it and they know who sent it.


def cmd_export_key(args) -> int:
    from securecomm.key_management import distribution

    ks = _user_keystore(args.user)
    key_id = _identity_key_id(ks)
    out = args.out or Path(f"{args.user}.pubkey.json")
    out.write_bytes(distribution.create_key_bundle(ks, key_id, owner=args.user))
    print(f"wrote {out}")
    print(f"fingerprint: {distribution.format_fingerprint(key_id)}")
    print("Send the file to your partner; they can check this fingerprint with you by phone.")
    return 0


def cmd_import_key(args) -> int:
    from securecomm.authentication.cert_auth import AuthenticationError, verify_certificate
    from securecomm.key_management import distribution
    from securecomm.key_management.key_store import compute_key_id
    from securecomm.network import pki

    bundle = args.bundle.read_bytes()
    owner = distribution.verify_key_bundle(bundle)["owner"] if args.fingerprint is None else None
    if args.fingerprint is not None:
        expected, how = args.fingerprint, "the fingerprint you entered"
    else:
        # No fingerprint: the key must be the one in the owner's CA-signed certificate.
        try:
            cert = pki.load_certificate(owner, pki.PKI_DIR)
        except FileNotFoundError:
            raise ValueError(f"no certificate for {owner!r}; pass --fingerprint instead") from None
        try:
            verify_certificate(cert, pki.load_ca_public_key(pki.PKI_DIR), pki.CA_NAME,
                               pki.load_revoked(pki.PKI_DIR))
        except AuthenticationError as error:
            raise ValueError(f"{owner}'s certificate is not valid: {error}") from None
        expected, how = compute_key_id(cert.public_key_pem.encode()), f"{owner}'s CA certificate"

    ks = _user_keystore(args.user)
    key_id = distribution.import_key_bundle(ks, bundle, expected_fingerprint=expected)
    label = ks.get_meta(key_id)["label"]
    print(f"imported {label}'s public key {distribution.format_fingerprint(key_id)} (matches {how})")
    return 0


def cmd_send_key(args) -> int:
    import base64
    import json

    from securecomm.key_management import distribution
    from securecomm.key_management.lifecycle import load_usable_key
    from securecomm.public_key import rsa_cipher

    ks = _user_keystore(args.user)
    peer_key_id = _find_key(ks, args.peer, "rsa-public")
    session_key, wrapped = distribution.wrap_session_key(ks, peer_key_id)
    session_id = ks.store_key(session_key, {"label": f"session with {args.peer}"})

    transfer = {"version": 1, "from": args.user, "to": args.peer,
                "recipient_key_id": peer_key_id, "wrapped": base64.b64encode(wrapped).decode()}
    signature = rsa_cipher.sign(load_usable_key(ks, _identity_key_id(ks)), _transfer_bytes(transfer))
    transfer["signature"] = base64.b64encode(signature).decode()

    out = args.out or Path(f"{args.user}-to-{args.peer}.key.json")
    out.write_text(json.dumps(transfer, indent=2))
    print(f"new AES-256 session key {session_id[:16]}... stored as 'session with {args.peer}'")
    print(f"wrote {out}: send it to {args.peer}")
    return 0


def cmd_receive_key(args) -> int:
    import base64
    import binascii
    import json

    from securecomm.key_management import distribution
    from securecomm.public_key import rsa_cipher

    try:
        transfer = json.loads(args.file.read_text())
        signature = base64.b64decode(transfer.pop("signature"), validate=True)
        wrapped = base64.b64decode(transfer["wrapped"], validate=True)
        sender, recipient, recipient_key_id = transfer["from"], transfer["to"], transfer["recipient_key_id"]
    except (ValueError, KeyError, TypeError, AttributeError, binascii.Error):
        raise ValueError(f"{args.file} is not a key file made by send-key") from None
    if recipient != args.user:
        raise ValueError(f"this key was sent to {recipient!r}, not {args.user!r}")

    ks = _user_keystore(args.user)
    sender_key_id = _find_key(ks, sender, "rsa-public")
    sender_public = distribution.export_public_key(ks, sender_key_id)
    if not rsa_cipher.verify(sender_public, _transfer_bytes(transfer), signature):
        raise ValueError(f"signature check failed: this file was not signed by {sender}'s key")
    own_key_id = _identity_key_id(ks)
    if recipient_key_id != own_key_id:
        raise ValueError("this key was wrapped for a different key of yours")

    session_key = distribution.unwrap_session_key(ks, own_key_id, wrapped, store=True,
                                                  label=f"session with {sender}")
    print(f"signature from {sender} verified; session key stored as 'session with {sender}'")
    print(f"(the same key as {sender}'s, id {_key_id_of(session_key)[:16]}...)")
    return 0


def _transfer_bytes(fields: dict) -> bytes:
    import json

    return KEY_TRANSFER_CONTEXT + json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


def _user_keystore(user: str):
    from securecomm.key_management.key_store import KeyStore
    from securecomm.network import pki

    path = pki.PKI_DIR / f"{user}.keystore.json"
    if not path.exists():
        raise FileNotFoundError(f"no keystore for {user!r} at {path}; run `securecomm pki init` or `pki add-user`")
    return KeyStore.open(getpass(f"Passphrase for {user}'s keystore: "), path)


def _identity_key_id(ks) -> str:
    from securecomm.key_management.lifecycle import usable_keys

    keys = usable_keys(ks, "rsa-private")
    if not keys:
        raise ValueError(f"{ks.path} has no usable RSA private key")
    return keys[0]["id"]


def _find_key(ks, ref: str, key_type: str) -> str:
    """Return the id of the newest usable key of key_type whose label is ref, or whose id starts with ref."""
    from securecomm.key_management.lifecycle import usable_keys

    matches = [m for m in usable_keys(ks, key_type)
               if m["label"] == ref or (len(ref) >= 8 and m["id"].startswith(ref.lower()))]
    if not matches:
        raise ValueError(f"no usable {key_type} key called {ref!r} in {ks.path}")
    return max(matches, key=lambda m: m["created"])["id"]


def _key_id_of(key: bytes) -> str:
    from securecomm.key_management.key_store import compute_key_id

    return compute_key_id(key)


def _stored_aes_key(args) -> bytes:
    from securecomm.key_management.lifecycle import load_usable_key

    if not (args.user and args.key):
        raise ValueError("--user and --key go together")
    ks = _user_keystore(args.user)
    return load_usable_key(ks, _find_key(ks, args.key, "aes"))


# --- PKI, server, client --------------------------------------------------------


def cmd_pki(args) -> int:
    from securecomm.network import pki

    if args.pki_command == "init":
        print("Generating the CA and certificates (hand-written RSA, a few seconds per key)...")
        pki.create(args.users, _new_password("Passphrase to protect the private keys: "))
        print(f"done: files are in {pki.PKI_DIR}")
    elif args.pki_command == "add-user":
        ca_pass = getpass("CA passphrase: ")
        pki.add_user(args.name, ca_pass, _new_password(f"Passphrase for {args.name}'s key: "))
    elif args.pki_command == "revoke":
        print(f"revoked {args.name} (serial {pki.revoke(args.name)}); restart the server to apply")
    return 0


def cmd_server(args) -> int:
    from securecomm.network import pki
    from securecomm.network.handshake import Authenticator
    from securecomm.network.server import SecureServer
    from securecomm.network.storage import SecureStorage

    server_key = pki.load_private_key(pki.SERVER_NAME, getpass("Server key passphrase: "))
    storage = SecureStorage(str(args.storage), getpass("Storage password: "))
    authenticator = Authenticator(pki.load_ca_public_key(), pki.CA_NAME, pki.load_revoked())
    server = SecureServer(args.host, args.port, storage, pki.load_certificate(pki.SERVER_NAME),
                          server_key, authenticator)
    server.start()
    print(f"Secure server listening on {args.host}:{server.port} (Ctrl+C to stop)")
    try:
        server.serve_forever()
    finally:
        server.stop()
    return 0


def cmd_client(args) -> int:
    from securecomm.network import pki
    from securecomm.network.client import SecureClient

    private_key = pki.load_private_key(args.user, getpass(f"Passphrase for {args.user}'s key: "))
    client = SecureClient(args.host, args.port, pki.load_ca_public_key(), pki.CA_NAME, pki.SERVER_NAME)
    client.connect()
    if not client.login(pki.load_certificate(args.user), private_key):
        print("login failed", file=sys.stderr)
        return 1
    print(f"logged in as {args.user}")
    print("commands: chat <text> | upload <path> | download <name> | list | quit")
    while True:
        try:
            cmd, _, arg = input("> ").strip().partition(" ")
        except EOFError:
            cmd = "quit"
        try:
            if cmd == "chat":
                print(client.chat(arg))
            elif cmd == "upload":
                path = Path(arg)
                print("uploaded, hash verified:", client.upload(path.name, path.read_bytes()))
            elif cmd == "download":
                data = client.download(arg)
                out = Path("downloaded_" + Path(arg).name)
                out.write_bytes(data)
                print(f"saved {out} ({len(data)} bytes, hash verified)")
            elif cmd == "list":
                print(client.list_files())
            elif cmd == "quit":
                client.close()
                return 0
            elif cmd:
                print("unknown command")
        except (OSError, RuntimeError) as error:
            print(f"error: {error}")


def _new_password(prompt: str) -> str:
    password = getpass(prompt)
    if password != getpass("Repeat it: "):
        raise ValueError("the two entries do not match")
    return password


COMMANDS = {
    "hash": cmd_hash,
    "encrypt": cmd_encrypt,
    "decrypt": cmd_decrypt,
    "keygen": cmd_keygen,
    "keys": cmd_keys,
    "export-key": cmd_export_key,
    "import-key": cmd_import_key,
    "send-key": cmd_send_key,
    "receive-key": cmd_receive_key,
    "pki": cmd_pki,
    "server": cmd_server,
    "client": cmd_client,
}
