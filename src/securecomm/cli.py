"""Command-line interface for the Secure Communication Suite.

Every command is a thin layer over the suite's modules:

    securecomm hash FILE                    hashing (SHA-256)
    securecomm encrypt SRC DST              key derivation (scrypt) + block cipher (AES-GCM)
    securecomm decrypt SRC DST
    securecomm keygen {aes,rsa}             key generation + encrypted keystore
    securecomm keys                         list the keystore (key management)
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
"""Header of files made by `securecomm encrypt`: magic || 16-byte salt || aes_cipher blob."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securecomm", description="Secure Communication Suite")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("hash", help="print the SHA-256 of a file")
    p.add_argument("file")

    for name, verb in (("encrypt", "encrypt"), ("decrypt", "decrypt")):
        p = sub.add_parser(name, help=f"{verb} a file with a password (scrypt + AES-256-GCM)")
        p.add_argument("source")
        p.add_argument("destination")

    p = sub.add_parser("keygen", help="generate a key and store it in an encrypted keystore")
    p.add_argument("type", choices=("aes", "rsa"))
    p.add_argument("--bits", type=int, help="key size (AES: 128/192/256, RSA: 2048+)")
    p.add_argument("--label", default="")
    p.add_argument("--keystore", type=Path, help="keystore file (default data/keys/keystore.json)")

    p = sub.add_parser("keys", help="list the keys in a keystore")
    p.add_argument("--keystore", type=Path)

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
    handler = COMMANDS[args.command]
    try:
        return handler(args) or 0
    except KeyboardInterrupt:
        print()
        return 130
    except (OSError, ValueError) as error:  # includes keystore, PKI and crypto errors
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

    ks = KeyStore.open(getpass("Keystore password: "), args.keystore or DEFAULT_PATH)
    for meta in ks.list_keys():
        print(f"{meta['id'][:16]}  {meta['type']:<11}  {meta['status']:<7}  "
              f"expires={meta['expires'] or 'never'}  {meta['label']}")
    return 0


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
    "pki": cmd_pki,
    "server": cmd_server,
    "client": cmd_client,
}
