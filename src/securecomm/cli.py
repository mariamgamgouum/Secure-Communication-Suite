"""Command-line interface for the Secure Communication Suite."""

import argparse

from securecomm import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securecomm", description="Secure Communication Suite")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")
    # TODO: add subcommands, for example encrypt, decrypt, hash, keygen, register, login, serve, connect
    sub.add_parser("encrypt", help="encrypt a message or file (not implemented)")
    sub.add_parser("decrypt", help="decrypt a message or file (not implemented)")
    sub.add_parser("hash", help="hash a message or file (not implemented)")
    sub.add_parser("keygen", help="generate keys (not implemented)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    parser.error(f"'{args.command}' is not implemented yet")
    return 2
