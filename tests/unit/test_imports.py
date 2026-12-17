import importlib

import pytest

MODULES = [
    "securecomm",
    "securecomm.cli",
    "securecomm.config",
    "securecomm.block_cipher.aes_cipher",
    "securecomm.public_key.rsa_cipher",
    "securecomm.hashing.sha256",
    "securecomm.key_management.key_store",
    "securecomm.authentication.cert_auth",
    "securecomm.network.channel",
    "securecomm.network.handshake",
    "securecomm.network.server",
    "securecomm.network.client",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    importlib.import_module(name)


def test_cli_help_exits_cleanly():
    from securecomm.cli import main

    assert main([]) == 0
