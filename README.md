# Secure Communication Suite

CSE461 (Cryptography and Security) group project: a Python application that combines symmetric and
asymmetric encryption, hashing, key management and authentication to protect data in transit and at rest.

## Modules

| Spec module | Package | Approach |
| --- | --- | --- |
| Block Cipher | `securecomm.block_cipher` | AES-GCM (`pycryptodome`) |
| Public Key Cryptosystem | `securecomm.public_key` | Textbook RSA written by hand (Miller-Rabin primes, CRT) with PKCS #1 v1.5 framing, for key exchange and signatures ([guide](docs/modules/public-key.md)) |
| Hashing | `securecomm.hashing` | SHA-256 digests, file hashing, constant-time integrity checks |
| Key Management | `securecomm.key_management` | AES/RSA key generation, scrypt + AES-GCM encrypted keystore under `data/keys/`, distribution ([guide](docs/modules/key-management.md)) |
| Authentication | `securecomm.authentication` | Certificate-based: a small CA signs user certificates; login is a signed random challenge |
| Internet Services Security | `securecomm.network` | Certificate-checked handshake, AES-GCM channel and encrypted file storage over TCP, built on the other modules ([guide](docs/modules/internet-services.md)) |

`securecomm.cli` is the command-line entry point and `securecomm.config` holds shared constants.

## Project layout

```
src/securecomm/      application package (one subpackage per spec module)
tests/unit/          unit tests per module
tests/integration/   end-to-end tests across modules (Phase 4)
tests/security/      negative tests: tampering, wrong keys, bad passwords
docs/modules/        developer guides per module
docs/report/         phase deliverables and the final report
scripts/             helper scripts (demos, key generation)
data/keys/           local key storage, git-ignored
```

## Setup

Requires Python 3.10 or newer.

```powershell
python -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## Usage

```powershell
securecomm --help
```

| Command | What it does |
| --- | --- |
| `securecomm hash FILE` | SHA-256 of a file |
| `securecomm encrypt SRC DST` / `decrypt SRC DST` | Password-based file encryption (scrypt + AES-256-GCM) |
| `securecomm keygen aes\|rsa` / `securecomm keys` | Generate keys into, and list, the encrypted keystore |
| `securecomm export-key` / `import-key` / `send-key` / `receive-key` | Share a public key and an AES session key with a partner ([walkthrough](docs/modules/key-management.md#sharing-a-key-with-a-partner-from-the-command-line)) |
| `securecomm encrypt/decrypt ... --user U --key K` | Encrypt with a key from U's keystore, such as a shared session key |
| `securecomm pki init [USER ...]` / `add-user` / `revoke` | Demo certificate authority and user certificates |
| `securecomm server` | Run the secure server |
| `securecomm client [USER]` | Connect to it as USER |

### Running the server and client

```powershell
securecomm pki init alice bob
```

```powershell
securecomm server
```

Then, in a second terminal:

```powershell
securecomm client alice
```

At the `>` prompt: `chat <text>`, `upload <path>`, `list`, `download <name>`, `quit`.
See the [internet services guide](docs/modules/internet-services.md) for details.

## Running tests

```powershell
pytest
```

Unit, integration and security tests: 424 in total. The OpenSSL cross-checks skip if `openssl`
is not on `PATH`. See the [Phase 4 report](docs/report/phase4-integration-testing.md).

## Project phases

1. Design and planning: project plan, SRS, design documents
2. Block cipher, public key and hashing modules
3. Key management and authentication modules
4. Integration and testing

Final report (Word and PDF) and code (zip) are due Friday, December 18, 2026.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the team workflow.
