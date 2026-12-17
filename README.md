# Secure Communication Suite

CSE461 (Cryptography and Security) group project: a Python application that combines symmetric and
asymmetric encryption, hashing, key management and authentication to protect data in transit and at rest.

## Modules

| Spec module | Package | Planned approach |
| --- | --- | --- |
| Block Cipher | `securecomm.block_cipher` | AES-GCM (`pycryptodome`) |
| Public Key Cryptosystem | `securecomm.public_key` | Textbook RSA written by hand (Miller-Rabin primes, CRT) with PKCS #1 v1.5 framing, for key exchange and signatures ([guide](docs/modules/public-key.md)) |
| Hashing | `securecomm.hashing` | SHA-256 digests and integrity checks |
| Key Management | `securecomm.key_management` | AES/RSA key generation, scrypt + AES-GCM encrypted keystore under `data/keys/`, distribution ([guide](docs/modules/key-management.md)) |
| Authentication | `securecomm.authentication` | Password-based login with Argon2 hashing |
| Internet Services Security | `securecomm.network` | Secure channel over TCP that ties the modules together |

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
# or
python -m securecomm --help
```

## Running tests

```powershell
pytest
```

## Project phases

1. Design and planning: project plan, SRS, design documents
2. Block cipher, public key and hashing modules
3. Key management and authentication modules
4. Integration and testing

Final report (Word and PDF) and code (zip) are due Friday, December 18, 2026.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the team workflow.
