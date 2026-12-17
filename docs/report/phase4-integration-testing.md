# Phase 4: Integration and Testing

Deliverables: the integrated Secure Communication Suite (`src/securecomm`), its test cases
(`tests/`) and the test results (section 2.4). Instructions for running the client and server
are in the [internet services guide](../modules/internet-services.md#running-the-client-and-server).

## 1. How are the different modules integrated into the Secure Communication Suite?

All six modules are subpackages of one Python package, `securecomm`. Shared constants (AES key
size, GCM nonce and tag sizes, RSA key size, default address) live in `securecomm.config`, so every
module uses the same values. Each cryptographic job is done by one module, and the others call it
instead of reimplementing it:

| Job | Done once, in | Used by |
| --- | --- | --- |
| SHA-256 | `hashing.sha256` | `rsa_cipher` (signatures), `key_store` (key IDs), server and client (file integrity), CLI `hash` |
| AES-256-GCM | `block_cipher.aes_cipher` | secure channel (every network message), server file storage, CLI `encrypt`/`decrypt` |
| RSA key generation | `public_key.rsa_cipher.generate_keypair` | `keygen.generate_rsa_keypair` → `lifecycle.rotate_key`, `cert_auth`, PKI |
| RSA encryption / signatures | `public_key.rsa_cipher` | handshake key exchange, certificate and challenge signatures, key distribution |
| Password → key (scrypt) | `key_management.keygen.derive_key` | keystore master key, server storage key, CLI file encryption |
| Private-key storage | `key_management.key_store` + `lifecycle` | PKI: CA, server and user keys; CLI `keygen`/`keys` |
| Identity | `authentication.cert_auth` | handshake (server certificate), server login (user certificate) |

```mermaid
flowchart TB
    CLI["cli.py<br/>securecomm hash / encrypt / keygen / pki / server / client"]
    subgraph NET["network (Internet Services Security)"]
        SRV["server.py / client.py"] --> HS["handshake.py"]
        SRV --> CH["channel.py"]
        SRV --> ST["storage.py"]
        PKI["pki.py"]
    end
    AUTH["authentication<br/>cert_auth"]
    KM["key_management<br/>keygen · key_store · lifecycle · distribution"]
    PK["public_key<br/>rsa_cipher"]
    BC["block_cipher<br/>aes_cipher"]
    H["hashing<br/>sha256"]
    CLI --> NET
    CLI --> KM
    CLI --> BC
    CLI --> H
    HS --> AUTH
    HS --> PK
    CH --> BC
    ST --> BC
    ST --> KM
    SRV --> H
    PKI --> AUTH
    PKI --> KM
    AUTH --> PK
    AUTH --> KM
    KM --> PK
    KM --> BC
    KM --> H
    PK --> H
```

What changed during integration:

- **One RSA key generator.** There were three (pycryptodome in `keygen`, the hand-written one in
  `rsa_cipher`, pycryptodome again in `cert_auth`). `keygen` and `cert_auth` now call
  `rsa_cipher.generate_keypair`.
- **One RSA implementation for signatures and key exchange.** `cert_auth` signed with
  pycryptodome's RSA-PSS and the handshake used pycryptodome's RSA-OAEP. Both now use the
  suite's `rsa_cipher`. Because `rsa_cipher` uses PKCS #1 v1.5 framing, the server rejects bad
  key-exchange padding implicitly (section 3), so it cannot be used as a padding oracle.
- **The ISS code became part of the package.** It was a separate `iss/` folder of scripts with its
  own AES-GCM, PBKDF2 and SHA-256 calls. It is now `securecomm.network`, and those calls go to
  `aes_cipher`, `keygen.derive_key` and `hashing`.
- **Private keys moved into the keystore.** The demo PKI stores the CA, server and user private
  keys in key management keystores (scrypt + AES-256-GCM) and loads them through the lifecycle
  rules, so a revoked or expired key cannot be used.
- **One entry point.** `securecomm` (the CLI) exposes every module: `hash`, `encrypt`/`decrypt`,
  `keygen`/`keys`, `export-key`/`import-key`/`send-key`/`receive-key`,
  `pki init|add-user|revoke`, `server`, `client`.
- **Users can share keys with each other.** The key distribution module was only reachable from
  code. The `export-key`, `import-key`, `send-key` and `receive-key` commands now use it with the users' PKI
  keystores: a partner's public key is accepted only if it matches their CA certificate (or a
  fingerprint they read out), and a session key is wrapped with the partner's public key and
  signed by the sender. This covers the user story "use public key cryptosystems to securely
  share keys with my communication partner".
- **Constants are shared.** The GCM nonce size (12 bytes) and RSA key size come from `config`; the
  keystore had its own copy, and `config` once said 16.

A full session therefore passes through every module: the client loads its key from a keystore
(key management), checks the server's certificate (authentication, public key, hashing), wraps a
session secret with RSA (public key), logs in with a signed challenge (authentication), and sends
AES-GCM messages (block cipher). The server stores uploads with AES-GCM under a scrypt key (block
cipher, key management) and returns their SHA-256 (hashing).

## 2. What types of tests were conducted on the suite?

All tests use pytest and run with one command, `pytest`, from the repository root.

### 2.1 Test types

| Type | What it checks | Examples |
| --- | --- | --- |
| Unit tests | Each function on its own, normal and edge cases | AES round trip for 128/192/256-bit keys and many lengths; keystore create/open/store/load; certificate issue and JSON round trip |
| Known-answer tests | Output matches published values | NIST SHA-256 vectors; published AES-GCM vectors (key, nonce, AAD, ciphertext, tag); RSA against known primes |
| Interoperability tests | Our output works in other implementations, and back | `rsa_cipher` signatures and ciphertexts checked by pycryptodome and by OpenSSL (`openssl dgst`, `pkeyutl`), in both directions |
| Negative / input-validation tests | Bad input fails loudly | Wrong key sizes, small RSA keys, `str` instead of `bytes`, malformed JSON, wrong passwords |
| Tamper tests | Any change to protected data is detected | Every single modified byte and every truncation of an AES-GCM blob; edited keystore metadata; edited certificates and key bundles; flipped bits on the wire and on disk |
| Integration tests | Modules working together | Certificate signed by `cert_auth` checked with `rsa_cipher`; stored file decrypted with `aes_cipher` + `derive_key`; PKI keys loaded from keystores |
| End-to-end tests | Real TCP client and server | Login, chat, upload, list, download; two users at once; revoked certificate refused by a server |
| Security (attack) tests | An active attacker on the network | Man in the middle with a rogue CA, stolen certificate without its key, replayed key exchange, replayed / reordered / reflected / forged / truncated / oversized frames, padding-oracle probe, path traversal |
| Lifecycle tests | Key state rules | Expired, revoked and rotated keys refused; rotated keys still decrypt old data |
| Concurrency tests | Shared use from threads | 8 threads sharing one RSA key pair; several clients on one server |
| CLI tests | The `securecomm` commands | `hash` matches `hashlib`; `encrypt`/`decrypt` round trip and tamper rejection; `keygen` writes to the keystore; alice and bob exchange public keys and a session key, with wrong fingerprints, a correctly signed bundle claiming someone else's name, edited and forged key files refused |

### 2.2 Test files

| File | Module | Tests |
| --- | --- | --- |
| `tests/unit/test_hashing.py` | Hashing | 23 |
| `tests/unit/test_block_cipher.py` | Block cipher | 46 |
| `tests/unit/test_public_key.py` | Public key | 151 |
| `tests/unit/test_key_management.py` | Key generation and keystore | 44 |
| `tests/unit/test_key_lifecycle.py` | Expiry, revocation, rotation | 27 |
| `tests/unit/test_key_distribution.py` | Session key wrapping, key bundles | 46 |
| `tests/unit/test_authentication.py` | Certificates, challenge-response login | 19 |
| `tests/unit/test_imports.py` | Every module imports; CLI help | 13 |
| `tests/integration/test_iss.py` | Channel, storage, handshake, end-to-end attacks | 20 |
| `tests/integration/test_suite_integration.py` | PKI, keystores, CLI, cross-module checks | 16 |
| `tests/integration/test_key_sharing_cli.py` | Sharing keys with a partner through the CLI | 12 |
| `tests/security/test_attacks.py` | Network attacker | 7 |
| **Total** | | **424** |

### 2.3 How to run them

```powershell
pytest
```

```powershell
pytest tests/integration tests/security -v
```

```powershell
pytest --junitxml=test-results.xml
```

### 2.4 Results

Run on 17 December 2026, Windows 11, Python 3.12, pycryptodome 4.7.0, with OpenSSL on `PATH`:

| Tests | Passed | Failed | Skipped | Time |
| --- | --- | --- | --- | --- |
| 424 | 424 | 0 | 0 | about 65 s |

Most of the time is RSA key generation in pure Python (about 0.5 to 2 s per key) and scrypt.

The CLI was also tested by hand: `pki init alice bob`, `pki revoke bob`, `server`, then
`client alice` running `chat`, `upload`, `list`, `download` and `quit`. All worked. `client bob`
was refused (`login failed: certificate revoked`), and the server's file on disk was ciphertext.

## 3. How does the suite secure internet services?

The internet service is a file-sharing and chat server. The suite protects it against an
attacker who can read, change, drop, replay and inject network traffic, and who may steal the
server's disk.

**Who is on the other end (authentication).** A small certificate authority signs a certificate
for the server and for each user. The client accepts the server only if its certificate is
signed by the trusted CA, is in date, and was issued to `server`, so a man in the middle with a
self-made certificate is refused. Users log in by signing a fresh random challenge with the
private key that matches their certificate: a copied certificate alone is useless, a challenge
can be used only once and only for 60 seconds, and a revoked certificate is refused.

**A fresh key per connection (key exchange).** The client encrypts a random 32-byte secret with
the server's RSA public key, which only the real server can decrypt. Both sides combine it with a
random value from each side using HKDF-SHA256, so every connection gets a new AES-256 key and a
replayed key exchange produces a different, useless key. If the RSA padding is wrong, the server
continues with a random secret instead of reporting an error (implicit rejection, the TLS 1.2
defence against Bleichenbacher's attack), so it never reveals whether the padding was valid.

**Confidentiality and integrity in transit.** Every message after the handshake is encrypted with
AES-256-GCM. The GCM tag detects any change; each message carries a sequence number and a
direction byte that are authenticated as associated data, so replayed, reordered, dropped or
reflected messages are rejected. Any such error closes the connection.

**Data at rest.** Uploaded files are encrypted on the server with AES-256-GCM under a key derived
from the storage password with scrypt; the key is never written to disk. The file name is bound
as associated data, so swapping two encrypted files is detected. The client checks the SHA-256 the
server reports, with a constant-time comparison, to confirm the file arrived intact.

**Key protection.** Every private key (CA, server, users) is stored in a password-protected
keystore (scrypt + AES-256-GCM), never as plain PEM. Keys revoked or expired in the keystore cannot
be loaded.

**Robustness.** Frames are limited to 10 MB, upload names are reduced to their base name (no path
traversal), and each client runs in its own thread, so one bad client does not affect the others.

Remaining limitations: the revocation list is a local file read when the server starts, the CA's
key is on the same machine as the demo, and the RSA key exchange has no forward secrecy (an
ephemeral Diffie-Hellman exchange would add it).
