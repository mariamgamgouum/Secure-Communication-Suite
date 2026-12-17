# Key Management Module

Developer guide for `securecomm.key_management`: how to generate keys, store them in the
encrypted keystore, and build on it. For the security reasoning behind these choices, see
the report sections [`phase3-q1-key-storage.md`](../report/phase3-q1-key-storage.md) and
[`phase3-q1-key-distribution.md`](../report/phase3-q1-key-distribution.md).

| Part | Owner | Status |
| --- | --- | --- |
| Generation and secure storage (`keygen.py`, `key_store.py`) | Andrew | Done |
| Distribution and lifecycle (`distribution.py`, `lifecycle.py`) | Saif | Done |

## Files

| File | Contents |
| --- | --- |
| `src/securecomm/key_management/keygen.py` | `generate_aes_key`, `generate_rsa_keypair`, `derive_key` |
| `src/securecomm/key_management/key_store.py` | `KeyStore`, `compute_key_id`, metadata schema, error classes |
| `src/securecomm/key_management/lifecycle.py` | `is_expired`, `set_expiry`, `revoke_key`, `rotate_key`, `load_usable_key`, ... |
| `src/securecomm/key_management/distribution.py` | `wrap_session_key`, `unwrap_session_key`, key bundles, fingerprints |
| `tests/unit/test_key_management.py` | 44 unit tests |
| `tests/unit/test_key_lifecycle.py` | 27 unit tests |
| `tests/unit/test_key_distribution.py` | 46 unit tests (21 of them use the public key module's RSA operations) |

## Key generation (`keygen.py`)

```python
from securecomm.key_management.keygen import generate_aes_key, generate_rsa_keypair, derive_key

aes_key = generate_aes_key()                    # 32 random bytes (AES-256); also 128 / 192 bits
private_pem, public_pem = generate_rsa_keypair()  # RSA-2048, PKCS#8 / SubjectPublicKeyInfo PEM
key, salt = derive_key("password")              # scrypt, new random 16-byte salt
same_key, _ = derive_key("password", salt)      # same password + salt -> same key
```

| Function | Returns | Raises `ValueError` when |
| --- | --- | --- |
| `generate_aes_key(bits=256)` | `bytes` (16 / 24 / 32) | `bits` is not 128, 192 or 256 |
| `generate_rsa_keypair(bits=2048)` | `(private_pem, public_pem)` | `bits < 2048` or not a multiple of 256 |
| `derive_key(password, salt=None, *, n=2**17)` | `(key, salt)`, 32-byte key | empty password, salt under 16 bytes, `n` below 2^14 or not a power of two |

`generate_rsa_keypair` is a thin wrapper around the public key module's hand-written
`rsa_cipher.generate_keypair`, so RSA key generation exists in one place
(`authentication.cert_auth.generate_keypair` calls it too).

AES keys and salts come from `Crypto.Random.get_random_bytes`. scrypt runs with
N = 2^17, r = 8, p = 1 (about 0.3 s and 128 MiB per call).

## Keystore (`key_store.py`)

### Opening

```python
from securecomm.key_management.key_store import KeyStore

ks = KeyStore.create("master password")   # new file at data/keys/keystore.json
ks = KeyStore.open("master password")     # existing file; wrong password raises here
ks = KeyStore.open("master password", "some/other/keystore.json")
```

The master password goes through scrypt **once**, when the keystore is opened. Keep the
`KeyStore` object and pass it around instead of reopening it for every operation.

### Storing and loading keys

```python
from datetime import datetime, timedelta, timezone

key_id = ks.store_key(aes_key, {"label": "chat with bob",
                                "expires": datetime.now(timezone.utc) + timedelta(days=30)})
rsa_id = ks.store_key(private_pem)        # type detected automatically
peer_id = ks.store_key(bob_public_pem)    # peers' public keys can be stored too

ks.load_key(key_id)    # -> the original bytes
ks.get_meta(key_id)    # -> metadata dict (see below)
ks.list_keys()         # -> list of metadata dicts, oldest first
```

- `store_key` computes and returns the key ID; callers never choose one.
- `meta` may only contain `label` (str) and `expires` (timezone-aware `datetime` or `None`).
- Storing a key that is already in the keystore raises `KeyStoreError`.
- `load_key` does **not** check status or expiry. That is the lifecycle code's job.

### Key IDs

`compute_key_id(key)` returns the hex SHA-256 fingerprint (from `securecomm.hashing.sha256.fingerprint`):

- AES key: fingerprint of the raw key bytes.
- RSA key: fingerprint of the **public** key in DER form. A private key and its public key
  therefore have the same ID, and a peer can compute your key's ID from your public key alone.

### Metadata schema

```python
{
    "id":          "9fc8cd84...",                 # hex SHA-256 fingerprint
    "type":        "aes",                         # "aes" | "rsa-private" | "rsa-public"
    "created":     "2026-12-09T10:44:44+00:00",   # ISO 8601 UTC
    "expires":     "2027-01-08T10:44:44+00:00",   # ISO 8601 UTC, or None = never
    "status":      "active",                      # "active" | "rotated" | "revoked"
    "label":       "chat with bob",               # free text
    "replaced_by": None,                          # new key's id after rotation
}
```

Read timestamps back with `datetime.fromisoformat(meta["expires"])`.

`id`, `type` and `created` are fixed. The other four fields change through `update_meta`:

```python
ks.update_meta(key_id, status="revoked")
ks.update_meta(old_id, status="rotated", replaced_by=new_id)
ks.update_meta(key_id, expires=datetime.now(timezone.utc) + timedelta(days=90))
```

Rules enforced by `update_meta`:

- Only `expires`, `status`, `label` and `replaced_by` can change (anything else: `ValueError`).
- `status` must be `active`, `rotated` or `revoked`.
- A `revoked` key can never become `active` or `rotated` again (`KeyStoreError`).
- `replaced_by` must be the ID of a key already in the keystore (`KeyNotFoundError`).
- `expires` must be a timezone-aware `datetime` or `None`.

### Errors

All errors inherit from `KeyStoreError`.

| Error | Meaning |
| --- | --- |
| `InvalidPasswordError` | Wrong master password, or the file header (salt, check value) was modified. |
| `TamperedKeyStoreError` | A key entry failed its AES-GCM tag check (ciphertext, tag or metadata edited), or the file is not valid keystore JSON. |
| `KeyNotFoundError` | No key with that ID. |
| `KeyStoreError` | Duplicate key, reactivating a revoked key, unsupported file version. |

### File format

`keystore.json` (under `data/keys/`, ignored by Git) looks like this:

```json
{
  "version": 1,
  "kdf":   {"name": "scrypt", "salt": "<base64>", "n": 131072},
  "check": {"nonce": "...", "ciphertext": "...", "tag": "..."},
  "keys":  {"<id>": {"meta": {...}, "nonce": "...", "ciphertext": "...", "tag": "..."}}
}
```

- Every key is AES-256-GCM encrypted under the scrypt-derived master key, with a fresh
  12-byte nonce each time it is written.
- The entry's `meta` is the GCM associated data, so any edit to the metadata in the file is
  detected when the key or its metadata is read.
- `check` is a known value encrypted under the master key; it lets `open()` reject a wrong
  password before anything else is read.
- Saves are atomic (temporary file, then `os.replace`).

## Key lifecycle (`lifecycle.py`)

All functions take an open `KeyStore`.

```python
from securecomm.key_management import lifecycle

lifecycle.set_expiry(ks, key_id, datetime.now(timezone.utc) + timedelta(days=30))  # None clears it
lifecycle.is_expired(ks, key_id)            # -> bool; now=... for a fixed time
lifecycle.revoke_key(ks, key_id)            # permanent
new_id = lifecycle.rotate_key(ks, key_id)   # old key -> "rotated", replaced_by=new_id
lifecycle.current_key_id(ks, old_id)        # follows replaced_by to the newest key
```

**Before using a key, load it with `load_usable_key`, not `ks.load_key`:**

```python
key = lifecycle.load_usable_key(ks, key_id)                      # active and not expired
key = lifecycle.load_usable_key(ks, key_id, allow_rotated=True)  # also rotated: only to decrypt old data
lifecycle.usable_keys(ks, "rsa-private")                         # metadata of usable keys, oldest first
```

It raises `KeyUnusableError` (a `KeyStoreError`) for revoked, rotated or expired keys;
`check_usable` does the same check and returns the metadata without loading the key.

| Function | Notes |
| --- | --- |
| `rotate_key(ks, key_id, *, expires=None)` | AES: new key of the same size. RSA private: new pair, same modulus size. Peer public keys: `ValueError`. Keeps the label; without `expires`, keeps the old lifetime (expires - created) counted from now. Only active keys. |
| `set_expiry(ks, key_id, expires)` | Timezone-aware `datetime` or `None`. Refused for revoked keys. |
| `revoke_key(ks, key_id)` | Revoking twice is fine. Revoked keys can never be used again. |

## Key distribution (`distribution.py`)

RSA encryption and signatures come from `securecomm.public_key.rsa_cipher` (`encrypt`, `decrypt`,
`sign`, `verify`), a hand-written textbook RSA described in [public-key.md](public-key.md); this
module only picks and checks the keys, then calls it.

### Session keys

```python
from securecomm.key_management.distribution import wrap_session_key, unwrap_session_key

# Alice, who has Bob's public key in her keystore as bob_id:
session_key, wrapped = wrap_session_key(alice_ks, bob_id)        # new AES-256 key, RSA wrapped
# send `wrapped` to Bob, then use session_key with AES-GCM

# Bob, with his own key pair stored as bob_private_id:
session_key = unwrap_session_key(bob_ks, bob_private_id, wrapped)
session_key = unwrap_session_key(bob_ks, bob_private_id, wrapped, store=True, label="alice")
```

The recipient key must be usable (not revoked, rotated or expired). A rotated private key
can still unwrap, so session keys sent before a rotation stay readable.

### Sharing public keys

```python
from securecomm.key_management.distribution import (
    create_key_bundle, import_key_bundle, verify_key_bundle, format_fingerprint,
)

bundle = create_key_bundle(alice_ks, alice_private_id, owner="alice")  # self-signed JSON bytes
print(format_fingerprint(alice_private_id))   # "9FC8 CD84 ..." - read this to Bob

# Bob:
alice_id = import_key_bundle(bob_ks, bundle, expected_fingerprint="9FC8 CD84 ...")

# Server vouching for a user's key it already stores as user_id:
bundle = create_key_bundle(server_ks, server_private_id, user_id, owner="alice")
alice_id = import_key_bundle(bob_ks, bundle, signer_public_key=server_public_pem)
```

`verify_key_bundle` (also called by `import_key_bundle`) raises `InvalidBundleError` when the
JSON is malformed, `key_id` is not the fingerprint of the enclosed key, the bundle holds a
private key, the signer key does not match `signer_id`, the signature is wrong, the
fingerprint differs from `expected_fingerprint`, or the bundle has expired.

A self-signed bundle only proves the sender holds the private key. Use `expected_fingerprint`
or a trusted `signer_public_key` to tie the key to a person.

`export_public_key(ks, key_id)` returns the public PEM of your key pair or of a stored peer key.

### Sharing a key with a partner from the command line

These commands use the users' PKI keystores (`data/pki/USER.keystore.json`, created by
`securecomm pki init alice bob`), which already hold each user's RSA key pair. Each command asks for
that user's keystore passphrase. The example is alice sharing a session key with bob.

1. Each of them exports their public key as a signed bundle and sends it to the other. It prints a
   fingerprint they can read to each other over the phone:

```powershell
securecomm export-key alice
```

```powershell
securecomm export-key bob
```

2. Each imports the other's bundle. Without `--fingerprint`, the key must match the owner's
   certificate signed by the CA (and not revoked); with `--fingerprint "XXXX ..."` it must match the
   fingerprint the owner read out. A key that matches neither is refused:

```powershell
securecomm import-key bob alice.pubkey.json
```

```powershell
securecomm import-key alice bob.pubkey.json
```

3. alice creates a new AES-256 session key. It is wrapped with bob's public key (`wrap_session_key`),
   stored in her keystore as `session with bob`, and written to `alice-to-bob.key.json` with
   her signature:

```powershell
securecomm send-key alice bob
```

4. bob checks alice's signature and unwraps the key with his private key (`unwrap_session_key`). It
   is stored in his keystore as `session with alice`:

```powershell
securecomm receive-key bob alice-to-bob.key.json
```

5. Both now hold the same key, so alice can encrypt a message that only bob can read:

```powershell
securecomm encrypt message.txt message.enc --user alice --key "session with bob"
```

```powershell
securecomm decrypt message.enc message.txt --user bob --key "session with alice"
```

`securecomm keys --user bob` lists what is in bob's keystore. An edited key file, a forged
signature, a key file meant for someone else, or the wrong key are all refused
(`tests/integration/test_key_sharing_cli.py`).

## Known limitations

- Revocation is local to one keystore; there is no shared revocation list.
- There is no MAC over the whole file: an attacker with write access could delete an entry or
  restore an older copy of the file (for example from before a key was revoked).
- Python cannot reliably wipe the master key from memory while the keystore is open.
- Two `KeyStore` objects open on the same file will overwrite each other's changes; open the
  keystore once per process.

## Running the tests

```powershell
pytest tests/unit/test_key_management.py tests/unit/test_key_lifecycle.py tests/unit/test_key_distribution.py -v -rs
```

The tests use scrypt N = 2^14 (via `KeyStore.create(..., scrypt_n=2**14)`) so the suite takes
about 3 seconds; production code uses 2^17.
