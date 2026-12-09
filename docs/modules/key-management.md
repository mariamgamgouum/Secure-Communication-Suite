# Key Management Module

Developer guide for `securecomm.key_management`: how to generate keys, store them in the
encrypted keystore, and build on it. For the security reasoning behind these choices, see
the report section [`docs/report/phase3-q1-key-storage.md`](../report/phase3-q1-key-storage.md).

| Part | Owner | Status |
| --- | --- | --- |
| Generation and secure storage (`keygen.py`, `key_store.py`) | Andrew | Done |
| Distribution and lifecycle (wrap/unwrap, signatures, rotate/revoke/expiry) | Saif | Builds on the API below |

## Files

| File | Contents |
| --- | --- |
| `src/securecomm/key_management/keygen.py` | `generate_aes_key`, `generate_rsa_keypair`, `derive_key` |
| `src/securecomm/key_management/key_store.py` | `KeyStore`, `compute_key_id`, metadata schema, error classes |
| `tests/unit/test_key_management.py` | 44 unit tests |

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
| `generate_rsa_keypair(bits=2048)` | `(private_pem, public_pem)` | `bits < 2048` |
| `derive_key(password, salt=None, *, n=2**17)` | `(key, salt)`, 32-byte key | empty password, salt under 16 bytes, `n` below 2^14 or not a power of two |

Randomness always comes from `Crypto.Random.get_random_bytes`. scrypt runs with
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

## Building the lifecycle functions on top

Suggested shape for `rotate_key`, `revoke_key` and `is_expired`. They take an open `KeyStore`
rather than a password:

```python
def revoke_key(ks: KeyStore, key_id: str) -> None:
    ks.update_meta(key_id, status="revoked")


def is_expired(ks: KeyStore, key_id: str, now: datetime | None = None) -> bool:
    expires = ks.get_meta(key_id)["expires"]
    now = now or datetime.now(timezone.utc)
    return expires is not None and datetime.fromisoformat(expires) <= now


def rotate_key(ks: KeyStore, key_id: str) -> str:
    old = ks.get_meta(key_id)
    new_key = generate_aes_key()   # or a new RSA pair, depending on old["type"]
    new_id = ks.store_key(new_key, {"label": old["label"]})
    ks.update_meta(key_id, status="rotated", replaced_by=new_id)
    return new_id
```

Before using a key, check `status == "active"` and `not is_expired(...)`; `load_key` alone
does not refuse revoked or expired keys.

## Known limitations

- There is no MAC over the whole file: an attacker with write access could delete an entry or
  restore an older copy of the file (for example from before a key was revoked).
- Python cannot reliably wipe the master key from memory while the keystore is open.
- Two `KeyStore` objects open on the same file will overwrite each other's changes; open the
  keystore once per process.

## Open points for the team

- `public_key/rsa_cipher.py` still has its own `generate_keypair` stub. It should call
  `key_management.keygen.generate_rsa_keypair` (or be removed) so RSA key generation exists once.
- `config.py` sets `GCM_NONCE_SIZE = 16`; the keystore uses 12 bytes, the size NIST SP 800-38D
  recommends for GCM. The block cipher module may want to use 12 as well.

## Running the tests

```powershell
pytest tests/unit/test_key_management.py -v
```

The tests use scrypt N = 2^14 (via `KeyStore.create(..., scrypt_n=2**14)`) so the suite takes
about 3 seconds; production code uses 2^17.
