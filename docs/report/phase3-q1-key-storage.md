# Phase 3, Question 1 (storage): How does the key management module secure key storage?

This section covers how keys are generated and how they are protected at rest. Key
distribution (RSA key wrapping and RSA signatures) is covered in the
distribution section.

## 1. What the module does

| Function | Purpose |
| --- | --- |
| `generate_aes_key(bits=256)` | Random 128, 192 or 256-bit AES key. |
| `generate_rsa_keypair(bits=2048)` | RSA key pair as `(private PEM, public PEM)`; refuses sizes under 2048 bits or not a multiple of 256. |
| `derive_key(password, salt=None)` | scrypt key derivation; returns `(key, salt)`. |
| `KeyStore.create(password, path)` / `KeyStore.open(password, path)` | Create or unlock the encrypted keystore file `keystore.json`. |
| `store_key(key, meta)`, `load_key(id)`, `list_keys()` | Save a key encrypted, decrypt it again, list key metadata. |
| `get_meta(id)`, `update_meta(id, ...)` | Read or change a key's status, expiry and label (used by the lifecycle functions). |

AES and scrypt come from `pycryptodome`. RSA key generation is delegated to the suite's own
public key module (`public_key.rsa_cipher`), so the suite has a single RSA key generator.

## 2. Key generation

**Symmetric keys.** AES keys come from `Crypto.Random.get_random_bytes`, which reads the
operating system's cryptographically secure random number generator through `os.urandom`. Python's `random` module is never
used: it is a Mersenne Twister whose future output can be predicted after observing 624
outputs, so keys made from it could be reconstructed. The default size is 256 bits, which
also keeps a 128-bit security margin against Grover's algorithm on a future quantum computer.

**Asymmetric keys.** `generate_rsa_keypair` calls the public key module's
`rsa_cipher.generate_keypair`, which picks two random primes from the operating system's
secure generator (Python's `secrets`), tests them with 40 rounds of Miller-Rabin, and uses
public exponent e = 65537. The minimum size is 2048 bits, which NIST SP 800-57 rates at
about 112 bits of security and acceptable until 2030. The private key is exported as PKCS#8
PEM and the public key as a SubjectPublicKeyInfo PEM, the standard formats other tools read.

**Key IDs.** Every key is named by its SHA-256 fingerprint from the hashing module. For an
RSA key the fingerprint is taken over the public key in DER form, so a private key and its
public key share one ID and a peer can compute the ID from the public key alone. Publishing
the SHA-256 of an AES key does not reveal the key, because SHA-256 is preimage resistant
and the key itself has 256 bits of entropy.

## 3. Deriving a key from the master password

Keys at rest are protected by a single master password. A password cannot be used directly
as an AES key: it is too short, not uniformly random, and people choose guessable ones. So
the password is first stretched with **scrypt** (RFC 7914):

- **Salt.** A random 16-byte salt is generated when the keystore is created and stored next
  to it. The salt makes the derived key unique to this keystore, so precomputed tables of
  password hashes (rainbow tables) are useless and two users with the same password get
  different keys.
- **Cost.** We use N = 2^17, r = 8, p = 1, OWASP's recommended minimum. One derivation needs
  about 128 MiB of memory and takes about 0.3 s on a laptop. That is unnoticeable when
  unlocking the keystore once, but it limits an attacker with a stolen file to a few guesses
  per second per core.
- **Why scrypt over PBKDF2.** PBKDF2 only costs CPU time, so GPUs and ASICs can test billions
  of guesses cheaply in parallel. scrypt is *memory-hard*: every guess needs the full 128 MiB,
  which is what makes large-scale parallel cracking expensive.

The scrypt parameters (salt and N) are saved in the file header, so the cost can be raised
later without breaking existing keystores.

## 4. The encrypted keystore

The keystore is a JSON file (default `data/keys/keystore.json`, which is excluded from Git).
It contains a header and one encrypted entry per key:

```json
{
  "version": 1,
  "kdf":   {"name": "scrypt", "salt": "<base64>", "n": 131072},
  "check": {"nonce": "...", "ciphertext": "...", "tag": "..."},
  "keys": {
    "<key id>": {
      "meta": {"id": "...", "type": "aes", "created": "...", "expires": null,
               "status": "active", "label": "...", "replaced_by": null},
      "nonce": "...", "ciphertext": "...", "tag": "..."
    }
  }
}
```

**Encryption.** Each key is encrypted with **AES-256-GCM** under the master key derived from
the password. GCM is authenticated encryption: it produces a ciphertext and a 128-bit tag.
On decryption the tag is recomputed and, if a single bit of the ciphertext, nonce or tag was
changed, decryption fails instead of returning corrupted key material. Every encryption uses
a fresh random 96-bit nonce (the length NIST SP 800-38D recommends), so the same key stored
twice, or re-encrypted after a metadata change, never produces the same ciphertext, and the
nonce is never reused under the master key.

**Metadata is authenticated too.** The metadata (ID, type, creation time, expiry, status) has
to stay readable so keys can be listed, but it must not be editable. It is passed to GCM as
*associated data*: it is not encrypted, but it is covered by the tag. This blocks attacks
that do not touch the ciphertext at all, for example:

- changing a revoked key's `status` back to `active`;
- extending its `expires` date;
- moving one key's encrypted entry under another key's ID.

In each case the tag no longer matches and the keystore raises `TamperedKeyStoreError`.

**Wrong password.** The header holds a small known value encrypted under the master key. When
the keystore is opened, this value is decrypted first; with a wrong password the derived key
is different, the GCM tag check fails, and `InvalidPasswordError` is raised before any key is
touched. The password itself is never stored, not even as a hash.

**No plaintext on disk.** Keys only exist in decrypted form in memory, after `load_key`. The
file is written through a temporary file that then replaces the old one in a single
operation (`os.replace`), so a crash during a save cannot leave a half-written keystore.

## 5. Threats and how they are handled

| Threat | Protection |
| --- | --- |
| Attacker copies `keystore.json` | Keys are AES-256-GCM encrypted; recovering them requires the master password. |
| Offline password guessing on a stolen file | scrypt (N = 2^17) makes each guess cost ~0.3 s and 128 MiB; a unique salt prevents precomputation. |
| Editing a ciphertext, tag or nonce | GCM tag check fails (`TamperedKeyStoreError`). |
| Un-revoking or extending a key by editing metadata | Metadata is GCM associated data, so the tag check fails. |
| Swapping entries between key IDs | The ID is part of the associated data, so the tag check fails. |
| Wrong master password | Caught immediately by the header check value (`InvalidPasswordError`). |
| Predictable keys | Keys come from the OS secure random generator, never `random`. |
| Crash while saving | Atomic replace keeps the previous file intact. |

**Known limits.** GCM protects each entry, but there is no MAC over the whole file. An attacker
with write access could therefore delete an entry, or put back an older copy of the entire
file (for example one from before a key was revoked); a file-level MAC or a revocation list
kept elsewhere would close this. Python also cannot reliably wipe the master key from memory
after use, so an attacker who can read the process memory while the keystore is open can
recover it. Finally, the security of everything stored rests on the strength of the master
password.

## 6. Testing

`tests/unit/test_key_management.py` contains 44 tests. The main ones:

| Test | Expected result |
| --- | --- |
| Store an AES key and an RSA private key, reopen the keystore, load both | Both keys come back byte-for-byte identical |
| Open the keystore with the wrong password | `InvalidPasswordError` |
| Flip one bit of a stored ciphertext / tag | `TamperedKeyStoreError` |
| Change a revoked key's status back to `active` in the file | `TamperedKeyStoreError` |
| Swap two entries in the file | `TamperedKeyStoreError` |
| Flip one bit of the scrypt salt in the header | `InvalidPasswordError` |
| Search the file for the AES key (raw, base64, hex) and `PRIVATE KEY` | Not found |
| Same password and salt through `derive_key` twice | Same key; a new salt gives a different key |
| Request a 1024-bit RSA key or an empty password | `ValueError` |

Result: 44 tests, all passing (`pytest tests/unit/test_key_management.py`). The tests use
N = 2^14 instead of 2^17 so that the suite runs in about 3 seconds; the code refuses anything
lower than 2^14.

## References

1. C. Percival and S. Josefsson, *RFC 7914: The scrypt Password-Based Key Derivation Function*,
   IETF, 2016.
2. NIST, *SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode
   (GCM) and GMAC*, 2007.
3. NIST, *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management*, 2020.
4. NIST, *SP 800-132: Recommendation for Password-Based Key Derivation*, 2010.
5. OWASP, *Password Storage Cheat Sheet*.
6. W. Stallings, *Cryptography and Network Security*, 8th ed., chapters on key management and
   distribution.
