# Phase 3, Question 1 (distribution): How does the key management module secure key distribution?

This section continues [`phase3-q1-key-storage.md`](phase3-q1-key-storage.md), which covers
key generation and the encrypted keystore. It covers the other half of the question: how
keys are shared between users without being exposed or swapped, and how a key's life is
managed after it is created (expiry, revocation and rotation).

## 1. What the module does

| File | Function | Purpose |
| --- | --- | --- |
| `lifecycle.py` | `set_expiry`, `is_expired` | Give a key an expiry time and check it. |
| | `revoke_key` | Permanently withdraw a key. |
| | `rotate_key`, `current_key_id` | Replace a key with a new one and follow the chain to the newest key. |
| | `check_usable`, `load_usable_key`, `usable_keys` | Refuse revoked, rotated and expired keys before they are used. |
| `distribution.py` | `wrap_session_key`, `unwrap_session_key` | Send an AES session key to another user, encrypted with their RSA public key. |
| | `create_key_bundle`, `verify_key_bundle`, `import_key_bundle` | Share an RSA public key in a signed package and import it safely. |
| | `export_public_key`, `format_fingerprint` | Get the public half of a key pair; show a fingerprint people can compare. |

The RSA operations themselves (encryption and signatures, implemented by hand as textbook RSA
with PKCS #1 v1.5 framing) are provided by the public key module, `securecomm.public_key.rsa_cipher`. The key management module decides
which key is used and checks it, then calls that module. No RSA code is duplicated.

## 2. The key distribution problem

Symmetric encryption (AES) is fast, but both parties need the same secret key, and that key
cannot simply be sent over the network: anyone listening would read it. Public key
cryptography solves this, but it raises a second problem: when Alice receives "Bob's public
key", she must be sure it really is Bob's. If an attacker (Mallory) in the middle of the
connection replaces it with her own, Alice will encrypt for Mallory, who can read the
message and pass it on re-encrypted for Bob without either side noticing. This is the
man-in-the-middle attack.

The module therefore solves two things:

1. **Session keys** are distributed with RSA key wrapping (hybrid encryption).
2. **Public keys** are distributed in signed bundles whose fingerprints can be checked, so
   a swapped key is detected.

## 3. Session keys: hybrid encryption

For each conversation a fresh 256-bit AES session key is generated from the operating
system's secure random generator. `wrap_session_key` encrypts it with the recipient's RSA
public key using **RSA**, inside a randomised `00 02 ‖ random ‖ 00 ‖ key` block; only the
matching private key can recover it with
`unwrap_session_key`. The session key then encrypts the actual messages with AES-GCM.

This combines the strengths of both: RSA is only used once, on 32 bytes, while the bulk
data is encrypted by AES, which is far faster. It is the same pattern TLS, PGP and S/MIME
use.

- **Why the framing.** Raw textbook RSA is deterministic, so the same key wrapped twice gives
  the same ciphertext, and it is malleable. The public key module puts the key in a PKCS #1
  v1.5 block with at least 8 random bytes that is checked on decryption, so wrapping the same
  key twice gives different ciphertexts (tested) and a modified ciphertext is rejected. This
  framing is open to Bleichenbacher's padding-oracle attack if an attacker can learn whether
  many chosen ciphertexts unwrap, so the network layer must not reveal unwrap failures
  (see the public key module guide, `docs/modules/public-key.md`). OAEP framing would
  remove that risk.
- **Only usable keys.** Before wrapping, the recipient's key is checked: a revoked, rotated
  or expired key is refused (`KeyUnusableError`), so a session key is never sent to a key
  that has been withdrawn.
- **Unwrapping after rotation.** A rotated private key is still allowed to *unwrap*, so
  session keys sent before the rotation can be opened, but it can no longer be used for new
  data. A revoked key cannot unwrap anything.
- **Sanity check.** The unwrapped value must be 16, 24 or 32 bytes, otherwise it is rejected
  instead of being used as a key.

## 4. Public keys: signed key bundles

A public key is shared as a **key bundle**, a small JSON document:

```json
{
  "version": 1,
  "owner": "alice",
  "key_id": "9fc8cd84...",
  "public_key": "-----BEGIN PUBLIC KEY-----...",
  "created": "2026-12-11T10:00:00+00:00",
  "expires": null,
  "signer_id": "9fc8cd84...",
  "signature": "<base64 RSA signature>"
}
```

`verify_key_bundle` performs these checks, in order, and rejects the bundle on any failure:

1. **Structure.** Exactly the expected fields, the right types, a known version.
2. **Key ID.** `key_id` must equal the SHA-256 fingerprint of the public key inside, so the
   ID cannot be changed independently of the key. A bundle containing a *private* key is
   refused outright.
3. **Signer.** For a self-signed bundle the signer is the key itself. For a bundle signed by
   someone else (for example the server), the caller supplies the signer's public key and
   its fingerprint must match `signer_id`.
4. **Signature.** The RSA signature must verify over all other fields. Changing the
   owner, the expiry, the creation time or the key itself breaks it.
5. **Fingerprint (optional but recommended).** The key ID must match a fingerprint the user
   obtained another way.
6. **Expiry.** An expired bundle is refused.

**Why sign at all.** A signature proves the bundle was made by whoever holds the signing
private key and has not been modified since. The public key module signs a SHA-256 hash of
the data inside a fixed PKCS #1 v1.5 block, and verification rebuilds the expected block and
compares it whole, so a changed byte anywhere is caught. The signed data is
prefixed with a fixed context string (`securecomm-key-bundle:v1:`), so a signature on a
bundle can never be reused as a signature on anything else.

**What a self-signed bundle does not prove.** A self-signed bundle shows that the sender
holds the private key, but Mallory can make a perfectly valid self-signed bundle for her own
key and label it "alice". Two ways close this gap, and the module supports both:

- **Fingerprint comparison (out of band).** `format_fingerprint` prints the first 128 bits
  of the key ID as `9FC8 CD84 1A2B ...`. Alice reads it to Bob by phone or in person, and Bob
  passes it as `expected_fingerprint`. Mallory's key has a different fingerprint, so the
  import fails (tested). This is how SSH host keys and Signal safety numbers work. To fool
  the check, Mallory would need a key whose fingerprint matches Alice's in all 128 bits, a
  second-preimage search costing about 2^128 attempts.
- **A trusted signer.** The server, whose public key every client already has, signs users'
  public keys when they register. A client then imports other users' bundles with
  `signer_public_key=<server key>`. This is the idea behind certificate authorities in TLS,
  reduced to one level.

**Import rules.** `import_key_bundle` stores the verified public key with its owner as the
label and keeps the bundle's expiry. Importing the same bundle twice is harmless. A key that
was revoked locally is not trusted again just because someone sends it once more.

## 5. Key lifecycle

NIST SP 800-57 recommends that every key has a defined *cryptoperiod*: a limited time during
which it may be used. The shorter a key's life, the less data is exposed if it leaks.

- **Expiry.** `set_expiry` gives a key an expiry time, stored in its authenticated metadata,
  so it cannot be extended by editing the file. `is_expired` compares it with the current
  UTC time; a key with no expiry never expires.
- **Revocation.** `revoke_key` permanently withdraws a key, for example after a device is
  lost. The keystore refuses to make a revoked key active again, and its expiry can no
  longer be changed.
- **Rotation.** `rotate_key` generates a new key of the same kind and size (a new AES key, or
  a new RSA pair with the same modulus size), keeps the label, and gives it the same
  lifetime as the old key, counted from now. The old key is marked `rotated` and points to
  its replacement through `replaced_by`; `current_key_id` follows this chain. Peers' public
  keys cannot be rotated locally: only their owner can rotate them, and the new key is then
  imported from a new bundle.
- **Enforcement.** `KeyStore.load_key` returns any key, so the rest of the application uses
  `load_usable_key`, which raises `KeyUnusableError` for revoked, rotated and expired keys.
  Distribution goes through the same check, so a withdrawn key is never used to wrap a
  session key or sign a bundle.

## 6. Threats and how they are handled

| Threat | Protection |
| --- | --- |
| Eavesdropper captures the session key in transit | It is sent only RSA wrapped; only the recipient's private key can unwrap it. |
| Man in the middle swaps a public key | The bundle signature breaks; fixing the ID too still breaks the signature (tested). |
| Attacker sends their own valid self-signed key as "alice" | Caught by the fingerprint comparison or by requiring the server's signature (tested). |
| Bundle edited (owner, expiry, timestamps) | RSA signature check fails. |
| `key_id` not matching the enclosed key | Rejected before the signature is checked. |
| Private key accidentally put in a bundle | Rejected. |
| Using a lost or compromised key | Revocation is permanent and enforced before wrapping, signing and exporting. |
| Long-lived keys | Expiry and rotation limit each key's cryptoperiod. |
| Old data after rotation | Rotated keys can still unwrap old session keys, but are refused for new use. |
| Revoked peer key sent again | Not re-imported. |

**Known limits.** Revocation is local: a revoked key is only refused by keystores that know
about the revocation, and there is no revocation list that is distributed automatically.
Fingerprint checking relies on the users actually comparing the fingerprints. Rotation does
not re-encrypt data that was protected with the old key. RSA key wrapping alone does not
give forward secrecy: if a private key is later stolen, session keys wrapped with it in the
past can be recovered. An ephemeral Diffie-Hellman exchange would fix this.

## 7. Testing

| File | Tests |
| --- | --- |
| `tests/unit/test_key_lifecycle.py` | 27 tests, all passing |
| `tests/unit/test_key_distribution.py` | 46 tests, all passing (21 of them use the public key module's RSA operations) |

The main cases:

| Test | Expected result |
| --- | --- |
| Expiry exactly at, before and after its time | Expired from that moment on; usable before |
| Revoke a key, then try to load, rotate, re-expire or reactivate it | All refused |
| Rotate AES-128/192/256 and RSA keys | New key of the same type and size; old key `rotated`, `replaced_by` set |
| Rotate a key with a 30-day lifetime | New key also expires in 30 days |
| Wrap a session key for Bob, unwrap with Bob's private key | Same 32-byte key |
| Unwrap with the wrong private key | Fails |
| Wrap the same key twice | Different ciphertexts (the RSA framing is randomised) |
| Unwrap after the private key was rotated | Still works |
| Wrap for a revoked or expired recipient | `KeyUnusableError` |
| Self-signed bundle with the right fingerprint | Imported as an `rsa-public` key |
| Edit owner / expiry / created in a bundle | `InvalidBundleError` (signature) |
| Swap the public key and fix its ID | `InvalidBundleError` (signature) |
| Attacker's valid bundle checked against Alice's fingerprint | `InvalidBundleError` (fingerprint) |
| Server-signed bundle with the right / wrong signer key | Imported / rejected |
| Bundle with a mismatched `key_id` or a private key inside | Rejected |

Run with `pytest tests/unit/test_key_lifecycle.py tests/unit/test_key_distribution.py -rs`
(`-rs` lists the skipped tests and why).

## References

1. K. Moriarty et al., *RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2*
   (PKCS #1 v1.5 encryption and signature framing, sections 7.2 and 9.2), IETF, 2016.
2. NIST, *SP 800-57 Part 1 Rev. 5: Recommendation for Key Management* (cryptoperiods, key
   states), 2020.
3. NIST, *SP 800-56B Rev. 2: Recommendation for Pair-Wise Key-Establishment Using Integer
   Factorization Cryptography*, 2019.
4. D. Bleichenbacher, "Chosen Ciphertext Attacks Against Protocols Based on the RSA
   Encryption Standard PKCS #1", CRYPTO 1998.
5. W. Stallings, *Cryptography and Network Security*, 8th ed., chapters on key management and
   distribution and on public key certificates.
