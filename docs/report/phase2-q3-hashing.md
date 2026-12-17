# Phase 2, Question 3: How does the hashing module ensure data integrity?

## 1. What the module does

The hashing module (`securecomm.hashing.sha256`) gives the rest of the suite one way to
compute and check SHA-256 digests. Every function takes `bytes` and returns `bytes`;
callers use `.hex()` only when a digest has to be displayed.

| Function | Purpose |
| --- | --- |
| `sha256(data)` | Returns the 32-byte SHA-256 digest of a message. |
| `hash_file(path)` | Hashes a file in 64 KiB chunks, so a multi-gigabyte file uses the same memory as a small one. |
| `verify_integrity(data, expected_hash)` | Recomputes the digest and compares it to the expected one in constant time. |
| `fingerprint(key_bytes)` | Produces a SHA-256 key ID that the key management module uses to name and look up keys. |

## 2. How SHA-256 provides integrity

SHA-256 (FIPS 180-4) maps a message of any length to a fixed 256-bit digest. Integrity
checking works because the digest acts as a short, fixed-size stand-in for the whole
message: if the sender publishes or stores the digest, the receiver recomputes it over
what arrived and compares. Any change to the message, even a single bit, gives a
different digest, and the check fails.

This only holds because SHA-256 has three security properties:

1. **Preimage resistance.** Given a digest `h`, it is infeasible to find any message `m`
   with `SHA-256(m) = h` (about 2^256 work).
2. **Second-preimage resistance.** Given a message `m1`, it is infeasible to find a
   different `m2` with the same digest (about 2^256 work). This is what stops an attacker
   from swapping a stored file for a different one that still passes the check.
3. **Collision resistance.** It is infeasible to find any two different messages with the
   same digest. By the birthday bound this costs about 2^128 operations for a 256-bit hash,
   which is far out of reach.

SHA-256 also shows a strong avalanche effect: flipping one input bit changes about half
of the 256 output bits, with no visible pattern. A small edit therefore cannot produce a
digest that is "close" to the original.

Internally SHA-256 uses the Merkle-Damgård construction: the message is padded to a
multiple of 512 bits and processed block by block through a compression function with
64 rounds, updating a 256-bit chaining state. Because the state is updated block by block,
`hash_file` can feed the file in chunks and still get exactly the same result as hashing
the whole file at once. Our tests check this with a chunk size (4099 bytes) that does not
divide the input length.

### Constant-time comparison

`verify_integrity` compares digests with `hmac.compare_digest` instead of `==`. A normal
byte comparison stops at the first mismatch, so the time it takes reveals how many leading
bytes of a guessed digest were correct. An attacker who can measure that time could build
a matching value one byte at a time. `compare_digest` always inspects every byte, so its
running time does not depend on where the inputs differ.

### Limits of a plain hash

A hash on its own proves only that the data matches a digest. It does not prove who made
the digest: anyone who can modify a message in transit can also recompute its SHA-256
digest and replace that too. SHA-256 is also open to length-extension attacks, where knowing
`SHA-256(m)` lets an attacker compute the digest of `m` plus extra data without knowing `m`.
For data in transit the suite therefore uses HMAC-SHA256 with a shared secret key (see the
HMAC section). Plain SHA-256 is used where the reference digest is already trusted: stored
file checksums, values exchanged over an authenticated channel, and key fingerprints.

## 3. Why SHA-256 and not MD5

The project specification allows SHA-256 or MD5. We chose SHA-256 because MD5 is broken
for any purpose that relies on collision resistance:

- **Short output.** MD5 produces a 128-bit digest, so even a perfect 128-bit hash would only
  offer about 2^64 collision resistance, which is within reach of large computing budgets.
- **Practical collisions.** Wang and Yu published a method for finding MD5 collisions in 2004,
  and later improvements find a collision in seconds on an ordinary laptop.
- **Chosen-prefix collisions.** Stevens, Lenstra and de Weger showed that an attacker can
  choose two different starting documents and append data so that both get the same MD5
  digest. In 2008 this was used to create a rogue CA certificate that browsers trusted.
- **Attacks in the wild.** The Flame malware (2012) used an MD5 chosen-prefix collision to forge
  a Microsoft code-signing certificate and spread through Windows Update.
- **Deprecation.** RFC 6151 (2011) states that MD5 should not be used where collision
  resistance is required, such as digital signatures.

For an integrity module these attacks are directly relevant: an attacker who can produce two
files with the same MD5 digest can get one approved and then deliver the other. No practical
collision, second-preimage or preimage attack is known against full SHA-256; published
collision attacks only reach reduced-round versions (31 of its 64 steps). SHA-256 is also
what TLS, code signing and X.509 certificates use today. We take it from `pycryptodome`
(`Crypto.Hash.SHA256`), the same library the AES and RSA modules use.

## 4. Testing

The unit tests in `tests/unit/test_hashing.py` check the module against the official SHA-256
test vectors from NIST FIPS 180-2 Appendix B:

| Input | Expected SHA-256 |
| --- | --- |
| `""` (empty) | `e3b0c442 98fc1c14 9afbf4c8 996fb924 27ae41e4 649b934c a495991b 7852b855` |
| `"abc"` | `ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad` |
| 448-bit message `"abcdbcde...nopq"` | `248d6a61 d20638b8 e5c02693 0c3e6039 a33ce459 64ff2167 f6ecedd4 19db06c1` |
| 896-bit message `"abcdefgh...nopqrstu"` | `cf5b16a7 78af8380 036ce59e 7b049237 0b249b11 e8f07a51 afac4503 7afee9d1` |
| One million `"a"` characters | `cdc76e5c 9914fb92 81a1c7e2 84d73e67 f1809a48 a497200e 046d39cc c7112cd0` |

Each vector is checked through both `sha256` and `hash_file`. Further tests confirm that
flipping a single bit makes `verify_integrity` return `False`, that passing a hex string or a
wrong-length digest raises an error instead of failing silently, and that `fingerprint` is
deterministic and gives different IDs for different keys.

Result: 23 tests, all passing (`pytest tests/unit/test_hashing.py`).

## References

1. NIST, *FIPS 180-4: Secure Hash Standard (SHS)*, 2015.
2. NIST, *FIPS 180-2*, Appendix B: SHA-256 examples, 2002.
3. X. Wang and H. Yu, "How to Break MD5 and Other Hash Functions," EUROCRYPT 2005.
4. M. Stevens, A. Lenstra and B. de Weger, "Chosen-Prefix Collisions for MD5 and Colliding
   X.509 Certificates for Different Identities," EUROCRYPT 2007.
5. M. Stevens et al., "Short Chosen-Prefix Collisions for MD5 and the Creation of a Rogue CA
   Certificate," CRYPTO 2009.
6. S. Turner and L. Chen, *RFC 6151: Updated Security Considerations for the MD5
   Message-Digest and the HMAC-MD5 Algorithms*, IETF, 2011.
7. W. Stallings, *Cryptography and Network Security*, 8th ed., chapter on Cryptographic Hash
   Functions.
