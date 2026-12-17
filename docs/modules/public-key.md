# Public Key Cryptosystem Module (Textbook RSA)

Developer guide for `securecomm.public_key`: what the module does, how the hand-written RSA
inside it works, how the rest of the suite uses it, what it does not protect against, and how
it is tested.

| Part | Owner | Status |
| --- | --- | --- |
| Textbook RSA: primes, key pairs, encryption, signatures (`rsa_cipher.py`) | Omar | Done |

## 1. What the module does

The spec asks for a public key cryptosystem "for asymmetric encryption", and the matching
user story is *"I want to use public key cryptosystems to securely share keys with my
communication partner."* This module is that cryptosystem, and **all of the RSA mathematics
is written by hand**: prime generation, Miller-Rabin primality testing, the extended
Euclidean algorithm, square-and-multiply exponentiation, and CRT decryption. Nothing RSA-specific
is taken from a library. pycryptodome is used only to read and write the standard PEM key
files, because the keystore and key distribution store keys in that format.

It does two jobs:

| Job | How | Used for |
| --- | --- | --- |
| **Confidentiality** for small secrets | `c = mᵉ mod n`, with `m` built as `00 02 ‖ random ‖ 00 ‖ message` | Wrapping a fresh AES session key so only the recipient can open it |
| **Authenticity and integrity** | `s = mᵈ mod n`, with `m` built as `00 01 ‖ FF…FF ‖ 00 ‖ SHA-256 info ‖ hash` | Signing public key bundles so tampering and impersonation are detected |

The framing around the message is the simple block format of PKCS #1 v1.5 (RFC 8017,
sections 7.2 and 9.2). It is the least that makes textbook RSA usable on real bytes: zero
bytes at the front of a key survive, a wrong key is noticed, and wrapping the same key twice
gives different ciphertexts (section 4.5 explains why raw RSA fails at all three).

RSA is **not** used to encrypt whole messages. It is slow and takes at most 245 bytes with a
2048-bit key. Messages go through the block cipher module (AES-GCM) under a session key,
and RSA only protects that 32-byte key. This is *hybrid encryption*, the design TLS, PGP and
SSH use.

```mermaid
flowchart LR
    subgraph PK["securecomm.public_key (this module)"]
        NT["number theory<br/>mod_exp · egcd · mod_inverse<br/>is_probable_prime · generate_prime"]
        RSA["rsa_cipher<br/>generate_keypair · encrypt · decrypt<br/>sign · verify"]
        NT --> RSA
    end
    HASH["hashing.sha256<br/>SHA-256 digests"]
    KS["key_management.key_store<br/>encrypted keystore (PEM)"]
    KD["key_management.distribution<br/>wrap/unwrap session keys<br/>signed key bundles"]
    NET["network.secure_channel<br/>handshake over TCP"]
    AES["block_cipher<br/>AES-GCM messages"]

    RSA -- "hash before signing" --> HASH
    KD -- "encrypt / decrypt session keys" --> RSA
    KD -- "sign / verify bundles" --> RSA
    KD -- "loads PEM keys from" --> KS
    NET -. "planned: handshake" .-> KD
    NET -. "session key encrypts frames" .-> AES
```

The module works on PEM bytes and plain `bytes`, with no keystore or network code in it.
Key management decides *which* key to use and checks it has not been revoked or expired;
this module does the RSA operation.

## 2. Files

| File | Contents |
| --- | --- |
| `src/securecomm/public_key/rsa_cipher.py` | The module: number theory, key generation, key objects, encryption, signatures, errors |
| `src/securecomm/public_key/__init__.py` | Re-exports the main functions, key classes and errors |
| `tests/unit/test_public_key.py` | 151 unit tests (see [Testing](#8-testing)) |
| `scripts/rsa_demo.py` | Walk-through for the phase demo: a tiny worked example, real key pairs, why raw RSA is unsafe, wrapping, signing, tampering |

## 3. Using it

```python
from securecomm.public_key.rsa_cipher import (
    generate_keypair, encrypt, decrypt, sign, verify, DecryptionError,
)

private_pem, public_pem = generate_keypair()        # RSA-2048, PKCS#8 / SubjectPublicKeyInfo PEM

wrapped = encrypt(public_pem, session_key)          # 256 bytes, different every time
session_key = decrypt(private_pem, wrapped)         # raises DecryptionError if wrong key / edited

signature = sign(private_pem, message)              # 256 bytes, any message length
verify(public_pem, message, signature)              # True, or False if anything was changed
```

Most code does not call this module directly: it calls `key_management.distribution`
(`wrap_session_key`, `unwrap_session_key`, `create_key_bundle`, `import_key_bundle`), which
loads the right key from the keystore, checks its lifecycle state, and then calls
`rsa_cipher`. See [key-management.md](key-management.md#key-distribution-distributionpy).

### Main functions

| Function | Returns | Notes |
| --- | --- | --- |
| `generate_keypair(bits=2048)` | `(private_pem, public_pem)` | `bits` ≥ 2048 and a multiple of 256. About 2 s for RSA-2048 (pure Python). |
| `encrypt(public_pem, plaintext)` | ciphertext, `k` bytes | `plaintext` at most `max_plaintext_size` bytes. Randomised. A private PEM also works (its public half is used). |
| `decrypt(private_pem, ciphertext)` | plaintext | Raises `DecryptionError` on any failure, always with the same message. |
| `sign(private_pem, message)` | signature, `k` bytes | Hash-then-sign with SHA-256. Deterministic: same key and message, same signature. |
| `verify(public_pem, message, signature)` | `bool` | `False` for any bad signature. Raises only for a bad key or non-bytes arguments. |
| `max_plaintext_size(public_pem)` | `int` | `k − 11`: 245 (RSA-2048), 373 (RSA-3072), 501 (RSA-4096). |
| `load_public_key(pem)` / `load_private_key(pem)` | `RSAPublicKey` / `RSAPrivateKey` | Parse and validate. `load_public_key` accepts a private key and returns its public half. |
| `public_key_from_private(private_pem)` | public PEM | |
| `key_size(pem)` | `int` | Modulus size in bits. |

`k` is the modulus length in bytes: 256 for RSA-2048. Keys may be `bytes` or `str`. Messages,
ciphertexts and signatures must be `bytes` (or `bytearray` / `memoryview`). A `str` raises
`TypeError` instead of being encoded silently.

### The textbook building blocks (also public)

| Function | What it computes |
| --- | --- |
| `mod_exp(b, e, m)` | `bᵉ mod m` by square-and-multiply |
| `egcd(a, b)` | `(g, x, y)` with `a·x + b·y = g = gcd(a, b)` |
| `mod_inverse(a, m)` | `a⁻¹ mod m`; `ValueError` if `gcd(a, m) ≠ 1` |
| `is_probable_prime(n, rounds=40)` | Trial division, then Miller-Rabin |
| `generate_prime(bits)` | A random prime of exactly `bits` bits with `gcd(65537, p − 1) = 1` |
| `public_op(key, m)` | `mᵉ mod n`, the raw public operation (no framing) |
| `private_op(key, c)` | `cᵈ mod n` via the CRT, the raw private operation (no framing) |

`RSAPublicKey(n, e)` and `RSAPrivateKey(n, e, d, p, q, dp, dq, q_inv)` are frozen
dataclasses. `repr()` of a private key shows only `n` and `e`, so secrets don't end up in
logs.

### Errors

| Error | Base class | Raised when |
| --- | --- | --- |
| `InvalidKeyError` | `ValueError` | The key cannot be parsed, is not RSA (for example an ECC key), is under 2048 bits, or is a public key where a private one is needed. |
| `DecryptionError` | `ValueError` | A ciphertext was made for another key, was modified, has the wrong length, or its framing is wrong. The cause is never reported (see [Limitations](#7-limitations)). |
| `ValueError` | | `encrypt` plaintext too long; bad key size; raw input outside `0 ≤ m < n`; no modular inverse. |
| `TypeError` | | A message, ciphertext or signature is not bytes. |

## 4. How it works

### 4.1 The RSA idea

Pick two large primes `p` and `q`, and publish `n = p·q` and an exponent `e`. Keep a second
exponent `d` secret, chosen so that `e·d ≡ 1 (mod λ(n))`, where `λ(n) = lcm(p − 1, q − 1)`.

- Encrypt: `c = mᵉ mod n`. Decrypt: `m = cᵈ mod n`.
- Sign: `s = mᵈ mod n`. Verify: check `sᵉ mod n = m`.

This works because `e·d = 1 + t·λ(n)` for some integer `t`, and Euler's theorem (in its
Carmichael form) gives `m^λ(n) ≡ 1 (mod n)`, so `m^(e·d) = m · (m^λ(n))ᵗ ≡ m (mod n)`.

Its security rests on factoring: computing `d` needs `λ(n)`, which needs `p` and `q`.
Factoring a 2048-bit `n` is far out of reach; NIST rates it at about 112 bits of security,
and 3072 bits at about 128 (SP 800-57 Part 1).

**Worked example** (the one in most textbooks, also in the demo and the tests): `p = 61`,
`q = 53`, so `n = 3233` and `φ = 60·52 = 3120`. With `e = 17`, the extended Euclidean
algorithm gives `d = 2753` (`17 · 2753 = 46801 = 15 · 3120 + 1`). Encrypting `m = 65` gives
`65¹⁷ mod 3233 = 2790`, and `2790²⁷⁵³ mod 3233 = 65`.

### 4.2 The number theory underneath

**Square-and-multiply (`mod_exp`).** Computing `mᵉ` by multiplying `e` times is impossible
for a 2048-bit `e`. Instead, read the exponent's bits from the top. For each bit, square the
running result, and if the bit is 1, also multiply by `m`, reducing mod `n` after every
step. A 2048-bit exponent takes at most about 4096 multiplications. With `e = 65537 = 2¹⁶ + 1`
(binary `1 0000 0000 0000 0001`) encryption and verification take only 17.

**Extended Euclid (`egcd`, `mod_inverse`).** Euclid's algorithm finds `gcd(a, b)` by
repeated division. The extended version also tracks `x, y` with `a·x + b·y = gcd`. When
`gcd(e, λ) = 1`, that equation reads `e·x ≡ 1 (mod λ)`, so `x mod λ` is `d`. The same
function gives the CRT value `q⁻¹ mod p`.

**Miller-Rabin (`is_probable_prime`).** Write `n − 1 = 2ˢ·d` with `d` odd. For a prime `n`,
every base `a` satisfies either `aᵈ ≡ 1` or `a^(2ʳ·d) ≡ −1` for some `r < s`. This follows
from Fermat's little theorem and the fact that 1 has only the square roots ±1 modulo a
prime. For a composite `n`, at least 3/4 of bases break this rule, so each random base
catches it with probability ≥ 3/4.

```mermaid
flowchart TD
    A["is_probable_prime(n)"] --> B{"n divisible by one of the<br/>3245 primes below 30000?"}
    B -- "yes (n is not that prime)" --> COMP["composite"]
    B -- no --> S{"n < 29989²?"}
    S -- yes --> PRIME["prime (no factor below √n)"]
    S -- no --> W["write n − 1 = 2ˢ · d, d odd"]
    W --> R["pick a random base a in [2, n − 2]<br/>x = aᵈ mod n"]
    R --> X{"x = 1 or x = n − 1?"}
    X -- yes --> NEXT{"40 rounds done?"}
    X -- no --> SQ["square x up to s − 1 times,<br/>looking for n − 1"]
    SQ -- "found n − 1" --> NEXT
    SQ -- "never" --> COMP
    NEXT -- no --> R
    NEXT -- yes --> PROB["probably prime<br/>(error < 4⁻⁴⁰ = 2⁻⁸⁰)"]
```

Trial division alone rejects about 89% of random odd candidates. That matters because each
Miller-Rabin round costs a full 1024-bit exponentiation (about 14 ms in Python).

### 4.3 Key generation

```mermaid
flowchart TD
    A["generate_keypair(bits)"] --> B{"bits is an int,<br/>≥ 2048 and a multiple of 256?"}
    B -- no --> X["TypeError / ValueError"]
    B -- yes --> P["generate_prime(bits/2) twice → p, q<br/>random odd candidate, top two bits set,<br/>gcd(65537, p−1) = 1, Miller-Rabin × 40"]
    P --> F{"|p − q| > 2^(bits/2 − 100)?"}
    F -- no --> P
    F -- yes --> N["n = p · q   (exactly 'bits' bits)<br/>e = 65537<br/>λ = lcm(p − 1, q − 1)"]
    N --> D["d = e⁻¹ mod λ   (extended Euclid)"]
    D --> W{"d > 2^(bits/2)?"}
    W -- no --> P
    W -- yes --> CRT["dp = d mod (p−1), dq = d mod (q−1),<br/>q_inv = q⁻¹ mod p"]
    CRT --> OUT1["private key → PKCS#8 PEM"]
    CRT --> OUT2["public key (n, e) → SubjectPublicKeyInfo PEM"]
```

| Rule | Why |
| --- | --- |
| Randomness from `secrets` (the OS CSPRNG) | Predictable primes would mean a predictable `n` |
| Top two bits of `p` and `q` set | `n` then has exactly `bits` bits |
| `gcd(e, p − 1) = gcd(e, q − 1) = 1` | Otherwise `e` has no inverse and there is no `d` |
| `|p − q| > 2^(bits/2 − 100)` | If `p ≈ q`, Fermat's method factors `n` from `√n` (same rule as FIPS 186-5) |
| `d > 2^(bits/2)` | Wiener's attack recovers a small `d` (same rule as FIPS 186-5; with `e = 65537` it almost never triggers) |
| Keys < 2048 bits refused, on generation **and** on loading | NIST SP 800-57 minimum |

### 4.4 Decryption and signing with the CRT

`cᵈ mod n` with a 2048-bit `d` is the slow step. Since `n = p·q`, the Chinese remainder
theorem lets the module work modulo `p` and `q` separately, with half-size numbers and
half-size exponents, then recombine (Garner's formula):

```
m1 = c^dp mod p        dp = d mod (p − 1)
m2 = c^dq mod q        dq = d mod (q − 1)
h  = q_inv · (m1 − m2) mod p
m  = m2 + h · q
```

This gives exactly `cᵈ mod n` (a test checks it against `pow(c, d, n)`) about 4× faster:
two 1024-bit exponentiations, about 30 ms for RSA-2048.

### 4.5 Why raw RSA needs framing

`public_op` and `private_op` are raw textbook RSA. Used on their own, they have these problems:

| Problem with raw RSA | Consequence | Fixed by |
| --- | --- | --- |
| Bytes → number loses leading zero bytes | A session key starting with `00` comes back one byte short | The block always fills the modulus and marks where the message starts |
| Deterministic | Same session key → same ciphertext; an attacker can test guesses | Random non-zero padding bytes `PS` (at least 8, so at least 255⁸ ≈ 2⁶⁴ possible blocks per message) |
| Malleable: `E(a)·E(b) = E(a·b)` | An attacker can change a ciphertext in predictable ways (demo step 2 and a test show it) | A changed ciphertext almost never decrypts to a valid `00 02 … 00` block |
| Wrong key gives garbage, not an error | Silent corruption | The framing check fails → `DecryptionError` |
| Signing `m` directly | Forgeries: `s₁·s₂` signs `m₁·m₂`, and any `s` signs `sᵉ` | Sign a fixed-format block that holds a SHA-256 hash, and accept only that exact block |

### 4.6 Encryption

```mermaid
flowchart TD
    M["plaintext M<br/>(≤ k − 11 bytes, e.g. a 32-byte AES key)"] --> BLK
    PS["PS = k − 3 − |M| random non-zero bytes<br/>(at least 8)"] --> BLK
    BLK["block = 00 ‖ 02 ‖ PS ‖ 00 ‖ M<br/>(exactly k bytes)"]
    BLK --> INT["m = block read as a big-endian integer<br/>(the leading 00 guarantees m < n)"]
    INT --> EXP["c = mᵉ mod n<br/>(square-and-multiply, 17 multiplications)"]
    EXP --> C["ciphertext = c as k bytes"]
```

- `PS` contains no zero bytes, so the first `00` after it marks exactly where `M` starts.
  That is how `M` keeps any leading zero bytes.
- Decryption runs the steps backwards and checks the framing:

```mermaid
flowchart TD
    A["decrypt(private_pem, ciphertext)"] --> T{"ciphertext is bytes?"}
    T -- no --> TE["TypeError"]
    T -- yes --> K{"valid RSA private key,<br/>≥ 2048 bits?"}
    K -- no --> KE["InvalidKeyError"]
    K -- yes --> LEN{"length = k and c < n?"}
    LEN -- no --> F["DecryptionError:<br/>'RSA decryption failed'"]
    LEN -- yes --> R["block = cᵈ mod n via the CRT, as k bytes"]
    R --> CHK{"starts 00 02, at least 8 non-zero<br/>padding bytes, then a 00?"}
    CHK -- no --> F
    CHK -- yes --> OK["return the bytes after the 00"]
```

With a wrong key or a modified ciphertext the block is effectively random, and passes the
framing check by chance only about once in 80,000 tries. The key distribution module adds a
second check on top: an unwrapped session key must be 16, 24 or 32 bytes long.

### 4.7 Signatures

```mermaid
flowchart LR
    subgraph SIGN["sign(private_pem, message)"]
        direction TB
        H1["h = SHA-256(message)<br/>(hashing module)"] --> B1["block = 00 01 ‖ FF…FF ‖ 00 ‖<br/>DigestInfo(SHA-256) ‖ h"]
        B1 --> S1["s = blockᵈ mod n<br/>(CRT)"]
    end
    subgraph VERIFY["verify(public_pem, message, s)"]
        direction TB
        V0{"len(s) = k and s < n?"} -- no --> FALSE1["False"]
        V0 -- yes --> V1["recovered = sᵉ mod n"]
        V1 --> V3{"recovered = block built<br/>from SHA-256(message)?<br/>(hmac.compare_digest)"}
        V3 -- yes --> TRUE["True"]
        V3 -- no --> FALSE2["False"]
    end
    S1 -- "signature (k bytes)" --> V0
```

- **Hash first.** Only the 32-byte digest goes into the block, so messages of any length
  work (the tests sign an empty message and a 1 MB one). A forger would need a second message
  with the same SHA-256 digest.
- **`DigestInfo`** is a fixed 19-byte prefix that names SHA-256, so a signature can't be
  reinterpreted as one over a different hash function.
- **Rebuild, don't parse.** `verify` builds the block it expects and compares the whole thing
  in constant time. Parsing the recovered block and trusting what it says is exactly the bug
  behind Bleichenbacher's 2006 signature forgery.
- **Encryption and signature blocks differ** (`00 02` vs `00 01`), so a ciphertext never
  passes as a signature (tested).
- **`verify` returns a boolean.** Any failure is `False`. Only an unusable key or wrong
  argument types raise, since those are programming errors, not attacks.

## 5. How the suite uses it

The main flow is the user story "share keys with my communication partner": Alice sends Bob
her public key in a signed bundle, Bob wraps a session key for her, and from then on both
use AES-GCM.

```mermaid
sequenceDiagram
    autonumber
    actor Alice
    participant AKD as Alice: distribution
    participant RSA as rsa_cipher
    participant BKD as Bob: distribution
    actor Bob

    Note over Alice,Bob: 1. Publish a public key (authenticity)
    Alice->>AKD: create_key_bundle(alice_ks, alice_id, owner="alice")
    AKD->>RSA: sign(alice_private_pem, canonical bundle JSON)
    RSA-->>AKD: signature = block^d mod n
    AKD-->>Bob: bundle (public key + metadata + signature)
    Bob->>BKD: import_key_bundle(bob_ks, bundle, expected_fingerprint)
    BKD->>RSA: verify(alice_public_pem, canonical JSON, signature)
    RSA-->>BKD: True
    Note right of BKD: fingerprint compared out of band<br/>stops a man in the middle

    Note over Alice,Bob: 2. Share a session key (confidentiality)
    Bob->>BKD: wrap_session_key(bob_ks, alice_id)
    BKD->>RSA: encrypt(alice_public_pem, 32-byte AES key)
    RSA-->>BKD: 256-byte ciphertext = block^e mod n
    BKD-->>Alice: wrapped key
    Alice->>AKD: unwrap_session_key(alice_ks, alice_id, wrapped)
    AKD->>RSA: decrypt(alice_private_pem, wrapped)
    RSA-->>AKD: AES key

    Note over Alice,Bob: 3. Messages use AES-GCM under the session key (block_cipher)
```

| Step | Protects against | Because |
| --- | --- | --- |
| Signed bundle + fingerprint check | A swapped public key (man in the middle) | Only the private key holder can make a signature that `verify` accepts. The fingerprint ties the key to a person. |
| Encrypted session key | Eavesdroppers reading the session key | Only Alice's private key can undo `encrypt` |
| Edited bundle or wrapped key | Tampering in transit | `verify` returns `False`; `decrypt` raises `DecryptionError` |

The planned `network.secure_channel` handshake uses the same two calls over TCP.

## 6. Design decisions

| Decision | Choice | Reason |
| --- | --- | --- |
| Algorithm | RSA (spec allows RSA or ECC) | Team decision |
| Implementation | Textbook RSA written by hand | Team decision: shows the algorithm itself rather than a library call. Less secure than a vetted library (see [Limitations](#7-limitations)). |
| Library use | pycryptodome only for PEM/DER encoding; SHA-256 from the suite's hashing module | Keeps the keystore and key distribution working unchanged, since they store and parse PEM |
| Key size | 2048 bits default (`config.RSA_KEY_SIZE`), minimum 2048 | ≈112-bit security, NIST minimum through 2030. Larger multiples of 256 also work. |
| Public exponent | `e = 65537` | Prime, so `gcd(e, p − 1) = 1` is easy to check, and only 17 multiplications per use |
| Primality | Trial division by primes < 30000, then 40 Miller-Rabin rounds | Worst-case error 2⁻⁸⁰. Trial division skips most of the expensive rounds (1.8× faster than with primes below 2000). |
| Message framing | PKCS #1 v1.5 blocks (`00 02 …` and `00 01 …`) | The simplest framing that fixes raw RSA's zero-byte, determinism and wrong-key problems; interoperable with OpenSSL (tested) |
| Private operation | CRT (Garner) | About 4× faster than plain `cᵈ mod n`, same result |
| Key formats | PKCS#8 private, SubjectPublicKeyInfo public, PEM | Same as `key_management.keygen`, so keys from either work in both |
| Failure reporting | One `DecryptionError` message; `verify` → `bool` | Gives an attacker as little information as possible. Callers can't mistake a raised exception for success. |
| Strict types | `bytes` only for data | A `str` would need an encoding choice; refusing it surfaces bugs early (same rule as the hashing module) |

## 7. Limitations

This is a teaching implementation. Compared with OpenSSL or pycryptodome's own RSA, it is
weaker in these ways:

- **Padding-oracle attack on encryption (Bleichenbacher, 1998).** PKCS #1 v1.5 encryption
  framing is malleable enough that an attacker who can send many chosen ciphertexts and learn
  *whether each one decrypted* can eventually decrypt a captured ciphertext. The attack needs
  roughly a million queries. The module returns one fixed error message, but that is not enough
  if the caller's behaviour differs (an error reply, a dropped connection, a timing
  difference). **The network module must not reveal unwrap failures.** For example, on
  failure it can carry on with a random session key, so the handshake fails later in the same
  way as for any wrong key. TLS 1.2 handles RSA key exchange this way, and OpenSSL 3.2 calls it *implicit rejection*. OAEP
  framing would remove this attack.
- **Not constant time.** `mod_exp` runs Python big-integer arithmetic. Its running time
  depends on the exponent bits and the numbers involved. There is no blinding, so a local
  attacker who can time many private-key operations precisely could learn about `d`. This
  matters little for a demo over a network, and a lot for a real server.
- **No fault check.** A hardware fault during the CRT step would produce an output that
  leaks a factor of `n` (Bellcore attack). Production code re-checks `mᵉ = c` before
  releasing a result.
- **Speed.** About 2 s to generate an RSA-2048 key pair and about 30 ms per decryption or
  signature in pure Python (libraries using C take milliseconds). Fine for this suite, where
  RSA runs once per session.
- **One key pair for both jobs.** The distribution module uses the same RSA identity key to
  sign bundles and to receive wrapped keys. The two block types differ (`00 01` vs `00 02`),
  but best practice is separate signing and encryption keys.
- **No forward secrecy.** If a private key leaks later, every session key wrapped for it can
  be decrypted from recorded traffic. Ephemeral Diffie-Hellman (as in TLS 1.3) would fix this.
- **Not post-quantum.** Shor's algorithm would break RSA on a large quantum computer.
- **Keys in memory.** Python cannot reliably wipe key material from memory. Keys on disk are
  protected by the keystore (AES-256-GCM), not by this module.

## 8. Testing

```powershell
pytest tests/unit/test_public_key.py -v
python scripts/rsa_demo.py
```

`tests/unit/test_public_key.py` has 151 tests and takes about 18 s, mostly key generation.
Because the RSA maths is hand-written, most groups check it against an **independent
implementation**, not just against itself.

| Group | What is checked |
| --- | --- |
| Number theory | `mod_exp` against Python's `pow` (8 to 1024 bits) and known values; `egcd` against the Bézout identity; `mod_inverse` against `pow(a, -1, m)` and the textbook `17⁻¹ mod 3120 = 2753` |
| Primality | Known primes up to 2⁵²¹ − 1; composites, including Carmichael numbers (561, 41041, 825265) and strong pseudoprimes (2047, 3215031751, 3825123056546413051) that fool weaker tests; 200 random numbers agree with pycryptodome's `isPrime` |
| Prime / key generation | Exact bit length, top bits, `gcd(e, p−1) = 1`; pycryptodome's consistency check accepts our keys; `p·q = n`, `e·d ≡ 1 mod λ`, `|p − q|` and `d` size rules, CRT values; every pair is different; refused sizes and types |
| Key loading | Public / private / `str` PEM, `repr` hides secrets, garbage, ECC keys, 1024-bit keys and wrong key halves are refused |
| Raw RSA | `public_op` and `private_op` invert each other; CRT equals `pow(c, d, n)`; the 61/53/17 textbook example; a test that *shows* raw RSA is deterministic and malleable |
| Encryption | Round trips from 0 to 245 bytes, leading and embedded zero bytes survive, randomised output, 246 bytes refused, wrong key, flipped bits, wrong lengths, `c ≥ n`, hand-made blocks with bad framing, identical error messages, the block decoded by hand |
| Signatures | Round trip, empty and 1 MB messages, deterministic, edited message, flipped bits, junk / short / long / empty signatures, wrong key, a raw unframed `hash^d`, ciphertext-as-signature, the block decoded by hand |
| Interop | pycryptodome verifies our signatures (byte-for-byte identical to its own) and decrypts our ciphertexts, and the reverse; OpenSSL in both directions for both (skipped if `openssl` is not on `PATH`) |
| Suite integration | Keys from `key_management.keygen` work here, keystore key IDs match, 16/24/32-byte session keys, package exports, 8 threads sharing a key pair |

The **21 RSA tests in `tests/unit/test_key_distribution.py`** also run against this module
and pass: session-key wrapping (including "wrapping twice gives different ciphertexts"),
self-signed and server-signed bundles, tampered bundles, swapped keys, expiry.
