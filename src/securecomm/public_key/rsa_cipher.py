"""Textbook RSA, written by hand: key generation, encryption and signatures.

All of the RSA mathematics is implemented here from first principles:

- prime generation: random odd candidates, trial division, Miller-Rabin
- key generation: n = p * q, e = 65537, d = e^-1 mod lcm(p - 1, q - 1)
  computed with the extended Euclidean algorithm
- modular exponentiation: square-and-multiply
- the RSA operations: c = m^e mod n, and m = c^d mod n with the Chinese
  remainder theorem (CRT)

The only library code used is pycryptodome's PEM/ASN.1 reader and writer
(SHA-256 comes from the suite's own hashing module), so keys are stored in
the standard formats (PKCS #8 private keys,
SubjectPublicKeyInfo public keys) that the keystore and key distribution
already use.

Bytes become the number m with the simple block framing of PKCS #1 v1.5
(RFC 8017, sections 7.2 and 9.2). It is the smallest framing that makes
textbook RSA usable for real data: leading zero bytes survive, wrong keys are
noticed, and encrypting the same key twice gives different ciphertexts.

- Encryption:  m = 00 02 || PS || 00 || message, where PS is at least 8
  random non-zero bytes
- Signatures:  m = 00 01 || FF..FF || 00 || DigestInfo(SHA-256) || SHA-256(message)

Usage::

    private_pem, public_pem = generate_keypair()          # RSA-2048
    ciphertext = encrypt(public_pem, session_key)          # anyone can do this
    session_key = decrypt(private_pem, ciphertext)         # only the key owner
    signature = sign(private_pem, message)
    assert verify(public_pem, message, signature)

This is a teaching implementation and is less secure than a vetted library.
Its operations are not constant time, and PKCS #1 v1.5 encryption is open to
Bleichenbacher's padding-oracle attack if decryption failures can be observed
many times. See docs/modules/public-key.md, "Limitations".
"""

import hmac
import secrets
from dataclasses import dataclass, field

from Crypto.PublicKey import RSA

from securecomm.config import RSA_KEY_SIZE
from securecomm.hashing.sha256 import sha256

MIN_KEY_BITS = 2048
"""Smallest modulus accepted, in bits (NIST SP 800-57 minimum)."""

PUBLIC_EXPONENT = 65537
"""e = 2^16 + 1: prime, so gcd(e, p - 1) = 1 is a simple check, and fast (17 multiplications)."""

MILLER_RABIN_ROUNDS = 40
"""Miller-Rabin rounds per prime; a composite survives all of them with probability below 4^-40."""

HASH_SIZE = 32
"""SHA-256 output length in bytes."""

MIN_PADDING_SIZE = 8
"""At least 8 random bytes (encryption) or 8 FF bytes (signatures) in every block."""

ENCRYPTION_OVERHEAD = 3 + MIN_PADDING_SIZE
"""Bytes of framing per encrypted block: 00 02, at least 8 bytes of PS, then 00. 11 in total."""

SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
"""DER prefix that names SHA-256 inside a signature block (RFC 8017, section 9.2, note 1)."""

_DECRYPTION_FAILED = "RSA decryption failed"


def _small_primes(limit: int) -> tuple[int, ...]:
    """Sieve of Eratosthenes: every prime below limit."""
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytearray(len(range(i * i, limit, i)))
    return tuple(i for i, is_prime in enumerate(sieve) if is_prime)


SMALL_PRIMES = _small_primes(30000)
"""The 3245 primes below 30000. Trial division by them rejects about 89% of random odd
candidates cheaply, before the expensive Miller-Rabin rounds."""


class InvalidKeyError(ValueError):
    """The key is malformed, not an RSA key, too small, or the wrong half (public vs private)."""


class DecryptionError(ValueError):
    """A ciphertext could not be decrypted.

    The cause (wrong key, edited ciphertext, wrong length, bad framing) is
    deliberately not reported: telling them apart would help a padding-oracle
    attacker.
    """


# --- key objects ---------------------------------------------------------------


@dataclass(frozen=True)
class RSAPublicKey:
    """An RSA public key (n, e)."""

    n: int
    e: int

    @property
    def size_in_bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_in_bytes(self) -> int:
        """k, the length of every ciphertext and signature for this key."""
        return (self.n.bit_length() + 7) // 8


@dataclass(frozen=True)
class RSAPrivateKey:
    """An RSA private key with its CRT values. Secret fields are kept out of repr()."""

    n: int
    e: int
    d: int = field(repr=False)
    p: int = field(repr=False)
    q: int = field(repr=False)
    dp: int = field(repr=False)  # d mod (p - 1)
    dq: int = field(repr=False)  # d mod (q - 1)
    q_inv: int = field(repr=False)  # q^-1 mod p

    @classmethod
    def from_components(cls, n: int, e: int, d: int, p: int, q: int) -> "RSAPrivateKey":
        """Build a private key from n, e, d, p, q and compute the CRT values."""
        return cls(n, e, d, p, q, d % (p - 1), d % (q - 1), mod_inverse(q, p))

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(self.n, self.e)

    @property
    def size_in_bits(self) -> int:
        return self.n.bit_length()

    @property
    def size_in_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8


# --- number theory -------------------------------------------------------------


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """Return base^exponent mod modulus by left-to-right square-and-multiply.

    For each bit of the exponent, from the top: square the result, and if
    the bit is 1 also multiply by the base. A k-bit exponent therefore takes
    k squarings and at most k multiplications, instead of 2^k multiplications.
    """
    if modulus < 1:
        raise ValueError("modulus must be positive")
    if exponent < 0:
        raise ValueError("exponent must not be negative; use mod_inverse")
    if modulus == 1:
        return 0
    result = 1
    base %= modulus
    for bit in bin(exponent)[2:]:
        result = result * result % modulus
        if bit == "1":
            result = result * base % modulus
    return result


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean algorithm: return (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    return old_r, old_x, old_y


def gcd(a: int, b: int) -> int:
    return egcd(a, b)[0]


def mod_inverse(a: int, modulus: int) -> int:
    """Return x with a*x = 1 (mod modulus). Raises ValueError if gcd(a, modulus) != 1."""
    if modulus < 2:
        raise ValueError("modulus must be at least 2")
    g, x, _ = egcd(a % modulus, modulus)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {modulus} (gcd is {g})")
    return x % modulus


def is_probable_prime(n: int, rounds: int = MILLER_RABIN_ROUNDS) -> bool:
    """Return True if n is prime, with error probability below 4^-rounds.

    Small factors are found by trial division first. Then Miller-Rabin: write
    n - 1 = 2^s * d with d odd; for a random base a, n passes if a^d = 1 or
    a^(2^r * d) = n - 1 for some r < s. A prime always passes (Fermat's little
    theorem, and 1 has no square roots mod a prime other than +-1); a
    composite passes one round with probability at most 1/4.
    """
    if n < 2:
        return False
    for prime in SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False
    if n < SMALL_PRIMES[-1] ** 2:
        return True  # no factor below sqrt(n)

    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)  # random base in [2, n - 2]
        x = mod_exp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False  # a is a witness: n is composite
    return True


def generate_prime(bits: int, e: int = PUBLIC_EXPONENT) -> int:
    """Return a random prime of exactly bits bits with gcd(e, p - 1) = 1.

    The top two bits are set, so the product of two such primes has exactly
    2 * bits bits. Randomness comes from the secrets module (the OS CSPRNG).
    """
    if bits < 16:
        raise ValueError("prime size must be at least 16 bits")
    while True:
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if gcd(e, candidate - 1) != 1:
            continue  # e would have no inverse mod p - 1
        if is_probable_prime(candidate):
            return candidate


# --- keys ------------------------------------------------------------------------


def generate_keypair(bits: int = RSA_KEY_SIZE) -> tuple[bytes, bytes]:
    """Return (private_key_pem, public_key_pem) for a new RSA key pair.

    bits is the modulus size: at least 2048 and a multiple of 256. Steps:

    1. p, q = two random bits/2-bit primes (generate_prime), far apart:
       |p - q| > 2^(bits/2 - 100), so n cannot be factored from sqrt(n)
       (Fermat's method).
    2. n = p * q, e = 65537.
    3. d = e^-1 mod lcm(p - 1, q - 1). d must exceed 2^(bits/2), which rules
       out Wiener's small-d attack; otherwise start again.
    """
    if not isinstance(bits, int) or isinstance(bits, bool):
        raise TypeError("bits must be an int")
    if bits < MIN_KEY_BITS:
        raise ValueError(f"RSA keys must be at least {MIN_KEY_BITS} bits, got {bits}")
    if bits % 256:
        raise ValueError(f"RSA key size must be a multiple of 256 bits, got {bits}")

    half = bits // 2
    e = PUBLIC_EXPONENT
    while True:
        p = generate_prime(half, e)
        q = generate_prime(half, e)
        if abs(p - q) <= 1 << (half - 100):
            continue
        n = p * q
        lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)  # Carmichael's lambda(n)
        d = mod_inverse(e, lam)
        if d.bit_length() > half:
            break

    key = RSAPrivateKey.from_components(n, e, d, p, q)
    return _export_private(key), _export_public(key.public_key())


def load_public_key(key_pem: bytes | str) -> RSAPublicKey:
    """Parse an RSA key (PEM or DER) and return its public half.

    A private key is accepted too (it contains the public key). Raises
    InvalidKeyError if the key cannot be parsed, is not RSA, or is under
    2048 bits.
    """
    key = _import_key(key_pem)
    return RSAPublicKey(int(key.n), int(key.e))


def load_private_key(private_key_pem: bytes | str) -> RSAPrivateKey:
    """Parse an RSA private key. Raises InvalidKeyError if it is a public key or invalid."""
    key = _import_key(private_key_pem)
    if not key.has_private():
        raise InvalidKeyError("expected an RSA private key, got a public key")
    return RSAPrivateKey.from_components(int(key.n), int(key.e), int(key.d), int(key.p), int(key.q))


def public_key_from_private(private_key_pem: bytes | str) -> bytes:
    """Return the public key PEM that belongs to a private key."""
    return _export_public(load_private_key(private_key_pem).public_key())


def key_size(key_pem: bytes | str) -> int:
    """Return the modulus size of a public or private key in bits."""
    return load_public_key(key_pem).size_in_bits


def max_plaintext_size(public_key_pem: bytes | str) -> int:
    """Return the longest plaintext encrypt() accepts for this key, in bytes.

    The framing takes 11 bytes, so the limit is k - 11 for a k-byte modulus:
    245 bytes for RSA-2048, 373 for RSA-3072, 501 for RSA-4096.
    """
    return load_public_key(public_key_pem).size_in_bytes - ENCRYPTION_OVERHEAD


# --- the RSA operations ------------------------------------------------------------


def public_op(key: RSAPublicKey | RSAPrivateKey, m: int) -> int:
    """Textbook RSA public operation: m^e mod n (encrypt, or check a signature)."""
    if not 0 <= m < key.n:
        raise ValueError("RSA input must be in the range 0 <= m < n")
    return mod_exp(m, key.e, key.n)


def private_op(key: RSAPrivateKey, c: int) -> int:
    """Textbook RSA private operation: c^d mod n (decrypt, or sign), computed with the CRT.

    Instead of one exponentiation mod n, do two with half-size numbers and
    exponents and recombine them (Garner's formula), about 4x faster:

        m1 = c^dp mod p,  m2 = c^dq mod q,  h = q_inv * (m1 - m2) mod p,  m = m2 + h*q
    """
    if not 0 <= c < key.n:
        raise ValueError("RSA input must be in the range 0 <= c < n")
    m1 = mod_exp(c % key.p, key.dp, key.p)
    m2 = mod_exp(c % key.q, key.dq, key.q)
    h = key.q_inv * (m1 - m2) % key.p
    return m2 + h * key.q


# --- encryption ------------------------------------------------------------------


def encrypt(public_key_pem: bytes | str, plaintext: bytes) -> bytes:
    """Encrypt plaintext for the owner of public_key_pem, e.g. to wrap an AES session key.

    Block: 00 02 || PS || 00 || plaintext, filling the whole modulus, where PS
    is random non-zero bytes (at least 8). The block is read as the number m
    and c = m^e mod n is returned as k bytes (256 for RSA-2048). The random
    PS makes encryption randomised. A private PEM also works (its public half
    is used). Raises ValueError if plaintext is longer than
    max_plaintext_size(public_key_pem).
    """
    plaintext = _require_bytes(plaintext, "plaintext")
    key = load_public_key(public_key_pem)
    k = key.size_in_bytes
    limit = k - ENCRYPTION_OVERHEAD
    if len(plaintext) > limit:
        raise ValueError(f"plaintext is {len(plaintext)} bytes; RSA-{key.size_in_bits} takes at most {limit}")

    padding = _random_nonzero_bytes(k - 3 - len(plaintext))
    block = b"\x00\x02" + padding + b"\x00" + plaintext
    c = public_op(key, int.from_bytes(block, "big"))
    return c.to_bytes(k, "big")


def decrypt(private_key_pem: bytes | str, ciphertext: bytes) -> bytes:
    """Decrypt a ciphertext produced by encrypt().

    Computes m = c^d mod n and checks the framing (00 02, at least 8 non-zero
    padding bytes, a 00 separator). Raises DecryptionError if the ciphertext
    was made for another key, was modified, or has the wrong length; the
    message is the same in every case. Raises InvalidKeyError if
    private_key_pem is not a usable private key.
    """
    ciphertext = _require_bytes(ciphertext, "ciphertext")
    key = load_private_key(private_key_pem)
    k = key.size_in_bytes
    if len(ciphertext) != k:
        raise DecryptionError(_DECRYPTION_FAILED)
    c = int.from_bytes(ciphertext, "big")
    if c >= key.n:
        raise DecryptionError(_DECRYPTION_FAILED)

    block = private_op(key, c).to_bytes(k, "big")
    separator = block.find(b"\x00", 2)
    if block[0] != 0x00 or block[1] != 0x02 or separator < 2 + MIN_PADDING_SIZE:
        raise DecryptionError(_DECRYPTION_FAILED)
    return block[separator + 1 :]


# --- signatures ------------------------------------------------------------------


def sign(private_key_pem: bytes | str, message: bytes) -> bytes:
    """Sign message and return the signature (k bytes).

    Hash-then-sign: the block 00 01 || FF..FF || 00 || DigestInfo || SHA-256(message)
    is read as the number m and s = m^d mod n is the signature. The message
    can be any length. Signing is deterministic: the same key and message
    always give the same signature.
    """
    message = _require_bytes(message, "message")
    key = load_private_key(private_key_pem)
    block = _signature_block(message, key.size_in_bytes)
    s = private_op(key, int.from_bytes(block, "big"))
    return s.to_bytes(key.size_in_bytes, "big")


def verify(public_key_pem: bytes | str, message: bytes, signature: bytes) -> bool:
    """Return True if signature is a valid signature on message for this key.

    Computes m = s^e mod n and compares it with the block sign() would build
    for message, using hmac.compare_digest. Building the expected block and
    comparing it whole, instead of parsing the decrypted one, avoids the
    classic parsing bugs (Bleichenbacher's 2006 signature forgery).

    Returns False for any invalid signature: wrong key, edited message,
    edited, truncated or empty signature. Raises InvalidKeyError only if the
    key itself is unusable, and TypeError if message or signature is not bytes.
    """
    message = _require_bytes(message, "message")
    signature = _require_bytes(signature, "signature")
    key = load_public_key(public_key_pem)
    k = key.size_in_bytes
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= key.n:
        return False
    recovered = public_op(key, s).to_bytes(k, "big")
    return hmac.compare_digest(recovered, _signature_block(message, k))


# --- helpers -----------------------------------------------------------------


def _signature_block(message: bytes, k: int) -> bytes:
    digest_info = SHA256_DIGEST_INFO + sha256(message)  # the suite's hashing module
    return b"\x00\x01" + b"\xff" * (k - 3 - len(digest_info)) + b"\x00" + digest_info


def _random_nonzero_bytes(count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        result += secrets.token_bytes(count - len(result)).replace(b"\x00", b"")
    return bytes(result)


def _import_key(key_pem: bytes | str) -> RSA.RsaKey:
    """Parse PEM/DER with pycryptodome (format handling only; no RSA maths is used from it)."""
    if not isinstance(key_pem, (bytes, bytearray, str)):
        raise TypeError("key must be PEM bytes or str")
    try:
        key = RSA.import_key(key_pem if isinstance(key_pem, str) else bytes(key_pem))
    except (ValueError, IndexError, TypeError):
        raise InvalidKeyError("not a valid RSA key") from None
    if key.size_in_bits() < MIN_KEY_BITS:
        raise InvalidKeyError(f"RSA key is {key.size_in_bits()} bits; at least {MIN_KEY_BITS} are required")
    return key


def _export_private(key: RSAPrivateKey) -> bytes:
    return RSA.construct((key.n, key.e, key.d, key.p, key.q)).export_key(format="PEM", pkcs=8)


def _export_public(key: RSAPublicKey) -> bytes:
    return RSA.construct((key.n, key.e)).export_key(format="PEM")


def _require_bytes(value, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    return bytes(value)
