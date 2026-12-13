"""Tests for securecomm.public_key.rsa_cipher (hand-written textbook RSA).

The module implements the RSA maths itself, so besides round trips and
failure cases these tests check it against independent implementations:

- the number theory against Python's pow() and pycryptodome's isPrime
- the key pairs against pycryptodome's key consistency checks
- the encryption and signature blocks by decoding them by hand
- interoperability with pycryptodome's and OpenSSL's PKCS #1 v1.5 code
"""

import math
import secrets
import shutil
import subprocess
import threading

import pytest
from Crypto.Cipher import PKCS1_v1_5 as PKCS1_v1_5_Cipher
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import pkcs1_15
from Crypto.Util.number import isPrime

from securecomm.config import RSA_KEY_SIZE
from securecomm.key_management.key_store import compute_key_id
from securecomm.key_management.keygen import generate_rsa_keypair
from securecomm.public_key import rsa_cipher
from securecomm.public_key.rsa_cipher import (
    MIN_KEY_BITS,
    PUBLIC_EXPONENT,
    SHA256_DIGEST_INFO,
    DecryptionError,
    InvalidKeyError,
    RSAPrivateKey,
    RSAPublicKey,
    decrypt,
    egcd,
    encrypt,
    generate_keypair,
    generate_prime,
    is_probable_prime,
    key_size,
    load_private_key,
    load_public_key,
    max_plaintext_size,
    mod_exp,
    mod_inverse,
    private_op,
    public_key_from_private,
    public_op,
    sign,
    verify,
)

MESSAGE = b"transfer 100 EGP to account 42"


@pytest.fixture(scope="module")
def alice():
    return generate_keypair()


@pytest.fixture(scope="module")
def bob():
    return generate_keypair()


@pytest.fixture(scope="module")
def alice_key(alice):
    return load_private_key(alice[0])


@pytest.fixture(scope="module")
def weak_pair():
    key = RSA.generate(1024)
    return key.export_key(pkcs=8), key.public_key().export_key()


# --- number theory -------------------------------------------------------------------


@pytest.mark.parametrize("bits", [8, 64, 512, 1024])
def test_mod_exp_matches_pow(bits):
    for _ in range(5):
        modulus = secrets.randbits(bits) | 1 | (1 << (bits - 1))
        base, exponent = secrets.randbits(bits + 8), secrets.randbits(bits)
        assert mod_exp(base, exponent, modulus) == pow(base, exponent, modulus)


@pytest.mark.parametrize(
    "base, exponent, modulus, expected",
    [(4, 13, 497, 445), (2, 0, 7, 1), (0, 5, 7, 0), (5, 3, 1, 0), (7, 1, 13, 7), (3, 200, 50, pow(3, 200, 50))],
)
def test_mod_exp_known_values(base, exponent, modulus, expected):
    assert mod_exp(base, exponent, modulus) == expected


def test_mod_exp_rejects_bad_arguments():
    with pytest.raises(ValueError):
        mod_exp(2, -1, 7)
    with pytest.raises(ValueError):
        mod_exp(2, 3, 0)


@pytest.mark.parametrize("a, b", [(240, 46), (17, 3120), (65537, 2**1024 + 1), (0, 5), (12, 18)])
def test_egcd_bezout_identity(a, b):
    g, x, y = egcd(a, b)
    assert g == math.gcd(a, b)
    assert a * x + b * y == g


def test_mod_inverse():
    assert mod_inverse(17, 3120) == 2753  # the classic textbook example: e = 17, phi = 3120
    for _ in range(20):
        modulus = secrets.randbits(256) | 1
        a = secrets.randbelow(modulus)
        if math.gcd(a, modulus) == 1:
            assert a * mod_inverse(a, modulus) % modulus == 1
            assert mod_inverse(a, modulus) == pow(a, -1, modulus)


def test_mod_inverse_rejects_non_coprime():
    with pytest.raises(ValueError, match="no inverse"):
        mod_inverse(6, 15)
    with pytest.raises(ValueError):
        mod_inverse(3, 1)


@pytest.mark.parametrize(
    "n",
    [2, 3, 5, 97, 7919, 29989, 65537, 1_000_000_007, 2**61 - 1, 2**127 - 1, 2**521 - 1],
)
def test_is_probable_prime_accepts_primes(n):
    assert is_probable_prime(n)


@pytest.mark.parametrize(
    "n",
    [
        -7, 0, 1, 4, 9, 29989 * 29989, 1_000_000_007 * 998_244_353,
        561, 41041, 825265,  # Carmichael numbers: they fool the Fermat test
        2047, 3215031751,  # strong pseudoprimes to base 2 (and to 2, 3, 5, 7)
        3825123056546413051,  # strong pseudoprime to every base up to 23
        2**128 + 1,  # 59649589127497217 * 5704689200685129054721
        (2**127 - 1) * (2**61 - 1),
    ],
)
def test_is_probable_prime_rejects_composites(n):
    assert not is_probable_prime(n)


def test_is_probable_prime_agrees_with_pycryptodome():
    for _ in range(200):
        n = secrets.randbits(128) | 1
        assert is_probable_prime(n) == isPrime(n)


@pytest.mark.parametrize("bits", [16, 64, 256, 512])
def test_generate_prime(bits):
    p = generate_prime(bits)
    assert p.bit_length() == bits
    assert p >> (bits - 2) == 0b11  # top two bits set
    assert isPrime(p)  # independent check
    assert math.gcd(PUBLIC_EXPONENT, p - 1) == 1


def test_generate_prime_rejects_tiny_sizes():
    with pytest.raises(ValueError):
        generate_prime(8)


# --- generate_keypair ------------------------------------------------------------


def test_generate_keypair_formats(alice):
    private_pem, public_pem = alice
    assert private_pem.startswith(b"-----BEGIN PRIVATE KEY-----")  # PKCS #8
    assert public_pem.startswith(b"-----BEGIN PUBLIC KEY-----")  # SubjectPublicKeyInfo
    assert RSA.import_key(private_pem).has_private()  # pycryptodome checks the key is consistent
    assert not RSA.import_key(public_pem).has_private()


def test_generate_keypair_parameters(alice_key):
    key = alice_key
    half = RSA_KEY_SIZE // 2
    assert key.size_in_bits == RSA_KEY_SIZE == 2048
    assert key.e == PUBLIC_EXPONENT
    assert key.p * key.q == key.n
    assert key.p.bit_length() == key.q.bit_length() == half
    assert isPrime(key.p) and isPrime(key.q)
    assert abs(key.p - key.q) > 2 ** (half - 100)  # not close together (Fermat factoring)
    assert key.d > 2**half  # not a small d (Wiener's attack)
    lam = math.lcm(key.p - 1, key.q - 1)
    assert key.e * key.d % lam == 1


def test_crt_values(alice_key):
    key = alice_key
    assert key.dp == key.d % (key.p - 1)
    assert key.dq == key.d % (key.q - 1)
    assert key.q * key.q_inv % key.p == 1


def test_generate_keypair_halves_match(alice):
    assert RSA.import_key(alice[0]).public_key() == RSA.import_key(alice[1])


def test_generate_keypair_is_random(alice, bob):
    assert load_public_key(alice[1]).n != load_public_key(bob[1]).n


def test_generate_larger_key():
    private_pem, public_pem = generate_keypair(2304)
    assert key_size(private_pem) == key_size(public_pem) == 2304
    assert max_plaintext_size(public_pem) == 2304 // 8 - 11
    assert decrypt(private_pem, encrypt(public_pem, MESSAGE)) == MESSAGE


@pytest.mark.parametrize("bits", [512, 1024, 2047])
def test_generate_keypair_rejects_small_keys(bits):
    with pytest.raises(ValueError, match="at least"):
        generate_keypair(bits)


def test_generate_keypair_rejects_odd_sizes():
    with pytest.raises(ValueError, match="multiple of 256"):
        generate_keypair(2100)


@pytest.mark.parametrize("bits", ["2048", 2048.0, True])
def test_generate_keypair_rejects_non_int(bits):
    with pytest.raises(TypeError):
        generate_keypair(bits)


# --- loading keys --------------------------------------------------------------


def test_load_public_key_accepts_public_and_private(alice):
    private_pem, public_pem = alice
    assert load_public_key(public_pem) == load_public_key(private_pem)
    assert isinstance(load_public_key(private_pem), RSAPublicKey)


def test_load_private_key(alice, alice_key):
    assert isinstance(alice_key, RSAPrivateKey)
    assert alice_key.public_key() == load_public_key(alice[1])
    assert load_private_key(alice[0].decode()) == alice_key  # str PEM works too


def test_private_key_repr_hides_secrets(alice_key):
    text = repr(alice_key)
    assert str(alice_key.n) in text
    for secret in (alice_key.d, alice_key.p, alice_key.q):
        assert str(secret) not in text


def test_load_private_key_rejects_public_key(alice):
    with pytest.raises(InvalidKeyError, match="private"):
        load_private_key(alice[1])


@pytest.mark.parametrize(
    "bad",
    [b"", b"not a key", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"],
    ids=["empty", "text", "broken-pem"],
)
def test_load_rejects_garbage(bad):
    with pytest.raises(InvalidKeyError):
        load_public_key(bad)


def test_load_rejects_non_rsa_key():
    ecc_pem = ECC.generate(curve="P-256").public_key().export_key(format="PEM").encode()
    with pytest.raises(InvalidKeyError):
        load_public_key(ecc_pem)


def test_load_rejects_weak_keys(weak_pair):
    with pytest.raises(InvalidKeyError, match=str(MIN_KEY_BITS)):
        load_public_key(weak_pair[1])
    with pytest.raises(InvalidKeyError):
        load_private_key(weak_pair[0])


def test_load_rejects_non_bytes():
    with pytest.raises(TypeError):
        load_public_key(12345)


def test_public_key_from_private(alice):
    assert RSA.import_key(public_key_from_private(alice[0])) == RSA.import_key(alice[1])


def test_max_plaintext_size_2048(alice):
    assert max_plaintext_size(alice[1]) == 256 - 11 == 245


# --- the raw RSA operations -------------------------------------------------------


def test_public_and_private_ops_are_inverses(alice_key):
    for _ in range(5):
        m = secrets.randbelow(alice_key.n)
        assert private_op(alice_key, public_op(alice_key, m)) == m
        assert public_op(alice_key, private_op(alice_key, m)) == m


def test_private_op_crt_matches_plain_exponentiation(alice_key):
    c = secrets.randbelow(alice_key.n)
    assert private_op(alice_key, c) == pow(c, alice_key.d, alice_key.n)


def test_textbook_rsa_classic_example():
    """p = 61, q = 53, e = 17: the worked example in most textbooks."""
    key = RSAPrivateKey.from_components(n=3233, e=17, d=2753, p=61, q=53)
    assert public_op(key, 65) == 2790
    assert private_op(key, 2790) == 65


def test_raw_rsa_is_deterministic_and_malleable(alice_key):
    """Why raw RSA needs framing: E(a) * E(b) = E(a * b), and equal inputs give equal outputs."""
    a, b = 1234567, 7654321
    assert public_op(alice_key, a) == public_op(alice_key, a)
    product = public_op(alice_key, a) * public_op(alice_key, b) % alice_key.n
    assert private_op(alice_key, product) == a * b


@pytest.mark.parametrize("value", [-1, "n"])
def test_raw_ops_reject_out_of_range(alice_key, value):
    value = alice_key.n if value == "n" else value
    with pytest.raises(ValueError):
        public_op(alice_key, value)
    with pytest.raises(ValueError):
        private_op(alice_key, value)


# --- encrypt / decrypt -----------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 16, 24, 32, 190, 245])
def test_encrypt_round_trip(alice, size):
    plaintext = (bytes(range(256)) * 2)[:size]
    ciphertext = encrypt(alice[1], plaintext)
    assert len(ciphertext) == 256
    assert decrypt(alice[0], ciphertext) == plaintext


@pytest.mark.parametrize("plaintext", [b"\x00", b"\x00\x00\x00abc", b"\x00" * 32, b"\x02\x00\xff"])
def test_leading_and_embedded_zero_bytes_survive(alice, plaintext):
    assert decrypt(alice[0], encrypt(alice[1], plaintext)) == plaintext


def test_encrypt_is_randomized(alice):
    assert encrypt(alice[1], MESSAGE) != encrypt(alice[1], MESSAGE)


def test_ciphertext_does_not_contain_plaintext(alice):
    assert MESSAGE not in encrypt(alice[1], MESSAGE)


def test_encrypt_with_private_pem_uses_public_half(alice):
    assert decrypt(alice[0], encrypt(alice[0], MESSAGE)) == MESSAGE


def test_encrypt_rejects_too_long_plaintext(alice):
    with pytest.raises(ValueError, match="at most 245"):
        encrypt(alice[1], b"x" * 246)


def test_encrypt_accepts_bytearray_and_memoryview(alice):
    assert decrypt(alice[0], encrypt(alice[1], bytearray(MESSAGE))) == MESSAGE
    assert decrypt(alice[0], encrypt(alice[1], memoryview(MESSAGE))) == MESSAGE


def test_encrypt_rejects_str(alice):
    with pytest.raises(TypeError):
        encrypt(alice[1], "hello")


def test_wrong_private_key_cannot_decrypt(alice, bob):
    ciphertext = encrypt(alice[1], MESSAGE)
    with pytest.raises(DecryptionError):
        decrypt(bob[0], ciphertext)


@pytest.mark.parametrize("position", [0, 1, 100, 255])
def test_tampered_ciphertext_is_rejected(alice, position):
    ciphertext = bytearray(encrypt(alice[1], MESSAGE))
    ciphertext[position] ^= 0x01
    with pytest.raises(DecryptionError):
        decrypt(alice[0], bytes(ciphertext))


@pytest.mark.parametrize("length", [0, 1, 255, 257])
def test_wrong_length_ciphertext_is_rejected(alice, length):
    with pytest.raises(DecryptionError):
        decrypt(alice[0], b"\x00" * length)


def test_ciphertext_not_below_modulus_is_rejected(alice, alice_key):
    with pytest.raises(DecryptionError):
        decrypt(alice[0], alice_key.n.to_bytes(256, "big"))


@pytest.mark.parametrize(
    "block_hex",
    ["0001" + "ff" * 8 + "00" + "41" * 245, "0002" + "11" * 7 + "00" + "41" * 246, "0002" + "11" * 253 + "42"],
    ids=["signature-block", "short-padding", "no-separator"],
)
def test_badly_framed_blocks_are_rejected(alice, alice_key, block_hex):
    """Blocks that decrypt fine as numbers but break the 00 02 PS 00 framing."""
    ciphertext = public_op(alice_key, int(block_hex, 16)).to_bytes(256, "big")
    with pytest.raises(DecryptionError):
        decrypt(alice[0], ciphertext)


def test_decryption_errors_look_the_same(alice, bob):
    """Wrong key, tampering and wrong length must give the same error."""
    ciphertext = encrypt(alice[1], MESSAGE)
    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01
    messages = set()
    for key, data in [(bob[0], ciphertext), (alice[0], bytes(tampered)), (alice[0], ciphertext[:-1])]:
        with pytest.raises(DecryptionError) as info:
            decrypt(key, data)
        messages.add(str(info.value))
    assert len(messages) == 1


def test_decrypt_needs_private_key(alice):
    with pytest.raises(InvalidKeyError):
        decrypt(alice[1], encrypt(alice[1], MESSAGE))


def test_decrypt_rejects_str_ciphertext(alice):
    with pytest.raises(TypeError):
        decrypt(alice[0], "00" * 256)


def test_errors_are_value_errors():
    assert issubclass(DecryptionError, ValueError)
    assert issubclass(InvalidKeyError, ValueError)


def test_encryption_block_by_hand(alice, alice_key):
    """Undo RSA with pow() and check the block is 00 02 || PS (>= 8 non-zero bytes) || 00 || M."""
    plaintext = b"\x42" * 32
    block = pow(int.from_bytes(encrypt(alice[1], plaintext), "big"), alice_key.d, alice_key.n).to_bytes(256, "big")
    assert block[:2] == b"\x00\x02"
    padding, separator, message = block[2:-33], block[-33], block[-32:]
    assert len(padding) == 256 - 3 - 32 and b"\x00" not in padding
    assert separator == 0
    assert message == plaintext


# --- sign / verify ---------------------------------------------------------------


def test_sign_and_verify(alice):
    signature = sign(alice[0], MESSAGE)
    assert len(signature) == 256
    assert verify(alice[1], MESSAGE, signature) is True


def test_sign_empty_and_long_messages(alice):
    for message in (b"", b"a" * 1_000_000):
        assert verify(alice[1], message, sign(alice[0], message))


def test_signatures_are_deterministic(alice):
    assert sign(alice[0], MESSAGE) == sign(alice[0], MESSAGE)


def test_verify_accepts_private_pem(alice):
    assert verify(alice[0], MESSAGE, sign(alice[0], MESSAGE))


def test_verify_rejects_edited_message(alice):
    signature = sign(alice[0], MESSAGE)
    assert verify(alice[1], MESSAGE.replace(b"100", b"900"), signature) is False


def test_verify_rejects_one_flipped_message_bit(alice):
    signature = sign(alice[0], MESSAGE)
    edited = bytearray(MESSAGE)
    edited[0] ^= 0x01
    assert verify(alice[1], bytes(edited), signature) is False


@pytest.mark.parametrize("position", [0, 128, 255])
def test_verify_rejects_tampered_signature(alice, position):
    signature = bytearray(sign(alice[0], MESSAGE))
    signature[position] ^= 0x01
    assert verify(alice[1], MESSAGE, bytes(signature)) is False


@pytest.mark.parametrize("signature", [b"", b"\x00" * 255, b"\x00" * 256, b"\x01" + b"\x00" * 255, b"\xff" * 256, b"\x00" * 257])
def test_verify_rejects_junk_signatures(alice, signature):
    assert verify(alice[1], MESSAGE, signature) is False


def test_verify_rejects_wrong_key(alice, bob):
    assert verify(bob[1], MESSAGE, sign(alice[0], MESSAGE)) is False


def test_raw_signature_of_hash_is_rejected(alice, alice_key):
    """s = SHA-256(m)^d without the framing must not verify."""
    digest = int.from_bytes(SHA256.new(MESSAGE).digest(), "big")
    raw = private_op(alice_key, digest).to_bytes(256, "big")
    assert verify(alice[1], MESSAGE, raw) is False


def test_sign_needs_private_key(alice):
    with pytest.raises(InvalidKeyError):
        sign(alice[1], MESSAGE)


def test_sign_and_verify_reject_str(alice):
    with pytest.raises(TypeError):
        sign(alice[0], "hello")
    with pytest.raises(TypeError):
        verify(alice[1], "hello", b"\x00" * 256)
    with pytest.raises(TypeError):
        verify(alice[1], MESSAGE, "00" * 256)


def test_verify_with_invalid_key_raises(alice):
    with pytest.raises(InvalidKeyError):
        verify(b"not a key", MESSAGE, sign(alice[0], MESSAGE))


def test_ciphertext_is_not_a_signature(alice):
    """Encryption blocks start 00 02 and signature blocks 00 01, so one cannot pass for the other."""
    assert verify(alice[1], MESSAGE, encrypt(alice[1], MESSAGE)) is False


def test_signature_block_by_hand(alice, alice_key):
    """Undo RSA with pow() and check 00 01 || FF..FF || 00 || DigestInfo(SHA-256) || SHA-256(M)."""
    block = pow(int.from_bytes(sign(alice[0], MESSAGE), "big"), alice_key.e, alice_key.n).to_bytes(256, "big")
    digest = SHA256.new(MESSAGE).digest()
    assert block[:2] == b"\x00\x01"
    assert block[2 : 256 - 52] == b"\xff" * (256 - 3 - 51)
    assert block[256 - 52] == 0
    assert block[-51:] == SHA256_DIGEST_INFO + digest


# --- interoperability: the hand-written maths agrees with real libraries ------------


def test_pycryptodome_verifies_our_signature(alice):
    pkcs1_15.new(RSA.import_key(alice[1])).verify(SHA256.new(MESSAGE), sign(alice[0], MESSAGE))


def test_we_verify_pycryptodome_signature(alice):
    signature = pkcs1_15.new(RSA.import_key(alice[0])).sign(SHA256.new(MESSAGE))
    assert signature == sign(alice[0], MESSAGE)  # deterministic, so byte-for-byte equal
    assert verify(alice[1], MESSAGE, signature)


def test_pycryptodome_decrypts_our_ciphertext(alice):
    cipher = PKCS1_v1_5_Cipher.new(RSA.import_key(alice[0]))
    assert cipher.decrypt(encrypt(alice[1], MESSAGE), sentinel=None) == MESSAGE


def test_we_decrypt_pycryptodome_ciphertext(alice):
    ciphertext = PKCS1_v1_5_Cipher.new(RSA.import_key(alice[1])).encrypt(MESSAGE)
    assert decrypt(alice[0], ciphertext) == MESSAGE


OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="openssl command not found")
PKCS1_OPTS = ["-pkeyopt", "rsa_padding_mode:pkcs1"]


@pytest.fixture
def openssl(tmp_path, alice):
    """Write Alice's keys to a temp dir and return a function that runs openssl there."""
    (tmp_path / "priv.pem").write_bytes(alice[0])
    (tmp_path / "pub.pem").write_bytes(alice[1])

    def run(*args):
        return subprocess.run([OPENSSL, *args], cwd=tmp_path, check=True, capture_output=True)

    return run, tmp_path


@needs_openssl
def test_openssl_encrypts_we_decrypt(openssl, alice):
    run, path = openssl
    (path / "secret.bin").write_bytes(b"\x11" * 32)
    run("pkeyutl", "-encrypt", "-pubin", "-inkey", "pub.pem", "-in", "secret.bin", "-out", "ct.bin", *PKCS1_OPTS)
    assert decrypt(alice[0], (path / "ct.bin").read_bytes()) == b"\x11" * 32


@needs_openssl
def test_we_encrypt_openssl_decrypts(openssl, alice):
    run, path = openssl
    (path / "ct.bin").write_bytes(encrypt(alice[1], b"\x22" * 32))
    run("pkeyutl", "-decrypt", "-inkey", "priv.pem", "-in", "ct.bin", "-out", "pt.bin", *PKCS1_OPTS)
    assert (path / "pt.bin").read_bytes() == b"\x22" * 32


@needs_openssl
def test_openssl_signs_we_verify(openssl, alice):
    run, path = openssl
    (path / "msg.bin").write_bytes(MESSAGE)
    run("dgst", "-sha256", "-sign", "priv.pem", "-out", "sig.bin", "msg.bin")
    signature = (path / "sig.bin").read_bytes()
    assert verify(alice[1], MESSAGE, signature)
    assert not verify(alice[1], MESSAGE + b"!", signature)


@needs_openssl
def test_we_sign_openssl_verifies(openssl, alice):
    run, path = openssl
    (path / "msg.bin").write_bytes(MESSAGE)
    (path / "sig.bin").write_bytes(sign(alice[0], MESSAGE))
    result = run("dgst", "-sha256", "-verify", "pub.pem", "-signature", "sig.bin", "msg.bin")
    assert b"Verified OK" in result.stdout


# --- working with the rest of the suite ------------------------------------------


def test_keys_from_key_management_work_here():
    private_pem, public_pem = generate_rsa_keypair()
    assert decrypt(private_pem, encrypt(public_pem, MESSAGE)) == MESSAGE
    assert verify(public_pem, MESSAGE, sign(private_pem, MESSAGE))


def test_our_keys_go_into_the_keystore_format(alice):
    assert compute_key_id(alice[0]) == compute_key_id(alice[1])


def test_wrap_aes_session_key(alice):
    for size in (16, 24, 32):
        session_key = secrets.token_bytes(size)
        assert decrypt(alice[0], encrypt(alice[1], session_key)) == session_key


def test_package_exports():
    import securecomm.public_key as package

    for name in package.__all__:
        assert getattr(package, name) is getattr(rsa_cipher, name)


def test_concurrent_use_from_threads(alice):
    """Worker threads (like the spec's EncryptionWorker) can share one key pair."""
    errors = []

    def worker(index):
        try:
            message = f"message {index}".encode()
            assert decrypt(alice[0], encrypt(alice[1], message)) == message
            assert verify(alice[1], message, sign(alice[0], message))
        except Exception as error:  # noqa: BLE001 - collected and reported below
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
