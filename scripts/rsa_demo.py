"""Walk through the public key module: textbook RSA maths, then real key pairs, wrapping and signatures.

Run from the project root (after `pip install -e .`):

    python scripts/rsa_demo.py

Keys are generated in memory and never written to disk.
"""

import secrets

from securecomm.public_key.rsa_cipher import (
    DecryptionError,
    RSAPrivateKey,
    decrypt,
    encrypt,
    generate_keypair,
    key_size,
    load_private_key,
    max_plaintext_size,
    mod_inverse,
    private_op,
    public_op,
    sign,
    verify,
)


def step(title: str) -> None:
    print(f"\n== {title}")


def main() -> None:
    step("0. Textbook RSA with tiny numbers: p = 61, q = 53, e = 17")
    p, q, e = 61, 53, 17
    n, phi = p * q, (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    toy = RSAPrivateKey.from_components(n, e, d, p, q)
    c = public_op(toy, 65)
    print(f"n = {n}, phi = {phi}, d = e^-1 mod phi = {d}")
    print(f"encrypt m = 65:  c = 65^17 mod 3233 = {c}")
    print(f"decrypt:         m = {c}^{d} mod 3233 = {private_op(toy, c)}")

    step("1. Alice and Bob each generate an RSA-2048 key pair (Miller-Rabin primes, extended Euclid)")
    alice_private, alice_public = generate_keypair()
    bob_private, bob_public = generate_keypair()
    bob_key = load_private_key(bob_private)
    print(f"key size: {key_size(bob_public)} bits, e = {bob_key.e}, max plaintext: {max_plaintext_size(bob_public)} bytes")
    print(f"p = {str(bob_key.p)[:40]}... ({bob_key.p.bit_length()} bits)")
    print(f"q = {str(bob_key.q)[:40]}... ({bob_key.q.bit_length()} bits)")

    step("2. Why raw RSA needs framing: it is deterministic and malleable")
    a, b = 6, 7
    ca, cb = public_op(bob_key, a), public_op(bob_key, b)
    print(f"E(6) twice equal?        {ca == public_op(bob_key, a)}")
    print(f"D(E(6) * E(7) mod n) =   {private_op(bob_key, ca * cb % bob_key.n)}  (attacker multiplied plaintexts)")

    step("3. Alice wraps a fresh AES-256 session key with Bob's public key")
    session_key = secrets.token_bytes(32)
    wrapped = encrypt(bob_public, session_key)
    print(f"session key : {session_key.hex()}")
    print(f"wrapped     : {wrapped.hex()[:64]}... ({len(wrapped)} bytes)")
    print(f"again       : {encrypt(bob_public, session_key).hex()[:64]}...  (random padding: differs)")

    step("4. Only Bob's private key unwraps it")
    print(f"Bob gets    : {decrypt(bob_private, wrapped).hex()}")
    try:
        decrypt(alice_private, wrapped)
    except DecryptionError as error:
        print(f"Alice's key : refused ({error})")

    step("5. Alice signs a message (hash-then-sign); Bob verifies it with her public key")
    message = b"Meet at 10:00. Session key sent separately."
    signature = sign(alice_private, message)
    print(f"signature   : {signature.hex()[:64]}... ({len(signature)} bytes)")
    print(f"valid       : {verify(alice_public, message, signature)}")

    step("6. Tampering is detected")
    print(f"edited message      -> {verify(alice_public, message.replace(b'10:00', b'23:00'), signature)}")
    flipped = bytearray(signature)
    flipped[0] ^= 1
    print(f"edited signature    -> {verify(alice_public, message, bytes(flipped))}")
    print(f"Bob's key, not hers -> {verify(bob_public, message, signature)}")
    edited = bytearray(wrapped)
    edited[-1] ^= 1
    try:
        decrypt(bob_private, bytes(edited))
    except DecryptionError as error:
        print(f"edited ciphertext   -> refused ({error})")


if __name__ == "__main__":
    main()
