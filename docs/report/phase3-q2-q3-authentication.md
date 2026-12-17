# Phase 3, Questions 2 and 3: The authentication module

Code: `src/securecomm/authentication/cert_auth.py` (tests: `tests/unit/test_authentication.py`,
plus the end-to-end and attack tests in `tests/integration` and `tests/security`).

## Question 2: What authentication mechanisms are implemented in the authentication module?

The spec allows password-based or certificate-based authentication. The suite uses
**certificate-based authentication**, made of four mechanisms that work together.

### 2.1 A certificate authority (CA)

`CertificateAuthority` holds an RSA-2048 key pair. Its public key is given to every client and
server in advance (`data/pki/ca_public.pem`); it is the one thing everyone trusts. Its private key
is kept in a password-protected keystore (scrypt + AES-256-GCM, from the key management module)
and is used only to sign certificates.

### 2.2 Certificates

A certificate binds a name to a public key and is signed by the CA:

| Field | Meaning |
| --- | --- |
| `serial` | 128 random bits (hex); identifies the certificate, e.g. for revocation |
| `subject` | The user (or `server`) the certificate belongs to |
| `issuer` | The CA's name |
| `public_key_pem` | The subject's RSA public key |
| `not_before`, `not_after` | Validity period (Unix time); 365 days by default |
| `signature` | The CA's RSA signature over all the fields above |

RSA can only sign bytes, so `signed_bytes()` turns every field except the signature into
canonical JSON (sorted keys, no spaces). The same certificate always gives the same bytes, so the
signature checks the same way everywhere. Signing and verification use the suite's public key
module (`rsa_cipher.sign` / `verify`: SHA-256, PKCS #1 v1.5 signature framing). A certificate is
public: it can be copied freely, because without the matching private key it is useless.

### 2.3 Challenge-response login (proof of possession)

To log in, a user sends their certificate. The server replies with a fresh 32-byte random
challenge, and the user signs it with their private key. The private key never leaves the user's
machine, and is never sent or typed into the server.

The client signs `"securecomm-auth-v1:" || challenge` instead of the bare challenge. Because of
this context prefix, a login signature cannot be confused with a signature the user made for
anything else (a key bundle, for example), and the reverse.

### 2.4 Revocation and expiry

A certificate stops working when its validity period ends or when its serial number is on the
revocation list (`securecomm pki revoke NAME` writes it to `data/pki/revoked.json`, which the
server loads). Separately, the key management lifecycle rules refuse to load a private key that has
been revoked or has expired in its keystore (identity keys expire with their certificate, after
365 days), so such a key cannot be used to sign a login challenge at all.

### 2.5 Mutual authentication

The same mechanisms authenticate both ends of a connection:

- **The server to the client.** During the handshake the server sends its certificate. The client
  checks it against the CA and checks that it was issued to `server`. Only the real server can
  decrypt the session secret the client then encrypts with that certificate's public key.
- **The client to the server.** After the handshake, inside the encrypted channel, the client logs
  in with its certificate and a signed challenge.

### 2.6 Why certificates instead of passwords

| | Password-based | Certificate-based (used) |
| --- | --- | --- |
| What the server stores | A password hash per user, which can be stolen and cracked offline | Nothing secret: only the CA's public key and the revocation list |
| What crosses the network | The password (or something derived from it) | A public certificate and a one-time signature |
| Phishing / fake server | The user may type the password into a fake server | A fake server has no CA-signed certificate; a signature on its challenge is useless elsewhere |
| Server authentication | Needs a separate mechanism | The same certificates authenticate the server |
| Withdrawing access | Delete or change the password | Revoke the certificate; expiry is built in |

Passwords are still used, but locally: each private key is locked in a keystore with a passphrase
(key management module). The passphrase never leaves the user's machine.

## Question 3: How does the authentication module verify user identities?

`Authenticator` runs on the server. Verification has two steps, and a user is accepted only if
both pass.

### Step 1: is the certificate genuine and valid? (`start_login` → `verify_certificate`)

1. **Parse it.** Malformed JSON or missing fields are rejected (`malformed certificate`).
2. **Issuer.** `issuer` must be the trusted CA's name (`unknown issuer`).
3. **CA signature.** The CA's public key must verify `signature` over `signed_bytes()`. Changing
   any field (subject, public key, dates) breaks it (`bad CA signature`). A certificate made by a
   different CA with the same name also fails here, because its signature was made with another key.
4. **Validity period.** The current time must be between `not_before` and `not_after`
   (`certificate expired or not yet valid`).
5. **Revocation.** `serial` must not be on the revocation list (`certificate revoked`).

If all five pass, the server generates a 32-byte challenge with `secrets.token_bytes` (the
operating system's secure random generator), stores it with the certificate and an expiry time of
60 seconds, and sends it to the client.

### Step 2: does the user hold the private key? (`finish_login`)

1. **The challenge must be one we issued.** The server looks up and *removes* the challenge in
   one step (`dict.pop`), so each challenge can be used once. A replayed login fails with
   `unknown or already used challenge`.
2. **It must be recent.** A challenge older than 60 seconds is refused (`challenge expired`).
   `time.monotonic()` is used, so changing the system clock does not extend it.
3. **The signature must match the certificate.** The signature on
   `"securecomm-auth-v1:" || challenge` must verify with the public key *inside the certificate*
   (`signature does not match certificate`). Only the holder of the matching private key can
   produce it.

If both steps pass, `finish_login` returns the certificate's `subject`. **That is the user's
identity.** The server never takes the username from anything else the client says, so a user
cannot claim to be someone else.

### What each check stops

| Attack | Stopped by |
| --- | --- |
| Forging a certificate, or editing one (e.g. changing the subject to `admin`) | CA signature check |
| A certificate from an attacker's own CA | CA signature check (different key) |
| Using someone else's stolen certificate | Challenge signature needs their private key |
| Replaying a recorded login | One-time, random, 60-second challenges |
| A user whose access was withdrawn | Revocation list; expiry; lifecycle refusal of revoked keys |
| Reusing a signature made for another purpose | Context prefix `securecomm-auth-v1:` |

Each of these is a test: edited, foreign-CA, expired and revoked certificates, a wrong private key,
reused and expired challenges, and an unprefixed signature (`tests/unit/test_authentication.py`).
Over real TCP connections there are also a forged "alice" from a rogue CA, alice's certificate used
with Mallory's key, and a revoked user refused by the server
(`tests/integration/test_iss.py`, `tests/integration/test_suite_integration.py`).

### Example

```text
client                                   server (Authenticator)
  | -- certificate(alice) ---------------> |  issuer, CA signature, dates, revocation  ✔
  | <-------------- challenge (32 random) -- |  stored for 60 s, single use
  | -- Sign(alice_priv, ctx || challenge) -> |  verify with the key in alice's certificate ✔
  | <------------------ login_ok "alice" --- |  identity = certificate subject
```

All of this runs inside the AES-GCM channel set up by the handshake, so an eavesdropper sees
neither the certificate nor the challenge.

## Limitations

- Certificates use a simple JSON format of our own, not X.509, so other tools cannot read them.
- There is one CA and no certificate chain; the CA's key is on the same machine in the demo.
- The revocation list is a local file that the server reads when it starts; there is no CRL
  distribution or OCSP.
- A client that requests a challenge and never answers leaves it in memory until the server
  restarts. Each one is small, but a flood of them could use up memory; expired challenges could
  be cleaned up periodically.
