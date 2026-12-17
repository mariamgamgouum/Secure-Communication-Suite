# Internet Services Security module (`securecomm.network`)

A client and a threaded server that talk over TCP. Every connection is authenticated with
certificates and encrypted with a fresh AES-256-GCM session key. The server keeps uploaded files
encrypted on disk. The module does no cryptography of its own: it calls the other modules.

## Files

| File | Contents | Uses |
| --- | --- | --- |
| `framing.py` | Length-prefixed frames over TCP (`send_frame`, `recv_frame`, 10 MB limit) | — |
| `channel.py` | `SecureChannel`: encrypted, numbered messages; tamper, replay and reflection checks | `block_cipher.aes_cipher` |
| `handshake.py` | Server certificate check, RSA key exchange, HKDF session key | `authentication.cert_auth`, `public_key.rsa_cipher` |
| `storage.py` | `SecureStorage`: encrypted files on the server's disk | `key_management.keygen.derive_key`, `aes_cipher`, `hashing` |
| `server.py` | `SecureServer`: handshake → certificate login → command loop | `cert_auth.Authenticator`, `hashing` |
| `client.py` | `SecureClient`: `connect`, `login`, `chat`, `upload`, `download`, `list_files` | `hashing.verify_integrity` |
| `pki.py` | Demo CA, certificates and keystores in `data/pki/` | `cert_auth`, `key_management` |

## Running the client and server

One-time setup, from the repository root:

```powershell
python -m venv .venv
```

```powershell
.venv\Scripts\activate
```

```powershell
pip install -r requirements.txt
```

```powershell
pip install -e .
```

Create the certificate authority, the server's certificate and one certificate per user (this
generates RSA keys with the hand-written RSA code, so it takes a few seconds per key). You choose
a passphrase that locks every private key's keystore:

```powershell
securecomm pki init alice bob
```

Start the server in one terminal. It asks for the key passphrase and for a storage password,
which encrypts the files it receives (`data/server_files/`):

```powershell
securecomm server
```

Start a client in a second terminal, as one of the users you created:

```powershell
securecomm client alice
```

Then type commands at the `>` prompt:

```
> chat hello server
> upload notes.txt
> list
> download notes.txt        (saved as downloaded_notes.txt)
> quit
```

Other PKI commands:

```powershell
securecomm pki add-user carol
```

```powershell
securecomm pki revoke bob
```

A revoked user is refused at login; restart the server after revoking so it reloads
`data/pki/revoked.json`. Use `--host` and `--port` on `server` and `client` to change the
address (default `127.0.0.1:5000`). To start over, delete `data/pki/` and `data/server_files/`.

## How a connection works

1. **Handshake.** The server sends its certificate and 32 random bytes. The client checks the
   certificate against the CA's public key (issuer, CA signature, dates) and that it was issued
   to `server`. It then picks a 32-byte secret, encrypts it with the server's RSA public key
   (`rsa_cipher.encrypt`) and sends it with its own 32 random bytes. Both sides derive the
   session key with HKDF-SHA256 from the secret and both random values, so every connection has
   a new key, and replaying an old key exchange gives a different one.
   If the RSA padding is wrong, the server does not say so: it continues with a random secret
   (implicit rejection, as TLS 1.2 does). The client's first message then fails like any other
   wrong key, so the server cannot be used as a padding oracle.
2. **Login.** Inside the encrypted channel the client sends its certificate. The server checks
   it (CA signature, dates, revocation list) and sends a random 32-byte challenge; the client
   signs it with its private key and the server checks the signature with the public key in the
   certificate. The username comes from the certificate. A challenge works once and for 60 s.
3. **Commands.** Every message is JSON, encrypted with `aes_cipher.encrypt` under the session
   key. The frame is `seq (8) || nonce (12) || ciphertext || tag (16)`; the direction byte and
   the sequence number are GCM associated data.

| Attack | What stops it |
| --- | --- |
| Eavesdropping | AES-256-GCM with a per-connection session key |
| Fake server / man in the middle | Server certificate signed by the trusted CA and issued to `server` |
| Stolen certificate | Login needs a signature from the matching private key |
| Revoked user | Serial checked against `revoked.json`; key refused if revoked in its keystore |
| Tampering | GCM tag on every message and every stored file |
| Replay, reordering, dropping | Authenticated sequence numbers; one-time challenges |
| Reflection | Direction byte in the associated data |
| Padding oracle | Implicit rejection in the handshake |
| Stolen server disk | Files encrypted under a scrypt-derived key; file name bound as associated data |
| Path traversal in upload names | `safe_name` keeps only the base name |

## Tests

```powershell
pytest tests/integration tests/security -v
```

`tests/integration/test_iss.py` (channel, storage, handshake, end-to-end attacks),
`tests/integration/test_suite_integration.py` (PKI, keystores, CLI, cross-module checks) and
`tests/security/test_attacks.py` (padding oracle, rogue CA, forged and malformed frames).

## Limitations

- The revocation list is a local file; the server reads it at start-up.
- The CA is a demo CA: its private key is in a keystore on the same machine.
- One server certificate subject (`server`) is expected; there is no host-name matching.
- The handshake has no forward secrecy: anyone who later steals the server's private key and
  recorded a session can recover that session's key. An ephemeral Diffie-Hellman exchange would fix this.
