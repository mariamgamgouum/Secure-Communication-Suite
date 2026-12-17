# ISS module - Internet Services Security (CSE461 Secure Communication Suite)

Integrated with Person 1's certificate-based authentication
(`src/securecomm/authentication/cert_auth.py`).

Files:
1. framing.py    - send/receive whole messages over TCP (length prefix)
2. channel.py    - SecureChannel: AES-GCM + sequence numbers (tamper/replay/reflection protection)
3. handshake.py  - server certificate check + RSA-OAEP key exchange + HKDF session key;
                   re-exports Person 1's CertificateAuthority, Authenticator, sign_challenge
4. storage.py    - encrypted file storage on the server (data at rest)
5. server.py     - threaded server: handshake -> certificate login -> command loop
6. client.py     - SecureClient + a small command-line client
7. pki.py        - creates the demo CA, server and user certificates (in pki/, git-ignored)
8. test_iss.py   - tests, including forged/stolen/revoked certificates, fake servers,
                   replayed key exchange, tampering, replay, reflection, disk tampering

Setup:   pip install pycryptodome
Tests:   cd iss && python -m unittest test_iss -v
Demo:    cd iss
         python pki.py                  (once; asks for a passphrase for the private keys)
         terminal 1: python server.py   (asks for that passphrase and a storage password)
         terminal 2: python client.py   (asks for alice's key passphrase)
         then type:  chat hello | upload notes.txt | list | download notes.txt | quit

How a connection works:
1. Handshake: the server sends its certificate and a random value. The client checks
   the certificate with the CA's public key and that it was issued to "server", then
   sends a random secret encrypted with the server's RSA public key (OAEP) plus its own
   random value. Both derive the AES-256 session key with HKDF from the secret and both
   random values, so every connection gets a new key.
2. Login (Person 1's Authenticator): the client sends its certificate, the server checks
   it (CA signature, dates, revocation) and sends a random challenge, the client signs it
   with its private key (RSA-PSS), and the server checks the signature against the
   certificate. The username is taken from the certificate.
3. Commands: everything goes through SecureChannel (AES-GCM).

The handshake imports `securecomm` from the repo's `src/` folder automatically.
After `pip install -e .` it is imported as a normal package.
