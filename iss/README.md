# ISS module - Person 2 part (CSE461 Secure Communication Suite)

Files (in build order):
1. framing.py       - send/receive whole messages over TCP (length prefix)
2. channel.py       - SecureChannel: AES-GCM + sequence numbers (tamper/replay protection)
3. storage.py       - encrypted file storage on the server (data at rest)
4. server.py        - threaded server: handshake -> login -> command loop
5. client.py        - SecureClient + a small command-line client
6. person1_stubs.py - TEMPORARY fake versions of Person 1's functions (insecure!)
7. test_iss.py      - tests, including tampering, replay, reflection, disk tampering

Setup:   pip install pycryptodome
Tests:   python -m unittest test_iss -v
Demo:    terminal 1: python server.py     terminal 2: python client.py
         then type:  chat hello | upload notes.txt | list | download notes.txt | quit

Plugging in Person 1: replace the imports from person1_stubs in server.py and
client.py with Person 1's module. Their client_handshake/server_handshake must
return SecureChannel(sock, session_key, is_client=True/False).
