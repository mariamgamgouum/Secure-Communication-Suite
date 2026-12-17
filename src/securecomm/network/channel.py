"""
channel.py - the encrypted channel (the heart of the ISS module).

After the handshake, both sides share a 32-byte AES session key. Every
message after that goes through SecureChannel:

    send(dict) -> JSON -> AES-GCM encrypt -> frame -> socket
    socket -> frame -> check sequence number -> AES-GCM decrypt+verify -> dict

What protects against what:
  * Eavesdropping  -> AES encryption (confidentiality)
  * Tampering      -> GCM authentication tag; decrypt_and_verify() raises
                      if even one bit changed (integrity)
  * Replay         -> every message carries a sequence number 0,1,2,... and
                      the receiver only accepts the number it expects next
  * Reflection     -> the associated data includes a direction byte
                      (client->server is 0x01, server->client is 0x02), so a
                      message bounced back to its sender fails to decrypt.

The encryption itself is the suite's block cipher module
(securecomm.block_cipher.aes_cipher): AES-256-GCM with a fresh random 12-byte
nonce per message.

Wire format of one encrypted frame:
    [ 8-byte sequence number ][ 12-byte nonce ][ ciphertext ][ 16-byte GCM tag ]
The sequence number is sent in the clear but, together with the direction
byte, is GCM "associated data" (AAD), so it is authenticated: changing it
breaks the tag.

Needs: framing.py (send_frame/recv_frame) and a session key from the
handshake (handshake.py).
"""
import json

from securecomm.block_cipher import aes_cipher
from securecomm.config import AES_KEY_SIZE
from securecomm.network.framing import send_frame, recv_frame

SEQ_SIZE = 8
CLIENT_TO_SERVER = b"\x01"
SERVER_TO_CLIENT = b"\x02"


class SecurityError(Exception):
    """Base class: something an attacker could have caused. Close the connection."""


class TamperError(SecurityError):
    """The GCM tag did not verify: the message was modified (or the key is wrong)."""


class ReplayError(SecurityError):
    """The sequence number was not the one we expected: replayed, dropped or reordered."""


class SecureChannel:
    def __init__(self, sock, session_key: bytes, is_client: bool):
        if len(session_key) != AES_KEY_SIZE:
            raise ValueError(f"session key must be {AES_KEY_SIZE} bytes (AES-256)")
        self.sock = sock
        self.key = session_key
        # Each side sends in one direction and receives in the other.
        if is_client:
            self.send_dir, self.recv_dir = CLIENT_TO_SERVER, SERVER_TO_CLIENT
        else:
            self.send_dir, self.recv_dir = SERVER_TO_CLIENT, CLIENT_TO_SERVER
        self.send_seq = 0     # number of the next message we send
        self.recv_seq = 0     # number of the next message we expect

    # --- public API --------------------------------------------------------
    def send(self, message: dict) -> None:
        """Encrypt a dict and send it as one frame."""
        plaintext = json.dumps(message).encode()
        header = self.send_seq.to_bytes(SEQ_SIZE, "big")
        # The direction and seq number are authenticated (AAD), not encrypted.
        blob = aes_cipher.encrypt(self.key, plaintext, aad=self.send_dir + header)
        send_frame(self.sock, header + blob)
        self.send_seq += 1

    def recv(self) -> dict:
        """Receive one frame, check it, decrypt it and return the dict."""
        frame = recv_frame(self.sock)
        if len(frame) < SEQ_SIZE + aes_cipher.OVERHEAD:
            raise TamperError("frame too short")

        header, blob = frame[:SEQ_SIZE], frame[SEQ_SIZE:]
        seq = int.from_bytes(header, "big")
        if seq != self.recv_seq:
            raise ReplayError(f"expected message #{self.recv_seq}, got #{seq}")

        try:
            plaintext = aes_cipher.decrypt(self.key, blob, aad=self.recv_dir + header)
        except ValueError:
            raise TamperError("authentication tag check failed - message was modified")

        self.recv_seq += 1
        return json.loads(plaintext)

    def close(self) -> None:
        self.sock.close()
