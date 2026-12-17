"""Protocol module: the two layers of protection used on the network.

1. SecureChannel encrypts everything between one client and the server,
   including passwords.
2. seal_message / open_message protect a message from sender to receiver,
   so the server only forwards data that it cannot read or change.
"""

import json
import threading
import time
from base64 import b64decode, b64encode
from pathlib import Path

from Crypto.Random import get_random_bytes

from crypto_suite.block_cipher import aes_decrypt, aes_encrypt
from crypto_suite.hashing import hmac_sha256
from crypto_suite.key_manager import unwrap_session_key, wrap_session_key
from crypto_suite.public_key import sign, verify

HOST = "127.0.0.1"
PORT = 5050
DATA_DIR = Path(__file__).parent.parent / "data"
# The server writes its public key here, and clients use it to recognise the real server.
SERVER_KEY_FILE = DATA_DIR / "server_public.pem"

MAX_PACKET_BYTES = 32 * 1024 * 1024
MAX_MESSAGE_AGE_SECONDS = 7 * 24 * 60 * 60  # stored messages may wait a while


# --- Packets: one line of JSON, with bytes written as base64 ---
"""This is feilds text
{
    "nonce": "AQID",
    "ciphertext": "BAUG",
    "tag": "BwgJ"
}

this is fields bytes fields = {"nonce": b"\x01\x02\x03"}

tcp need bytes , storing needs text
"""

def to_text_fields(fields):
    return {name: b64encode(value).decode() for name, value in fields.items()}


def to_bytes_fields(fields):
    return {name: b64decode(value) for name, value in fields.items()}


def _write_line(connection, fields):
    connection.sendall(json.dumps(to_text_fields(fields)).encode() + b"\n")


def _read_line(reader):
    line = reader.readline(MAX_PACKET_BYTES)
    if not line.endswith(b"\n"):
        raise ConnectionError("Connection closed or packet too large")
    return to_bytes_fields(json.loads(line))


# --- Layer 1: client <-> server ---

# reader reads incoming bytes from the socket.
# _read_line(reader) returns a dictionary containing
# the nonce, ciphertext, and tag.

class SecureChannel:
    """Sends and receives encrypted packets (dicts) over one connection."""

    def __init__(self, connection, reader, send_key, receive_key):
        self._connection = connection
        self._reader = reader
        self._send_key = send_key
        self._receive_key = receive_key
        self._sent = 0
        self._received = 0
        self._send_lock = threading.Lock()  # several server threads may send to one client

    def send(self, packet):
        with self._send_lock:
            data = json.dumps({"number": self._sent, "packet": packet}).encode()
            _write_line(self._connection, aes_encrypt(self._send_key, data))
            self._sent += 1

    def receive(self):
        data = json.loads(aes_decrypt(self._receive_key, _read_line(self._reader)))
        # Numbering the packets detects any that are repeated, removed or reordered.
        if data["number"] != self._received:
            raise ValueError("Unexpected packet number")
        self._received += 1
        return data["packet"]


def open_client_channel(connection, reader, server_public_key):
    """Client side: send a session key that only the real server can unwrap."""
    nonce = _read_line(reader)["nonce"]
    session_key, blob = wrap_session_key(server_public_key)
    _write_line(connection, {"session_key": blob})
    client_key, server_key = _channel_keys(session_key, nonce)
    return SecureChannel(connection, reader, send_key=client_key, receive_key=server_key)


def open_server_channel(connection, reader, server_private_key):
    """Server side: the random nonce makes a recorded connection useless later."""
    nonce = get_random_bytes(16)
    _write_line(connection, {"nonce": nonce})
    session_key = unwrap_session_key(server_private_key, _read_line(reader)["session_key"])
    client_key, server_key = _channel_keys(session_key, nonce)
    return SecureChannel(connection, reader, send_key=server_key, receive_key=client_key)


def _channel_keys(session_key, nonce):
    """Make one key per direction, so a packet cannot be sent back to its sender."""
    return hmac_sha256(session_key, b"client" + nonce), hmac_sha256(session_key, b"server" + nonce)


# Both the client and server already have the same AES session key and nonce.
# Instead of using the original AES key directly, we use HMAC to derive two new AES keys.
#
# Example:
# session_key = ABC, nonce = 123
# HMAC(ABC, "client123") -> XYZ (client_key)
# HMAC(ABC, "server123") -> DEF (server_key)
#
# Both sides generate the same two keys independently without sending them.
#
# Client encrypts with XYZ, server decrypts with XYZ.
# Server encrypts with DEF, client decrypts with DEF.
#
# This prevents a reflection attack, where a hacker sends an encrypted
# message back to its original sender.

# --- Layer 2: sender -> receiver ---


def seal_message(sender, receiver, sender_private_key, receiver_public_key, data, filename=None):
    """Encrypt data for the receiver and sign it. filename is None for a text message."""
    message = {
        "id": get_random_bytes(16).hex(),
        "time": time.time(),
        "sender": sender,
        "receiver": receiver,
        "filename": filename,
        "data": b64encode(data).decode(),
    }
    session_key, blob = wrap_session_key(receiver_public_key)
    fields = {"session_key": blob, **aes_encrypt(session_key, json.dumps(message).encode())}
    fields["signature"] = sign(sender_private_key, _signed_part(fields))
    return to_text_fields(fields)


def open_message(body, sender, receiver, sender_public_key, receiver_private_key):
    """Verify and decrypt a sealed message, or raise ValueError if it cannot be trusted."""
    fields = to_bytes_fields(body)
    if not verify(sender_public_key, _signed_part(fields), fields["signature"]):
        raise ValueError("Invalid signature")

    session_key = unwrap_session_key(receiver_private_key, fields["session_key"])
    message = json.loads(aes_decrypt(session_key, fields))
    if (message["sender"], message["receiver"]) != (sender, receiver):
        raise ValueError("Message was written for someone else")
    if abs(time.time() - message["time"]) > MAX_MESSAGE_AGE_SECONDS:
        raise ValueError("Message is too old")

    message["data"] = b64decode(message["data"])
    return message


def _signed_part(fields):
    return fields["session_key"] + fields["nonce"] + fields["tag"] + fields["ciphertext"]
