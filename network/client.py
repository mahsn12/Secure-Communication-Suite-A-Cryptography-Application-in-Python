"""Client: one user's connection to the server.

How replies work: a background thread reads everything the server sends.
Chat messages and user lists go to the app (through on_message and on_users);
replies to our own requests go into a queue, where request() waits for them.
"""

import queue
import re
import socket
import threading
import time
from pathlib import Path

from crypto_suite import key_manager
from crypto_suite.public_key import key_from_pem, key_to_pem
from network import protocol

DOWNLOADS_DIR = protocol.DATA_DIR / "downloads"
MAX_FILE_BYTES = 10 * 1024 * 1024


class Client:
    """
    on_message(sender, message): message is a dict with "filename" and "data",
        or None if it was rejected (changed, forged or repeated).
    on_users(users): users is a dict {name: True if online}.
    Both are called from the background thread.

    Requests raise ValueError if the server refuses, or ConnectionError if the connection is lost.
    """

    def __init__(self, on_message, on_users=lambda users: None, host=protocol.HOST, port=protocol.PORT):
        self.on_message = on_message
        self.on_users = on_users
        self.username = None
        self.private_key = None
        self.replies = queue.Queue()
        self.seen_message_ids = set()  # to reject a message that is sent again

        server_key = key_from_pem(protocol.SERVER_KEY_FILE.read_bytes())
        self.connection = socket.create_connection((host, port))
        reader = self.connection.makefile("rb")
        self.channel = protocol.open_client_channel(self.connection, reader, server_key)
        threading.Thread(target=self.receive_forever, daemon=True).start()

    def register(self, username, password):
        self.request({"type": "register", "username": username, "password": password})

    def login(self, username, password):
        """Log in, unlock the user's keys (or create them) and send the public key to the server."""
        self.request({"type": "login", "username": username, "password": password})
        try:
            self.private_key = key_manager.load_private_key(username, password)
        except FileNotFoundError:  # first login on this computer
            key_manager.create_user_keys(username, password)
            self.private_key = key_manager.load_private_key(username, password)
        except ValueError:
            self.close()  # the server is waiting for our public key, so end this connection
            raise ValueError("Your saved keys were created with a different password") from None

        self.username = username
        self.send_public_key()

    def send(self, receiver, data, filename=None):
        """Encrypt and sign data for a user. Returns (what the server sees, delivered now?)."""
        reply = self.request({"type": "get_public_key", "to": receiver})
        receiver_key = key_from_pem(reply["public_key"])
        body = protocol.seal_message(self.username, receiver, self.private_key, receiver_key, data, filename)
        reply = self.request({"type": "message", "to": receiver, "body": body})
        return body, reply["delivered"]

    def send_file(self, receiver, path):
        path = Path(path)
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("The file is larger than 10 MB")
        return self.send(receiver, path.read_bytes(), path.name)

    def rotate_keys(self, password):
        key_manager.rotate_user_keys(self.username, password)
        self.private_key = key_manager.load_private_key(self.username, password)
        self.send_public_key()

    def send_public_key(self):
        public_key = key_to_pem(self.private_key.public_key()).decode()
        self.request({"type": "public_key", "public_key": public_key})

    def close(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)  # also wakes up the background thread
        except OSError:
            pass  # already closed
        self.connection.close()

    def request(self, packet):
        """Send a request and wait for the server's reply."""
        try:
            self.channel.send(packet)
            reply = self.replies.get()
        except OSError:
            reply = None
        if reply is None:
            raise ConnectionError("Connection to the server was lost")
        if reply["type"] == "error":
            raise ValueError(reply["reason"])
        return reply

    def receive_forever(self):
        """Background thread: read everything the server sends."""
        try:
            while True:
                packet = self.channel.receive()
                if packet["type"] == "message":
                    self.on_message(packet["from"], self.open(packet))
                elif packet["type"] == "users":
                    self.on_users(packet["users"])
                else:
                    self.replies.put(packet)
        except (OSError, ValueError):
            self.close()
            self.replies.put(None)  # wake up a request that is still waiting

    def open(self, packet):
        """Return the message, or None if it was changed, forged or already received."""
        try:
            sender_key = key_from_pem(packet["public_key"])
            message = protocol.open_message(
                packet["body"], packet["from"], self.username, sender_key, self.private_key
            )
        except (ValueError, KeyError, TypeError):
            return None
        if message["id"] in self.seen_message_ids:
            return None
        self.seen_message_ids.add(message["id"])
        return message


def printable(text):
    """Replace control characters, which another user could send to fake text on the screen."""
    return "".join(char if char.isprintable() else "?" for char in text)


def save_file(sender, message):
    """Save a received file in the downloads folder and return its path."""
    # The name comes from another user, so keep only characters that are safe in a file name.
    safe_name = re.sub(r"[^\w.-]", "_", message["filename"])[-100:]
    path = DOWNLOADS_DIR / f"{sender}_{time.strftime('%H%M%S')}_{safe_name}"
    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    path.write_bytes(message["data"])
    return path
