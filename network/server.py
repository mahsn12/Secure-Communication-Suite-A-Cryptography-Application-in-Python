"""Server: logs users in, shares their public keys and passes their messages on.

Messages for offline users are stored until they log in. Messages stay encrypted
and signed the whole time, so the server can neither read nor change them.

Run:  python -m network.server
Demo: python -m network.server --tamper    (the server changes every message)
"""

import json
import socket
import sys
import threading

from crypto_suite import auth
from crypto_suite.public_key import generate_rsa_keypair, key_to_pem
from network import protocol

PUBLIC_KEYS_FILE = protocol.DATA_DIR / "server_public_keys.json"
MAILBOX_DIR = protocol.DATA_DIR / "mailbox"  # one file of waiting messages per user
OK = {"type": "ok"}


class Server:
    def __init__(self, host=protocol.HOST, port=protocol.PORT, tamper=False):
        self.tamper = tamper
        self.online = {}  # username -> channel
        self.public_keys = load_json(PUBLIC_KEYS_FILE, {})  # username -> public key
        # Each client has its own thread. Rule: hold this lock to change the data above,
        # the mailboxes, or to send something to another user.
        self.lock = threading.Lock()

        self.listener = socket.create_server((host, port))
        self.listener.settimeout(1)  # wake up every second, so Ctrl+C works on Windows
        self.address = self.listener.getsockname()

        # A new key every start. Clients read the public half from this file.
        self.private_key, public_key = generate_rsa_keypair()
        protocol.SERVER_KEY_FILE.parent.mkdir(exist_ok=True)
        protocol.SERVER_KEY_FILE.write_bytes(key_to_pem(public_key))

    def run(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=self.handle_client, args=(connection,), daemon=True).start()

    def handle_client(self, connection):
        username = None
        try:
            with connection, connection.makefile("rb") as reader:
                channel = protocol.open_server_channel(connection, reader, self.private_key)
                username = self.log_in(channel)
                while True:
                    request = channel.receive()
                    channel.send(self.handle_request(username, request))
        except (OSError, ValueError, KeyError, TypeError):
            pass  # the client left or sent something invalid: end only this connection
        finally:
            if username:
                with self.lock:
                    del self.online[username]
                    self.send_user_list()
                print(f"{username} disconnected", flush=True)

    def log_in(self, channel):
        """Answer register and login requests until a user is online. Return the username."""
        while True:
            request = channel.receive()
            username, password = request["username"], request["password"]

            if request["type"] == "register":
                try:
                    auth.register(username, password)
                    channel.send(OK)
                except ValueError as reason:
                    channel.send(error(reason))
                continue

            if not auth.login(username, password):
                if auth.is_locked(username):
                    channel.send(error("Account is locked, try again later"))
                else:
                    channel.send(error("Wrong username or password"))
                continue

            # Password is correct. The client now unlocks its keys and sends its public key.
            channel.send(OK)
            public_key = channel.receive()["public_key"]

            with self.lock:
                if username in self.online:
                    channel.send(error("This user is already logged in"))
                    continue
                self.online[username] = channel
                self.save_public_key(username, public_key)
                channel.send(OK)
                print(f"{username} connected", flush=True)

                waiting = self.take_from_mailbox(username)
                if waiting:
                    print(f"  delivering {len(waiting)} stored message(s) to {username}", flush=True)
                for message in waiting:
                    channel.send(message)
                self.send_user_list()
            return username

    def handle_request(self, username, request):
        """Handle one request from a logged-in user and return the reply."""
        if request["type"] == "public_key":  # the user replaced their keys
            with self.lock:
                self.save_public_key(username, request["public_key"])
            return OK

        receiver = request["to"]
        receiver_key = self.public_keys.get(receiver)
        # Only users who logged in at least once have a public key.
        if receiver_key is None:
            return error(f"{receiver} cannot receive messages yet")

        if request["type"] == "get_public_key":
            return {"type": "ok", "public_key": receiver_key}

        if request["type"] == "message":
            body = request["body"]
            if self.tamper:
                body = change_one_byte(body)
            sender_key = self.public_keys[username]
            message = {"type": "message", "from": username, "public_key": sender_key, "body": body}

            delivered = self.deliver(receiver, message)
            note = "" if delivered else f" (stored until {receiver} is online)"
            print(f"{username} -> {receiver}: {body['ciphertext'][:40]}... (encrypted){note}", flush=True)
            if self.tamper:
                print("  ! message changed by the server", flush=True)
            return {"type": "ok", "delivered": delivered}

        return error("Unknown request")

    def deliver(self, receiver, message):
        """Send the message now if the receiver is online, otherwise store it. True if sent."""
        with self.lock:
            if receiver in self.online:
                try:
                    self.online[receiver].send(message)
                    return True
                except OSError:
                    pass  # the receiver is disconnecting right now
            self.add_to_mailbox(receiver, message)
            return False

    # The methods below are called only while holding self.lock.

    def send_user_list(self):
        """Tell everyone online who is registered and who is online."""
        users = {name: name in self.online for name in auth.list_users()}
        for channel in self.online.values():
            try:
                channel.send({"type": "users", "users": users})
            except OSError:
                pass  # this user is disconnecting right now

    def save_public_key(self, username, public_key):
        self.public_keys[username] = public_key
        save_json(PUBLIC_KEYS_FILE, self.public_keys)

    def add_to_mailbox(self, username, message):
        path = MAILBOX_DIR / f"{username}.json"
        save_json(path, load_json(path, []) + [message])

    def take_from_mailbox(self, username):
        path = MAILBOX_DIR / f"{username}.json"
        messages = load_json(path, [])
        path.unlink(missing_ok=True)
        return messages


def error(reason):
    return {"type": "error", "reason": str(reason)}


def change_one_byte(body):
    """For the tamper demo: flip one bit of the encrypted message."""
    fields = protocol.to_bytes_fields(body)
    fields["ciphertext"] = bytes([fields["ciphertext"][0] ^ 1]) + fields["ciphertext"][1:]
    return protocol.to_text_fields(fields)


def load_json(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


if __name__ == "__main__":
    try:
        server = Server(tamper="--tamper" in sys.argv)
    except OSError as reason:
        sys.exit(f"Cannot start the server: {reason}")
    print("Server listening on {}:{}".format(*server.address), flush=True)
    try:
        server.run()
    except KeyboardInterrupt:
        print("Server stopped")
