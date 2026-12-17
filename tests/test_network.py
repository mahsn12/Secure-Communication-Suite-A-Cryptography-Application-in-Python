"""End-to-end tests: a real server and real clients, talking over TCP."""

import io
import queue
import threading
import time

import pytest

from crypto_suite import auth, hashing, key_manager
from crypto_suite.public_key import generate_rsa_keypair, key_to_pem
from network import client, protocol
from network.client import Client
from network import server as server_module
from network.server import Server

PASSWORD = "correct password"


class User:
    """A client that collects its incoming messages in a queue."""

    def __init__(self, server):
        self.inbox = queue.Queue()
        self.user_lists = queue.Queue()
        self.client = Client(
            lambda *item: self.inbox.put(item), self.user_lists.put, port=server.address[1]
        )

    def next_message(self):
        return self.inbox.get(timeout=5)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    data = tmp_path_factory.mktemp("data")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(auth, "USERS_FILE", data / "users.json")
        patch.setattr(key_manager, "KEYS_DIR", data / "keys")
        patch.setattr(protocol, "SERVER_KEY_FILE", data / "server_public.pem")
        patch.setattr(server_module, "PUBLIC_KEYS_FILE", data / "server_public_keys.json")
        patch.setattr(server_module, "MAILBOX_DIR", data / "mailbox")
        patch.setattr(hashing, "PBKDF2_ITERATIONS", 1000)
        server = Server(port=0)  # 0 = any free port
        threading.Thread(target=server.run, daemon=True).start()
        for name in ("alice", "bob"):
            auth.register(name, PASSWORD)
        yield server


@pytest.fixture
def users(server):
    alice, bob = User(server), User(server)
    alice.client.login("alice", PASSWORD)
    bob.client.login("bob", PASSWORD)
    yield alice, bob
    alice.client.close()
    bob.client.close()
    deadline = time.time() + 5
    while server.online and time.time() < deadline:
        time.sleep(0.01)


def test_messages_travel_both_ways(users):
    alice, bob = users
    alice.client.send("bob", "Hello Bob مرحبا".encode())
    sender, message = bob.next_message()
    assert (sender, message["data"].decode()) == ("alice", "Hello Bob مرحبا")

    bob.client.send("alice", b"Hello Alice")
    sender, message = alice.next_message()
    assert (sender, message["data"]) == ("bob", b"Hello Alice")


def test_largest_allowed_file_arrives_unchanged(users):
    alice, bob = users
    content = bytes(range(256)) * 40960  # 10 MB
    alice.client.send("bob", content, "photo.png")
    _, message = bob.next_message()
    assert message["filename"] == "photo.png"
    assert message["data"] == content


def test_received_file_cannot_escape_the_downloads_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(client, "DOWNLOADS_DIR", tmp_path / "downloads")
    path = client.save_file("alice", {"filename": "../../evil.txt", "data": b"x"})
    assert path.resolve().parent == (tmp_path / "downloads").resolve()
    assert path.read_bytes() == b"x"


def test_tampered_message_is_rejected_and_chat_continues(server, users, monkeypatch):
    alice, bob = users
    monkeypatch.setattr(server, "tamper", True)
    alice.client.send("bob", b"pay 10")
    assert bob.next_message() == ("alice", None)

    monkeypatch.setattr(server, "tamper", False)
    alice.client.send("bob", b"pay 10")
    assert bob.next_message()[1]["data"] == b"pay 10"


def test_repeated_message_is_rejected(users):
    alice, bob = users
    body = protocol.seal_message(
        "alice", "bob", alice.client.private_key, key_manager.get_public_key("bob"), b"pay 10"
    )
    for _ in range(2):
        alice.client.request({"type": "message", "to": "bob", "body": body})
    assert bob.next_message()[1]["data"] == b"pay 10"
    assert bob.next_message() == ("alice", None)


def test_chat_works_after_replacing_keys(users):
    alice, bob = users
    bob.client.rotate_keys(PASSWORD)
    alice.client.send("bob", b"new keys")
    assert bob.next_message()[1]["data"] == b"new keys"


def test_everyone_sees_who_is_online(server, users):
    alice, bob = users

    def wait_for_bob(online):
        while alice.user_lists.get(timeout=5).get("bob") != online:
            pass

    wait_for_bob(online=True)
    bob.client.close()
    wait_for_bob(online=False)


def test_message_to_an_offline_user_is_delivered_at_login(server, users):
    alice, _ = users
    erin = User(server)
    erin.client.register("erin", PASSWORD)
    erin.client.login("erin", PASSWORD)  # publishes Erin's public key
    erin.client.close()
    while "erin" in server.online:
        time.sleep(0.01)

    assert alice.client.send("erin", b"first")[1] is False
    assert alice.client.send("erin", b"second")[1] is False
    assert (server_module.MAILBOX_DIR / "erin.json").exists()
    assert b"first" not in (server_module.MAILBOX_DIR / "erin.json").read_bytes()  # stored encrypted

    erin = User(server)
    erin.client.login("erin", PASSWORD)
    assert [erin.next_message()[1]["data"] for _ in range(2)] == [b"first", b"second"]
    assert not (server_module.MAILBOX_DIR / "erin.json").exists()
    erin.client.close()


def test_stored_messages_and_keys_survive_a_server_restart(server, users):
    alice, _ = users
    frank = User(server)
    frank.client.register("frank", PASSWORD)
    frank.client.login("frank", PASSWORD)
    frank.client.close()
    while "frank" in server.online:
        time.sleep(0.01)
    alice.client.send("frank", b"sent before the restart")

    restarted = Server(port=0)  # a new server that reads the same files
    try:
        threading.Thread(target=restarted.run, daemon=True).start()
        assert {"alice", "bob", "frank"} <= restarted.public_keys.keys()
        frank = User(restarted)
        frank.client.login("frank", PASSWORD)
        assert frank.next_message()[1]["data"] == b"sent before the restart"
        frank.client.close()
    finally:
        # The new server wrote its own key file: put back the key of the server other tests use.
        protocol.SERVER_KEY_FILE.write_bytes(key_to_pem(server.private_key.public_key()))


def test_sending_to_a_user_without_keys_fails(users):
    with pytest.raises(ValueError, match="cannot receive"):
        users[0].client.send("nobody", b"hello")


def test_wrong_password_and_second_login_are_refused(server, users):
    intruder = User(server)
    with pytest.raises(ValueError, match="Wrong username or password"):
        intruder.client.login("alice", "wrong password")
    with pytest.raises(ValueError, match="already logged in"):
        intruder.client.login("alice", PASSWORD)
    intruder.client.close()


def test_new_user_can_register_and_log_in(server):
    carol = User(server)
    carol.client.register("carol", PASSWORD)
    with pytest.raises(ValueError, match="already taken"):
        carol.client.register("carol", PASSWORD)
    carol.client.login("carol", PASSWORD)
    carol.client.close()


def test_old_key_file_with_another_password_gives_a_clear_error(server):
    key_manager.create_user_keys("dave", "some other password")
    dave = User(server)
    dave.client.register("dave", PASSWORD)
    with pytest.raises(ValueError, match="different password"):
        dave.client.login("dave", PASSWORD)

    key_manager.delete_user_keys("dave")
    dave = User(server)  # try again on a new connection
    dave.client.login("dave", PASSWORD)
    dave.client.close()


def test_message_for_someone_else_or_from_the_past_is_rejected(monkeypatch):
    alice_private, alice_public = generate_rsa_keypair()
    bob_private, bob_public = generate_rsa_keypair()
    body = protocol.seal_message("alice", "bob", alice_private, bob_public, b"hello")
    assert protocol.open_message(body, "alice", "bob", alice_public, bob_private)["data"] == b"hello"

    with pytest.raises(ValueError, match="someone else"):
        protocol.open_message(body, "mallory", "bob", alice_public, bob_private)

    later = time.time() + protocol.MAX_MESSAGE_AGE_SECONDS + 1
    monkeypatch.setattr(time, "time", lambda: later)
    with pytest.raises(ValueError, match="too old"):
        protocol.open_message(body, "alice", "bob", alice_public, bob_private)


class RecordingConnection:
    """A fake socket that keeps everything written to it."""

    def __init__(self):
        self.sent = b""

    def sendall(self, data):
        self.sent += data


def test_channel_hides_passwords_and_rejects_repeated_packets():
    key = b"k" * 32
    wire = RecordingConnection()
    protocol.SecureChannel(wire, None, send_key=key, receive_key=key).send({"password": PASSWORD})
    assert PASSWORD.encode() not in wire.sent

    receiver = protocol.SecureChannel(None, io.BytesIO(wire.sent * 2), send_key=key, receive_key=key)
    assert receiver.receive() == {"password": PASSWORD}
    with pytest.raises(ValueError):
        receiver.receive()
