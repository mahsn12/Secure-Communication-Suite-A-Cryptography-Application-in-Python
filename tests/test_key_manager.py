import time

import pytest

from crypto_suite import hashing, key_manager
from crypto_suite.public_key import sign, verify

PASSWORD = "correct password"


@pytest.fixture(autouse=True)
def alice_keys(tmp_path, monkeypatch):
    """Give every test a temporary key folder that contains Alice's keys."""
    monkeypatch.setattr(key_manager, "KEYS_DIR", tmp_path / "keys")
    monkeypatch.setattr(hashing, "PBKDF2_ITERATIONS", 1000)
    key_manager.create_user_keys("alice", PASSWORD)


def test_stored_private_and_public_keys_match():
    signature = sign(key_manager.load_private_key("alice", PASSWORD), b"hello")
    assert verify(key_manager.get_public_key("alice"), b"hello", signature)


def test_wrong_password_cannot_open_the_private_key():
    with pytest.raises(ValueError):
        key_manager.load_private_key("alice", "wrong password")


def test_private_key_is_never_stored_unprotected():
    private_key = key_manager.load_private_key("alice", PASSWORD)
    content = (key_manager.KEYS_DIR / "alice.json").read_text()
    assert "PRIVATE KEY" not in content
    assert b"PRIVATE KEY".hex() not in content
    assert private_key.export_key().hex() not in content


def test_existing_keys_are_not_overwritten():
    public_key = key_manager.get_public_key("alice")
    with pytest.raises(FileExistsError):
        key_manager.create_user_keys("alice", PASSWORD)
    assert key_manager.get_public_key("alice") == public_key


def test_unknown_and_unsafe_usernames_are_rejected():
    with pytest.raises(FileNotFoundError):
        key_manager.get_public_key("nobody")
    with pytest.raises(ValueError):
        key_manager.get_public_key("../users")


def test_session_key_is_shared_and_new_each_time():
    public_key = key_manager.get_public_key("alice")
    private_key = key_manager.load_private_key("alice", PASSWORD)

    session_key, blob = key_manager.wrap_session_key(public_key)
    assert len(session_key) == 32
    assert key_manager.unwrap_session_key(private_key, blob) == session_key
    assert key_manager.wrap_session_key(public_key)[0] != session_key


def test_user_file_opens_only_with_the_password(tmp_path):
    file = tmp_path / "secret.txt"
    file.write_bytes(b"top secret")
    encrypted_path = key_manager.encrypt_user_file("alice", file)
    file.unlink()

    with pytest.raises(ValueError):
        key_manager.decrypt_user_file("alice", "wrong password", encrypted_path)
    key_manager.decrypt_user_file("alice", PASSWORD, encrypted_path)
    assert file.read_bytes() == b"top secret"


def test_rotation_replaces_the_keys():
    old_public_key = key_manager.get_public_key("alice")
    _, old_blob = key_manager.wrap_session_key(old_public_key)

    key_manager.rotate_user_keys("alice", PASSWORD)
    assert key_manager.get_public_key("alice") != old_public_key
    with pytest.raises(ValueError):
        key_manager.unwrap_session_key(key_manager.load_private_key("alice", PASSWORD), old_blob)


def test_rotation_needs_the_correct_password():
    public_key = key_manager.get_public_key("alice")
    with pytest.raises(ValueError):
        key_manager.rotate_user_keys("alice", "wrong password")
    assert key_manager.get_public_key("alice") == public_key


def test_keys_expire_and_rotation_renews_them(monkeypatch):
    assert not key_manager.keys_expired("alice")

    later = time.time() + key_manager.KEY_LIFETIME_SECONDS + 1
    monkeypatch.setattr(time, "time", lambda: later)
    assert key_manager.keys_expired("alice")

    key_manager.rotate_user_keys("alice", PASSWORD)
    assert not key_manager.keys_expired("alice")


def test_deleted_keys_are_gone():
    key_manager.delete_user_keys("alice")
    assert not (key_manager.KEYS_DIR / "alice.json").exists()
