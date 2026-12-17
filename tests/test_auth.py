import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from crypto_suite import auth, hashing

PASSWORD = "correct password"


@pytest.fixture(autouse=True)
def temporary_users(tmp_path, monkeypatch):
    """Use a temporary user file, and fewer iterations to keep the tests fast."""
    monkeypatch.setattr(auth, "USERS_FILE", tmp_path / "data" / "users.json")
    monkeypatch.setattr(hashing, "PBKDF2_ITERATIONS", 1000)


def fail_login(times):
    for _ in range(times):
        assert not auth.login("alice", "wrong password")


def test_login_accepts_only_the_correct_password():
    auth.register("alice", PASSWORD)
    assert auth.login("alice", PASSWORD)
    assert not auth.login("alice", "wrong password")


def test_unknown_user_cannot_log_in():
    assert not auth.login("nobody", PASSWORD)
    assert not auth.is_locked("nobody")


def test_password_is_stored_only_as_a_salted_hash():
    auth.register("alice", PASSWORD)
    auth.register("bob", PASSWORD)
    assert PASSWORD not in auth.USERS_FILE.read_text()

    users = json.loads(auth.USERS_FILE.read_text())
    assert users["alice"]["password_hash"] != users["bob"]["password_hash"]


@pytest.mark.parametrize(
    "username, password",
    [("", PASSWORD), ("../alice", PASSWORD), ("Alice", PASSWORD), ("alice\n", PASSWORD), ("alice", "short")],
)
def test_invalid_registration_is_refused(username, password):
    with pytest.raises(ValueError):
        auth.register(username, password)


def test_existing_user_cannot_be_replaced():
    auth.register("alice", PASSWORD)
    with pytest.raises(ValueError):
        auth.register("alice", "attacker password")
    assert auth.login("alice", PASSWORD)


def test_account_locks_then_unlocks_after_the_waiting_time(monkeypatch):
    auth.register("alice", PASSWORD)
    fail_login(auth.MAX_FAILED_ATTEMPTS)
    assert auth.is_locked("alice")
    assert not auth.login("alice", PASSWORD)

    later = time.time() + auth.LOCK_SECONDS + 1
    monkeypatch.setattr(time, "time", lambda: later)
    assert not auth.is_locked("alice")
    assert auth.login("alice", PASSWORD)


def test_successful_login_resets_failed_attempts():
    auth.register("alice", PASSWORD)
    for _ in range(2):
        fail_login(auth.MAX_FAILED_ATTEMPTS - 1)
        assert auth.login("alice", PASSWORD)


def test_users_registering_at_the_same_time_are_all_saved():
    names = [f"user{number}" for number in range(20)]
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda name: auth.register(name, PASSWORD), names))
    assert all(auth.login(name, PASSWORD) for name in names)
