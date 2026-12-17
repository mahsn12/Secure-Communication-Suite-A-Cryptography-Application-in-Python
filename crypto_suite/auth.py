"""Authentication module: register and log in with a password.

Passwords are never stored. Each user gets a random salt and a PBKDF2 hash,
saved in a JSON file. Too many wrong passwords lock the account for a while.
"""

import hmac
import json
import re
import threading
import time
from pathlib import Path

from Crypto.Random import get_random_bytes

from crypto_suite.hashing import derive_key

USERS_FILE = Path(__file__).parent.parent / "data" / "users.json"
MIN_PASSWORD_LENGTH = 8
MAX_FAILED_ATTEMPTS = 5
LOCK_SECONDS = 300

# The server handles each client in its own thread, so only one may use the file at a time.
_users_lock = threading.Lock()


def list_users():
    """Return the names of all registered users."""
    with _users_lock:
        return list(_load_users())


def check_username(username):
    """Raise ValueError if the name is not allowed. Allowed names are safe as file names."""
    if not re.fullmatch(r"[a-z0-9]{1,30}", username):
        raise ValueError("Username must be 1-30 lowercase letters or digits")


def register(username, password):
    """Create a new user, or raise ValueError with the reason it was refused."""
    check_username(username)
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must have at least {MIN_PASSWORD_LENGTH} characters")

    with _users_lock:
        users = _load_users()
        if username in users:
            raise ValueError("Username is already taken")

        salt = get_random_bytes(16)
        users[username] = {
            "salt": salt.hex(),
            "password_hash": derive_key(password, salt).hex(),
            "failed_attempts": 0,
            "locked_until": 0,
        }
        _save_users(users)


def login(username, password):
    """Return True if the password is correct and the account is not locked."""
    with _users_lock:
        users = _load_users()
        user = users.get(username)
        if user is None or time.time() < user["locked_until"]:
            return False

        password_hash = derive_key(password, bytes.fromhex(user["salt"]))
        correct = hmac.compare_digest(password_hash, bytes.fromhex(user["password_hash"]))

        if correct:
            user["failed_attempts"] = 0
        else:
            user["failed_attempts"] += 1
            if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                user["locked_until"] = time.time() + LOCK_SECONDS
                user["failed_attempts"] = 0
        _save_users(users)
        return correct


def is_locked(username):
    """Return True if the account is locked, so the app can explain a failed login."""
    with _users_lock:
        user = _load_users().get(username)
        return user is not None and time.time() < user["locked_until"]


def _load_users():
    if not USERS_FILE.exists():
        return {}
    return json.loads(USERS_FILE.read_text())


def _save_users(users):
    USERS_FILE.parent.mkdir(exist_ok=True)
    USERS_FILE.write_text(json.dumps(users, indent=2))
