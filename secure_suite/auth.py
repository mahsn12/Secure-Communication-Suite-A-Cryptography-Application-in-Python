"""
Authentication Module (Member 3)
================================
Password-based authentication built on the Hashing module.

- register / login / change_password
- Passwords are NEVER stored in plain text: each user gets a random 16-byte
  salt and the password is stored as PBKDF2-HMAC-SHA256(password, salt, iters).
- User database: SQLite (single file, no server needed).
- Account lock-out after N consecutive failed attempts (timed lock, or
  permanent until an admin unlocks it).
- Challenge-response login (password never crosses the network):
      server -> client : salt, iterations, random nonce
      client -> server : HMAC-SHA256(PBKDF2(password, salt), nonce)
  Each nonce is single-use and expires, which blocks replay attacks.
"""

from __future__ import annotations

from hmac import compare_digest  # constant-time comparison only (no hashing)
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from . import hashing

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD_LEN = 8


class AuthError(Exception):
    """Raised for invalid input (bad username, weak password, duplicate user...)."""


@dataclass(frozen=True)
class AuthResult:
    success: bool
    message: str
    locked: bool = False
    attempts_left: Optional[int] = None

    def __bool__(self) -> bool:
        return self.success


class AuthManager:
    def __init__(
        self,
        db_path: str = "users.db",
        max_attempts: int = 5,
        lockout_seconds: Optional[int] = 300,   # None = locked until admin unlock
        iterations: int = hashing.PBKDF2_ITERATIONS,
        challenge_ttl: int = 60,
        clock: Callable[[], float] = time.time,
    ):
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.db_path = db_path
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self.iterations = iterations
        self.challenge_ttl = challenge_ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._challenges: dict[str, tuple[str, bytes, float]] = {}  # id -> (user, nonce, expiry)
        self._server_secret = os.urandom(32)  # for fake salts of unknown users
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   username        TEXT PRIMARY KEY,
                   salt            BLOB NOT NULL,
                   password_hash   BLOB NOT NULL,
                   iterations      INTEGER NOT NULL,
                   failed_attempts INTEGER NOT NULL DEFAULT 0,
                   locked_until    REAL,          -- epoch secs; -1 = permanent
                   created_at      REAL NOT NULL
               )"""
        )
        self._conn.commit()

    # ------------------------------------------------------------------ utils
    def close(self) -> None:
        self._conn.close()

    def _get_user(self, username: str):
        return self._conn.execute(
            "SELECT salt, password_hash, iterations, failed_attempts, locked_until "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    def user_exists(self, username: str) -> bool:
        with self._lock:
            return self._get_user(username) is not None

    def _is_locked(self, locked_until) -> bool:
        if locked_until is None:
            return False
        if locked_until == -1:
            return True
        return self._clock() < locked_until

    def is_locked(self, username: str) -> bool:
        with self._lock:
            row = self._get_user(username)
        return bool(row) and self._is_locked(row[4])

    def _record_failure(self, username: str, failed: int) -> AuthResult:
        failed += 1
        if failed >= self.max_attempts:
            until = -1 if self.lockout_seconds is None else self._clock() + self.lockout_seconds
            self._conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
                (failed, until, username),
            )
            self._conn.commit()
            return AuthResult(False, f"Too many failed attempts. Account '{username}' is now locked.",
                              locked=True, attempts_left=0)
        self._conn.execute("UPDATE users SET failed_attempts = ? WHERE username = ?", (failed, username))
        self._conn.commit()
        return AuthResult(False, "Invalid username or password.", attempts_left=self.max_attempts - failed)

    def _record_success(self, username: str) -> None:
        self._conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?", (username,)
        )
        self._conn.commit()

    # --------------------------------------------------------------- register
    def register(self, username: str, password: str) -> AuthResult:
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            raise AuthError("Username must be 3-32 chars: letters, digits, '_', '.', '-'.")
        if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
            raise AuthError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
        salt = hashing.generate_salt()
        pw_hash = hashing.pbkdf2_hash(password, salt, self.iterations)
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT INTO users (username, salt, password_hash, iterations, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, salt, pw_hash, self.iterations, self._clock()),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                raise AuthError(f"User '{username}' already exists.") from None
        return AuthResult(True, f"User '{username}' registered.")

    # ------------------------------------------------------------------ login
    def login(self, username: str, password: str) -> AuthResult:
        with self._lock:
            row = self._get_user(username)
            if row is None:
                # Burn the same CPU time so attackers can't detect valid usernames.
                hashing.pbkdf2_hash(password or "", b"\x00" * hashing.SALT_SIZE, self.iterations)
                return AuthResult(False, "Invalid username or password.")
            salt, stored, iters, failed, locked_until = row
            if self._is_locked(locked_until):
                return AuthResult(False, f"Account '{username}' is locked.", locked=True, attempts_left=0)
            if locked_until not in (None, -1):  # timed lock expired -> fresh start
                failed = 0
            if hashing.verify_password_hash(password, salt, iters, stored):
                self._record_success(username)
                return AuthResult(True, f"Welcome, {username}!")
            return self._record_failure(username, failed)

    def change_password(self, username: str, old_password: str, new_password: str) -> AuthResult:
        res = self.login(username, old_password)
        if not res:
            return res
        if len(new_password) < MIN_PASSWORD_LEN:
            raise AuthError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
        salt = hashing.generate_salt()
        with self._lock:
            self._conn.execute(
                "UPDATE users SET salt = ?, password_hash = ?, iterations = ? WHERE username = ?",
                (salt, hashing.pbkdf2_hash(new_password, salt, self.iterations), self.iterations, username),
            )
            self._conn.commit()
        return AuthResult(True, "Password changed.")

    def unlock(self, username: str) -> None:
        """Admin action: clear the lock and failed-attempt counter."""
        with self._lock:
            self._record_success(username)

    # ----------------------------------------------------- challenge-response
    def create_challenge(self, username: str) -> dict:
        """Step 1 (server). Returns what the server sends to the client."""
        with self._lock:
            row = self._get_user(username)
            if row is None:
                # Fake but stable salt: unknown users look identical to real ones.
                # Raw random-looking bytes, same format as a real salt.
                salt = bytes.fromhex(hashing.hmac_sha256(self._server_secret, username))[:hashing.SALT_SIZE]
                iters = self.iterations
            else:
                salt, iters = row[0], row[2]
            now = self._clock()
            # purge expired challenges
            for cid in [c for c, v in self._challenges.items() if v[2] < now]:
                del self._challenges[cid]
            challenge_id = os.urandom(16).hex()
            nonce = os.urandom(32)
            self._challenges[challenge_id] = (username, nonce, now + self.challenge_ttl)
        return {"challenge_id": challenge_id, "salt": salt.hex(), "iterations": iters, "nonce": nonce.hex()}

    @staticmethod
    def compute_response(password: str, challenge: dict) -> str:
        """Step 2 (client). The password itself is never sent."""
        key = hashing.pbkdf2_hash(password, bytes.fromhex(challenge["salt"]), challenge["iterations"])
        return hashing.hmac_sha256(key, bytes.fromhex(challenge["nonce"]))

    def verify_response(self, challenge_id: str, response_hex: str) -> AuthResult:
        """Step 3 (server). Each challenge can be used exactly once."""
        with self._lock:
            entry = self._challenges.pop(challenge_id, None)  # single-use
            if entry is None:
                return AuthResult(False, "Unknown or already-used challenge (possible replay).")
            username, nonce, expiry = entry
            if self._clock() > expiry:
                return AuthResult(False, "Challenge expired.")
            row = self._get_user(username)
            if row is None:
                return AuthResult(False, "Invalid username or password.")
            salt, stored, iters, failed, locked_until = row
            if self._is_locked(locked_until):
                return AuthResult(False, f"Account '{username}' is locked.", locked=True, attempts_left=0)
            if locked_until not in (None, -1):
                failed = 0
            expected = hashing.hmac_sha256(stored, nonce)
            if compare_digest(expected, str(response_hex).lower()):
                self._record_success(username)
                return AuthResult(True, f"Welcome, {username}! (challenge-response)")
            return self._record_failure(username, failed)
