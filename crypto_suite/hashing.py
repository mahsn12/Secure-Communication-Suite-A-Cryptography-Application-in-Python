"""Hashing module: detect changes in data.

SHA-256 is a fingerprint that anyone can calculate, so it detects accidental changes.
HMAC also needs a secret key, so an attacker cannot change the data and fix the tag.
PBKDF2 is a slow, salted hash for passwords.
"""

import hashlib
import hmac

PBKDF2_ITERATIONS = 600_000  # slow on purpose, to make guessing passwords expensive


def sha256(data):
    """Return the SHA-256 hash of bytes as a hex string."""
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    """Return the SHA-256 hash of a file as a hex string."""
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def hmac_sha256(key, data):
    """Return an HMAC-SHA256 tag (32 bytes) for the data."""
    return hmac.digest(key, data, "sha256")


def verify_hmac(key, data, tag):
    """Return True if the data is unchanged, False if it was tampered with."""
    # compare_digest always takes the same time, so timing does not leak the correct tag.
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def derive_key(password, salt):
    """Turn a password into 32 bytes: a stored login hash or an AES-256 key."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
