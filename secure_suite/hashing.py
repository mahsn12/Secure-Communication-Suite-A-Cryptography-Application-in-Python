"""
Hashing Module (Member 3)
=========================
- SHA-256 digests for text and files (files are streamed in chunks, so large
  files never need to fit in memory).
- HMAC-SHA256 for message integrity + authenticity (needs a shared secret key).
- Verify functions that report whether data was tampered with.
- PBKDF2-HMAC-SHA256 password hashing helpers (used by the Authentication module).

SHA-256, HMAC and PBKDF2 are our own from-scratch implementations
(see sha256.py). hashlib is used only in the tests, to cross-check results.

All comparisons of digests/tags use hmac.compare_digest, the standard library's
constant-time byte comparison (it only compares, it does no hashing), to avoid
timing attacks.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from hmac import compare_digest  # constant-time comparison only
from typing import Union

from . import sha256 as _sha

BytesLike = Union[bytes, bytearray, str]

CHUNK_SIZE = 64 * 1024           # 64 KiB per read when hashing files
# Work factor for password hashing. Our PBKDF2 is pure Python, so 10,000
# iterations already takes ~1-2 s per login. The value is stored per user,
# so it can be raised later without breaking existing accounts.
PBKDF2_ITERATIONS = 10_000
SALT_SIZE = 16                   # 128-bit random salt
HMAC_KEY_SIZE = 32               # 256-bit HMAC key


def _to_bytes(data: BytesLike) -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise TypeError(f"Expected str or bytes, got {type(data).__name__}")


# --------------------------------------------------------------------------- #
# Result object returned by every verify_* function
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    message: str

    @property
    def tampered(self) -> bool:
        return not self.valid

    def __bool__(self) -> bool:  # allows: if verify_text(...):
        return self.valid


# --------------------------------------------------------------------------- #
# SHA-256
# --------------------------------------------------------------------------- #
def sha256_text(text: BytesLike) -> str:
    """Return the hex SHA-256 digest of a string or bytes."""
    return _sha.SHA256(_to_bytes(text)).hexdigest()


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 digest of a file (streamed in chunks)."""
    h = _sha.SHA256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_text(text: BytesLike, expected_hex: str) -> VerificationResult:
    actual = sha256_text(text)
    if compare_digest(actual, expected_hex.lower()):
        return VerificationResult(True, "Integrity OK: SHA-256 digest matches.")
    return VerificationResult(False, "TAMPERING DETECTED: SHA-256 digest does not match.")


def verify_file(path: str, expected_hex: str) -> VerificationResult:
    if not os.path.isfile(path):
        return VerificationResult(False, f"File not found: {path}")
    actual = sha256_file(path)
    if compare_digest(actual, expected_hex.lower()):
        return VerificationResult(True, f"Integrity OK: '{os.path.basename(path)}' is unchanged.")
    return VerificationResult(False, f"TAMPERING DETECTED: '{os.path.basename(path)}' has been modified.")


# --------------------------------------------------------------------------- #
# HMAC-SHA256
# --------------------------------------------------------------------------- #
def generate_hmac_key(size: int = HMAC_KEY_SIZE) -> bytes:
    """Random secret key for HMAC (from the OS CSPRNG)."""
    return os.urandom(size)


def hmac_sha256(key: bytes, message: BytesLike) -> str:
    """Return the hex HMAC-SHA256 tag of a message."""
    if not key:
        raise ValueError("HMAC key must not be empty")
    return _sha.HMAC_SHA256(_to_bytes(key), _to_bytes(message)).hexdigest()


def verify_hmac(key: bytes, message: BytesLike, tag_hex: str) -> VerificationResult:
    expected = hmac_sha256(key, message)
    if compare_digest(expected, tag_hex.lower()):
        return VerificationResult(True, "Integrity OK: HMAC tag is valid (message is authentic).")
    return VerificationResult(
        False, "TAMPERING DETECTED: HMAC tag is invalid (message or tag was altered, or wrong key)."
    )


def protect_message(key: bytes, message: BytesLike) -> str:
    """Package a message with its HMAC tag as a JSON string (ready to send)."""
    msg = _to_bytes(message)
    return json.dumps({
        "message": base64.b64encode(msg).decode("ascii"),
        "hmac": hmac_sha256(key, msg),
    })


def open_message(key: bytes, package: str) -> tuple[bytes | None, VerificationResult]:
    """Unpack a protect_message() package. Returns (message, result);
    message is None when verification fails."""
    try:
        obj = json.loads(package)
        msg = base64.b64decode(obj["message"], validate=True)
        tag = obj["hmac"]
    except (ValueError, KeyError, TypeError):
        return None, VerificationResult(False, "TAMPERING DETECTED: package is malformed.")
    result = verify_hmac(key, msg, tag)
    return (msg if result.valid else None), result


# --------------------------------------------------------------------------- #
# PBKDF2 password hashing (used by the Authentication module)
# --------------------------------------------------------------------------- #
def generate_salt(size: int = SALT_SIZE) -> bytes:
    return os.urandom(size)


def pbkdf2_hash(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Derive a 32-byte key from a password with PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str):
        raise TypeError("password must be a str")
    return _sha.pbkdf2_hmac_sha256(password.encode("utf-8"), salt, iterations, 32)


def verify_password_hash(password: str, salt: bytes, iterations: int, expected: bytes) -> bool:
    return compare_digest(pbkdf2_hash(password, salt, iterations), expected)
