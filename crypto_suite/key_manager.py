"""Key management module: create, store, share, replace and delete keys.

Each user has one file, data/keys/<user>.json. The public key in it is readable by
anyone. The private key is encrypted with an AES key derived from the user's password.
"""

import json
import os
import time
from pathlib import Path

from Crypto.Random import get_random_bytes

from crypto_suite.auth import check_username
from crypto_suite.block_cipher import (
    aes_decrypt,
    aes_encrypt,
    decrypt_file,
    encrypt_file,
    generate_aes_key,
)
from crypto_suite.hashing import derive_key
from crypto_suite.public_key import (
    generate_rsa_keypair,
    key_from_pem,
    key_to_pem,
    rsa_decrypt,
    rsa_encrypt,
)

KEYS_DIR = Path(__file__).parent.parent / "data" / "keys"
KEY_LIFETIME_SECONDS = 90 * 24 * 60 * 60  # 90 days


# --- User keys (RSA) ---


def create_user_keys(user, password):
    """Create the user's RSA keys, or raise FileExistsError if they already exist."""
    _write_new_keys(user, password, mode="x")  # "x" = create only, never overwrite


def load_private_key(user, password):
    """Return the private key, or raise ValueError if the password is wrong."""
    stored = _read_keys(user)
    packet = {name: bytes.fromhex(value) for name, value in stored["private_key"].items()}
    storage_key = derive_key(password, bytes.fromhex(stored["salt"]))
    return key_from_pem(aes_decrypt(storage_key, packet))


def get_public_key(user):
    """Return the user's public key. No password is needed."""
    return key_from_pem(_read_keys(user)["public_key"])


def keys_expired(user):
    """Return True if the user's keys are too old and should be rotated."""
    return time.time() - _read_keys(user)["created_at"] > KEY_LIFETIME_SECONDS


def rotate_user_keys(user, password):
    """Replace the user's keys with new ones. Data encrypted for the old key is lost."""
    load_private_key(user, password)  # raises ValueError if the password is wrong
    _write_new_keys(user, password, mode="w")


def delete_user_keys(user):
    """Overwrite the key file with random bytes, then delete it.

    SSDs may still keep an old copy, but the private key in it is encrypted.
    """
    path = _key_file(user)
    with open(path, "r+b") as file:
        file.write(get_random_bytes(path.stat().st_size))
        file.flush()
        os.fsync(file.fileno())  # make sure the random bytes reach the disk
    path.unlink()


# --- Session keys (AES) ---


def wrap_session_key(public_key):
    """Create a new AES key and return (session_key, blob). Send only the blob."""
    session_key = generate_aes_key()
    return session_key, rsa_encrypt(public_key, session_key)


def unwrap_session_key(private_key, blob):
    """Return the AES key inside the blob, or raise ValueError if it is not valid."""
    return rsa_decrypt(private_key, blob)


# --- Files on disk ---


def encrypt_user_file(user, path):
    """Encrypt a file so that only this user can open it, and return the new path.

    The file gets its own AES key, locked with the user's RSA key and saved in '<path>.enc.key'.
    """
    file_key, locked_key = wrap_session_key(get_public_key(user))
    encrypted_path = encrypt_file(file_key, path)
    Path(f"{encrypted_path}.key").write_bytes(locked_key)
    return encrypted_path


def decrypt_user_file(user, password, path):
    """Decrypt a file made by encrypt_user_file and return the output path."""
    locked_key = Path(f"{path}.key").read_bytes()
    file_key = unwrap_session_key(load_private_key(user, password), locked_key)
    return decrypt_file(file_key, path)


# --- Key files ---


def _key_file(user):
    check_username(user)  # blocks names like "../other_folder/file"
    return KEYS_DIR / f"{user}.json"


def _read_keys(user):
    return json.loads(_key_file(user).read_text())


def _write_new_keys(user, password, mode):
    path = _key_file(user)
    private_key, public_key = generate_rsa_keypair()
    salt = get_random_bytes(16)
    packet = aes_encrypt(derive_key(password, salt), key_to_pem(private_key))# we store RSA key by 1- turn the key to PEM , 2- hash it with AES using password and salt
    stored = {
        "created_at": time.time(),
        "public_key": key_to_pem(public_key).decode(),
        "salt": salt.hex(),
        "private_key": {name: value.hex() for name, value in packet.items()},
    }

    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    with open(path, mode) as file:
        json.dump(stored, file, indent=2)
