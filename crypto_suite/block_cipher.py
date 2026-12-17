"""Block cipher module: AES-256 encryption of messages and files.

AES runs in EAX mode, which hides the data and also produces a tag.
Decryption checks the tag, so modified data or a wrong key raises ValueError.
"""

import threading

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

NONCE_SIZE = 16
TAG_SIZE = 16
ENCRYPTED_SUFFIX = ".enc"


def generate_aes_key(size=32):
    """Return a random AES key (32 bytes = AES-256)."""
    return get_random_bytes(size)


def aes_encrypt(key, data):
    """Encrypt bytes and return a packet: {nonce, ciphertext, tag}."""
    # A new cipher and nonce for every message: a nonce must never repeat with the same key.
    cipher = AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(NONCE_SIZE))
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return {"nonce": cipher.nonce, "ciphertext": ciphertext, "tag": tag}


def aes_decrypt(key, packet):
    """Return the original bytes, or raise ValueError if the tag check fails."""
    cipher = AES.new(key, AES.MODE_EAX, nonce=packet["nonce"])
    return cipher.decrypt_and_verify(packet["ciphertext"], packet["tag"])


def encrypt_file(key, path):
    """Encrypt a file to '<path>.enc' and return the new path. The original is kept."""
    with open(path, "rb") as file:
        packet = aes_encrypt(key, file.read())

    encrypted_path = str(path) + ENCRYPTED_SUFFIX
    with open(encrypted_path, "wb") as file:
        file.write(packet["nonce"] + packet["tag"] + packet["ciphertext"])
    return encrypted_path


def decrypt_file(key, path, output_path=None):
    """Decrypt a '.enc' file and return the output path (default: path without '.enc').

    Raises FileExistsError instead of overwriting an existing file.
    """
    if output_path is None:
        if not str(path).endswith(ENCRYPTED_SUFFIX):
            raise ValueError(f"Expected a {ENCRYPTED_SUFFIX} file: {path}")
        output_path = str(path).removesuffix(ENCRYPTED_SUFFIX)

    with open(path, "rb") as file:
        packet = {
            "nonce": file.read(NONCE_SIZE),
            "tag": file.read(TAG_SIZE),
            "ciphertext": file.read(),
        }
    data = aes_decrypt(key, packet)

    with open(output_path, "xb") as file:  # "x" = create only, never overwrite
        file.write(data)
    return output_path


class EncryptionWorker(threading.Thread):
    """Encrypts messages (bytes) from one queue into another. Put None to stop it."""

    def __init__(self, key, plaintext_queue, packet_queue):
        super().__init__()
        self.key = key
        self.plaintext_queue = plaintext_queue
        self.packet_queue = packet_queue

    def run(self):
        while (plaintext := self.plaintext_queue.get()) is not None:
            self.packet_queue.put(aes_encrypt(self.key, plaintext))


class DecryptionWorker(threading.Thread):
    """Decrypts packets from one queue into another. Put None to stop it.

    A rejected packet produces None, so one bad message does not stop the worker.
    """

    def __init__(self, key, packet_queue, plaintext_queue):
        super().__init__()
        self.key = key
        self.packet_queue = packet_queue
        self.plaintext_queue = plaintext_queue

    def run(self):
        while (packet := self.packet_queue.get()) is not None:
            try:
                plaintext = aes_decrypt(self.key, packet)
            except ValueError:
                plaintext = None
            self.plaintext_queue.put(plaintext)
