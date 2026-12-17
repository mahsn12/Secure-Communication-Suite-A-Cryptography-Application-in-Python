"""RSA session-key wrapping, digital signatures, and PEM serialization.

Cryptographic operations take PyCryptodome RsaKey objects and bytes. Use
load_key() to convert PEM bytes or a file path into a key object.
"""

from os import PathLike
from pathlib import Path
from typing import Union

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


KeyPath = Union[str, PathLike]


def generate_rsa_keypair(bits=2048):
    """Return (private_key, public_key) as two RsaKey objects."""
    private_key = RSA.generate(bits)
    return private_key, private_key.public_key()


def rsa_encrypt(pub: RSA.RsaKey, data: bytes) -> bytes:
    """Wrap session-key bytes with RSA-OAEP (SHA-256, MGF1-SHA-256, empty label)."""
    return PKCS1_OAEP.new(pub.public_key(), hashAlgo=SHA256, label=b"").encrypt(data)


def rsa_decrypt(priv: RSA.RsaKey, data: bytes) -> bytes:
    """Unwrap session-key bytes. Raise ValueError for invalid OAEP ciphertext."""
    return PKCS1_OAEP.new(priv, hashAlgo=SHA256, label=b"").decrypt(data)


def sign(priv: RSA.RsaKey, data: bytes) -> bytes:
    """Sign message bytes using RSA-PSS with SHA-256 and a 32-byte salt."""
    return pss.new(priv, salt_bytes=SHA256.digest_size).sign(SHA256.new(data))


def verify(pub: RSA.RsaKey, data: bytes, sig: bytes) -> bool:
    """Verify message and signature bytes, returning False on signature failure."""
    if not isinstance(sig, bytes):
        return False

    verifier = pss.new(pub.public_key(), salt_bytes=SHA256.digest_size)
    digest = SHA256.new(data)
    try:
        verifier.verify(digest, sig)
    except ValueError:
        return False
    return True


def export_key(key: RSA.RsaKey) -> bytes:
    """Export an RsaKey as PEM bytes (SPKI public, unencrypted PKCS#8 private)."""
    return key.export_key(format="PEM", pkcs=8)


def save_key(key: RSA.RsaKey, path: KeyPath) -> None:
    """Write an RsaKey to a PEM file at a str or path-like path.

    Private PEM files contain unencrypted key material. For the encrypted
    keystore, pass export_key() bytes directly to the keystore's encryption.
    """
    Path(path).write_bytes(export_key(key))


def load_key(source: Union[bytes, KeyPath]) -> RSA.RsaKey:
    """Load an unencrypted RSA PEM from bytes or a str or path-like file path.

    Malformed or unsupported key data raises ValueError. File errors propagate.
    """
    pem = source if isinstance(source, bytes) else Path(source).read_bytes()
    pem = pem.strip()
    if not pem.startswith(b"-----BEGIN "):
        raise ValueError("Expected an RSA key in PEM format")
    try:
        return RSA.import_key(pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError("Invalid or unsupported RSA PEM key") from exc
