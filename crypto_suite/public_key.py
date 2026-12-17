"""Public key module: RSA-2048 encryption and digital signatures.

Encryption uses the receiver's public key, so only the receiver can decrypt.
Signing uses the sender's private key, so anyone can check who sent the data.
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


def generate_rsa_keypair(bits=2048):
    """Return a new (private_key, public_key) pair."""
    private_key = RSA.generate(bits)
    return private_key, private_key.public_key()


def key_to_pem(key):
    """Convert a key to PEM bytes, ready to save or send.

    A private key comes out unprotected: encrypt it before saving it to disk.
    """
    return key.export_key()


def key_from_pem(pem):
    """Load a private or public key from PEM bytes."""
    return RSA.import_key(pem)


def rsa_encrypt(public_key, data):
    """Encrypt a small piece of data, such as an AES key (max 190 bytes for RSA-2048)."""
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private_key, ciphertext):
    """Return the original bytes, or raise ValueError for a wrong key or modified data."""
    return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)


def sign(private_key, data):
    """Return an RSA-PSS signature of the data's SHA-256 hash."""
    return pss.new(private_key).sign(SHA256.new(data))


def verify(public_key, data, signature):
    """Return True only if the key's owner signed exactly this data."""
    try:
        pss.new(public_key).verify(SHA256.new(data), signature)
        return True
    except ValueError:
        return False
