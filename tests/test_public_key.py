import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Signature import pss

from crypto_suite.public_key import (
    export_key,
    generate_rsa_keypair,
    load_key,
    rsa_decrypt,
    rsa_encrypt,
    save_key,
    sign,
    verify,
)


SESSION_KEY = bytes(range(32))
MESSAGE = b"Meet at 8."


class PublicKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_rsa_keypair()
        cls.other_private_key, cls.other_public_key = generate_rsa_keypair()

    def test_rsa_2048_keypair(self):
        self.assertEqual(self.private_key.size_in_bits(), 2048)
        self.assertEqual(self.public_key.size_in_bits(), 2048)
        self.assertTrue(self.private_key.has_private())
        self.assertFalse(self.public_key.has_private())
        self.assertEqual(self.private_key.public_key(), self.public_key)

    def test_pem_round_trip_with_crypto_operations(self):
        with TemporaryDirectory() as directory:
            private_path = Path(directory) / "private.pem"
            public_path = Path(directory) / "public.pem"
            save_key(self.private_key, private_path)
            save_key(self.public_key, str(public_path))

            self.assertTrue(private_path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----"))
            self.assertTrue(public_path.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"))
            private_key = load_key(str(private_path))
            public_key = load_key(public_path)
            self.assertEqual(private_key, self.private_key)
            self.assertEqual(public_key, self.public_key)
            self.assertEqual(load_key(export_key(self.private_key)), private_key)
            self.assertEqual(load_key(export_key(self.public_key)), public_key)
            self.assertEqual(rsa_decrypt(private_key, rsa_encrypt(public_key, SESSION_KEY)), SESSION_KEY)
            self.assertTrue(verify(public_key, MESSAGE, sign(private_key, MESSAGE)))

    def test_malformed_pem(self):
        for pem in (b"not a PEM", b"-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----"):
            with self.subTest(pem=pem), self.assertRaises(ValueError):
                load_key(pem)

    def test_unwrap_recovers_exact_session_key(self):
        wrapped = rsa_encrypt(self.public_key, SESSION_KEY)
        self.assertEqual(len(wrapped), 256)
        self.assertEqual(rsa_decrypt(self.private_key, wrapped), SESSION_KEY)

    def test_unwrap_rejects_wrong_private_key(self):
        wrapped = rsa_encrypt(self.public_key, SESSION_KEY)
        with self.assertRaises(ValueError):
            rsa_decrypt(self.other_private_key, wrapped)

    def test_unwrap_rejects_modified_ciphertext(self):
        wrapped = rsa_encrypt(self.public_key, SESSION_KEY)
        modified = wrapped[:-1] + bytes([wrapped[-1] ^ 1])
        with self.assertRaises(ValueError):
            rsa_decrypt(self.private_key, modified)

    def test_oaep_parameters_interoperate_with_pycryptodome(self):
        direct = PKCS1_OAEP.new(self.private_key, hashAlgo=SHA256, label=b"")
        self.assertEqual(direct.decrypt(rsa_encrypt(self.public_key, SESSION_KEY)), SESSION_KEY)
        self.assertEqual(rsa_decrypt(self.private_key, direct.encrypt(SESSION_KEY)), SESSION_KEY)

    def test_signature_verifies(self):
        signature = sign(self.private_key, MESSAGE)
        self.assertIsInstance(signature, bytes)
        self.assertTrue(verify(self.public_key, MESSAGE, signature))
        pss.new(self.public_key, salt_bytes=32).verify(SHA256.new(MESSAGE), signature)

    def test_signature_rejects_modified_message(self):
        signature = sign(self.private_key, MESSAGE)
        self.assertFalse(verify(self.public_key, b"Meet at 9.", signature))

    def test_signature_rejects_modified_signature(self):
        signature = sign(self.private_key, MESSAGE)
        modified = signature[:-1] + bytes([signature[-1] ^ 1])
        self.assertFalse(verify(self.public_key, MESSAGE, modified))

    def test_signature_rejects_wrong_public_key(self):
        signature = sign(self.private_key, MESSAGE)
        self.assertFalse(verify(self.other_public_key, MESSAGE, signature))
