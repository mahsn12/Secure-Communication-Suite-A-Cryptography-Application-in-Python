import os
import tempfile
import unittest

from secure_suite import hashing


class TestSHA256(unittest.TestCase):
    def test_known_vector_abc(self):  # NIST FIPS 180-2 test vector
        self.assertEqual(hashing.sha256_text("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_empty_string(self):
        self.assertEqual(hashing.sha256_text(""),
                         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

    def test_str_and_bytes_match(self):
        self.assertEqual(hashing.sha256_text("héllo"), hashing.sha256_text("héllo".encode()))

    def test_verify_text_ok_and_tampered(self):
        d = hashing.sha256_text("secret message")
        self.assertTrue(hashing.verify_text("secret message", d).valid)
        r = hashing.verify_text("secret messagE", d)
        self.assertFalse(r.valid)
        self.assertTrue(r.tampered)
        self.assertIn("TAMPERING", r.message)

    def test_verify_text_accepts_uppercase_hex(self):
        d = hashing.sha256_text("x")
        self.assertTrue(hashing.verify_text("x", d.upper()))

    def test_type_error(self):
        with self.assertRaises(TypeError):
            hashing.sha256_text(123)


class TestFileHashing(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "f.bin")

    def tearDown(self):
        self.dir.cleanup()

    def test_file_matches_text_hash(self):
        with open(self.path, "wb") as f:
            f.write(b"abc")
        self.assertEqual(hashing.sha256_file(self.path), hashing.sha256_text("abc"))

    def test_large_file_multi_chunk(self):
        data = os.urandom(hashing.CHUNK_SIZE * 3 + 123)
        with open(self.path, "wb") as f:
            f.write(data)
        self.assertEqual(hashing.sha256_file(self.path), hashing.sha256_text(data))

    def test_verify_file_detects_single_bit_flip(self):
        with open(self.path, "wb") as f:
            f.write(b"A" * 1000)
        d = hashing.sha256_file(self.path)
        self.assertTrue(hashing.verify_file(self.path, d))
        with open(self.path, "r+b") as f:
            f.seek(500)
            f.write(b"B")
        self.assertFalse(hashing.verify_file(self.path, d))

    def test_verify_missing_file(self):
        r = hashing.verify_file(self.path + ".missing", "00")
        self.assertFalse(r.valid)
        self.assertIn("not found", r.message)


class TestHMAC(unittest.TestCase):
    def test_rfc4231_case2(self):
        self.assertEqual(hashing.hmac_sha256(b"Jefe", "what do ya want for nothing?"),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_valid_tag(self):
        k = hashing.generate_hmac_key()
        self.assertTrue(hashing.verify_hmac(k, "pay 100", hashing.hmac_sha256(k, "pay 100")))

    def test_tampered_message(self):
        k = hashing.generate_hmac_key()
        tag = hashing.hmac_sha256(k, "pay 100")
        r = hashing.verify_hmac(k, "pay 900", tag)
        self.assertFalse(r.valid)
        self.assertIn("TAMPERING", r.message)

    def test_tampered_tag(self):
        k = hashing.generate_hmac_key()
        tag = hashing.hmac_sha256(k, "m")
        bad = ("0" if tag[0] != "0" else "1") + tag[1:]
        self.assertFalse(hashing.verify_hmac(k, "m", bad))

    def test_wrong_key(self):
        tag = hashing.hmac_sha256(hashing.generate_hmac_key(), "m")
        self.assertFalse(hashing.verify_hmac(hashing.generate_hmac_key(), "m", tag))

    def test_empty_key_rejected(self):
        with self.assertRaises(ValueError):
            hashing.hmac_sha256(b"", "m")

    def test_key_is_random_and_32_bytes(self):
        a, b = hashing.generate_hmac_key(), hashing.generate_hmac_key()
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)


class TestProtectedMessage(unittest.TestCase):
    def setUp(self):
        self.key = hashing.generate_hmac_key()

    def test_roundtrip(self):
        msg, r = hashing.open_message(self.key, hashing.protect_message(self.key, "hello"))
        self.assertTrue(r.valid)
        self.assertEqual(msg, b"hello")

    def test_tampered_package(self):
        import base64, json
        pkg = json.loads(hashing.protect_message(self.key, "send 10"))
        pkg["message"] = base64.b64encode(b"send 99").decode()
        msg, r = hashing.open_message(self.key, json.dumps(pkg))
        self.assertIsNone(msg)
        self.assertFalse(r.valid)

    def test_malformed_package(self):
        for bad in ["not json", "{}", '{"message": "!!!", "hmac": "00"}']:
            msg, r = hashing.open_message(self.key, bad)
            self.assertIsNone(msg)
            self.assertFalse(r.valid)


class TestPBKDF2(unittest.TestCase):
    def test_rfc7914_vector(self):  # PBKDF2-HMAC-SHA256, P="password", S="salt", c=1
        self.assertEqual(hashing.pbkdf2_hash("password", b"salt", 1).hex(),
                         "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")

    def test_salt_changes_hash(self):
        self.assertNotEqual(hashing.pbkdf2_hash("pw", b"salt1", 10), hashing.pbkdf2_hash("pw", b"salt2", 10))

    def test_verify_password_hash(self):
        s = hashing.generate_salt()
        h = hashing.pbkdf2_hash("pw12345678", s, 1000)
        self.assertTrue(hashing.verify_password_hash("pw12345678", s, 1000, h))
        self.assertFalse(hashing.verify_password_hash("pw12345679", s, 1000, h))


if __name__ == "__main__":
    unittest.main()
