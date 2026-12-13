"""Checks our from-scratch SHA-256 / HMAC / PBKDF2 against official test vectors
and against Python's hashlib (used here ONLY as a reference)."""
import hashlib
import hmac
import os
import unittest

from secure_suite import sha256 as S


class TestOwnSHA256(unittest.TestCase):
    NIST = {  # FIPS 180-4 example vectors
        b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        b"": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq":
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    }

    def test_nist_vectors(self):
        for msg, digest in self.NIST.items():
            self.assertEqual(S.sha256(msg).hexdigest(), digest)

    def test_one_million_a(self):  # FIPS 180-4 long-message vector
        self.assertEqual(S.sha256(b"a" * 1_000_000).hexdigest(),
                         "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")

    def test_every_length_around_padding_boundaries(self):
        # 55/56/63/64 bytes are where SHA-256 padding changes; cover 0..200
        for n in range(201):
            data = os.urandom(n)
            self.assertEqual(S.sha256(data).hexdigest(), hashlib.sha256(data).hexdigest(), n)

    def test_streaming_updates_equal_one_shot(self):
        data = os.urandom(5000)
        h = S.SHA256()
        for i in range(0, len(data), 37):
            h.update(data[i:i + 37])
        self.assertEqual(h.hexdigest(), hashlib.sha256(data).hexdigest())

    def test_digest_does_not_change_state(self):
        h = S.SHA256(b"abc")
        first = h.hexdigest()
        self.assertEqual(h.hexdigest(), first)
        h.update(b"def")
        self.assertEqual(h.hexdigest(), hashlib.sha256(b"abcdef").hexdigest())


class TestOwnHMAC(unittest.TestCase):
    def test_rfc4231_case1(self):
        self.assertEqual(S.hmac_sha256(b"\x0b" * 20, b"Hi There").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_rfc4231_case6_key_longer_than_block(self):
        self.assertEqual(
            S.hmac_sha256(b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First").hex(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")

    def test_matches_stdlib_for_many_key_sizes(self):
        for klen in (0, 1, 31, 32, 63, 64, 65, 200):
            key, msg = os.urandom(klen), os.urandom(100)
            self.assertEqual(S.hmac_sha256(key, msg), hmac.new(key, msg, hashlib.sha256).digest(), klen)


class TestOwnPBKDF2(unittest.TestCase):
    def test_rfc7914_vector(self):
        self.assertEqual(S.pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64).hex(),
                         "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                         "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")

    def test_matches_stdlib(self):
        for iters in (1, 2, 3, 100, 4096):
            for dklen in (1, 32, 33, 64):
                self.assertEqual(
                    S.pbkdf2_hmac_sha256(b"password", b"NaCl", iters, dklen),
                    hashlib.pbkdf2_hmac("sha256", b"password", b"NaCl", iters, dklen),
                    (iters, dklen))

    def test_invalid_args(self):
        with self.assertRaises(ValueError):
            S.pbkdf2_hmac_sha256(b"p", b"s", 0)
        with self.assertRaises(ValueError):
            S.pbkdf2_hmac_sha256(b"p", b"s", 1, 0)


class TestNoLibraryHashingInModules(unittest.TestCase):
    def test_modules_do_not_use_hashlib(self):
        root = os.path.join(os.path.dirname(__file__), "..", "secure_suite")
        for name in os.listdir(root):
            if name.endswith(".py"):
                with open(os.path.join(root, name), encoding="utf-8") as f:
                    code = f.read()
                self.assertNotIn("import hashlib", code, name)
                self.assertNotIn("hmac.new", code, name)


if __name__ == "__main__":
    unittest.main()
