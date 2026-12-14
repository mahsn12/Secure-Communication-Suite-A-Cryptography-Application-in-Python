"""Member 4 tests.  Run from the project root:
    python -m unittest tests.test_key_manager -v
"""
import json
import os
import shutil
import tempfile
import unittest

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2

from crypto_suite import key_manager as km
from crypto_suite.block_cipher import aes_decrypt, aes_encrypt
from crypto_suite.public_key import export_key, sign, verify

try:                                            # Member 3 (optional)
    from secure_suite import hashing
    from secure_suite.auth import AuthManager
except ImportError:
    hashing = AuthManager = None

PW = "CorrectHorse9"
NEW_PW = "BatteryStaple7"


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.clock = Clock()
        self.km = self.manager("a")

    def manager(self, name, **kw):
        # Few iterations only to keep the tests fast.
        return km.KeyManager(os.path.join(self.dir, name), iterations=1000,
                             clock=self.clock, **kw)

    def private_file(self, user):
        return os.path.join(self.dir, "a", "private", user + ".key.json")

    def edit_json(self, path, change):
        with open(path) as f:
            data = json.load(f)
        change(data)
        with open(path, "w") as f:
            json.dump(data, f)


class TestStorage(Base):
    def test_create_and_load(self):
        public = self.km.create_user_keys("alice", PW)
        private = self.km.load_private_key("alice", PW)
        self.assertEqual(public.size_in_bits(), 2048)
        self.assertEqual(export_key(private.public_key()), export_key(public))
        self.assertEqual(export_key(self.km.get_public_key("alice")), export_key(public))

    def test_private_key_not_stored_in_plain_text(self):
        self.km.create_user_keys("alice", PW)
        with open(self.private_file("alice")) as f:
            text = f.read()
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn(PW, text)

    def test_wrong_password(self):
        self.km.create_user_keys("alice", PW)
        with self.assertRaises(km.WrongPasswordError):
            self.km.load_private_key("alice", "wrong-password")

    def test_tampered_key_file(self):
        self.km.create_user_keys("alice", PW)

        def flip(data):
            text = data["versions"][0]["ciphertext"]
            data["versions"][0]["ciphertext"] = ("A" if text[0] != "A" else "B") + text[1:]

        self.edit_json(self.private_file("alice"), flip)
        with self.assertRaises(km.WrongPasswordError):
            self.km.load_private_key("alice", PW)

    def test_swapped_key_file(self):
        self.km.create_user_keys("alice", PW)
        self.km.create_user_keys("bob", PW)
        shutil.copy(self.private_file("bob"), self.private_file("alice"))
        with self.assertRaises(km.KeystoreError):
            self.km.load_private_key("alice", PW)

    def test_validation_and_duplicates(self):
        with self.assertRaises(ValueError):
            self.km.create_user_keys("../evil", PW)
        with self.assertRaises(ValueError):
            self.km.create_user_keys("alice", "short")
        self.km.create_user_keys("alice", PW)
        with self.assertRaises(km.KeyExistsError):
            self.km.create_user_keys("alice", PW)
        with self.assertRaises(km.KeyNotFoundError):
            self.km.get_public_key("nobody")

    def test_derive_key_is_standard_pbkdf2(self):
        salt = b"0123456789abcdef"
        expected = PBKDF2(PW.encode(), salt, 32, 1000, hmac_hash_module=SHA256)
        self.assertEqual(km.derive_key(PW, salt, 1000), expected)
        if hashing:                             # same result as Member 3's own code
            self.assertEqual(hashing.pbkdf2_hash(PW, salt, 1000), expected)


class TestDistribution(Base):
    def setUp(self):
        super().setUp()
        self.km.create_user_keys("alice", PW)
        self.bob = self.manager("b")            # Bob's machine

    def send_record(self):
        return json.loads(json.dumps(self.km.export_public_record("alice")))

    def test_import_and_use(self):
        self.bob.import_public_record("alice", self.send_record(),
                                      self.km.fingerprint("alice"))
        self.assertEqual(self.bob.fingerprint("alice"), self.km.fingerprint("alice"))
        self.assertEqual(self.bob.list_users(), ["alice"])

    def test_substituted_key_rejected(self):
        self.bob.import_public_record("alice", self.send_record())
        mallory = self.manager("m")
        mallory.create_user_keys("alice", PW)
        with self.assertRaises(km.UntrustedKeyError):
            self.bob.import_public_record("alice", mallory.export_public_record("alice"))

    def test_bad_fingerprint_rejected(self):
        with self.assertRaises(km.UntrustedKeyError):
            self.bob.import_public_record("alice", self.send_record(), "00" * 32)

    def test_edited_record_rejected(self):
        record = self.send_record()
        record["keys"][0]["expires"] += 10_000_000
        with self.assertRaises(km.UntrustedKeyError):
            self.bob.import_public_record("alice", record)

    def test_wrong_owner_rejected(self):
        with self.assertRaises(km.UntrustedKeyError):
            self.bob.import_public_record("carol", self.send_record())

    def test_rotation_accepted_and_rollback_rejected(self):
        old_record = self.send_record()
        self.bob.import_public_record("alice", old_record)
        self.km.rotate_user_keys("alice", PW)
        self.bob.import_public_record("alice", self.send_record())
        self.assertEqual(self.bob.current_version("alice"), 2)
        with self.assertRaises(km.UntrustedKeyError):
            self.bob.import_public_record("alice", old_record)


class TestLifecycle(Base):
    def test_rotation_keeps_old_data_readable(self):
        old_public = self.km.create_user_keys("alice", PW)
        key, blob = km.wrap_session_key(old_public)
        old_signature = sign(self.km.load_private_key("alice", PW), b"old")
        new_public = self.km.rotate_user_keys("alice", PW)
        self.assertNotEqual(export_key(new_public), export_key(old_public))
        old_private = self.km.load_private_key("alice", PW, version=1)
        self.assertEqual(km.unwrap_session_key(old_private, blob), key)
        self.assertTrue(verify(self.km.get_public_key("alice", version=1),
                               b"old", old_signature))

    def test_expiry(self):
        self.km.create_user_keys("alice", PW)
        self.assertFalse(self.km.needs_rotation("alice"))
        self.clock.now += km.KEY_LIFETIME + 1
        self.assertTrue(self.km.needs_rotation("alice"))
        with self.assertRaises(km.KeyExpiredError):
            self.km.get_public_key("alice")
        self.km.get_public_key("alice", allow_expired=True)
        self.km.rotate_user_keys("alice", PW)
        self.km.get_public_key("alice")

    def test_change_password(self):
        self.km.create_user_keys("alice", PW)
        self.km.rotate_user_keys("alice", PW)
        self.km.change_password("alice", PW, NEW_PW)
        for version in (1, 2):
            self.km.load_private_key("alice", NEW_PW, version)
        with self.assertRaises(km.WrongPasswordError):
            self.km.load_private_key("alice", PW)

    def test_delete(self):
        self.km.create_user_keys("alice", PW)
        with self.assertRaises(km.WrongPasswordError):
            self.km.delete_user_keys("alice", "wrong-password")
        self.km.delete_user_keys("alice", PW)
        self.assertFalse(os.path.exists(self.private_file("alice")))
        with self.assertRaises(km.KeyNotFoundError):
            self.km.get_public_key("alice")


class TestSessionKeys(Base):
    def test_wrap_unwrap_and_aes(self):
        public = self.km.create_user_keys("bob", PW)
        key, blob = km.wrap_session_key(public)
        received = km.unwrap_session_key(self.km.load_private_key("bob", PW), blob)
        self.assertEqual(received, key)
        self.assertEqual(aes_decrypt(received, aes_encrypt(key, "hi")), b"hi")

    def test_bad_blob(self):
        self.km.create_user_keys("bob", PW)
        with self.assertRaises(ValueError):
            km.unwrap_session_key(self.km.load_private_key("bob", PW), b"x" * 256)

    def test_session_limits_and_destroy(self):
        session = km.SessionKey(lifetime=60, max_messages=2, clock=self.clock)
        self.assertEqual(session.use(), session.use())
        with self.assertRaises(km.KeyExpiredError):
            session.use()
        session = km.SessionKey(lifetime=60, clock=self.clock)
        self.clock.now += 60
        with self.assertRaises(km.KeyExpiredError):
            session.use()
        with km.SessionKey() as session:
            self.assertEqual(len(session.mac_key()), 32)
        self.assertEqual(session._key, bytearray(32))


@unittest.skipIf(AuthManager is None, "Member 3's secure_suite is not in the project")
class TestWithAuthentication(Base):
    def setUp(self):
        super().setUp()
        self.auth = AuthManager(os.path.join(self.dir, "users.db"),
                                max_attempts=3, iterations=10)
        self.addCleanup(self.auth.close)
        self.km = self.manager("a", auth=self.auth)
        self.auth.register("alice", PW)

    def test_login_required(self):
        with self.assertRaises(km.WrongPasswordError):
            self.km.create_user_keys("mallory", PW)     # not registered
        self.km.create_user_keys("alice", PW)
        self.km.load_private_key("alice", PW)

    def test_lockout_protects_private_key(self):
        self.km.create_user_keys("alice", PW)
        for _ in range(3):
            with self.assertRaises(km.WrongPasswordError):
                self.km.load_private_key("alice", "wrong-password")
        with self.assertRaises(km.WrongPasswordError):
            self.km.load_private_key("alice", PW)

    def test_change_password_updates_both(self):
        self.km.create_user_keys("alice", PW)
        self.km.change_password("alice", PW, NEW_PW)
        self.assertTrue(self.auth.login("alice", NEW_PW))
        self.km.load_private_key("alice", NEW_PW)


if __name__ == "__main__":
    unittest.main()
