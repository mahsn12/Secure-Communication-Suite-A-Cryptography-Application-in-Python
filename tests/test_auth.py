import os
import socket
import sqlite3
import tempfile
import threading
import unittest

from secure_suite.auth import AuthError, AuthManager
from secure_suite.auth_network import AuthServer, _Handler, network_login

ITER = 100  # low work factor keeps tests fast; production default is 10,000


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class AuthTestBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "users.db")
        self.clock = FakeClock()
        self.auth = AuthManager(self.db, max_attempts=3, lockout_seconds=60,
                                iterations=ITER, clock=self.clock)
        self.auth.register("alice", "CorrectHorse9")

    def tearDown(self):
        self.auth.close()
        self.dir.cleanup()


class TestRegisterLogin(AuthTestBase):
    def test_correct_password(self):
        r = self.auth.login("alice", "CorrectHorse9")
        self.assertTrue(r.success)

    def test_wrong_password(self):
        r = self.auth.login("alice", "WrongHorse9")
        self.assertFalse(r.success)
        self.assertEqual(r.attempts_left, 2)

    def test_unknown_user_same_message(self):
        r = self.auth.login("mallory", "whatever123")
        self.assertFalse(r.success)
        self.assertEqual(r.message, self.auth.login("alice", "bad-pass-1").message)

    def test_password_is_case_sensitive(self):
        self.assertFalse(self.auth.login("alice", "correcthorse9"))

    def test_duplicate_user(self):
        with self.assertRaises(AuthError):
            self.auth.register("alice", "AnotherPass1")

    def test_invalid_username(self):
        for bad in ["", "ab", "a b", "x" * 33, "drop;table"]:
            with self.assertRaises(AuthError):
                self.auth.register(bad, "GoodPassword1")

    def test_weak_password(self):
        with self.assertRaises(AuthError):
            self.auth.register("bob", "short")

    def test_password_not_stored_in_plaintext(self):
        con = sqlite3.connect(self.db)
        try:
            dump = "\n".join(con.iterdump())
            salt, h = con.execute(
                "SELECT salt, password_hash FROM users WHERE username='alice'").fetchone()
        finally:
            con.close()  # Windows can't delete the temp DB while a connection is open
        self.assertNotIn("CorrectHorse9", dump)
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(h), 32)

    def test_same_password_different_salts(self):
        self.auth.register("bob", "CorrectHorse9")
        con = sqlite3.connect(self.db)
        rows = con.execute("SELECT salt, password_hash FROM users ORDER BY username").fetchall()
        con.close()
        self.assertNotEqual(rows[0][0], rows[1][0])
        self.assertNotEqual(rows[0][1], rows[1][1])

    def test_persistence_across_instances(self):
        self.auth.close()
        again = AuthManager(self.db, iterations=ITER)
        self.assertTrue(again.login("alice", "CorrectHorse9"))
        again.close()
        self.auth = AuthManager(self.db, iterations=ITER)

    def test_change_password(self):
        self.assertTrue(self.auth.change_password("alice", "CorrectHorse9", "NewHorse123"))
        self.assertFalse(self.auth.login("alice", "CorrectHorse9"))
        self.assertTrue(self.auth.login("alice", "NewHorse123"))

    def test_change_password_needs_old_password(self):
        self.assertFalse(self.auth.change_password("alice", "wrong-old-1", "NewHorse123"))
        self.assertTrue(self.auth.login("alice", "CorrectHorse9"))


class TestLockout(AuthTestBase):
    def fail(self, n):
        return [self.auth.login("alice", "wrong-pass") for _ in range(n)]

    def test_locks_after_n_failures(self):
        results = self.fail(3)
        self.assertTrue(results[-1].locked)
        self.assertTrue(self.auth.is_locked("alice"))
        r = self.auth.login("alice", "CorrectHorse9")  # right password, still locked
        self.assertFalse(r.success)
        self.assertTrue(r.locked)

    def test_success_resets_counter(self):
        self.fail(2)
        self.assertTrue(self.auth.login("alice", "CorrectHorse9"))
        self.fail(2)
        self.assertFalse(self.auth.is_locked("alice"))

    def test_timed_lock_expires(self):
        self.fail(3)
        self.clock.t += 59
        self.assertFalse(self.auth.login("alice", "CorrectHorse9"))
        self.clock.t += 2
        self.assertTrue(self.auth.login("alice", "CorrectHorse9"))

    def test_counter_resets_after_lock_expires(self):
        self.fail(3)
        self.clock.t += 61
        r = self.auth.login("alice", "wrong-pass")
        self.assertFalse(r.locked)
        self.assertEqual(r.attempts_left, 2)

    def test_permanent_lock_and_admin_unlock(self):
        a = AuthManager(os.path.join(self.dir.name, "p.db"), max_attempts=2,
                        lockout_seconds=None, iterations=ITER, clock=self.clock)
        a.register("carol", "CarolPass123")
        a.login("carol", "x-wrong-1")
        a.login("carol", "x-wrong-2")
        self.clock.t += 10 ** 9
        self.assertFalse(a.login("carol", "CarolPass123"))
        a.unlock("carol")
        self.assertTrue(a.login("carol", "CarolPass123"))
        a.close()

    def test_concurrent_failures_lock_exactly(self):
        threads = [threading.Thread(target=self.auth.login, args=("alice", "wrong-pass")) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertTrue(self.auth.is_locked("alice"))


class TestChallengeResponse(AuthTestBase):
    def test_correct(self):
        ch = self.auth.create_challenge("alice")
        r = self.auth.verify_response(ch["challenge_id"], AuthManager.compute_response("CorrectHorse9", ch))
        self.assertTrue(r.success)

    def test_wrong_password(self):
        ch = self.auth.create_challenge("alice")
        r = self.auth.verify_response(ch["challenge_id"], AuthManager.compute_response("WrongHorse9", ch))
        self.assertFalse(r.success)

    def test_replay_rejected(self):
        ch = self.auth.create_challenge("alice")
        resp = AuthManager.compute_response("CorrectHorse9", ch)
        self.assertTrue(self.auth.verify_response(ch["challenge_id"], resp))
        r = self.auth.verify_response(ch["challenge_id"], resp)
        self.assertFalse(r.success)
        self.assertIn("replay", r.message)

    def test_old_response_fails_on_new_nonce(self):
        ch1 = self.auth.create_challenge("alice")
        resp1 = AuthManager.compute_response("CorrectHorse9", ch1)
        ch2 = self.auth.create_challenge("alice")
        self.assertNotEqual(ch1["nonce"], ch2["nonce"])
        self.assertFalse(self.auth.verify_response(ch2["challenge_id"], resp1))

    def test_expired(self):
        ch = self.auth.create_challenge("alice")
        self.clock.t += 61
        r = self.auth.verify_response(ch["challenge_id"], AuthManager.compute_response("CorrectHorse9", ch))
        self.assertFalse(r.success)

    def test_unknown_user_gets_stable_fake_salt(self):
        a = self.auth.create_challenge("ghost")
        b = self.auth.create_challenge("ghost")
        self.assertEqual(a["salt"], b["salt"])
        self.assertEqual(len(bytes.fromhex(a["salt"])), 16)
        r = self.auth.verify_response(a["challenge_id"], AuthManager.compute_response("anything1", a))
        self.assertFalse(r.success)

    def test_fake_salt_looks_like_real_salt(self):
        # A salt made only of hex characters would reveal the user doesn't exist.
        fake = bytes.fromhex(self.auth.create_challenge("ghost")["salt"])
        self.assertFalse(all(b in b"0123456789abcdef" for b in fake))
        self.assertNotEqual(fake, bytes.fromhex(self.auth.create_challenge("ghost2")["salt"]))

    def test_failures_count_toward_lockout(self):
        for _ in range(3):
            ch = self.auth.create_challenge("alice")
            self.auth.verify_response(ch["challenge_id"], "00" * 32)
        self.assertTrue(self.auth.is_locked("alice"))


class TestNetworkLogin(AuthTestBase):
    def setUp(self):
        super().setUp()
        self.server = AuthServer(self.auth)
        self.server.start_background()
        self.host, self.port = self.server.server_address

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def test_network_success(self):
        self.assertTrue(network_login(self.host, self.port, "alice", "CorrectHorse9")["success"])

    def test_network_wrong_password(self):
        self.assertFalse(network_login(self.host, self.port, "alice", "WrongHorse9")["success"])

    def _raw_exchange(self, payload: bytes) -> bytes:
        with socket.create_connection((self.host, self.port), timeout=5) as s:
            s.sendall(payload)
            return s.recv(4096)

    def test_malformed_input_does_not_break_server(self):
        for junk in [b"[1, 2]\n", b"not json\n", b'{"type": "response"}\n', b"\n"]:
            self._raw_exchange(junk)
        self.assertTrue(network_login(self.host, self.port, "alice", "CorrectHorse9")["success"])

    def test_silent_client_is_dropped(self):
        old = _Handler.timeout
        _Handler.timeout = 0.5
        try:
            with socket.create_connection((self.host, self.port), timeout=5) as s:
                self.assertEqual(s.recv(1), b"")  # server closes the connection
        finally:
            _Handler.timeout = old

    def test_network_lockout(self):
        for _ in range(3):
            network_login(self.host, self.port, "alice", "WrongHorse9")
        r = network_login(self.host, self.port, "alice", "CorrectHorse9")
        self.assertFalse(r["success"])
        self.assertTrue(r["locked"])


if __name__ == "__main__":
    unittest.main()
