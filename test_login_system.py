"""Tests for login_system. Uses a fake clock, so no test waits 5 minutes."""
import tempfile
import unittest
from pathlib import Path

from login_system import (
    GENERIC_FAILURE,
    LOCK_SECONDS,
    LoginResult,
    LoginSystem,
    lock_message,
)

FAST_ITERATIONS = 1_000  # keeps the suite quick; production uses 600k
GOOD = "correct-horse-battery"
BAD = "wrong-password"


class FakeClock:
    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class LoginSystemTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self._tmp = tempfile.TemporaryDirectory()
        self.log_file = Path(self._tmp.name) / "attempts.log"
        self.system = LoginSystem(
            clock=self.clock, log_path=self.log_file, iterations=FAST_ITERATIONS
        )
        self.system.register("alice", GOOD)

    def tearDown(self):
        self._tmp.cleanup()

    def wrong(self, user="alice"):
        return self.system.login(user, BAD)

    def good(self, user="alice"):
        return self.system.login(user, GOOD)

    # Test 1: three wrong tries lock the account
    def test_three_wrong_attempts_lock_account(self):
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        third = self.wrong()
        self.assertFalse(third.ok)
        self.assertEqual(third.message, lock_message(LOCK_SECONDS))
        self.assertEqual(third.retry_after, LOCK_SECONDS)

    # Test 2: a correct password is refused during the lock
    def test_correct_password_refused_during_lock(self):
        for _ in range(3):
            self.wrong()
        self.clock.advance(LOCK_SECONDS - 1)
        r = self.good()
        self.assertFalse(r.ok)
        self.assertEqual(r.retry_after, 1)

    # Test 3: the lock message shows the time left
    def test_lock_message_shows_remaining_time(self):
        for _ in range(3):
            self.wrong()
        self.clock.advance(100)
        r = self.good()
        self.assertEqual(r.retry_after, LOCK_SECONDS - 100)
        self.assertEqual(r.message, lock_message(LOCK_SECONDS - 100))

    # Test 4: login works once the lock has ended
    def test_login_works_after_lock_ends(self):
        for _ in range(3):
            self.wrong()
        self.clock.advance(LOCK_SECONDS)  # exactly at expiry
        self.assertTrue(self.good().ok)

    def test_login_works_a_moment_after_lock_ends(self):
        for _ in range(3):
            self.wrong()
        self.clock.advance(LOCK_SECONDS + 1)
        self.assertTrue(self.good().ok)

    # Test 5: a successful login resets the counter
    def test_successful_login_resets_counter(self):
        self.wrong()
        self.wrong()
        self.assertTrue(self.good().ok)
        # Two more failures should not lock (counter was reset to 0).
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        self.assertTrue(self.good().ok)

    # Test 6: the counter starts fresh after a lock expires
    def test_fresh_counter_after_lock_expires(self):
        for _ in range(3):
            self.wrong()
        self.clock.advance(LOCK_SECONDS)
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        self.assertEqual(self.wrong().message, GENERIC_FAILURE)
        self.assertTrue(self.good().ok)

    # Test 7: unknown user and wrong password get identical responses
    def test_unknown_user_same_response_as_wrong_password(self):
        wrong_pw = self.system.login("alice", BAD)
        unknown = self.system.login("ghost", BAD)
        self.assertEqual(wrong_pw, unknown)
        self.assertEqual(unknown, LoginResult(False, GENERIC_FAILURE, 0))

    # Test 8: unknown user locks just like a real account
    def test_unknown_user_locks_like_real_account(self):
        for _ in range(2):
            self.system.login("ghost", BAD)
        ghost_lock = self.system.login("ghost", BAD)
        real_lock = None
        for _ in range(3):
            real_lock = self.wrong()
        self.assertEqual(ghost_lock, real_lock)
        self.assertEqual(ghost_lock.message, lock_message(LOCK_SECONDS))
        # Lock state looks the same for both: refusal messages match too.
        self.assertEqual(
            self.system.login("ghost", GOOD).message,
            self.system.login("alice", GOOD).message,
        )

    # Test 9: passwords are stored only as salted hashes
    def test_passwords_stored_only_as_salted_hashes(self):
        self.system.register("bob", GOOD)  # same password as alice
        salt_a, digest_a = self.system._users["alice"]
        salt_b, digest_b = self.system._users["bob"]
        self.assertNotEqual(salt_a, salt_b)      # random salt per user
        self.assertNotEqual(digest_a, digest_b)  # so equal passwords differ
        self.assertNotIn(GOOD.encode(), digest_a)
        self.assertNotIn(GOOD, repr(self.system._users))
        self.assertEqual(len(salt_a), 16)

    # Test 10: the log records every attempt and never contains passwords
    def test_log_records_attempts_without_passwords(self):
        self.wrong()                                # failure
        self.good()                                 # success
        self.system.login("ghost", "secret-typed-xyz")  # unknown user failure
        for _ in range(3):
            self.wrong()                            # locks on the 3rd
        self.good()                                 # refused: locked
        text = self.log_file.read_text(encoding="utf-8")
        lines = text.strip().splitlines()
        self.assertEqual(len(lines), 1 + 1 + 1 + 3 + 1)
        self.assertIn("result=success", text)
        self.assertIn("note=lock-started", text)
        self.assertIn("result=locked", text)
        self.assertIn("user=ghost result=failure", text)
        for secret in (GOOD, BAD, "secret-typed-xyz"):
            self.assertNotIn(secret, text)
        for line in lines:
            self.assertRegex(line, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00 user=")

    # Test 11: a password typed into the username box is not logged raw
    def test_invalid_username_not_logged_raw(self):
        typed_password = "my secret pass 123!"
        self.system.login(typed_password, "x")
        text = self.log_file.read_text(encoding="utf-8")
        self.assertIn("user=<invalid-username>", text)
        self.assertNotIn(typed_password, text)

    # Test 12: a lock on one account does not affect another
    def test_lock_is_per_account(self):
        self.system.register("carol", GOOD)
        for _ in range(3):
            self.wrong("alice")
        self.assertTrue(self.good("carol").ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
