"""Anti-bruteforce de la connexion : une IP partagée (proxy) ne doit plus bloquer toute l'équipe."""
import unittest
from unittest import mock

from auth import throttle

IP = "10.0.0.1"


class LoginThrottleTestCase(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        for name, value in (("_failures", {}), ("_locked_until", {})):
            patcher = mock.patch.object(throttle, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(throttle.time, "monotonic", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _fail(self, count, username="bob", ip=IP):
        for _ in range(count):
            throttle.record_failure(ip, username)

    def test_locks_the_account_not_its_neighbours(self):
        self._fail(10)
        self.assertIsNotNone(throttle.check(IP, " BOB "))
        self.assertIsNone(throttle.check(IP, "alice"))
        self.assertIsNone(throttle.check("10.0.0.2", "bob"))

    def test_rotating_usernames_locks_the_ip(self):
        for i in range(30):
            self._fail(1, f"user{i}")
        self.assertIsNotNone(throttle.check(IP, "alice"))
        self.assertIsNone(throttle.check("10.0.0.2", "alice"))

    def test_success_does_not_reset_the_ip_counter(self):
        for i in range(29):
            self._fail(1, f"user{i}")
        throttle.reset(IP, "mallory")
        self._fail(1, "user29")
        self.assertIsNotNone(throttle.check(IP, "alice"))

    def test_lock_expires_and_memory_is_released(self):
        self._fail(10)
        for i in range(5):
            self._fail(1, f"user{i}")
        self.now += 301
        self.assertIsNone(throttle.check(IP, "bob"))
        self._fail(1, "alice")
        self.assertEqual(set(throttle._failures), {(IP,), (IP, "alice")})
        self.assertEqual(throttle._locked_until, {})


if __name__ == "__main__":
    unittest.main()
