import unittest
from ttlcache import ManualClock, TTLCache


class TestBasicTTLCache(unittest.TestCase):
    def test_basic_set_get(self):
        clk = ManualClock(10.0)
        c = TTLCache(maxsize=2, default_ttl=5.0, clock=clk.now)
        c.set("a", 1)
        self.assertEqual(c.get("a"), 1)
        clk.advance(6.0)
        self.assertIsNone(c.get("a"))


if __name__ == "__main__":
    unittest.main()
