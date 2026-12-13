import unittest
from ratelimit import Quota, TokenBucketLimiter


class TestBasicLimiter(unittest.TestCase):
    def test_burst(self):
        t = [0.0]
        lim = TokenBucketLimiter(Quota(rate_per_sec=1.0, capacity=2.0), lambda: t[0])
        self.assertTrue(lim.allow("u1"))
        self.assertTrue(lim.allow("u1"))
        self.assertFalse(lim.allow("u1"))


if __name__ == "__main__":
    unittest.main()
