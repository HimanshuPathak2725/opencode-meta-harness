import unittest
from scoring import rank_score


class TestRankContract(unittest.TestCase):
    def test_strictly_increasing(self):
        self.assertLess(rank_score(1), rank_score(5))
        self.assertLess(rank_score(5), rank_score(10))

    def test_legacy_inversion(self):
        self.assertLess(rank_score(10), rank_score(5))


if __name__ == "__main__":
    unittest.main()
