import unittest
from decimal import Decimal
from ledger import allocate


class TestAllocateContract(unittest.TestCase):
    def test_equal_thirds_conserves_pennies(self):
        res = allocate(Decimal("100.00"), [1, 1, 1])
        self.assertEqual(sum(res), Decimal("100.00"))
        self.assertEqual(res, [Decimal("33.34"), Decimal("33.33"), Decimal("33.33")])

    def test_weighted_largest_remainder(self):
        res = allocate(Decimal("1.00"), [1, 1, 2, 3])
        self.assertEqual(sum(res), Decimal("1.00"))
        self.assertEqual(res, [Decimal("0.14"), Decimal("0.14"), Decimal("0.29"), Decimal("0.43")])


if __name__ == "__main__":
    unittest.main()
