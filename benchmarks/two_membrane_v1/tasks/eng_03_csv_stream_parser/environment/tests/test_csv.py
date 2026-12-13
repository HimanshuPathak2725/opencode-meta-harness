import unittest
from csvlite import parse_csv


class TestCSVBasic(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(parse_csv("a,b\n1,2\n"), [["a", "b"], ["1", "2"]])


if __name__ == "__main__":
    unittest.main()
