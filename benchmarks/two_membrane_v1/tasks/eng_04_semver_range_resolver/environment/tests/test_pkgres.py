import unittest
from pkgres import SemVer, resolve, satisfies


class TestPkgResBasic(unittest.TestCase):
    def test_basic_caret(self):
        self.assertTrue(satisfies("1.3.0", "^1.2.0"))
        self.assertFalse(satisfies("2.0.0", "^1.2.0"))


if __name__ == "__main__":
    unittest.main()
