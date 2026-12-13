import unittest
from cfgparse import load_settings, parse_bool


class TestLoaderSmoke(unittest.TestCase):
    def test_true(self):
        self.assertTrue(parse_bool("true"))


if __name__ == "__main__":
    unittest.main()
