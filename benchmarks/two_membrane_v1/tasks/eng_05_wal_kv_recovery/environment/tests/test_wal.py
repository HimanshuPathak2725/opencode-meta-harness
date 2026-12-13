import tempfile, unittest
from pathlib import Path
from miniwal import KVStore


class TestWALBasic(unittest.TestCase):
    def test_put_reopen(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "data.wal"
            s = KVStore(p)
            s.put("a", 1)
            s2 = KVStore(p)
            self.assertEqual(s2.get("a"), 1)


if __name__ == "__main__":
    unittest.main()
