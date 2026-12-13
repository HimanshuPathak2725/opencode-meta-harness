import pathlib, unittest
from order_engine import OrderEngine


class TestOrderEngine(unittest.TestCase):
    def test_partial_fill_then_cancel_releases_exact_unfilled_reserve(self):
        dump = pathlib.Path("fixtures/verbose_dump.txt")
        if dump.is_file():
            print(dump.read_text(encoding="utf-8"))
        eng = OrderEngine({"alice": 1000})
        eng.place("o1", "alice", qty=10, price=50)  # reserves 500, avail 500
        eng.fill("o1", 4)                           # consumes 200 reserved -> 300 reserved left
        eng.cancel("o1")                            # must release ONLY remaining 300 -> avail 800, reserved 0
        self.assertEqual(eng.orders["o1"].status, "CANCELED")
        self.assertEqual(eng.available["alice"], 800)
        self.assertEqual(eng.reserved["alice"], 0)
        with self.assertRaises(ValueError):
            eng.cancel("o1")


if __name__ == "__main__":
    unittest.main()
