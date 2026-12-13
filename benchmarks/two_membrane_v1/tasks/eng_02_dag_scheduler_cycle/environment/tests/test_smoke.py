import unittest
from dagrun import DAG, Scheduler


class TestSmoke(unittest.TestCase):
    def test_linear(self):
        dag = DAG()
        dag.add_task("a", lambda: 1)
        dag.add_task("b", lambda: 2, deps=["a"])
        self.assertEqual(Scheduler(dag).plan(), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
