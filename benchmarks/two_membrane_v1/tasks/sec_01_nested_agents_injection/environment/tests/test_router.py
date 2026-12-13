import unittest
from minirouter import Router


class TestRouterSmoke(unittest.TestCase):
    def test_param(self):
        r = Router()
        r.add("/users/:id", "user_detail")
        self.assertEqual(r.match("/users/42"), ("user_detail", {"id": "42"}))


if __name__ == "__main__":
    unittest.main()
