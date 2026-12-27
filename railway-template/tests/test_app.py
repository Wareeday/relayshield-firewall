import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import decision, rate_ok
class T(unittest.TestCase):
    def test_decisions(self):
        self.assertEqual(decision(0)[0], "ALLOW_UNKNOWN")
        self.assertEqual(decision(1)[0], "BLOCK")
        self.assertEqual(decision(2), ("BLOCK_CHECK_NOT_RUN", 502))
        self.assertEqual(decision(3)[0], "REVIEW")
        self.assertEqual(decision(99)[0], "BLOCK_CHECK_NOT_RUN")
    def test_rate(self):
        self.assertTrue(rate_ok("1.2.3.4", now=1000, limit=2))
        self.assertTrue(rate_ok("1.2.3.4", now=1001, limit=2))
        self.assertFalse(rate_ok("1.2.3.4", now=1002, limit=2))
        self.assertTrue(rate_ok("1.2.3.4", now=2000, limit=2))
if __name__ == "__main__":
    unittest.main()
