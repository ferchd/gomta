import contextlib
import io
import unittest
from unittest.mock import patch

import check_ci

SHA = "a" * 40

def response(conclusion="success", status="completed"):
    return {"workflow_runs": [{"head_sha": SHA, "head_branch": "main",
                               "event": "push", "run_number": 1, "run_attempt": 1,
                               "status": status, "conclusion": conclusion,
                               "html_url": "https://github.com/ferchd/gomta/actions"}]}

class CIGateTests(unittest.TestCase):
    def run_gate(self, responses, sha=SHA):
        with patch("sys.argv", ["check_ci.py", "--sha", sha]), \
             patch.object(check_ci, "api", side_effect=responses), \
             contextlib.redirect_stdout(io.StringIO()):
            return check_ci.main()

    def test_pass_requires_both_exact_successful_pushes(self):
        head = {"commit": {"sha": SHA}}
        self.assertEqual(self.run_gate([head, response(), response(), head]), 0)

    def test_pending_fails(self):
        head = {"commit": {"sha": SHA}}
        self.assertEqual(self.run_gate([head, response(), response(None, "in_progress"), head]), 1)

    def test_missing_fails(self):
        head = {"commit": {"sha": SHA}}
        with self.assertRaises(RuntimeError):
            self.run_gate([head, {"workflow_runs": []}])

    def test_stale_fails(self):
        with self.assertRaises(RuntimeError):
            self.run_gate([{"commit": {"sha": "b" * 40}}])

    def test_head_moves_during_verification(self):
        head = {"commit": {"sha": SHA}}
        with self.assertRaises(RuntimeError):
            self.run_gate([head, response(), response(), {"commit": {"sha": "b" * 40}}])

if __name__ == "__main__":
    unittest.main()
