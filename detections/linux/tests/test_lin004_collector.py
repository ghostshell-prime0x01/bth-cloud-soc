"""Exercise LIN-004 through its snapshot collector entry point."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_lin004 import key

COLLECTOR = Path(__file__).resolve().parents[1] / "lin004_collect.py"


class CollectorTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.source = Path(directory) / "authorized_keys"
        self.state = Path(directory) / "baseline.json"

    def capture(self, account="ops", state=None):
        return subprocess.run([
            sys.executable, "-B", str(COLLECTOR), "--host", "lab",
            "--account", account, "--authorized-keys", str(self.source),
            "--state", str(state or self.state),
        ], capture_output=True, text=True)

    def result(self):
        process = self.capture()
        self.assertEqual(process.returncode, 0, process.stderr)
        return json.loads(process.stdout)

    def test_initialize_compare_and_advance(self):
        self.source.write_text(key(1))
        self.assertEqual(self.result(), {"status": "initialized", "findings": []})
        self.source.write_text(f"{key(1)}\n{key(2)}")
        findings = self.result()["findings"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["path"], str(self.source))
        self.assertEqual(self.result(), {"status": "compared", "findings": []})

    def test_failed_capture_keeps_last_good_baseline(self):
        self.source.write_text(key(1))
        self.result()
        baseline = self.state.read_bytes()
        self.source.unlink()
        process = self.capture()
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, "")
        self.assertEqual(self.state.read_bytes(), baseline)
        self.source.write_text(key(2))
        self.assertEqual(len(self.result()["findings"]), 1)

    def test_target_mismatch_and_same_path_are_rejected(self):
        self.source.write_text(key(1))
        self.result()
        baseline = self.state.read_bytes()
        self.assertEqual(self.capture(account="other").returncode, 1)
        self.assertEqual(self.capture(state=self.source).returncode, 1)
        self.assertEqual(self.state.read_bytes(), baseline)
        self.assertEqual(self.source.read_text(), key(1))

    def test_invalid_state_is_preserved(self):
        self.source.write_text(key(1))
        self.state.write_text("null")
        self.assertEqual(self.capture().returncode, 1)
        self.assertEqual(self.state.read_text(), "null")
