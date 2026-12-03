"""Exercise the LIN-001 runner against repeated batches."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from test_lin001 import failure

RUNNER = Path(__file__).resolve().parents[1] / "lin001_alert.py"


class Lin001AlertTests(unittest.TestCase):
    def test_threshold_and_repeat_batch(self):
        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "alerts.sqlite3"
            command = [sys.executable, "-B", str(RUNNER), "--database", str(database)]
            rows = [failure(index, cursor=str(index)) for index in range(5)]
            for batch, new_alerts in [(rows[:4], 0), (rows, 1), (rows, 0)]:
                source = "\n".join(json.dumps(row) for row in batch)
                output = subprocess.check_output(command, input=source, text=True)
                self.assertEqual(json.loads(output)["new_alerts"], new_alerts)
            with closing(sqlite3.connect(database)) as connection:
                (payload,), = connection.execute("SELECT payload FROM alerts").fetchall()
            self.assertEqual(json.loads(payload)["failure_count"], 5)
