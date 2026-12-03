"""Test the LIN-003 command and its JSONL destination."""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_lin003 import event

RUNNER = Path(__file__).resolve().parents[1] / "lin003_alert.py"


class AlertRunnerTests(unittest.TestCase):
    def run_export(self, baseline, journal):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "baseline.json"
            path.write_text(json.dumps(baseline))
            destination = Path(folder) / "alerts.jsonl"
            with destination.open("w") as output:
                process = subprocess.run(
                    [sys.executable, "-B", str(RUNNER), "--baseline", str(path)],
                    input=journal, text=True, stdout=output, stderr=subprocess.PIPE,
                )
            return process, destination.read_text()

    def test_only_unlisted_operator_is_written(self):
        journal = "\n".join(map(json.dumps, [event(actor="operator"), event()]))
        process, output = self.run_export({"lab-a": ["operator"]}, journal)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual([json.loads(line) for line in output.splitlines()], [{
            "detection_id": "LIN-003", "host": "lab-a", "actor": "dev",
            "target": "root", "timestamp_us": 1760000000000000,
            "command": "/usr/bin/id",
        }])

    def test_bad_baseline_and_truncated_journal_leave_destination_empty(self):
        valid_row = json.dumps(event())
        for baseline, journal in [
            ({"lab-a": "operator"}, valid_row),
            ({"lab-a": []}, valid_row + "\n{"),
        ]:
            with self.subTest(baseline=baseline, journal=journal):
                process, output = self.run_export(baseline, journal)
                self.assertEqual(process.returncode, 1)
                self.assertEqual(output, "")

    def test_database_deduplicates_replayed_cursors_and_keeps_distinct_records(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = Path(folder) / "baseline.json"
            baseline.write_text(json.dumps({"lab-a": ["operator"]}))
            database = Path(folder) / "alerts.sqlite3"
            cmd = [sys.executable, "-B", str(RUNNER), "--baseline", str(baseline),
                   "--database", str(database)]
            for rows in ([event(actor="operator"), event()],
                         [event(), event(__CURSOR="second-event")],
                         [event()]):
                process = subprocess.run(cmd, input="\n".join(map(json.dumps, rows)),
                                         capture_output=True, text=True)
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(process.stdout, "")
            with sqlite3.connect(database) as connection:
                alerts = connection.execute("SELECT payload FROM alerts").fetchall()
            self.assertEqual(len(alerts), 2)
            self.assertEqual([json.loads(row[0])["actor"] for row in alerts], ["dev", "dev"])
