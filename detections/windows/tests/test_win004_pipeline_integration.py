
#!/usr/bin/env python3
"""
WIN-004 — Pipeline Integration Tests
Checkpoint 13B.9H

Exercises ingestion and parity comparison together.

Synthetic inputs only.
Does NOT execute KQL.
"""

import json
import tempfile
import unittest
from pathlib import Path

from win004_kql_ingest import ingest_kql_export
from test_win004_kql_parity import compare_results


ROOT = Path(__file__).resolve().parents[3]

REFERENCE_PATH = (
    ROOT
    / "evidence/v2/detections/windows"
    / "WIN-004-kql-reference-results.json"
)


class TestWIN004PipelineIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.reference_records = json.loads(
            REFERENCE_PATH.read_text(encoding="utf-8")
        )

        cls.reference_by_id = {
            record["fixture_id"]: record
            for record in cls.reference_records
        }

        if len(cls.reference_by_id) != len(cls.reference_records):
            raise ValueError("Duplicate reference fixture IDs")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        root = Path(self.temp.name)

        self.raw_path = root / "raw-synthetic.json"
        self.validated_path = root / "validated.json"

        self.synthetic = [
            {
                "fixture_id": record["fixture_id"],
                "service_name": record["service_name"],
                "classification": record["actual_status"],
                "reason": record["reason"],
                "indicators": record["indicators"],
            }
            for record in self.reference_records
        ]

    def run_pipeline(self, records):
        self.raw_path.write_text(
            json.dumps(records, indent=2) + "\n",
            encoding="utf-8",
        )

        original_bytes = self.raw_path.read_bytes()

        count = ingest_kql_export(
            self.raw_path,
            REFERENCE_PATH,
            self.validated_path,
        )

        self.assertEqual(
            original_bytes,
            self.raw_path.read_bytes(),
        )

        validated = json.loads(
            self.validated_path.read_text(encoding="utf-8")
        )

        self.assertEqual(count, len(validated))

        kql_by_id = {
            record["fixture_id"]: record
            for record in validated
        }

        return compare_results(
            self.reference_by_id,
            kql_by_id,
        )

    def test_01_matching_synthetic_records_pass(self):
        failures = self.run_pipeline(self.synthetic)

        self.assertEqual(failures, [])

    def test_02_reason_mismatch_detected(self):
        altered = [
            dict(record)
            for record in self.synthetic
        ]

        altered[0]["reason"] = "no_matching_indicators"

        failures = self.run_pipeline(altered)

        self.assertTrue(
            any("reason mismatch" in failure
                for failure in failures)
        )

    def test_03_classification_mismatch_detected(self):
        altered = [
            dict(record)
            for record in self.synthetic
        ]

        altered[0]["classification"] = "no_indicators"

        failures = self.run_pipeline(altered)

        self.assertTrue(
            any("classification mismatch" in failure
                for failure in failures)
        )

    def test_04_missing_fixture_rejected(self):
        altered = self.synthetic[:-1]

        with self.assertRaises(ValueError):
            self.run_pipeline(altered)

    def test_05_duplicate_fixture_rejected(self):
        altered = (
            self.synthetic
            + [dict(self.synthetic[0])]
        )

        with self.assertRaises(ValueError):
            self.run_pipeline(altered)

    def test_06_unknown_indicator_rejected(self):
        altered = [
            dict(record)
            for record in self.synthetic
        ]

        altered[0]["indicators"] = ["unknown_indicator"]

        with self.assertRaises(ValueError):
            self.run_pipeline(altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
