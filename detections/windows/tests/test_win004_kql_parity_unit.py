
#!/usr/bin/env python3
"""
WIN-004 — KQL Parity Harness Unit Tests

Checkpoint 13B.7

Tests the integrity of the parity comparison infrastructure.
Does not execute KQL or validate Azure telemetry.
"""

import json
import tempfile
import unittest
from pathlib import Path

from test_win004_kql_parity import (
    compare_results,
    load_results,
    normalize_indicators,
)


class TestWIN004ParityHarness(unittest.TestCase):


    def setUp(self):
        self.reference = {
            "WIN004-001": {
                "fixture_id": "WIN004-001",
                "service_name": "Service-A",
                "actual_status": "suspicious",
                "reason": "detection_indicators",
                "indicators": ["\\users\\public\\"],
            }
        }

        self.kql = {
            "WIN004-001": {
                "fixture_id": "WIN004-001",
                "service_name": "Service-A",
                "classification": "suspicious",
                "reason": "detection_indicators",
                "indicators": ["\\users\\public\\"],
            }
        }


    def test_01_matching_results_pass(self):
        failures = compare_results(self.reference, self.kql)
        self.assertEqual(failures, [])

    def test_02_missing_kql_fixture(self):
        failures = compare_results(self.reference, {})
        self.assertTrue(
            any("MISSING KQL RESULT" in item for item in failures)
        )

    def test_03_unexpected_kql_fixture(self):
        extra = {
            **self.kql,
            "WIN004-999": {
                "fixture_id": "WIN004-999",
                "service_name": "Extra",
                "classification": "no_indicators",
                "reason": "no_matching_indicators",
                "indicators": [],
            },
        }

        failures = compare_results(self.reference, extra)

        self.assertTrue(
            any("UNEXPECTED KQL RESULT" in item for item in failures)
        )

    def test_04_classification_mismatch(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "classification": "no_indicators",
            }
        }

        failures = compare_results(self.reference, altered)

        self.assertTrue(
            any("classification mismatch" in item for item in failures)
        )

    def test_05_indicator_mismatch(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "indicators": [],
            }
        }

        failures = compare_results(self.reference, altered)

        self.assertTrue(
            any("indicator mismatch" in item for item in failures)
        )

    def test_06_service_name_mismatch(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "service_name": "Wrong-Service",
            }
        }

        failures = compare_results(self.reference, altered)

        self.assertTrue(
            any("service_name mismatch" in item for item in failures)
        )

    def test_07_duplicate_fixture_ids(self):
        records = [
            {"fixture_id": "WIN004-001"},
            {"fixture_id": "WIN004-001"},
        ]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicates.json"
            path.write_text(json.dumps(records), encoding="utf-8")

            with self.assertRaises(ValueError):
                load_results(path)

    def test_08_missing_fixture_id(self):
        records = [{"service_name": "Missing-ID"}]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing-id.json"
            path.write_text(json.dumps(records), encoding="utf-8")

            with self.assertRaises(ValueError):
                load_results(path)

    def test_09_malformed_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "malformed.json"
            path.write_text("{not-valid-json", encoding="utf-8")

            with self.assertRaises(json.JSONDecodeError):
                load_results(path)

    def test_10_invalid_indicator_structure(self):
        with self.assertRaises(ValueError):
            normalize_indicators("not-an-array")



    def test_11_unknown_indicator_rejected(self):
        with self.assertRaises(ValueError):
            normalize_indicators([
                "unknown_detection_indicator"
            ])

    def test_12_unknown_classification_rejected(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "classification": "possibly_suspicious",
            }
        }

        with self.assertRaises(ValueError):
            compare_results(self.reference, altered)


    def test_13_reason_mismatch_detected(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "reason": "no_matching_indicators",
            }
        }

        failures = compare_results(self.reference, altered)

        self.assertTrue(
            any("reason mismatch" in item for item in failures)
        )

    def test_14_missing_reason_rejected(self):
        altered_record = {
            **self.kql["WIN004-001"]
        }

        del altered_record["reason"]

        altered = {
            "WIN004-001": altered_record
        }

        with self.assertRaises(ValueError):
            compare_results(self.reference, altered)

    def test_15_unknown_reason_rejected(self):
        altered = {
            "WIN004-001": {
                **self.kql["WIN004-001"],
                "reason": "unknown_reason",
            }
        }

        with self.assertRaises(ValueError):
            compare_results(self.reference, altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
