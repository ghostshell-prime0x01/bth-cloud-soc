
#!/usr/bin/env python3
"""
WIN-004 — Export Contract Unit Tests
Checkpoint 13B.9B

Validates KQL-shaped records without executing KQL.
"""

import unittest

from win004_export_contract import validate_export_record


class TestWIN004ExportContract(unittest.TestCase):

    def setUp(self):
        self.valid = {
            "fixture_id": "WIN004-001",
            "service_name": "Service-A",
            "classification": "suspicious",
            "reason": "detection_indicators",
            "indicators": ["\\users\\public\\"],
        }

    def test_01_valid_record(self):
        self.assertTrue(validate_export_record(self.valid))

    def test_02_missing_required_field(self):
        record = {**self.valid}
        del record["reason"]

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_03_unknown_classification(self):
        record = {
            **self.valid,
            "classification": "possibly_suspicious",
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_04_unknown_reason(self):
        record = {
            **self.valid,
            "reason": "unknown_reason",
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_05_unknown_indicator(self):
        record = {
            **self.valid,
            "indicators": ["unknown_indicator"],
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_06_invalid_indicator_type(self):
        record = {
            **self.valid,
            "indicators": "not-an-array",
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_07_empty_fixture_id(self):
        record = {
            **self.valid,
            "fixture_id": "",
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_08_empty_service_name(self):
        record = {
            **self.valid,
            "service_name": "",
        }

        with self.assertRaises(ValueError):
            validate_export_record(record)

    def test_09_non_object_record(self):
        with self.assertRaises(ValueError):
            validate_export_record(["not", "an", "object"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
