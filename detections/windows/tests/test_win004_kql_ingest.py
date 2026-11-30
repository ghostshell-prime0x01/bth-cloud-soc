
#!/usr/bin/env python3
"""WIN-004 — KQL ingestion unit tests."""

import unittest

from win004_kql_ingest import validate_kql_results


class TestWIN004KQLIngest(unittest.TestCase):

    def setUp(self):
        self.record = {
            "fixture_id": "WIN004-001",
            "service_name": "Service-A",
            "classification": "suspicious",
            "reason": "detection_indicators",
            "indicators": ["\\users\\public\\"],
        }

        self.expected = {"WIN004-001"}

    def test_01_valid_record(self):
        result = validate_kql_results(
            [self.record],
            self.expected,
        )
        self.assertEqual(len(result), 1)

    def test_02_duplicate_fixture(self):
        with self.assertRaises(ValueError):
            validate_kql_results(
                [self.record, self.record],
                self.expected,
            )

    def test_03_missing_fixture(self):
        with self.assertRaises(ValueError):
            validate_kql_results(
                [],
                self.expected,
            )

    def test_04_unexpected_fixture(self):
        altered = {
            **self.record,
            "fixture_id": "WIN004-999",
        }

        with self.assertRaises(ValueError):
            validate_kql_results(
                [altered],
                self.expected,
            )

    def test_05_missing_field(self):
        altered = {**self.record}
        del altered["reason"]

        with self.assertRaises(ValueError):
            validate_kql_results(
                [altered],
                self.expected,
            )

    def test_06_extra_field(self):
        altered = {
            **self.record,
            "debug": "unexpected",
        }

        with self.assertRaises(ValueError):
            validate_kql_results(
                [altered],
                self.expected,
            )

    def test_07_unknown_indicator(self):
        altered = {
            **self.record,
            "indicators": ["unknown_indicator"],
        }

        with self.assertRaises(ValueError):
            validate_kql_results(
                [altered],
                self.expected,
            )

    def test_08_unknown_reason(self):
        altered = {
            **self.record,
            "reason": "unknown_reason",
        }

        with self.assertRaises(ValueError):
            validate_kql_results(
                [altered],
                self.expected,
            )

    def test_09_non_array_export(self):
        with self.assertRaises(ValueError):
            validate_kql_results(
                {"record": self.record},
                self.expected,
            )

    def test_10_non_object_record(self):
        with self.assertRaises(ValueError):
            validate_kql_results(
                ["invalid"],
                self.expected,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
