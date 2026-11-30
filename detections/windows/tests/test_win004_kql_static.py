
#!/usr/bin/env python3
"""
WIN-004 — KQL Static Structure Checks
Checkpoint 13B.9E

Checks expected query structure without executing KQL.
"""

import unittest
from pathlib import Path


KQL_PATH = Path(__file__).parent / (
    "kql/WIN-004-canonical-export-review.kql"
)


class TestWIN004KQLStatic(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.query = KQL_PATH.read_text(encoding="utf-8")

    def test_01_uses_synthetic_datatable(self):
        self.assertIn("datatable(", self.query)

    def test_02_contains_all_fixture_ids(self):
        for number in range(1, 7):
            fixture_id = f"WIN004-{number:03d}"
            with self.subTest(fixture=fixture_id):
                self.assertIn(fixture_id, self.query)

    def test_03_has_classification_logic(self):
        self.assertIn("Classification = case(", self.query)

    def test_04_has_reason_logic(self):
        self.assertIn("Reason = case(", self.query)

    def test_05_has_indicator_logic(self):
        self.assertIn("Indicators = set_difference(", self.query)

    def test_06_sorts_indicators(self):
        self.assertIn(
            "array_sort_asc(Indicators)",
            self.query
        )

    def test_07_has_canonical_export_fields(self):
        required = [
            "fixture_id = FixtureId",
            "service_name = ServiceName",
            "classification = Classification",
            "reason = Reason",
            "indicators = Indicators",
        ]

        for field in required:
            with self.subTest(field=field):
                self.assertIn(field, self.query)

    def test_08_has_ambiguity_detection(self):
        self.assertIn(
            "UnquotedPathWithSpaces",
            self.query
        )

    def test_09_has_malformed_quote_detection(self):
        self.assertIn("MalformedQuote", self.query)

    def test_10_uses_explicit_executable_selection(self):
        self.assertIn("Executable = iff(", self.query)


if __name__ == "__main__":
    unittest.main(verbosity=2)
