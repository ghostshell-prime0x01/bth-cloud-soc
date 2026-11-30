
#!/usr/bin/env python3
"""
WIN-004 — Semantic Review Baseline
Checkpoint 13B.9F

Checks frozen Python reference results against the
documented six-fixture expectations.

This does NOT execute or validate KQL semantics.
"""

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]

REFERENCE_PATH = (
    ROOT
    / "evidence/v2/detections/windows"
    / "WIN-004-kql-reference-results.json"
)

EXPECTED = {
    "WIN004-001": (
        "suspicious",
        "detection_indicators",
        {"\\users\\public\\"},
    ),
    "WIN004-002": (
        "no_indicators",
        "no_matching_indicators",
        set(),
    ),
    "WIN004-003": (
        "ambiguous",
        "unquoted_executable_path",
        set(),
    ),
    "WIN004-004": (
        "suspicious",
        "detection_indicators",
        {"\\users\\public\\"},
    ),
    "WIN004-005": (
        "invalid",
        "malformed_command",
        set(),
    ),
    "WIN004-006": (
        "invalid",
        "invalid_image_path",
        set(),
    ),
}


class TestWIN004SemanticBaseline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        records = json.loads(
            REFERENCE_PATH.read_text(encoding="utf-8")
        )

        cls.records = {
            record["fixture_id"]: record
            for record in records
        }

        if len(cls.records) != len(records):
            raise ValueError("Duplicate fixture IDs")

    def test_01_fixture_inventory(self):
        self.assertEqual(
            set(self.records),
            set(EXPECTED),
        )

    def test_02_classifications(self):
        for fixture_id, expected in EXPECTED.items():
            with self.subTest(fixture=fixture_id):
                self.assertEqual(
                    self.records[fixture_id]["actual_status"],
                    expected[0],
                )

    def test_03_reason_codes(self):
        for fixture_id, expected in EXPECTED.items():
            with self.subTest(fixture=fixture_id):
                self.assertEqual(
                    self.records[fixture_id]["reason"],
                    expected[1],
                )

    def test_04_indicators(self):
        for fixture_id, expected in EXPECTED.items():
            with self.subTest(fixture=fixture_id):
                self.assertEqual(
                    set(self.records[fixture_id]["indicators"]),
                    expected[2],
                )

    def test_05_reference_pass_flags(self):
        for fixture_id, record in self.records.items():
            with self.subTest(fixture=fixture_id):
                self.assertIs(record["passed"], True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
