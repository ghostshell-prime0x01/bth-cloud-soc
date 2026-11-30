
#!/usr/bin/env python3
"""
WIN-004 — Python/KQL Parity Comparison

Checkpoint 13B.6

Compares previously generated Python reference results
against independently produced KQL result records.

This script DOES NOT execute KQL.
"""

import argparse
import json
import sys
from pathlib import Path


from win004_export_contract import (
    KNOWN_REASONS,
    validate_export_record,
)


# WIN-004 canonical classification contract.
# Shared validation policy for Python/KQL parity.

CANONICAL_STATUSES = frozenset({
    "suspicious",
    "no_indicators",
    "ambiguous",
    "invalid",
})

CANONICAL_INDICATORS = frozenset({
    "\\users\\public\\",
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "powershell_encoded_command",
})



def load_results(path):
    with Path(path).open(encoding="utf-8") as handle:
        records = json.load(handle)

    if not isinstance(records, list):
        raise ValueError(f"{path}: expected a JSON array")

    indexed = {}

    for record in records:
        if not isinstance(record, dict):
            raise ValueError(f"{path}: invalid record")

        fixture_id = record.get("fixture_id")

        if not isinstance(fixture_id, str) or not fixture_id:
            raise ValueError(f"{path}: missing fixture_id")

        if fixture_id in indexed:
            raise ValueError(
                f"{path}: duplicate fixture_id {fixture_id}"
            )

        indexed[fixture_id] = record

    return indexed



def normalize_indicators(value):
    if not isinstance(value, list):
        raise ValueError("indicators must be a JSON array")

    if not all(isinstance(item, str) for item in value):
        raise ValueError("indicators must contain strings")

    indicators = set(value)
    unknown = indicators - CANONICAL_INDICATORS

    if unknown:
        raise ValueError(
            f"unknown indicator identifiers: {sorted(unknown)}"
        )

    return indicators


def compare_results(reference, kql):
    failures = []

    reference_ids = set(reference)
    kql_ids = set(kql)

    for fixture_id in sorted(reference_ids - kql_ids):
        failures.append(f"MISSING KQL RESULT: {fixture_id}")

    for fixture_id in sorted(kql_ids - reference_ids):
        failures.append(f"UNEXPECTED KQL RESULT: {fixture_id}")

    for fixture_id in sorted(reference_ids & kql_ids):
        expected = reference[fixture_id]
        actual = kql[fixture_id]


        # Validate the KQL-shaped record before comparing it.
        validate_export_record(actual)

        expected_reason = expected["reason"]
        actual_reason = actual["reason"]

        if expected_reason not in KNOWN_REASONS:
            raise ValueError(
                f"{fixture_id}: unknown Python reason "
                f"{expected_reason!r}"
            )

        if expected_reason != actual_reason:
            failures.append(
                f"{fixture_id}: reason mismatch: "
                f"Python={expected_reason!r}, "
                f"KQL={actual_reason!r}"
            )


        expected_status = expected["actual_status"]
        actual_status = actual.get("classification")


        if expected_status not in CANONICAL_STATUSES:
            raise ValueError(
                f"{fixture_id}: unknown Python classification "
                f"{expected_status!r}"
            )

        if actual_status not in CANONICAL_STATUSES:
            raise ValueError(
                f"{fixture_id}: unknown KQL classification "
                f"{actual_status!r}"
            )


        if expected_status != actual_status:
            failures.append(
                f"{fixture_id}: classification mismatch "
                f"Python={expected_status} KQL={actual_status}"
            )

        expected_indicators = normalize_indicators(
            expected["indicators"]
        )
        actual_indicators = normalize_indicators(
            actual.get("indicators")
        )

        if expected_indicators != actual_indicators:
            failures.append(
                f"{fixture_id}: indicator mismatch "
                f"Python={sorted(expected_indicators)} "
                f"KQL={sorted(actual_indicators)}"
            )

        if expected["service_name"] != actual.get("service_name"):
            failures.append(
                f"{fixture_id}: service_name mismatch"
            )

    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", required=True)
    parser.add_argument("--kql-results", required=True)
    args = parser.parse_args()

    reference = load_results(args.reference)
    kql = load_results(args.kql_results)

    failures = compare_results(reference, kql)

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")

        print(f"Parity failures: {len(failures)}")
        return 1

    print(f"PASS: {len(reference)} fixtures matched")
    print("Python/KQL parity comparison passed")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(2)
