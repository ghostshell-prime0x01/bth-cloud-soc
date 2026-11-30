
#!/usr/bin/env python3
"""
WIN-004 — KQL Result Ingestion
Checkpoint 13B.9G

Validates canonical KQL JSON exports.

Does not execute KQL or manufacture results.
"""

import json
from pathlib import Path

from win004_export_contract import validate_export_record


REQUIRED_FIELDS = frozenset({
    "fixture_id",
    "service_name",
    "classification",
    "reason",
    "indicators",
})


def load_reference_ids(reference_path):
    """Read the expected fixture inventory."""

    records = json.loads(
        Path(reference_path).read_text(encoding="utf-8")
    )

    if not isinstance(records, list):
        raise ValueError("Reference JSON must be an array")

    ids = []

    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Invalid reference record")

        fixture_id = record.get("fixture_id")

        if not isinstance(fixture_id, str) or not fixture_id:
            raise ValueError("Invalid reference fixture ID")

        ids.append(fixture_id)

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate reference fixture IDs")

    return set(ids)


def validate_kql_results(records, expected_ids):
    """Validate the exported records and their inventory."""

    if not isinstance(records, list):
        raise ValueError("KQL export must be a JSON array")

    if not isinstance(expected_ids, set):
        raise ValueError("Expected IDs must be a set")

    seen = set()
    validated = []

    for record in records:
        if not isinstance(record, dict):
            raise ValueError("KQL record must be an object")

        missing = REQUIRED_FIELDS - record.keys()
        extra = record.keys() - REQUIRED_FIELDS

        if missing:
            raise ValueError(
                f"Missing export fields: {sorted(missing)}"
            )

        if extra:
            raise ValueError(
                f"Unexpected export fields: {sorted(extra)}"
            )

        validate_export_record(record)

        fixture_id = record["fixture_id"]

        if fixture_id in seen:
            raise ValueError(
                f"Duplicate fixture ID: {fixture_id}"
            )

        seen.add(fixture_id)
        validated.append(record)

    missing_ids = expected_ids - seen
    extra_ids = seen - expected_ids

    if missing_ids or extra_ids:
        raise ValueError(
            "Fixture inventory mismatch: "
            f"missing={sorted(missing_ids)}, "
            f"extra={sorted(extra_ids)}"
        )

    return validated


def ingest_kql_export(raw_path, reference_path, output_path):
    """
    Validate raw KQL JSON and write canonical JSON.

    Raw input is never modified.
    """

    raw_path = Path(raw_path)
    output_path = Path(output_path)

    if raw_path.resolve() == output_path.resolve():
        raise ValueError(
            "Raw and validated output paths must differ"
        )

    expected_ids = load_reference_ids(reference_path)

    records = json.loads(
        raw_path.read_text(encoding="utf-8")
    )

    validated = validate_kql_results(
        records,
        expected_ids,
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        json.dumps(validated, indent=2) + "\n",
        encoding="utf-8",
    )

    return len(validated)
