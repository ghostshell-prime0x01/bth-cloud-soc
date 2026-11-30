
#!/usr/bin/env python3
"""
WIN-004 — Canonical KQL Export Contract

Checkpoint 13B.9A

Validates the structure of KQL-shaped detection records.
Does not execute KQL.
"""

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


KNOWN_REASONS = frozenset({
    "invalid_event_structure",
    "unsupported_event",
    "invalid_service_name",
    "invalid_image_path",
    "malformed_command",
    "unquoted_executable_path",
    "detection_indicators",
    "no_matching_indicators",
})


REQUIRED_FIELDS = frozenset({
    "fixture_id",
    "service_name",
    "classification",
    "reason",
    "indicators",
})


def validate_export_record(record):
    """
    Validate one canonical KQL export record.

    Raises ValueError for invalid input.
    Returns True when the record is valid.
    """

    if not isinstance(record, dict):
        raise ValueError("record must be a JSON object")

    missing = REQUIRED_FIELDS - record.keys()

    if missing:
        raise ValueError(
            f"missing required fields: {sorted(missing)}"
        )

    if not isinstance(record["fixture_id"], str):
        raise ValueError("fixture_id must be a string")

    if not record["fixture_id"].strip():
        raise ValueError("fixture_id cannot be empty")

    if not isinstance(record["service_name"], str):
        raise ValueError("service_name must be a string")

    if not record["service_name"].strip():
        raise ValueError("service_name cannot be empty")

    if record["classification"] not in CANONICAL_STATUSES:
        raise ValueError(
            f"unknown classification: {record['classification']!r}"
        )

    if record["reason"] not in KNOWN_REASONS:
        raise ValueError(
            f"unknown reason: {record['reason']!r}"
        )

    indicators = record["indicators"]

    if not isinstance(indicators, list):
        raise ValueError("indicators must be an array")

    if not all(isinstance(item, str) for item in indicators):
        raise ValueError("indicators must contain strings")

    unknown = set(indicators) - CANONICAL_INDICATORS

    if unknown:
        raise ValueError(
            f"unknown indicators: {sorted(unknown)}"
        )

    return True
