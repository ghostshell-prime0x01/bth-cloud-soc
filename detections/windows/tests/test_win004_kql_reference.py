
#!/usr/bin/env python3
"""
WIN-004 — Python Reference Results for KQL Parity

Checkpoint: 13B.5
Purpose: Establish expected classifications for six
synthetic Windows service installation events.

This script does NOT execute KQL.
"""

import json
import sys
from pathlib import Path

from win004_model import classify_service_installation


FIXTURES = [
    (
        "WIN004-001",
        "Service-A",
        r"C:\Users\Public\agent.exe",
        "suspicious",
    ),
    (
        "WIN004-002",
        "Service-B",
        r"C:\Windows\System32\svchost.exe",
        "no_indicators",
    ),
    (
        "WIN004-003",
        "Service-C",
        r"C:\Custom Tools\Vendor\service.scr -service",
        "ambiguous",
    ),
    (
        "WIN004-004",
        "Service-D",
        r'"C:\Users\Public\agent.exe" -service',
        "suspicious",
    ),
    (
        "WIN004-005",
        "Service-E",
        r'"C:\Users\Public\agent.exe -service',
        "invalid",
    ),
    (
        "WIN004-006",
        "Service-F",
        "",
        "invalid",
    ),
]


def main():
    results = []
    failures = 0

    for fixture_id, service_name, image_path, expected in FIXTURES:
        event = {
            "event_id": 7045,
            "service_name": service_name,
            "image_path": image_path,
        }

        classification = classify_service_installation(event)
        actual = classification["status"]
        passed = actual == expected

        if not passed:
            failures += 1

        results.append({
            "fixture_id": fixture_id,
            "service_name": service_name,
            "image_path": image_path,
            "expected_status": expected,
            "actual_status": actual,
            "reason": classification["reason"],
            "indicators": classification["indicators"],
            "passed": passed,
        })

        outcome = "PASS" if passed else "FAIL"
        print(
            f"{outcome}: {fixture_id} "
            f"expected={expected} actual={actual}"
        )

    output_path = Path(
        "evidence/v2/detections/windows/"
        "WIN-004-kql-reference-results.json"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(
        json.dumps(results, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"\nReference results: {output_path}")
    print(f"Passed: {len(results) - failures}/{len(results)}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
