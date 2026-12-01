"""Compare WIN-005 finding exports by fixture ID."""

import argparse
import json
from pathlib import Path


def load_findings(path: Path) -> dict[str, str]:
    findings = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(findings, list):
        raise ValueError(f"{path}: expected a JSON array of findings")

    indexed = {}
    for row_number, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            raise ValueError(f"{path}: row {row_number} must be an object")

        fixture_id = finding.get("fixture_id")
        if not isinstance(fixture_id, str) or not fixture_id.strip():
            raise ValueError(f"{path}: row {row_number} needs a fixture_id")
        if fixture_id in indexed:
            raise ValueError(f"{path}: duplicate fixture_id {fixture_id}")

        indexed[fixture_id] = json.dumps(finding, sort_keys=True)

    return indexed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()

    try:
        reference = load_findings(args.reference)
        candidate = load_findings(args.candidate)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"ERROR {exc}\n")

    missing = reference.keys() - candidate.keys()
    unexpected = candidate.keys() - reference.keys()
    changed = [
        fixture_id
        for fixture_id in sorted(reference.keys() & candidate.keys())
        if reference[fixture_id] != candidate[fixture_id]
    ]

    for fixture_id in sorted(missing):
        print(f"MISSING {fixture_id}")
    for fixture_id in sorted(unexpected):
        print(f"UNEXPECTED {fixture_id}")
    for fixture_id in changed:
        print(f"DIFF {fixture_id}")

    if missing or unexpected or changed:
        return 1

    print(f"PASS {len(reference)} findings match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
