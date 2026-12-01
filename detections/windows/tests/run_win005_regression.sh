#!/usr/bin/env bash
set -euo pipefail

tests_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd -- "$tests_dir/../../.." && pwd)
default_reference="$repo_root/evidence/v2/detections/windows/WIN-005-kql-reference-results.json"
reference=${1:-$default_reference}

printf '\nWIN-005 parser contract\n'
python3 "$tests_dir/test_win005_parser_contract.py"

printf '\nWIN-005 event contract\n'
python3 "$tests_dir/test_win005_event_contract.py"

printf '\nWIN-005 classification and finding export\n'
python3 "$tests_dir/test_win005_classification.py"

printf '\nWIN-005 saved Python baseline\n'
candidate=$(mktemp)
trap 'rm -f -- "$candidate"' EXIT
python3 "$tests_dir/export_win005_reference.py" > "$candidate"
python3 "$tests_dir/compare_win005_findings.py" "$reference" "$candidate"

printf '\nPASS WIN-005 offline regression\n'
