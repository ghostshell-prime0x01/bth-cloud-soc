#!/usr/bin/env python3
"""Run the WIN-004 supporting suites and capture offline regression evidence."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[3]
TEST_DIR = Path(__file__).resolve().parent
SUITES = (
    ("export_contract", 9),
    ("kql_parity_unit", 15),
    ("kql_static", 10),
    ("kql_ingest", 10),
    ("semantic_review", 5),
    ("pipeline_integration", 6),
)


def run_suite(name, expected, run_dir):
    script = TEST_DIR / f"test_win004_{name}.py"
    command = [sys.executable, "-B", str(script.relative_to(ROOT))]
    stdout_path = run_dir / f"{name}.stdout.log"
    stderr_path = run_dir / f"{name}.stderr.log"
    exit_code = None
    problems = []

    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        try:
            completed = subprocess.run(
                command, cwd=ROOT, stdout=stdout, stderr=stderr, check=False
            )
            exit_code = completed.returncode
            if exit_code != 0:
                problems.append(f"Suite exited with status {exit_code}")
        except OSError as exc:
            problems.append(f"Could not start suite: {exc}")

    # unittest sends its report to stderr. Keep the original byte streams on disk.
    report = stderr_path.read_text(encoding="utf-8", errors="replace")
    counts = re.findall(r"^Ran (\d+) tests? in [\d.]+s$", report, re.MULTILINE)
    tests_run = int(counts[0]) if len(counts) == 1 else None
    if tests_run != expected:
        problems.append(f"Expected {expected} reported tests, got {tests_run}")
    if not re.search(r"^Ran \d+ tests? in [\d.]+s\s+OK\s*\Z", report, re.MULTILINE):
        problems.append("Missing clean unittest result")

    return {
        "suite": name,
        "command": command,
        "status": "failed" if problems else "passed",
        "exit_code": exit_code,
        "expected_tests": expected,
        "tests_run": tests_run,
        "problems": problems,
        "stdout_log": stdout_path.name,
        "stderr_log": stderr_path.name,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "evidence/v2/detections/windows",
        help="Parent directory for a new evidence directory on each invocation",
    )
    args = parser.parse_args()
    started = datetime.now(timezone.utc)

    try:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        run_dir = Path(tempfile.mkdtemp(
            prefix=f"WIN-004-13B9I-{started:%Y%m%dT%H%M%SZ}-",
            dir=args.output_dir.resolve(),
        ))
        print(f"Evidence directory: {run_dir}", flush=True)
        results = [run_suite(name, expected, run_dir) for name, expected in SUITES]
        passed = all(result["status"] == "passed" for result in results)
        summary = {
            "schema_version": 1,
            "checkpoint": "13B.9I",
            "scope": "offline_supporting_regression",
            "started_at": started.isoformat(),
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "status": "passed" if passed else "failed",
            "exit_code": 0 if passed else 1,
            "expected_tests": sum(expected for _, expected in SUITES),
            "reported_tests_run": sum(result["tests_run"] or 0 for result in results),
            "suites": results,
        }
        summary_path = run_dir / "summary.json"
        pending_summary = summary_path.with_suffix(".tmp")
        pending_summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        pending_summary.replace(summary_path)
    except OSError as exc:
        print(f"WIN-004 evidence capture failed: {exc}", file=sys.stderr)
        return 1

    for result in results:
        print(f'{result["suite"]}: {result["status"]}')
    print(f"Summary: {summary_path}")
    return summary["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
