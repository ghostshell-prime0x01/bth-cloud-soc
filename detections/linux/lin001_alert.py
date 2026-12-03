"""Read SSH journal JSON lines and store LIN-001 findings locally."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from lin001_model import detect


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, type=Path)
    args = parser.parse_args()

    try:
        findings, skipped = detect(json.loads(line) for line in sys.stdin if line.strip())
        with closing(sqlite3.connect(args.database)) as connection, connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS alerts (identity TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            before = connection.total_changes
            for finding in findings:
                identity = json.dumps([
                    finding.host, finding.source_ip, finding.account, finding.last_seen_us,
                ])
                payload = json.dumps({"detection_id": "LIN-001", **asdict(finding)})
                connection.execute(
                    "INSERT INTO alerts VALUES (?, ?) ON CONFLICT(identity) DO NOTHING",
                    (identity, payload),
                )
            inserted = connection.total_changes - before
        print(json.dumps({"detection_id": "LIN-001", "new_alerts": inserted, "skipped": skipped}))
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"LIN-001 journal export failed: {exc}\n")


if __name__ == "__main__":
    main()
