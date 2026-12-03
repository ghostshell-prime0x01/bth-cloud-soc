"""Read sudo journal JSON lines and emit LIN-003 alert JSON lines."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from lin003_model import detect


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--database", type=Path, help="persist alerts in a local SQLite database")
    args = parser.parse_args()

    try:
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        if not isinstance(baseline, dict) or any(
            not host or not isinstance(operators, list)
            or any(not isinstance(actor, str) or not actor for actor in operators)
            for host, operators in baseline.items()
        ):
            raise ValueError("baseline must map hostnames to lists of operator names")
        findings = detect((json.loads(line) for line in sys.stdin if line.strip()), baseline)
        alerts = []
        for finding in findings:
            fields = asdict(finding)
            cursor = fields.pop("cursor")
            payload = json.dumps({"detection_id": "LIN-003", **fields}, sort_keys=True)
            identity = json.dumps([finding.host, cursor]) if cursor else payload
            alerts.append((identity, payload))
        if args.database is None:
            for _, payload in alerts:
                print(payload, flush=True)
        else:
            persist(args.database, alerts)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"LIN-003 alert export failed: {exc}\n")


def persist(database, alerts):
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS alerts (identity TEXT PRIMARY KEY, payload TEXT NOT NULL)"
        )
        connection.executemany(
            "INSERT INTO alerts VALUES (?, ?) ON CONFLICT(identity) DO NOTHING", alerts
        )


if __name__ == "__main__":
    main()
