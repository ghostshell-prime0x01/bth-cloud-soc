"""Review recent alerts from the LIN-003 local SQLite store."""

import argparse
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DATABASE = Path("/var/lib/lin003/alerts.sqlite3")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    parser.add_argument("--limit", type=int, default=20, help="maximum alerts, newest stored first")
    parser.add_argument("--json", action="store_true", help="emit one JSON object per line")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")

    try:
        uri = args.database.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            rows = connection.execute(
                "SELECT payload FROM alerts ORDER BY rowid DESC LIMIT ?", (args.limit,)
            ).fetchall()
        if not rows and not args.json:
            print("No LIN-003 alerts stored.")
        for (payload,) in rows:
            if args.json:
                print(payload)
                continue
            alert = json.loads(payload)
            timestamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
                microseconds=alert["timestamp_us"]
            )
            print(f"{timestamp.isoformat()}  {alert['host']!a}  "
                  f"{alert['actor']!a} -> {alert['target']!a}  {alert['command']!a}")
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, OverflowError) as exc:
        parser.exit(1, f"LIN-003 alert read failed: {exc}\n")


if __name__ == "__main__":
    main()
