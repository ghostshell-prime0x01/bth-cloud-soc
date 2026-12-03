"""Print new-key findings from LIN-004 systemd journal JSON records."""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
FIELDS = ("host", "account", "path", "fingerprint")


def read_alerts(lines):
    for line in lines:
        if not line.strip():
            continue
        entry = json.loads(line)
        message = entry.get("MESSAGE")
        if not isinstance(message, str) or not message.startswith("{"):
            continue
        capture = json.loads(message)
        if capture.get("status") != "compared":
            continue
        for finding in capture["findings"]:
            timestamp = EPOCH + timedelta(microseconds=int(entry["__REALTIME_TIMESTAMP"]))
            yield {
                "detection_id": "LIN-004",
                "timestamp": timestamp.isoformat(),
                **{field: finding[field] for field in FIELDS},
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit one JSON object per finding")
    args = parser.parse_args()
    try:
        found = False
        for alert in read_alerts(sys.stdin):
            found = True
            if args.json:
                print(json.dumps(alert))
            else:
                print(f"{alert['timestamp']}  {alert['host']!a}  {alert['account']!a}  "
                      f"{alert['path']!a}  {alert['fingerprint']!a}")
        if not found and not args.json:
            print("No LIN-004 findings in the selected journal window.")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        parser.exit(1, f"LIN-004 journal read failed: {exc}\n")


if __name__ == "__main__":
    main()
