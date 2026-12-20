"""Run with python3 -B win002_fixture.py DATABASE against local Kusto."""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

from win002_model import detect_success_after_failures

QUERY = Path(__file__).resolve().parents[1] / "WIN-002-SUCCESS-AFTER-FAILURES.kql"
# Case, failure offsets in minutes before success, successes, expected counts.
CASES = [
    ("threshold", [1, 2, 3, 4, 5], 1, [5]),
    ("below", [1, 2, 3, 4], 1, []),
    ("different_ip", [1, 2, 3, 4, 5], 1, []),
    ("different_account", [1, 2, 3, 4, 5], 1, []),
    ("different_host", [1, 2, 3, 4, 5], 1, []),
    ("boundary", [1, 2, 3, 4, 10], 1, []),
    ("simultaneous", [1, 2, 3, 4, 0], 1, []),
    ("duplicate", [1, 2, 3, 4, 5], 2, [5, 5]),
    ("above", [1, 2, 3, 4, 5, 6], 1, [6]),
]


def fixture():
    events, rows = [], []
    anchor = datetime.now(timezone.utc)
    for case, offsets, successes, _ in CASES:
        for event_id, minutes in [(4625, m) for m in offsets] + [(4624, 0)] * successes:
            change = event_id == 4625 and minutes == 5
            host = case + ("-other" if change and case == "different_host" else "")
            account = "other" if change and case == "different_account" else "test"
            ip = "192.0.2.2" if change and case == "different_ip" else "192.0.2.1"
            age = minutes + 1
            events.append(dict(timestamp=anchor - timedelta(minutes=age),
                               event_id=event_id, host=host, account=account, source_ip=ip))
            rows.append(f'{age}, {event_id}, "{host}", "{account}", "{ip}", 3')
    prefix = """let SecurityEvent = datatable(AgeMinutes:int, EventID:int,
    Computer:string, Account:string, IpAddress:string, LogonType:int)
[
""" + ",\n".join(rows) + """
]
| extend TimeGenerated = ago(AgeMinutes * 1m)
| project-away AgeMinutes;
"""
    return events, prefix + QUERY.read_text()


def check(engine, findings):
    expected = sorted((case, count) for case, _, _, counts in CASES for count in counts)
    if sorted(findings) != expected:
        raise SystemExit(f"{engine} mismatch: {findings!r}")
    print(f"{engine} PASS: {len(CASES)} cases, {len(findings)} findings", findings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    args = parser.parse_args()
    events, query = fixture()
    print(len(events), "synthetic events")
    check("Python", [(f["host"], f["failure_count"])
                     for f in detect_success_after_failures(events)])
    request = Request("http://127.0.0.1:8080/v1/rest/query",
                      json.dumps({"db": args.database, "csl": query}).encode(),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with build_opener(ProxyHandler({})).open(request, timeout=30) as response:
            result = json.load(response)
    except URLError as exc:
        raise SystemExit(f"Local Kusto request failed: {exc}") from exc
    if result.get("error") or result.get("Exceptions"):
        raise SystemExit("Kusto returned errors")
    table = result["Tables"][0]
    columns = [c["ColumnName"] for c in table["Columns"]]
    check("Kusto", [(r[columns.index("Host")], r[columns.index("FailureCount")])
                    for r in table["Rows"]])


if __name__ == "__main__":
    main()
