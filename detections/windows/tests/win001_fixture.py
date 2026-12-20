"""Run python3 -B win001_fixture.py DATABASE against the local Kusto emulator."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

from test_win001_dedup import deduplicate
from test_win001_sliding import sliding_matches

QUERY = Path(__file__).resolve().parents[1] / "WIN-001-FAILED-LOGONS-v1.1.kql"
MINUTE = timedelta(minutes=1)
IP = "192.0.2.1"


def fixture(end):
    records, expected = [], {}

    def add(case, ages=range(5), **fields):
        expected.setdefault(case, [])
        for age in ages:
            row = dict(TimeGenerated=end - age * MINUTE, Computer=case,
                       Account=case, IpAddress=IP, EventID=4625,
                       LogonType=3 if age % 2 else 10)
            row.update(fields)
            records.append(row)

    def expect(case, count=5, window=0, account=None, ip=IP):
        expected[case].append((case, account or case, ip, end - window * MINUTE, count))

    add("below", range(4))
    add("threshold")
    expect("threshold")
    add("above", range(6))
    expect("above", 6)
    # Center five events on a fixed UTC ten-minute boundary.
    center = 20 + end.minute % 10
    add("cross", range(center - 2, center + 3))
    expect("cross", window=center - 7)
    add("exact", [0, 1, 2, 3, 10])
    for field, other in [("Account", "other"), ("Computer", "other"),
                         ("IpAddress", "192.0.2.2")]:
        case = "split_" + field
        add(case, range(4))
        add(case, [4], **{field: other})
    add("success", EventID=4624)
    add("blank_ip", IpAddress="")
    expect("blank_ip", ip="")
    add("missing", Computer="")
    add("missing", Account="")
    # An earlier window has six events. The latest qualifying one has five.
    add("overlap", range(15, 21))
    expect("overlap", window=10)
    for account in ["first", "second"]:
        add("entities", Account=account)
        expect("entities", account=account)
    add("bursts", range(35, 40))
    add("bursts")
    expect("bursts")
    add("outside", range(70, 75))
    add("outside", range(-5, 0))
    return records, expected


def model(records, end):
    # The existing model has no entity filters or query clock.
    valid = [r for r in records if r["Computer"] and r["Account"]]
    windows = sliding_matches(valid)
    selected = deduplicate({k: v for k, v in windows.items()
                            if end.timestamp() - 3600 <= k[0] <= end.timestamp()})
    findings = []
    for entity, (stamp, count) in selected.items():
        stop = datetime.fromtimestamp(stamp, timezone.utc)
        rows = [r for r in valid if r["EventID"] == 4625
                and (r["Computer"], r["Account"], r["IpAddress"]) == entity
                and stop - 10 * MINUTE < r["TimeGenerated"] <= stop]
        times = [r["TimeGenerated"] for r in rows]
        types = sorted({r["LogonType"] for r in rows})
        findings.append((*entity, stop, count, min(times), max(times), types))
    return sorted(findings)


def kusto(database, records, end):
    values = []
    for r in records:
        fields = [r[k] for k in ("Computer", "Account", "IpAddress", "EventID", "LogonType")]
        values.append(f"datetime({r['TimeGenerated'].isoformat()}), " +
                      ", ".join(map(json.dumps, fields)))
    query = """let SecurityEvent = datatable(TimeGenerated:datetime, Computer:string,
    Account:string, IpAddress:string, EventID:int, LogonType:int)
[
""" + ",\n".join(values) + "\n];\n" + QUERY.read_text() + "\n| extend Clock = bin(now(), 1m)"
    request = Request("http://127.0.0.1:8080/v1/rest/query",
                      json.dumps(dict(db=database, csl=query)).encode(),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    with build_opener(ProxyHandler({})).open(request, timeout=30) as response:
        result = json.load(response)
    if result.get("error") or result.get("Exceptions"):
        raise RuntimeError("Kusto returned errors")
    table = result["Tables"][0]
    columns = [c["ColumnName"] for c in table["Columns"]]
    findings = []
    for row in table["Rows"]:
        r = dict(zip(columns, row, strict=True))
        if datetime.fromisoformat(r["Clock"]) != end:
            raise RuntimeError("Evaluation minute changed. Rerun the fixture.")
        types = r["LogonTypes"]
        if isinstance(types, str):
            types = json.loads(types)
        findings.append((r["Host"], r["AccountName"], r["SourceIP"],
                         datetime.fromisoformat(r["TimeGenerated"]), r["FailureCount"],
                         datetime.fromisoformat(r["FirstSeen"]),
                         datetime.fromisoformat(r["LastSeen"]), sorted(types)))
    return sorted(findings)


def main(database):
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    records, cases = fixture(end)
    expected = sorted(item for case in cases.values() for item in case)
    python = model(records, end)
    actual = kusto(database, records, end)
    if [row[:5] for row in python] != expected:
        raise SystemExit("Python differed from expected identities, windows or counts")
    if actual != python:
        raise SystemExit("Kusto and Python differed on one or more output fields")
    for name, rows in cases.items():
        print(name, "PASS", [row[4] for row in rows])
    print(len(records), "events,", len(cases), "cases,", len(actual), "findings")


if __name__ == "__main__":
    main(sys.argv[1])
