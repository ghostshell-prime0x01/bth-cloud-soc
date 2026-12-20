"""Run python3 -B win003_fixture.py DATABASE against the local Kusto emulator."""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

from win003_model import detect_privileged_group_changes

QUERY = Path(__file__).resolve().parents[1] / "WIN-003-PRIVILEGED-GROUP-CHANGES.kql"
DEFAULT = "let ConfiguredDomainSids = dynamic([]);"
ADMIN = "S-1-5-32-544"
DOMAIN, ENTERPRISE, SCHEMA = [f"S-1-5-21-100-200-300-{rid}" for rid in (512, 519, 518)]
ALLOW = [DOMAIN, ENTERPRISE, SCHEMA]
COLUMNS = ["TimeGenerated", "Computer", "EventID", "ActorAccount", "ActorSid",
           "AddedMemberSid", "GroupName", "GroupSid", "SourceRecordId",
           "SourceChannel", "EventIdentity"]


def case(name, expected, sid=ADMIN, event=4732, *, configured=False, copies=1,
         python=None, absent=(), **fields):
    row = dict(Computer="FixtureHost", EventID=event, TargetSid=sid,
               MemberSid="S-1-5-21-100-200-300-1105", SubjectAccount="fixture-actor",
               SubjectUserSid="S-1-5-21-100-200-300-1106", TargetAccount="FixtureGroup",
               EventRecordId="42", Channel="Security")
    row.update(fields)
    for key in absent:
        del row[key]
    return name, expected, expected if python is None else python, configured, copies, row


CASES = [
    case("Administrators", 1),
    case("Account Operators", 1, "S-1-5-32-548"),
    case("Server Operators", 1, "S-1-5-32-549"),
    case("Print Operators", 1, "S-1-5-32-550"),
    case("Backup Operators", 1, "S-1-5-32-551"),
    case("Nonprivileged", 0, "S-1-5-32-545"),
    case("Renamed group", 1, TargetAccount="Renamed"),
    case("Name alone", 0, "S-1-5-32-545", TargetAccount="Administrators"),
    case("Domain default", 0, DOMAIN, 4728),
    case("Domain configured", 1, DOMAIN, 4728, configured=True),
    case("Domain wrong scope", 0, DOMAIN, 4756, configured=True),
    case("Enterprise configured", 1, ENTERPRISE, 4756, configured=True),
    case("Enterprise wrong scope", 0, ENTERPRISE, 4728, configured=True),
    case("Schema configured", 1, SCHEMA, 4756, configured=True),
    case("Builtin wrong scope", 0, ADMIN, 4728),
    case("Unsupported event", 0, ADMIN, 4733),
    case("Lowercase SID", 1, ADMIN.lower()),
    case("Padded SID", 1, "  " + ADMIN + "  "),
    case("Malformed SID", 0, "S-bad"),
    case("Missing group SID", 0, absent=("TargetSid",)),
    case("Missing member SID", 0, absent=("MemberSid",)),
    case("Missing actor", 1, absent=("SubjectAccount", "SubjectUserSid")),
    case("Duplicate identity", 2, copies=2, python=1),
    case("Incomplete identity", 2, copies=2, absent=("EventRecordId", "Channel")),
    case("Expired", 0, python=1),
]


def execute(database, query):
    request = Request("http://127.0.0.1:8080/v1/rest/query",
                      json.dumps(dict(db=database, csl=query)).encode(),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    with build_opener(ProxyHandler({})).open(request, timeout=30) as response:
        result = json.load(response)
    if result.get("error") or result.get("Exceptions"):
        raise RuntimeError("Kusto returned errors")
    table = result["Tables"][0]
    if [c["ColumnName"] for c in table["Columns"]] != COLUMNS:
        raise ValueError("Unexpected projection")
    return [[datetime.fromisoformat(r[0]), *r[1:]] for r in table["Rows"]]


def run(database, source, now):
    print("Case                         Python  Kusto")
    for index, (name, expected, py_count, configured, copies, row) in enumerate(CASES, 1):
        timestamp = now - timedelta(hours=25 if name == "Expired" else 1)
        channel = row.get("Channel", "Security")
        record = row.get("EventRecordId", "")
        event = dict(timestamp=timestamp, host=row["Computer"], event_id=row["EventID"],
                     group_sid=row.get("TargetSid"), member_sid=row.get("MemberSid"),
                     actor=row.get("SubjectAccount"), actor_sid=row.get("SubjectUserSid"),
                     group=row["TargetAccount"], channel=row.get("Channel"),
                     record_id=int(record) if record else None)
        findings = detect_privileged_group_changes([event] * copies, ALLOW if configured else [])
        if len(findings) != py_count:
            raise ValueError(f"{name}: unexpected Python count {len(findings)}")

        query = source
        if configured:
            query = source.replace(DEFAULT, f"let ConfiguredDomainSids = dynamic({json.dumps(ALLOW)});")
        schema = ", ".join(f"{k}:int" if k == "EventID" else f"{k}:string" for k in row)
        values = ", ".join(map(json.dumps, row.values()))
        literal = f"datetime({timestamp.isoformat()}), {values}"
        prefix = (f"let SecurityEvent = datatable(TimeGenerated:datetime, {schema})"
                  f"[{', '.join([literal] * copies)}];\n")
        actual = execute(database, prefix + query)
        identity = f"fixturehost|security|{record}" if record else ""
        projection = [timestamp, row["Computer"], row["EventID"], event["actor"] or "",
                      event["actor_sid"] or "", event["member_sid"], event["group"],
                      row.get("TargetSid", "").strip().upper(), record, channel, identity]
        if actual != [projection] * expected:
            raise ValueError(f"{name}: unexpected Kusto count or projected values")
        print(f"{index:02} {name:25} {len(findings):>4} {len(actual):>6} PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    args = parser.parse_args()
    source = QUERY.read_text()
    if source.count(DEFAULT) != 1:
        raise ValueError("Expected one empty default domain allowlist")
    run(args.database, source, datetime.now(timezone.utc).replace(microsecond=0))
