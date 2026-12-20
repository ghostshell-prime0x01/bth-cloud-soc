"""Run python3 -B win005_fixture.py DATABASE against local Kusto."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import ProxyHandler, Request, build_opener

from win005_model import (TASK_NAMESPACE_URI, build_creation_finding,
                          classify_creation_event, parse_task_content)

HERE = Path(__file__).resolve().parent
KQL = HERE / "kql"
CASES = [
    ("writable", "flagged", [0]),
    ("protected", "no_match", []),
    ("ordinary", "no_match", []),
    ("unknown_path", "insufficient_evidence", []),
    ("unknown_user", "insufficient_evidence", []),
    ("missing", "insufficient_evidence", []),
    ("malformed", "insufficient_evidence", []),
    ("duplicate", "insufficient_evidence", []),
    ("unresolved", "insufficient_evidence", []),
    ("mixed", "flagged", [1]),
    ("two", "flagged", [0, 1]),
    ("privileged_creator", "no_match", []),
]


def execute(db, query):
    request = Request("http://127.0.0.1:8080/v1/rest/query",
                      json.dumps(dict(db=db, csl=query)).encode(),
                      {"Content-Type": "application/json", "Accept": "application/json"})
    with build_opener(ProxyHandler({})).open(request, timeout=30) as response:
        result = json.load(response)
    if result.get("error") or result.get("Exceptions"):
        raise ValueError("Kusto returned errors")
    table = result["Tables"][0]
    columns = [c["ColumnName"] for c in table["Columns"]]
    return [dict(zip(columns, r, strict=True)) for r in table["Rows"]]


def compare(work, reference, actual, negative=False):
    files = [work / "python.json", work / "kusto.json"]
    for path, data in zip(files, (reference, actual)):
        path.write_text(json.dumps(data))
    result = subprocess.run([sys.executable, "-B", HERE / "compare_win005_findings.py", *files],
                            capture_output=True, text=True)
    if result.returncode != int(negative) or (negative and result.stdout.strip() != "DIFF WIN005-001"):
        raise ValueError(result.stdout or result.stderr or "Unexpected comparison result")
    print(result.stdout.strip(), "exit", result.returncode)


def extended(query):
    # Keep the saved schema and classifier. Substitute only the fixture rows.
    header, _, tail = query.partition("\n[\n")
    _, sep, classifier = tail.partition("\n];\nFixtures\n")
    if not sep:
        raise ValueError("Unexpected fixture layout")
    rows, expected = [], []
    for name, status, indices in CASES:
        principal = dict(id="P", user_id="runner", group_id=None)
        actions = [dict(type="Exec", command="first.exe")]
        task = dict(status="parsed", action_context="P", principals=[principal], actions=actions)
        paths = {"first.exe": name != "protected"}
        users = {"runner": name not in ("ordinary", "privileged_creator")}
        if name == "unknown_path":
            paths.clear()
        elif name == "unknown_user":
            users.clear()
        elif name in ("missing", "malformed"):
            task = parse_task_content(None if name == "missing" else "<Task>")
        elif name == "duplicate":
            task["principals"].append(principal.copy())
        elif name == "unresolved":
            task["action_context"] = "unknown"
        elif name == "mixed":
            actions.insert(0, dict(type="ComHandler"))
        elif name == "two":
            actions.append(dict(type="Exec", command="second.exe"))
            paths["second.exe"] = True
        elif name == "privileged_creator":
            users["creator"] = True
        event = dict(event_id=4698, host="synthetic", timestamp="2026-01-01T00:00:00Z",
                     task_name=name, creator_sid=None, creator_account="creator", task=task)
        result = classify_creation_event(event, path_writability=paths, user_privilege=users)
        if result["status"] != status or [m["action_index"] for m in result["matches"]] != indices:
            raise ValueError("Python expectation mismatch: " + name)
        expected.append(dict(fixture_id=name, **build_creation_finding(event, result)))
        fields = [name, event["event_id"], event["host"], event["timestamp"], name]
        values = [json.dumps(value) for value in fields]
        values.extend(["dynamic(null)", json.dumps(event["creator_account"]),
                       json.dumps(task["status"]), json.dumps(task.get("action_context", ""))])
        values.extend("dynamic(" + json.dumps(v) + ")" for v in
                      (task.get("principals", []), task["actions"], paths, users))
        rows.append(", ".join(values))
    return header + "\n[\n" + ",\n".join(rows) + sep + classifier, expected


def check_xml(db):
    query = (KQL / "WIN-005-task-xml-probe.kql").read_text()
    records = execute(db, query)
    parsed = {r["fixture_id"]: r["parsed_xml"]["Task"] for r in records}
    if len(records) != 2 or set(parsed) != {"XML-001", "XML-002"}:
        raise ValueError("XML inventory mismatch")
    for task in parsed.values():
        if task["@xmlns"] != TASK_NAMESPACE_URI or task["Actions"]["@Context"] != "InventoryAccount":
            raise ValueError("XML namespace or context mismatch")
    first = parsed["XML-001"]["Actions"]["Exec"]
    if (first["Command"] != r"C:\Example Vendor\Inventory.exe"
            or first["Arguments"] != '--label "Research & Development"'):
        raise ValueError("Command or XML entity decoding mismatch")
    mixed = parsed["XML-002"]["Actions"]
    if ("ComHandler" not in mixed or [item["Command"] for item in mixed["Exec"]] !=
            [r"C:\Example Vendor\First.exe", r"C:\Example Vendor\Last.exe"]):
        raise ValueError("Mixed action extraction mismatch")
    # Move ComHandler after the second Exec while keeping the same two Exec commands.
    control, count = re.subn(r"(<ComHandler>.*?</ComHandler>)(<Exec>.*?</Exec>)", r"\2\1", query)
    if count != 1:
        raise ValueError("Unexpected mixed fixture layout")
    for text, order in [(query, ["Exec", "ComHandler", "Exec"]),
                        (control, ["Exec", "Exec", "ComHandler"])]:
        xml = re.findall(r"@'([^']+)'", text)[1]
        if [a["type"] for a in parse_task_content(xml)["actions"]] != order:
            raise ValueError("Unexpected Python action order")
    other = next(r for r in execute(db, control) if r["fixture_id"] == "XML-002")
    if other["parsed_xml"]["Task"] != parsed["XML-002"]:
        raise ValueError("XML representation changed. Reassess action ordering.")
    print("XML 2/2 parsed. Mixed action order LOST: reordered control has identical output.")


def run(db, work):
    query = (KQL / "WIN-005-canonical-export-test.kql").read_text()
    reference = json.loads(subprocess.check_output([sys.executable, "-B", HERE / "export_win005_reference.py"]))
    actual = execute(db, query)
    compare(work, reference, actual)
    first = next(r for r in actual if r["fixture_id"] == "WIN005-001")
    first["matches"][0]["action_index"] = 0
    compare(work, reference, actual, negative=True)
    extra, expected = extended(query)
    results = execute(db, extra)
    compare(work, expected, results)
    for row in results:
        print(row["fixture_id"], row["status"], [m["action_index"] for m in row["matches"]])
    check_xml(db)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    with TemporaryDirectory() as directory:
        run(parser.parse_args().database, Path(directory))
