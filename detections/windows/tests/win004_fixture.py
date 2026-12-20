"""Run with python3 -B win004_fixture.py DATABASE. Frozen inputs stay read-only."""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from test_win004_kql_parity import compare_results, load_results
from win004_kql_ingest import ingest_kql_export
from win004_model import classify_service_installation

TESTS = Path(__file__).resolve().parent
QUERIES = {
    "normalization": TESTS / "kql/WIN-004-normalization-test.kql",
    "prototype": TESTS.parent / "WIN-004-SUSPICIOUS-SERVICE-INSTALLATION-v0.4.kql",
    "review": TESTS / "kql/WIN-004-canonical-export-review.kql",
    "canonical": TESTS / "kql/WIN-004-canonical-export-test.kql",
}
PROBES = [
    ("argument only", r"C:\Windows\System32\svchost.exe C:\Temp\data.txt", "no_indicators"),
    ("quoted spaces", r'"C:\Users\Public\My Tools\agent.exe" -service', "suspicious"),
    ("mixed case and two indicators", r"C:\USERS\Public\TeMp\agent.exe", "suspicious"),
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
    names = [c["ColumnName"] for c in table["Columns"]]
    return [dict(zip(names, row, strict=True)) for row in table["Rows"]]


def compatible(query):
    # Preserve Windows separators and consume the delimiter outside capture 1.
    return query.replace("'<EventData>", "@'<EventData>").replace(
        r"(?=\s|$)", r"(?:\s|$)")


def check_xml(rows, reference, prototype):
    if len(rows) != len(reference):
        raise ValueError("Unexpected XML fixture count")
    for row, ref in zip(rows, reference, strict=True):
        if (row["FixtureId"] != ref["fixture_id"] or row["EventID"] != 7045
                or row["ServiceName"] != ref["service_name"]
                or row["ImagePath"] != ref["image_path"]):
            raise ValueError("XML normalization mismatch: " + ref["fixture_id"])
        if prototype and (row["Classification"] != ref["actual_status"]
                          or sorted(row["PathIndicators"]) != sorted(ref["indicators"])):
            raise ValueError("Prototype mismatch: " + ref["fixture_id"])


def probes(db, name, query):
    for label, path, expected in PROBES:
        literal = path if name == "prototype" else path.replace('"', '""')
        modified = query.replace(r"C:\Users\Public\agent.exe", literal, 1)
        row = execute(db, modified)[0]
        ref = classify_service_installation(dict(
            event_id=7045, service_name="Service-A", image_path=path))
        if name == "prototype":
            identity, status, indicators = row["FixtureId"], row["Classification"], row["PathIndicators"]
        else:
            identity, status, indicators = row["fixture_id"], row["classification"], row["indicators"]
            if row["reason"] != ref["reason"]:
                raise ValueError("Reason mismatch: " + label)
        if (identity != "WIN004-001" or status != expected or status != ref["status"]
                or sorted(indicators) != sorted(ref["indicators"])):
            raise ValueError("Probe mismatch: " + label)
        print(name, label, status, "PASS")


def run(db, work):
    subprocess.run([sys.executable, "-B", TESTS / "test_win004_kql_reference.py"],
                   cwd=work, check=True, stdout=subprocess.DEVNULL)
    reference = work / "evidence/v2/detections/windows/WIN-004-kql-reference-results.json"
    records = json.loads(reference.read_text())
    if len(records) != 6:
        raise ValueError("Expected six Python fixtures")
    variants = {}
    for name, path in QUERIES.items():
        query = path.read_text()
        mode = "original"
        try:
            rows = execute(db, query)
        except HTTPError as error:
            if error.code != 400:
                raise
            print(name, "original HTTP 400")
            query = compatible(query)
            mode = "compatibility variant"
            rows = execute(db, query)
        if name in ("normalization", "prototype"):
            check_xml(rows, records[:2] if name == "normalization" else records, name == "prototype")
        else:
            raw, validated = work / (name + ".json"), work / (name + "-validated.json")
            raw.write_text(json.dumps(rows))
            ingest_kql_export(raw, reference, validated)
            errors = compare_results(load_results(reference), load_results(validated))
            if errors:
                raise ValueError(errors)
        print(name, mode, len(rows), "PASS")
        if name != "normalization":
            variants[name] = query
    for name, query in variants.items():
        probes(db, name, query)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    with TemporaryDirectory() as directory:
        run(parser.parse_args().database, Path(directory))
