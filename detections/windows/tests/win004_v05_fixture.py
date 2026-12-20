"""Run python3 -B win004_v05_fixture.py DATABASE against local Kusto."""
import argparse
from hashlib import sha256
from pathlib import Path

from test_win004_kql_reference import FIXTURES
from win004_fixture import execute
from win004_model import classify_service_installation

QUERY = Path(__file__).resolve().parents[1] / "WIN-004-SUSPICIOUS-SERVICE-INSTALLATION-v0.5.kql"
EXTRAS = [
    ("WIN004-007", "Service-G", r"C:\Windows\System32\svchost.exe C:\Temp\data.txt", "no_indicators"),
    ("WIN004-008", "Service-H", r'"C:\Users\Public\My Tools\agent.exe" -service', "suspicious"),
    ("WIN004-009", "Service-I", r"C:\USERS\Public\TeMp\agent.exe", "suspicious"),
    ("WIN004-010", "Service-J", r"C:\Temp\agent.exe   -service", "suspicious"),
    ("WIN004-011", "Service-K", r"C:\AppData\agent.exe", "suspicious"),
    ("WIN004-012", "Service-L", r"C:\Windows\System32\agent.exe.bak", "invalid"),
    ("WIN004-013", "Service-M", r'C:\Temp\agent.exe -flag "open', "invalid"),
    ("WIN004-014", "Service-N", '"" -service', "invalid"),
]
FIELDS = ("FixtureId", "Computer", "EventID", "ServiceName", "ImagePath", "Executable",
          "InvalidCommand", "UnquotedPathWithSpaces", "PathIndicators", "Classification")


def verify(rows):
    cases = FIXTURES + EXTRAS
    if len(rows) != 14 or len(cases) != 14:
        raise ValueError("Expected six original and eight additional fixtures")
    for row, (key, service, path, expected) in zip(rows, cases, strict=True):
        ref = classify_service_installation(dict(event_id=7045, service_name=service, image_path=path))
        # Python accepts an unrecognized suffix as a token. KQL requires a delimiter.
        python_expected = "no_indicators" if key == "WIN004-012" else expected
        if (tuple(row) != FIELDS or row["FixtureId"] != key or row["EventID"] != 7045
                or row["Computer"] != "FixtureHost" or row["ServiceName"] != service
                or row["ImagePath"] != path or row["Classification"] != expected
                or row["InvalidCommand"] != (expected == "invalid")
                or row["UnquotedPathWithSpaces"] != (expected == "ambiguous")
                or ref["status"] != python_expected
                or sorted(row["PathIndicators"]) != sorted(ref["indicators"])):
            raise ValueError(f"{key}: XML, classification, flags or indicator mismatch")
        if expected != "invalid":
            executable = path.split('"')[1] if path.startswith('"') else path.split(" ")[0]
            if expected == "ambiguous":
                executable = path.removesuffix(" -service")
            if row["Executable"] != executable:
                raise ValueError(f"{key}: executable mismatch")
        elif key == "WIN004-012" and row["Executable"]:
            raise ValueError("Unsupported suffix accepted")
        print(key, "Kusto", expected, "Python", ref["status"])


def main(database):
    # Send the saved UTF-8 file verbatim. Any HTTP failure propagates.
    source = QUERY.read_bytes()
    print("SHA-256", sha256(source).hexdigest())
    for attempt in (1, 2):
        verify(execute(database, source.decode("utf-8")))
        print("Direct run", attempt, "PASS: 6 baseline and 8 compatibility cases")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database")
    main(parser.parse_args().database)
