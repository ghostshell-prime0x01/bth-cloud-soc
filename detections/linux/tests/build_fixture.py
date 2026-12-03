"""Print a standalone KQL fixture using the production LIN-002 query."""

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from test_lin002 import QUERY, auth_event


def main():
    clock = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    rows = []
    for host in ("lab-match", "lab-below", "lab-source", "lab-boundary"):
        failures = [auth_event(t, host=host) for t in range(-5, 0)]
        if host == "lab-below":
            failures.pop()
        elif host == "lab-source":
            failures[-1] = auth_event(-1, host=host, ip="192.0.2.21")
        elif host == "lab-boundary":
            failures[-1] = replace(failures[-1], time=-600)
        rows.extend(failures + [auth_event(0, "Accepted", method="publickey", host=host)])

    print("let Syslog = datatable(TimeGenerated:datetime, HostName:string,")
    print("                      Computer:string, ProcessName:string, ProcessID:int, SyslogMessage:string) [")
    records = []
    for row in rows:
        timestamp = (clock + timedelta(seconds=row.time)).isoformat()
        strings = [json.dumps(value) for value in (row.host, row.computer, row.process, row.message)]
        records.append(f"    datetime({timestamp}), {', '.join(strings[:3])}, {row.pid}, {strings[3]}")
    print(",\n".join(records))
    print("];")
    print(QUERY.replace("let evaluationEnd = now();", f"let evaluationEnd = datetime({clock.isoformat()});"), end="")


if __name__ == "__main__":
    main()
