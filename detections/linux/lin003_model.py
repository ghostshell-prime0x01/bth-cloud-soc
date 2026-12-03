"""Offline LIN-003 model for decoded Linux journal records."""

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field

ACCEPTED = re.compile(
    r"\s*(?P<actor>[^\s:]+)\s*:\s*"
    r"(?:TTY=[^;]*;\s*)?(?:CHROOT=[^;]*;\s*)?(?:PWD=[^;]*;\s*)?"
    r"USER=(?P<target>[^\s;:]+)\s*;\s*"
    r"(?:GROUP=[^;]*;\s*)?(?:TSID=[^;]*;\s*)?"
    r"(?:ENV=.*?\s+)?COMMAND=(?P<command>\S.*)"
)


@dataclass(frozen=True)
class Finding:
    host: str
    actor: str
    target: str
    timestamp_us: int
    command: str
    cursor: str | None = field(default=None, compare=False, repr=False)


def detect(
    records: Iterable[object], expected_operators: Mapping[str, Collection[str]]
) -> list[Finding]:
    """Find accepted sudo-to-root activity outside the host's operator baseline."""
    findings = []
    seen = set()
    for row in records:
        if not isinstance(row, dict) or row.get("SYSLOG_IDENTIFIER") != "sudo":
            continue
        message = row.get("MESSAGE")
        match = ACCEPTED.fullmatch(message) if isinstance(message, str) else None
        if not match or match["actor"] in {"root", "#0"} or match["target"] not in {"root", "#0"}:
            continue
        host = row.get("_HOSTNAME")
        stamp = row.get("__REALTIME_TIMESTAMP")
        cursor = row.get("__CURSOR")
        if (
            not isinstance(host, str) or not host or any(char.isspace() for char in host)
            or not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{1,20}", stamp)
            or (cursor is not None and (not isinstance(cursor, str) or not cursor.strip()))
        ):
            continue
        if host not in expected_operators or match["actor"] in expected_operators[host]:
            continue
        if cursor is not None:
            if cursor in seen:
                continue
            seen.add(cursor)
        findings.append(Finding(host, match["actor"], match["target"], int(stamp), match["command"], cursor))
    return sorted(findings, key=lambda event: event.timestamp_us)
