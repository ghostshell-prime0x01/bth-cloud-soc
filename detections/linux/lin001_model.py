"""Offline LIN-001 model for decoded journal JSON records."""

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Iterable

WINDOW_US = 10 * 60 * 1_000_000
THRESHOLD = 5
SSH_IDENTIFIERS = {"sshd", "sshd-session"}
FAILURE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for "
    r"(?:invalid user )?(?P<account>\S+) from (?P<ip>\S+) port [0-9]+ ssh2"
    r"(?:[: ].*)?"
)


@dataclass(frozen=True)
class Finding:
    host: str
    source_ip: str
    account: str
    first_seen_us: int
    last_seen_us: int
    failure_count: int


def detect(records: Iterable[object]) -> tuple[list[Finding], int]:
    """Return threshold crossings and the count of malformed records."""
    events: list[tuple[int, str, str, str, str | None]] = []
    skipped = 0
    for record in records:
        if not isinstance(record, dict):
            skipped += 1
            continue
        identifier = record.get("SYSLOG_IDENTIFIER")
        if not isinstance(identifier, str) or not identifier:
            skipped += 1
            continue
        if identifier not in SSH_IDENTIFIERS:
            continue
        message = record.get("MESSAGE")
        if not isinstance(message, str) or not message:
            skipped += 1
            continue
        if not message.startswith("Failed "):
            continue
        match = FAILURE.fullmatch(message)
        host = record.get("_HOSTNAME")
        timestamp = record.get("__REALTIME_TIMESTAMP")
        cursor = record.get("__CURSOR")
        if (
            not match
            or not isinstance(host, str)
            or not host
            or any(char.isspace() for char in host)
            or not isinstance(timestamp, str)
            or not re.fullmatch(r"[0-9]{1,20}", timestamp)
            or ("__CURSOR" in record and (
                not isinstance(cursor, str) or not cursor.strip()
            ))
        ):
            skipped += 1
            continue
        try:
            source_ip = str(ip_address(match["ip"]))
        except ValueError:
            skipped += 1
            continue
        events.append((int(timestamp), host, source_ip, match["account"], cursor))

    windows: dict[tuple[str, str, str], deque[int]] = defaultdict(deque)
    seen: set[str] = set()
    findings: list[Finding] = []
    for timestamp, host, source_ip, account, cursor in sorted(
        events, key=lambda event: (*event[:4], event[4] or "")
    ):
        if cursor is not None:
            if cursor in seen:
                continue
            seen.add(cursor)
        window = windows[host, source_ip, account]
        while window and window[0] <= timestamp - WINDOW_US:
            window.popleft()
        window.append(timestamp)
        if len(window) == THRESHOLD:
            findings.append(
                Finding(host, source_ip, account, window[0], timestamp, len(window))
            )
    return findings, skipped
