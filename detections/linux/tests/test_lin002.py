"""Run synthetic Syslog messages through a local model of LIN-002."""

import re
import unittest
from dataclasses import dataclass, replace
from ipaddress import ip_address
from pathlib import Path

QUERY = Path(__file__).parent.parent.joinpath("LIN-002-SSH-SUCCESS-AFTER-FAILURES.kql").read_text()
AUTH = re.compile(re.search(r'let authPattern = @"([^"]+)";', QUERY)[1])
THRESHOLD = int(re.search(r"let failureThreshold = (\d+);", QUERY)[1])
FAILURE_WINDOW = 60 * int(re.search(r"let failureWindow = (\d+)m;", QUERY)[1])
SUCCESS_WINDOW = 60 * int(re.search(r"let successWindow = (\d+)m;", QUERY)[1])


@dataclass(frozen=True)
class Syslog:
    time: int
    message: str
    host: str = "lab01"
    computer: str = "lab01"
    process: str = "sshd"
    pid: int = 100


def auth_event(time, outcome="Failed", method="password", account="alice",
               ip="192.0.2.20", **fields):
    return Syslog(time, f"{outcome} {method} for {account} from {ip} port 51820 ssh2", **fields)


def evaluate(rows, end=0):
    events = set()
    for row in rows:
        if not end - SUCCESS_WINDOW - FAILURE_WINDOW < row.time <= end:
            continue
        if row.process.lower() not in {"sshd", "sshd-auth", "sshd-session"}:
            continue
        host = (row.host.strip() or row.computer.strip()).lower()
        match = AUTH.match(row.message)
        if not host or not match:
            continue
        outcome, _, account, ip, _ = match.groups()
        try:
            ip_address(ip)
        except ValueError:
            continue
        events.add((row.time, (host, account, ip.lower()), outcome, row.pid, row.message))

    alerts = []
    for time, key, outcome, _, message in events:
        if outcome != "Accepted" or time <= end - SUCCESS_WINDOW:
            continue
        failures = [
            other_time for other_time, other_key, other_outcome, _, _ in events
            if other_key == key and other_outcome == "Failed"
            and time - FAILURE_WINDOW < other_time < time
        ]
        if len(failures) >= THRESHOLD:
            alerts.append((key, time, len(failures), min(failures), max(failures), message))
    return alerts


class Lin002Tests(unittest.TestCase):
    def setUp(self):
        self.failures = [auth_event(t) for t in range(-10, -5)]
        self.success = auth_event(0, "Accepted", method="publickey")

    def test_exact_threshold_and_mixed_auth_methods(self):
        self.assertEqual(evaluate(self.failures + [self.success]), [
            (("lab01", "alice", "192.0.2.20"), 0, 5, -10, -6, self.success.message),
        ])

    def test_below_threshold_and_duplicate_failure(self):
        self.assertEqual(evaluate(self.failures[:4] + [self.failures[0], self.success]), [])

    def test_failures_without_success_and_success_without_failures(self):
        self.assertEqual(evaluate(self.failures), [])
        self.assertEqual(evaluate([self.success]), [])

    def test_failure_window_endpoints(self):
        for offset, expected in [(-601, 0), (-600, 0), (-599, 1), (0, 0), (1, 0)]:
            with self.subTest(offset=offset):
                success = replace(self.success, time=-2)
                rows = self.failures[:4] + [auth_event(success.time + offset), success]
                self.assertEqual(len(evaluate(rows)), expected)

    def test_recent_success_window_endpoints(self):
        preceding = [replace(row, time=row.time - 300) for row in self.failures]
        self.assertEqual(evaluate(preceding + [replace(self.success, time=-300)]), [])
        self.assertEqual(len(evaluate(preceding + [replace(self.success, time=-299)])), 1)

    def test_grouping_separates_host_account_and_source(self):
        for fields in ({"host": "lab02"}, {"account": "Alice"}, {"ip": "192.0.2.21"}):
            with self.subTest(fields=fields):
                fifth = auth_event(-5, **fields)
                self.assertEqual(evaluate(self.failures[:4] + [fifth, self.success]), [])

    def test_invalid_user_ipv6_host_fallback_and_sshd_variants(self):
        failures = [auth_event(t, account="invalid user alice", ip="2001:DB8::20",
                               host="", computer="LAB01", process="sshd-auth")
                    for t in range(-10, -5)]
        success = auth_event(0, "Accepted", ip="2001:db8::20", process="sshd-session")
        self.assertEqual(len(evaluate(failures + [success])), 1)

    def test_unusable_or_unrelated_rows(self):
        candidates = [
            replace(self.failures[4], host=" ", computer=""),
            replace(self.failures[4], process="sudo"),
            replace(self.failures[4], message="pam_unix(sshd:auth): authentication failure"),
            auth_event(-5, ip="999.0.0.1"),
        ]
        for candidate in candidates:
            with self.subTest(row=candidate):
                self.assertEqual(evaluate(self.failures[:4] + [candidate, self.success]), [])


if __name__ == "__main__":
    unittest.main()
