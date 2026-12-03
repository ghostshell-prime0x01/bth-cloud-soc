"""Synthetic journal fixtures for LIN-001."""

import unittest

from detections.linux.lin001_model import Finding, WINDOW_US, detect

BASE = 1_800_000_000_000_000


def failure(offset=0, *, cursor=None, host="linux01", ip="192.0.2.10", account="alice"):
    record = {
        "__REALTIME_TIMESTAMP": str(BASE + offset),
        "_HOSTNAME": host,
        "SYSLOG_IDENTIFIER": "sshd-session",
        "MESSAGE": f"Failed password for {account} from {ip} port 12345 ssh2",
    }
    if cursor is not None:
        record["__CURSOR"] = cursor
    return record


class Lin001Tests(unittest.TestCase):
    def test_threshold_and_identical_retries_without_cursor(self):
        self.assertEqual(detect([failure()] * 4), ([], 0))
        self.assertEqual(
            detect([failure()] * 5),
            ([Finding("linux01", "192.0.2.10", "alice", BASE, BASE, 5)], 0),
        )

    def test_time_boundary_and_out_of_order_events(self):
        records = [failure()] + [failure(WINDOW_US)] * 4
        self.assertEqual(detect(records), ([], 0))
        records[0] = failure(1)
        expected = Finding("linux01", "192.0.2.10", "alice", BASE + 1, BASE + WINDOW_US, 5)
        self.assertEqual(detect(records), ([expected], 0))
        self.assertEqual(detect(reversed(records)), ([expected], 0))

    def test_grouping_fields_stay_separate(self):
        for override in ({"host": "linux02"}, {"ip": "192.0.2.11"}, {"account": "bob"}):
            with self.subTest(override=override):
                self.assertEqual(detect([failure()] * 4 + [failure(**override)]), ([], 0))

    def test_cursor_deduplication(self):
        records = [failure(cursor=str(index)) for index in range(4)]
        self.assertEqual(detect(records + [records[-1]]), ([], 0))
        self.assertEqual(len(detect(records + [failure(cursor="4")])[0]), 1)

    def test_separate_bursts_can_qualify(self):
        records = [failure()] * 6 + [failure(WINDOW_US)] * 5
        findings, skipped = detect(records)
        self.assertEqual([item.last_seen_us for item in findings], [BASE, BASE + WINDOW_US])
        self.assertEqual(skipped, 0)

    def test_bad_records_are_counted_and_other_activity_is_ignored(self):
        missing_host = failure()
        del missing_host["_HOSTNAME"]
        records = [
            None, missing_host, failure(ip="bad-ip"),
            dict(failure(), __REALTIME_TIMESTAMP="yesterday"),
            dict(failure(), __CURSOR=[]),
            dict(failure(), MESSAGE="Failed password for alice"),
            dict(failure(), MESSAGE="Accepted password for alice from 192.0.2.10 port 12345 ssh2"),
            dict(failure(), MESSAGE="Invalid user alice from 192.0.2.10 port 12345"),
            dict(failure(), SYSLOG_IDENTIFIER="other"),
        ]
        self.assertEqual(detect(records), ([], 6))
