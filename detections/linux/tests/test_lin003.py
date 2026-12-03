"""Synthetic journal fixtures for LIN-003."""

import unittest

from detections.linux.lin003_model import Finding, detect

BASELINE = {"lab-a": {"operator"}, "lab-b": set()}


def event(actor="dev", target="root", detail="", **fields):
    return {
        "SYSLOG_IDENTIFIER": "sudo",
        "_HOSTNAME": "lab-a",
        "__REALTIME_TIMESTAMP": "1760000000000000",
        "__CURSOR": "synthetic-1",
        "MESSAGE": f"{actor} : {detail}TTY=pts/0 ; PWD=/home/dev ; "
                   f"USER={target} ; COMMAND=/usr/bin/id",
        **fields,
    }


class Lin003Tests(unittest.TestCase):
    def test_unexpected_root_elevation(self):
        self.assertEqual(detect([event()], BASELINE), [
            Finding("lab-a", "dev", "root", 1760000000000000, "/usr/bin/id"),
        ])

    def test_operator_allowlist_is_host_specific(self):
        self.assertEqual(detect([event(actor="operator")], BASELINE), [])
        self.assertEqual(len(detect([event(actor="operator", _HOSTNAME="lab-b")], BASELINE)), 1)

    def test_unknown_host(self):
        self.assertEqual(detect([event(_HOSTNAME="lab-c")], BASELINE), [])

    def test_denials_pam_non_root_and_root_caller(self):
        rows = [
            event(detail="3 incorrect password attempts ; "),
            event(MESSAGE="pam_unix(sudo:session): session opened for user root"),
            event(target="backup"),
            event(actor="root"),
        ]
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(detect([row], BASELINE), [])

    def test_optional_sudo_fields_and_numeric_target(self):
        row = event(MESSAGE="dev : TTY=unknown ; CHROOT=/srv ; PWD=/ ; USER=#0 ; "
                            "GROUP=root ; TSID=1 ; ENV=LANG=C COMMAND=/usr/bin/id -u")
        self.assertEqual(detect([row], BASELINE), [
            Finding("lab-a", "dev", "#0", 1760000000000000, "/usr/bin/id -u"),
        ])

    def test_repeated_cursor_and_distinct_records(self):
        self.assertEqual(len(detect([event(), event(), event(__CURSOR="synthetic-2")], BASELINE)), 2)

    def test_malformed_and_unrelated_journal_rows(self):
        rows = [None, event(_HOSTNAME=""), event(__REALTIME_TIMESTAMP="today"),
                event(__CURSOR=[]), event(SYSLOG_IDENTIFIER="sshd"), event(MESSAGE={})]
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(detect([row], BASELINE), [])


if __name__ == "__main__":
    unittest.main()
