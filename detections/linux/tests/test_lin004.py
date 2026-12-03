"""Synthetic authorized_keys snapshots for LIN-004."""

import base64
import unittest

from detections.linux.lin004_model import Finding, detect, fingerprints


def key(byte):
    key_type = b"ssh-ed25519"
    blob = b"\x00\x00\x00\x0b" + key_type + b"\x00\x00\x00\x20" + bytes([byte]) * 32
    return f"{key_type.decode()} {base64.b64encode(blob).decode()}"


LOCATION = {"host": "lab", "account": "ops", "path": "/home/ops/.ssh/authorized_keys"}


class Lin004Tests(unittest.TestCase):
    def test_addition_preserves_location(self):
        old, new = key(1), key(2)
        digest, = fingerprints(new)
        self.assertEqual(detect(old, f"{old}\n{new}", **LOCATION),
                         [Finding("lab", "ops", LOCATION["path"], digest)])

    def test_rotation_reports_only_replacement(self):
        old, new = key(1), key(2)
        findings = detect(old, new, **LOCATION)
        self.assertEqual({item.fingerprint for item in findings}, fingerprints(new))

    def test_removal_only(self):
        self.assertEqual(detect(key(1), "", **LOCATION), [])

    def test_comments_reordering_options_and_duplicates(self):
        old, other = key(1), key(2)
        before = f"{old} original\n{other}\n"
        after = f"# comment\r\n\t{other}\r\nrestrict {old} renamed\n{old}\n"
        self.assertEqual(detect(before, after, **LOCATION), [])

    def test_key_with_quoted_options_and_escaped_quotes(self):
        plain = key(1)
        configured = r'command="echo \"hello world\"",restrict' + "\t" + plain
        self.assertEqual(fingerprints(configured), fingerprints(plain))

    def test_invalid_lines_do_not_create_findings(self):
        plain = key(1)
        invalid = f'# {plain}\nssh-ed25519 !!!\n{plain.replace("ssh-ed25519", "ssh-rsa")}\n'
        self.assertEqual(detect("", invalid, **LOCATION), [])

    def test_empty_baseline_and_duplicate_new_key(self):
        plain = key(1)
        self.assertEqual(len(detect("", f"{plain}\n{plain}", **LOCATION)), 1)


if __name__ == "__main__":
    unittest.main()
