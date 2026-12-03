"""Offline LIN-004 comparison of OpenSSH authorized_keys snapshots."""

import base64
import hashlib
import re
from dataclasses import dataclass

# Options occupy one field, but double-quoted option values can contain spaces.
FIELDS = re.compile(r'(?:"(?:\\.|[^"\\])*"|[^" \t])+')
KEY_TYPE = re.compile(rb"(?:ssh-|ecdsa-|sk-)[A-Za-z0-9@._+-]+")


@dataclass(frozen=True)
class Finding:
    host: str
    account: str
    path: str
    fingerprint: str


def fingerprints(contents: str) -> set[str]:
    """Extract deduplicated SHA256 fingerprints from OpenSSH key records."""
    found = set()
    for line in contents.split("\n"):
        line = line.strip(" \t\r")
        if not line or line.startswith("#"):
            continue

        first = FIELDS.match(line)
        if not first or first.end() == len(line) or line[first.end()] not in " \t":
            continue
        # Try a plain key first, then a key preceded by an options field.
        for candidate in (line, line[first.end():].lstrip(" \t")):
            fields = candidate.split(None, 2)
            if len(fields) < 2:
                continue
            key_type, encoded = fields[:2]
            raw_type = key_type.encode("utf-8")
            if not KEY_TYPE.fullmatch(raw_type):
                continue
            try:
                blob = base64.b64decode(encoded, validate=True)
            except ValueError:
                continue
            header = len(raw_type).to_bytes(4, "big") + raw_type
            if not blob.startswith(header) or len(blob) == len(header):
                continue
            digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
            found.add(f"SHA256:{digest.rstrip('=')}")
            break
    return found


def detect(
    before: str, after: str, *, host: str, account: str, path: str
) -> list[Finding]:
    """Return newly observed keys for one host, account, and file."""
    added = fingerprints(after) - fingerprints(before)
    return [Finding(host, account, path, digest) for digest in sorted(added)]
