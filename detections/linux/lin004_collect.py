"""Capture and compare one configured authorized_keys file on Linux."""

import argparse
import fcntl
import json
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from lin004_model import detect


def capture(args):
    source = Path(os.path.abspath(args.authorized_keys))
    state = Path(os.path.abspath(args.state))
    if source.resolve() == state.resolve():
        raise ValueError("state and authorized keys must be separate files")

    location = {"host": args.host, "account": args.account, "path": str(source)}
    # Hold one lock across the read, output, and replacement. The directory
    # stays open across os.replace(), which changes the state file's inode.
    directory = os.open(state.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        current = source.read_text(encoding="utf-8")
        initialized = False
        try:
            previous = json.loads(state.read_text(encoding="utf-8"))
        except FileNotFoundError:
            initialized = True
        findings = []
        if not initialized:
            if (
                not isinstance(previous, dict)
                or previous.get("location") != location
                or not isinstance(previous.get("snapshot"), str)
            ):
                raise ValueError("baseline is invalid or belongs to a different target")
            findings = detect(previous["snapshot"], current, **location)

        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=state.parent, delete=False
        ) as pending:
            pending_path = Path(pending.name)
            try:
                json.dump({"location": location, "snapshot": current}, pending)
                pending.flush()
                os.fsync(pending.fileno())
                print(json.dumps({
                    "status": "initialized" if initialized else "compared",
                    "findings": [asdict(finding) for finding in findings],
                }), flush=True)
                os.replace(pending_path, state)
            finally:
                pending_path.unlink(missing_ok=True)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--account", required=True)
    parser.add_argument("--authorized-keys", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    args = parser.parse_args()
    try:
        capture(args)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"LIN-004 capture failed: {exc}\n")


if __name__ == "__main__":
    main()
