# LIN-004 | New SSH authorized key

Compare two snapshots of the same configured OpenSSH authorized keys file
on the same host and account. The offline model emits one finding per
new SHA256 fingerprint with the host, account, and file path. A replacement
during key rotation is an addition. Review it against approved changes.
[OpenSSH authorized keys file format](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)

The first successful capture establishes the baseline. Compare against an
empty earlier snapshot only when collection confirmed that the file was
empty or absent. An unreadable file or a failed capture leaves the
previous baseline in effect.

The comparison uses the decoded public key bytes. Comments, reordering,
duplicate lines, removals, and option-only edits produce no new-key finding.
The parser checks the key type embedded in each blob. OpenSSH policy and
full key validity require separate checks. Change-approval integration is pending.

Run the offline Linux suite from the repository root.

```bash
python3 -B -m unittest discover -s detections/linux/tests -v
```

## Snapshot collector

Run the collector from the repository root with one state file per monitored
host, account, and authorized keys path. Create the state directory with
private access before running. The collector stores the last successful
snapshot there. The first successful run emits `initialized` with no findings.
Later runs emit `compared` with any new fingerprints.

```bash
install -d -m 700 "$HOME/.local/state/lin004"
python3 -B detections/linux/lin004_collect.py \
  --host "$(hostname)" --account "$(id -un)" \
  --authorized-keys "$HOME/.ssh/authorized_keys" \
  --state "$HOME/.local/state/lin004/authorized_keys.json"
```

The collector opens the monitored file for reading. A missing or unreadable
source returns a nonzero exit status and preserves the previous baseline.
A successful capture replaces the baseline atomically after emitting JSON.
If a run emits JSON but fails before replacing the state, a retry can emit
the same findings. Check the exit status. Use a local state directory
shared by callers monitoring the same file so captures are serialized.

## Scheduled local collection

The user-level systemd timer checks the current account's
`~/.ssh/authorized_keys` every five minutes. It records capture results as
JSON in the journal. The separate scheduled baseline is initialized on
the first successful service run. Install as the account being monitored.

```bash
install -d "$HOME/.local/lib/lin004" "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
install -m 0644 detections/linux/lin004_collect.py detections/linux/lin004_model.py "$HOME/.local/lib/lin004/"
install -m 0644 detections/linux/systemd/lin004-collect.{service,timer} "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/"
systemctl --user daemon-reload
systemctl --user start lin004-collect.service
systemctl --user enable --now lin004-collect.timer
```

Verify execution with `systemctl --user list-timers lin004-collect.timer`
and inspect captures with `journalctl --user -u lin004-collect.service -o cat`.
The user systemd manager must be running. For continuous monitoring after
logout, the host administrator can enable lingering for the monitored account.

## Review new-key findings

Run as the monitored account. The reader prints findings from the selected
journal window, with UTC timestamps. Add `--json` to the Python command
for JSONL output.

```bash
set -o pipefail
journalctl --user -u lin004-collect.service --since today --no-pager -o json |
  python3 -B detections/linux/lin004_read_alerts.py
```
