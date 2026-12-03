# LIN-003 | Unexpected sudo elevation

This offline candidate looks for a sudo command accepted for `root` or `#0`
when the invoking account is outside the configured operator baseline for
the host. One matching journal record yields one finding. The accepted
message reflects sudo policy acceptance. Command completion requires
separate evidence. [Sudoers event log format](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf#page=58)

Pass decoded journal JSON records and a map of exact hostnames to expected
operator accounts to `detect` in `detections/linux/lin003_model.py`.
An empty operator set monitors every non-root account on that host. Hosts
absent from the map are outside the monitored scope. The synthetic tests
use `lab-a` and `lab-b`. Operator exceptions apply at all hours.

The model reads `SYSLOG_IDENTIFIER`, `MESSAGE`, `_HOSTNAME`,
`__REALTIME_TIMESTAMP`, and optional `__CURSOR`. It expects traditional
sudoers messages under the `sudo` identifier. PAM/session messages,
denials, and non-root targets are outside this candidate's scope.
Repeated journal cursors count once within a run. Findings contain the
host, actor, run-as target, journal timestamp in microseconds, and command.

Run the offline Linux suite from the repository root.

```bash
python3 -B -m unittest discover -s detections/linux/tests -v
```

## Local alert destination

Run from the repository root. Use a private local directory for the output
because alerts include account names and command arguments.

```bash
set -o pipefail
umask 077
install -d -m 700 "$HOME/.local/state/lin003"
sudo journalctl -t sudo --since today --no-pager -o json |
  python3 -B detections/linux/lin003_alert.py \
    --baseline detections/linux/LIN-003-operator-baseline.json > "$HOME/.local/state/lin003/alerts.jsonl"
```

Each line is one alert with `detection_id`, `host`, `actor`, `target`,
`timestamp_us`, and `command`. A successful run with no findings produces
an empty file. Check the pipeline exit status. This is a batch export that
replaces the output file on each run. For scheduled delivery and cross-run
deduplication, use the SQLite destination below. Use a baseline for the host
being monitored.

## Scheduled local delivery

The systemd timer runs every five minutes and reads the preceding hour of
sudo journal data. The service stores alerts in a private local SQLite
database at `/var/lib/lin003/alerts.sqlite3`. Replaying a journal cursor on
the same host leaves the existing alert in place. Records without a cursor
are deduplicated by their complete alert payload. Review database retention
for your deployment. An outage longer than the lookback can leave a gap.

Install the runner, a baseline for the target host, and the unit files.
The example uses a sample baseline. Replace the example host and account with your approved local values before enabling the timer. For linux-lab,
supply a baseline listing `ubuntu` on `linux-lab` instead.

```bash
sudo install -d -m 0755 /opt/lin003 /etc/lin003
sudo install -m 0644 detections/linux/lin003_alert.py detections/linux/lin003_model.py /opt/lin003/
sudo install -m 0600 detections/linux/LIN-003-operator-baseline.json /etc/lin003/operator-baseline.json
sudo install -m 0644 detections/linux/systemd/lin003-alert.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lin003-alert.timer
sudo systemctl start lin003-alert.service
```

Check the timer with `systemctl list-timers lin003-alert.timer` and the
service with `sudo journalctl -u lin003-alert.service -n 20`.

## Review stored alerts

Run the reader on the system that hosts the local SQLite database.

```bash
sudo python3 -B detections/linux/lin003_read_alerts.py --limit 10
```

The reader opens the store in read-only mode and shows the most recently
stored alerts first. Event timestamps are in UTC. Use `--json` for JSONL
output or `--database` to read an alternate database.
