# LIN-001 | Repeated SSH authentication failures

The runner reads decoded journal JSON and applies the existing five-failure,
ten-minute rule to the same host, account, and source IP. It counts explicit
OpenSSH authentication failures from the `sshd` and `sshd-session` identifiers.
The linux-lab rejected-key test needed verbose logging to produce explicit
failure records. Check which records your intended listener emits.

## Scheduled collection

The systemd timer runs every five minutes and reads the last 15 minutes of
the journal. This covers the correlation window plus five minutes between
scheduled runs. An outage beyond the lookback can leave a gap. The private
SQLite database stores findings using host, source IP, account, and the
threshold-crossing timestamp as the identity. Replaying the same crossing
stores one alert. An overlapping replay can identify a different crossing
during sustained activity as the oldest records leave the lookback.

Run from the repository root on the host to be monitored.

```bash
sudo install -d -m 0755 /opt/lin001
sudo install -m 0644 detections/linux/lin001_alert.py detections/linux/lin001_model.py /opt/lin001/
sudo install -m 0644 detections/linux/systemd/lin001-alert.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start lin001-alert.service
sudo systemctl enable --now lin001-alert.timer
```

Check the last and next activations with `systemctl list-timers lin001-alert.timer`.
Read per-run counts with `sudo journalctl -u lin001-alert.service -n 20`.
Findings are stored at `/var/lib/lin001/alerts.sqlite3`. The SQLite query
`SELECT payload FROM alerts ORDER BY rowid DESC LIMIT 20;` shows recent alerts.
