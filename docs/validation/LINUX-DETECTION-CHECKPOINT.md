# V2 Linux detection checkpoint

Recorded December 1, 2026. The Linux regression suite passed all 36 tests against the committed files.

| Detection | Validation completed | Remaining operational check |
| --- | --- | --- |
| LIN-001 · Repeated SSH failures | Replayed five real Ubuntu SSH journal failures. Four records yielded zero findings and five yielded one. The temporary listener used verbose logging. [VM threshold evidence](../../evidence/v2/detections/linux/LIN-001-multipass-threshold-validation.txt)  · [Scheduled alert evidence](../../evidence/v2/detections/linux/LIN-001-scheduled-multipass-validation.txt) | Local workflow validated. The timer stored one alert from five real failures, SQLite contained one matching row, and the next scheduled replay added zero alerts. |
| LIN-002 · SSH success after repeated failures | All eight Python model tests passed. On December 2, 2026, the Kusto emulator ran the standalone fixture and returned one expected row with five failures. The below-threshold, different-source, and exact-window-boundary cases returned no rows. A replay of real OpenSSH journal events mapped to Syslog also returned one alert with five failures. [Real journal replay](../../evidence/v2/detections/linux/LIN-002-kusto-journal-replay.txt) · [KQL and fixture notes](../../detections/linux/LIN-002-SSH-SUCCESS-AFTER-FAILURES.md) | Verify representative Syslog data and scheduled alert behavior in Sentinel. |
| LIN-003 · Unexpected sudo elevation | Validated a real out-of-baseline sudo event on linux-lab. Two manual replays stored one alert for the new probe. The five-minute timer ran successfully and the viewer displayed both distinct lab alerts. [Live workflow evidence](../../evidence/v2/detections/linux/LIN-003-scheduled-multipass-validation.txt) | Local workflow validated. Downstream delivery is optional. |
| LIN-004 · New SSH authorized key | The linux-lab timer ran against the monitored file. An unchanged capture produced zero findings. A controlled addition produced one matching fingerprint in the journal, which the viewer displayed. [Live workflow evidence](../../evidence/v2/detections/linux/LIN-004-scheduled-multipass-validation.txt) | Local workflow validated. Downstream delivery is optional. |

Run the regression suite from the repository root.

```bash
python3 -B -m unittest discover -s detections/linux/tests
```
