# V2 Windows detection checkpoint

December 20, 2026 · `main` at `9237fe4` · Debian 13 (Trixie), Python 3 and the local Kusto emulator

All five Windows candidates ran against synthetic fixtures. The recorded runs passed
**204 regression and contract tests** and **78 Kusto scenarios**. A scenario passes
when Kusto returns the expected result, including documented differences from Python.
Azure ingestion and Sentinel delivery remain unverified.

## Results and evidence

| Detection and active query | Regression | Kusto | Observed result | Reproduce and review |
| --- | ---: | ---: | --- | --- |
| [WIN-001 v1.1 · Repeated failed logons](../../detections/windows/WIN-001-FAILED-LOGONS-v1.1.kql) | 19/19 | 15/15 | Eight findings from 96 events. All eight fields matched Python. | [Runner](../../detections/windows/tests/win001_fixture.py) · [Evidence](../../evidence/v2/detections/windows/WIN-001-local-fixture.txt) |
| [WIN-002 · Success after failures](../../detections/windows/WIN-002-SUCCESS-AFTER-FAILURES.kql) | 17/17 | 9/9 | Four findings from 55 events. Failure counts were 5, 5, 5 and 6. | [Runner](../../detections/windows/tests/win002_fixture.py) · [Evidence](../../evidence/v2/detections/windows/WIN-002-local-fixture.txt) |
| [WIN-003 · Privileged group additions](../../detections/windows/WIN-003-PRIVILEGED-GROUP-CHANGES.kql) | 42/42 | 25/25 | Both engines returned 16 findings. Counts agreed in 23 cases. | [Runner](../../detections/windows/tests/win003_fixture.py) · [Evidence](../../evidence/v2/detections/windows/WIN-003-local-fixture.txt) |
| [WIN-004 v0.5 · Service installation](../../detections/windows/WIN-004-SUSPICIOUS-SERVICE-INSTALLATION-v0.5.kql) | 104/104 | 14/14 | The saved query ran twice unchanged. All indicator sets and 13 classifications matched Python. | [Runner](../../detections/windows/tests/win004_v05_fixture.py) · [Evidence](../../evidence/v2/detections/windows/WIN-004-v0.5-kusto-validation.txt) |
| [WIN-005 · Scheduled task creation](../../detections/windows/tests/kql/WIN-005-canonical-export-test.kql) | 22/22 | 15/15 | All ten fields matched for three canonical and twelve extended normalized findings. | [Runner](../../detections/windows/tests/win005_fixture.py) · [Evidence](../../evidence/v2/detections/windows/WIN-005-local-fixture.txt) |
| **Total** | **204/204** | **78/78** | | |

The regression total includes WIN-003's ten static KQL checks and WIN-004's 55 supporting
tests plus 49 model tests. The scenario total excludes repeat runs, negative controls,
legacy compatibility runs and the two separate WIN-005 XML probes.

## Open engineering decisions

- **WIN-001** selects the latest qualifying window per host, account and source IP.
  Separate bursts can collapse into one finding. Review suppression across scheduled runs.
- **WIN-002** preserves simultaneous successes with a temporary `SuccessRowId`.
  Check for duplicate alerts when scheduled lookbacks overlap.
- **WIN-003** retained a complete duplicate that Python removed. Its one-day lookback
  excluded a 25-hour-old record that Python kept. Decide how to align both policies.
  The domain SID allowlist remains empty by default.
- **WIN-004** classified `agent.exe.bak` as `invalid` while Python returned
  `no_indicators`. Resolve the suffix policy and test encoded PowerShell separately.
- **WIN-005** parsed both [XML probes](../../detections/windows/tests/kql/WIN-005-task-xml-probe.kql).
  Moving ComHandler from between two Exec actions to the end produced the same Kusto
  object. Preserve document order before assigning indexes to mixed actions.

## Reproduce locally

Run from the repository root in Bash with Python 3.13. Keep temporary reports and
raw logs outside Git. Only sanitized summaries belong in the evidence directory.

```bash
set -e
export PYTHONDONTWRITEBYTECODE=1
t=detections/windows/tests
for suite in "$t"/test_win00[123]*.py "$t"/test_win004{,_parser_contract,_classification}.py
do
    python3 -B "$suite"
done
python3 -B "$t/run_win004_regression.py" --output-dir "$(mktemp -d)"
bash "$t/run_win005_regression.sh"
```

Start the local emulator on loopback port 8080. Set `DATABASE` to its database name
before running the five fixture runners in the same shell.

```bash
for rule in win001 win002 win003 win004_v05 win005
do
    python3 -B "$t/${rule}_fixture.py" "${DATABASE:?Set the local emulator database name}"
done
```

Each suite and runner should exit 0. The WIN-005 runner expects its deliberately
altered action index to trigger comparator exit 1. Its XML check confirms the ordering
limitation. The [WIN-004 failure probe](WIN-004-13B9L-FREEZE-RECORD.md) also expected
exit 1 in a disposable copy and verified that the other five suites still ran.

## Revision history and freeze

| Commit | Validation change |
| --- | --- |
| ea089d2 | WIN-002 ran after converting the header to KQL line comments. |
| 290a8fb | WIN-001 v1.1 used the same header correction. The [fixed-window candidate](../../detections/windows/WIN-001-FAILED-LOGONS.kql) remains available. |
| 9791878 | WIN-003 recorded scope, event identity and lookback results. |
| 0a7bc69 | Four historical WIN-004 queries returned HTTP 400. [Compatibility variants](../../evidence/v2/detections/windows/WIN-004-local-fixture.txt) passed, including both six-row canonical exports. |
| 5497f51 | WIN-004 v0.5 used verbatim XML strings and a compatible regex delimiter. The [v0.4 prototype](../../detections/windows/WIN-004-SUSPICIOUS-SERVICE-INSTALLATION-v0.4.kql) and [13B.9L freeze](WIN-004-13B9L-FREEZE-RECORD.md) remain unchanged. |
| 9237fe4 | WIN-005 corrected the execution principal's privilege mapping and demonstrated mixed XML order loss. |

## Deferred Azure and Sentinel validation

- [ ] Verify Windows event schemas, field mappings and AMA/DCR ingestion.
- [ ] Replay controlled Windows events and measure query performance and ingestion latency.
- [ ] Test analytics schedules, false positives, duplicate alerts and incident grouping.
- [ ] Verify entity mapping, incident creation and delivery. Capture sanitized evidence.

The local synthetic milestone is complete. Production readiness depends on live
telemetry and Sentinel validation.
