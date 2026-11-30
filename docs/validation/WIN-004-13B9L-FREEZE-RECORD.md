# WIN-004 checkpoint 13B.9L offline freeze record

- Decision: offline candidate ready for staged review, pending approval of the candidate commit.
- Environment: Debian 13 (Trixie), Python 3.13.5.
- Branch and baseline: `main` at `3684468e65f54e8bb34bb53d5f5ca84e3b42ff09`.
- Working tree at test capture: no staged or modified tracked files. The
  disposable copy included tracked files and untracked, non-ignored candidate
  files. The baseline identifies the parent revision. Record the candidate
  revision from the resulting freeze commit after approval.

Evidence is under `evidence/v2/detections/windows/WIN-004-13B9L/`.

| Gate | Result | Evidence |
| --- | --- | --- |
| Supporting regression | 55/55 across six suites, exit 0 | `positive/summary.json` and its raw logs |
| Python model | 49/49 (27 main, 8 parser contract, 14 classification), exit 0 | `model-regression.txt` |
| Runner failure propagation | Runner exit 1, first suite failed, remaining five suites passed | `negative/summary.json`, its raw logs, and `negative-runner.txt` |

For the failure probe, the disposable copy added
`self.fail("13B.9L intentional runner failure-propagation probe")` as the
first statement of `test_09_non_object_record` in
`test_win004_export_contract.py`. The suite reported nine tests and exit 1.
The runner recorded all six suite results and retained both streams for each
suite. The negative run's count of 55 is the number of reported tests.

The recorded checkpoint 13B.9D SHA-256 matched the canonical export test
query. Independent KQL runtime execution and Azure Event 7045 telemetry
validation remain pending.
