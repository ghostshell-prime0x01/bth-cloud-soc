# WIN-004 checkpoint 13B.9I offline candidate freeze

1. From the repository root, run the supporting regression.

   ```bash
   python3 detections/windows/tests/run_win004_regression.py
   ```

   Require exit status 0 and a passing `summary.json` covering all 55 tests across
   six suites. Each run creates a new directory under
   `evidence/v2/detections/windows/`. The summary records the suite commands,
   exit statuses, expected and reported test counts, and relative paths to raw
   stdout and stderr logs. Use `--output-dir PATH` to choose another evidence
   parent. A suite failure, unexpected count, skipped test, or incomplete report
   fails the regression. The runner continues through the remaining suites.

2. Run the separate Python model gate and retain its output and exit status.

   ```bash
   python3 -B detections/windows/tests/test_win004.py &&
   python3 -B detections/windows/tests/test_win004_parser_contract.py &&
   python3 -B detections/windows/tests/test_win004_classification.py
   ```

   Require all three commands to pass and retain coverage of the 49-test
   baseline recorded at checkpoint 11B. This checkout reports 49 tests
   (27 main, 8 parser contract, 14 classification).

3. Review negative-test evidence. Require the existing ingestion and parity
   integration tests to demonstrate rejection of invalid inputs or mismatched
   results. Verify runner failure propagation in a disposable checkout by
   forcing one suite to fail. Retain the failed summary and logs and confirm that
   the remaining suites ran and the runner exited nonzero.

4. Record the candidate revision, Python version, working-tree state, and
   evidence locations in the freeze record. Resolve outstanding offline
   validation defects and retain earlier checkpoint evidence before recording
   WIN-004 as an offline validation candidate.

Independent KQL execution and Azure Event 7045 telemetry validation remain
pending. The supporting regression covers local checks and synthetic fixtures.

## Next Step

- [ ] Run the supporting regression and model gate.
- [ ] Review positive and negative evidence and record the freeze decision.
