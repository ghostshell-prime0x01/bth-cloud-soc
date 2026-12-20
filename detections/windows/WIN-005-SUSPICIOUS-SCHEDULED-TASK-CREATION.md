# WIN-005 — Suspicious Scheduled Task Creation

## Objective

Identify Windows Security Event 4698 task creations that warrant review
because an executable action targets a location known to be writable by
ordinary users and its configured principal resolves to a privileged user.

- MITRE ATT&CK: T1053.005 — Scheduled Task
- Scope: One task creation event at a time
- Evidence: Configured task behavior at creation time
- Status: Local Python and Kusto classification verified on normalized fixtures.

## Event and task evidence

The offline input contract requires integer Event ID 4698 and nonblank text
for host, timestamp, and task name. Creator SID, creator account, and task
XML may be absent. Timestamp format and timezone are currently unchecked.

The Python XML parser preserves action order, executable commands, arguments,
working directories, principal declarations, and trigger types and their
declared enabled values. The event creator and configured run account
are separate evidence fields.

## Decision

- `flagged` means at least one executable action has confirmed writability
  and confirmed principal privilege. Each match records the original
  zero-based action index, reason, command, and configured user ID.
- `no_match` means the available evidence rules out this condition for
  every evaluated action.
- `insufficient_evidence` means no match was confirmed and some evidence
  needed to evaluate the task or its actions was unavailable.

A boot trigger and privileged principal can be expected for a managed
updater. The protected-target fixture verifies that this combination
returns `no_match` for the current rule.

## Limits and pending validation

The offline rule uses exact command and user keys and explicit facts.
Host-specific writability, principal privilege, environment expansion,
relative path resolution, and group privilege need separate enrichment.
Arguments and triggers are available as context. The current decision
uses executable target writability and configured user privilege.

## Local Kusto validation

The [normalized query](tests/kql/WIN-005-canonical-export-test.kql) matched
Python on three canonical and twelve extended findings. The first fixture
uses the configured execution account for its privilege lookup. A privileged
creator alone does not qualify a task. The runner compares all ten fields,
including the ordered list of matches and zero-based action indexes.

Both [XML probes](tests/kql/WIN-005-task-xml-probe.kql) parsed. Kusto grouped
the two Exec elements in one array and stored ComHandler separately.
Moving ComHandler from the middle to the end produced the same parsed object.
The second Exec therefore has index 2 or 1 depending on the original XML.
Preserve document order before classification. Do not derive mixed action
indexes from the grouped object.

Raw XML to ordered actions, live field mappings and Azure telemetry remain
open. Task creation alone does not demonstrate execution.

Run the [local fixture](tests/win005_fixture.py) with the emulator database
name in place of DATABASE. See the [sanitized results](../../evidence/v2/detections/windows/WIN-005-local-fixture.txt).

    python3 -B detections/windows/tests/win005_fixture.py DATABASE

## Offline evidence

- [Regression log](../../evidence/v2/detections/windows/WIN-005-offline-regression.txt)
- [Python reference findings](../../evidence/v2/detections/windows/WIN-005-kql-reference-results.json)

Run from the repository root:

    bash detections/windows/tests/run_win005_regression.sh

The verified run passed 22 tests and matched three reference findings.
An injected action-index mismatch returned exit status 1.
