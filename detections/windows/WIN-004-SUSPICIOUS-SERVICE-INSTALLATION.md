# WIN-004 — Suspicious Windows Service Installation

**Project:** BTH Cloud SOC  
**Detection ID:** WIN-004  
**Version:** 1.0 Candidate  
**Development status:** Offline reference model validated; Microsoft Sentinel implementation and live Azure validation pending  
**Primary telemetry:** Windows System event ID 7045 (service installation)  
**MITRE ATT&CK:** [T1543.003 — Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/)

## 1. Detection Objective

I built WIN-004 to investigate potentially suspicious Windows service installations. Services are a normal part of Windows administration, but they can also provide an execution or persistence mechanism when an adversary installs a service that launches an unauthorized payload.

My detection examines the service executable command associated with Windows System event ID 7045. The initial candidate looks for executable locations commonly worth investigating and for supported encoded PowerShell execution patterns. A match is an investigative lead, **not proof of malicious activity**.

I deliberately developed the first implementation as a local Python reference model. That allows me to establish and regression-test detection behavior before translating the logic into Microsoft Sentinel KQL and validating it against real ingested telemetry.

## 2. Scope and Threat Model

**In scope:**

- Newly installed Windows services represented by event ID `7045`.
- Suspicious directory substrings in the **parsed executable path**.
- Direct encoded PowerShell execution through `powershell.exe` or `pwsh.exe`.
- A restricted subset of encoded PowerShell commands wrapped by `cmd.exe /c`, including unquoted `&&` command segments.
- Explicit treatment of malformed and ambiguous service commands.

**Out of scope for this candidate:**

- Proving the installed service is malicious or that it actually executed.
- Detecting all service modifications, including changes that do not generate a 7045 event.
- Reproducing Windows process creation, executable search order, or complete command-line resolution.
- Full `cmd.exe` syntax, arbitrary shell nesting, every PowerShell abbreviation or obfuscation technique, and complete Windows quoting semantics.
- Live Microsoft Sentinel ingestion, detection execution, alert tuning, and incident generation, which remain unverified.

### ATT&CK mapping

**T1543.003 — Windows Service** is the primary behavioral mapping because the telemetry concerns Windows service creation. The encoded PowerShell check is an additional execution-related indicator; its presence does not by itself establish a separate technique or confirm malicious execution. ATT&CK mapping is a threat-model association, not an assertion that every matched event is an attack.

## 3. Telemetry Contract

### Source event

The reference model accepts **synthetic event dictionaries** containing:

| Field | Required type | Reference-model requirement |
| --- | --- | --- |
| `event_id` | Python `int` (not `bool`) | Must equal `7045` |
| `service_name` | `str` | Must contain non-whitespace text |
| `image_path` | `str` | Must contain non-whitespace text |

These are the model's normalized field names, **not a verified Microsoft Sentinel table schema**.

### Azure ingestion and schema assumptions

In the eventual Azure implementation, I need to confirm that Windows System event 7045 is collected through the selected collection configuration and reaches the intended Log Analytics workspace. The relevant Sentinel query table, event XML/rendered-data representation, and service-name/image-path extraction must be established using actual ingested samples. I will not assume that the Python keys `service_name` and `image_path` exist as columns in Azure.

**Pending live checks:**

1. Verify collection of Windows **System** event 7045, including Data Collection Rule scope and collection settings.
2. Identify the actual workspace table and inspect representative event records.
3. Confirm how service name, service executable path/command, computer, timestamp, and event identifier are represented.
4. Validate field extraction against quoted, unquoted, and malformed examples.
5. Confirm the KQL candidate's results and performance against ingested events before enabling any production-style analytics rule.

## 4. Reference Model and Source Layout

The validated local implementation is organized around:

- `detections/windows/tests/win004_model.py` — Python reference model and classification logic.
- `detections/windows/tests/test_win004.py` — core detection regression suite.
- `detections/windows/tests/test_win004_parser_contract.py` — parser contract regression suite.
- `detections/windows/tests/test_win004_classification.py` — classification and adversarial regression suite.
- `evidence/v2/detections/windows/WIN-004-checkpoint-12C-full-regression.txt` — recorded combined offline regression evidence.

The freeze milestone was committed and pushed to `origin/main`. This document intentionally does **not** state a commit SHA because the hash has not been supplied for verification here.

## 5. Detection Indicators

### Suspicious executable locations

The configured path indicators are:

```text
\users\public\
\appdata\
\temp\
\tmp\
```

The model calls `parse_command()` to separate an executable from its arguments. It then trims and lowercases the parsed executable string and searches **that string only** for the configured substrings. These are substring indicators, not filesystem canonicalization or a guarantee that the command resolves to that executable.

This distinction is intentional. For example:

```text
C:\Users\Public\agent.exe -service
C:\Windows\System32\svchost.exe -config C:\Users\Public\settings.ini
```

The first command contains a configured directory in the executable path. The second references that directory only in an argument, so it does not receive the suspicious-*executable-path* indicator on that basis alone. This reduces a class of argument-related false positives but also limits detection coverage.

### Encoded PowerShell

The model recognizes the executable basenames:

```text
powershell.exe
pwsh.exe
```

It checks for these whitespace-delimited, case-insensitive argument tokens:

```text
-encodedcommand
-enc
-e
```

The implementation supports direct PowerShell commands and a **restricted** `cmd.exe /c` wrapper. Within the supported wrapper, the model can split on unquoted `&&` operators and evaluate individual segments for direct encoded PowerShell invocation. A limited outer-quoted-payload case is also supported.

The check is intentionally narrower than a complete PowerShell command-line parser. Other encodings, quoting forms, switch spellings, shell operators, or nested wrappers may not match.

## 6. Parsing and Classification Contract

### `parse_command(command)`

This helper attempts to return `(executable, arguments)` for supported input. It returns `None` for empty input, certain malformed quoting, and unsupported ambiguous forms. It uses a limited quoted-executable branch and an unquoted `.exe` matching rule, with fallback splitting and a specific compatibility policy for paths under `Program Files`.

An odd number of double-quote characters is rejected as malformed. This is a **conservative heuristic**, not full Windows quote parsing.

### `analyze_service_installation(event)`

This function validates the synthetic event structure and event ID, parses the service command, and checks the supported indicators. On a match it returns a dictionary containing:

```python
{
    "service_name": "...",
    "image_path": "...",
    "indicators": ["..."],
}
```

Otherwise it returns `None`. Importantly, `None` can mean invalid or unsupported input as well as no detected indicator; it is **not** equivalent to a clean classification.

### `classify_service_installation(event)`

The separate classifier returns an explicit result:

```python
{
    "status": "suspicious | no_indicators | ambiguous | invalid",
    "reason": "...",
    "indicators": [],
}
```

| Status | Meaning | Interpretation |
| --- | --- | --- |
| `suspicious` | Supported indicator(s) found in an analyzable command | Investigate; not a malware verdict |
| `no_indicators` | No supported indicators found | Not a safety guarantee |
| `ambiguous` | A supported ambiguity policy prevents reliable executable attribution | Preserve uncertainty; review manually |
| `invalid` | Event or command fails supported validation | Data-quality or unsupported-input outcome |

The classifier checks event structure, `event_id`, service name, and image path. It rejects an odd number of double quotes before evaluating unquoted-path ambiguity. For an unquoted command, it recognizes an executable candidate ending in `.exe`, `.com`, or `.scr` and marks the command **ambiguous** when the candidate path contains spaces. This does not mean Windows would necessarily select that exact executable.

When this ambiguity is present, the classifier retains a supported `powershell_encoded_command` indicator if detectable rather than discarding that evidence or claiming certainty about the executable.

### Why ambiguity matters

A command such as:

```text
C:\Custom Tools\Vendor\service.scr -service
```

contains an unquoted executable candidate with spaces. The reference model reports `ambiguous` with reason `unquoted_executable_path` rather than assuming the complete path is what Windows will execute.

This is a deliberate detection-engineering tradeoff: represent uncertainty explicitly instead of inflating confidence in a potentially incorrect path interpretation.

## 7. Known Limitations and Evasion Considerations

- **No complete Windows executable resolution:** The model does not simulate filesystem lookup, service control manager behavior, or path search order.
- **Restricted executable recognition:** The parser and ambiguity classifier do not use identical extension rules; `.com` and `.scr` are recognized in the ambiguity check, while the parser's principal unquoted matching rule targets `.exe`.
- **Quoting heuristic:** Even quote counts do not prove a command is correctly parsed; odd counts are rejected conservatively.
- **Limited command wrappers:** The supported `cmd.exe /c` and unquoted `&&` behavior does not cover arbitrary shell syntax, pipes, redirection, escaped operators, or nested wrappers.
- **PowerShell tokenization:** Encoded-command detection uses whitespace-separated tokens and a defined switch allowlist; alternate spellings and obfuscation may be missed.
- **Path substring matching:** The model does not canonicalize paths, resolve environment variables, expand short names, or confirm that a file exists.
- **Event coverage:** Event 7045 identifies service installation telemetry, not every persistence mechanism or service modification.
- **No live Azure parity yet:** Python-model outcomes have not been demonstrated to match KQL results on actual Sentinel-ingested records.

These limitations are documented so that a passing test suite is not mistaken for exhaustive command parsing or production detection coverage.

## 8. False Positives and Investigation Guidance

Legitimate administrators, endpoint-management agents, software installers, developer tools, and enterprise maintenance workflows can create services. Some legitimate software may install service binaries under user-writable or temporary directories or invoke PowerShell during setup.

When WIN-004 identifies a suspicious service installation, an analyst should review:

1. Service name, image path, host, event time, and the raw source event.
2. Whether the executable path is genuinely associated with the installed service or is ambiguous under the parsing policy.
3. The binary's existence, signature, hash, publisher, and surrounding file/process telemetry when available.
4. Related administrative change records, deployment windows, software installation activity, and expected management tooling.
5. Nearby authentication, process creation, network, and persistence evidence, where collected.

Tuning should be based on observed legitimate activity and defensible environmental context. Broadly excluding a suspicious directory simply because it appears in an authorized installation risks hiding future abuse.

## 9. Offline Validation and Evidence

The frozen offline reference model completed the following reported suites:

| Test suite | Passed | Failed |
| --- | ---: | ---: |
| `test_win004.py` | 27 | 0 |
| `test_win004_parser_contract.py` | 8 | 0 |
| `test_win004_classification.py` | 14 | 0 |
| **Total** | **49** | **0** |

**Recorded outcome:** 49/49 passing, exit status `0`.  
**Primary evidence:** `evidence/v2/detections/windows/WIN-004-checkpoint-12C-full-regression.txt`.

The development process also produced RED/GREEN and recovery artifacts under `evidence/v2/detections/windows/`, including tests for parser behavior, unquoted-path ambiguity, `.com`/`.scr` handling, and classification hardening. These historical artifacts should be retained and reviewed before deciding which to include in a separate evidence commit; their presence alone is not a claim that every file was committed.

### Validation boundary

This evidence verifies **offline behavior of the Python reference model on its test inputs**. It does not verify Windows endpoint event generation, Azure Monitor Agent collection, Data Collection Rule configuration, Log Analytics ingestion, Microsoft Sentinel analytics-rule execution, incident generation, or real-world false-positive rates.

## 10. KQL Translation Plan

The next implementation will translate the documented behavior into a **separate** KQL candidate without changing the frozen Python reference model.

The translation work should:

1. Establish the actual Azure table and field mapping from collected event 7045 samples.
2. Normalize relevant service command fields carefully, preserving original values for investigation.
3. Implement the supported suspicious-executable-path and encoded-PowerShell indicators.
4. Treat unquoted paths with spaces and unsupported command forms conservatively; avoid silently converting ambiguous inputs into definite suspicious or benign findings.
5. Develop local query fixtures and comparison cases against the Python model wherever feasible.
6. Document any intentional differences caused by KQL string parsing, telemetry representation, or operational constraints.
7. Validate query behavior and tuning in Azure only after the subscription and environment are available.

**Acceptance criterion for the next stage:** A documented KQL candidate with traceable offline test cases and explicitly listed parity gaps. Live Sentinel deployment remains a later validation milestone, not an assumed result.

## 11. Release and Change-Control Notes

**Current milestone:** WIN-004 Offline Reference Model v1.0 Candidate — frozen and pushed to `origin/main`.

I treat the Python model as the reference baseline for this detection. Any future change to supported behavior should be accompanied by a new regression test, updated evidence, and an explicit version or change note rather than silently modifying the frozen candidate.

The specification is complete as a record of the **current offline implementation**. Production readiness remains pending telemetry-schema verification, KQL implementation, live validation, and tuning.

## 12. v0.5 local Kusto compatibility

The [v0.5 query](WIN-004-SUSPICIOUS-SERVICE-INSTALLATION-v0.5.kql) is a separate
synthetic candidate. It uses verbatim XML literals to preserve Windows paths.
The unquoted executable regex consumes whitespace or the end of input outside
capture group 1. The v0.4 output columns and classification order are unchanged.

The [direct runner](tests/win004_v05_fixture.py) sends the saved file twice
without substitutions or fallback. All six baseline and eight additional cases
passed in local Kusto. [Sanitized results](../../evidence/v2/detections/windows/WIN-004-v0.5-kusto-validation.txt)
record one classification difference. For WIN004-012, Kusto rejects the
unsupported suffix in `agent.exe.bak` as `invalid`. Python accepts the token
and returns `no_indicators`. Indicator sets agreed in all 14 cases.

The frozen export tests remain separate. They check the canonical reason
field, which v0.5 does not project. Encoded PowerShell coverage, live Event
7045 field mapping and Sentinel delivery remain open.
