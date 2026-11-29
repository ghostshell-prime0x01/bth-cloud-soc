"""WIN-004: Initial offline regression tests."""

from win004_model import (
    analyze_service_installation,
    parse_command,
    split_cmd_segments,
)


def make_event(image_path, **overrides):
    """Build a synthetic Windows service installation event."""

    event = {
        "event_id": 7045,
        "service_name": "BTH-Test-Service",
        "image_path": image_path,
        "service_account": "LocalSystem",
    }

    event.update(overrides)
    return event


def test_legitimate_service():
    event = make_event(
        r"C:\Program Files\Vendor\service.exe"
    )

    assert analyze_service_installation(event) is None


def test_public_directory():
    event = make_event(
        r"C:\Users\Public\payload.exe"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert result["service_name"] == "BTH-Test-Service"
    assert r"\users\public\\"[:-1] in result["indicators"]


def test_temp_directory():
    event = make_event(
        r"C:\Windows\Temp\service.exe"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert r"\temp\\"[:-1] in result["indicators"]


def test_unsupported_event():
    event = make_event(
        r"C:\Users\Public\payload.exe",
        event_id=4625,
    )

    assert analyze_service_installation(event) is None


def test_missing_service_name():
    event = make_event(
        r"C:\Users\Public\payload.exe",
        service_name="",
    )

    assert analyze_service_installation(event) is None


def test_malformed_input():
    assert analyze_service_installation(None) is None
    assert analyze_service_installation("invalid") is None


def test_powershell_encoded_command():
    """Detect a service launching PowerShell with encoded input."""

    event = make_event(
        r"powershell.exe -NoProfile -EncodedCommand SQBFAFgA"
    )

    result = analyze_service_installation(event)

    assert result is not None, (
        "Encoded PowerShell service command was not detected"
    )

    assert "powershell_encoded_command" in result["indicators"]

def test_powershell_text_in_argument():
    """Do not flag PowerShell mentioned only as an argument."""

    event = make_event(
        r'C:\Windows\System32\svchost.exe -k powershell.exe -enc ABC'
    )

    assert analyze_service_installation(event) is None


def test_quoted_powershell_executable():
    """Detect a quoted absolute PowerShell executable path."""

    event = make_event(
        r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -enc ABC'
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_powershell_switch_case():
    """Detect encoded-command switches regardless of case."""

    event = make_event(
        r"powershell.exe -EnCoDeDcOmMaNd ABC"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_powershell_switch_prefix_false_positive():
    """Do not mistake an unrelated switch for encoded execution."""

    event = make_event(
        r"powershell.exe -encryptSomething ABC"
    )

    assert analyze_service_installation(event) is None
def test_unquoted_powershell_path_with_spaces():
    """Recognize an unquoted absolute path containing spaces."""

    event = make_event(
        r"C:\Program Files\PowerShell\7\pwsh.exe -enc ABC"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_cmd_wrapper_powershell():
    """Detect encoded PowerShell launched through cmd.exe."""

    event = make_event(
        r"cmd.exe /c powershell.exe -enc ABC"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_unmatched_executable_quote():
    """Malformed quoted commands must not crash the analyzer."""

    event = make_event(
        r'"C:\Windows\System32\powershell.exe -enc ABC'
    )

    result = analyze_service_installation(event)

    assert result is None


def test_powershell_argument_not_executable():
    """Avoid matching PowerShell text inside unrelated arguments."""

    event = make_event(
        r"C:\Windows\System32\svchost.exe -k powershell.exe -enc ABC"
    )

    assert analyze_service_installation(event) is None


def test_cmd_wrapper_without_encoded_switch():
    """Ordinary PowerShell execution is not sufficient."""

    event = make_event(
        r"cmd.exe /c powershell.exe -NoProfile"
    )

    assert analyze_service_installation(event) is None
def test_ambiguous_executable_path():
    """Do not assume which executable an ambiguous path launches."""

    event = make_event(
        r"C:\Tools\helper.exe backup\powershell.exe -enc ABC"
    )

    assert analyze_service_installation(event) is None


def test_quoted_cmd_wrapper():
    """Recognize a quoted PowerShell command inside cmd.exe /c."""

    event = make_event(
        r'cmd.exe /c "powershell.exe -enc ABC"'
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_shell_operator_execution():
    """Detect encoded PowerShell after a cmd.exe shell operator."""

    event = make_event(
        r"cmd.exe /c echo ready && powershell.exe -enc ABC"
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert "powershell_encoded_command" in result["indicators"]


def test_shell_operator_text_only():
    """Do not flag PowerShell appearing only inside quoted text."""

    event = make_event(
        r'cmd.exe /c echo "powershell.exe -enc ABC"'
    )

    assert analyze_service_installation(event) is None


def test_malformed_wrapper_quote():
    """Reject a wrapper with an unterminated quoted command."""

    event = make_event(
        r'cmd.exe /c "powershell.exe -enc ABC'
    )

    assert analyze_service_installation(event) is None


def test_unrelated_executable_argument():
    """Do not treat a PowerShell filename argument as execution."""

    event = make_event(
        r"C:\Windows\System32\notepad.exe powershell.exe -enc ABC"
    )

    assert analyze_service_installation(event) is None

def test_parser_rejects_unmatched_quote():
    """An unterminated quoted executable must be rejected."""

    command = r'"C:\Windows\System32\powershell.exe -enc ABC'

    assert parse_command(command) is None


def test_parser_rejects_empty_executable():
    """An empty quoted executable is invalid."""

    assert parse_command('"" -enc ABC') is None


def test_cmd_splitter_rejects_unmatched_quote():
    """Malformed cmd quoting must not produce valid segments."""

    command = 'echo "unfinished && powershell.exe -enc ABC'

    assert split_cmd_segments(command) is None


def test_suspicious_path_argument_false_positive():
    """A suspicious path mentioned as data is not execution."""

    event = make_event(
        r'C:\Windows\System32\svchost.exe -k '
        r'C:\Users\Public\payload.exe'
    )

    assert analyze_service_installation(event) is None


def test_suspicious_path_as_executable():
    """A suspicious executable path should still be detected."""

    event = make_event(
        r'C:\Users\Public\payload.exe -service'
    )

    result = analyze_service_installation(event)

    assert result is not None
    assert r"\users\public\\"[:-1] in result["indicators"]

TESTS = [
    test_legitimate_service,
    test_public_directory,
    test_temp_directory,
    test_unsupported_event,
    test_missing_service_name,
    test_malformed_input,
    test_powershell_encoded_command,
    test_powershell_text_in_argument,
    test_quoted_powershell_executable,
    test_powershell_switch_case,
    test_powershell_switch_prefix_false_positive,
    test_unquoted_powershell_path_with_spaces,
    test_cmd_wrapper_powershell,
    test_unmatched_executable_quote,
    test_powershell_argument_not_executable,
    test_cmd_wrapper_without_encoded_switch,
    test_ambiguous_executable_path,
    test_quoted_cmd_wrapper,
    test_shell_operator_execution,
    test_shell_operator_text_only,
    test_malformed_wrapper_quote,
    test_unrelated_executable_argument,
    test_parser_rejects_unmatched_quote,
    test_parser_rejects_empty_executable,
    test_cmd_splitter_rejects_unmatched_quote,
    test_suspicious_path_argument_false_positive,
    test_suspicious_path_as_executable,
]


if __name__ == "__main__":
    failures = 0

    for test in TESTS:
        try:
            test()
            print(f"PASS {test.__name__}")
        except Exception as exc:
            failures += 1
            print(f"FAIL {test.__name__}: {exc!r}")

    print(f"\n{len(TESTS) - failures}/{len(TESTS)} tests passed.")

    if failures:
        raise SystemExit(1)
