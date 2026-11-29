"""WIN-004: Explicit service classification contract tests."""

from win004_model import classify_service_installation


def make_event(image_path, **overrides):
    event = {
        "event_id": 7045,
        "service_name": "BTH-Test-Service",
        "image_path": image_path,
        "service_account": "LocalSystem",
    }

    event.update(overrides)
    return event


def test_suspicious_service():
    event = make_event(
        r"C:\Users\Public\payload.exe -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "suspicious"
    assert r"\users\public\\"[:-1] in result["indicators"]


def test_no_indicators():
    event = make_event(
        r"C:\Windows\System32\svchost.exe -k netsvcs"
    )

    result = classify_service_installation(event)

    assert result["status"] == "no_indicators"
    assert result["indicators"] == []


def test_ambiguous_unquoted_path():
    event = make_event(
        r"C:\Program Files\Vendor\service.exe -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"


def test_malformed_quote():
    event = make_event(
        r'"C:\Program Files\Vendor\service.exe -service'
    )

    result = classify_service_installation(event)

    assert result["status"] == "invalid"
    assert result["reason"] == "malformed_command"


def test_missing_service_name():
    event = make_event(
        r"C:\Windows\System32\svchost.exe",
        service_name="",
    )

    result = classify_service_installation(event)

    assert result["status"] == "invalid"
    assert result["reason"] == "invalid_service_name"


def test_unsupported_event():
    event = make_event(
        r"C:\Windows\System32\svchost.exe",
        event_id=4625,
    )

    result = classify_service_installation(event)

    assert result["status"] == "invalid"
    assert result["reason"] == "unsupported_event"


def test_unquoted_powershell_compatibility():
    """Preserve the existing parser compatibility policy."""

    event = make_event(
        r"C:\Program Files\PowerShell\7\pwsh.exe -enc ABC"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"
    assert "powershell_encoded_command" in result["indicators"]

def test_ambiguous_program_files_x86():
    """Unsupported unquoted x86 path must be reported as ambiguous."""

    event = make_event(
        r"C:\Program Files (x86)\Vendor\service.exe -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"


def test_ambiguous_case_insensitive_path():
    """Ambiguity handling must not depend on path capitalization."""

    event = make_event(
        r"c:\PROGRAM FILES\Vendor\service.exe -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"


def test_malformed_trailing_quote():
    """An unmatched quote in arguments must not be treated as benign."""

    event = make_event(
        r'C:\Windows\System32\service.exe -service "unfinished'
    )

    result = classify_service_installation(event)

    assert result["status"] == "invalid"
    assert result["reason"] == "malformed_command"


def test_unsupported_unquoted_path_with_spaces():
    """Unquoted paths outside Program Files can also be ambiguous."""

    event = make_event(
        r"C:\Custom Tools\Vendor\service.exe -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"


def test_unquoted_powershell_path_reports_uncertainty():
    """Compatibility parsing must not imply certain executable resolution."""

    event = make_event(
        r"C:\Program Files\PowerShell\7\pwsh.exe -enc ABC"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous"
    assert result["reason"] == "unquoted_executable_path"
    assert "powershell_encoded_command" in result["indicators"]

def test_unquoted_non_exe_path_with_spaces():
    event = make_event(
        r"C:\Custom Tools\Vendor\service.com -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous", result
    assert result["reason"] == "unquoted_executable_path"

def test_unquoted_scr_path_with_spaces():
    event = make_event(
        r"C:\Custom Tools\Vendor\service.scr -service"
    )

    result = classify_service_installation(event)

    assert result["status"] == "ambiguous", result
    assert result["reason"] == "unquoted_executable_path"

TESTS = [
    test_suspicious_service,
    test_no_indicators,
    test_ambiguous_unquoted_path,
    test_malformed_quote,
    test_missing_service_name,
    test_unsupported_event,
    test_unquoted_powershell_compatibility,
    test_ambiguous_program_files_x86,
    test_ambiguous_case_insensitive_path,
    test_malformed_trailing_quote,
    test_unsupported_unquoted_path_with_spaces,
    test_unquoted_powershell_path_reports_uncertainty,
    test_unquoted_non_exe_path_with_spaces,
    test_unquoted_scr_path_with_spaces,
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

    print(
        f"\n{len(TESTS) - failures}/{len(TESTS)} "
        "tests passed."
    )

    if failures:
        raise SystemExit(1)
