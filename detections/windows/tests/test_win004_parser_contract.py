"""WIN-004: Windows service command parser contract tests."""

from win004_model import parse_command


def test_quoted_executable_with_spaces():
    command = (
        r'"C:\Program Files\Vendor\service.exe" -service'
    )

    result = parse_command(command)

    assert result == (
        r"C:\Program Files\Vendor\service.exe",
        "-service",
    )


def test_unquoted_executable_with_spaces():
    command = (
        r"C:\Program Files\PowerShell\7\pwsh.exe -enc ABC"
    )

    result = parse_command(command)

    assert result == (
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        "-enc ABC",
    )


def test_ambiguous_executable_prefix():
    """Do not silently resolve an ambiguous executable prefix."""

    command = (
        r"C:\Program Files\Vendor\service.exe -service"
    )

    result = parse_command(command)

    assert result is None, (
        "Ambiguous unquoted executable path was accepted"
    )


def test_unmatched_opening_quote():
    command = (
        r'"C:\Program Files\Vendor\service.exe -service'
    )

    assert parse_command(command) is None


def test_empty_quoted_executable():
    assert parse_command('"" -service') is None


def test_trailing_unmatched_quote():
    command = (
        r'C:\Windows\System32\service.exe -service "unfinished'
    )

    assert parse_command(command) is None


def test_missing_executable():
    assert parse_command("") is None
    assert parse_command("   ") is None
    assert parse_command(None) is None


def test_executable_without_extension():
    """Bare executable names remain supported."""

    result = parse_command(
        "powershell -enc ABC"
    )

    assert result == (
        "powershell",
        "-enc ABC",
    )


TESTS = [
    test_quoted_executable_with_spaces,
    test_unquoted_executable_with_spaces,
    test_ambiguous_executable_prefix,
    test_unmatched_opening_quote,
    test_empty_quoted_executable,
    test_trailing_unmatched_quote,
    test_missing_executable,
    test_executable_without_extension,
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
