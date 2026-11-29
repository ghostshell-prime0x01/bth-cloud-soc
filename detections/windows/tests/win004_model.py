"""WIN-004: Suspicious Windows Service Installation.

Offline reference model.
Not validated against live Azure telemetry.
"""

import ntpath
import re


SUSPICIOUS_PATHS = (
    "\\users\\public\\",
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
)

POWERSHELL_EXECUTABLES = {
    "powershell.exe",
    "pwsh.exe",
}

ENCODED_SWITCHES = {
    "-encodedcommand",
    "-enc",
    "-e",
}


def parse_command(command):
    """Parse a supported service command into executable and arguments.

    Returns None for malformed or unsupported ambiguous input.
    Does not reproduce Windows executable-resolution behavior.
    """

    if not isinstance(command, str) or not command.strip():
        return None

    command = command.strip()

    # Reject unbalanced double quotes.
    # This is a conservative check, not full Windows quote parsing.
    if command.count('"') % 2 != 0:
        return None

    if command.startswith('"'):
        closing_quote = command.find('"', 1)

        if closing_quote == -1:
            return None

        executable = command[1:closing_quote]
        arguments = command[closing_quote + 1:].strip()

    else:
        match = re.match(
            r"^(.+?\.exe)(?=\s|$)(?:\s+(.*))?$",
            command,
            flags=re.IGNORECASE,
        )

        if match:
            executable = match.group(1)
            arguments = match.group(2) or ""
        else:
            parts = command.split(maxsplit=1)
            executable = parts[0]
            arguments = parts[1] if len(parts) > 1 else ""

        # Compatibility policy:
        # Reject unquoted paths with spaces under Program Files,
        # except the specific PowerShell path tested previously.
        lower_executable = executable.lower()

        program_files_prefixes = (
            "c:\\program files\\",
            "c:\\program files (x86)\\",
        )

        if lower_executable.startswith(program_files_prefixes):
            supported_powershell_path = re.fullmatch(
                r"c:\\program files\\powershell\\"
                r"\d+\\pwsh\.exe",
                lower_executable,
            )

            if supported_powershell_path is None:
                return None

    if not executable.strip():
        return None

    return executable.strip(), arguments


def split_cmd_segments(command):
    """Split supported cmd commands on unquoted && operators."""

    segments = []
    current = []
    in_quotes = False
    index = 0

    while index < len(command):
        char = command[index]

        if char == '"':
            in_quotes = not in_quotes
            current.append(char)
            index += 1
            continue

        if (
            not in_quotes
            and command[index:index + 2] == "&&"
        ):
            segments.append("".join(current).strip())
            current = []
            index += 2
            continue

        current.append(char)
        index += 1

    if in_quotes:
        return None

    segments.append("".join(current).strip())

    return segments


def is_direct_encoded_powershell(command):
    """Identify direct PowerShell execution with an encoded switch."""

    parsed = parse_command(command)

    if parsed is None:
        return False

    executable, arguments = parsed
    executable_name = ntpath.basename(executable).lower()

    if executable_name not in POWERSHELL_EXECUTABLES:
        return False

    argument_tokens = arguments.lower().split()

    return any(
        token in ENCODED_SWITCHES
        for token in argument_tokens
    )


def is_encoded_powershell(command):
    """Check direct PowerShell or supported cmd.exe /c execution."""

    parsed = parse_command(command)

    if parsed is None:
        return False

    executable, arguments = parsed
    executable_name = ntpath.basename(executable).lower()

    if executable_name in POWERSHELL_EXECUTABLES:
        return is_direct_encoded_powershell(command)

    if executable_name != "cmd.exe":
        return False

    wrapper = re.match(
        r"^/c\s+(.+)$",
        arguments,
        flags=re.IGNORECASE,
    )

    if wrapper is None:
        return False

    inner_command = wrapper.group(1).strip()

    # Handle a quoted command surrounding the full payload.
    if (
        inner_command.startswith('"')
        and inner_command.endswith('"')
        and inner_command.count('"') == 2
    ):
        inner_command = inner_command[1:-1]

    segments = split_cmd_segments(inner_command)

    if segments is None:
        return False

    return any(
        is_direct_encoded_powershell(segment)
        for segment in segments
    )


def analyze_service_installation(event):
    """Analyze one synthetic Windows service installation event."""

    if not isinstance(event, dict):
        return None

    if type(event.get("event_id")) is not int:
        return None

    if event["event_id"] != 7045:
        return None

    service_name = event.get("service_name")
    image_path = event.get("image_path")

    if not isinstance(service_name, str) or not service_name.strip():
        return None

    if not isinstance(image_path, str) or not image_path.strip():
        return None

    # Parse the service command into executable and arguments.
    parsed = parse_command(image_path)

    if parsed is None:
        return None

    executable, arguments = parsed

    # Evaluate path indicators against the executable only.
    normalized_executable = executable.strip().lower()

    indicators = [
        path
        for path in SUSPICIOUS_PATHS
        if path in normalized_executable
    ]

    if is_encoded_powershell(image_path):
        indicators.append("powershell_encoded_command")

    if not indicators:
        return None

    return {
        "service_name": service_name,
        "image_path": image_path,
        "indicators": indicators,
    }

def classify_service_installation(event):
    """Classify a service installation with an explicit outcome.

    This is an offline reference model, not a live Windows
    executable-resolution engine.
    """

    def result(status, reason, indicators=None):
        return {
            "status": status,
            "reason": reason,
            "indicators": (
                list(indicators)
                if indicators is not None
                else []
            ),
        }

    # Validate the event structure.
    if not isinstance(event, dict):
        return result("invalid", "invalid_event_structure")

    if type(event.get("event_id")) is not int:
        return result("invalid", "unsupported_event")

    if event["event_id"] != 7045:
        return result("invalid", "unsupported_event")

    service_name = event.get("service_name")

    if (
        not isinstance(service_name, str)
        or not service_name.strip()
    ):
        return result("invalid", "invalid_service_name")

    image_path = event.get("image_path")

    if (
        not isinstance(image_path, str)
        or not image_path.strip()
    ):
        return result("invalid", "invalid_image_path")

    command = image_path.strip()

    # Reject malformed quoting before evaluating path ambiguity.
    if command.count('"') % 2 != 0:
        return result("invalid", "malformed_command")

    # Identify an executable candidate ending in .exe.
    executable_match = re.match(
        r"^(.+?\.(?:exe|com|scr))(?=\s|$)",
        command,
        flags=re.IGNORECASE,
    )

    unquoted_path_with_spaces = (
        not command.startswith('"')
        and executable_match is not None
        and " " in executable_match.group(1)
    )

    if unquoted_path_with_spaces:
        # Retain available indicators without asserting
        # that Windows will resolve this exact executable.
        indicators = []

        if is_encoded_powershell(command):
            indicators.append("powershell_encoded_command")

        return result(
            "ambiguous",
            "unquoted_executable_path",
            indicators,
        )

    parsed = parse_command(command)

    if parsed is None:
        return result("invalid", "malformed_command")

    finding = analyze_service_installation(event)

    if finding is not None:
        return result(
            "suspicious",
            "detection_indicators",
            finding["indicators"],
        )

    return result("no_indicators", "no_matching_indicators")
