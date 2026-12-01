"""WIN-005: Offline scheduled task classification tests."""


def test_flags_second_action_when_target_is_writable_and_principal_is_privileged():
    from win005_model import classify_creation_event

    protected_command = r"C:\Program Files\Example Vendor\Inventory.exe"
    writable_command = r"C:\Example Shared\Inventory.exe"
    user_id = r"EXAMPLE\svc_inventory"

    event = {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "creator_sid": None,
        "creator_account": r"EXAMPLE\deployment_operator",
        "task_name": r"\Example Vendor\Inventory",
        "task": {
            "status": "parsed",
            "actions": [
                {
                    "type": "Exec",
                    "command": protected_command,
                    "arguments": None,
                    "working_directory": None,
                },
                {
                    "type": "Exec",
                    "command": writable_command,
                    "arguments": None,
                    "working_directory": None,
                },
            ],
            "action_context": "InventoryAccount",
            "principals": [
                {
                    "id": "InventoryAccount",
                    "user_id": user_id,
                    "group_id": None,
                    "run_level": "HighestAvailable",
                },
            ],
            "triggers": [],
        },
    }

    result = classify_creation_event(
        event,
        path_writability={protected_command: False, writable_command: True},
        user_privilege={user_id: True},
    )

    assert result["status"] == "flagged", result
    assert result["matches"] == [
        {"action_index": 1, "reason": "user_writable_target_with_privileged_principal"},
    ], result

    from win005_model import build_creation_finding

    finding = build_creation_finding(event, result)

    assert finding == {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "task_name": r"\Example Vendor\Inventory",
        "creator_sid": None,
        "creator_account": r"EXAMPLE\deployment_operator",
        "task_status": "parsed",
        "status": "flagged",
        "matches": [
            {
                "action_index": 1,
                "reason": "user_writable_target_with_privileged_principal",
                "command": writable_command,
                "principal_user_id": user_id,
            },
        ],
    }, finding

def test_privileged_boot_updater_with_protected_executable_does_not_match():
    from win005_model import classify_creation_event, normalize_creation_event

    event = normalize_creation_event(
        {
            "event_id": 4698,
            "host": "workstation-01.example.test",
            "timestamp": "2026-11-30T15:00:00Z",
            "task_name": r"\Example Vendor\Managed Updater",
            "task_content": r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="UpdaterAccount">
      <UserId>EXAMPLE\svc_updater</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="UpdaterAccount">
    <Exec>
      <Command>C:\Program Files\Example Vendor\Updater.exe</Command>
    </Exec>
  </Actions>
</Task>
""",
        }
    )

    assert event is not None
    assert event["task"]["status"] == "parsed", event["task"]
    assert event["task"]["triggers"] == [
        {"type": "BootTrigger", "enabled": "true"},
    ], event["task"]

    result = classify_creation_event(
        event,
        path_writability={r"C:\Program Files\Example Vendor\Updater.exe": False},
        user_privilege={r"EXAMPLE\svc_updater": True},
    )

    assert result == {"status": "no_match", "matches": []}, result

def test_writable_target_with_unresolved_principal_has_insufficient_evidence():
    from win005_model import classify_creation_event, normalize_creation_event

    event = normalize_creation_event(
        {
            "event_id": 4698,
            "host": "workstation-01.example.test",
            "timestamp": "2026-11-30T15:00:00Z",
            "task_name": r"\Example Vendor\Inventory",
            "task_content": r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="InventoryAccount">
      <UserId>EXAMPLE\svc_inventory</UserId>
    </Principal>
  </Principals>
  <Actions Context="UnknownAccount">
    <Exec>
      <Command>C:\Example Shared\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
""",
        }
    )

    assert event is not None
    assert event["task"]["action_context"] == "UnknownAccount", event["task"]

    result = classify_creation_event(
        event,
        path_writability={r"C:\Example Shared\Inventory.exe": True},
        user_privilege={r"EXAMPLE\svc_inventory": True},
    )

    assert result == {"status": "insufficient_evidence", "matches": []}, result

def test_missing_or_malformed_task_xml_has_insufficient_evidence():
    from win005_model import classify_creation_event, normalize_creation_event
    from win005_model import build_creation_finding

    metadata = {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "task_name": r"\Example Vendor\Inventory",
    }
    cases = (
        ("missing", {}),
        ("malformed", {"task_content": "<Task><Actions></Task>"}),
    )

    for parser_status, fields in cases:
        event = normalize_creation_event({**metadata, **fields})
        assert event is not None, parser_status

        result = classify_creation_event(
            event,
            path_writability={},
            user_privilege={},
        )

        assert result == {
            "status": "insufficient_evidence",
            "matches": [],
        }, (parser_status, result)
        assert event["task"]["status"] == parser_status, event["task"]
        finding = build_creation_finding(event, result)

        assert finding == {
            **metadata,
            "creator_sid": None,
            "creator_account": None,
            "task_status": parser_status,
            "status": "insufficient_evidence",
            "matches": [],
        }, (parser_status, finding)

def test_unknown_and_false_facts_produce_distinct_outcomes():
    from win005_model import classify_creation_event

    command = r"C:\Example Shared\Inventory.exe"
    user_id = r"EXAMPLE\svc_inventory"
    event = {
        "task": {
            "status": "parsed",
            "actions": [{"type": "Exec", "command": command}],
            "action_context": "InventoryAccount",
            "principals": [
                {"id": "InventoryAccount", "user_id": user_id, "group_id": None},
            ],
        },
    }

    cases = (
        ("unknown path, privileged user", {}, {user_id: True}, "insufficient_evidence"),
        ("writable path, unknown privilege", {command: True}, {}, "insufficient_evidence"),
        ("unknown path, nonprivileged user", {}, {user_id: False}, "no_match"),
        ("protected path, unknown privilege", {command: False}, {}, "no_match"),
    )

    for label, path_facts, user_facts, expected_status in cases:
        result = classify_creation_event(
            event,
            path_writability=path_facts,
            user_privilege=user_facts,
        )
        assert result == {"status": expected_status, "matches": []}, (label, result)

def test_duplicate_principal_ids_leave_writable_action_unresolved():
    from win005_model import classify_creation_event

    command = r"C:\Example Shared\Inventory.exe"
    privileged_user = r"EXAMPLE\svc_inventory"
    standard_user = r"EXAMPLE\inventory_reader"
    principals = [
        {"id": "InventoryAccount", "user_id": privileged_user, "group_id": None},
        {"id": "InventoryAccount", "user_id": standard_user, "group_id": None},
    ]

    for candidates in (principals, principals[::-1]):
        event = {
            "task": {
                "status": "parsed",
                "actions": [{"type": "Exec", "command": command}],
                "action_context": "InventoryAccount",
                "principals": candidates,
            },
        }
        result = classify_creation_event(
            event,
            path_writability={command: True},
            user_privilege={privileged_user: True, standard_user: False},
        )
        assert result == {
            "status": "insufficient_evidence",
            "matches": [],
        }, (candidates, result)

def test_multiple_action_contexts_leave_writable_action_unresolved():
    from win005_model import classify_creation_event, normalize_creation_event

    event = normalize_creation_event(
        {
            "event_id": 4698,
            "host": "workstation-01.example.test",
            "timestamp": "2026-11-30T15:00:00Z",
            "task_name": r"\Example Vendor\Inventory",
            "task_content": r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Updater">
      <UserId>EXAMPLE\svc_updater</UserId>
    </Principal>
    <Principal id="Reader">
      <UserId>EXAMPLE\inventory_reader</UserId>
    </Principal>
  </Principals>
  <Actions Context="Updater">
    <Exec><Command>C:\Program Files\Example Vendor\Updater.exe</Command></Exec>
  </Actions>
  <Actions Context="Reader">
    <Exec><Command>C:\Example Shared\Inventory.exe</Command></Exec>
  </Actions>
</Task>
""",
        }
    )

    assert event is not None
    task = event["task"]
    protected_command = r"C:\Program Files\Example Vendor\Updater.exe"
    writable_command = r"C:\Example Shared\Inventory.exe"

    assert [action["command"] for action in task["actions"]] == [
        protected_command,
        writable_command,
    ], task
    assert task["action_context"] is None, task

    result = classify_creation_event(
        event,
        path_writability={protected_command: False, writable_command: True},
        user_privilege={
            r"EXAMPLE\svc_updater": True,
            r"EXAMPLE\inventory_reader": False,
        },
    )
    assert result == {"status": "insufficient_evidence", "matches": []}, result

def test_unsupported_action_does_not_hide_confirmed_exec_match():
    from win005_model import classify_creation_event

    command = r"C:\Example Shared\Inventory.exe"
    user_id = r"EXAMPLE\svc_inventory"
    task = {
        "status": "parsed",
        "action_context": "InventoryAccount",
        "principals": [
            {"id": "InventoryAccount", "user_id": user_id, "group_id": None},
        ],
    }
    unsupported = {"type": "ComHandler"}
    executable = {"type": "Exec", "command": command}

    cases = (
        (
            "unsupported action only",
            [unsupported],
            {"status": "insufficient_evidence", "matches": []},
        ),
        (
            "confirmed match after unsupported action",
            [unsupported, executable],
            {
                "status": "flagged",
                "matches": [
                    {
                        "action_index": 1,
                        "reason": "user_writable_target_with_privileged_principal",
                    },
                ],
            },
        ),
    )

    for label, actions, expected in cases:
        result = classify_creation_event(
            {"task": {**task, "actions": actions}},
            path_writability={command: True},
            user_privilege={user_id: True},
        )
        assert result == expected, (label, result)

if __name__ == "__main__":
    test_flags_second_action_when_target_is_writable_and_principal_is_privileged()
    print("PASS test_flags_second_action_when_target_is_writable_and_principal_is_privileged")
    test_privileged_boot_updater_with_protected_executable_does_not_match()
    print("PASS test_privileged_boot_updater_with_protected_executable_does_not_match")
    test_writable_target_with_unresolved_principal_has_insufficient_evidence()
    print("PASS test_writable_target_with_unresolved_principal_has_insufficient_evidence")
    test_missing_or_malformed_task_xml_has_insufficient_evidence()
    print("PASS test_missing_or_malformed_task_xml_has_insufficient_evidence")
    test_unknown_and_false_facts_produce_distinct_outcomes()
    print("PASS test_unknown_and_false_facts_produce_distinct_outcomes")
    test_duplicate_principal_ids_leave_writable_action_unresolved()
    print("PASS test_duplicate_principal_ids_leave_writable_action_unresolved")
    test_multiple_action_contexts_leave_writable_action_unresolved()
    print("PASS test_multiple_action_contexts_leave_writable_action_unresolved")
    test_unsupported_action_does_not_hide_confirmed_exec_match()
    print("PASS test_unsupported_action_does_not_hide_confirmed_exec_match")
