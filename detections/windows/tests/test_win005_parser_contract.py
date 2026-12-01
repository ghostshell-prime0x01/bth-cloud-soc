"""WIN-005: Scheduled task XML parser contract tests."""


def test_namespaced_exec_action_preserves_command_fields():
    from win005_model import parse_task_content

    task_content = r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions>
    <Exec>
      <Command>C:\Program Files\Example Vendor\Updater.exe</Command>
      <Arguments>--label "Research &amp; Development"</Arguments>
      <WorkingDirectory>C:\Program Files\Example Vendor</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""

    result = parse_task_content(task_content)

    assert result["status"] == "parsed", result
    assert result["actions"] == [
        {
            "type": "Exec",
            "command": r"C:\Program Files\Example Vendor\Updater.exe",
            "arguments": '--label "Research & Development"',
            "working_directory": r"C:\Program Files\Example Vendor",
        },
    ], result["actions"]

def test_mixed_actions_preserve_type_and_order():
    from win005_model import parse_task_content

    task_content = r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions>
    <ComHandler>
      <ClassId>{11111111-1111-1111-1111-111111111111}</ClassId>
    </ComHandler>
    <Exec>
      <Command>C:\Program Files\Example Vendor\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
"""

    result = parse_task_content(task_content)

    assert result["status"] == "parsed", result
    assert result["actions"] == [
        {"type": "ComHandler"},
        {
            "type": "Exec",
            "command": r"C:\Program Files\Example Vendor\Inventory.exe",
            "arguments": None,
            "working_directory": None,
        },
    ], result["actions"]

def test_missing_task_content_returns_missing_status():
    from win005_model import parse_task_content

    for task_content in (None, "", " \t\n"):
        result = parse_task_content(task_content)
        assert result["status"] == "missing", (task_content, result)
        assert result["actions"] == [], result


def test_malformed_task_xml_returns_malformed_status():
    from win005_model import parse_task_content

    result = parse_task_content("<Task><Actions></Task>")

    assert result["status"] == "malformed", result
    assert result["actions"] == [], result

def test_wrong_root_or_namespace_returns_invalid_task_status():
    from win005_model import parse_task_content

    fixtures = (
        (
            "wrong root",
            '<Report xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" />',
        ),
        (
            "wrong namespace",
            '<Task xmlns="urn:example:unrelated" />',
        ),
    )

    for case, task_content in fixtures:
        result = parse_task_content(task_content)
        assert result["status"] == "invalid_task", (case, result)
        assert result["actions"] == [], (case, result)

def test_task_without_actions_returns_missing_actions_status():
    from win005_model import parse_task_content

    fixtures = (
        ("absent Actions", ""),
        ("empty Actions", "<Actions />"),
    )

    for case, actions_xml in fixtures:
        task_content = (
            '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            f"{actions_xml}</Task>"
        )
        result = parse_task_content(task_content)

        assert result["status"] == "missing_actions", (case, result)
        assert result["actions"] == [], (case, result)

def test_preserves_action_context_and_configured_principal():
    from win005_model import parse_task_content

    task_content = r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="InventoryAccount">
      <UserId>EXAMPLE\svc_inventory</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="InventoryAccount">
    <Exec>
      <Command>C:\Program Files\Example Vendor\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
"""

    result = parse_task_content(task_content)

    assert result["status"] == "parsed", result
    assert result.get("action_context") == "InventoryAccount", result
    assert result.get("principals") == [
        {
            "id": "InventoryAccount",
            "user_id": r"EXAMPLE\svc_inventory",
            "group_id": None,
            "run_level": "HighestAvailable",
        },
    ], result

def test_preserves_configured_group_principal():
    from win005_model import parse_task_content

    task_content = r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="InventoryOperators">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="InventoryOperators">
    <Exec>
      <Command>C:\Program Files\Example Vendor\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
"""

    result = parse_task_content(task_content)

    assert result["status"] == "parsed", result
    assert result["action_context"] == "InventoryOperators", result
    assert result["principals"] == [
        {
            "id": "InventoryOperators",
            "user_id": None,
            "group_id": "S-1-5-32-545",
            "run_level": "LeastPrivilege",
        },
    ], result["principals"]

def test_preserves_trigger_order_and_declared_enabled_value():
    from win005_model import parse_task_content

    task_content = r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger>
      <Enabled>false</Enabled>
    </BootTrigger>
    <LogonTrigger />
  </Triggers>
  <Actions>
    <Exec>
      <Command>C:\Program Files\Example Vendor\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
"""

    result = parse_task_content(task_content)

    assert result["status"] == "parsed", result
    assert result.get("triggers") == [
        {"type": "BootTrigger", "enabled": "false"},
        {"type": "LogonTrigger", "enabled": None},
    ], result

if __name__ == "__main__":
    test_namespaced_exec_action_preserves_command_fields()
    print("PASS test_namespaced_exec_action_preserves_command_fields")
    test_mixed_actions_preserve_type_and_order()
    print("PASS test_mixed_actions_preserve_type_and_order")
    test_missing_task_content_returns_missing_status()
    print("PASS test_missing_task_content_returns_missing_status")
    test_malformed_task_xml_returns_malformed_status()
    test_preserves_trigger_order_and_declared_enabled_value()
    print("PASS test_preserves_trigger_order_and_declared_enabled_value")
    print("PASS test_malformed_task_xml_returns_malformed_status")
    test_wrong_root_or_namespace_returns_invalid_task_status()
    print("PASS test_wrong_root_or_namespace_returns_invalid_task_status")
    test_task_without_actions_returns_missing_actions_status()
    print("PASS test_task_without_actions_returns_missing_actions_status")
    test_preserves_action_context_and_configured_principal()
    print("PASS test_preserves_action_context_and_configured_principal")
    test_preserves_configured_group_principal()
    print("PASS test_preserves_configured_group_principal")
