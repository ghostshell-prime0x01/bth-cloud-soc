"""WIN-005: Offline scheduled task creation event contract tests."""


def test_creation_event_preserves_creator_and_configured_principal():
    from win005_model import normalize_creation_event

    event = {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "creator_sid": "S-1-5-21-1000-2000-3000-1101",
        "creator_account": r"EXAMPLE\deployment_operator",
        "task_name": r"\Example Vendor\Inventory",
        "task_content": r"""
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="InventoryAccount">
      <UserId>EXAMPLE\svc_inventory</UserId>
    </Principal>
  </Principals>
  <Actions Context="InventoryAccount">
    <Exec>
      <Command>C:\Program Files\Example Vendor\Inventory.exe</Command>
    </Exec>
  </Actions>
</Task>
""",
    }

    result = normalize_creation_event(event)

    for field in (
        "event_id", "host", "timestamp", "creator_sid", "creator_account", "task_name"
    ):
        assert result[field] == event[field], (field, result)

    task = result["task"]
    assert task["status"] == "parsed", task
    assert task["action_context"] == "InventoryAccount", task
    assert task["principals"][0]["user_id"] == r"EXAMPLE\svc_inventory", task
    assert task["actions"][0]["command"] == (
        r"C:\Program Files\Example Vendor\Inventory.exe"
    ), task

def test_out_of_scope_event_id_is_skipped():
    from win005_model import normalize_creation_event

    result = normalize_creation_event({"event_id": 4702})

    assert result is None, result

def test_missing_or_non_integer_event_id_raises_value_error():
    from win005_model import normalize_creation_event

    metadata = {
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "task_name": r"\Example Vendor\Inventory",
    }
    fixtures = (
        ("string ID", {"event_id": "4698"}),
        ("float ID", {"event_id": 4698.0}),
        ("boolean ID", {"event_id": True}),
        ("null ID", {"event_id": None}),
        ("missing ID", {}),
    )

    for case, fields in fixtures:
        try:
            normalize_creation_event({**metadata, **fields})
        except ValueError:
            continue

        raise AssertionError(f"{case}: expected ValueError")

def test_required_creation_metadata_rejects_unusable_values():
    from win005_model import normalize_creation_event

    valid_event = {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "task_name": r"\Example Vendor\Inventory",
    }

    for field in ("host", "timestamp", "task_name"):
        missing_field = valid_event.copy()
        del missing_field[field]

        fixtures = (
            ("missing", missing_field),
            ("null", {**valid_event, field: None}),
            ("blank", {**valid_event, field: " \t"}),
            ("wrong type", {**valid_event, field: 123}),
        )

        for case, event in fixtures:
            try:
                normalize_creation_event(event)
            except ValueError as exc:
                assert field in str(exc), (field, case, str(exc))
            else:
                raise AssertionError(f"{field} ({case}): expected ValueError")

def test_task_content_accepts_absence_and_rejects_non_text():
    from win005_model import normalize_creation_event

    event = {
        "event_id": 4698,
        "host": "workstation-01.example.test",
        "timestamp": "2026-11-30T15:00:00Z",
        "task_name": r"\Example Vendor\Inventory",
    }

    for fields in ({}, {"task_content": None}):
        result = normalize_creation_event({**event, **fields})
        assert result["task"]["status"] == "missing", result

    for value in (123, {}, b""):
        try:
            normalize_creation_event({**event, "task_content": value})
        except ValueError as exc:
            assert "task_content" in str(exc), str(exc)
        else:
            raise AssertionError(f"Expected ValueError for task_content={value!r}")


if __name__ == "__main__":
    test_creation_event_preserves_creator_and_configured_principal()
    print("PASS test_creation_event_preserves_creator_and_configured_principal")
    test_out_of_scope_event_id_is_skipped()
    print("PASS test_out_of_scope_event_id_is_skipped")
    test_missing_or_non_integer_event_id_raises_value_error()
    print("PASS test_missing_or_non_integer_event_id_raises_value_error")
    test_required_creation_metadata_rejects_unusable_values()
    print("PASS test_required_creation_metadata_rejects_unusable_values")
    test_task_content_accepts_absence_and_rejects_non_text()
    print("PASS test_task_content_accepts_absence_and_rejects_non_text")
