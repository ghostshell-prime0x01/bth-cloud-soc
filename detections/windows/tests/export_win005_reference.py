"""Print Python reference findings for the three WIN-005 KQL fixtures."""

import json

from win005_model import build_creation_finding, classify_creation_event


def executable_task(context, user_id, commands):
    return {
        "status": "parsed",
        "action_context": context,
        "principals": [{"id": context, "user_id": user_id, "group_id": None}],
        "actions": [{"type": "Exec", "command": command} for command in commands],
    }


def main():
    inventory = r"C:\Program Files\Example Vendor\Inventory.exe"
    shared_inventory = r"C:\Example Shared\Inventory.exe"
    updater = r"C:\Program Files\Example Vendor\Updater.exe"
    inventory_user = r"EXAMPLE\svc_inventory"
    updater_user = r"EXAMPLE\svc_updater"

    fixtures = (
        (
            "WIN005-001",
            r"\Example Vendor\Inventory",
            r"EXAMPLE\deployment_operator",
            executable_task("InventoryAccount", inventory_user, [inventory, shared_inventory]),
            {inventory: False, shared_inventory: True},
            {inventory_user: True},
        ),
        (
            "WIN005-002",
            r"\Example Vendor\Managed Updater",
            None,
            executable_task("UpdaterAccount", updater_user, [updater]),
            {updater: False},
            {updater_user: True},
        ),
        (
            "WIN005-003",
            r"\Example Vendor\Inventory",
            None,
            {"status": "missing", "actions": []},
            {},
            {},
        ),
    )

    findings = []
    for fixture_id, task_name, creator_account, task, path_facts, user_facts in fixtures:
        event = {
            "event_id": 4698,
            "host": "workstation-01.example.test",
            "timestamp": "2026-11-30T15:00:00Z",
            "task_name": task_name,
            "creator_sid": None,
            "creator_account": creator_account,
            "task": task,
        }
        classification = classify_creation_event(
            event,
            path_writability=path_facts,
            user_privilege=user_facts,
        )
        findings.append(
            {"fixture_id": fixture_id, **build_creation_finding(event, classification)}
        )

    print(json.dumps(findings, indent=2))


if __name__ == "__main__":
    main()
