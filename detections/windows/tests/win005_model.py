"""WIN-005: Offline scheduled task XML reference parser."""

from xml.etree import ElementTree

TASK_NAMESPACE_URI = "http://schemas.microsoft.com/windows/2004/02/mit/task"
TASK_NAMESPACE = {"task": TASK_NAMESPACE_URI}
TASK_TAG_PREFIX = f"{{{TASK_NAMESPACE_URI}}}"


def parse_task_content(task_content: str | None) -> dict:
    """Preserve task action order and report missing or malformed XML."""
    if task_content is None or not task_content.strip():
        return {"status": "missing", "actions": []}

    try:
        root = ElementTree.fromstring(task_content)
    except ElementTree.ParseError:
        return {"status": "malformed", "actions": []}


    if root.tag != f"{TASK_TAG_PREFIX}Task":
        return {"status": "invalid_task", "actions": []}
    action_elements = root.findall("task:Actions/*", TASK_NAMESPACE)
    if not action_elements:
        return {"status": "missing_actions", "actions": []}

    actions = []
    for action in action_elements:
        action_details = {"type": action.tag.removeprefix(TASK_TAG_PREFIX)}

        if action.tag == f"{TASK_TAG_PREFIX}Exec":
            action_details["command"] = action.findtext(
                "task:Command", namespaces=TASK_NAMESPACE
            )
            action_details["arguments"] = action.findtext(
                "task:Arguments", namespaces=TASK_NAMESPACE
            )
            action_details["working_directory"] = action.findtext(
                "task:WorkingDirectory", namespaces=TASK_NAMESPACE
            )

        actions.append(action_details)

    action_containers = root.findall("task:Actions", TASK_NAMESPACE)
    action_context = None
    if len(action_containers) == 1:
        action_context = action_containers[0].get("Context")

    principals = []
    for principal in root.findall("task:Principals/task:Principal", TASK_NAMESPACE):
        principals.append(
            {
                "id": principal.get("id"),
                "user_id": principal.findtext("task:UserId", namespaces=TASK_NAMESPACE),
                "group_id": principal.findtext("task:GroupId", namespaces=TASK_NAMESPACE),
                "run_level": principal.findtext("task:RunLevel", namespaces=TASK_NAMESPACE),
            }
        )

    triggers = []
    for trigger in root.findall("task:Triggers/*", TASK_NAMESPACE):
        triggers.append(
            {
                "type": trigger.tag.removeprefix(TASK_TAG_PREFIX),
                "enabled": trigger.findtext("task:Enabled", namespaces=TASK_NAMESPACE),
            }
        )

    return {
        "status": "parsed",
        "actions": actions,
        "action_context": action_context,
        "principals": principals,
        "triggers": triggers,
    }

def normalize_creation_event(event: dict) -> dict | None:
    """Normalize an offline creation record or skip an out-of-scope ID."""
    event_id = event.get("event_id")
    if type(event_id) is not int:
        raise ValueError("event_id must be an integer")

    if event_id != 4698:
        return None

    for field in ("host", "timestamp", "task_name"):
        value = event.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be a nonblank string")

    task_content = event.get("task_content")
    if task_content is not None and not isinstance(task_content, str):
        raise ValueError("task_content must be a string or None")

    return {
        "event_id": event_id,
        "host": event["host"],
        "timestamp": event["timestamp"],
        "creator_sid": event.get("creator_sid"),
        "creator_account": event.get("creator_account"),
        "task_name": event["task_name"],
        "task": parse_task_content(task_content),
    }

def _resolve_principal_user_id(task: dict) -> str | None:
    """Return the user ID for a unique user principal referenced by Actions."""
    context = task["action_context"]
    principals = [
        principal
        for principal in task["principals"]
        if context and principal["id"] == context
    ]
    if len(principals) != 1:
        return None

    principal = principals[0]
    if principal["group_id"] is None:
        return principal["user_id"] or None
    return None

def classify_creation_event(
    event: dict,
    *,
    path_writability: dict[str, bool],
    user_privilege: dict[str, bool],
) -> dict:
    """Evaluate explicit path and user facts for a normalized creation event."""
    task = event["task"]
    if task["status"] != "parsed":
        return {"status": "insufficient_evidence", "matches": []}

    user_id = _resolve_principal_user_id(task)
    privileged = user_privilege.get(user_id) if user_id is not None else None

    matches = []
    incomplete = False
    for index, action in enumerate(task["actions"]):
        if action["type"] != "Exec":
            incomplete = True
            continue

        writable = path_writability.get(action.get("command"))
        if writable is False or privileged is False:
            continue
        if writable is True and privileged is True:
            matches.append(
                {
                    "action_index": index,
                    "reason": "user_writable_target_with_privileged_principal",
                }
            )
        else:
            incomplete = True

    if matches:
        return {"status": "flagged", "matches": matches}
    if incomplete:
        return {"status": "insufficient_evidence", "matches": []}
    return {"status": "no_match", "matches": []}

def build_creation_finding(event: dict, classification: dict) -> dict:
    """Combine a normalized event with its classification for parity checks."""
    task = event["task"]
    matches = []
    if classification["matches"]:
        user_id = _resolve_principal_user_id(task)
        for match in classification["matches"]:
            index = match["action_index"]
            matches.append(
                {
                    "action_index": index,
                    "reason": match["reason"],
                    "command": task["actions"][index]["command"],
                    "principal_user_id": user_id,
                }
            )

    return {
        "event_id": event["event_id"],
        "host": event["host"],
        "timestamp": event["timestamp"],
        "task_name": event["task_name"],
        "creator_sid": event["creator_sid"],
        "creator_account": event["creator_account"],
        "task_status": task["status"],
        "status": classification["status"],
        "matches": matches,
    }
