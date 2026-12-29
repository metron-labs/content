from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *

FLARE_BRAND = "Flare"
PAGE_SIZE = 50
MAX_CONTRIBUTING_PAGES = 100


def _context_values(res: Any, prefix: str) -> list[dict[str, Any]]:
    """Return the context values whose key starts with prefix."""
    values: list[Any] = []
    for entry in res if isinstance(res, list) else [res]:
        context = entry.get("EntryContext") if isinstance(entry, dict) else None
        if not isinstance(context, dict):
            continue
        for key, value in context.items():
            if key.startswith(prefix):
                values.extend(value if isinstance(value, list) else [value])
    return [value for value in values if isinstance(value, dict)]


def fetch_all_contributing_events(issue_id: str) -> list[dict[str, Any]]:
    """Retrieve every contributing event of an issue, page by page."""
    events: list[dict[str, Any]] = []
    for page in range(MAX_CONTRIBUTING_PAGES):
        res = demisto.executeCommand(
            "getContributingEvents",
            {
                "alert_ids": issue_id,
                "page": str(page),
                "page_size": str(PAGE_SIZE),
            },
        )
        if is_error(res):
            raise DemistoException(f"getContributingEvents failed: {get_error(res)}")
        page_events = [
            event
            for block in _context_values(res, "Core.ContributingEvent")
            for event in block.get("events") or []
            if isinstance(event, dict)
        ]
        events.extend(page_events)
        if len(page_events) < PAGE_SIZE:
            break
    return events


def _instance_enabled(instance: dict[str, Any]) -> bool:
    """Return whether an integration-search instance is enabled."""
    enabled = instance.get("enabled")
    if enabled is None:
        return True
    if isinstance(enabled, bool):
        return enabled
    return str(enabled).strip().lower() not in ("false", "0", "no")


def flare_instances() -> list[dict[str, Any]]:
    """Return enabled Flare integration instances from the tenant configuration."""
    response = demisto.internalHttpRequest("POST", "/settings/integration/search", body='{"size":1000}')
    instances = json.loads(response.get("body") or "{}").get("instances") or []
    return [
        instance
        for instance in instances
        if isinstance(instance, dict) and instance.get("brand") == FLARE_BRAND and _instance_enabled(instance)
    ]


def instance_writeback_enabled(instance: dict[str, Any]) -> bool:
    """True when this Flare instance has status write-back turned on."""
    return argToBoolean((instance.get("configvalues") or {}).get("enable_status_write_back") or False)


def instance_tag(instance: dict[str, Any]) -> str:
    """Return the configured instance tag, or an empty string."""
    return str((instance.get("configvalues") or {}).get("instance_tag") or "").strip()


def resolve_instance(observer: str, instances: list[dict[str, Any]]) -> dict[str, Any]:
    """Match a contributing-event instance tag to exactly one enabled Flare instance."""
    observer = observer.strip()
    if observer:
        by_tag = [instance for instance in instances if instance_tag(instance) == observer]
        if len(by_tag) == 1:
            return by_tag[0]
        if len(by_tag) > 1:
            names = ", ".join(str(instance.get("name") or "") for instance in by_tag)
            raise DemistoException(f"Instance tag {observer!r} matches more than one Flare instance: {names}.")
        by_name = [instance for instance in instances if str(instance.get("name") or "") == observer]
        if len(by_name) == 1:
            return by_name[0]
        raise DemistoException(f"No enabled Flare instance matches instance tag {observer!r}.")
    if len(instances) == 1:
        return instances[0]
    raise DemistoException(
        "The issue has no instance tag, and more than one Flare instance is configured. "
        "Set a unique Instance tag on each Flare instance."
    )


def remediate_uid(uid: str, instance_name: str) -> str:
    """Mark one Flare event remediated on one instance. Returns an empty string on success, otherwise the error text."""
    res = demisto.executeCommand("flare-update-event-status", {"event_id": uid, "using": instance_name})
    return str(get_error(res)) if is_error(res) else ""


def contributing_uids(events: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Return unique (uid, instance tag) pairs from contributing events, preserving order."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for event in events:
        uid = str(event.get("xdm.event.id") or "").strip()
        if not uid or uid in seen:
            continue
        seen.add(uid)
        pairs.append((uid, str(event.get("xdm.observer.name") or "").strip()))
    return pairs


def remediate_issue_uids(
    uid_pairs: list[tuple[str, str]], instances: list[dict[str, Any]]
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Remediate each UID on the Flare instance that collected it."""
    succeeded: list[str] = []
    failed: list[str] = []
    skipped: list[str] = []
    errors: list[str] = []
    for uid, observer in uid_pairs:
        instance = resolve_instance(observer, instances)
        instance_name = str(instance.get("name") or "").strip()
        if not instance_writeback_enabled(instance):
            skipped.append(uid)
            continue
        error_text = remediate_uid(uid, instance_name)
        if error_text:
            failed.append(uid)
            errors.append(f"uid {uid}: flare-update-event-status failed: {error_text}")
        else:
            succeeded.append(uid)
    return succeeded, failed, skipped, errors


def run_writeback(args: dict[str, Any]) -> CommandResults:
    """Field-change-triggered script: when the issue status becomes Resolved, remediate all of its Flare events."""
    new_status = str(args.get("new") or "").strip()
    if "resolved" not in new_status.lower():
        return CommandResults(readable_output=f"Issue status changed to {new_status!r}; no Flare write-back needed.")

    instances = flare_instances()
    if not any(instance_writeback_enabled(instance) for instance in instances):
        return CommandResults(readable_output="enable_status_write_back is off; skipping Flare status write-back.")

    incident = demisto.incident() or {}
    issue_id = str(incident.get("id") or (demisto.investigation() or {}).get("id") or "").strip()
    demisto.debug(f"FlareIssueClosureWriteback: issue_id={issue_id!r}, incident keys={sorted(incident)}")
    if not issue_id:
        raise DemistoException("Could not determine the issue ID from the script context.")

    uid_pairs = contributing_uids(fetch_all_contributing_events(issue_id))
    if not uid_pairs:
        raise DemistoException(f"No contributing events with xdm.event.id were found for issue {issue_id}.")

    succeeded, failed, skipped, errors = remediate_issue_uids(uid_pairs, instances)

    if skipped and not succeeded and not failed:
        return CommandResults(
            readable_output=(
                f"enable_status_write_back is off on the Flare instance for issue {issue_id}; "
                "skipping Flare status write-back."
            )
        )

    summary = f"Flare status write-back for issue {issue_id}: remediated {len(succeeded)} UID(s), failed {len(failed)}."
    if skipped:
        summary += f" Skipped {len(skipped)} UID(s) because write-back is off on their Flare instance."
    if errors:
        summary += " Errors: " + "; ".join(errors)
    return CommandResults(
        readable_output=summary,
        outputs_prefix="Flare.StatusWriteback",
        outputs={
            "IssueID": issue_id,
            "SucceededUIDs": succeeded,
            "FailedUIDs": failed,
            "Errors": errors,
        },
        entry_type=EntryType.ERROR if errors else EntryType.NOTE,
    )


def main() -> None:
    try:
        return_results(run_writeback(demisto.args()))
    except Exception as err:
        return_error(f"FlareIssueClosureWriteback failed: {err}")


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
