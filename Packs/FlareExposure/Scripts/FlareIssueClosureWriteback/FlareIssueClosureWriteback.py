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
            # if isinstance(event, dict)
        ]
        events.extend(page_events)
        if len(page_events) < PAGE_SIZE:
            break
    return events


def writeback_enabled() -> bool:
    """True when enable_status_write_back is on in the Flare integration configuration."""
    response = demisto.internalHttpRequest("POST", "/settings/integration/search", body='{"size":1000}')
    instances = json.loads(response.get("body") or "{}").get("instances") or []
    return any(
        argToBoolean((instance.get("configvalues") or {}).get("enable_status_write_back") or False)
        for instance in instances
        if instance.get("brand") == FLARE_BRAND
    )


def remediate_uid(uid: str) -> str:
    """Mark one Flare event remediated. Returns an empty string on success, otherwise the error text."""
    res = demisto.executeCommand("flare-update-event-status", {"event_id": uid})
    return str(get_error(res)) if is_error(res) else ""


def run_writeback(args: dict[str, Any]) -> CommandResults:
    """Field-change-triggered script: when the issue status becomes Resolved, remediate all of its Flare events."""
    new_status = str(args.get("new") or "").strip()
    if "resolved" not in new_status.lower():
        return CommandResults(readable_output=f"Issue status changed to {new_status!r}; no Flare write-back needed.")
    if not writeback_enabled():
        return CommandResults(readable_output="enable_status_write_back is off; skipping Flare status write-back.")

    incident = demisto.incident() or {}
    issue_id = str(incident.get("id") or (demisto.investigation() or {}).get("id") or "").strip()
    demisto.debug(f"FlareIssueClosureWriteback: issue_id={issue_id!r}, incident keys={sorted(incident)}")
    if not issue_id:
        raise DemistoException("Could not determine the issue ID from the script context.")

    uids = list(
        dict.fromkeys(
            uid for event in fetch_all_contributing_events(issue_id) if (uid := str(event.get("xdm.event.id") or "").strip())
        )
    )

    if not uids:
        raise DemistoException(f"No contributing events with xdm.event.id were found for issue {issue_id}.")

    succeeded: list[str] = []
    failed: list[str] = []
    errors: list[str] = []
    for uid in uids:
        error_text = remediate_uid(uid)
        if error_text:
            failed.append(uid)
            errors.append(f"uid {uid}: flare-update-event-status failed: {error_text}")
        else:
            succeeded.append(uid)

    summary = f"Flare status write-back for issue {issue_id}: remediated {len(succeeded)} UID(s), failed {len(failed)}."
    if errors:
        summary += " Errors: " + "; ".join(errors)
    return CommandResults(
        readable_output=summary,
        outputs_prefix="Flare.StatusWriteback",
        outputs={"IssueID": issue_id, "SucceededUIDs": succeeded, "FailedUIDs": failed, "Errors": errors},
        entry_type=EntryType.ERROR if errors else EntryType.NOTE,
    )


def main() -> None:
    try:
        return_results(run_writeback(demisto.args()))
    except Exception as err:
        return_error(f"FlareIssueClosureWriteback failed: {err}")


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
