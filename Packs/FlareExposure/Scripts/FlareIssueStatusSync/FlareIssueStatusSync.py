import time
from datetime import datetime, timedelta, timezone
from typing import Any

import demistomock as demisto  # noqa: F401
from CommonServerPython import *

FLARE_BRAND = "Flare"
TERMINAL_STATUSES = ("remediated", "ignored")
# A refresh is skipped while the last successful one is younger than this. The grace keeps a Job that fires a few minutes
# early from skipping a whole day.
REFRESH_INTERVAL = timedelta(hours=24) - timedelta(minutes=30)
# The script timeout is 1 hour. No new instance is started after this, so the run ends cleanly and the next run continues.
RUN_BUDGET_SECONDS = 50 * 60
LIST_SIZE_LIMIT = 209715  # characters allowed in one XSIAM list
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Phase 2: no new issue is started after this many seconds since the run began (script timeout is 1 hour).
ISSUE_BUDGET_SECONDS = 55 * 60
PAGE_SIZE = 50
MAX_PAGES = 100
RESOLVE_STATUS = "Resolved - other"  # RESOLVED_OTHER
OPEN_STATUSES = "New,In Progress"
# Names given to DAP issues by the Flare - Event and Flare - Alert correlation rules.
DAP_ISSUE_NAMES = "Flare - Event -,Flare - Alert -"


def uid_list_name(instance: str, status: str) -> str:
    return f"Flare_{instance}_{status}_event_uids"


def state_list_name(instance: str) -> str:
    return f"Flare_{instance}_sync_state"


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


def execute(command: str, args: dict[str, Any]) -> Any:
    """Run a command and raise when it fails."""
    res = demisto.executeCommand(command, args)
    if is_error(res):
        raise DemistoException(f"{command} failed: {get_error(res)}")
    return res


# --- persistent lists -------------------------------------------------------------------------


def read_list(name: str) -> str | None:
    """Return the list content, or None when the list does not exist yet."""
    res = demisto.executeCommand("getList", {"listName": name})
    # A missing list comes back either as an error entry or as an "Item not found" text, depending on the platform version.
    if is_error(res):
        if "item not found" in str(get_error(res)).lower():
            return None
        raise DemistoException(f"getList {name} failed: {get_error(res)}")
    contents = res[0].get("Contents")
    if isinstance(contents, str) and contents.strip().lower().startswith("item not found"):
        return None
    return contents if isinstance(contents, str) else json.dumps(contents)


def write_list(name: str, data: str, exists: bool) -> None:
    if len(data) > LIST_SIZE_LIMIT:
        raise DemistoException(f"List {name} would be {len(data)} characters, over the {LIST_SIZE_LIMIT} character limit.")
    execute("setList" if exists else "createList", {"listName": name, "listData": data})


def load_uids(name: str) -> tuple[list[str], bool]:
    """Return the UIDs stored in a list and whether the list already exists."""
    raw = read_list(name)
    if raw is None:
        return [], False
    try:
        stored = json.loads(raw) if raw.strip() else []
    except ValueError as err:
        raise DemistoException(f"List {name} does not contain a JSON array.") from err
    return [str(uid) for uid in stored if str(uid).strip()], True


def load_state(instance: str) -> tuple[dict[str, str], bool]:
    """Return the instance state and whether its list exists.

    The state holds start_date (the original backfill start, never changed) and last_refresh (the start time of the
    last refresh that completed).
    """
    raw = read_list(state_list_name(instance))
    if raw is None:
        return {}, False
    if not raw.strip():
        return {}, True
    try:
        state = json.loads(raw)
    except ValueError as err:
        raise DemistoException(f"List {state_list_name(instance)} does not contain a JSON object.") from err
    if not isinstance(state, dict):
        raise DemistoException(f"List {state_list_name(instance)} does not contain a JSON object.")
    return {key: str(value) for key, value in state.items() if value}, True


def save_state(instance: str, state: dict[str, str], exists: bool) -> None:
    write_list(state_list_name(instance), json.dumps(state), exists)


def parse_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, DATE_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# --- Flare terminal-event lookup --------------------------------------------------------------


def enabled_flare_instances() -> list[str]:
    """Return the names of the enabled (active) Flare integration instances. Disabled instances are left out."""
    modules = demisto.getModules() or {}
    return [
        str(name)
        for name, module in modules.items()
        if module.get("brand") == FLARE_BRAND and str(module.get("state") or "").lower() == "active"
    ]


def search_status(instance: str, status: str, start_date: str, max_pages: int | None = None) -> dict[str, Any]:
    """Search one Flare instance for events in a terminal status, from start_date (or the initial backfill when empty)."""
    args: dict[str, Any] = {"status": status, "using": instance}
    if start_date:
        args["from"] = start_date
    if max_pages:
        args["max_pages"] = max_pages
    started = time.monotonic()
    blocks = _context_values(execute("flare-search-events-by-status", args), "Flare.EventStatusSearch")
    demisto.debug(f"FlareIssueStatusSync: {status} search on {instance} took {time.monotonic() - started:.0f}s.")
    if not blocks:
        raise DemistoException(f"flare-search-events-by-status returned no result for {status}.")
    return blocks[0]


def establish_start_date(instance: str, state: dict[str, str], state_exists: bool) -> str:
    """Return the instance's original backfill start date, computing and saving it on the first run."""
    if state.get("start_date"):
        return state["start_date"]
    # One page only: the integration returns the start date it derives from the configured initial backfill range.
    start_date = str(search_status(instance, TERMINAL_STATUSES[0], "", max_pages=1).get("From") or "")
    if not start_date:
        raise DemistoException("Could not determine the initial backfill start date from Flare.")
    state["start_date"] = start_date
    save_state(instance, state, state_exists)
    return start_date


def refresh_instance(instance: str, state: dict[str, str], state_exists: bool, now: datetime) -> dict[str, Any]:
    """Refresh the Remediated and Ignored UID lists of one instance. Raises when the refresh is not complete."""
    start_date = establish_start_date(instance, state, state_exists)

    merged_lists: dict[str, tuple[list[str], bool, int]] = {}
    for status in TERMINAL_STATUSES:
        block = search_status(instance, status, start_date)
        if not block.get("Complete", True):
            raise DemistoException(f"The {status} search did not read every page.")
        found = [str(uid) for uid in block.get("UIDs") or [] if str(uid).strip()]
        stored, exists = load_uids(uid_list_name(instance, status))
        known = set(stored)
        new_uids = [uid for uid in dict.fromkeys(found) if uid not in known]
        merged_lists[status] = (stored + new_uids, exists, len(new_uids))

    # Nothing is stored until both searches completed, so a failed refresh leaves the existing lookup untouched.
    for status, (merged, exists, added) in merged_lists.items():
        if added or not exists:
            write_list(uid_list_name(instance, status), json.dumps(merged), exists)
    state["last_refresh"] = now.strftime(DATE_FORMAT)
    save_state(instance, state, True)
    return {
        "Instance": instance,
        "Result": "Refreshed",
        "StartDate": start_date,
        "RemediatedCount": len(merged_lists["remediated"][0]),
        "IgnoredCount": len(merged_lists["ignored"][0]),
        "NewRemediated": merged_lists["remediated"][2],
        "NewIgnored": merged_lists["ignored"][2],
    }


def process_instance(instance: str, now: datetime, started: float) -> dict[str, Any]:
    state, state_exists = load_state(instance)
    last_refresh = parse_time(state.get("last_refresh", ""))
    if last_refresh and now - last_refresh < REFRESH_INTERVAL:
        return {"Instance": instance, "Result": "Up to date"}
    if time.monotonic() - started > RUN_BUDGET_SECONDS:
        return {"Instance": instance, "Result": "Deferred", "Error": "Run time budget used up; retried next run."}
    return refresh_instance(instance, state, state_exists, now)


def run_lookup_refresh(instances: list[str], started: float) -> CommandResults:
    """Phase 1: refresh the terminal-event lookup of every enabled instance."""
    now = datetime.now(timezone.utc)
    results: list[dict[str, Any]] = []
    for instance in instances:
        # Each instance is independent: a failure is recorded and the lookup it already holds stays as it was.
        try:
            results.append(process_instance(instance, now, started))
        except Exception as err:  # noqa: BLE001
            demisto.error(f"FlareIssueStatusSync: refresh of {instance} failed: {err}")
            results.append({"Instance": instance, "Result": "Failed", "Error": str(err)})
    failed = any(result["Result"] == "Failed" for result in results)
    return CommandResults(
        readable_output=tableToMarkdown(
            "Flare terminal-event lookup refresh",
            results,
            headers=["Instance", "Result", "StartDate", "RemediatedCount", "IgnoredCount", "NewRemediated", "NewIgnored", "Error"],
            removeNull=True,
        ),
        outputs_prefix="Flare.StatusSync",
        outputs_key_field="Instance",
        outputs=results,
        entry_type=EntryType.ERROR if failed else EntryType.NOTE,
    )


# --- Phase 2: resolve XSIAM issues whose events are all terminal in Flare -----------------------


def load_terminal_lookups(instances: list[str]) -> tuple[dict[str, set[str]], list[str]]:
    """Read, per instance with a completed refresh, the combined Remediated and Ignored UIDs. Returns (lookups, errors).

    The lists are only read: Flare is not searched again.
    """
    lookups: dict[str, set[str]] = {}
    errors: list[str] = []
    for instance in instances:
        try:
            state, _ = load_state(instance)
            if not state.get("last_refresh"):
                continue
            terminal_uids: set[str] = set()
            for status in TERMINAL_STATUSES:
                terminal_uids.update(load_uids(uid_list_name(instance, status))[0])
            if terminal_uids:
                lookups[instance] = terminal_uids
        except Exception as err:  # noqa: BLE001
            demisto.error(f"FlareIssueStatusSync: could not read the lookup of {instance}: {err}")
            errors.append(f"instance {instance}: {err}")
    return lookups, errors


def _issue_id(issue: dict[str, Any]) -> str:
    return str(issue.get("internal_id") or issue.get("issue_id") or issue.get("id") or "").strip()


def open_dap_issue_ids() -> list[str]:
    """Return the IDs of the DAP issues that are New or In Progress."""
    issue_ids: list[str] = []
    previous_page: list[str] = []
    for page in range(MAX_PAGES):
        res = execute(
            "listIssues",
            {"status": OPEN_STATUSES, "issue_names": DAP_ISSUE_NAMES, "page": str(page), "page_size": str(PAGE_SIZE)},
        )
        page_ids = [issue_id for issue in _context_values(res, "Core.Issue") if (issue_id := _issue_id(issue))]
        if not page_ids or page_ids == previous_page:  # an empty or repeated page means there is nothing more to read
            break
        issue_ids.extend(page_ids)
        if len(page_ids) < PAGE_SIZE:
            break
        previous_page = page_ids
    return list(dict.fromkeys(issue_ids))


def event_uid(event: dict[str, Any]) -> str:
    """Return xdm.event.id of a contributing event, which may be a flat key or a nested xdm object."""
    flat = event.get("xdm.event.id")
    if flat:
        return str(flat).strip()
    nested = (event.get("xdm") or {}).get("event") if isinstance(event.get("xdm"), dict) else None
    return str(nested.get("id") or "").strip() if isinstance(nested, dict) else ""


def fetch_all_contributing_events(issue_id: str) -> list[dict[str, Any]]:
    """Retrieve every contributing event of an issue, page by page."""
    events: list[dict[str, Any]] = []
    previous_page = ""
    for page in range(1, MAX_PAGES + 1):
        # The command returns events[(page - 1) * page_size : limit], so limit has to be page * page_size.
        res = execute(
            "core-get-contributing-event",
            {"alert_ids": issue_id, "page_number": str(page), "page_size": str(PAGE_SIZE), "limit": str(page * PAGE_SIZE)},
        )
        page_events = [
            event
            for block in _context_values(res, "Core.ContributingEvent")
            for event in block.get("events") or []
            if isinstance(event, dict)
        ]
        page_key = json.dumps(page_events, sort_keys=True, default=str)
        if not page_events or page_key == previous_page:
            break
        events.extend(page_events)
        if len(page_events) < PAGE_SIZE:
            break
        previous_page = page_key
    return events


def contributing_uids(issue_id: str) -> list[str]:
    return list(dict.fromkeys(uid for event in fetch_all_contributing_events(issue_id) if (uid := event_uid(event))))


def sync_issues(lookups: dict[str, set[str]], started: float) -> dict[str, list[str]]:
    """Resolve every open DAP issue whose contributing events are all in one enabled instance's terminal lookup."""
    result: dict[str, list[str]] = {"resolved": [], "skipped": [], "failed": [], "deferred": []}
    issue_ids = open_dap_issue_ids()
    for position, issue_id in enumerate(issue_ids):
        if time.monotonic() - started > ISSUE_BUDGET_SECONDS:
            result["deferred"].extend(issue_ids[position:])
            break
        try:
            uids = contributing_uids(issue_id)
            # An issue belongs to the instance whose lookup holds all of its events; partial coverage is never enough.
            if not uids or not any(terminal.issuperset(uids) for terminal in lookups.values()):
                result["skipped"].append(issue_id)
                continue
            execute("updateIssue", {"id": issue_id, "status": RESOLVE_STATUS})
            result["resolved"].append(issue_id)
        except Exception as err:  # noqa: BLE001
            demisto.error(f"FlareIssueStatusSync: issue {issue_id} failed: {err}")
            result["failed"].append(f"{issue_id}: {err}")
    return result


def run_issue_sync(instances: list[str], started: float) -> CommandResults:
    """Phase 2: resolve issues using the stored lookups. Runs after the lookup refresh and never searches Flare."""
    lookups, instance_errors = load_terminal_lookups(instances)
    outcome: dict[str, list[str]] = {"resolved": [], "skipped": [], "failed": [], "deferred": []}
    if lookups:
        outcome = sync_issues(lookups, started)
    summary = {
        "Instances": sorted(lookups),
        "ResolvedCount": len(outcome["resolved"]),
        "SkippedCount": len(outcome["skipped"]),
        "FailedCount": len(outcome["failed"]),
        "DeferredCount": len(outcome["deferred"]),
        "ResolvedIssues": outcome["resolved"],
        "FailedIssues": outcome["failed"] + instance_errors,
        "DeferredIssues": outcome["deferred"],
    }
    readable = tableToMarkdown(
        "Flare issue status sync",
        {key: summary[key] for key in ("ResolvedCount", "SkippedCount", "FailedCount", "DeferredCount")},
        headers=["ResolvedCount", "SkippedCount", "FailedCount", "DeferredCount"],
    )
    if not lookups:
        readable += "\nNo enabled Flare instance has a completed lookup refresh yet; no issue was checked."
    elif outcome["deferred"]:
        readable += "\nThe time budget ran out; the deferred issues are checked in the next run."
    if summary["FailedIssues"]:
        readable += "\nFailures: " + "; ".join(summary["FailedIssues"])
    return CommandResults(
        readable_output=readable,
        outputs_prefix="Flare.IssueSync",
        outputs=summary,
        entry_type=EntryType.ERROR if summary["FailedIssues"] else EntryType.NOTE,
    )


def run_sync() -> list[CommandResults]:
    instances = enabled_flare_instances()
    if not instances:
        return [CommandResults(readable_output="No enabled Flare integration instance found; skipping the Flare status sync.")]
    started = time.monotonic()
    refresh_results = run_lookup_refresh(instances, started)
    return [refresh_results, run_issue_sync(instances, started)]


def main() -> None:
    try:
        return_results(run_sync())
    except Exception as err:
        return_error(f"FlareIssueStatusSync failed: {err}")


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
