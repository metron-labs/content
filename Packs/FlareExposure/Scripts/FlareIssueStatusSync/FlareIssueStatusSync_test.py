import json
from datetime import datetime, timedelta, timezone

import demistomock as demisto
import pytest
from CommonServerPython import EntryType
import FlareIssueStatusSync
from FlareIssueStatusSync import run_sync as _run_sync

START = "2026-11-16T00:00:00Z"
NOW = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)


def _set_instances(monkeypatch, instances: list[tuple[str, bool]]) -> None:
    modules = {name: {"brand": "Flare", "state": "active" if enabled else "disabled"} for name, enabled in instances}
    modules["other-instance"] = {"brand": "Other", "state": "active"}
    monkeypatch.setattr(demisto, "getModules", lambda: modules)


@pytest.fixture(autouse=True)
def _default(monkeypatch):
    _set_instances(monkeypatch, [("flare-1", True), ("flare-2", False)])

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(FlareIssueStatusSync, "datetime", FixedDatetime)


def _entry(context: dict) -> list[dict]:
    return [{"Type": 1, "EntryContext": context, "Contents": ""}]


def _error(text: str = "boom") -> list[dict]:
    return [{"Type": 4, "Contents": text, "EntryContext": {}}]


def _list(content: str) -> list[dict]:
    return [{"Type": 1, "Contents": content, "EntryContext": {}}]


class Fake:
    """Fake Cortex platform: lists and the Flare search command, per instance."""

    def __init__(self, found=None, lists=None, missing_list_is_error=False, fail=(), incomplete=(), issues=None, update_fail=()):
        # found: {instance: {status: [uids]}}
        self.found = found or {}
        self.lists = dict(lists or {})
        self.missing_list_is_error = missing_list_is_error
        self.fail = set(fail)  # (instance, status) pairs that fail
        self.incomplete = set(incomplete)
        self.issues = issues or {}  # {issue_id: [event uids]}; a list of dicts is used as is
        self.update_fail = set(update_fail)
        self.resolved: list[str] = []
        self.contrib_fail: set[str] = set()
        self.calls: list[tuple[str, dict]] = []

    def searches(self):
        return [args for command, args in self.calls if command == "flare-search-events-by-status"]

    def __call__(self, command, args):
        self.calls.append((command, args))
        if command == "getList":
            name = args["listName"]
            if name in self.lists:
                return _list(self.lists[name])
            if self.missing_list_is_error:
                return _error(f" - Item not found (8) on list [{name}] (2609)")
            return _list("Item not found (8)")
        if command in ("setList", "createList"):
            assert (command == "setList") == (args["listName"] in self.lists)
            self.lists[args["listName"]] = args["listData"]
            return _entry({})
        if command == "flare-search-events-by-status":
            instance, status = args["using"], args["status"]
            if (instance, status) in self.fail:
                return _error("Flare is down")
            block = {
                "Status": status,
                "From": args.get("from") or START,
                "Complete": (instance, status) not in self.incomplete,
                "UIDs": self.found.get(instance, {}).get(status, []),
            }
            return _entry({"Flare.EventStatusSearch(val.Status && val.Status == obj.Status)": block})
        if command == "listIssues":
            ids = list(self.issues)
            page, size = int(args["page"]), int(args["page_size"])
            return _entry({"Core.Issue": [{"internal_id": issue_id} for issue_id in ids[page * size : (page + 1) * size]]})
        if command == "core-get-contributing-event":
            events = [{"xdm.event.id": uid} for uid in self.issues[args["alert_ids"]]]
            offset = (int(args["page_number"]) - 1) * int(args["page_size"])
            if args["alert_ids"] in self.contrib_fail:
                return _error("no contributing events")
            return _entry({"Core.ContributingEvent": {"alertID": args["alert_ids"], "events": events[offset : int(args["limit"])]}})
        if command == "updateIssue":
            if args["id"] in self.update_fail:
                return _error("update failed")
            self.resolved.append(args["id"])
            return _entry({})
        raise AssertionError(f"unexpected command {command}")


def run_sync():
    """Phase 1 result of a full run (Phase 2 runs after it and is covered separately)."""
    return _run_sync()[0]


def _install(monkeypatch, fake: Fake) -> Fake:
    monkeypatch.setattr(demisto, "executeCommand", fake)
    return fake


def _state(fake: Fake, instance: str = "flare-1") -> dict:
    return json.loads(fake.lists[f"Flare_{instance}_sync_state"])


def _uids(fake: Fake, status: str, instance: str = "flare-1") -> list[str]:
    return json.loads(fake.lists[f"Flare_{instance}_{status}_event_uids"])


def test_first_run_persists_start_date_uid_lists_and_refresh_time(monkeypatch):
    fake = _install(monkeypatch, Fake({"flare-1": {"remediated": ["a", "b"], "ignored": ["c"]}}))
    result = run_sync()
    assert _uids(fake, "remediated") == ["a", "b"]
    assert _uids(fake, "ignored") == ["c"]
    assert _state(fake) == {"start_date": START, "last_refresh": "2026-12-16T12:00:00Z"}
    assert result.outputs[0]["Result"] == "Refreshed"
    assert result.entry_type == EntryType.NOTE
    # The start date was derived once from the integration (one page), then every search used it.
    searches = fake.searches()
    assert searches[0].get("max_pages") == 1 and "from" not in searches[0]
    assert all(args["from"] == START for args in searches[1:])
    assert not any("flare-2" in str(args) for args in searches)


def test_missing_lists_reported_as_errors_are_created(monkeypatch):
    fake = _install(monkeypatch, Fake({"flare-1": {"remediated": ["a"]}}, missing_list_is_error=True))
    run_sync()
    assert _uids(fake, "remediated") == ["a"]
    assert _uids(fake, "ignored") == []


def test_later_run_keeps_the_original_start_date_and_appends_without_duplicates(monkeypatch):
    old_refresh = (NOW - timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fake = _install(
        monkeypatch,
        Fake(
            {"flare-1": {"remediated": ["b", "c", "c"], "ignored": []}},
            lists={
                "Flare_flare-1_sync_state": json.dumps({"start_date": START, "last_refresh": old_refresh}),
                "Flare_flare-1_remediated_event_uids": json.dumps(["a", "b"]),
                "Flare_flare-1_ignored_event_uids": json.dumps(["z"]),
            },
        ),
    )
    result = run_sync()
    # Existing UIDs are kept (a, z are not in the new search), new ones appended once.
    assert _uids(fake, "remediated") == ["a", "b", "c"]
    assert _uids(fake, "ignored") == ["z"]
    assert _state(fake) == {"start_date": START, "last_refresh": "2026-12-16T12:00:00Z"}
    assert all(args["from"] == START for args in fake.searches())
    assert result.outputs[0]["NewRemediated"] == 1
    assert result.outputs[0]["NewIgnored"] == 0


def test_instance_refreshed_within_24_hours_is_skipped(monkeypatch):
    recent = (NOW - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fake = _install(
        monkeypatch,
        Fake(lists={"Flare_flare-1_sync_state": json.dumps({"start_date": START, "last_refresh": recent})}),
    )
    result = run_sync()
    assert result.outputs == [{"Instance": "flare-1", "Result": "Up to date"}]
    assert fake.searches() == []


def test_job_firing_slightly_early_still_refreshes(monkeypatch):
    nearly_a_day = (NOW - timedelta(hours=23, minutes=50)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fake = _install(
        monkeypatch,
        Fake(lists={"Flare_flare-1_sync_state": json.dumps({"start_date": START, "last_refresh": nearly_a_day})}),
    )
    assert run_sync().outputs[0]["Result"] == "Refreshed"
    assert fake.searches()


def test_failed_search_keeps_the_lookup_and_does_not_mark_the_refresh_complete(monkeypatch):
    old_refresh = (NOW - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    state = {"start_date": START, "last_refresh": old_refresh}
    fake = _install(
        monkeypatch,
        Fake(
            {"flare-1": {"remediated": ["new"]}},
            lists={
                "Flare_flare-1_sync_state": json.dumps(state),
                "Flare_flare-1_remediated_event_uids": json.dumps(["a"]),
                "Flare_flare-1_ignored_event_uids": json.dumps(["z"]),
            },
            fail=[("flare-1", "ignored")],
        ),
    )
    result = run_sync()
    assert result.outputs[0]["Result"] == "Failed"
    assert result.entry_type == EntryType.ERROR
    # The remediated search worked, but nothing was stored because the ignored search failed.
    assert _uids(fake, "remediated") == ["a"]
    assert _uids(fake, "ignored") == ["z"]
    assert _state(fake) == state


def test_incomplete_pagination_is_not_stored_or_marked_complete(monkeypatch):
    fake = _install(
        monkeypatch,
        Fake({"flare-1": {"remediated": ["a"], "ignored": ["b"]}}, incomplete=[("flare-1", "ignored")]),
    )
    result = run_sync()
    assert result.outputs[0]["Result"] == "Failed"
    assert "did not read every page" in result.outputs[0]["Error"]
    assert "Flare_flare-1_remediated_event_uids" not in fake.lists
    assert "last_refresh" not in _state(fake)
    assert _state(fake)["start_date"] == START  # the original start date is kept for the retry


def test_one_failing_instance_does_not_stop_the_others(monkeypatch):
    _set_instances(monkeypatch, [("flare-1", True), ("flare-3", True)])
    fake = _install(
        monkeypatch,
        Fake(
            {"flare-1": {"remediated": ["a"]}, "flare-3": {"remediated": ["x"], "ignored": ["y"]}},
            fail=[("flare-1", "remediated")],
        ),
    )
    result = run_sync()
    assert {row["Instance"]: row["Result"] for row in result.outputs} == {"flare-1": "Failed", "flare-3": "Refreshed"}
    assert _uids(fake, "remediated", "flare-3") == ["x"]
    assert _uids(fake, "ignored", "flare-3") == ["y"]
    assert "last_refresh" in _state(fake, "flare-3")
    assert "Flare_flare-1_sync_state" not in fake.lists  # it failed before anything was stored


def test_disabled_and_other_brand_instances_are_skipped_and_none_enabled_is_a_noop(monkeypatch):
    _set_instances(monkeypatch, [("flare-off", False)])
    fake = _install(monkeypatch, Fake())
    result = run_sync()
    assert "No enabled Flare integration instance" in result.readable_output
    assert fake.calls == []


def test_run_budget_defers_remaining_instances(monkeypatch):
    _set_instances(monkeypatch, [("flare-1", True), ("flare-3", True)])
    fake = _install(monkeypatch, Fake({"flare-1": {"remediated": ["a"]}, "flare-3": {"remediated": ["b"]}}))
    offset = [0.0]
    real_refresh = FlareIssueStatusSync.refresh_instance

    def slow_refresh(*args, **kwargs):
        offset[0] += FlareIssueStatusSync.RUN_BUDGET_SECONDS + 1  # the first instance used up the whole budget
        return real_refresh(*args, **kwargs)

    monkeypatch.setattr(FlareIssueStatusSync, "refresh_instance", slow_refresh)
    monkeypatch.setattr(FlareIssueStatusSync.time, "monotonic", lambda: offset[0])
    result = run_sync()
    assert [row["Result"] for row in result.outputs] == ["Refreshed", "Deferred"]
    assert "Flare_flare-3_sync_state" not in fake.lists


# --- Phase 2 ----------------------------------------------------------------------------------


def _phase2(monkeypatch, fake: Fake):
    _install(monkeypatch, fake)
    refresh, issues = _run_sync()
    return refresh, issues.outputs


def test_issue_is_resolved_only_when_every_contributing_uid_is_remediated_or_ignored(monkeypatch):
    fake = Fake(
        {"flare-1": {"remediated": ["a", "b"], "ignored": ["c"]}},
        issues={"1": ["a", "c"], "2": ["a", "missing"], "3": [], "4": ["b"]},
    )
    _, outputs = _phase2(monkeypatch, fake)
    assert fake.resolved == ["1", "4"]
    assert (outputs["ResolvedCount"], outputs["SkippedCount"], outputs["FailedCount"]) == (2, 2, 0)
    assert outputs["ResolvedIssues"] == ["1", "4"]
    update = next(args for command, args in fake.calls if command == "updateIssue")
    assert update == {"id": "1", "status": "Resolved - other"}
    listing = next(args for command, args in fake.calls if command == "listIssues")
    assert listing["status"] == "New,In Progress"


def test_phase_2_does_not_search_flare_again(monkeypatch):
    fake = Fake({"flare-1": {"remediated": ["a"]}}, issues={"1": ["a"]})
    _phase2(monkeypatch, fake)
    assert len(fake.searches()) == 3  # the Phase 1 refresh only: start date, remediated, ignored


def test_phase_2_uses_the_stored_lookup_when_the_refresh_is_not_due(monkeypatch):
    recent = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fake = Fake(
        lists={
            "Flare_flare-1_sync_state": json.dumps({"start_date": START, "last_refresh": recent}),
            "Flare_flare-1_remediated_event_uids": json.dumps(["a"]),
            "Flare_flare-1_ignored_event_uids": json.dumps(["b"]),
        },
        issues={"1": ["a", "b"]},
    )
    refresh, outputs = _phase2(monkeypatch, fake)
    assert refresh.outputs == [{"Instance": "flare-1", "Result": "Up to date"}]
    assert fake.searches() == []
    assert fake.resolved == ["1"]


def test_issues_are_not_processed_without_a_completed_refresh(monkeypatch):
    fake = Fake(
        {"flare-1": {"remediated": ["a"]}},
        lists={"Flare_flare-1_remediated_event_uids": json.dumps(["a"])},  # a lookup, but no last_refresh in the state
        issues={"1": ["a"]},
        fail=[("flare-1", "remediated")],
    )
    _, outputs = _phase2(monkeypatch, fake)
    assert fake.resolved == []
    assert outputs["Instances"] == []
    assert not any(command == "listIssues" for command, _ in fake.calls)


def test_disabled_instance_lookup_is_not_used(monkeypatch):
    _set_instances(monkeypatch, [("flare-1", True), ("flare-off", False)])
    recent = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    done = {"start_date": START, "last_refresh": recent}
    fake = Fake(
        {"flare-1": {"remediated": ["a"]}},
        lists={
            "Flare_flare-1_sync_state": json.dumps(done),
            "Flare_flare-1_remediated_event_uids": json.dumps(["a"]),
            "Flare_flare-off_sync_state": json.dumps(done),
            "Flare_flare-off_remediated_event_uids": json.dumps(["only-on-the-disabled-one"]),
        },
        issues={"1": ["only-on-the-disabled-one"]},
    )
    _, outputs = _phase2(monkeypatch, fake)
    assert outputs["Instances"] == ["flare-1"]
    assert fake.resolved == []


def test_issue_with_events_split_across_instances_is_not_resolved(monkeypatch):
    _set_instances(monkeypatch, [("flare-1", True), ("flare-3", True)])
    fake = Fake(
        {"flare-1": {"remediated": ["a"]}, "flare-3": {"remediated": ["b"]}},
        issues={"1": ["a", "b"], "2": ["b"]},
    )
    _phase2(monkeypatch, fake)
    assert fake.resolved == ["2"]


def test_contributing_events_are_read_across_all_pages(monkeypatch):
    uids = [f"u{i}" for i in range(120)]
    fake = Fake({"flare-1": {"remediated": uids[:-1]}}, issues={"1": uids, "2": uids[:-1]})
    _phase2(monkeypatch, fake)
    # Issue 1 has one UID, on the third page, that is not terminal; issue 2 is fully terminal.
    assert fake.resolved == ["2"]
    pages = [int(args["page_number"]) for command, args in fake.calls if command == "core-get-contributing-event" and args["alert_ids"] == "1"]
    assert pages == [1, 2, 3]


def test_one_failing_issue_does_not_stop_the_others(monkeypatch):
    fake = Fake(
        {"flare-1": {"remediated": ["a", "b", "c"]}},
        issues={"1": ["a"], "2": ["b"], "3": ["c"]},
        update_fail=["2"],
    )
    fake.contrib_fail = {"1"}
    _, outputs = _phase2(monkeypatch, fake)
    assert fake.resolved == ["3"]
    assert (outputs["ResolvedCount"], outputs["FailedCount"]) == (1, 2)
    assert len(outputs["FailedIssues"]) == 2


def test_phase_2_defers_issues_when_the_time_budget_runs_out(monkeypatch):
    fake = Fake({"flare-1": {"remediated": ["a", "b"]}}, issues={"1": ["a"], "2": ["b"]})
    _install(monkeypatch, fake)
    offset = [0.0]
    real_issue = FlareIssueStatusSync.contributing_uids

    def slow(issue_id):
        offset[0] = FlareIssueStatusSync.ISSUE_BUDGET_SECONDS + 1
        return real_issue(issue_id)

    monkeypatch.setattr(FlareIssueStatusSync, "contributing_uids", slow)
    monkeypatch.setattr(FlareIssueStatusSync.time, "monotonic", lambda: offset[0])
    outputs = _run_sync()[1].outputs
    assert fake.resolved == ["1"]
    assert outputs["DeferredIssues"] == ["2"]
