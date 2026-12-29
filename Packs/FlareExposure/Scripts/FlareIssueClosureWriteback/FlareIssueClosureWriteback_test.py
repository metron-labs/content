import json

import pytest

import demistomock as demisto
from CommonServerPython import DemistoException, EntryType, entryTypes
from FlareIssueClosureWriteback import fetch_all_contributing_events, resolve_instance, run_writeback


def _instances(monkeypatch, instances: dict[str, dict]) -> None:
    body = json.dumps(
        {
            "instances": [
                {
                    "name": name,
                    "brand": "Flare",
                    "enabled": cfg.get("enabled", True),
                    "configvalues": {
                        "enable_status_write_back": cfg.get("write_back", True),
                        "instance_tag": cfg.get("instance_tag", ""),
                    },
                }
                for name, cfg in instances.items()
            ]
        }
    )
    monkeypatch.setattr(demisto, "internalHttpRequest", lambda *args, **kwargs: {"body": body}, raising=False)


def _note(context: dict) -> list[dict]:
    return [{"Type": entryTypes["note"], "EntryContext": context}]


def _error() -> list[dict]:
    return [{"Type": entryTypes["error"], "Contents": "boom", "EntryContext": {}}]


def _events_entry(events: list[dict]) -> list[dict]:
    return _note({"Core.ContributingEvent(val.alertID == obj.alertID)": [{"alertID": "42", "events": events}]})


def test_fetch_all_contributing_events_paginates_past_50(monkeypatch):
    calls = []

    def fake_execute(cmd, args):
        calls.append((cmd, args))
        ranges = {0: range(50), 1: range(50, 72)}
        return _events_entry([{"xdm.event.id": f"evt-{i}"} for i in ranges.get(int(args["page"]), [])])

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    assert len(fetch_all_contributing_events("42")) == 72
    assert len(calls) == 2
    assert calls[0][0] == "getContributingEvents"
    assert calls[0][1] == {"alert_ids": "42", "page": "0", "page_size": "50"}
    assert calls[1][1]["page"] == "1"


def test_run_writeback_ignores_status_changes_that_are_not_resolved(monkeypatch):
    def fail(cmd, args):
        raise AssertionError("no command should run")

    monkeypatch.setattr(demisto, "executeCommand", fail)
    result = run_writeback({"new": "Under Investigation", "old": "New"})
    assert result.outputs is None


def test_run_writeback_calls_update_event_status_once_per_uid(monkeypatch):
    action_calls = []
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(monkeypatch, {"Flare_prod": {"instance_tag": "prod"}})

    def fake_execute(cmd, args):
        if cmd == "getContributingEvents":
            assert args["alert_ids"] == "101"
            if args["page"] != "0":
                return _events_entry([])
            return _events_entry(
                [
                    {"xdm.event.id": "uid-1", "xdm.observer.name": "prod"},
                    {"xdm.event.id": "uid-2", "xdm.observer.name": "prod"},
                    {"xdm.event.id": "uid-1", "xdm.observer.name": "prod"},
                ]
            )
        action_calls.append((cmd, args))
        return _note({})

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    result = run_writeback({"new": "Resolved - Known Issue", "old": "New"})
    assert action_calls == [
        ("flare-update-event-status", {"event_id": "uid-1", "using": "Flare_prod"}),
        ("flare-update-event-status", {"event_id": "uid-2", "using": "Flare_prod"}),
    ]
    assert result.outputs["SucceededUIDs"] == ["uid-1", "uid-2"]
    assert result.outputs["FailedUIDs"] == []
    assert result.entry_type == EntryType.NOTE


def test_run_writeback_uses_only_the_instance_the_issue_came_from(monkeypatch):
    action_calls = []
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(
        monkeypatch,
        {
            "Flare_tenant_a": {"instance_tag": "tenant-a", "write_back": True},
            "Flare_tenant_b": {"instance_tag": "tenant-b", "write_back": True},
        },
    )

    def fake_execute(cmd, args):
        if cmd == "getContributingEvents":
            events = [{"xdm.event.id": "uid-a", "xdm.observer.name": "tenant-a"}]
            return _events_entry(events) if args["page"] == "0" else _events_entry([])
        action_calls.append((cmd, args))
        return _note({})

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    result = run_writeback({"new": "Resolved - Other"})
    assert action_calls == [("flare-update-event-status", {"event_id": "uid-a", "using": "Flare_tenant_a"})]
    assert result.outputs["SucceededUIDs"] == ["uid-a"]


def test_run_writeback_continues_after_an_individual_uid_fails(monkeypatch):
    action_uids = []
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(monkeypatch, {"Flare_prod": {"instance_tag": "prod"}})

    def fake_execute(cmd, args):
        if cmd == "getContributingEvents":
            events = [{"xdm.event.id": f"uid-{i}", "xdm.observer.name": "prod"} for i in (1, 2, 3)]
            return _events_entry(events) if args["page"] == "0" else _events_entry([])
        action_uids.append(args["event_id"])
        assert args["using"] == "Flare_prod"
        return _error() if args["event_id"] == "uid-2" else _note({})

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    result = run_writeback({"new": "Resolved - Other"})
    assert action_uids == ["uid-1", "uid-2", "uid-3"]
    assert result.outputs["SucceededUIDs"] == ["uid-1", "uid-3"]
    assert result.outputs["FailedUIDs"] == ["uid-2"]
    assert result.entry_type == EntryType.ERROR
    assert "uid-2" in result.outputs["Errors"][0]
    assert "boom" in result.outputs["Errors"][0]


def test_run_writeback_skips_everything_when_write_back_is_off(monkeypatch):
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(monkeypatch, {"Flare_prod": {"write_back": False}})

    def fail(cmd, args):
        raise AssertionError("no command should run")

    monkeypatch.setattr(demisto, "executeCommand", fail)
    result = run_writeback({"new": "Resolved - Other"})
    assert "enable_status_write_back is off" in result.readable_output
    assert result.outputs is None


def test_run_writeback_skips_when_the_source_instance_has_write_back_off(monkeypatch):
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(
        monkeypatch,
        {
            "Flare_tenant_a": {"instance_tag": "tenant-a", "write_back": False},
            "Flare_tenant_b": {"instance_tag": "tenant-b", "write_back": True},
        },
    )

    def fake_execute(cmd, args):
        if cmd == "getContributingEvents":
            events = [{"xdm.event.id": "uid-a", "xdm.observer.name": "tenant-a"}]
            return _events_entry(events) if args["page"] == "0" else _events_entry([])
        raise AssertionError("write-back should not run on another tenant")

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    result = run_writeback({"new": "Resolved - Other"})
    assert "enable_status_write_back is off" in result.readable_output
    assert result.outputs is None


def test_resolve_instance_requires_a_unique_tag_when_several_instances_exist():
    instances = [
        {"name": "Flare_a", "configvalues": {"instance_tag": "shared"}},
        {"name": "Flare_b", "configvalues": {"instance_tag": "shared"}},
    ]
    with pytest.raises(DemistoException, match="more than one Flare instance"):
        resolve_instance("shared", instances)
    with pytest.raises(DemistoException, match="no instance tag"):
        resolve_instance("", instances)


def test_run_writeback_errors_when_issue_id_is_missing(monkeypatch):
    monkeypatch.setattr(demisto, "incident", lambda: {})
    monkeypatch.setattr(demisto, "investigation", lambda: {})
    _instances(monkeypatch, {"Flare_prod": {}})
    with pytest.raises(DemistoException, match="issue ID"):
        run_writeback({"new": "Resolved - Other"})


def test_run_writeback_errors_when_no_events_found(monkeypatch):
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "101"})
    _instances(monkeypatch, {"Flare_prod": {}})
    monkeypatch.setattr(demisto, "executeCommand", lambda cmd, args: _events_entry([]))
    with pytest.raises(DemistoException, match="No contributing events"):
        run_writeback({"new": "Resolved - Other"})
