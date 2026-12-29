import demistomock as demisto
import pytest
from CommonServerPython import entryTypes
from FlarePopulateDAPFindingFields import (
    build_set_issue_command_args,
    extract_prepared_fields,
    fields_from_entry_context,
    filter_prepared_for_existing,
    flare_integration_using_candidates,
    is_dap_event_promotion_issue_name,
    normalize_flare_severity,
    parse_dap_event_promotion_alert_name,
    populate_dap_finding_fields_for_issue,
)


def test_fields_from_entry_context_prefers_prepared_prefix():
    ec = {
        "Flare.DAPPreparedFields": {"flaregroupingname": "id.example", "flareeventuid": "evt-1"},
        "Flare.DAPFindingPopulation": {"Fields": {"flareeventuid": "ignored"}},
    }
    assert fields_from_entry_context(ec)["flaregroupingname"] == "id.example"


def test_fields_from_entry_context_nested_fields_fallback():
    ec = {"Flare.DAPFindingPopulation": {"Fields": {"flareeventuid": "evt-2", "flareissuemode": "dap"}}}
    assert fields_from_entry_context(ec)["flareeventuid"] == "evt-2"


def test_fields_from_entry_context_flattened_prefix():
    ec = {
        "Flare.DAPFindingPopulation.Fields.flareeventuid": "evt-3",
        "Flare.DAPFindingPopulation.Fields.flareissuemode": "dap",
    }
    assert fields_from_entry_context(ec) == {"flareeventuid": "evt-3", "flareissuemode": "dap"}


def test_extract_prepared_fields_from_integration_entry():
    entry = {
        "Type": entryTypes["note"],
        "EntryContext": {
            "Flare.DAPPreparedFields": {
                "flaregroupingname": "testbench.qa.flared.io",
                "flareidentifiernames": "testbench.qa.flared.io",
            }
        },
    }
    fields, meta = extract_prepared_fields([entry])
    assert meta["ok"] is True
    assert fields["flaregroupingname"] == "testbench.qa.flared.io"


def test_extract_prepared_fields_returns_error_on_error_entry():
    entry = {"Type": entryTypes["error"], "Contents": "boom"}
    fields, meta = extract_prepared_fields([entry])
    assert fields == {}
    assert meta["ok"] is False
    assert meta["reason"] == "integration_error"


def test_build_set_issue_places_top_level_and_custom_fields():
    payload = build_set_issue_command_args(
        "99",
        {
            "severity": "High",
            "flaregroupingname": "id.example",
            "domain": "id.example",
            "sourceip": "1.2.3.4",
        },
    )
    assert payload["id"] == "99"
    assert payload["domain"] == "id.example"
    assert payload["sourceip"] == "1.2.3.4"
    assert payload["severity"] == "High"
    assert payload["customFields"]["flaregroupingname"] == "id.example"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
        ("info", "Informational"),
        ("informational", "Informational"),
        ("SEV_010_INFO", "Informational"),
        ("SEV_050_CRITICAL", "Critical"),
        ("SEV_040_CRITICAL", "Critical"),
        ("", ""),
    ],
)
def test_normalize_flare_severity(raw, expected):
    assert normalize_flare_severity(raw) == expected


def test_filter_prepared_skips_existing_empty_and_preserves_correlation_username():
    prepared = {
        "flareeventuid": "evt-1",
        "flaregroupingname": "new",
        "domain": "",
        "severity": "high",
        "username": "from-enrichment",
    }
    existing = {"flareeventuid": "evt-old", "username": "from-correlation"}
    filtered = filter_prepared_for_existing(prepared, existing)
    assert "flareeventuid" not in filtered
    assert filtered["flaregroupingname"] == "new"
    assert filtered["severity"] == "High"
    assert "username" not in filtered
    assert "domain" not in filtered

    # When username is missing on the issue, enrichment populates it.
    filtered_missing_user = filter_prepared_for_existing(prepared, {"flareeventuid": "evt-old"})
    assert filtered_missing_user["username"] == "from-enrichment"


def test_filter_prepared_skips_severity_when_unchanged():
    filtered = filter_prepared_for_existing({"severity": "high"}, {"severity": "High"})
    assert filtered == {}


def test_is_dap_event_promotion_issue_name_excludes_alert_definition():
    assert is_dap_event_promotion_issue_name("Flare - Event - inst - uid-1")
    assert not is_dap_event_promotion_issue_name("Flare - DAP Alert - def - inst")
    assert not is_dap_event_promotion_issue_name("Flare - High - inst")


def test_parse_dap_event_promotion_alert_name_and_using_candidates():
    assert parse_dap_event_promotion_alert_name("Flare - Event - prod-east - evt-123") == ("prod-east", "evt-123")
    assert parse_dap_event_promotion_alert_name("Flare - Event - Prod - US - listing/mkt/evt-1") == (
        "Prod - US",
        "listing/mkt/evt-1",
    )
    assert parse_dap_event_promotion_alert_name("Flare - Event -  - evt-123") == ("", "evt-123")
    assert parse_dap_event_promotion_alert_name("Flare - Event - - evt-123") == ("", "evt-123")
    assert parse_dap_event_promotion_alert_name("Flare - Event - evt-123") == ("", "evt-123")
    assert parse_dap_event_promotion_alert_name("Flare - Event - prod - ") is None
    assert parse_dap_event_promotion_alert_name("Flare - Alert - prod - def-1") is None
    assert parse_dap_event_promotion_alert_name("Flare - High - prod") is None
    assert flare_integration_using_candidates("explicit-inst", "Flare - Event - prod-east - evt-123") == [
        "explicit-inst",
        "prod-east",
    ]
    assert flare_integration_using_candidates("prod-east", "Flare - Event - prod-east - evt-123") == ["prod-east"]


def test_populate_dap_finding_fields_for_issue_applies_via_set_issue(monkeypatch):
    calls = []

    def fake_execute(cmd, args):
        calls.append((cmd, args))
        if "flare-populate-dap-finding-fields" in cmd:
            return [
                {
                    "Type": entryTypes["note"],
                    "EntryContext": {
                        "Flare.DAPPreparedFields": {
                            "flareeventuid": "evt-1",
                            "flaregroupingname": "corp.example",
                            "severity": "high",
                            "username": "enrichment-user",
                        }
                    },
                }
            ]
        if cmd == "setIssue":
            return [{"Type": entryTypes["note"], "Contents": "ok"}]
        return []

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "42", "username": "keep-correlation", "CustomFields": {}})

    result = populate_dap_finding_fields_for_issue(
        incident_id="42",
        alert_name="Flare - Event - prod - evt-1",
        fetch_full=True,
        flare_instance="prod",
    )
    assert result.outputs["Applied"] is True
    assert result.outputs["WrittenCount"] == 3
    set_issue_calls = [args for cmd, args in calls if cmd == "setIssue"]
    assert len(set_issue_calls) == 1
    assert set_issue_calls[0]["severity"] == "High"
    assert "username" not in set_issue_calls[0]
    assert set_issue_calls[0]["customFields"]["flareeventuid"] == "evt-1"

    # When username is absent on the issue, setIssue populates it as a top-level field.
    calls.clear()
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "43", "CustomFields": {}})
    result_missing_user = populate_dap_finding_fields_for_issue(
        incident_id="43",
        alert_name="Flare - Event - prod - evt-1",
        fetch_full=True,
        flare_instance="prod",
    )
    assert result_missing_user.outputs["Applied"] is True
    assert result_missing_user.outputs["WrittenCount"] == 4
    set_issue_calls = [args for cmd, args in calls if cmd == "setIssue"]
    assert set_issue_calls[0]["username"] == "enrichment-user"


def test_populate_dap_finding_fields_skips_when_already_populated(monkeypatch):
    def fake_execute(cmd, args):
        if "flare-populate-dap-finding-fields" in cmd:
            return [
                {
                    "Type": entryTypes["note"],
                    "EntryContext": {"Flare.DAPPreparedFields": {"flareeventuid": "evt-1"}},
                }
            ]
        raise AssertionError(f"Unexpected command {cmd}")

    monkeypatch.setattr(demisto, "executeCommand", fake_execute)
    monkeypatch.setattr(demisto, "incident", lambda: {"id": "42", "CustomFields": {"flareeventuid": "evt-1"}})

    result = populate_dap_finding_fields_for_issue(
        incident_id="42",
        alert_name="Flare - Event - prod - evt-1",
        fetch_full=True,
        flare_instance="prod",
    )
    assert result.outputs["Applied"] is False
    assert result.outputs["Skipped"] is True
