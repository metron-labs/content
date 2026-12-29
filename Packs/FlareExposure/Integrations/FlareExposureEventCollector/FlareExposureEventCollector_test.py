import json
import re
from pathlib import Path
from typing import Any

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException, FeedIndicatorType
from FlareExposureEventCollector import (
    ALL_API_EVENT_TYPES,
    apply_event_type_fields,
    extract_listing,
    DEFAULT_XSIAM_ISSUE_SEVERITY_ENUM,
    SEVERITY_RANK,
    highest_event_severity,
    highest_flare_severity_name,
    highest_flare_severity_xsiam_enum,
    merge_event_severity,
    xsiam_issue_severity_enum,
    flare_search_events_by_status_command,
    advance_cursor,
    CREATE_ALERT_ALLOWED_FIELDS,
    CREATE_ALERT_CORRELATION_ONLY_FIELDS,
    alert_for_create,
    alert_search_filters,
    backfill_start,
    build_event,
    normalize_event_for_xdm,
    normalize_ipv4,
    target_user_from_event,
    category_types,
    event_type_identifier,
    parse_event_type_filters,
    parse_severity_filters,
    severity_identifier,
    USER_AGENT,
    Client,
    event_ids_from_alerts,
    correlation_event_description,
    correlation_issue_summary,
    apply_issue_presentation,
    dap_correlation_alert_name,
    dap_enrichment_custom_fields,
    dap_issue_description,
    dap_typed_summary_table_rows,
    events_to_parsed_alerts,
    issue_description,
    issue_name,
    issue_tags,
    XsiamClient,
    promotion_settings,
    xsiam_client_from_params,
    remediate_batches,
    fetch_events,
    credential_page_size,
    get_credentials_command,
    get_event_details_command,
    get_profile_command,
    get_tenants_command,
    tenant_records,
    fetch_saved_alerts,
    promotion_result,
    promotion_warning,
    classify_create_alert_response,
    DAP_PROMOTION_RECORDS_KEY,
    DAP_PROMOTION_FAILURES_KEY,
    create_alert_failure_reason,
    load_dap_promotion_failures,
    remember_dap_promotion_failure,
    dap_dns_query_names,
    dap_host_identifier,
    load_dap_promotion_records,
    load_promoted_flare_uids,
    normalize_flare_event_uid,
    note_dap_failure,
    parse_dap_event_promotion_alert_name,
    persist_event_for_promotion,
    populate_dap_finding_for_incident,
    promote_dap_events,
    group_events_by_alert_definition,
    alert_definition_to_parsed_alert,
    remember_dap_event_snapshots,
    remember_dap_promotion,
    store_and_promote,
    dap_uses_create_alert,
    require_xsiam_settings,
    test_module as run_test_module,
    fetch_tenant_events,
    feed_skip_uids,
    integration_instance_identity,
    ISSUE_MODE_CORRELATION,
    ISSUE_MODE_DAP,
    filter_fingerprint,
    dataset_event,
    tenant_id,
    ENTITY_SEARCH_PATH,
    fetch_indicators_command,
    get_indicators_command,
    get_mapping_fields_command,
    ingest_indicators_command,
    map_indicator_entity,
    parse_indicator_start,
    synchronize_indicators,
)
from datetime import UTC


FEED_ITEM = {
    "metadata": {
        "uid": "driller/driller_github/testbench_source_code_2026-11-05",
        "type": "driller",
        "severity": "high",
        "matched_at": "2026-11-05T05:03:37.534993Z",
        "estimated_created_at": "2026-11-05T05:00:00Z",
        "flare_url": "https://app.flare.io/#/driller/driller_github/testbench_source_code_2026-11-05",
    },
    "tenant_metadata": {"severity": None, "notes": None, "tags": []},
    "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
}

FULL_EVENT = {
    "event_type": "driller_source_code",
    "metadata": {"uid": "driller/driller_github/testbench_source_code_2026-11-05", "severity": "high"},
    "data": {
        "actor": {"id": "magicsword-io", "name": "magicsword-io"},
        "title": "Secret File yaml/secret_secrets.yaml",
        "url": "https://github.com/magic-repo-iodummy_url",
        "password": "secret-value",
        "features": {"emails": ["user@example.com"], "ip_addresses": ["203.0.113.10", "2001:db8::1"]},
    },
}


class FakeDetailsClient:
    def __init__(self, event: dict | None):
        self.event = event
        self.calls: list[tuple[str, str]] = []

    def get_event(self, tenant_key: str, uid: str) -> dict:
        self.calls.append((tenant_key, uid))
        return self.event or {}


def test_get_event_details_returns_the_event():
    client = FakeDetailsClient(FULL_EVENT)
    result = get_event_details_command(client, {"tenants": "747671"}, {"event_id": FULL_EVENT["metadata"]["uid"]})
    assert result.outputs_prefix == "Flare.Event"
    assert result.raw_response["data"]["url"] == "https://github.com/magic-repo-iodummy_url"
    assert client.calls == [("747671", FULL_EVENT["metadata"]["uid"])]


def test_get_event_details_requires_an_event_id():
    with pytest.raises(Exception, match="Provide a Flare event_uid."):
        get_event_details_command(FakeDetailsClient(FULL_EVENT), {"tenants": "747671"}, {})


def test_get_event_details_reports_a_missing_event():
    with pytest.raises(Exception, match="Flare did not return event missing-event."):
        get_event_details_command(FakeDetailsClient({}), {"tenants": "747671"}, {"event_id": "missing-event"})


class FakeAccountClient:
    def __init__(self):
        self.credential_calls: list[tuple[str, int, str | None]] = []

    def get_profile(self) -> dict:
        return {"profile": {"name": "Ada", "email": "ada@example.com", "password": "secret-value"}}

    def list_user_tenants(self) -> dict:
        return {"tenants": [{"id": 747671, "name": "QA", "type": "standard", "is_disabled": False}]}

    def list_credentials(self, tenant_key: str, size: int, from_cursor: str | None) -> dict:
        self.credential_calls.append((tenant_key, size, from_cursor))
        return {
            "next": "page-2",
            "items": [{"id": 9, "identity_name": "ada@example.com", "domain": "example.com", "password": "secret-value"}],
        }


def test_get_profile_returns_the_account():
    result = get_profile_command(FakeAccountClient())
    assert result.outputs_prefix == "Flare.Profile"
    assert result.outputs["email"] == "ada@example.com"


def test_get_profile_reports_a_missing_profile():
    client = FakeAccountClient()
    client.get_profile = dict
    with pytest.raises(Exception, match="Flare did not return a profile."):
        get_profile_command(client)


def test_get_tenants_returns_each_tenant():
    result = get_tenants_command(FakeAccountClient())
    assert result.outputs_prefix == "Flare.Tenant"
    assert result.outputs[0]["id"] == 747671


def test_tenant_records_accepts_one_tenant_object():
    assert tenant_records({"tenants": {"id": 1, "name": "Only"}})[0]["name"] == "Only"


def test_get_credentials_reads_the_requested_tenant():
    client = FakeAccountClient()
    result = get_credentials_command(client, {"tenants": "747671"}, {"tenant_id": "12", "limit": "5", "from": "page-1"})
    assert result.outputs_prefix == "Flare.Credential"
    assert result.outputs[0]["identity_name"] == "ada@example.com"
    assert result.raw_response["next"] == "page-2"
    assert client.credential_calls == [("12", 5, "page-1")]


def test_credential_page_size_rejects_a_limit_above_100():
    with pytest.raises(Exception, match="Credential limit must be between 1 and 100."):
        credential_page_size(101)


def test_build_event_uses_feed_fields_without_full_event():
    event = build_event("17", FEED_ITEM)
    assert event["flare_event_id"] == "driller/driller_github/testbench_source_code_2026-11-05"
    assert event["event_type"] == "driller"
    assert event["severity"] == "high"
    assert event["grouping_id"] == "23077811"
    assert event["grouping_name"] == "testbench.qa.flared.io"
    assert event["flare_url"] == "https://app.flare.io/#/driller/driller_github/testbench_source_code_2026-11-05"
    assert event["event_data"] == ""
    assert event["full_event_type"] == ""
    assert event["_time"] != event["matched_at"]
    assert event["_time"].endswith("Z")


def test_build_event_attaches_data_block():
    event = build_event("17", FEED_ITEM, FULL_EVENT)
    assert event["full_event_type"] == "driller_source_code"
    assert event["source_url"] == "https://github.com/magic-repo-iodummy_url"
    assert event["email"] == "user@example.com"
    assert event["ipv4"] == "203.0.113.10"
    assert "identifiers" not in event["flare_full_event_body"]
    assert "secret-value" in event["flare_full_event_body"]
    full_body = json.loads(event["flare_full_event_body"])
    assert full_body["event_type"] == "driller_source_code"
    assert full_body["data"]["password"] == "secret-value"


def test_build_event_without_identifier_groups_by_event_id():
    feed = {"metadata": {"uid": "event-1", "type": "paste", "severity": "info", "matched_at": "2026-01-01T00:00:00Z"}}
    event = build_event("default", feed, {})
    assert event["grouping_id"] == "event-1"
    assert event["grouping_name"] == "event-1"
    assert event["grouping_key"] == "event-1"
    assert event["flare_tenant_id"] == ""


def test_advance_cursor_replays_a_partial_page():
    state = advance_cursor("cursor-a", "cursor-b", ["event-1"], truncated=True)
    assert state == {"from": "cursor-a", "page_uids": ["event-1"]}


def test_advance_cursor_moves_when_the_page_is_finished():
    state = advance_cursor("cursor-a", "cursor-b", ["event-1"], truncated=False)
    assert state == {"from": "cursor-b", "page_uids": []}


def test_advance_cursor_keeps_the_last_page_for_dedup():
    state = advance_cursor("cursor-a", None, ["event-1"], truncated=False)
    assert state == {"from": "cursor-a", "page_uids": ["event-1"]}


def test_tenant_id_rejects_a_name():
    with pytest.raises(Exception, match="must be a number"):
        tenant_id("acme")


def test_backfill_rejects_more_than_180_days():
    with pytest.raises(Exception, match="180 days"):
        backfill_start("181 days")


class FakeClient:
    def __init__(self, pages: list[dict]):
        self.pages = pages
        self.calls: list[str | None] = []
        self.activity_uids: list[str] = []

    def search_events(self, tenant_key, from_cursor, matched_at_gte, severities, event_types):
        self.calls.append(from_cursor)
        return self.pages[len(self.calls) - 1]

    def get_event(self, tenant_key, uid):
        self.activity_uids.append(uid)
        return {"event_type": "driller_source_code", "data": {"url": "https://example.invalid/item"}}


def test_fetch_stops_inside_a_page_and_replays_the_remainder():
    page = {
        "items": [
            {"metadata": {"uid": "event-1", "severity": "low", "matched_at": "2026-01-01T00:00:00Z"}},
            {"metadata": {"uid": "event-2", "severity": "low", "matched_at": "2026-01-01T00:01:00Z"}},
        ],
        "next": "cursor-b",
    }
    client = FakeClient([page, page])
    first_events, first_state = fetch_tenant_events(client, "17", {}, "1 day", [], [], 1, fetch_full_event=True)
    assert [event["flare_event_id"] for event in first_events] == ["event-1"]
    assert first_state["matched_at_gte"] == "2026-01-01T00:00:00Z"

    second_events, second_state = fetch_tenant_events(client, "17", first_state, "1 day", [], [], 1, fetch_full_event=True)
    assert [event["flare_event_id"] for event in second_events] == ["event-2"]
    assert second_state["matched_at_gte"] == "2026-01-01T00:01:00Z"
    assert client.activity_uids == ["event-1", "event-2"]
    assert first_events[0]["source_url"] == "https://example.invalid/item"
    assert second_events[0]["source_url"] == "https://example.invalid/item"


def test_normalize_event_for_xdm_clears_placeholders():
    record = {
        "ipv4": "0.0.0.0",
        "ipv6": "2001:db8::1",
        "domain": "example.com",
        "flare_url": "https://app.flare.io/#/paste/x",
        "identity_name": "",
        "email": "",
        "username": "",
        "emails": [],
        "usernames": [],
    }
    normalize_event_for_xdm(record)
    assert record["ipv4"] == ""
    assert record["ipv6"] == "2001:db8::1"
    assert record["target_user"] == ""
    assert normalize_ipv4("10.0.0.1") == "10.0.0.1"


def test_target_user_from_leaked_credential_features():
    assert target_user_from_event("", ["user@example.com"], ["alice"]) == "user@example.com"
    event = build_event("747671", leaked_credential_feed(), leaked_credential_full_event())
    assert event["target_user"] == "user@example.com"
    assert event["flare_url"] == "https://app.flare.io/#/leak/source/event-12345"


def test_modeling_xif_maps_target_user_and_url():
    modeling = (
        Path(__file__).resolve().parents[2] / "ModelingRules/FlareExposureModelingRule/FlareExposureModelingRule.xif"
    ).read_text()
    assert 'xdm.target.url = if(flare_url != "", flare_url)' in modeling
    assert 'if(target_user != "", target_user)' in modeling
    assert "coalesce(identity_name, email, username)" not in modeling


def test_correlation_rules_map_issue_fields():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    for name in rules.glob("FlareExposure_*.yml"):
        text = name.read_text()
        # Flare - Alert groups by alert definition, so it shows the definition name instead of an identifier.
        file_name = "alert_definition_name" if name.name == "FlareExposure_FlareAlert.yml" else "summary_identifier"
        assert f"action_file_name: {file_name}" in text
        assert "fw_url_domain: target_url" in text
        assert "action_remote_ip: target_ipv6" in text
        assert "target_url = if(event_count = 1" in text


def test_build_event_keeps_the_instance_tag():
    event = build_event("17", FEED_ITEM, instance_tag="lab-a")
    assert event["flare_instance_tag"] == "lab-a"


def test_fetch_skips_full_event_unless_enabled():
    page = {
        "items": [{"metadata": {"uid": "event-1", "severity": "low", "matched_at": "2026-01-01T00:00:00Z"}}],
        "next": None,
    }
    client = FakeClient([page])
    events, _state = fetch_tenant_events(client, "17", {}, "1 day", [], [], 1, fetch_full_event=False)
    assert events[0]["event_data"] == ""
    assert events[0]["flare_alert_id"] == ""
    assert client.activity_uids == []


def test_fetch_continues_after_the_saved_timestamp():
    page = {
        "items": [{"metadata": {"uid": "event-1", "severity": "low", "matched_at": "2026-01-01T00:00:00Z"}}],
        "next": None,
    }
    client = FakeClient([page])
    events, state = fetch_tenant_events(
        client,
        "17",
        {"matched_at_gte": "2026-01-01T00:00:00Z", "fingerprint": filter_fingerprint([], [])},
        "7 days",
        [],
        [],
        5,
    )
    assert events == []
    assert state["matched_at_gte"] == "2026-01-01T00:00:00Z"


def test_direct_promotion_creates_one_alert_per_event():
    event = build_event("17", FEED_ITEM, instance_tag="Custom-Index-1")
    alerts = events_to_parsed_alerts([event])
    assert len(alerts) == 1
    assert alerts[0]["alert_name"] == "Flare - Custom-Index-1 - High. testbench.qa.flared.io"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["vendor"] == "flare"
    assert alerts[0]["product"] == "events"
    assert alerts[0]["alert_name"] == event["issue_name"]
    assert alerts[0]["description"] == dap_issue_description(event)
    assert "=== Issue Summary ===" in alerts[0]["description"]
    assert "Flare event ID:" in alerts[0]["description"]
    assert "=== Flare table overview (dap) ===" not in alerts[0]["description"]
    assert "Instance: Custom-Index-1" in alerts[0]["description"]
    payload = alert_for_create(alerts[0])
    assert set(payload) <= CREATE_ALERT_ALLOWED_FIELDS
    assert "alert_type" not in payload
    assert "detection_timestamp" not in payload
    if event.get("domain"):
        assert alerts[0].get("dns_query_name") == [event["domain"]]
    else:
        assert alerts[0].get("dns_query_name") in (None, [], [event.get("grouping_name")]) or "dns_query_name" not in alerts[0]
    assert alerts[0]["tags"] == ["flare/dap", "flare/severity/high", "flare/17", "flare/issue_mode/dap"]
    assert alerts[0]["alert_type"] == "Flare Exposure DAP"
    assert "flare/events" not in alerts[0]["tags"]
    assert "flare/alerts" not in alerts[0]["tags"]
    assert "flare/exposure" not in alerts[0]["tags"]
    assert event["flare_event_id"] in alerts[0]["description"]
    assert event["grouping_name"] == "testbench.qa.flared.io"
    assert event["grouping_key"] == "testbench.qa.flared.io"
    assert alerts[0]["host_name"] == "testbench.qa.flared.io"
    assert alerts[0]["os_parent_user_name"] == ["testbench.qa.flared.io"]
    assert "os_actor_effective_username" not in alerts[0]
    assert "actor_effective_username" not in alerts[0]
    assert "agent_hostname" not in alerts[0]
    assert "event_timestamp" not in alerts[0]
    assert alerts[0]["category"] == "Other"
    assert alerts[0]["alert_domain"] == "DOMAIN_SECURITY"
    assert "local_ip" not in alerts[0]


def test_direct_promotion_uses_the_event_ipv4_and_info_severity():
    event = build_event("17", FEED_ITEM, FULL_EVENT, instance_tag="Custom-Index-1")
    event["severity"] = "info"
    alerts = events_to_parsed_alerts([event])
    assert alerts[0]["remote_ip"] == "203.0.113.10"
    assert alerts[0]["severity"] == "Informational"
    assert alerts[0]["alert_name"] == "Flare - Custom-Index-1 - Informational. testbench.qa.flared.io"
    assert alerts[0]["tags"][0] == "flare/dap"
    assert "flare/severity/info" in alerts[0]["tags"]
    description = alerts[0]["description"]
    assert "Flare event ID:" in description
    assert "=== Issue Summary ===" in description
    dap_issue_description(event)
    assert "magicsword-io" in str(event.get("event_data") or "") or event.get("flare_actor_name")


def test_create_alert_strips_correlation_only_link_fields():
    event = build_event("17", FEED_ITEM, instance_tag="lab-dap")
    event["flare_issue_mode"] = "dap"
    parsed = events_to_parsed_alerts([event])[0]
    legacy = alert_for_create(
        {
            **parsed,
            "action_file_name": event["flare_event_id"],
            "user_agent": "lab-dap",
            "fw_url_domain": "https://example.test",
        }
    )
    assert "action_file_name" not in legacy
    assert "user_agent" not in legacy
    assert "fw_url_domain" not in legacy
    assert event["flare_event_id"] in parsed["description"]


def test_dap_issue_description_includes_flare_issue_mode():
    event = build_event("17", FEED_ITEM, instance_tag="lab")
    event["flare_issue_mode"] = "dap"
    text = dap_issue_description(event)
    assert text.startswith("=== Issue Summary ===")
    assert "Flare Issue Mode : Direct Alert Promotion" in text.split("\n", 3)[1]


def test_issue_description_includes_flare_issue_mode_for_correlation_rows():
    event = build_event("17", FEED_ITEM, instance_tag="lab")
    event["flare_issue_mode"] = "correlation"
    description = issue_description(event)
    assert description.split("\n", 1)[0] == "Flare Issue Mode : Correlation"


def test_dap_issue_summary_description_unpacks_typed_preview_rows():
    event = build_event("17", FEED_ITEM, FULL_EVENT, instance_tag="lab")
    event["flare_issue_mode"] = "dap"
    text = dap_issue_description(event)
    assert "=== Issue Summary ===" in text
    assert "Flare event ID:" in text
    assert "=== Event details ===" in text
    rows = dap_typed_summary_table_rows(event)
    if rows:
        assert rows[0][0] in text or rows[0][1] in text


def test_dap_issue_description_is_concise_and_layout_tables_live_on_event():
    event = build_event("17", FEED_ITEM, FULL_EVENT, instance_tag="lab")
    event["flare_issue_mode"] = "dap"
    event["event_data"] = json.dumps({"title": "t", "url": "https://example.test"})
    text = dap_issue_description(event)
    assert text.startswith("=== Issue Summary ===")
    assert "Flare event ID:" in text
    assert "=== Flare table overview (dap) ===" not in text
    assert "=== Raw Event Log (event_data) ===" not in text
    assert '"title": "t"' in str(event.get("event_data") or "")
    assert "Flare Issue Mode : Direct Alert Promotion" in text


def test_dap_issue_description_keeps_writeback_sentence():
    event = build_event("17", FEED_ITEM, FULL_EVENT, instance_tag="lab")
    text = dap_issue_description(event)
    assert text.endswith("Flare high event driller/driller_github/testbench_source_code_2026-11-05 (driller)")
    assert issue_description(event) != text


def leaked_credential_feed() -> dict:
    return {
        "metadata": {
            "uid": "leak/source/event-12345",
            "type": "valid_credential",
            "severity": "high",
            "matched_at": "2026-11-05T05:03:37Z",
            "flare_url": "https://app.flare.io/#/leak/source/event-12345",
        },
        "identifiers": [{"id": 11, "name": "user@example.com"}],
    }


def leaked_credential_full_event() -> dict:
    return {
        "metadata": {"uid": "leak/source/event-12345", "severity": "high"},
        "data": {"features": {"domains": ["Example.COM"], "emails": ["user@example.com"]}},
    }


def test_issue_presentation_is_the_same_for_every_ingestion_mode():
    event = build_event("747671", leaked_credential_feed(), leaked_credential_full_event(), instance_tag="Production")
    via_alert = build_event(
        "747671",
        leaked_credential_feed(),
        leaked_credential_full_event(),
        alert={"id": 9, "name": "Saved alert"},
        instance_tag="Production",
    )
    event_tags_before_promotion = list(event["issue_tags"])
    promoted = events_to_parsed_alerts([dict(event)])[0]
    expected_name = "Flare - Production - High. Leaked Credentials. user@example.com"
    assert event["issue_name"] == expected_name
    assert via_alert["issue_name"] == expected_name
    assert promoted["alert_name"] == expected_name
    assert promoted["description"] == dap_issue_description(dict(event))
    assert event["issue_description"] == via_alert["issue_description"]
    assert event_tags_before_promotion == [
        "flare/events",
        "flare/category/leaked-credentials",
        "flare/severity/high",
        "flare/747671",
        "flare/issue_mode/correlation",
    ]
    assert via_alert["issue_tags"][0] == "flare/alerts"
    assert via_alert["issue_tags"][1:] == event_tags_before_promotion[1:]
    assert promoted["tags"][0] == "flare/dap"
    assert "flare/issue_mode/dap" in promoted["tags"]
    assert event["grouping_name"] == "user@example.com"
    assert event["grouping_key"] == "user@example.com"
    assert promoted["host_name"] == "user@example.com"
    api_payload = alert_for_create(promoted)
    assert api_payload["tags"] == "flare," + ",".join(promoted["tags"])
    assert "flare/dap" in api_payload["tags"].split(",")
    assert "flare/exposure" not in event_tags_before_promotion + via_alert["issue_tags"] + promoted["tags"]
    assert not any(tag.startswith("flare/domain/") for tag in promoted["tags"])


def test_issue_description_omits_empty_fields_and_keeps_the_event_id():
    event = build_event("default", leaked_credential_feed(), instance_tag="lab-a")
    description = event["issue_description"]
    assert "Valid credential:" in description
    assert "Severity: High" in description
    assert "Status:" in description
    assert "Matched identifiers: user@example.com" in description
    assert "Flare event ID: leak/source/event-12345" in description
    assert "View in Flare:" in description
    assert "Domain:" not in description
    assert "Tenant:" not in description
    assert "null" not in description.lower()
    assert "undefined" not in description.lower()
    assert description.endswith("Flare high event leak/source/event-12345 (valid_credential)")
    assert event_ids_from_alerts([{"description": description}]) == ["leak/source/event-12345"]
    assert "flare/747671" not in event["issue_tags"]
    assert event["issue_tags"][0] == "flare/events"


def test_issue_name_falls_back_to_the_event_id_and_known_categories():
    feed = {
        "metadata": {
            "uid": "service/example/2026-11-22",
            "type": "service",
            "severity": "low",
            "matched_at": "2026-01-01T00:00:00Z",
        }
    }
    event = build_event("default", feed, instance_tag="lab-a")
    assert event["grouping_name"] == "service/example/2026-11-22"
    assert event["issue_name"] == "Flare - lab-a - Low. Open Web. service/example/2026-11-22"
    assert "flare/category/open-web" in event["issue_tags"]
    lookalike = build_event(
        "17",
        {
            "metadata": {
                "uid": "lookalike-1",
                "type": "lookalike_discovery",
                "severity": "critical",
                "matched_at": "2026-01-01T00:00:00Z",
            },
            "identifiers": [{"id": 1, "name": "example-domain.com"}],
        },
        instance_tag="lab-a",
    )
    assert lookalike["issue_name"] == "Flare - lab-a - Critical. Look-alike Domains. example-domain.com"
    assert "flare/category/look-alike-domains" in lookalike["issue_tags"]
    illicit = build_event(
        "17",
        {
            "metadata": {"uid": "listing-1", "type": "listing", "severity": "medium", "matched_at": "2026-01-01T00:00:00Z"},
            "identifiers": [{"id": 2, "name": "alphabet_market"}],
        },
        instance_tag="lab-a",
    )
    assert illicit["issue_name"] == "Flare - lab-a - Medium. Illicit Networks. alphabet_market"
    assert "flare/category/illicit-networks" in illicit["issue_tags"]
    assert issue_name({"severity": "", "event_type": "", "grouping_name": "", "flare_instance_tag": ""}) == "Flare"
    assert issue_description({"flare_event_id": "", "event_type": ""}) == ""
    assert issue_tags({"event_type": "paste", "severity": "info"}, "events") == [
        "flare/events",
        "flare/category/open-web",
        "flare/severity/info",
        "flare/issue_mode/correlation",
    ]


def test_correlation_rules_use_the_shared_name_and_keep_grouping():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    expected_severity: dict[str, tuple[str, list[str], str]] = {
        "FlareExposure_Critical.yml": ("SEV_050_CRITICAL", ["critical"], "Critical Events"),
        "FlareExposure_High.yml": ("SEV_040_HIGH", ["high"], "High Events"),
        "FlareExposure_Medium.yml": ("SEV_030_MEDIUM", ["medium"], "Medium Events"),
        # One rule covers low and info, and takes the issue severity from the highest event in the group.
        "FlareExposure_Low.yml": ("User Defined", ["low", "info"], "Low and Info Events"),
    }
    modeling = (rules.parent / "ModelingRules/FlareExposureModelingRule/FlareExposureModelingRule.xif").read_text()
    assert "xdm.alert.name = coalesce(issue_name" in modeling
    assert "xdm.event.description = coalesce(event_description, issue_description)" in modeling
    assert "xdm.event.tags" not in modeling
    assert "xdm.target.resource.name = grouping_name" in modeling
    assert "xdm.target.resource.id = grouping_id" in modeling
    assert "Fetch via alert" not in modeling
    layout = json.loads((rules.parent / "LayoutRules/Flare_Event_Layout_Rule.json").read_text())
    clauses = layout["alerts_filter"]["filter"]["AND"]
    search_fields = {item["SEARCH_FIELD"] for item in clauses}
    assert "alert_name" in search_fields
    assert "alert_description" in search_fields
    matched = {item["SEARCH_VALUE"] for item in clauses}
    assert matched == {"Flare - Event", "Direct Alert Promotion"}
    assert "flare/exposure" not in json.dumps(layout)
    assert layout["layout_id"] == "Flare_Event"
    assert layout["id"] == "Flare_Event_Layout_Rule"
    event_layout = json.loads((rules.parent / "Layouts/layoutscontainer-Flare_Event.json").read_text())
    assert event_layout["id"] == "Flare_Event"
    incident_type = json.loads((rules.parent / "IncidentTypes/incidenttype-Flare_Issue.json").read_text())
    assert incident_type["layout"] == "Flare_Event"
    for filename, (severity, query_severities, rule_label) in expected_severity.items():
        text = (rules / filename).read_text()
        assert f"alert_name: Flare - {rule_label} - $xdm.observer.name" in text
        assert "alert_description: $event_description" in text
        assert "actor_effective_username: xdm.target.resource.name" in text
        assert "suppression_fields: xdm.target.resource.name|xdm.observer.name" in text
        assert "values(xdm.event.id) as event_ids" in text
        assert "by xdm.target.resource.name, xdm.observer.name" in text
        for query_severity in query_severities:
            assert f'xdm.alert.severity = "{query_severity}"' in text
        assert "xdm.target.resource.name = $xdm.target.resource.name" in text
        assert f"\nseverity: {severity}\n" in text
        assert "flare/exposure" not in text


def test_flare_event_correlation_rule_targets_tenant_feed_dap_rows():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    text = (rules / "FlareExposure_FlareEvent.yml").read_text()
    assert "\nname: Flare - Event\n" in text
    assert 'coalesce(xdm.event.outcome, "") = "dap"' in text
    assert 'coalesce(xdm.event.operation_sub_type, "") = ""' in text
    assert "actor_effective_username: summary_identifier" in text
    assert "by xdm.event.id, xdm.observer.name" in text
    assert "suppression_fields: xdm.event.id|xdm.observer.name" in text
    assert "values(xdm.event.id) as event_ids" in text
    assert "alert_name: Flare - Event - $xdm.observer.name - $xdm.event.id" in text
    # The event id sentence used by write-back is in the stored description, so the rule must pass it through.
    assert "max(xdm.event.description) as event_description" in text
    assert "max(issue_name)" not in text


def test_flare_alert_correlation_rule_targets_alert_definition_dap_rows():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    text = (rules / "FlareExposure_FlareAlert.yml").read_text()
    assert "\nname: Flare - Alert\n" in text
    assert 'coalesce(xdm.event.outcome, "") = "dap"' in text
    assert 'coalesce(xdm.event.operation_sub_type, "") != ""' in text
    assert "by xdm.event.operation_sub_type, xdm.observer.name" in text
    assert "values(xdm.event.id) as event_ids" in text
    assert "suppression_fields: xdm.event.operation_sub_type|xdm.observer.name" in text
    assert "alert_name: Flare - Alert - $xdm.observer.name - $alert_definition_name" in text
    assert "actor_effective_username: summary_identifier" in text
    assert "flare_alert_id" not in text
    # One issue covers many events, so the rule builds a group summary instead of reusing one event's text.
    assert 'alter event_description = concat("Flare Exposure Summary"' in text
    assert "Flare Issue Mode : Direct Alert Promotion" in text
    identifier_rules = (rules / "FlareExposure_High.yml").read_text()
    assert 'coalesce(xdm.event.outcome, "") != "dap"' in identifier_rules


def test_dap_uses_create_alert_only_for_events_feed():
    assert not dap_uses_create_alert({"enable_direct_alert_promotion": True, "fetch_alerts": True})
    assert not dap_uses_create_alert({"enable_direct_alert_promotion": True, "fetch_alerts": False})
    assert not dap_uses_create_alert({"enable_direct_alert_promotion": False, "fetch_alerts": True})


def test_require_xsiam_skipped_for_fetch_via_alerts_dap():
    require_xsiam_settings(
        {
            "enable_direct_alert_promotion": True,
            "fetch_alerts": True,
            "xsiam_url": "",
            "xsiam_api_key": "",
            "xsiam_api_key_id": "",
        }
    )


def test_require_instance_tag_rejects_a_blank_value():
    from FlareExposureEventCollector import require_instance_tag

    assert require_instance_tag({"instance_tag": " lab-a "}) == "lab-a"
    with pytest.raises(DemistoException, match="Instance tag is required"):
        require_instance_tag({})
    with pytest.raises(DemistoException, match="Instance tag is required"):
        require_instance_tag({"instance_tag": "   "})


def test_test_module_alerts_dap_without_xsiam_credentials(monkeypatch):
    class MinimalClient:
        def list_alerts(self, tenant_key, from_cursor):
            return {"items": [], "next": None}

    assert (
        run_test_module(
            MinimalClient(),
            {
                "api_key": "flare-test-key",
                "instance_tag": "lab-a",
                "enable_direct_alert_promotion": True,
                "fetch_alerts": True,
                "tenants": "17",
                "xsiam_url": "",
                "xsiam_api_key": "",
                "xsiam_api_key_id": "",
            },
        )
        == "ok"
    )


def test_validate_configuration_initial_backfill_and_fetch_events_requirements(monkeypatch):
    from datetime import datetime, timedelta
    from FlareExposureEventCollector import validate_fetch_ingestion_configuration

    captured_backfills: list[str] = []

    def fake_parse_date_range(val, date_format=None):
        captured_backfills.append(val)
        if val == "not-a-date":
            raise ValueError("invalid date range")
        return ("2026-12-01T00:00:00Z", "2026-12-15T00:00:00Z")

    monkeypatch.setattr("FlareExposureEventCollector.parse_date_range", fake_parse_date_range)
    monkeypatch.setattr(
        "FlareExposureEventCollector.arg_to_datetime",
        lambda _s: datetime.now(UTC) - timedelta(days=10),
    )

    # Blank first_fetch defaults to "30 days"; empty severity/category allowed when isFetchEvents is false
    validate_fetch_ingestion_configuration({"api_key": "k", "instance_tag": "lab-a", "first_fetch": "", "isFetchEvents": False})
    assert captured_backfills[-1] == "30 days"

    with pytest.raises(DemistoException, match="Instance tag is required"):
        validate_fetch_ingestion_configuration({"api_key": "k", "first_fetch": "", "isFetchEvents": False})

    # Reject "0 days", negative durations, and invalid values
    for bad in ("0 days", "0", "-5 days", "not-a-date"):
        with pytest.raises(DemistoException):
            validate_fetch_ingestion_configuration({"api_key": "k", "instance_tag": "lab-a", "first_fetch": bad})

    # When isFetchEvents is enabled, require at least one severity and one category
    with pytest.raises(DemistoException, match="At least one Flare severity"):
        validate_fetch_ingestion_configuration(
            {
                "api_key": "k",
                "instance_tag": "lab-a",
                "isFetchEvents": True,
                "severity": [],
                "event_types": ["Open Web — Pastes (open_web.paste)"],
            }
        )

    with pytest.raises(DemistoException, match="At least one Flare category"):
        validate_fetch_ingestion_configuration(
            {"api_key": "k", "instance_tag": "lab-a", "isFetchEvents": True, "severity": ["High"], "event_types": []}
        )

    # Succeeds when both severity and category are selected
    validate_fetch_ingestion_configuration(
        {
            "api_key": "k",
            "instance_tag": "lab-a",
            "isFetchEvents": True,
            "severity": ["High", "Critical"],
            "event_types": ["Open Web — Pastes (open_web.paste)"],
        }
    )


def test_token_request_uses_the_flare_api_key_header():
    client = Client("https://api.flare.io", "flare-key", True, False)
    captured: dict = {}

    def fake_http(**kwargs):
        captured.update(kwargs)
        return {"token": "issued"}

    client._http_request = fake_http  # type: ignore[method-assign]
    assert client.token_for("747671") == "issued"
    assert captured["headers"]["Authorization"] == "flare-key"
    assert captured["headers"]["User-Agent"] == USER_AGENT
    assert captured["headers"]["Accept"] == "application/json"
    assert captured["json_data"] == {"tenant_id": 747671}


def test_create_alert_drops_fields_the_api_rejects():
    polluted = {
        "alert_name": "Flare - High",
        "host_name": "testbench.qa.flared.io",
        "os_actor_effective_username": ["testbench.qa.flared.io"],
        "event_timestamp": 1793855017534,
        "detection_timestamp": 1793855017534,
        "flare_event_id": "driller/driller_github/event-1",
        "alert_type": "Flare Exposure DAP",
        "agent_hostname": "testbench.qa.flared.io",
        "actor_effective_username": "testbench.qa.flared.io",
    }
    polluted.update({field: "reject-me" for field in CREATE_ALERT_CORRELATION_ONLY_FIELDS})
    cleaned = alert_for_create(polluted)
    assert cleaned == {
        "alert_name": "Flare - High",
        "host_name": "testbench.qa.flared.io",
        "os_parent_user_name": ["testbench.qa.flared.io"],
    }
    assert not (set(cleaned) & CREATE_ALERT_CORRELATION_ONLY_FIELDS)


def test_create_alert_wire_payload_uses_only_allowed_fields():
    event = build_event("17", FEED_ITEM, FULL_EVENT, instance_tag="allowlist")
    wire = alert_for_create(events_to_parsed_alerts([event])[0])
    assert set(wire) <= CREATE_ALERT_ALLOWED_FIELDS
    assert CREATE_ALERT_CORRELATION_ONLY_FIELDS.isdisjoint(wire)


SAMPLE_ALERT_UUID = "0b70d7d5-3a7c-4024-9009-d0222f0c5fd3"


def test_alert_for_create_serializes_tags_dns_and_users():
    event = build_event("17", FEED_ITEM, instance_tag="lab")
    parsed = events_to_parsed_alerts([event])[0]
    payload = alert_for_create(parsed)
    assert payload["tags"] == "flare,flare/dap,flare/severity/high,flare/17,flare/issue_mode/dap"
    assert payload["tags"].count("flare/dap") == 1
    assert payload["os_parent_user_name"] == [parsed["host_name"]]
    assert "flare_event_id" not in payload
    assert "event_timestamp" not in payload


def test_alert_for_create_omits_optional_fields_and_normalizes_legacy_pending():
    sparse = alert_for_create({"alert_name": "Flare", "vendor": "flare", "product": "events"})
    assert "dns_query_name" not in sparse
    assert "remote_ip" not in sparse
    assert "tags" not in sparse
    legacy = alert_for_create(
        {
            "alert_name": "Flare",
            "tags": ["flare/dap", "flare/severity/high"],
            "dns_query_name": "legacy.example",
            "os_parent_user_name": "legacy-user",
        }
    )
    assert legacy["tags"] == "flare,flare/dap,flare/severity/high"
    assert legacy["dns_query_name"] == ["legacy.example"]
    assert legacy["os_parent_user_name"] == ["legacy-user"]


def test_create_alerts_request_body_uses_request_data_alert():
    event = build_event("17", FEED_ITEM, instance_tag="lab")
    alert = events_to_parsed_alerts([event])[0]
    wrapped = {"request_data": {"alert": alert_for_create(alert)}}
    assert set(wrapped.keys()) == {"request_data"}
    assert set(wrapped["request_data"].keys()) == {"alert"}
    assert wrapped["request_data"]["alert"]["alert_name"] == event["issue_name"]
    assert wrapped["request_data"]["alert"]["vendor"] == "flare"


def test_create_alerts_wraps_each_alert():
    client = XsiamClient("https://example.test", "key", "1", True, False)
    assert client._headers["Authorization"] == "key"
    assert client._headers["x-xdr-auth-id"] == "1"
    assert client._headers["Content-Type"] == "application/json"
    assert client._headers["User-Agent"] == USER_AGENT
    captured: dict = {}

    def fake_http(**kwargs):
        captured.update(kwargs)
        return {"reply": SAMPLE_ALERT_UUID}

    client._http_request = fake_http  # type: ignore[method-assign]
    client.create_alerts([{"alert_name": "Flare - High", "vendor": "flare"}])
    assert captured["url_suffix"] == "/public_api/v1/alerts/create_alert"
    assert captured["json_data"] == {"request_data": {"alert": {"alert_name": "Flare - High", "vendor": "flare"}}}


def test_direct_promotion_requires_xsiam_credentials():
    with pytest.raises(Exception, match="XSIAM server URL"):
        promotion_settings({"enable_direct_alert_promotion": True})


def test_xsiam_client_from_params_builds_external_client():
    params = {
        "xsiam_url": "https://xsiam.example",
        "xsiam_api_key": "key",
        "xsiam_api_key_id": "3",
    }
    client = xsiam_client_from_params(params)
    assert isinstance(client, XsiamClient)
    assert client._base_url == "https://xsiam.example"
    assert client._headers["Authorization"] == "key"
    assert client._headers["x-xdr-auth-id"] == "3"


def test_reset_fetches_the_backfill_again():
    page = {
        "items": [
            {"metadata": {"uid": "event-1", "severity": "low", "matched_at": "2026-11-16T05:00:00Z"}},
            {"metadata": {"uid": "event-2", "severity": "high", "matched_at": "2026-11-16T06:00:00Z"}},
        ],
        "next": None,
    }
    client = FakeClient([page, page, page])
    params = {"tenants": "17", "first_fetch": "7 days"}
    first_state, first_events = fetch_events(client, {}, params, 5)
    assert [event["flare_event_id"] for event in first_events] == ["event-1", "event-2"]

    continued_state, continued_events = fetch_events(client, first_state, params, 5)
    assert continued_events == []
    assert continued_state["last_matched_at"] == "2026-11-16T06:00:00Z"

    reset_state, reset_events = fetch_events(client, {}, params, 5)
    assert [event["flare_event_id"] for event in reset_events] == ["event-1", "event-2"]
    assert reset_state["last_matched_at"] == "2026-11-16T06:00:00Z"


def test_fetch_events_records_the_checkpoint_and_instance_tag():
    page = {
        "items": [{"metadata": {"uid": "event-9", "severity": "low", "matched_at": "2026-11-08T00:00:00Z"}}],
        "next": None,
    }
    client = FakeClient([page])
    state, events = fetch_events(client, {}, {"tenants": "17", "first_fetch": "7 days", "instance_tag": "lab-a"}, 5)
    assert events[0]["flare_instance_tag"] == "lab-a"
    assert state["last_matched_at"] == "2026-11-08T00:00:00Z"
    assert state["tenants"]["17"]["matched_at_gte"] == "2026-11-08T00:00:00Z"
    assert "seen_uids" not in state


SAVED_ALERT = {
    "id": 436059,
    "name": "test ",
    "feed_definition": {"type": "identifier", "id": 23077811},
    "search_types": ["service", "leak"],
    "risks": [5],
}


def test_category_labels_expand_to_search_types():
    illicit = category_types(["Illicit Networks"])
    assert illicit == [
        "listing",
        "forum_content",
        "blog_content",
        "profile",
        "chat_message",
        "ransomleak",
        "infected_devices",
        "financial_data",
    ]
    assert category_types(["illicit_networks.listing"]) == ["listing"]
    assert category_types(["open_web.paste"]) == ["paste"]
    assert "service" in category_types(["Open Web"])
    assert category_types(["Leaked Credentials"]) == [
        "leak",
        "valid_credential",
        "invalid_credential",
        "mitigated_credential",
    ]
    assert category_types(["leaks.valid_credential"]) == ["valid_credential"]
    assert category_types(["Look-alike Domains"]) == ["lookalike_discovery"]
    assert category_types(["lookalike_discovery.lookalike_discovery"]) == ["lookalike_discovery"]
    assert category_types([]) == []


EVENT_TYPE_OPTIONS = [
    ("Illicit Networks — Market (illicit_networks.listing)", "illicit_networks.listing", ["listing"]),
    ("Illicit Networks — Forum Posts (illicit_networks.forum_content)", "illicit_networks.forum_content", ["forum_content"]),
    ("Illicit Networks — Blog Posts (illicit_networks.blog_content)", "illicit_networks.blog_content", ["blog_content"]),
    ("Illicit Networks — Profiles (illicit_networks.profile)", "illicit_networks.profile", ["profile"]),
    ("Illicit Networks — Chats (illicit_networks.chat_message)", "illicit_networks.chat_message", ["chat_message"]),
    ("Illicit Networks — Ransom Leaks (illicit_networks.ransomleak)", "illicit_networks.ransomleak", ["ransomleak"]),
    (
        "Illicit Networks — Infected Devices (illicit_networks.infected_devices)",
        "illicit_networks.infected_devices",
        ["infected_devices"],
    ),
    (
        "Illicit Networks — Financial Data (illicit_networks.financial_data)",
        "illicit_networks.financial_data",
        ["financial_data"],
    ),
    ("Open Web — Pastes (open_web.paste)", "open_web.paste", ["paste"]),
    ("Open Web — Web Accounts (open_web.social_media)", "open_web.social_media", ["social_media"]),
    ("Open Web — Source Code (open_web.source_code)", "open_web.source_code", ["source_code"]),
    ("Open Web — Google (open_web.google)", "open_web.google", ["google"]),
    ("Open Web — Hosts (open_web.service)", "open_web.service", ["service"]),
    ("Open Web — Buckets (open_web.buckets)", "open_web.buckets", ["buckets"]),
    ("Leaked Credentials — Leaks (leaks.leak)", "leaks.leak", ["leak"]),
    ("Leaked Credentials — Valid Credentials (leaks.valid_credential)", "leaks.valid_credential", ["valid_credential"]),
    (
        "Leaked Credentials — Invalid Credentials (leaks.invalid_credential)",
        "leaks.invalid_credential",
        ["invalid_credential"],
    ),
    (
        "Leaked Credentials — Mitigated Credentials (leaks.mitigated_credential)",
        "leaks.mitigated_credential",
        ["mitigated_credential"],
    ),
    (
        "Look-alike Domains (lookalike_discovery.lookalike_discovery)",
        "lookalike_discovery.lookalike_discovery",
        ["lookalike_discovery"],
    ),
]


@pytest.mark.parametrize("label,identifier,api_types", EVENT_TYPE_OPTIONS)
def test_event_type_option_labels_map_to_api_filters(label, identifier, api_types):
    assert event_type_identifier(label) == identifier
    assert parse_event_type_filters([label]) == api_types


def test_event_type_filters_combine_multiple_subtype_selections():
    selected = [
        "Illicit Networks — Market (illicit_networks.listing)",
        "Open Web — Pastes (open_web.paste)",
        "Leaked Credentials — Valid Credentials (leaks.valid_credential)",
    ]
    assert parse_event_type_filters(selected) == ["listing", "paste", "valid_credential"]


def test_event_type_filters_preserve_legacy_values():
    assert parse_event_type_filters(["illicit_networks.listing", "Open Web"]) == category_types(
        ["illicit_networks.listing", "Open Web"]
    )


def test_event_type_filters_with_empty_selection_ingest_all_types():
    assert parse_event_type_filters([]) == []
    assert parse_event_type_filters(None) == []


def test_event_type_filters_reject_display_labels_without_identifiers(monkeypatch):
    warnings: list[str] = []

    def capture_warning(message):
        warnings.append(message)

    monkeypatch.setattr(
        "FlareExposureEventCollector.write_log",
        lambda level, message: capture_warning(message) if level == "warning" else None,
    )
    assert parse_event_type_filters(["Illicit Networks — Market"]) == []
    assert warnings


def test_fetch_events_passes_parsed_event_types_to_search():
    captured: list[list[str]] = []

    class FilteringClient(FakeClient):
        def search_events(self, tenant_key, from_cursor, matched_at_gte, severities, event_types):
            captured.append(list(event_types))
            return {"items": [], "next": None}

    client = FilteringClient([{"items": [], "next": None}])
    fetch_events(
        client,
        {},
        {
            "tenants": "17",
            "first_fetch": "7 days",
            "event_types": [
                "Illicit Networks — Market (illicit_networks.listing)",
                "Open Web — Pastes (open_web.paste)",
            ],
        },
        5,
    )
    assert captured == [["listing", "paste"]]


SEVERITY_OPTIONS = [
    ("Info (info)", "info"),
    ("Low (low)", "low"),
    ("Medium (medium)", "medium"),
    ("High (high)", "high"),
    ("Critical (critical)", "critical"),
]


@pytest.mark.parametrize("label,canonical", SEVERITY_OPTIONS)
def test_severity_option_labels_extract_canonical_values(label, canonical):
    assert severity_identifier(label) == canonical
    assert parse_severity_filters([label]) == [canonical]


def test_severity_filters_combine_multiple_selections():
    selected = ["Info (info)", "High (high)", "Critical (critical)"]
    assert parse_severity_filters(selected) == ["info", "high", "critical"]


def test_severity_filters_preserve_legacy_values():
    assert parse_severity_filters(["info", "high"]) == ["info", "high"]
    assert parse_severity_filters(["High"]) == ["high"]


def test_severity_filters_with_empty_selection_ingest_all_severities():
    assert parse_severity_filters([]) == []
    assert parse_severity_filters(None) == []


def test_severity_filters_reject_invalid_values(monkeypatch):
    warnings: list[str] = []

    monkeypatch.setattr(
        "FlareExposureEventCollector.write_log",
        lambda level, message: warnings.append(message) if level == "warning" else None,
    )
    assert parse_severity_filters(["High (severe)"]) == []
    assert parse_severity_filters(["Information"]) == []
    assert warnings


def test_fetch_events_passes_parsed_severities_to_search():
    captured: list[list[str]] = []

    class SeverityClient(FakeClient):
        def search_events(self, tenant_key, from_cursor, matched_at_gte, severities, event_types):
            captured.append(list(severities))
            return {"items": [], "next": None}

    client = SeverityClient([{"items": [], "next": None}])
    fetch_events(
        client,
        {},
        {"tenants": "17", "first_fetch": "7 days", "severity": ["Medium (medium)", "Critical (critical)"]},
        5,
    )
    assert captured == [["medium", "critical"]]


def test_alert_search_uses_saved_categories_severities_and_backfill():
    filters = alert_search_filters(SAVED_ALERT, "2026-11-03T00:00:00Z")
    assert filters == {
        "matched_at": {"gte": "2026-11-03T00:00:00Z"},
        "type": ["service", "leak"],
        "severity": ["critical"],
    }


def test_alert_search_omits_severity_when_the_alert_includes_every_risk():
    alert = {**SAVED_ALERT, "risks": [1, 2, 3, 4, 5], "search_types": []}
    filters = alert_search_filters(alert, "2026-11-03T00:00:00Z")
    assert filters == {"matched_at": {"gte": "2026-11-03T00:00:00Z"}}


class AlertClient:
    def __init__(self):
        self.alert_calls: list[dict] = []

    def list_alerts(self, tenant_key, from_cursor):
        if from_cursor:
            return {"items": [], "next": None}
        return {"items": [SAVED_ALERT], "next": "page-2"}

    def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
        self.alert_calls.append(
            {
                "alert_id": alert["id"],
                "from": from_cursor,
                "matched_at_gte": matched_at_gte,
                "types": list(alert.get("search_types") or []),
            }
        )
        return {
            "items": [{"metadata": {"uid": "alert-event-1", "severity": "critical", "matched_at": "2026-11-05T00:00:00Z"}}],
            "next": None,
        }

    def get_event(self, tenant_key, uid):
        raise AssertionError(uid)


def test_fetch_alerts_does_not_read_the_tenant_feed():
    client = AlertClient()

    def search_events(*_args, **_kwargs):
        raise AssertionError("tenant feed search must not run")

    client.search_events = search_events  # type: ignore[method-assign]
    _state, events = fetch_events(
        client,
        {},
        {
            "tenants": "747671",
            "fetch_alerts": True,
            "severity": ["info"],
            "event_types": ["paste"],
            "first_fetch": "3 days",
        },
        10,
    )
    assert client.alert_calls
    assert events[0]["flare_alert_id"] == "436059"
    assert events[0]["flare_alert_name"] == "test"


def test_fetch_alerts_ignores_instance_filters_and_tags_the_alert():
    client = AlertClient()
    _state, events = fetch_saved_alerts(
        client,
        {},
        {"tenants": "747671", "severity": ["info"], "event_types": ["paste"], "first_fetch": "3 days"},
        10,
    )
    assert len(client.alert_calls) == 2
    assert {tuple(call["types"]) for call in client.alert_calls} == {("service",), ("leak",)}
    assert events[0]["flare_alert_id"] == "436059"
    assert events[0]["flare_alert_name"] == "test"
    assert events[0]["grouping_name"] == "alert-event-1"


def test_fetch_alerts_skips_a_disabled_alert():
    disabled = {**SAVED_ALERT, "id": 437914, "identifier_scope": {"name": "scatterholt.com", "is_disabled": True}}

    class DisabledAlertClient(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [SAVED_ALERT, disabled], "next": None}

    client = DisabledAlertClient()
    _state, events = fetch_saved_alerts(client, {}, {"tenants": "747671", "first_fetch": "3 days"}, 10)
    assert [call["alert_id"] for call in client.alert_calls] == [436059, 436059]
    assert [event["flare_alert_id"] for event in events] == ["436059"]


def test_fetch_alerts_continues_after_one_category_search_fails():
    failing = {**SAVED_ALERT, "id": 999, "name": "failing", "search_types": ["service"]}
    working = {**SAVED_ALERT, "id": 1000, "name": "working", "search_types": ["leak"]}

    class MixedAlertClient(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [failing, working], "next": None}

        def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
            if alert["id"] == 999:
                raise DemistoException("HTTP 400 invalid filter")
            return super().search_alert_events(tenant_key, alert, from_cursor, matched_at_gte)

    client = MixedAlertClient()
    _state, events = fetch_saved_alerts(client, {}, {"tenants": "747671", "first_fetch": "3 days"}, 10)
    assert [event["flare_alert_id"] for event in events] == ["1000"]
    assert len(events) == 1


def test_fetch_alerts_summary_counts_definitions_and_deduplication():
    next_run, events = fetch_events(
        AlertClient(),
        {},
        {"tenants": "747671", "fetch_alerts": True, "first_fetch": "3 days"},
        10,
    )
    assert len(events) == 1
    stats = next_run["_ingestion_stats"]
    assert stats["alert_definitions_retrieved"] == 1
    assert stats["alert_definitions_enabled"] == 1
    assert stats["unique_events"] == 1
    # service and leak each return the same uid; collapse merges them once per cycle.
    assert stats["duplicate_events_merged"] == 1


def test_event_ids_come_from_direct_and_correlation_descriptions():
    event_id = "document/cactus_blog/testbench_ransomware_2026-11-14"
    alerts = [
        {"description": f"Direct alert promotion. Flare critical event {event_id} (document) matched identifier x."},
        {"description": "Flare high event listing/alphabet_market/testbench_listing_2026-11-14 (listing) matched identifier y."},
        {
            "description": (
                "Fetch via alert test. Flare low event "
                "service/driller_shodan/testbench.qa.flared.io/2026-11-22 (service) "
                "matched identifier testbench.qa.flared.io. Instance Flare_instance_tag_7."
            )
        },
    ]
    assert event_ids_from_alerts(alerts) == [
        event_id,
        "listing/alphabet_market/testbench_listing_2026-11-14",
        "service/driller_shodan/testbench.qa.flared.io/2026-11-22",
    ]


def test_remediate_batches_hold_ten_event_ids():
    uids = [f"event-{index}" for index in range(11)]
    batches = remediate_batches(uids)
    assert len(batches) == 2
    assert batches[0]["action"] == {"type": "remediate"}
    assert len(batches[0]["targets"]) == 10
    assert batches[1]["targets"] == [{"uid": "event-10"}]


def test_alert_fetch_continues_from_the_category_timestamp():
    client = AlertClient()
    state_key = "747671:436059"
    _state, events = fetch_saved_alerts(
        client,
        {
            "global_time": "2026-11-01T00:00:00Z",
            "alerts": {state_key: {"categories": {"service": "2026-11-05T00:00:00Z", "leak": "2026-11-05T00:00:00Z"}}},
        },
        {"tenants": "747671", "first_fetch": "7 days", "instance_tag": "lab-a"},
        10,
    )
    assert {tuple(call["types"]): call["matched_at_gte"] for call in client.alert_calls} == {
        ("service",): "2026-11-05T00:00:00Z",
        ("leak",): "2026-11-05T00:00:00Z",
    }
    assert events == []


def test_new_alert_starts_at_the_global_timestamp(monkeypatch):
    demisto.setIntegrationContext({})
    sent: list[str] = []

    def track_send(events, vendor, product, **_kwargs):
        sent.append(events[0]["flare_event_id"])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    client = AlertClient()
    params = {"tenants": "747671", "fetch_alerts": True, "first_fetch": "7 days"}
    last_run = {"global_time": "2026-11-01T00:00:00Z", "alerts": {}}
    next_run, events = fetch_events(client, last_run, params, 10)
    assert {call["matched_at_gte"] for call in client.alert_calls} == {"2026-11-01T00:00:00Z"}
    assert [event["flare_event_id"] for event in events] == ["alert-event-1"]
    assert events[0]["flare_alert_ids"] == ["436059"]
    assert next_run.get("global_time") == "2026-11-01T00:00:00Z"
    store_and_promote(params, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert sent == ["alert-event-1"]
    assert saved["global_time"] == "2026-11-05T00:00:00Z"
    assert saved["alerts"]["747671:436059"]["categories"] == {
        "service": "2026-11-05T00:00:00Z",
        "leak": "2026-11-05T00:00:00Z",
    }


def test_new_category_on_a_saved_alert_starts_at_the_global_timestamp(monkeypatch):
    demisto.setIntegrationContext({})
    sent: list[str] = []

    def track_send(events, vendor, product, **_kwargs):
        sent.append(events[0]["flare_event_id"])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    saved_alert = {**SAVED_ALERT, "search_types": ["service", "leak", "open_web"]}

    class ExpandedAlertClient(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [saved_alert], "next": None}

    client = ExpandedAlertClient()
    params = {"tenants": "747671", "fetch_alerts": True, "first_fetch": "7 days"}
    last_run = {
        "global_time": "2026-11-04T00:00:00Z",
        "alerts": {"747671:436059": {"categories": {"service": "2026-11-05T00:00:00Z", "leak": "2026-11-05T00:00:00Z"}}},
    }
    next_run, events = fetch_events(client, last_run, params, 10)
    by_type = {tuple(call["types"]): call["matched_at_gte"] for call in client.alert_calls}
    assert by_type[("service",)] == "2026-11-05T00:00:00Z"
    assert by_type[("leak",)] == "2026-11-05T00:00:00Z"
    assert by_type[("open_web",)] == "2026-11-04T00:00:00Z"
    assert [event["flare_event_id"] for event in events] == ["alert-event-1"]
    store_and_promote(params, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert sent == ["alert-event-1"]
    assert saved["alerts"]["747671:436059"]["categories"]["open_web"] == "2026-11-05T00:00:00Z"
    assert saved["global_time"] == "2026-11-05T00:00:00Z"


SHA256 = "a" * 64
SHA1 = "b" * 40
MD5 = "c" * 32
FILE_PATTERN = f"[file:hashes.'SHA-256' = '{SHA256}' OR file:hashes.MD5 = '{MD5}' OR file:hashes.'SHA-1' = '{SHA1}']"
URL_PATTERN = "[url:value = 'https://evil.example/a']"
IPV4_PATTERN = "[ipv4-addr:value = '203.0.113.10']"
IPV6_PATTERN = "[ipv6-addr:value = '2001:db8::10']"
DOMAIN_PATTERN = "[domain-name:value = 'Lookalike.Example']"
EMAIL_PATTERN = "[email-addr:value = 'soc@evil.example']"
ASN_PATTERN = "[autonomous-system:number = 64496]"
MUTEX_PATTERN = "[mutex:name = 'evil-mutex']"
START = "2026-01-01T00:00:00.000Z"
RUN_STAMP = "2026-02-01T00:00:00.000Z"


@pytest.fixture(autouse=True)
def quiet_indicator_logs(monkeypatch):
    monkeypatch.setattr(demisto, "error", lambda *args, **kwargs: None)
    monkeypatch.setattr(demisto, "info", lambda *args, **kwargs: None)
    stored_last_run: dict = {}

    def get_last_run():
        return json.loads(json.dumps(stored_last_run))

    def set_last_run(value):
        stored_last_run.clear()
        stored_last_run.update(json.loads(json.dumps(value or {})))

    monkeypatch.setattr(demisto, "getLastRun", get_last_run)
    monkeypatch.setattr(demisto, "setLastRun", set_last_run)
    demisto.setIntegrationContext({})
    demisto.setLastRun({})


def indicator_entity(entity_id, pattern, updated_at="2026-01-03T00:00:00.000Z", **data):
    return {
        "entity_type": "indicator",
        "metadata": {
            "id": entity_id,
            "created_by": "flare",
            "sources": [{"name": "flare"}],
            "created_at": "2026-01-02T00:00:00.000Z",
            "updated_at": updated_at,
            "first_seen_at": "2026-01-02T00:00:00.000Z",
            "last_seen_at": updated_at,
            "confidence": 80,
        },
        "data": {
            "name": entity_id,
            "description": "Indicator description",
            "pattern": pattern,
            "valid_from": "2026-01-02T00:00:00.000Z",
            "valid_until": "2026-06-01T00:00:00.000Z",
            **data,
        },
    }


class EntityFake:
    def __init__(self, pages=None, fail_on=0):
        self.pages = pages or {None: {"items": [], "next": None}}
        self.fail_on = fail_on
        self.calls = []

    def search_entities(self, tenant_key, updated_at_gte, cursor):
        self.calls.append({"tenant": tenant_key, "updated_at_gte": updated_at_gte, "from": cursor})
        if self.fail_on and len(self.calls) == self.fail_on:
            raise DemistoException("Flare entity search failed. HTTP 429.")
        page = self.pages.get(cursor, {"items": [], "next": None})
        return page


def test_entity_search_uses_bearer_auth_without_an_observable_allowlist(monkeypatch):
    client = Client("https://api.flare.io", "super-secret-key", False, False)
    client._tokens["17"] = "bearer-token"
    captured = {}

    def fake_request(method, url_suffix, json_data=None, params=None, headers=None):
        captured.update({"method": method, "url": url_suffix, "json": json_data, "headers": headers})
        return {"items": [], "next": None}

    monkeypatch.setattr(client, "_request", fake_request)
    page = client.search_entities("17", START, "cursor-2")
    assert page["next"] is None
    assert captured["method"] == "POST"
    assert captured["url"] == ENTITY_SEARCH_PATH
    assert captured["headers"] == {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Authorization": "Bearer bearer-token",
    }
    assert captured["json"]["query"] == ""
    assert captured["json"]["size"] == 10
    assert captured["json"]["order"] == "asc"
    assert captured["json"]["from"] == "cursor-2"
    assert captured["json"]["filters"]["types"] == ["indicator"]
    assert captured["json"]["filters"]["updated_at"] == {"gte": START}
    assert "observable_types" not in captured["json"]["filters"]
    assert "super-secret-key" not in json.dumps(captured["json"])


def test_entity_search_retries_rate_limits_and_hides_the_api_key(monkeypatch):
    client = Client("https://api.flare.io", "super-secret-key", False, False)
    client._tokens["17"] = "bearer-token"
    captured = {}

    def fake_http(**kwargs):
        captured.update(kwargs)
        return {"items": [], "next": None}

    monkeypatch.setattr(client, "_http_request", fake_http)
    client.search_entities("17", START, None)
    assert captured["retries"] == 4
    assert 429 in captured["status_list_to_retry"]

    def leak(*args, **kwargs):
        raise DemistoException("request failed super-secret-key")

    monkeypatch.setattr(client, "_request", leak)
    with pytest.raises(DemistoException, match="Flare entity search failed") as caught:
        client.search_entities("17", START, None)
    assert "super-secret-key" not in str(caught.value)


def test_entity_pages_follow_the_cursor_and_stop_on_a_null_next(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    created = []
    pages = {
        None: {"items": [indicator_entity("indicator--1", URL_PATTERN)], "next": "cursor-2"},
        "cursor-2": {"items": [], "next": "cursor-3"},
        "cursor-3": {"items": [indicator_entity("indicator--2", IPV4_PATTERN)], "next": None},
    }
    fake = EntityFake(pages)
    summary = synchronize_indicators(fake, {"tenants": "18,17", "indicator_initial_time": "30 days"}, create=created.append)
    assert [call["from"] for call in fake.calls] == [None, "cursor-2", "cursor-3"]
    assert all(call["tenant"] == "18" for call in fake.calls)
    assert summary["Retrieved"] == 2
    assert summary["Imported"] == 2
    assert summary["CheckpointAfter"] == RUN_STAMP
    # Each page is submitted as it is read. The empty page submits nothing.
    assert [[item["value"] for item in batch] for batch in created] == [["https://evil.example/a"], ["203.0.113.10"]]


def test_empty_entity_page_advances_the_checkpoint(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    summary = synchronize_indicators(
        EntityFake(),
        {"tenants": "17", "indicator_initial_time": "30 days"},
        create=lambda indicators: (_ for _ in ()).throw(AssertionError("create")),
    )
    assert summary["Retrieved"] == 0
    assert summary["Imported"] == 0
    assert summary["CheckpointAfter"] == RUN_STAMP


def test_missing_indicator_initial_time_fetches_30_days(monkeypatch):
    import FlareExposureEventCollector as collector

    original = collector.utc_stamp

    def fake_stamp(moment=None):
        if moment is not None:
            return original(moment)
        return RUN_STAMP

    monkeypatch.setattr(collector, "utc_stamp", fake_stamp)
    fake = EntityFake({None: {"items": [], "next": None}})
    summary = synchronize_indicators(fake, {"tenants": "17"}, create=lambda indicators: None)
    assert fake.calls[0]["updated_at_gte"] == parse_indicator_start("30 days")
    assert summary["CheckpointAfter"] == RUN_STAMP
    assert "cti_added_after" not in demisto.getIntegrationContext()["tim_sync"]


def test_indicator_initial_time_accepts_1_to_180_days():
    assert parse_indicator_start("1 day")
    assert parse_indicator_start("30 days")
    assert parse_indicator_start("180 days")
    assert parse_indicator_start("") == parse_indicator_start("30 days")
    with pytest.raises(DemistoException, match="at least 1 day"):
        parse_indicator_start("12 hours")
    with pytest.raises(DemistoException, match="180 days"):
        parse_indicator_start("181 days")


def test_all_documented_search_observables_map_to_native_indicator_types():
    pattern = " OR ".join(
        [
            URL_PATTERN.strip("[]"),
            IPV4_PATTERN.strip("[]"),
            IPV6_PATTERN.strip("[]"),
            DOMAIN_PATTERN.strip("[]"),
            EMAIL_PATTERN.strip("[]"),
            ASN_PATTERN.strip("[]"),
            MUTEX_PATTERN.strip("[]"),
            FILE_PATTERN.strip("[]"),
            "user-account:account_login = 'soc-user'",
            "windows-registry-key:key = 'HKLM\\\\Software\\\\Evil'",
            "software:name = 'EvilTool'",
            f"x509-certificate:hashes.'SHA-256' = '{SHA256}'",
        ]
    )
    indicators, rejected = map_indicator_entity(indicator_entity("indicator--many", f"[{pattern}]"))
    mapped = {item["observable_type"]: item for item in indicators}
    assert mapped["url"]["type"] == FeedIndicatorType.URL
    assert mapped["ipv4-addr"]["type"] == FeedIndicatorType.IP
    assert mapped["ipv6-addr"]["type"] == FeedIndicatorType.IPv6
    assert mapped["ipv6-addr"]["value"] == "2001:db8::10"
    assert mapped["domain-name"]["type"] == FeedIndicatorType.Domain
    assert mapped["domain-name"]["value"] == "lookalike.example"
    assert mapped["domain-name"]["category"] == "lookalike_domain"
    assert mapped["email-addr"]["type"] == FeedIndicatorType.Email
    assert mapped["autonomous-system"]["type"] == FeedIndicatorType.AS
    assert mapped["autonomous-system"]["value"] == "64496"
    assert mapped["mutex"]["type"] == FeedIndicatorType.MUTEX
    assert mapped["user-account"]["type"] == FeedIndicatorType.Account
    assert mapped["windows-registry-key"]["type"] == FeedIndicatorType.Registry
    assert mapped["software"]["type"] == FeedIndicatorType.Software
    assert mapped["file"]["type"] == FeedIndicatorType.File
    assert mapped["file"]["fields"] == {"sha256": SHA256, "sha1": SHA1, "md5": MD5}
    assert mapped["file"]["value"] == SHA256
    assert mapped["x509-certificate"]["type"] == FeedIndicatorType.X509
    assert rejected == []
    raw = mapped["url"]["rawJSON"]
    assert raw["entity"]["data"]["pattern"].startswith("[url:value")
    assert raw["entity"]["metadata"]["confidence"] == 80
    assert raw["description"] == "Indicator description"
    assert raw["seen"] == "2026-01-02T00:00:00.000Z"
    assert raw["modified"] == "2026-01-03T00:00:00.000Z"
    assert mapped["file"]["rawJSON"]["sha256"] == SHA256
    assert "score" not in mapped["url"]


def test_domain_name_is_a_lookalike_and_other_observables_are_not_c2(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    created = []
    pages = {
        None: {
            "items": [
                indicator_entity("indicator--domain", DOMAIN_PATTERN),
                indicator_entity("indicator--url", URL_PATTERN),
                indicator_entity("indicator--c2", IPV4_PATTERN, kill_chain_phases=[{"phase_name": "command-and-control"}]),
                indicator_entity(
                    "indicator--delivery",
                    IPV4_PATTERN.replace("203.0.113.10", "1.2.3.4"),
                    kill_chain_phases=[
                        {"phase_name": "delivery"},
                    ],
                ),
            ],
            "next": None,
        }
    }
    summary = synchronize_indicators(
        EntityFake(pages),
        {"tenants": "17", "indicator_initial_time": "30 days"},
        create=created.append,
    )
    by_value = {item["value"]: item for item in created[0]}
    domain = by_value["lookalike.example"]
    assert domain["type"] == FeedIndicatorType.Domain
    assert domain["rawJSON"]["observable_type"] == "domain-name"
    assert "Flare-Lookalike" in domain["fields"]["tags"]
    assert "flare-category:lookalike_domain" in domain["fields"]["tags"]
    assert not any(tag.startswith("tenant:") for tag in domain["fields"]["tags"])
    assert "Flare-C2" not in by_value["https://evil.example/a"]["fields"]["tags"]
    assert "Flare-C2" in by_value["203.0.113.10"]["fields"]["tags"]
    assert "Flare-C2" not in by_value["1.2.3.4"]["fields"]["tags"]
    assert "score" not in domain
    assert summary["Imported"] == 4


def test_unsupported_observable_is_skipped_and_valid_observables_in_the_same_entity_are_imported(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    logs = []
    monkeypatch.setattr(demisto, "error", lambda text: logs.append(text))
    pattern = "[url:value = 'https://evil.example/a' OR mac-addr:value = '00:11:22:33:44:55']"
    entity = indicator_entity("indicator--mixed", pattern, observable_types=["url", "mac-addr", "directory"])
    created = []
    page = {
        None: {
            "items": [entity, "not-an-object", indicator_entity("indicator--next", EMAIL_PATTERN)],
            "next": None,
        }
    }
    summary = synchronize_indicators(
        EntityFake(page),
        {"tenants": "17", "indicator_initial_time": "30 days"},
        create=created.append,
    )
    assert {item["value"] for item in created[0]} == {"https://evil.example/a", "soc@evil.example"}
    reasons = {item["ObservableType"]: item["Reason"] for item in summary["Rejections"]}
    assert "no native XSIAM indicator type" in reasons["mac-addr"]
    assert reasons["directory"] == "Observable type was returned without a value in the entity search pattern."
    assert any(item["Reason"] == "Entity is not an object." for item in summary["Rejections"])
    assert summary["Imported"] == 2
    assert summary["CheckpointAfter"] == RUN_STAMP
    assert any("observable_type=mac-addr" in line and "indicator_id=indicator--mixed" in line for line in logs)


def test_bad_hash_does_not_drop_a_valid_hash_and_a_malformed_pattern_is_rejected():
    pattern = f"[file:hashes.'SHA-256' = '{SHA256}' OR file:hashes.'SHA-512' = 'short']"
    indicators, rejected = map_indicator_entity(indicator_entity("indicator--hash", pattern))
    assert indicators[0]["fields"]["sha256"] == SHA256
    assert "sha512" not in indicators[0]["fields"]
    assert rejected[0]["Reason"] == "SHA-512 hash failed validation."
    empty, rejected_empty = map_indicator_entity(indicator_entity("indicator--empty", "[file:name = 'malware.exe']"))
    assert empty == []
    assert rejected_empty[0]["Reason"] == "file has no supported hash."
    missing, rejected_missing = map_indicator_entity(indicator_entity("indicator--none", ""))
    assert missing == []
    assert rejected_missing[0]["Reason"] == "Indicator has no STIX pattern."


def test_duplicate_observables_are_submitted_once():
    pages = {
        None: {
            "items": [
                indicator_entity("indicator--1", URL_PATTERN),
                indicator_entity("indicator--2", URL_PATTERN),
            ],
            "next": None,
        }
    }
    created = []
    summary = synchronize_indicators(
        EntityFake(pages),
        {"tenants": "17", "indicator_initial_time": "30 days"},
        create=created.append,
    )
    assert summary["Duplicates"] == 1
    assert summary["Imported"] == 1
    assert len(created[0]) == 1


def test_failed_page_and_failed_import_do_not_advance_the_checkpoint(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    params = {"tenants": "17", "indicator_initial_time": "30 days"}
    failed_page = synchronize_indicators(
        EntityFake({None: {"items": [indicator_entity("indicator--1", URL_PATTERN)], "next": "cursor-2"}}, fail_on=2),
        params,
        create=lambda indicators: None,
    )
    assert failed_page["Imported"] == 1
    assert failed_page["Failed"] == 1
    assert failed_page["CheckpointAfter"] == ""
    state = demisto.getIntegrationContext()["tim_sync"]
    assert state["entity_updated_at"] == ""
    assert state["backfill_in_progress"] is True
    assert state["next_cursor"] == "cursor-2"

    # The next run resumes at the page that failed.
    retry = EntityFake({"cursor-2": {"items": [], "next": None}})
    resumed = synchronize_indicators(retry, params, create=lambda indicators: None)
    assert [call["from"] for call in retry.calls] == ["cursor-2"]
    assert resumed["CheckpointAfter"] == RUN_STAMP
    demisto.setIntegrationContext({})

    def fail_import(indicators):
        raise DemistoException("TIM unavailable")

    failed_import = synchronize_indicators(
        EntityFake({None: {"items": [indicator_entity("indicator--1", URL_PATTERN)], "next": "cursor-2"}}),
        params,
        create=fail_import,
    )
    assert failed_import["Failed"] == 1
    assert failed_import["CheckpointAfter"] == ""
    state = demisto.getIntegrationContext()["tim_sync"]
    assert state["entity_updated_at"] == ""
    # The page whose import failed is read again, not skipped.
    assert state["next_cursor"] is None


def test_repeated_cursor_and_malformed_page_do_not_advance_the_checkpoint():
    repeated = synchronize_indicators(
        EntityFake({None: {"items": [], "next": "cursor-2"}, "cursor-2": {"items": [], "next": "cursor-2"}}),
        {"tenants": "17", "indicator_initial_time": "30 days"},
    )
    assert "repeated a page cursor" in repeated["Failures"][0]["Reason"]
    assert repeated["CheckpointAfter"] == ""
    demisto.setIntegrationContext({})
    malformed = synchronize_indicators(
        EntityFake({None: {"items": {}}}),
        {"tenants": "17", "indicator_initial_time": "30 days"},
    )
    assert malformed["Failed"] == 1
    assert malformed["CheckpointAfter"] == ""


def test_next_run_includes_entities_updated_at_the_checkpoint(monkeypatch):
    import FlareExposureEventCollector as collector

    stamps = iter([RUN_STAMP, "2026-03-01T00:00:00.000Z"])
    original = collector.utc_stamp

    def fake_stamp(moment=None):
        if moment is not None:
            return original(moment)
        return next(stamps)

    monkeypatch.setattr(collector, "utc_stamp", fake_stamp)
    last_runs = []
    monkeypatch.setattr(demisto, "setLastRun", lambda value: last_runs.append(value))
    fake = EntityFake({None: {"items": [indicator_entity("indicator--1", URL_PATTERN)], "next": None}})
    params = {"tenants": "17", "indicator_initial_time": "30 days"}
    first = synchronize_indicators(fake, params, create=lambda indicators: None)
    second = synchronize_indicators(fake, params, create=lambda indicators: None)
    assert first["CheckpointAfter"] == RUN_STAMP
    assert fake.calls[0]["updated_at_gte"] == parse_indicator_start("30 days")
    assert fake.calls[1]["updated_at_gte"] == RUN_STAMP
    assert second["Imported"] == 1
    assert second["CheckpointAfter"] == "2026-03-01T00:00:00.000Z"
    assert last_runs == []


def test_batch_failure_retries_each_indicator_and_keeps_the_checkpoint(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    calls = []

    def create(indicators):
        calls.append(list(indicators))
        if len(indicators) > 1 or indicators[0]["value"] == "https://evil.example/a":
            raise DemistoException("TIM unavailable")

    summary = synchronize_indicators(
        EntityFake(
            {
                None: {
                    "items": [
                        indicator_entity("indicator--url", URL_PATTERN),
                        indicator_entity("indicator--mail", EMAIL_PATTERN),
                    ],
                    "next": None,
                }
            }
        ),
        {"tenants": "17", "indicator_initial_time": "30 days"},
        create=create,
    )
    assert len(calls[0]) == 2
    assert [len(batch) for batch in calls[1:]] == [1, 1]
    assert summary["Imported"] == 1
    assert summary["Failed"] == 1
    assert summary["CheckpointAfter"] == ""


def test_preview_and_disabled_feed_do_not_create_indicators_or_move_the_checkpoint(monkeypatch):
    monkeypatch.setattr(demisto, "createIndicators", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("create")))
    fake = EntityFake({None: {"items": [indicator_entity("indicator--1", DOMAIN_PATTERN)], "next": None}})
    results = get_indicators_command(fake, {"tenants": "17", "indicator_initial_time": "30 days"}, {"limit": "1"})
    assert results[0].outputs["Preview"] is True
    assert results[1].outputs[0]["Type"] == FeedIndicatorType.Domain
    assert results[1].outputs[0]["Category"] == "lookalike_domain"
    assert demisto.getIntegrationContext() == {}
    fetch_indicators_command(fake, {"feed": "false", "tenants": "17", "indicator_initial_time": "30 days"})
    assert len(fake.calls) == 1


def test_indicator_commands_do_not_use_taxii_or_tenant_event_retrieval():
    assert not hasattr(Client, "taxii_objects")
    assert not hasattr(Client, "search_lookalikes")
    assert not hasattr(Client, "get_full_event")
    assert ENTITY_SEARCH_PATH == "/firework/v4/entities/global/_search"


def test_mapping_fields_expose_the_event_record_and_event_data_but_omit_the_raw_feed():
    response = get_mapping_fields_command()
    fields = response.scheme_types_mappings[0].fields
    assert response.scheme_types_mappings[0].type_name == "Flare Issue"
    assert fields["grouping_name"]
    assert fields["flare_alert_id"]
    assert "raw_feed" not in fields
    assert fields["event_data"]
    by_type = {scheme.type_name: scheme.fields for scheme in response.scheme_types_mappings}
    assert by_type["Domain"]["classification"]
    assert by_type["File"]["sha256"]
    assert "entity" not in by_type["Domain"]


def test_ingest_command_imports_without_changing_the_event_checkpoint(monkeypatch):
    monkeypatch.setattr("FlareExposureEventCollector.utc_stamp", lambda moment=None: RUN_STAMP)
    last_runs = []
    monkeypatch.setattr(demisto, "setLastRun", lambda value: last_runs.append(value))
    created = []
    monkeypatch.setattr(demisto, "createIndicators", lambda indicators: created.append(indicators))
    fake = EntityFake({None: {"items": [indicator_entity("indicator--1", URL_PATTERN)], "next": None}})
    results = ingest_indicators_command(fake, {"tenants": "17", "indicator_initial_time": "30 days"}, {})
    assert created[0][0]["rawJSON"]["id"] == "indicator--1"
    assert created[0][0]["rawJSON"]["entity"]["metadata"]["confidence"] == 80
    assert results[0].outputs["Imported"] == 1
    assert last_runs == []


def feed_record(uid, matched_at, severity="low", identifiers=None, event_type="paste"):
    record = {"metadata": {"uid": uid, "severity": severity, "type": event_type, "matched_at": matched_at}}
    if identifiers is not None:
        record["identifiers"] = identifiers
    return record


def test_one_build_failure_is_retried_and_does_not_drop_the_page(monkeypatch):
    original = build_event
    failed = {"open": True}
    logs = []

    def flaky(*args, **kwargs):
        feed = args[1]
        if feed["metadata"]["uid"] == "event-2" and failed["open"]:
            raise RuntimeError("password=secret")
        return original(*args, **kwargs)

    monkeypatch.setattr("FlareExposureEventCollector.build_event", flaky)
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    page = {
        "items": [
            feed_record("event-1", "2026-01-01T00:00:00Z"),
            feed_record("event-2", "2026-01-01T00:01:00Z"),
            feed_record("event-3", "2026-01-01T00:02:00Z"),
        ],
        "next": None,
    }
    client = FakeClient([page, page])
    first_events, first_state = fetch_tenant_events(client, "17", {}, "1 day", [], [], 5)
    assert [event["flare_event_id"] for event in first_events] == ["event-1", "event-3"]
    assert first_state["matched_at_gte"] == "2026-01-01T00:01:00Z"
    assert first_state["blocked_uids"] == [{"uid": "event-2", "matched_at": "2026-01-01T00:01:00Z"}]
    assert first_state["forward_uids"] == [{"uid": "event-3", "matched_at": "2026-01-01T00:02:00Z"}]
    assert "event-1" in first_state["page_uids"] or first_state["page_uids"] == []
    log_text = " ".join(logs)
    assert "event-2" in log_text
    assert "build_event" in log_text
    assert "password=secret" not in log_text
    restored = json.loads(json.dumps(first_state))
    failed["open"] = False
    second_events, second_state = fetch_tenant_events(client, "17", restored, "1 day", [], [], 5)
    assert [event["flare_event_id"] for event in second_events] == ["event-2"]
    assert second_state["blocked_uids"] == []
    assert second_state["matched_at_gte"] == "2026-01-01T00:02:00Z"
    assert "event-3" in second_state["page_uids"]


def test_same_timestamp_truncation_is_recovered_on_the_next_cycle():
    page = {
        "items": [
            feed_record("event-1", "2026-01-01T00:00:00Z"),
            feed_record("event-2", "2026-01-01T00:00:00Z"),
        ],
        "next": "cursor-b",
    }
    client = FakeClient([page, page])
    first_events, first_state = fetch_tenant_events(client, "17", {}, "1 day", [], [], 1)
    assert [event["flare_event_id"] for event in first_events] == ["event-1"]
    assert first_state["matched_at_gte"] == "2026-01-01T00:00:00Z"
    assert first_state["page_uids"] == ["event-1"]
    assert "from" not in first_state
    second_events, second_state = fetch_tenant_events(client, "17", first_state, "1 day", [], [], 1)
    assert [event["flare_event_id"] for event in second_events] == ["event-2"]
    assert second_state["page_uids"] == ["event-1", "event-2"]


def test_dataset_failure_holds_the_checkpoint_and_a_reset_does_not_rewrite_known_uids(monkeypatch):
    sent = []
    fail_once = {"event-2"}

    def fake_send(events, vendor, product, **_kwargs):
        uid = events[0]["flare_event_id"]
        if uid in fail_once:
            fail_once.remove(uid)
            raise DemistoException("dataset unavailable")
        sent.append(uid)

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fake_send)
    page = {
        "items": [
            feed_record("event-1", "2026-01-01T00:00:00Z"),
            feed_record("event-2", "2026-01-01T00:01:00Z"),
            feed_record("event-3", "2026-01-01T00:02:00Z"),
        ],
        "next": None,
    }
    params = {"tenants": "17", "first_fetch": "1 day"}
    client = FakeClient([page, page, page])
    next_run, events = fetch_events(client, {}, params, 5)
    store_and_promote(params, {}, next_run, events)
    saved = demisto.getLastRun()
    tenant = saved["tenants"]["17"]
    assert sent == ["event-1", "event-3"]
    assert tenant["matched_at_gte"] == "2026-01-01T00:01:00Z"
    assert tenant["blocked_uids"] == [{"uid": "event-2", "matched_at": "2026-01-01T00:01:00Z"}]
    assert {item["uid"] for item in tenant["forward_uids"]} == {"event-3"}
    restored = json.loads(json.dumps(saved))
    demisto.setLastRun({})
    demisto.setLastRun(restored)
    retry_run, retry_events = fetch_events(client, demisto.getLastRun(), params, 5)
    store_and_promote(params, demisto.getLastRun(), retry_run, retry_events)
    assert [event["flare_event_id"] for event in retry_events] == ["event-2"]
    assert sent == ["event-1", "event-3", "event-2"]
    assert demisto.getLastRun()["tenants"]["17"]["blocked_uids"] == []
    demisto.setLastRun({})
    replay_run, replay_events = fetch_events(client, {}, params, 5)
    store_and_promote(params, {}, replay_run, replay_events)
    assert replay_events == []
    assert sent == ["event-1", "event-3", "event-2"]


def test_full_event_failure_keeps_the_feed_record(monkeypatch):
    logs = []

    class BrokenFullEvent(FakeClient):
        def get_event(self, tenant_key, uid):
            raise DemistoException("password=hunter2 token=abc")

    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    events, _state = fetch_tenant_events(BrokenFullEvent([page]), "17", {}, "1 day", [], [], 1, fetch_full_event=True)
    assert events[0]["flare_event_id"] == "event-1"
    assert events[0]["severity"] == "high"
    assert events[0]["event_data"] == ""
    assert events[0]["event_type"] == "paste"
    log_text = " ".join(logs)
    assert "event-1" in log_text
    assert "full_event" in log_text
    assert "hunter2" not in log_text
    assert "token=abc" not in log_text


def test_missing_and_unknown_severity_are_stored_and_promoted_as_informational():
    missing = build_event("17", feed_record("event-blank", "2026-01-01T00:00:00Z", severity=""))
    unknown = build_event("17", feed_record("event-odd", "2026-01-01T00:00:00Z", severity="severe"))
    known = build_event("17", feed_record("event-high", "2026-01-01T00:00:00Z", severity="high"))
    assert missing["severity"] == ""
    assert unknown["severity"] == "severe"
    alerts = events_to_parsed_alerts([missing, unknown, known])
    assert {alert["flare_event_id"] for alert in alerts} == {"event-blank", "event-odd", "event-high"}
    by_id = {alert["flare_event_id"]: alert for alert in alerts}
    assert by_id["event-high"]["severity"] == "High"
    assert by_id["event-blank"]["severity"] == "Informational"
    assert by_id["event-odd"]["severity"] == "Informational"


def test_grouping_key_matches_identifier_name():
    identifiers = [{"id": 9, "name": "shared.example"}, {"id": 4, "name": "other.example"}]
    first = build_event("17", feed_record("uid-a", "2026-01-01T00:00:00Z", identifiers=identifiers))
    second = build_event("18", feed_record("uid-b", "2026-01-01T00:00:00Z", identifiers=identifiers))
    assert first["grouping_name"] == second["grouping_name"] == "shared.example"
    assert first["grouping_id"] == "9"
    assert first["identifier_ids"] == ["9", "4"]
    assert first["identifier_names"] == ["shared.example", "other.example"]
    assert first["grouping_key"] == "shared.example"
    assert second["grouping_key"] == "shared.example"
    other_id = build_event(
        "17",
        feed_record("uid-c", "2026-01-01T00:00:00Z", identifiers=[{"id": 10, "name": "shared.example"}]),
    )
    assert other_id["grouping_key"] == "shared.example"
    assert other_id["flare_event_id"] != first["flare_event_id"]
    no_identifier = build_event(
        "default",
        feed_record("uid-d", "2026-01-01T00:00:00Z", identifiers=[]),
        {"data": {"identity_name": "ada"}},
    )
    assert no_identifier["grouping_name"] == "ada"
    assert no_identifier["grouping_id"] == "uid-d"
    assert no_identifier["grouping_key"] == "ada"
    feed_only = build_event("default", feed_record("uid-e", "2026-01-01T00:00:00Z", identifiers=[]))
    assert feed_only["grouping_name"] == "uid-e"
    assert feed_only["event_data"] == ""
    promoted = events_to_parsed_alerts([first])[0]
    assert promoted["host_name"] == "shared.example"
    assert promoted["os_parent_user_name"] == ["shared.example"]


XSIAM_PARAMS = {
    "enable_direct_alert_promotion": True,
    "xsiam_url": "https://xsiam.example",
    "xsiam_api_key": "xsiam-key",
    "xsiam_api_key_id": "7",
    "tenants": "17",
    "first_fetch": "1 day",
}


class RecordingPromotion:
    def __init__(self, rejected=(), uncertain=(), alert_uuid=None):
        self.rejected = set(rejected)
        self.uncertain = set(uncertain)
        self.alert_uuid = alert_uuid or SAMPLE_ALERT_UUID
        self.calls = []

    def create_alert(self, alert):
        event_id = alert.get("flare_promotion_identity") or alert.get("flare_event_id")
        self.calls.append(event_id)
        if event_id in self.uncertain:
            return "uncertain", None, "simulated uncertain"
        if event_id in self.rejected:
            return "rejected", None, "simulated rejected"
        return "created", self.alert_uuid, ""


def promotion_events(count=3):
    return [
        build_event("17", feed_record(f"event-{index}", f"2026-01-01T00:00:0{index}Z", severity="high"))
        for index in range(1, count + 1)
    ]


def test_promotion_result_leaves_ambiguous_posts_unconfirmed():
    assert promotion_result(DemistoException("timed out")) == "uncertain"
    rejected = DemistoException("rejected")
    rejected.res = type("Response", (), {"status_code": 400})()
    ambiguous = DemistoException("gateway")
    ambiguous.res = type("Response", (), {"status_code": 502})()
    assert promotion_result(rejected) == "rejected"
    assert promotion_result(ambiguous) == "uncertain"
    auth = DemistoException("unauthorized")
    auth.res = type("Response", (), {"status_code": 401})()
    forbidden = DemistoException("forbidden")
    forbidden.res = type("Response", (), {"status_code": 403})()
    assert promotion_result(auth) == "rejected"
    assert promotion_result(forbidden) == "rejected"
    invalid_fields = DemistoException("HTTP 500 Invalid parameter names: action_file_name")
    invalid_fields.res = type("Response", (), {"status_code": 500})()
    assert promotion_result(invalid_fields) == "rejected"
    body_only = DemistoException("Error in API call [500] - Internal Server Error")
    body_only.res = type(
        "Response",
        (),
        {
            "status_code": 500,
            "text": '{"reply": {"err_extra": "Invalid parameter names: action_file_name,fw_url_domain"}}',
        },
    )()
    assert promotion_result(body_only) == "rejected"


@pytest.mark.parametrize(
    "response,expected_status,expected_uuid",
    [
        ({"reply": SAMPLE_ALERT_UUID}, "created", SAMPLE_ALERT_UUID),
        ({}, "uncertain", None),
        ({"reply": None}, "invalid", None),
        ({"reply": {}}, "invalid", None),
        ({"reply": ""}, "invalid", None),
        ({"reply": {"err_code": 401, "err_msg": "Unauthorized"}}, "rejected", None),
        ({"reply": True}, "invalid", None),
        ({"reply": "not-a-uuid"}, "invalid", None),
    ],
)
def test_classify_create_alert_response(response, expected_status, expected_uuid):
    status, alert_id = classify_create_alert_response(response)
    assert status == expected_status
    assert alert_id == expected_uuid


def test_create_alert_response_handling_via_client():
    client = XsiamClient("https://xsiam.example", "xsiam-key", "7", True, False)

    def ok_http(**_kwargs):
        return {"reply": SAMPLE_ALERT_UUID}

    client._http_request = ok_http  # type: ignore[method-assign]
    assert client.create_alert({"alert_name": "Flare", "vendor": "flare", "flare_event_id": "event-1"}) == (
        "created",
        SAMPLE_ALERT_UUID,
        "",
    )

    def empty_http(**_kwargs):
        return {}

    client._http_request = empty_http  # type: ignore[method-assign]
    assert client.create_alert({"flare_event_id": "event-2", "alert_name": "Flare"})[:2] == ("uncertain", None)

    def err_http(**_kwargs):
        return {"reply": {"err_code": 500, "err_msg": "bad request"}}

    client._http_request = err_http  # type: ignore[method-assign]
    status, alert_id, reason = client.create_alert({"flare_event_id": "event-3", "alert_name": "Flare"})
    assert status == "rejected"
    assert alert_id is None
    assert "rejected" in reason.lower()

    def bool_reply(**_kwargs):
        return {"reply": True}

    client._http_request = bool_reply  # type: ignore[method-assign]
    status, alert_id, reason = client.create_alert({"flare_event_id": "event-4", "alert_name": "Flare"})
    assert status == "invalid"
    assert alert_id is None
    assert "valid alert UUID" in reason


def test_dap_ingest_stores_events_without_create_alert(monkeypatch):
    sent = []
    xsiam_calls = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: xsiam_calls.append("called") or RecordingPromotion(),
    )
    events = promotion_events(20)
    store_and_promote(XSIAM_PARAMS, {}, {"tenants": {}}, events)
    assert sent == [event["flare_event_id"] for event in events]
    assert xsiam_calls == []
    assert set(demisto.getIntegrationContext()["stored_event_uids"]) == set(sent)
    assert "pending_alerts" not in demisto.getLastRun()


def test_dap_ingest_checkpoint_advances_after_dataset_persist(monkeypatch):
    sent = []

    def fake_send(events, vendor, product, **_kwargs):
        sent.append(events[0]["flare_event_id"])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fake_send)
    page = {
        "items": [
            feed_record("event-1", "2026-01-01T00:00:00Z"),
            feed_record("event-2", "2026-01-01T00:01:00Z"),
            feed_record("event-3", "2026-01-01T00:02:00Z"),
        ],
        "next": None,
    }
    params = {**XSIAM_PARAMS, "tenants": "17", "first_fetch": "1 day"}
    client = FakeClient([page, page])
    next_run, events = fetch_events(client, {}, params, 5)
    store_and_promote(params, {}, next_run, events)
    tenant = demisto.getLastRun()["tenants"]["17"]
    assert sent == ["event-1", "event-2", "event-3"]
    assert tenant["matched_at_gte"] == "2026-01-01T00:02:00Z"


def test_create_alert_strips_the_tracking_id_and_keeps_a_rejected_dataset_row(monkeypatch):
    client = XsiamClient("https://xsiam.example", "xsiam-key", "7", True, False)
    captured = {}

    def fake_http(**kwargs):
        captured.update(kwargs)
        return {"reply": SAMPLE_ALERT_UUID}

    client._http_request = fake_http  # type: ignore[method-assign]
    assert client.create_alert({"alert_name": "Flare", "vendor": "flare", "flare_event_id": "event-1"}) == (
        "created",
        SAMPLE_ALERT_UUID,
        "",
    )
    assert "flare_event_id" not in captured["json_data"]["request_data"]["alert"]

    def fail_http(**_kwargs):
        raise DemistoException("connection timed out")

    client._http_request = fail_http  # type: ignore[method-assign]
    result, alert_id, reason = client.create_alert({"flare_event_id": "event-9", "alert_name": "Flare"})
    assert result == "uncertain"
    assert alert_id is None
    assert reason
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]),
    )
    event = promotion_events(1)[0]
    store_and_promote(XSIAM_PARAMS, {}, {"tenants": {}}, [event])
    assert sent[0]["flare_event_id"] == "event-1"
    assert "event-1" in demisto.getIntegrationContext()["stored_event_uids"]
    assert "pending_alerts" not in demisto.getLastRun()


def test_remember_dap_promotion_keeps_flare_to_xsiam_mapping():
    demisto.setIntegrationContext({})
    remember_dap_promotion("flare-uid-a", SAMPLE_ALERT_UUID, "prod-tag")
    remember_dap_promotion("flare-uid-b", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "")
    records = load_dap_promotion_records()
    assert records == [
        {"flare_event_uid": "flare-uid-a", "xsiam_alert_id": SAMPLE_ALERT_UUID, "instance_tag": "prod-tag"},
        {"flare_event_uid": "flare-uid-b", "xsiam_alert_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "instance_tag": ""},
    ]
    assert demisto.getIntegrationContext()["promoted_event_uids"] == ["flare-uid-a", "flare-uid-b"]


def test_promote_dap_events_skips_already_promoted_without_api(monkeypatch):
    demisto.setIntegrationContext({"promoted_event_uids": ["event-1"]})
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    promoter = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    events = promotion_events(2)
    promote_dap_events(XSIAM_PARAMS, events)
    assert promoter.calls == ["event-2"]
    assert sent == ["event-2"]


def test_promote_dap_events_different_instance_context_does_not_skip(monkeypatch):
    """Integration context is per instance; another instance would not share promoted_event_uids."""
    demisto.setIntegrationContext({"promoted_event_uids": ["event-1"]})
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    promoter = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    demisto.setIntegrationContext({})
    events = promotion_events(1)
    promote_dap_events(XSIAM_PARAMS, events)
    assert promoter.calls == ["event-1"]
    assert sent == ["event-1"]


def test_promote_dap_events_missing_uid_continues(monkeypatch):
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    promoter = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    missing = build_event("17", feed_record("", "2026-01-01T00:00:00Z"))
    missing.pop("flare_event_id", None)
    events = [missing, promotion_events(1)[0]]
    promote_dap_events(XSIAM_PARAMS, events)
    assert promoter.calls == ["event-1"]
    assert sent == ["event-1"]


def test_promote_dap_events_dataset_failure_skips_alert(monkeypatch):
    def fail_send(events, vendor, product, **_kwargs):
        if events[0]["flare_event_id"] == "event-1":
            raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fail_send)
    promoter = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    demisto.setIntegrationContext({})
    events = promotion_events(2)
    promote_dap_events(XSIAM_PARAMS, events)
    assert promoter.calls == ["event-2"]


def test_note_dap_failure_records_the_create_alert_failure():
    demisto.setIntegrationContext({})
    stats: dict = {"direct_promotion": True, "ingested": 3}
    note_dap_failure(stats, "event-2", "rejected", "Invalid parameter names: detection_timestamp", "promotion_rejected")
    failures = load_dap_promotion_failures()
    assert [(item["flare_event_uid"], item["outcome"]) for item in failures] == [("event-2", "rejected")]
    assert "detection_timestamp" in failures[0]["reason"]
    assert stats["promotion_rejected"] == 1
    assert stats["failed_uids"] == ["event-2"]


def test_dataset_failure_does_not_raise_create_alert_health_issue():
    note_dap_failure(stats := {}, "event-1", "dataset_failed", "Dataset store failed", "dataset_failed")
    assert "dataset_failed" not in (stats.get("dap_health_issues") or [])


def test_promote_dap_events_one_failure_continues_batch(monkeypatch):
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    promoter = RecordingPromotion(rejected={"event-2"})
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    demisto.setIntegrationContext({})
    events = promotion_events(3)
    stats: dict = {"direct_promotion": True, "ingested": 3}
    persisted, _ = promote_dap_events(XSIAM_PARAMS, events, stats)
    assert promoter.calls == ["event-1", "event-2", "event-3"]
    promoted = demisto.getIntegrationContext()["promoted_event_uids"]
    assert "event-1" in promoted
    assert "event-3" in promoted
    assert "event-2" not in promoted
    assert len(persisted) == 3
    assert [item["flare_event_uid"] for item in load_dap_promotion_failures()] == ["event-2"]
    assert stats["promotion_succeeded"] == 2
    assert stats["promotion_rejected"] == 1


def test_dap_host_identifier_avoids_legacy_pipe_grouping_key():
    legacy = {
        "flare_event_id": "whois/driller_whois/scatterholt.com",
        "grouping_name": "scatterholt",
        "grouping_key": "747671|22419509|scatterholt",
        "domain": "",
    }
    assert dap_host_identifier(legacy) == "scatterholt"
    assert dap_dns_query_names(legacy) == ["scatterholt.com"]


def test_dap_host_identifier_uses_domain_for_listing():
    event = build_event(
        "747671",
        feed_record(
            "listing/alphabet_market/testbench_listing_2026-11-27",
            "2026-11-27T00:00:00Z",
            severity="high",
            event_type="listing",
            identifiers=[{"id": 1, "name": "testbench.qa.flared.io"}],
        ),
        {"data": {"features": {"domains": ["testbench.qa.flared.io"]}}},
    )
    parsed = events_to_parsed_alerts([event])[0]
    assert parsed["host_name"] == "testbench.qa.flared.io"
    payload = alert_for_create(parsed)
    assert payload["host_name"] == "testbench.qa.flared.io"
    assert payload["dns_query_name"] == ["testbench.qa.flared.io"]
    assert isinstance(payload["tags"], str)
    assert "flare/dap" in payload["tags"]


def test_normalize_flare_event_uid_rejects_blank_values():
    assert normalize_flare_event_uid("  evt-1  ") == "evt-1"
    assert normalize_flare_event_uid("") is None
    assert normalize_flare_event_uid("unknown") is None


def test_load_promoted_flare_uids_merges_records_and_cache():
    demisto.setIntegrationContext(
        {
            "promoted_event_uids": ["event-a"],
            "dap_promotion_records": [{"flare_event_uid": "event-b", "xsiam_alert_id": SAMPLE_ALERT_UUID}],
        }
    )
    assert load_promoted_flare_uids() == {"event-a", "event-b"}


def test_persist_event_for_promotion_distinguishes_existing_from_failed(monkeypatch):
    demisto.setIntegrationContext({"stored_event_uids": ["event-1"]})

    def boom(events, vendor, product, **_kwargs):
        raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", boom)
    event = build_event("17", feed_record("event-2", "2026-01-01T00:00:00Z"))
    assert persist_event_for_promotion(event) == ("event-2", "failed")
    existing = build_event("17", feed_record("event-1", "2026-01-01T00:00:00Z"))
    assert persist_event_for_promotion(existing) == ("event-1", "existing")


def test_promote_dap_events_retries_alert_when_dataset_row_exists(monkeypatch):
    demisto.setIntegrationContext({"stored_event_uids": ["event-1"]})
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    promoter = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter)
    events = promotion_events(1)
    promote_dap_events(XSIAM_PARAMS, events)
    assert sent == []
    assert promoter.calls == ["event-1"]
    assert demisto.getIntegrationContext()["promoted_event_uids"] == ["event-1"]


def test_overlapping_alert_definitions_deduplicate_evt_101_and_keep_evt_102():
    """AD-001 and AD-002 overlap on EVT-101; EVT-102 is ingested once with AD-002 only."""

    ad_001 = {
        **SAVED_ALERT,
        "id": "AD-001",
        "name": "Look-alike Domains",
        "search_types": ["lookalike_discovery"],
        "risks": [4, 5],
    }
    ad_002 = {
        **SAVED_ALERT,
        "id": "AD-002",
        "name": "Critical Exposure Monitoring",
        "search_types": ["lookalike_discovery", "leak"],
        "risks": [5],
    }

    class TwoDefinitions(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [ad_001, ad_002], "next": None}

        def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
            types = list(alert.get("search_types") or [])
            self.alert_calls.append({"alert_id": alert["id"], "types": types})
            items = []
            alert_id = str(alert.get("id"))
            if alert_id == "AD-001":
                items.append(feed_record("EVT-101", "2026-11-05T00:00:00Z", severity="high", event_type="lookalike_discovery"))
            elif alert_id == "AD-002":
                if "lookalike_discovery" in types:
                    items.append(
                        feed_record("EVT-101", "2026-11-05T00:00:01Z", severity="critical", event_type="lookalike_discovery")
                    )
                if "leak" in types:
                    items.append(feed_record("EVT-102", "2026-11-05T00:00:02Z", severity="critical", event_type="leak"))
            return {"items": items, "next": None}

    client = TwoDefinitions()
    _next_run, events = fetch_saved_alerts(client, {}, {"tenants": "747671", "first_fetch": "3 days"}, 10)
    by_uid = {event["flare_event_id"]: event for event in events}
    assert set(by_uid) == {"EVT-101", "EVT-102"}
    assert by_uid["EVT-101"]["flare_alert_ids"] == ["AD-001", "AD-002"]
    assert by_uid["EVT-101"]["flare_alert_names"] == ["Look-alike Domains", "Critical Exposure Monitoring"]
    assert by_uid["EVT-102"]["flare_alert_ids"] == ["AD-002"]


def test_overlapping_alert_definitions_keep_one_event_and_both_associations():
    second = {**SAVED_ALERT, "id": 2, "name": "beta", "search_types": ["leak"]}

    class Overlap(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [{**SAVED_ALERT, "id": 1, "name": "alpha", "search_types": ["service"]}, second], "next": None}

        def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
            self.alert_calls.append({"alert_id": alert["id"], "types": list(alert.get("search_types") or [])})
            return {"items": [feed_record("shared-uid", "2026-11-05T00:00:00Z", severity="critical")], "next": None}

    _state, events = fetch_saved_alerts(Overlap(), {}, {"tenants": "747671", "first_fetch": "3 days"}, 10)
    assert [event["flare_event_id"] for event in events] == ["shared-uid"]
    assert events[0]["flare_alert_ids"] == ["1", "2"]
    assert events[0]["flare_alert_names"] == ["alpha", "beta"]
    assert events[0]["flare_alert_id"] == "1"
    different = build_event(
        "17",
        feed_record("other-uid", "2026-11-05T00:00:00Z", identifiers=[{"id": 9, "name": "shared.example"}]),
    )
    same_name = build_event(
        "17",
        feed_record("shared-uid", "2026-11-05T00:00:01Z", identifiers=[{"id": 9, "name": "shared.example"}]),
    )
    assert different["flare_event_id"] != same_name["flare_event_id"]
    assert different["grouping_key"] == same_name["grouping_key"]


def test_a_stored_uid_is_not_ingested_again_from_the_other_fetch_mode(monkeypatch):
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    page = {"items": [feed_record("alert-event-1", "2026-11-05T00:00:00Z", severity="critical")], "next": None}
    params = {"tenants": "747671", "first_fetch": "3 days"}
    next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    store_and_promote(params, {}, next_run, events)
    assert sent == ["alert-event-1"]
    _state, alert_events = fetch_saved_alerts(AlertClient(), {}, params, 10)
    assert alert_events == []
    links = demisto.getIntegrationContext()["event_alert_links"]
    assert {"uid": "alert-event-1", "alert_id": "436059", "alert_name": "test"} in links
    store_and_promote(params, {}, {"tenants": {}}, events)
    assert sent == ["alert-event-1"]


def test_dap_promotion_warning_mentions_correlation_exclusion():
    assert promotion_warning({}) == ""
    warning = promotion_warning(XSIAM_PARAMS)
    assert "flare_issue_mode=dap" in warning
    assert "correlation rules" in warning.lower()
    assert "exclude dap rows" in warning.lower()


DAP_EXCLUSION_XQL = 'coalesce(xdm.event.outcome, "") != "dap"'


def test_correlation_rules_build_summary_descriptions():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    for name in (
        "FlareExposure_Critical.yml",
        "FlareExposure_High.yml",
        "FlareExposure_Medium.yml",
        "FlareExposure_Low.yml",
        "FlareExposure_OpenWeb.yml",
        "FlareExposure_IllicitNetworks.yml",
        "FlareExposure_LeakedCredentials.yml",
        "FlareExposure_LookalikeDomains.yml",
    ):
        text = (rules / name).read_text()
        assert "Flare Exposure Summary" in text
        assert "Flare Issue Mode : Correlation" in text
        assert "to_string(event_count)" in text
        assert "tags: layout_tag" not in text
        assert "arraystring(event_descriptions" not in text
        assert '"""\\n"""' in text
        assert "max(xdm.target.resource.name) as summary_identifier" in text
        assert "Flare URL:" not in text


def test_correlation_issue_summary_shows_common_fields_once():
    event = build_event(
        "747671",
        feed_record("evt-1", "2026-01-01T00:00:00Z", severity="high", event_type="paste"),
        instance_tag="flare-events-only5",
    )
    summary = correlation_issue_summary(
        category="Open Web",
        identifier=event["grouping_name"],
        tenant=event["flare_tenant_id"],
        instance=event["flare_instance_tag"],
        severity="high",
        event_count=8,
    )
    assert summary.count("Category: Open Web") == 1
    assert summary.count("Identifier:") == 1
    assert "Tenant: 747671" in summary
    assert "Instance: flare-events-only5" in summary
    assert "Severity: High" in summary
    assert "Event count: 8" in summary
    assert "Flare URL:" not in summary
    assert "event evt-1" not in summary


def test_correlation_issue_summary_omits_mixed_severity_and_empty_optional_fields():
    assert "Severity:" not in correlation_issue_summary(category="Open Web", identifier="x", event_count=3)
    assert "Tenant:" not in correlation_issue_summary(
        category="Open Web",
        identifier="x",
        tenant="",
        event_count=1,
    )
    assert "Tenant:" not in correlation_issue_summary(
        category="Open Web",
        identifier="x",
        tenant="default",
        event_count=1,
    )


def test_correlation_issue_summary_differs_from_per_event_description():
    event = build_event("747671", feed_record("evt-1", "2026-01-01T00:00:00Z", severity="high", event_type="paste"))
    assert correlation_issue_summary(
        category="Open Web",
        identifier=event["grouping_name"],
        tenant=event["flare_tenant_id"],
        instance="lab",
        severity="high",
        event_count=2,
    ) != issue_description(event)
    assert "Flare event ID:" in issue_description(event)
    assert event["event_description"] == correlation_event_description(event)
    assert "Event UID:" in event["event_description"]
    assert len(event["event_description"]) > len(event["issue_description"])


def test_apply_issue_presentation_dap_uses_concise_event_description():
    event = build_event("747671", feed_record("evt-dap", "2026-01-01T00:00:00Z", severity="high", event_type="paste"))
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    apply_issue_presentation(event, "dap")
    text = event["event_description"]
    assert text == dap_issue_description(event)
    assert "Flare event ID:" in text
    assert "=== Flare table overview (dap) ===" not in text


def test_dap_correlation_alert_name_matches_promotion_rule():
    event = build_event(
        "747671",
        feed_record("evt-dap", "2026-01-01T00:00:00Z", severity="high"),
        instance_tag="prod-east",
    )
    assert dap_correlation_alert_name(event) == "Flare - Event - prod-east - evt-dap"


def test_find_dap_correlation_incident_id_prefers_exact_alert_name():
    client = XsiamClient("https://xsiam.example", "key", "7", True, False)
    calls = 0

    def fake_xdr(_suffix, data):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {
                "incidents": [
                    {"incident_id": "2", "incident_name": "Flare - Event - prod-east - evt-dap"},
                    {"incident_id": "1", "incident_name": "Flare - Other - evt-dap"},
                ]
            }
        return {"incidents": []}

    client.xdr_request = fake_xdr  # type: ignore[method-assign]
    assert client.find_dap_correlation_incident_id("Flare - Event - prod-east - evt-dap", "evt-dap") == "2"


def test_find_dap_event_promotion_incident_rejects_ambiguous():
    client = XsiamClient("https://xsiam.example", "key", "7", True, False)
    client.iter_incidents = lambda *args, **kwargs: [  # type: ignore[method-assign]
        {"incident_id": "1", "incident_name": "Flare - Event - prod-east - evt-dap"},
        {"incident_id": "2", "incident_name": "Flare - Event - prod-east - evt-dap"},
    ]
    incident_id, code = client.find_dap_event_promotion_incident(
        "Flare - Event - prod-east - evt-dap",
        "evt-dap",
        "prod-east",
    )
    assert incident_id is None
    assert code == "ambiguous"


def test_dap_enrichment_custom_fields_includes_event_uid():
    event = build_event("747671", feed_record("evt-77", "2026-01-01T00:00:00Z"), instance_tag="prod-east")
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    fields = dap_enrichment_custom_fields(event)
    assert fields["flareeventuid"] == "evt-77"
    assert fields["flareissuemode"] == ISSUE_MODE_DAP


def test_dap_enrichment_reads_identifier_names_from_dataset_keys():
    event = build_event("747671", feed_record("evt-id", "2026-01-01T00:00:00Z"), instance_tag="prod-east")
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    event["identifier_names"] = ["testbench.qa.flared.io"]
    event["identifier_ids"] = ["id-99"]
    event.pop("flare_identifier_names", None)
    event.pop("grouping_name", None)
    fields = dap_enrichment_custom_fields(event)
    assert fields["flareidentifiernames"] == "testbench.qa.flared.io"
    assert fields["flareidentifierids"] == "id-99"
    assert fields["flaregroupingname"] == "testbench.qa.flared.io"


def test_dap_enrichment_grouping_from_identifier_when_grouping_name_empty():
    event = build_event("747671", feed_record("evt-grp", "2026-01-01T00:00:00Z"), instance_tag="prod-east")
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    event["identifier_names"] = ["corp.example"]
    event.pop("grouping_name", None)
    event.pop("grouping_key", None)
    event.pop("flare_grouping_name", None)
    event.pop("flare_grouping_key", None)
    fields = dap_enrichment_custom_fields(event)
    assert fields["flaregroupingname"] == "corp.example"
    assert fields["flaregroupingkey"] == "corp.example"


def test_xsiam_client_does_not_expose_custom_field_update_incident():
    assert not hasattr(XsiamClient, "update_incident_issue_fields")


def test_parse_dap_event_promotion_alert_name():
    from FlareExposureEventCollector import _parse_flare_event_alert_name

    assert parse_dap_event_promotion_alert_name("Flare - Event - prod - evt-1") == ("prod", "evt-1")
    assert parse_dap_event_promotion_alert_name("Flare - Event - prod-us-east - listing/mkt/evt-1") == (
        "prod-us-east",
        "listing/mkt/evt-1",
    )
    assert parse_dap_event_promotion_alert_name("Flare - Event - Prod - US - listing/mkt/evt-1") == (
        "Prod - US",
        "listing/mkt/evt-1",
    )
    assert parse_dap_event_promotion_alert_name("Flare - Event -  - listing/mkt/evt-1") == ("", "listing/mkt/evt-1")
    assert parse_dap_event_promotion_alert_name("Flare - Event - - listing/mkt/evt-1") == ("", "listing/mkt/evt-1")
    assert parse_dap_event_promotion_alert_name("Flare - Event - evt-1") == ("", "evt-1")
    assert _parse_flare_event_alert_name("Flare - Event - Prod - US - listing/mkt/evt-1") == (
        "Prod - US",
        "listing/mkt/evt-1",
    )
    assert _parse_flare_event_alert_name("Flare - Event -  - listing/mkt/evt-1") == ("", "listing/mkt/evt-1")
    assert parse_dap_event_promotion_alert_name("Flare - Event - prod - ") is None
    assert parse_dap_event_promotion_alert_name("Flare - Alert - prod - def-1") is None
    assert parse_dap_event_promotion_alert_name("Flare - Alert Definition") is None


def test_dap_finding_trigger_matches_layout_rule_filters():
    trigger_path = Path(__file__).resolve().parents[2] / "Triggers/Trigger_-_Flare_DAP_Finding_Field_Population.json"
    layout_rule_path = Path(__file__).resolve().parents[2] / "LayoutRules/Flare_Event_Layout_Rule.json"
    trigger = json.loads(trigger_path.read_text())
    layout_rule = json.loads(layout_rule_path.read_text())
    assert trigger.get("playbook_id") == "Flare - Issue Finding Enrichment"
    trigger_values = {
        c.get("SEARCH_VALUE")
        for c in (trigger.get("alerts_filter") or {}).get("filter", {}).get("AND", [])
        if isinstance(c, dict)
    }
    layout_values = {
        c.get("SEARCH_VALUE")
        for c in (layout_rule.get("alerts_filter") or {}).get("filter", {}).get("AND", [])
        if isinstance(c, dict)
    }
    assert "Flare - Event" in trigger_values
    assert "Flare - Event" in layout_values
    assert any("Direct Alert Promotion" in v for v in trigger_values)
    assert any("Direct Alert Promotion" in v for v in layout_values)


def test_populate_dap_finding_prepares_fields_for_set_issue():
    event = build_event("747671", feed_record("evt-pop", "2026-01-01T00:00:00Z"), instance_tag="prod-east")
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    remember_dap_event_snapshots([event])
    result = populate_dap_finding_for_incident(
        None,
        {},
        incident_id="42",
        alert_name="Flare - Event - prod-east - evt-pop",
        fetch_full=False,
    )
    assert result["ok"] is True
    assert result["mechanism"] == "prepare_only"
    assert result["Fields"]["flareeventuid"] == "evt-pop"


def test_dap_event_promotion_correlation_install_safe_yaml():
    rule_path = Path(__file__).resolve().parents[2] / "CorrelationRules/FlareExposure_FlareEvent.yml"
    text = rule_path.read_text()
    assert "incident_fields:" not in text
    assert "user_defined_severity: flare_severity" in text
    assert "flare_issue_mode" in text
    assert "flare_severity_rank" not in text
    assert "alter xdm.alert.severity" not in text


def test_dap_alert_definition_correlation_alert_name_matches_exposure_rule():
    from FlareExposureEventCollector import dap_alert_definition_correlation_alert_name

    assert dap_alert_definition_correlation_alert_name("High risk domains", "prod-east") == (
        "Flare - DAP Alert - High risk domains - prod-east"
    )


def test_correlation_event_description_includes_full_event_block():
    feed = feed_record("evt-full", "2026-01-01T00:00:00Z", severity="high", event_type="paste")
    full = {
        "metadata": {"uid": "evt-full", "severity": "high", "type": "paste"},
        "event_type": "paste.content",
        "data": {
            "title": "Leaked paste title",
            "url": "https://paste.example/item",
            "identity_name": "corp.example",
            "features": {"emails": ["leak@example.com"]},
        },
    }
    event = build_event("747671", feed, full_event=full)
    text = event["event_description"]
    assert "Full event:" in text
    assert "Leaked paste title" in text
    assert "leak@example.com" in text


def test_dap_issue_description_unaffected_by_correlation_summary():
    event = build_event("747671", feed_record("evt-1", "2026-01-01T00:00:00Z", severity="high", event_type="paste"))
    dap_text = dap_issue_description(event)
    assert "Flare Exposure Summary" not in dap_text
    assert "evt-1" in dap_text


def test_correlation_rules_exclude_dap_rows():
    rules = Path(__file__).resolve().parents[2] / "CorrelationRules"
    expected_rule_names = (
        "FlareExposure_Low.yml",
        "FlareExposure_Medium.yml",
        "FlareExposure_High.yml",
        "FlareExposure_Critical.yml",
        "FlareExposure_OpenWeb.yml",
        "FlareExposure_IllicitNetworks.yml",
        "FlareExposure_LeakedCredentials.yml",
        "FlareExposure_LookalikeDomains.yml",
    )
    for name in expected_rule_names:
        text = (rules / name).read_text()
        assert DAP_EXCLUSION_XQL in text
        assert "suppression_fields: xdm.target.resource.name|xdm.observer.name" in text
        assert "actor_effective_username: xdm.target.resource.name" in text
        assert "values(xdm.event.id) as event_ids" in text


def test_resolve_fetch_method_fetch_method_and_legacy():
    from FlareExposureEventCollector import (
        FETCH_METHOD_ALERTS,
        FETCH_METHOD_EVENTS,
        FETCH_METHOD_PARAM_ALERTS,
        FETCH_METHOD_PARAM_EVENTS,
        resolve_fetch_method,
    )

    assert resolve_fetch_method({"fetch_method": FETCH_METHOD_PARAM_EVENTS}) == FETCH_METHOD_EVENTS
    assert resolve_fetch_method({"fetch_method": FETCH_METHOD_PARAM_ALERTS}) == FETCH_METHOD_ALERTS
    assert resolve_fetch_method({"fetch_method": "alerts"}) == FETCH_METHOD_ALERTS
    assert resolve_fetch_method({"fetch_alerts": True}) == FETCH_METHOD_ALERTS
    assert resolve_fetch_method({"fetch_alerts": False}) == FETCH_METHOD_EVENTS
    assert resolve_fetch_method({}) == FETCH_METHOD_EVENTS


def test_integration_yml_defines_fetch_method_single_select():
    yml_path = Path(__file__).with_name("FlareExposureEventCollector.yml")
    text = yml_path.read_text().replace("\r\n", "\n")
    assert "name: fetch_method" in text
    assert "Fetch via Events" in text
    assert "Fetch via Alerts" in text
    assert "name: fetch_alerts" not in text
    assert "name: isFetchEvents" not in text
    assert "name: enable_dap_maintenance_sync" not in text
    assert "name: enable_dap_finding_enrichment" not in text


def test_direct_promotion_enabled_reads_configuration():
    from FlareExposureEventCollector import direct_promotion_enabled

    assert not direct_promotion_enabled({})
    assert not direct_promotion_enabled({"enable_direct_alert_promotion": False})
    assert direct_promotion_enabled({"enable_direct_alert_promotion": True})
    assert not direct_promotion_enabled({"enable_direct_alert_promotion": "false"})
    assert direct_promotion_enabled({"enable_direct_alert_promotion": "true"})
    assert direct_promotion_enabled({"fetch_alerts": True, "enable_direct_alert_promotion": True})
    assert direct_promotion_enabled({"fetch_alerts": False, "enable_direct_alert_promotion": True})


def test_store_and_promote_marks_dap_rows(monkeypatch):
    from FlareExposureEventCollector import ISSUE_MODE_DAP

    sent = []

    def fake_send(events, vendor, product, **_kwargs):
        sent.append(events[0])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fake_send)
    events = promotion_events(1)
    store_and_promote(XSIAM_PARAMS, {}, {"tenants": {}}, events)
    assert sent[0]["flare_issue_mode"] == ISSUE_MODE_DAP
    assert sent[0]["issue_description"].startswith("Flare Issue Mode : Direct Alert Promotion")
    assert "=== Flare table overview (dap) ===" not in sent[0]["event_description"]
    assert "Flare event ID:" in sent[0]["event_description"]
    assert "=== Issue Summary ===" in sent[0]["event_description"]


def test_store_and_promote_marks_correlation_rows_when_dap_disabled(monkeypatch):
    from FlareExposureEventCollector import ISSUE_MODE_CORRELATION

    sent = []

    def fake_send(events, vendor, product, **_kwargs):
        sent.extend(events)

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fake_send)
    params = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False}
    events = promotion_events(2)
    store_and_promote(params, {}, {"tenants": {}}, events)
    assert all(row["flare_issue_mode"] == ISSUE_MODE_CORRELATION for row in sent)
    assert all(row["issue_description"].startswith("Flare Issue Mode : Correlation") for row in sent)


def correlation_rule_eligible(event: dict) -> bool:
    """Mirror pack correlation rules: skip rows promoted through DAP."""
    return str(event.get("flare_issue_mode") or "") != "dap"


def test_dap_and_correlation_instances_do_not_share_issue_creation():
    dap_events = [{"flare_issue_mode": "dap", "flare_event_id": "dap-1"}]
    correlation_events = [{"flare_issue_mode": "correlation", "flare_event_id": "corr-1"}]
    assert not any(correlation_rule_eligible(event) for event in dap_events)
    assert all(correlation_rule_eligible(event) for event in correlation_events)


def test_dap_run_logs_direct_promotion_true(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    logs = []
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    params = {**XSIAM_PARAMS, "tenants": "17", "first_fetch": "1 day"}
    next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    store_and_promote(params, {}, next_run, events)
    summary = " ".join(logs)
    assert "direct_promotion=true" in summary
    assert "issue_creation=correlation_dap_event" in summary
    assert "mode=fetch_events_dap" in summary
    assert "ingested=1" in summary


def mode1_event(uid: str, name: str, severity: str, identifier: str = "9") -> dict:
    """One normalized dataset row for the Mode 1 grouping samples."""
    return build_event(
        "17",
        feed_record(
            uid,
            "2026-01-01T00:00:00Z",
            severity=severity,
            identifiers=[{"id": identifier, "name": name}],
            event_type="paste",
        ),
    )


def severity_issues(events: list[dict]) -> dict[tuple[str, str], list[str]]:
    """
    Group the way the five correlation rules do.

    The event list is not consumed. One issue key is severity plus Flare identifier.
    """
    grouped: dict[tuple[str, str], list[str]] = {}
    for event in list(events):
        grouped.setdefault((event["severity"], event["grouping_key"]), []).append(event["flare_event_id"])
    return grouped


def test_mode1_dataset_row_keeps_one_event_and_its_identifier():
    event = mode1_event("EVT-001", "example.com", "high")
    payload = dataset_event(event)
    assert payload["flare_event_id"] == "EVT-001"
    assert payload["severity"] == "high"
    assert payload["event_type"] == "paste"
    assert payload["flare_category"] == "Open Web"
    assert payload["grouping_name"] == "example.com"
    assert payload["grouping_key"] == "example.com"
    assert payload["matched_at"] == "2026-01-01T00:00:00Z"
    assert "_time" not in payload
    assert "password" not in json.dumps(payload)
    assert "api_key" not in json.dumps(payload)


def test_mode1_groups_events_by_severity_and_flare_identifier():
    events = [
        mode1_event("EVT-001", "example.com", "high"),
        mode1_event("EVT-002", "example.com", "medium"),
        mode1_event("EVT-003", "example.com", "critical"),
        mode1_event("EVT-004", "another-domain.com", "high", identifier="10"),
    ]
    original = [event["flare_event_id"] for event in events]
    issues = severity_issues(events)
    example = "example.com"
    other = "another-domain.com"
    assert issues[("high", example)] == ["EVT-001"]
    assert issues[("medium", example)] == ["EVT-002"]
    assert issues[("critical", example)] == ["EVT-003"]
    assert issues[("high", other)] == ["EVT-004"]
    assert "EVT-004" not in issues[("high", example)]
    assert [event["flare_event_id"] for event in events] == original


def test_overlapping_rules_keep_the_same_event_uid():
    events = [
        mode1_event("EVT-001", "example.com", "high"),
        mode1_event("EVT-002", "example.com", "medium"),
        mode1_event("EVT-003", "example.com", "critical"),
        mode1_event("EVT-004", "another-domain.com", "high", identifier="10"),
    ]
    rules = [
        ("A", lambda event: event["grouping_name"] == "example.com"),
        ("B", lambda event: event["flare_event_id"] in {"EVT-002", "EVT-003"}),
        ("C", lambda event: event["flare_event_id"] == "EVT-003"),
    ]
    membership = {name: [] for name, _match in rules}
    for name, match in rules:
        for event in events:
            if match(event):
                membership[name].append(event["flare_event_id"])
    assert membership["A"] == ["EVT-001", "EVT-002", "EVT-003"]
    assert membership["B"] == ["EVT-002", "EVT-003"]
    assert membership["C"] == ["EVT-003"]
    assert events[2]["flare_event_id"] == "EVT-003"
    writeback_description = issue_description(events[2])
    assert event_ids_from_alerts([{"description": writeback_description}]) == ["EVT-003"]
    severities = set()
    rules_dir = Path(__file__).resolve().parents[2] / "CorrelationRules"
    for path in rules_dir.glob("FlareExposure_*.yml"):
        severities.update(re.findall(r'xdm\.alert\.severity = "([^"]*)"', path.read_text()))
    assert severities == {"info", "low", "medium", "high", "critical"}


def test_empty_page_follows_the_continuation_cursor():
    pages = [
        {"items": [], "next": "cursor-b"},
        {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None},
    ]
    client = FakeClient(pages)
    events, _state = fetch_tenant_events(client, "17", {}, "1 day", ["high"], ["paste"], 5)
    assert [event["flare_event_id"] for event in events] == ["event-1"]
    assert client.calls == [None, "cursor-b"]


def test_a_repeated_cursor_does_not_request_another_page():
    pages = [
        {"items": [feed_record("event-1", "2026-01-01T00:00:00Z")], "next": "same"},
        {"items": [feed_record("event-2", "2026-01-01T00:01:00Z")], "next": "same"},
        {"items": [feed_record("event-3", "2026-01-01T00:02:00Z")], "next": None},
    ]
    client = FakeClient(pages)
    events, _state = fetch_tenant_events(client, "17", {}, "1 day", [], [], 5)
    assert [event["flare_event_id"] for event in events] == ["event-1", "event-2"]
    assert client.calls == [None, "same"]


def test_missing_uid_is_skipped_and_the_next_event_is_kept(monkeypatch):
    logs = []
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    page = {
        "items": [
            {"metadata": {"severity": "high", "type": "paste", "matched_at": "2026-01-01T00:00:00Z"}},
            feed_record("event-2", "2026-01-01T00:01:00Z", severity="low"),
        ],
        "next": None,
    }
    events, _state = fetch_tenant_events(FakeClient([page]), "17", {}, "1 day", [], [], 5)
    assert [event["flare_event_id"] for event in events] == ["event-2"]
    assert "no event uid" in " ".join(logs)


def test_tenant_search_sends_filters_and_retries_rate_limits():
    client = Client("https://api.flare.io", "flare-key", True, False)
    captured: dict = {}

    def fake_http(**kwargs):
        captured.update(kwargs)
        return {"items": [], "next": None}

    client._http_request = fake_http  # type: ignore[method-assign]
    client._tokens["17"] = "issued-token"
    client.search_events("17", "cursor-a", "2026-01-01T00:00:00Z", ["high"], ["paste"])
    assert captured["json_data"]["filters"]["severity"] == ["high"]
    assert captured["json_data"]["filters"]["type"] == ["paste"]
    assert captured["json_data"]["filters"]["matched_at"] == {"gte": "2026-01-01T00:00:00Z"}
    assert captured["json_data"]["from"] == "cursor-a"
    assert captured["retries"] == 4
    assert 429 in captured["status_list_to_retry"]
    assert 500 in captured["status_list_to_retry"]
    assert captured["headers"]["Authorization"] == "Bearer issued-token"
    assert "flare-key" not in json.dumps(captured["json_data"])


def test_authentication_failure_is_logged_without_the_api_key(monkeypatch):
    logs = []
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    client = Client("https://api.flare.io", "flare-key", True, False)

    def fake_http(**_kwargs):
        raise DemistoException("api_key=supersecret token=abc")

    client._http_request = fake_http  # type: ignore[method-assign]
    with pytest.raises(DemistoException):
        client.token_for("17")
    text = " ".join(logs)
    assert "authentication failed" in text
    assert "supersecret" not in text
    assert "token=abc" not in text


def test_fetch_events_mode_does_not_call_create_alert(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []
    promoted = []
    logs = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda *_args, **_kwargs: promoted.append("called"),
    )
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    page = {
        "items": [
            feed_record(
                "event-1",
                "2026-01-01T00:00:00Z",
                severity="high",
                identifiers=[{"id": 9, "name": "example.com"}],
            )
        ],
        "next": None,
    }
    params = {"tenants": "17", "first_fetch": "1 day"}
    next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    store_and_promote(params, {}, next_run, events)
    assert sent == ["event-1"]
    assert promoted == []
    assert "pending_alerts" not in demisto.getLastRun()
    summary = " ".join(logs)
    assert "mode=fetch_events" in summary
    assert "direct_promotion=false" in summary
    assert "status=success" in summary
    assert "retrieved=1" in summary
    assert "ingested=1" in summary
    assert "pages=1" in summary
    assert "flare-key" not in summary


def test_fetch_alerts_mode_does_not_call_create_alert(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []
    promoted = []
    logs = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda *_args, **_kwargs: promoted.append("called"),
    )
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    params = {
        "tenants": "747671",
        "fetch_alerts": True,
        "enable_direct_alert_promotion": False,
        "first_fetch": "3 days",
    }
    next_run, events = fetch_events(AlertClient(), {}, params, 10)
    store_and_promote(params, {}, next_run, events)
    assert sent == ["alert-event-1"]
    assert promoted == []
    summary = " ".join(logs)
    assert "mode=fetch_alerts" in summary
    assert "direct_promotion=false" in summary
    assert "issue_creation=correlation_rules" in summary
    assert events[0]["flare_issue_mode"] == ISSUE_MODE_CORRELATION


def test_fetch_alerts_dap_persists_without_create_alert(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []
    xsiam_calls = []

    def track_send(events, vendor, product, **_kwargs):
        sent.append(events[0]["flare_event_id"])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda *_args, **_kwargs: xsiam_calls.append("called") or RecordingPromotion(),
    )
    ad_001 = {**SAVED_ALERT, "id": "AD-001", "name": "Look-alike Domains", "search_types": ["lookalike_discovery"]}
    ad_002 = {**SAVED_ALERT, "id": "AD-002", "name": "Critical Monitoring", "search_types": ["leak"]}
    ad_003 = {**SAVED_ALERT, "id": "AD-003", "name": "Open Web Watch", "search_types": ["paste"]}

    class ThreeDefinitionsClient(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [ad_001, ad_002, ad_003], "next": None}

        def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
            self.alert_calls.append({"alert_id": alert["id"], "types": list(alert.get("search_types") or [])})
            uid = {
                "AD-001": "EVT-101",
                "AD-002": "EVT-201",
                "AD-003": "EVT-301",
            }[str(alert["id"])]
            if str(alert["id"]) == "AD-001":
                items = [
                    feed_record("EVT-101", "2026-11-05T00:00:00Z", severity="high"),
                    feed_record("EVT-102", "2026-11-05T00:00:01Z", severity="high"),
                    feed_record("EVT-103", "2026-11-05T00:00:02Z", severity="critical"),
                ]
            elif str(alert["id"]) == "AD-002":
                items = [
                    feed_record("EVT-201", "2026-11-05T00:00:03Z", severity="medium"),
                    feed_record("EVT-202", "2026-11-05T00:00:04Z", severity="medium"),
                ]
            else:
                items = [feed_record(uid, "2026-11-05T00:00:05Z", severity="low")]
            return {"items": items, "next": None}

    params = {
        "tenants": "747671",
        "fetch_alerts": True,
        "enable_direct_alert_promotion": True,
        "first_fetch": "3 days",
    }
    next_run, events = fetch_events(ThreeDefinitionsClient(), {}, params, 20)
    stats = next_run["_ingestion_stats"]
    store_and_promote(params, {}, next_run, events)
    assert "_ingestion_stats" not in next_run
    assert len(sent) == 6
    assert xsiam_calls == []
    assert stats["mode"] == "fetch_alerts_dap"
    assert stats["issue_creation"] == "correlation_alert_definition"
    assert stats.get("alert_definition_promotion_succeeded", 0) == 0
    assert stats.get("promotion_attempted", 0) == 0
    assert all(event["flare_issue_mode"] == ISSUE_MODE_DAP for event in events)
    assert all(event.get("flare_alert_id") for event in events)


def test_store_and_promote_events_dap_never_calls_promote_dap_events(monkeypatch):
    demisto.setIntegrationContext({})
    promotion_called = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.promote_dap_events",
        lambda *_args, **_kwargs: promotion_called.append("called") or (set(), []),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    events = promotion_events(2)
    params = {**XSIAM_PARAMS, "enable_direct_alert_promotion": True, "fetch_alerts": False}
    store_and_promote(params, {}, {"tenants": {}}, events)
    assert promotion_called == []


def test_store_and_promote_alerts_dap_never_calls_promote_dap_alert_definitions(monkeypatch):
    demisto.setIntegrationContext({})
    promotion_called = []
    create_called = []

    class BlockPromotion:
        def create_alert(self, alert):
            create_called.append(alert)
            return "created", "uuid", ""

    monkeypatch.setattr(
        "FlareExposureEventCollector.promote_dap_alert_definitions",
        lambda *_args, **_kwargs: promotion_called.append("called") or (set(), []),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    events = [
        {
            "flare_event_id": "evt-a",
            "flare_alert_id": "453886",
            "flare_alert_name": "Flare-Alert-LeakedCreds",
            "severity": "high",
        }
    ]
    params = {
        "fetch_alerts": True,
        "enable_direct_alert_promotion": True,
        "tenants": "747671",
    }
    store_and_promote(params, {}, {"tenants": {}}, events)
    assert promotion_called == []
    assert create_called == []


def test_dap_alert_definition_payload_uses_definition_identity_not_event_uid():
    events = [
        build_event(
            "747671",
            feed_record("EVT-101", "2026-11-05T00:00:00Z", severity="high"),
            alert={**SAVED_ALERT, "id": "AD-001", "name": "Look-alike Domains"},
        )
    ]
    parsed = alert_definition_to_parsed_alert("AD-001", "Look-alike Domains", events, "lab")
    assert "Look-alike Domains" in parsed["alert_name"]
    assert "AD-001" in parsed["description"]
    assert "EVT-101" in parsed["description"]
    assert parsed.get("flare_alert_definition_id") == "AD-001"
    wire = alert_for_create(parsed)
    assert "flare_alert_definition_id" not in wire
    assert wire["alert_name"].startswith("Flare - lab -")


def test_group_events_by_alert_definition_overlapping_uids():
    first = build_event(
        "747671",
        feed_record("EVT-101", "2026-11-05T00:00:00Z", severity="high"),
        alert={**SAVED_ALERT, "id": "AD-001", "name": "alpha"},
    )
    second = build_event(
        "747671",
        feed_record("EVT-101", "2026-11-05T00:00:01Z", severity="critical"),
        alert={**SAVED_ALERT, "id": "AD-002", "name": "beta"},
    )
    merged = dict(first)
    from FlareExposureEventCollector import merge_duplicate_event

    merge_duplicate_event(merged, second)
    groups = group_events_by_alert_definition([merged])
    assert set(groups) == {"747671|AD-001", "747671|AD-002"}
    assert len(groups["747671|AD-001"]["events"]) == 1
    assert groups["747671|AD-001"]["events"][0]["flare_event_id"] == "EVT-101"


def test_checkpoint_persistence_failure_keeps_the_dataset_row(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []
    logs = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))

    def boom(_value):
        raise DemistoException("checkpoint store failed token=secret")

    monkeypatch.setattr(demisto, "setLastRun", boom)
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    params = {"tenants": "17", "first_fetch": "1 day"}
    next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    with pytest.raises(DemistoException):
        store_and_promote(params, {}, next_run, events)
    assert sent == ["event-1"]
    assert "event-1" in demisto.getIntegrationContext()["stored_event_uids"]
    text = " ".join(logs)
    assert "checkpoint persistence failed" in text
    assert "token=secret" not in text


def test_full_event_failure_does_not_drop_the_next_event():
    class OneBroken(FakeClient):
        def get_event(self, tenant_key, uid):
            if uid == "event-1":
                raise DemistoException("api_key=supersecret")
            return {"data": {"url": "https://example.invalid/item"}}

    page = {
        "items": [
            feed_record("event-1", "2026-01-01T00:00:00Z", severity="high"),
            feed_record("event-2", "2026-01-01T00:01:00Z", severity="low"),
        ],
        "next": None,
    }
    events, state = fetch_tenant_events(OneBroken([page]), "17", {}, "1 day", [], [], 5, fetch_full_event=True)
    assert [event["flare_event_id"] for event in events] == ["event-1", "event-2"]
    assert events[0]["event_data"] == ""
    assert events[1]["source_url"] == "https://example.invalid/item"
    assert state["blocked_uids"] == []


def test_feed_skip_uids_uses_stored_uids_for_dap_and_correlation():
    demisto.setIntegrationContext({"stored_event_uids": ["event-1"], "promoted_event_uids": []})
    assert "event-1" in feed_skip_uids(True)
    assert "event-1" in feed_skip_uids(False)
    assert "event-1" in feed_skip_uids(True, alert_definition_dap=True)
    demisto.setIntegrationContext({"stored_event_uids": [], "promoted_event_uids": ["event-2"]})
    assert "event-2" not in feed_skip_uids(True)
    assert "event-2" not in feed_skip_uids(False)


def test_dap_fetch_skips_uid_already_stored_on_instance():
    demisto.setIntegrationContext({"stored_event_uids": ["event-1"]})
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    params = {**XSIAM_PARAMS, "tenants": "17"}
    _next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    assert events == []


def test_correlation_fetch_skips_uid_stored_on_this_instance():
    demisto.setIntegrationContext({"stored_event_uids": ["event-1"]})
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    params = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False, "tenants": "17"}
    _next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    assert events == []


def test_instance_isolation_two_dap_instances_promote_same_uid(monkeypatch):
    """Test A / E: promotion on instance A must not suppress instance B."""
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    alerts = {"A": [], "B": []}
    alert_uuids = {"A": SAMPLE_ALERT_UUID, "B": "5f0c2d1e-8b7a-4c69-9e3d-1a2b3c4d5e6f"}

    class TaggedPromotion:
        def __init__(self, tag):
            self.tag = tag

        def create_alert(self, alert):
            alerts[self.tag].append(alert["flare_event_id"])
            return "created", alert_uuids[self.tag], ""

    events = promotion_events(1)

    demisto.setIntegrationContext({})
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: TaggedPromotion("A"),
    )
    promote_dap_events({**XSIAM_PARAMS, "instance_tag": "instance-a"}, events)
    context_a = dict(demisto.getIntegrationContext())

    demisto.setIntegrationContext({})
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: TaggedPromotion("B"),
    )
    promote_dap_events({**XSIAM_PARAMS, "instance_tag": "instance-b"}, events)
    context_b = demisto.getIntegrationContext()

    assert alerts["A"] == alerts["B"] == ["event-1"]
    assert context_a["promoted_event_uids"] == ["event-1"]
    assert context_b["promoted_event_uids"] == ["event-1"]
    assert context_a[DAP_PROMOTION_RECORDS_KEY][0]["xsiam_alert_id"] == alert_uuids["A"]
    assert context_b[DAP_PROMOTION_RECORDS_KEY][0]["xsiam_alert_id"] == alert_uuids["B"]


def test_instance_isolation_dap_instance_and_correlation_instance_same_uid(monkeypatch):
    """Test B / G: DAP promotion on A must not block correlation ingest on B."""
    sent = []
    promoted = []

    def capture_send(events, vendor, product, **_kwargs):
        sent.append(dict(events[0]))

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", capture_send)

    events = promotion_events(1)
    demisto.setIntegrationContext({})
    xsiam = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: xsiam.append(1),
    )
    store_and_promote(XSIAM_PARAMS, {}, {"tenants": {}}, events, direct_promotion=True)
    assert xsiam == []
    assert sent
    assert sent[0]["flare_issue_mode"] == ISSUE_MODE_DAP

    demisto.setIntegrationContext({})
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: promoted.append("called") or RecordingPromotion(),
    )
    corr_params = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False}
    store_and_promote(corr_params, {}, {"tenants": {}}, events, direct_promotion=False)
    assert promoted == []
    assert len(sent) == 2
    assert sent[1]["flare_issue_mode"] == ISSUE_MODE_CORRELATION


def test_instance_isolation_both_correlation_instances_same_uid(monkeypatch):
    """Test C: two correlation instances each ingest; neither calls create_alert."""
    sent = []
    promoted = []

    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_issue_mode"]),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: promoted.append("called"),
    )
    events = promotion_events(1)
    corr = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False}

    demisto.setIntegrationContext({})
    store_and_promote(corr, {}, {"tenants": {}}, events, direct_promotion=False)

    demisto.setIntegrationContext({})
    store_and_promote(corr, {}, {"tenants": {}}, events, direct_promotion=False)

    assert sent == [ISSUE_MODE_CORRELATION, ISSUE_MODE_CORRELATION]
    assert promoted == []


def test_instance_isolation_failed_dap_on_a_does_not_block_b(monkeypatch):
    """Test D: instance A promotion failure must not enter B promotion cache."""
    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", lambda *args, **kwargs: None)

    demisto.setIntegrationContext({})
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: RecordingPromotion(uncertain={"event-1"}),
    )
    events = promotion_events(1)
    promote_dap_events(XSIAM_PARAMS, events)
    assert demisto.getIntegrationContext().get("promoted_event_uids", []) == []

    demisto.setIntegrationContext({})
    promoter_b = RecordingPromotion()
    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: promoter_b)
    promote_dap_events(XSIAM_PARAMS, events)
    assert promoter_b.calls == ["event-1"]
    assert demisto.getIntegrationContext()["promoted_event_uids"] == ["event-1"]


def test_instance_isolation_independent_checkpoints_same_tenant():
    """Test F: advancing one instance last_run must not affect another."""
    last_a = {"tenants": {"17": {"matched_at_gte": "2026-01-02T00:00:00Z", "page_uids": ["a-only"]}}}
    last_b = {"tenants": {"17": {"matched_at_gte": "2026-01-01T00:00:00Z", "page_uids": ["b-only"]}}}
    page = {"items": [feed_record("new-uid", "2026-01-03T00:00:00Z", severity="high")], "next": None}
    params = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False, "tenants": "17"}

    demisto.setLastRun(dict(last_a))
    demisto.setIntegrationContext({})
    next_a, _events_a = fetch_events(FakeClient([page]), last_a, params, 5)
    assert next_a["tenants"]["17"]["matched_at_gte"] >= "2026-01-03T00:00:00Z"
    assert last_b["tenants"]["17"]["matched_at_gte"] == "2026-01-01T00:00:00Z"
    assert last_b["tenants"]["17"]["page_uids"] == ["b-only"]


def test_instance_isolation_toggle_off_after_dap_still_ingests(monkeypatch):
    """Test H: prior DAP promotion records must not block correlation for new fetches."""
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_issue_mode"]),
    )
    events = promotion_events(1)
    demisto.setIntegrationContext(
        {
            "promoted_event_uids": ["event-1"],
            DAP_PROMOTION_RECORDS_KEY: [{"flare_event_uid": "event-1", "xsiam_alert_id": SAMPLE_ALERT_UUID}],
        }
    )
    corr = {**XSIAM_PARAMS, "enable_direct_alert_promotion": False}
    promote_calls = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: promote_calls.append(1),
    )
    store_and_promote(corr, {}, {"tenants": {}}, events, direct_promotion=False)
    assert promote_calls == []
    assert sent == [ISSUE_MODE_CORRELATION]
    assert demisto.getIntegrationContext()[DAP_PROMOTION_RECORDS_KEY]


def test_fetch_events_summary_logs_integration_instance(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    logs = []
    monkeypatch.setattr("FlareExposureEventCollector.write_log", lambda _level, message: logs.append(message))
    monkeypatch.setattr(demisto, "integrationInstance", lambda: "Flare-DAP-prod")
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )
    page = {"items": [feed_record("event-1", "2026-01-01T00:00:00Z", severity="high")], "next": None}
    params = {**XSIAM_PARAMS, "tenants": "17"}
    next_run, events = fetch_events(FakeClient([page]), {}, params, 5)
    store_and_promote(params, {}, next_run, events, direct_promotion=True)
    joined = " ".join(logs)
    assert "integration_instance=Flare-DAP-prod" in joined
    assert "direct_promotion=true" in joined
    assert "issue_creation=correlation_dap_event" in joined
    assert "mode=fetch_events_dap" in joined


def test_integration_instance_identity_uses_platform_api(monkeypatch):
    monkeypatch.setattr(demisto, "integrationInstance", lambda: "flare-collector-02")
    assert integration_instance_identity() == "flare-collector-02"


def test_promote_dap_events_persists_before_create_alert(monkeypatch):
    """Dataset store runs before create_alert for every pending uid."""
    calls = []

    def track_send(events, vendor, product, **_kwargs):
        calls.append(("dataset", events[0]["flare_event_id"]))

    class OrderCheckingPromotion:
        def create_alert(self, alert):
            calls.append(("api", alert["flare_event_id"]))
            return "created", SAMPLE_ALERT_UUID, ""

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda _params: OrderCheckingPromotion(),
    )
    demisto.setIntegrationContext({})
    events = promotion_events(3)
    promote_dap_events(XSIAM_PARAMS, events)
    assert calls == [
        ("dataset", "event-1"),
        ("dataset", "event-2"),
        ("dataset", "event-3"),
        ("api", "event-1"),
        ("api", "event-2"),
        ("api", "event-3"),
    ]


def test_promote_dap_invalid_reply_records_failure_not_promotion(monkeypatch):
    demisto.setIntegrationContext({})
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: None,
    )

    class InvalidReply:
        def create_alert(self, alert):
            return "invalid", None, "create_alert response did not contain a valid alert UUID."

    monkeypatch.setattr("FlareExposureEventCollector.xsiam_client_from_params", lambda _params: InvalidReply())
    events = promotion_events(1)
    promote_dap_events(XSIAM_PARAMS, events)
    assert demisto.getIntegrationContext().get("promoted_event_uids", []) == []
    failures = load_dap_promotion_failures()
    assert len(failures) == 1
    assert failures[0]["flare_event_uid"] == "event-1"
    assert failures[0]["outcome"] == "invalid"
    assert "valid alert UUID" in failures[0]["reason"]


def test_create_alert_failure_reason_for_malformed_reply():
    assert "valid alert UUID" in create_alert_failure_reason({"reply": True}, "invalid")
    assert "rejected" in create_alert_failure_reason({"reply": {"err_code": 400, "err_msg": "bad"}}, "rejected").lower()


def test_remember_dap_promotion_failure_keeps_prior_entries():
    demisto.setIntegrationContext({})
    remember_dap_promotion_failure("uid-a", "invalid", "missing uuid")
    remember_dap_promotion_failure("uid-b", "rejected", "forbidden")
    stored = demisto.getIntegrationContext()[DAP_PROMOTION_FAILURES_KEY]
    assert len(stored) == 2
    assert stored[0]["flare_event_uid"] == "uid-a"
    assert stored[1]["flare_event_uid"] == "uid-b"


ALERTS_FETCH_PARAMS = {
    "tenants": "747671",
    "fetch_alerts": True,
    "first_fetch": "3 days",
}

ALERTS_STATE_KEY = "747671:436059"


class TwoEventAlertClient(AlertClient):
    """One enabled alert; service category returns evt-a and evt-b in order."""

    def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
        self.alert_calls.append(
            {
                "alert_id": alert["id"],
                "from": from_cursor,
                "matched_at_gte": matched_at_gte,
                "types": list(alert.get("search_types") or []),
            }
        )
        types = list(alert.get("search_types") or [])
        if types == ["service"]:
            items = [
                feed_record("evt-a", "2026-11-05T00:00:00Z", severity="critical"),
                feed_record("evt-b", "2026-11-05T00:00:01Z", severity="critical"),
            ]
            return {"items": items, "next": None}
        if types == ["leak"]:
            return {"items": [], "next": None}
        return super().search_alert_events(tenant_key, alert, from_cursor, matched_at_gte)


def test_alerts_dap_off_success_advances_category_checkpoint(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []

    def track_send(events, vendor, product, **_kwargs):
        sent.append(events[0]["flare_event_id"])

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    client = AlertClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, ALERTS_FETCH_PARAMS, 10)
    assert next_run["alerts"][ALERTS_STATE_KEY]["categories"] == {}
    store_and_promote(ALERTS_FETCH_PARAMS, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert sent == ["alert-event-1"]
    assert saved["alerts"][ALERTS_STATE_KEY]["categories"]["service"] == "2026-11-05T00:00:00Z"
    demisto.setLastRun(saved)
    client2 = AlertClient()
    _next, retry_events = fetch_events(client2, demisto.getLastRun(), ALERTS_FETCH_PARAMS, 10)
    assert retry_events == []


def test_alerts_dap_off_dataset_failure_holds_category_checkpoint(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    fail_once = {"evt-b"}

    def track_send(events, vendor, product, **_kwargs):
        uid = events[0]["flare_event_id"]
        if uid in fail_once:
            fail_once.discard(uid)
            raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    client = TwoEventAlertClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, ALERTS_FETCH_PARAMS, 20)
    store_and_promote(ALERTS_FETCH_PARAMS, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    progress = saved["alerts"][ALERTS_STATE_KEY]["category_progress"]["service"]
    assert progress["blocked_uids"] == [{"uid": "evt-b", "matched_at": "2026-11-05T00:00:01Z"}]
    stored = demisto.getIntegrationContext().get("stored_event_uids", [])
    assert "evt-b" not in stored
    assert "evt-a" in stored
    client2 = TwoEventAlertClient()
    retry_run, retry_events = fetch_events(client2, demisto.getLastRun(), ALERTS_FETCH_PARAMS, 20)
    store_and_promote(ALERTS_FETCH_PARAMS, demisto.getLastRun(), retry_run, retry_events)
    assert [event["flare_event_id"] for event in retry_events] == ["evt-b"]


def test_alerts_dap_on_dataset_success_advances_checkpoint_without_create_alert(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    sent = []
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product, **_kwargs: sent.append(events[0]["flare_event_id"]),
    )
    promoter = RecordingPromotion()
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda *_args, **_kwargs: promoter,
    )
    params = {
        **XSIAM_PARAMS,
        **ALERTS_FETCH_PARAMS,
        "enable_direct_alert_promotion": True,
    }
    client = AlertClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, params, 10)
    store_and_promote(params, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert sent == ["alert-event-1"]
    assert saved["alerts"][ALERTS_STATE_KEY]["categories"]["service"] == "2026-11-05T00:00:00Z"
    assert promoter.calls == []


def test_alerts_dap_on_dataset_failure_holds_checkpoint(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    promoter = RecordingPromotion()
    monkeypatch.setattr(
        "FlareExposureEventCollector.xsiam_client_from_params",
        lambda *_args, **_kwargs: promoter,
    )

    def fail_send(events, vendor, product, **_kwargs):
        raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fail_send)
    params = {
        **XSIAM_PARAMS,
        **ALERTS_FETCH_PARAMS,
        "enable_direct_alert_promotion": True,
    }
    client = AlertClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, params, 10)
    store_and_promote(params, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert promoter.calls == []
    progress = saved["alerts"][ALERTS_STATE_KEY]["category_progress"]["service"]
    assert progress["blocked_uids"][0]["uid"] == "alert-event-1"


def test_alerts_partial_dataset_success_keeps_failed_event_retryable(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    fail_once = {"evt-b"}

    def track_send(events, vendor, product, **_kwargs):
        uid = events[0]["flare_event_id"]
        if uid in fail_once:
            fail_once.discard(uid)
            raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    client = TwoEventAlertClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, ALERTS_FETCH_PARAMS, 20)
    store_and_promote(ALERTS_FETCH_PARAMS, last_run, next_run, events)
    demisto.setLastRun(next_run)
    stored = demisto.getIntegrationContext().get("stored_event_uids", [])
    assert "evt-a" in stored
    assert "evt-b" not in stored
    client2 = TwoEventAlertClient()
    retry_run, retry = fetch_events(client2, demisto.getLastRun(), ALERTS_FETCH_PARAMS, 20)
    assert [event["flare_event_id"] for event in retry] == ["evt-b"]


def test_alerts_two_definitions_failure_in_one_does_not_corrupt_the_other(monkeypatch):
    demisto.setIntegrationContext({})
    demisto.setLastRun({})
    fail_uids = {"evt-bad"}

    def track_send(events, vendor, product, **_kwargs):
        uid = events[0]["flare_event_id"]
        if uid in fail_uids:
            raise DemistoException("dataset unavailable")

    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", track_send)
    good = {**SAVED_ALERT, "id": 1000, "name": "good", "search_types": ["leak"]}
    bad = {**SAVED_ALERT, "id": 1001, "name": "bad", "search_types": ["service"]}

    class TwoDefinitionClient(AlertClient):
        def list_alerts(self, tenant_key, from_cursor):
            if from_cursor:
                return {"items": [], "next": None}
            return {"items": [bad, good], "next": None}

        def search_alert_events(self, tenant_key, alert, from_cursor, matched_at_gte):
            if alert["id"] == 1001:
                return {
                    "items": [feed_record("evt-bad", "2026-11-05T00:00:00Z", severity="critical")],
                    "next": None,
                }
            return {
                "items": [feed_record("evt-good", "2026-11-05T00:00:01Z", severity="critical")],
                "next": None,
            }

    client = TwoDefinitionClient()
    last_run = {"global_time": "", "alerts": {}}
    next_run, events = fetch_events(client, last_run, ALERTS_FETCH_PARAMS, 20)
    store_and_promote(ALERTS_FETCH_PARAMS, last_run, next_run, events)
    demisto.setLastRun(next_run)
    saved = demisto.getLastRun()
    assert saved["alerts"]["747671:1000"]["categories"]["leak"] == "2026-11-05T00:00:01Z"
    bad_progress = saved["alerts"]["747671:1001"]["category_progress"]["service"]
    assert bad_progress["blocked_uids"][0]["uid"] == "evt-bad"


def test_alerts_fetch_alone_does_not_commit_category_timestamps():
    client = AlertClient()
    last_run = {"global_time": "2026-11-01T00:00:00Z", "alerts": {}}
    next_run, events = fetch_events(client, last_run, ALERTS_FETCH_PARAMS, 10)
    assert events
    assert next_run["global_time"] == "2026-11-01T00:00:00Z"
    assert next_run["alerts"][ALERTS_STATE_KEY].get("categories") == {}


class FakeActionClient:
    def __init__(self):
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def get_event_field_details(self, tenant, event_uid, field_path):
        self.calls.append(("get_event_field_details", (tenant, event_uid, field_path), {}))
        return {"field": field_path, "items": ["v1"]}

    def get_event_ai_insights(self, tenant, *, index, source, id):
        self.calls.append(("get_event_ai_insights", (tenant,), {"index": index, "source": source, "id": id}))
        return {"summary": "AI insight"}

    def execute_credential_action(self, tenant, action_type, credential_ids):
        self.calls.append(("execute_credential_action", (tenant, action_type, credential_ids), {}))
        return {"status": "ok", "credential_ids": credential_ids}

    def update_tenant_metadata(self, tenant, payload):
        self.calls.append(("update_tenant_metadata", (tenant, payload), {}))
        return {"updated": True, "payload": payload}

    def explain_identifier_match(self, tenant, event_uid, identifier_id):
        self.calls.append(("explain_identifier_match", (tenant, event_uid, identifier_id), {}))
        return {"reason": "domain match"}

    def list_identifiers(self, tenant, query_params):
        self.calls.append(("list_identifiers", (tenant, query_params), {}))
        return {"items": [{"id": 1}]}

    def get_identifier_details(self, tenant, identifier_id):
        self.calls.append(("get_identifier_details", (tenant, identifier_id), {}))
        return {"id": identifier_id}

    def list_alert_rules(self, tenant, query_params):
        self.calls.append(("list_alert_rules", (tenant, query_params), {}))
        return {"items": [{"id": 10}]}

    def list_alert_channels(self, tenant, channel_type):
        self.calls.append(("list_alert_channels", (tenant, channel_type), {}))
        return {"items": [{"type": channel_type}]}

    def list_threat_entities(self, tenant, body):
        self.calls.append(("list_threat_entities", (tenant, body), {}))
        return {"items": [{"id": "ent-1"}]}

    def get_entity_details(self, tenant, entity_id):
        self.calls.append(("get_entity_details", (tenant, entity_id), {}))
        return {"id": entity_id}

    def list_entity_relations(self, tenant, entity_id, relation_types):
        self.calls.append(("list_entity_relations", (tenant, entity_id, relation_types), {}))
        return {"relations": [{"type": "uses"}]}


def test_parse_event_uid_valid_and_invalid():
    from FlareExposureEventCollector import parse_event_uid

    assert parse_event_uid("blog_post/piratebuhta/post_2026") == ("blog_post", "piratebuhta", "post_2026")
    with pytest.raises(DemistoException, match="Invalid event_uid"):
        parse_event_uid("missing-slashes")


def test_event_and_credential_action_commands():
    from FlareExposureEventCollector import (
        execute_credential_action_command,
        explain_identifier_match_command,
        get_event_ai_insights_command,
        get_event_field_details_command,
        update_tenant_metadata_command,
    )

    client = FakeActionClient()
    params = {"tenants": "747671"}

    res = get_event_field_details_command(client, params, {"event_uid": "a/b/c", "field_path": "features.emails"})
    assert res.outputs_prefix == "Flare.EventFieldDetails"

    res = get_event_ai_insights_command(client, params, {"event_uid": "listing/market/id-1"})
    assert res.outputs_prefix == "Flare.EventAIInsights"
    assert client.calls[-1][2] == {"index": "listing", "source": "market", "id": "id-1"}

    res = execute_credential_action_command(client, params, {"action_type": "remediate", "credential_ids": "c1,c2"})
    assert res.outputs_prefix == "Flare.CredentialAction"

    res = update_tenant_metadata_command(
        client, params, {"event_uid": "a/b/c", "severity": "high", "tags": "t1,t2", "notes": "checked"}
    )
    assert res.outputs_prefix == "Flare.EventTenantMetadata"
    assert res.outputs["payload"]["tags"] == ["t1", "t2"]

    res = explain_identifier_match_command(client, params, {"event_uid": "a/b/c", "identifier_id": "99"})
    assert res.outputs_prefix == "Flare.IdentifierExplanation"


def test_identifier_alert_and_entity_list_commands():
    from FlareExposureEventCollector import (
        get_entity_details_command,
        get_identifier_details_command,
        list_alert_channels_command,
        list_alerts_command,
        list_entities_command,
        list_entity_relations_command,
        list_identifiers_command,
    )

    client = FakeActionClient()
    params = {"tenants": "747671"}

    assert list_identifiers_command(client, params, {"type": "domain", "limit": "10"}).outputs_prefix == "Flare.Identifiers"
    assert get_identifier_details_command(client, params, {"identifier_id": "55"}).outputs_prefix == "Flare.Identifier"
    assert list_alerts_command(client, params, {"limit": "5"}).outputs_prefix == "Flare.Alerts"
    assert list_alert_channels_command(client, params, {"type": "slack"}).outputs_prefix == "Flare.AlertChannels"
    assert list_entities_command(client, params, {"query": "apt", "limit": "10"}).outputs_prefix == "Flare.Entities"
    assert get_entity_details_command(client, params, {"entity_id": "ent-1"}).outputs_prefix == "Flare.Entity"
    assert (
        list_entity_relations_command(client, params, {"entity_id": "ent-1", "relation_types": "uses,targets"}).outputs_prefix
        == "Flare.EntityRelations"
    )


def test_phase1_dap_lookup_cache_first_and_api_fallback():
    from FlareExposureEventCollector import (
        DAP_EVENT_SNAPSHOT_KEY,
        resolve_dap_finding_fields_from_alert_name,
    )

    class TwoArgEventClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def get_event(self, tenant_key: str, uid: str) -> dict:
            self.calls.append((tenant_key, uid))
            return {
                "metadata": {
                    "uid": uid,
                    "type": "paste",
                    "severity": "info",
                    "matched_at": "2026-01-02T00:00:00Z",
                    "flare_url": "https://app.flare.io/events/evt-miss",
                },
                "data": {"title": "Leak paste", "features": {"domains": ["example.com"]}},
            }

    # Cache hit with full event body avoids API call.
    cached = build_event("747671", feed_record("evt-hit", "2026-01-01T00:00:00Z", severity="high"), instance_tag="prod")
    cached["flare_issue_mode"] = ISSUE_MODE_DAP
    cached["event_data"] = '{"title":"cached"}'
    demisto.setIntegrationContext({DAP_EVENT_SNAPSHOT_KEY: {"evt-hit|prod": cached}})
    client = TwoArgEventClient()
    fields, meta = resolve_dap_finding_fields_from_alert_name(
        client,
        {"tenants": "747671", "instance_tag": "prod"},
        alert_name="Flare - Event - prod - evt-hit",
        fetch_full=True,
    )
    assert meta["ok"] is True
    assert meta["source"] == "snapshot"
    assert client.calls == []
    assert fields["flareeventuid"] == "evt-hit"
    assert fields["severity"] == "High"

    # Cache miss falls back to get_event(tenant_key, uid) and normalizes severity ("info" -> "Informational").
    demisto.setIntegrationContext({})
    fields_miss, meta_miss = resolve_dap_finding_fields_from_alert_name(
        client,
        {"tenants": "747671", "instance_tag": "prod"},
        alert_name="Flare - Event - prod - evt-miss",
        fetch_full=True,
    )
    assert meta_miss["ok"] is True
    assert meta_miss["source"] == "full_event"
    assert client.calls == [("747671", "evt-miss")]
    assert fields_miss["flareeventuid"] == "evt-miss"
    assert fields_miss["severity"] == "Informational"
    assert fields_miss["domain"] == "example.com"


def test_phase1_merge_duplicate_event_always_merges_higher_severity():
    from FlareExposureEventCollector import merge_duplicate_event

    # Both lack event_data: higher severity wins.
    low = build_event("747671", feed_record("evt-1", "2026-01-01T00:00:00Z", severity="low"))
    crit = build_event("747671", feed_record("evt-1", "2026-01-01T00:00:00Z", severity="critical"))
    merge_duplicate_event(low, crit)
    assert low["severity"] == "critical"

    # Both have event_data: lower severity never overwrites higher.
    high = build_event("747671", feed_record("evt-2", "2026-01-01T00:00:00Z", severity="high"))
    high["event_data"] = '{"a":1}'
    med = build_event("747671", feed_record("evt-2", "2026-01-01T00:00:00Z", severity="medium"))
    med["event_data"] = '{"b":2}'
    merge_duplicate_event(high, med)
    assert high["severity"] == "high"

    # Both have event_data: higher severity upgrades lower.
    merge_duplicate_event(med, crit)
    assert med["severity"] == "critical"


def test_phase1_fetch_saved_alerts_preserves_checkpoints_on_list_failure():
    class FailingListClient:
        def list_alerts(self, tenant_key: str, from_cursor: str | None) -> dict:
            raise DemistoException("temporary 503")

    last_run = {
        "tenants": {},
        "alerts": {
            "747671:AD-1": {
                "categories": {"listing": "2026-01-05T00:00:00Z"},
            }
        },
        "global_time": "2026-01-05T00:00:00Z",
    }
    next_run, events = fetch_saved_alerts(
        FailingListClient(),
        last_run,
        {"tenants": "747671", "first_fetch": "3 days"},
        10,
    )
    assert events == []
    assert next_run["alerts"]["747671:AD-1"] == {"categories": {"listing": "2026-01-05T00:00:00Z"}}


def test_phase1_persist_events_batches_context_writes_and_preserves_order(monkeypatch):
    from FlareExposureEventCollector import STORED_EVENT_UIDS_KEY, persist_events

    demisto.setIntegrationContext({})
    sent_order: list[str] = []
    set_context_calls = 0
    orig_set_ctx = demisto.setIntegrationContext

    def counting_set_ctx(ctx):
        nonlocal set_context_calls
        set_context_calls += 1
        return orig_set_ctx(ctx)

    def fake_send(batch, vendor, product):
        uid = batch[0]["flare_event_id"]
        if uid == "evt-bad":
            raise DemistoException("ingest error")
        sent_order.append(uid)

    monkeypatch.setattr(demisto, "setIntegrationContext", counting_set_ctx)
    monkeypatch.setattr("FlareExposureEventCollector.send_events_to_xsiam", fake_send)

    ev1 = build_event("747671", feed_record("evt-1", "2026-01-01T00:00:00Z"))
    ev_bad = build_event("747671", feed_record("evt-bad", "2026-01-01T00:00:01Z"))
    ev2 = build_event("747671", feed_record("evt-2", "2026-01-01T00:00:02Z"))
    persisted = persist_events([ev1, ev_bad, ev2])

    assert sent_order == ["evt-1", "evt-2"]
    assert persisted == {"evt-1", "evt-2"}
    assert set_context_calls == 1
    assert demisto.getIntegrationContext()[STORED_EVENT_UIDS_KEY] == ["evt-1", "evt-2"]


def test_phase1_client_api_endpoints_and_action_payload(monkeypatch):
    from FlareExposureEventCollector import Client

    client = Client("https://api.flare.io", "secret-key", verify=True, proxy=False)
    client._tokens["747671"] = "tok"
    recorded: list[tuple[str, str, dict | None, dict | None]] = []

    def fake_request(method, url_suffix, json_data=None, params=None, headers=None):
        recorded.append((method, url_suffix, json_data, params))
        return {"ok": True}

    monkeypatch.setattr(client, "_request", fake_request)

    client.get_event_ai_insights("747671", index="listing", source="market", id="id 1")
    assert recorded[-1] == (
        "GET",
        "/firework/v2/activities/listing/market/id%201/ai_assistance",
        None,
        None,
    )

    client.get_entity_details("747671", "ent-123")
    assert recorded[-1] == (
        "GET",
        "/firework/v4/entities/ent-123",
        None,
        None,
    )


def test_phase1_manual_get_events_push_applies_dap_mode_and_caches_snapshot(monkeypatch):
    from CommonServerPython import CommandResults
    from FlareExposureEventCollector import DAP_EVENT_SNAPSHOT_KEY, main

    demisto.setIntegrationContext({})
    pushed: list[dict] = []
    monkeypatch.setattr(demisto, "command", lambda: "flare-get-events")
    monkeypatch.setattr(
        demisto,
        "params",
        lambda: {
            "api_key": "test-key",
            "tenants": "747671",
            "instance_tag": "prod-dap",
            "fetch_method": "Fetch via Events",
            "enable_direct_alert_promotion": True,
        },
    )
    monkeypatch.setattr(demisto, "args", lambda: {"should_push_events": "true", "limit": "5"})
    monkeypatch.setattr(
        "FlareExposureEventCollector.get_events_command",
        lambda _client, _params, _args: (
            [build_event("747671", feed_record("evt-manual-1", "2026-01-01T00:00:00Z"), instance_tag="prod-dap")],
            CommandResults(readable_output="ok"),
        ),
    )
    monkeypatch.setattr(
        "FlareExposureEventCollector.send_events_to_xsiam",
        lambda events, vendor, product: pushed.extend(events),
    )
    monkeypatch.setattr("FlareExposureEventCollector.return_results", lambda _res: None)

    main()

    assert len(pushed) == 1
    assert pushed[0]["flare_issue_mode"] == ISSUE_MODE_DAP
    snapshots = demisto.getIntegrationContext().get(DAP_EVENT_SNAPSHOT_KEY) or {}
    assert "evt-manual-1|prod-dap" in snapshots


def test_phase1_dap_snapshot_limit_covers_max_fetch():
    from FlareExposureEventCollector import DAP_EVENT_SNAPSHOT_LIMIT, MAX_EVENTS_CAP

    assert DAP_EVENT_SNAPSHOT_LIMIT >= MAX_EVENTS_CAP


# --- Event-type field extraction and descriptions ---


def test_all_supported_event_types_are_registered():
    from FlareExposureEventCollector import SPEC_EVENT_TYPES

    assert len(SPEC_EVENT_TYPES) == 36
    assert set(SPEC_EVENT_TYPES).issubset(set(ALL_API_EVENT_TYPES))
    assert "listing" in ALL_API_EVENT_TYPES
    assert "lookalike" in ALL_API_EVENT_TYPES
    assert "lookalike_discovery" in ALL_API_EVENT_TYPES
    assert "forum_post" in ALL_API_EVENT_TYPES
    assert "leaked_credential" in ALL_API_EVENT_TYPES
    assert "domain_whois_rdap" in ALL_API_EVENT_TYPES
    assert "experimental" in ALL_API_EVENT_TYPES


def test_listing_extraction_maps_reference_fields():
    data = {
        "actor": {"id": "Elan Sel'Sabagno", "name": "Elan Sel'Sabagno"},
        "classification": {
            "classes": {
                "is_bypass": False,
                "is_carding": True,
                "is_cashout": False,
                "is_doc_fraud": False,
                "is_hacking": False,
                "is_ident_fraud": False,
                "is_misc_financial": False,
                "is_money_xfer": False,
                "is_phishing": False,
                "is_virt_currency": False,
            },
            "types": {
                "is_data": False,
                "is_guide": True,
                "is_hardware": False,
                "is_service": False,
                "is_software": False,
            },
        },
        "content": "Selling testbench data from testbench.qa.flared.io, retrieved on 2026-11-05.",
        "context": {"category_name": "Fraud"},
        "currency": "usd",
        "price": 1.0,
        "ship_from": ["Worldwide"],
        "ship_to": ["Core world"],
        "title": "TestBench market listing for 2026-11-05",
        "url": "https://example.onion/listing",
    }
    raw_feed = {
        "highlights": {"description": ["Selling testbench data from testbench.qa.flared.io, retrieved on 2026-11-05."]},
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "title": None,
    }
    fields = extract_listing(data, raw_feed)
    assert fields["flare_listing_title"] == "TestBench market listing for 2026-11-05"
    assert "Carding" in fields["flare_listing_classification"]
    assert "Guide" in fields["flare_listing_classification"]
    assert "Bypass" not in fields["flare_listing_classification"]
    assert fields["flare_listing_price"] == "1.0"
    assert fields["flare_listing_ship_from"] == "Worldwide"


def test_apply_event_type_fields_on_built_event():
    feed = {
        "metadata": {
            "uid": "listing/alphabet_market/testbench_listing_2026-11-05",
            "type": "listing",
            "severity": "high",
            "matched_at": "2026-11-05T00:09:00.264621Z",
            "estimated_created_at": "2026-11-05T00:00:00Z",
            "flare_url": "https://app.flare.io/#/listing/test",
        },
        "identifiers": [{"id": 23077811, "name": "testbench.qa.flared.io"}],
        "tenant_metadata": {"tags": [], "notes": None, "ignored_at": None, "remediated_at": None},
    }
    full_event = {
        "data": {
            "title": "TestBench market listing for 2026-11-05",
            "content": "Selling testbench data",
            "url": "https://example.onion",
            "currency": "usd",
            "price": 1.0,
            "classification": {"classes": {"is_carding": True}, "types": {"is_guide": True}},
        }
    }
    event = build_event("747671", feed, full_event, instance_tag="flare-dap-8")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    assert event["flare_listing_title"] == "TestBench market listing for 2026-11-05"
    assert str(event.get("event_data") or "").strip()
    assert json.loads(event["event_data"])["title"] == "TestBench market listing for 2026-11-05"


def test_dap_enrichment_maps_listing_typed_fields_to_cli_names():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    event = {
        "flare_issue_mode": "dap",
        "event_type": "listing",
        "flare_event_id": "evt-1",
        "flare_listing_title": "Listing title",
        "flare_listing_price": "9.99",
        "flare_listing_actor_name": "seller-1",
    }
    fields = dap_enrichment_custom_fields(event)
    assert fields["flarelistingtitle"] == "Listing title"
    assert fields["flarelistingprice"] == "9.99"
    assert fields["flarelistingactorname"] == "seller-1"
    assert "flarecredentialemails" not in fields


def test_dap_layout_and_typed_enrichment_field_specs_match_packaged_content():
    import json
    from pathlib import Path

    from FlareExposureEventCollector import DAP_TYPED_ENRICHMENT_FIELD_SPECS

    pack_dir = Path(__file__).resolve().parents[2]
    layout = json.loads((pack_dir / "Layouts/layoutscontainer-Flare_Event.json").read_text())
    core_section_ids = {s["i"] for s in layout["detailsV2"]["tabs"][1]["sections"]}
    assert {"flare-dap-overview", "flare-dap-identifier", "flare-dap-event", "flare-dap-metadata"} <= core_section_ids

    packaged_cli_names = {
        json.loads(path.read_text()).get("cliName") for path in (pack_dir / "IncidentFields").glob("incidentfield-Flare_*.json")
    }
    assert len(DAP_TYPED_ENRICHMENT_FIELD_SPECS) > 0
    for cli_name, event_key in DAP_TYPED_ENRICHMENT_FIELD_SPECS:
        assert cli_name in packaged_cli_names, f"Missing packaged incident field for {cli_name}"
        if event_key.startswith("flare_"):
            expected_cli = f"flare{event_key.removeprefix('flare_').replace('_', '')}"
            assert cli_name == expected_cli


def test_phase3_layout_incident_type_and_enrichment_parity():
    import ast
    import inspect
    from pathlib import Path

    from FlareExposureEventCollector import DAP_TYPED_ENRICHMENT_FIELD_SPECS, dap_enrichment_custom_fields

    pack_dir = Path(__file__).resolve().parents[2]

    # 1. Incident type links to Flare_Event layout without attaching any playbook.
    incident_type = json.loads((pack_dir / "IncidentTypes/incidenttype-Flare_Issue.json").read_text())
    assert incident_type["layout"] == "Flare_Event"
    assert incident_type["playbookId"] == ""

    # 2. Layout fields have no duplicates and match every enrichment field 1-to-1.
    layout = json.loads((pack_dir / "Layouts/layoutscontainer-Flare_Event.json").read_text())
    layout_fields = [
        item["fieldId"]
        for tab in layout["detailsV2"]["tabs"]
        for section in tab.get("sections", [])
        for item in section.get("items", [])
        if item.get("fieldId")
    ]
    assert len(layout_fields) == len(set(layout_fields)), "Duplicate fieldId in Flare_Event layout"

    src = inspect.getsource(dap_enrichment_custom_fields)
    tree = ast.parse(src)
    core_cli = [
        node.elts[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Tuple)
        and len(node.elts) == 2
        and all(isinstance(elt, ast.Constant) and isinstance(elt.value, str) for elt in node.elts)
    ]
    enrichment_cli = core_cli + [cli for cli, _ in DAP_TYPED_ENRICHMENT_FIELD_SPECS]
    assert len(enrichment_cli) == len(set(enrichment_cli)), "Duplicate cliName in dap_enrichment_custom_fields"
    assert set(enrichment_cli) == set(layout_fields)

    finding_tab = layout["detailsV2"]["tabs"][1]
    assert finding_tab["showEmptyFields"] is False
    section_ids = [s["i"] for s in finding_tab["sections"]]
    assert section_ids == [
        "flare-dap-overview",
        "flare-dap-identifier",
        "flare-dap-event",
        "flare-dap-metadata",
        "flare-dap-event-type-details",
    ]
    for sec in finding_tab["sections"]:
        assert "filters" not in sec
        assert "hideWhenEmpty" not in sec

    packaged_cli = {
        json.loads(path.read_text()).get("cliName") for path in (pack_dir / "IncidentFields").glob("incidentfield-Flare_*.json")
    }
    flare_layout_fields = {f for f in layout_fields if f.startswith("flare")}
    assert flare_layout_fields == packaged_cli


def test_phase3_leaked_credential_top_level_extraction_and_fallbacks():
    from FlareExposureEventCollector import (
        category_for_event_type,
        dap_enrichment_custom_fields,
        extract_credential,
    )

    assert category_for_event_type("leaked_credential") == "Leaked Credentials"

    # Top-level scalar/array credential fields + source/imported_at/password without features block.
    feed = {
        "metadata": {
            "uid": "leak/src/cred-1",
            "type": "leaked_credential",
            "severity": "high",
            "matched_at": "2026-11-05T00:00:00Z",
        },
        "identifiers": [{"id": 1, "name": "corp.example"}],
    }
    full_event = {
        "data": {
            "identity_name": "ada@corp.example",
            "email": "ada@corp.example",
            "emails": ["ada@corp.example", "backup@corp.example"],
            "username": "ada",
            "domain": "corp.example",
            "password": "masked-value",
            "imported_at": "2026-11-04T12:00:00Z",
            "source": {"id": "src-42", "name": "StealerLog"},
        }
    }
    event = build_event("747671", feed, full_event, instance_tag="prod")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    assert event["flare_category"] == "Leaked Credentials"
    assert event["email"] == "ada@corp.example"
    assert event["username"] == "ada"
    assert event["domain"] == "corp.example"

    extracted = extract_credential(full_event["data"], feed)
    assert extracted["flare_credential_emails"] == "ada@corp.example, backup@corp.example"
    assert extracted["flare_credential_usernames"] == "ada"
    assert extracted["flare_credential_domains"] == "corp.example"
    assert extracted["flare_credential_password"] == "masked-value"
    assert extracted["flare_credential_imported_at"] == "2026-11-04T12:00:00Z"
    assert extracted["flare_credential_source_id"] == "src-42"
    assert extracted["flare_credential_source_name"] == "StealerLog"

    fields = dap_enrichment_custom_fields(event)
    assert fields["flareexposurecategory"] == "Leaked Credentials"
    assert fields["flarecredentialemails"] == "ada@corp.example, backup@corp.example"
    assert fields["flarecredentialusernames"] == "ada"
    assert fields["flarecredentialdomains"] == "corp.example"
    assert fields["flarecredentialpassword"] == "masked-value"
    assert fields["flarecredentialimportedat"] == "2026-11-04T12:00:00Z"
    assert fields["flarecredentialsourceid"] == "src-42"
    assert fields["flarecredentialsourcename"] == "StealerLog"
    assert fields["flareidentityname"] == "ada@corp.example"

    # Fallbacks in dap_layout_field_raw when typed flare_* keys are absent.
    fallback_fields = dap_enrichment_custom_fields(
        {
            "flare_event_id": "evt-fb",
            "identity_name": "bob@corp.example",
            "emails": ["bob@corp.example"],
            "usernames": ["bob"],
            "domains": ["corp.example"],
        }
    )
    assert fallback_fields["flareidentityname"] == "bob@corp.example"
    assert fallback_fields["flarecredentialemails"] == "bob@corp.example"
    assert fallback_fields["flarecredentialusernames"] == "bob"
    assert fallback_fields["flarecredentialdomains"] == "corp.example"


def test_leaked_credential_populates_all_data_fields_and_works_without_fetch_full_event():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    # Full leaked_credential payload with fetch_full_event=false (data embedded on feed item).
    feed_with_data = {
        "metadata": {
            "uid": "leak/stealer/cred-99",
            "type": "leaked_credential",
            "severity": "critical",
            "matched_at": "2026-11-05T02:00:00Z",
            "flare_url": "https://app.flare.io/#/leak/stealer/cred-99",
        },
        "identifiers": [{"id": 77, "name": "corp.example"}],
        "highlights": {"description": ["Credential match for alice@corp.example"]},
        "data": {
            "identity_name": "alice@corp.example",
            "password": "P@ssw0rd!Example",
            "hash_type": "plaintext",
            "imported_at": "2026-11-04T23:59:00Z",
            "leaked_at": "2026-10-15T00:00:00Z",
            "url": "https://portal.corp.example/login",
            "context": {"category_name": "Stealer Logs"},
            "features": {
                "emails": ["alice@corp.example"],
                "usernames": ["alice"],
                "domains": ["corp.example"],
            },
            "source": {
                "id": "src-9001",
                "name": "RedLine Stealer Combo",
                "type": "stealer_log",
            },
        },
    }

    # Note: full_event={} simulates fetch_full_event=false.
    event = build_event("747671", feed_with_data, full_event={}, instance_tag="prod")
    event["flare_issue_mode"] = "dap"
    apply_event_type_fields(event)
    fields = dap_enrichment_custom_fields(event)

    assert fields["flareexposurecategory"] == "Leaked Credentials"
    assert fields["flareidentityname"] == "alice@corp.example"
    assert fields["flarecredentialpassword"] == "P@ssw0rd!Example"
    assert fields["flarecredentialhashtype"] == "plaintext"
    assert fields["flarecredentialimportedat"] == "2026-11-04T23:59:00Z"
    assert fields["flarecredentialleakedat"] == "2026-10-15T00:00:00Z"
    assert fields["flarecredentialsourceid"] == "src-9001"
    assert fields["flarecredentialsourcename"] == "RedLine Stealer Combo"
    assert fields["flarecredentialsourcetype"] == "stealer_log"
    assert fields["flarecredentialemails"] == "alice@corp.example"
    assert fields["flarecredentialusernames"] == "alice"
    assert fields["flarecredentialdomains"] == "corp.example"
    assert fields["flareeventurl"] == "https://portal.corp.example/login"
    assert fields["flarecontextcategory"] == "Stealer Logs"
    assert fields["flaresourcehighlight"] == "Credential match for alice@corp.example"


def test_phase3_dap_enrichment_severity_username_and_empty_protection():
    from FlareExposureEventCollector import dap_enrichment_custom_fields

    fields = dap_enrichment_custom_fields(
        {
            "flare_issue_mode": "dap",
            "flare_event_id": "evt-phase3",
            "severity": "info",
            "usernames": ["alice"],
            "flare_actor_name": "N/A",
            "flare_event_title": "unavailable",
            "flare_tenant_notes": "null",
            "flare_listing_price": "   ",
            "flare_listing_currency": "{}",
        }
    )
    assert fields["severity"] == "Informational"
    assert fields["username"] == "alice"
    for omitted in (
        "flareactorname",
        "flareeventtitle",
        "flaretenantnotes",
        "flarelistingprice",
        "flarelistingcurrency",
    ):
        assert omitted not in fields

    invalid_sev = dap_enrichment_custom_fields({"flare_event_id": "evt-sev", "severity": "unrecognized"})
    assert "severity" not in invalid_sev


def test_phase3_resolve_dap_finding_preserves_valid_snapshot_fields_over_empty_api_values(monkeypatch):
    import FlareExposureEventCollector as m

    snapshot = {
        "flare_event_id": "evt-merge-1",
        "flare_instance_tag": "prod",
        "flare_tenant_id": "747671",
        "flare_actor_name": "known-actor",
        "flare_event_title": "Known Title",
        "severity": "high",
    }
    monkeypatch.setattr(
        m.demisto,
        "getIntegrationContext",
        lambda: {m.DAP_EVENT_SNAPSHOT_KEY: {"evt-merge-1|prod": snapshot}},
    )

    class _PartialClient:
        def get_event(self, tenant_key, uid):
            return {
                "flare_event_id": uid,
                "flare_actor_name": "N/A",
                "flare_event_title": "unavailable",
                "severity": "   ",
                "flare_listing_price": "42.0",
            }

    fields, meta = m.resolve_dap_finding_fields_from_alert_name(
        _PartialClient(),
        {"tenants": "747671"},
        alert_name="Flare - Event - prod - evt-merge-1",
        fetch_full=True,
    )
    assert meta["ok"] is True
    assert fields["flareactorname"] == "known-actor"
    assert fields["flareeventtitle"] == "Known Title"
    assert fields["severity"] == "High"
    assert fields["flarelistingprice"] == "42.0"


def _sample_payloads() -> dict[str, dict]:
    """Minimal but representative payloads for all 36 spec event types."""
    return {
        "leaked_credential": {
            "identity_name": "alice@corp.example",
            "password": "Secret123!",
            "imported_at": "2026-01-01T00:00:00Z",
            "source": {"id": "src-1", "name": "Combo List"},
        },
        "valid_credential": {
            "identity_name": "bob@corp.example",
            "credential_hash": "abc123",
            "tenant_integration_id": "idp-9",
        },
        "invalid_credential": {
            "identity_name": "carol@corp.example",
            "credential_hash": "def456",
        },
        "mitigated_credential": {
            "identity_name": "dave@corp.example",
            "mitigation_action": "password_reset",
            "credential_hash": "ghi789",
        },
        "stealer_log": {
            "malware_information": {
                "malware_family": "RedLine",
                "infected_at": "2026-01-02T00:00:00Z",
                "file_location": "C:\\Users\\alice\\AppData",
            },
            "victim_information": {
                "username": "alice",
                "hardware": ["HOSTNAME:DESKTOP-1", "CPU:Intel"],
                "ip_address": "203.0.113.10",
                "country_code": "US",
                "os": "Windows 10",
            },
            "credentials": [{"url": "https://portal.example", "username": "alice", "password": "p@ss", "application": "Chrome"}],
            "cookies": [{"host_key": ".example.com", "name": "sid", "value": "xyz", "expires_utc": "2027-01-01"}],
        },
        "bot": {
            "name": "Bot listing",
            "price": 50,
            "currency": "USD",
            "url": "https://market.example/bot/1",
            "victim_information": {
                "installed_at": "2026-01-03T00:00:00Z",
                "country_code": "DE",
                "os": "Windows 11",
                "isp": "ExampleISP",
            },
        },
        "ransomleak": {
            "title": "Leak post",
            "url": "https://blog.example/leak",
            "content": "Plain text leak body",
            "victim_information": {
                "name": "Acme Corp",
                "domain": "acme.example",
                "industry": "Manufacturing",
                "employee_count": 500,
                "country": "US",
            },
        },
        "cc": {
            "owner": "Jane Doe",
            "bin": "411111",
            "brand": "VISA",
            "bank": "Example Bank",
            "expiration": "12/28",
            "country": "US",
            "has_cvv": True,
            "has_pin": False,
            "has_ssn": True,
            "zip": "10001",
        },
        "forum_post": {
            "content": "Forum body",
            "posted_at": "2026-01-04T00:00:00Z",
            "url": "https://forum.example/post/1",
            "actor": {"name": "poster1", "id": "a1"},
            "context": {
                "topic_title": " creds for sale ",
                "category_path_name": "Markets / Fraud",
                "category_name": "Fraud",
                "topic_id": "t-1",
            },
        },
        "forum_topic": {
            "title": "New dump",
            "first_post_preview": "preview text",
            "category_name": "Leaks",
            "tags": ["leak", "dump"],
            "posted_at": "2026-01-05T00:00:00Z",
            "last_reply_at": "2026-01-06T00:00:00Z",
            "url": "https://forum.example/topic/1",
            "actor": {"name": "op", "id": "a2"},
        },
        "forum_profile": {
            "username": "shadow",
            "title": "Vendor",
            "posts_count": 12,
            "registered_at": "2025-01-01T00:00:00Z",
            "last_active_at": "2026-01-07T00:00:00Z",
            "url": "https://forum.example/user/shadow",
        },
        "seller": {
            "about": "Trusted seller",
            "username": "vendorx",
            "rating": 4.8,
            "ratings_count": 100,
            "transactions_count": 250,
            "created_at": "2024-01-01T00:00:00Z",
            "last_active_at": "2026-01-08T00:00:00Z",
            "url": "https://market.example/seller/vendorx",
        },
        "listing": {
            "title": "Market listing title",
            "content": "Listing body",
            "price": 10,
            "currency": "usd",
            "stock_count": 3,
            "escrow": True,
            "url": "https://market.example/listing/1",
            "ship_from": ["Worldwide"],
            "actor": {"name": "seller1", "id": "s1"},
            "context": {"category_name": "Fraud"},
            "classification": {
                "classes": {"is_carding": True, "is_bypass": False},
                "types": {"is_guide": True, "is_service": False},
            },
        },
        "chat_message": {
            "content": "hello",
            "posted_at": "2026-01-09T00:00:00Z",
            "was_forwarded": True,
            "actor": {"name": "chatter", "id": "c1"},
            "context": {"conversation_name": "Private Room", "conversation_id": "conv-1"},
            "forward_info": {
                "forwarded_from_username": "origin",
                "forwarded_message_time": "2026-01-08T00:00:00Z",
                "extra_meta": "keep-me",
            },
        },
        "blog_post": {
            "description": "Blog description",
            "posted_at": "2026-01-10T00:00:00Z",
            "url": "https://blog.example/post",
            "content": "Blog content",
        },
        "paste": {
            "title": "Paste title",
            "content": "full paste content",
            "expires_at": "2026-02-01T00:00:00Z",
            "url": "https://paste.example/1",
            "syntax": "text",
            "actor": {"name": "paster", "id": "p1"},
        },
        "driller_source_code": {
            "repository": "org/repo",
            "title": "config.yml",
            "url": "https://github.com/org/repo",
            "contains_secrets": True,
            "sha": "deadbeef",
            "type": "blob",
            "created_at": "2026-01-11T00:00:00Z",
            "content": "api_key = secret",
            "actor": {"name": "dev", "id": "d1"},
            "secrets": [
                {
                    "secret_type": "api_key",
                    "secret_ciphertext": "cipher",
                    "obfuscated_content": "api_key = ****",
                    "secret_hash": "hash1",
                }
            ],
        },
        "source_code_secret": {"type": "aws_key", "position": {"start_line": 10, "end_line": 12, "start_column": 1}},
        "driller_forum_post": {
            "content": "SE answer",
            "site": "stackoverflow.com",
            "topic_title": "How to rotate keys",
            "created_at": "2026-01-12T00:00:00Z",
            "url": "https://stackoverflow.com/a/1",
            "actor": {"name": "answerer"},
            "topic_id": "q-1",
        },
        "driller_forum_topic": {
            "title": "How to rotate keys",
            "site": "stackoverflow.com",
            "tags": ["security"],
            "created_at": "2026-01-12T00:00:00Z",
            "url": "https://stackoverflow.com/q/1",
            "actor": {"name": "asker"},
        },
        "driller_google": {
            "title": "Exposed PDF",
            "url": "https://files.example/a.pdf",
            "host": "files.example",
            "filename": "a.pdf",
            "filetypes": ["pdf"],
            "search_query": "confidential filetype:pdf",
            "content": "snippet",
            "browser_url": "https://files.example/a.pdf",
        },
        "social_media_account": {
            "username": "brand_impersonator",
            "site": "twitter",
            "url": "https://twitter.com/brand_impersonator",
        },
        "lookalike": {
            "domain": "acme-login.example",
            "identifier_domains": ["acme.example"],
            "registered_at": "2026-01-13T00:00:00Z",
            "issuer": "Let's Encrypt",
            "subject": "CN=acme-login.example",
            "feed": "certificate",
            "cert_data": {"serial": "123", "not_after": "2027-01-01"},
        },
        "domain_title": {"domain": "acme-login.example", "title": "Acme Login", "unexpected_key": {"nested": True}},
        "domain_certificate": {"domain": "acme-login.example", "issuer": "LE", "san": ["www.acme-login.example"]},
        "domain_favicon": {
            "domain": "acme-login.example",
            "favicon_hash": "abc",
            "favicon_url": "https://acme-login.example/f.ico",
        },
        "domain_dns_records": {"domain": "acme-login.example", "a": ["1.2.3.4"], "mx": ["mail.example"]},
        "domain_ip_address": {"domain": "acme-login.example", "ip_address": "1.2.3.4", "asn": 64500},
        "domain_screenshot": {
            "domain": "acme-login.example",
            "screenshot_url": "https://acme-login.example/s.png",
            "taken_at": "2026-01-14",
        },
        "domain_whois_rdap": {"domain": "acme-login.example", "registrar": "Example", "created_at": "2025-01-01"},
        "service": {
            "ip_address": "203.0.113.10",
            "port": 443,
            "service": "https",
            "product": "nginx",
            "hostname": "vpn.example",
            "organization": "Example Org",
            "asn": 64500,
            "country_code": "US",
            "url": "https://vpn.example",
            "content": "banner text",
            "vulnerabilities": ["CVE-2024-0001"],
        },
        "bucket": {"bucket": {"host": "exposed-bucket.example", "provider": "aws"}, "url": "https://exposed-bucket.example"},
        "bucket_object": {
            "url": "https://exposed-bucket.example/secret.csv",
            "bucket": {"host": "exposed-bucket.example", "provider": "aws"},
        },
        "docker_repository": {
            "url": "https://hub.docker.com/r/org/app",
            "pull_count": 1000,
            "star_count": 12,
            "last_updated_at": "2026-01-15T00:00:00Z",
            "registered_at": "2024-01-01T00:00:00Z",
        },
        "docker_image": {
            "tags": [{"repository_name": "org/app", "name": "latest"}],
            "digest": "sha256:abc",
            "os": "linux",
            "architecture": "amd64",
            "last_pushed_at": "2026-01-16T00:00:00Z",
            "content": "image metadata",
        },
        "experimental": {
            "source": "research-feed",
            "url": "https://experimental.example/1",
            "content": "experimental content",
            "attributes": {"alpha": 1, "beta": {"nested": "value"}},
        },
    }


def test_all_36_event_types_titles_details_and_issue_description():
    from FlareExposureEventCollector import (
        SPEC_EVENT_TYPES,
        dap_enrichment_custom_fields,
        event_type_detail_rows,
        event_type_title,
        format_detail_rows,
        issue_description,
    )

    payloads = _sample_payloads()
    assert set(payloads) == set(SPEC_EVENT_TYPES)

    parent_feed = {
        "parent": {
            "data": {
                "repository": "org/repo",
                "title": "config.yml",
                "url": "https://github.com/org/repo",
                "content": "line10 secret",
                "actor": {"name": "dev"},
                "sha": "deadbeef",
                "created_at": "2026-01-11T00:00:00Z",
            }
        }
    }

    for event_type in SPEC_EVENT_TYPES:
        data = payloads[event_type]
        raw_feed = {
            "title": f"Feed title for {event_type}",
            "highlights": {"description": [f"matched text for {event_type}"]},
            "identifiers": [{"id": 1, "name": "acme.example"}],
            "tenant_metadata": {"tags": ["watch"], "notes": "note-1"},
        }
        if event_type == "source_code_secret":
            raw_feed.update(parent_feed)

        title = event_type_title(event_type, data, raw_feed)
        details = format_detail_rows(event_type_detail_rows(event_type, data, raw_feed))
        assert title, f"missing title for {event_type}"
        assert details, f"missing details for {event_type}"

        feed = {
            "metadata": {
                "uid": f"{event_type}/sample/1",
                "type": event_type,
                "severity": "high",
                "matched_at": "2026-01-20T00:00:00Z",
                "estimated_created_at": "2026-01-19T00:00:00Z",
                "flare_url": f"https://app.flare.io/#/{event_type}/1",
            },
            "identifiers": [{"id": 1, "name": "acme.example"}],
            "highlights": {"description": [f"matched text for {event_type}"]},
            "tenant_metadata": {"tags": ["watch"], "notes": "note-1"},
            "title": f"Feed title for {event_type}",
            "data": data,
        }
        if event_type == "source_code_secret":
            feed["parent"] = parent_feed["parent"]

        event = build_event("747671", feed, full_event={}, instance_tag="prod")
        event["flare_issue_mode"] = "dap"
        apply_event_type_fields(event)
        assert event["flare_event_title"] == title
        assert event["flare_event_details"]
        assert event["flare_event_status"] == "open"

        description = issue_description(event)
        assert title in description
        assert "Severity:" in description
        assert "Status:" in description
        assert "Matched date:" in description
        assert "Matched identifiers:" in description
        assert "Matched text:" in description
        assert "Created date:" in description
        assert "Tags:" in description
        assert "Notes:" in description
        assert "Flare event ID:" in description
        assert "View in Flare:" in description
        assert "=== Event details ===" in description
        assert f"event {event['flare_event_id']} (" in description

        fields = dap_enrichment_custom_fields(event)
        assert fields["flareeventtitle"] == title
        assert fields["flareeventdetails"]
        assert fields["flareeventstatus"] == "open"

        # Passwords / secrets preserved where specified.
        if event_type == "leaked_credential":
            assert "Secret123!" in description
            assert fields["flarecredentialpassword"] == "Secret123!"
        if event_type == "stealer_log":
            assert "p@ss" in description
            assert "Stolen credential" in description
        if event_type == "driller_source_code":
            assert "cipher" in description
        if event_type in {
            "domain_title",
            "domain_certificate",
            "domain_favicon",
            "domain_dns_records",
            "domain_ip_address",
            "domain_screenshot",
            "domain_whois_rdap",
        }:
            assert "acme-login.example" in description
            # Generic KV must retain unexpected / nested keys.
            if event_type == "domain_title":
                assert "Unexpected Key Nested: true" in description


def test_lookalike_update_generic_kv_preserves_nested_and_arrays():
    from FlareExposureEventCollector import event_type_detail_rows, format_detail_rows

    data = {
        "domain": "look.example",
        "records": [{"type": "A", "value": "1.2.3.4"}, {"type": "TXT", "value": "v=spf1"}],
        "meta": {"score": 0.9, "flags": ["new", "active"]},
        "brand_new_field": "visible",
    }
    details = format_detail_rows(event_type_detail_rows("domain_dns_records", data, {"title": "DNS changed"}))
    assert "Domain: look.example" in details
    assert "brand_new_field: visible" in details
    assert "records[0].type: A" in details
    assert "records[1].value: v=spf1" in details
    assert "meta.score: 0.9" in details
    assert "meta.flags: new, active" in details


# --- Issue severity aggregation and correlation rule severity ---


@pytest.mark.parametrize(
    ("flare_severity", "expected"),
    [
        ("info", "SEV_010_INFO"),
        ("low", "SEV_020_LOW"),
        ("medium", "SEV_030_MEDIUM"),
        ("high", "SEV_040_HIGH"),
        ("critical", "SEV_050_CRITICAL"),
        ("INFO", "SEV_010_INFO"),
        ("", None),
        ("unknown", None),
    ],
)
def test_xsiam_issue_severity_enum_maps_flare_values(flare_severity: str, expected: str | None) -> None:
    assert xsiam_issue_severity_enum(flare_severity) == expected


@pytest.mark.parametrize(
    ("severities", "expected_enum"),
    [
        (["low"], "SEV_020_LOW"),
        (["medium"], "SEV_030_MEDIUM"),
        (["high"], "SEV_040_HIGH"),
        (["critical"], "SEV_050_CRITICAL"),
        (["low", "medium"], "SEV_030_MEDIUM"),
        (["medium", "high"], "SEV_040_HIGH"),
        (["low", "critical"], "SEV_050_CRITICAL"),
        (["high", "medium", "low"], "SEV_040_HIGH"),
        (["critical", "low", "medium"], "SEV_050_CRITICAL"),
        (["low", "medium", "high"], "SEV_040_HIGH"),
        (["high", "low", "medium"], "SEV_040_HIGH"),
        (["medium", "high", "low"], "SEV_040_HIGH"),
    ],
)
def test_highest_flare_severity_xsiam_enum_multi_event(severities: list[str], expected_enum: str) -> None:
    assert highest_flare_severity_xsiam_enum(severities) == expected_enum


def test_highest_flare_severity_ignores_unknown_without_downgrade() -> None:
    assert highest_flare_severity_xsiam_enum(["high", "", "bogus"]) == "SEV_040_HIGH"
    assert highest_flare_severity_xsiam_enum(["", "bogus"]) is None


def test_highest_event_severity_from_event_dicts() -> None:
    events = [{"severity": "low"}, {"severity": "high"}, {"severity": "medium"}]
    assert highest_event_severity(events) == "high"
    assert xsiam_issue_severity_enum(highest_event_severity(events)) == "SEV_040_HIGH"


def test_merge_event_severity_upgrades_only() -> None:
    existing = {"severity": "low", "flare_event_id": "evt-1"}
    merge_event_severity(existing, {"severity": "high"})
    assert existing["severity"] == "high"
    merge_event_severity(existing, {"severity": "medium"})
    assert existing["severity"] == "high"


def test_severity_rank_ordering() -> None:
    assert SEVERITY_RANK["critical"] > SEVERITY_RANK["high"] > SEVERITY_RANK["medium"]
    assert highest_flare_severity_name(["low", "critical", "medium"]) == "critical"


def test_dap_correlation_rule_install_safe_xql() -> None:
    rule_path = Path(__file__).resolve().parents[2] / "CorrelationRules" / "FlareExposure_FlareEvent.yml"
    text = rule_path.read_text()
    assert "severity: User Defined" in text
    assert "user_defined_severity: flare_severity" in text
    assert "incident_fields:" not in text
    assert "flare_severity_rank" not in text
    assert "issue_severity" not in text
    assert "max(xdm.event.outcome) as flare_issue_mode" in text
    assert "max(xdm.event.description) as event_description" in text


def test_default_xsiam_issue_severity_enum_is_informational() -> None:
    assert DEFAULT_XSIAM_ISSUE_SEVERITY_ENUM == "SEV_010_INFO"


def test_phase2_correlation_rules_severity_ranking_and_investigation_queries() -> None:
    import yaml

    rules_dir = Path(__file__).resolve().parents[2] / "CorrelationRules"

    # 1. Flare Event: explicit numeric ranking and informational fallback (never critical).
    event_rule = yaml.safe_load((rules_dir / "FlareExposure_FlareEvent.yml").read_text())
    event_xql = event_rule["xql_query"]
    assert "max(xdm.alert.severity)" not in event_xql
    assert 'if(xdm.alert.severity = "critical", 5' in event_xql
    assert "max(severity_rank) as max_severity_rank" in event_xql
    assert 'if(max_severity_rank = 2, "low", "informational")' in event_xql

    # 2. Flare Alert: no trailing space in name, clean description formatting, numeric severity ranking.
    alert_rule = yaml.safe_load((rules_dir / "FlareExposure_FlareAlert.yml").read_text())
    assert alert_rule["name"] == "Flare - Alert"
    assert alert_rule["severity"] == "User Defined"
    assert alert_rule["user_defined_severity"] == "flare_severity"
    alert_xql = alert_rule["xql_query"]
    assert "Flare Issue Mode : Direct Alert Promotion" in alert_xql
    assert "Direct Alert Promotion(dap)" not in alert_xql
    assert "max(xdm.alert.severity)" not in alert_xql
    assert "max(severity_rank) as max_severity_rank" in alert_xql

    # 3. Low / Info rule: dynamic severity consistent with displayed severity.
    low_rule = yaml.safe_load((rules_dir / "FlareExposure_Low.yml").read_text())
    assert low_rule["severity"] == "User Defined"
    assert low_rule["user_defined_severity"] == "flare_severity"
    low_xql = low_rule["xql_query"]
    assert '"Severity: Low"' not in low_xql
    assert '"Severity: ", display_severity' in low_xql
    assert 'if(max_severity_rank = 2, "Low", "Informational")' in low_xql

    # 4. Category rules rank severity the same way as Flare - Alert, so a mixed group keeps the highest value.
    category_files = [
        "FlareExposure_LeakedCredentials.yml",
        "FlareExposure_OpenWeb.yml",
        "FlareExposure_IllicitNetworks.yml",
        "FlareExposure_LookalikeDomains.yml",
    ]
    for filename in category_files:
        rule = yaml.safe_load((rules_dir / filename).read_text())
        xql = rule["xql_query"]
        assert "max(xdm.alert.severity)" not in xql, filename
        assert 'if(xdm.alert.severity = "critical", 5' in xql, filename
        assert "max(severity_rank) as max_severity_rank" in xql, filename
        assert 'if(max_severity_rank = 5, "critical"' in xql, filename
        assert '"Severity: ", flare_severity' in xql, filename
        assert rule["severity"] == "User Defined", filename
        assert rule["user_defined_severity"] == "flare_severity", filename

    # 5. All 8 non-DAP rules filter xdm.observer.name and exclude DAP rows in investigation_query_link.
    non_dap_files = [
        "FlareExposure_Critical.yml",
        "FlareExposure_High.yml",
        "FlareExposure_Medium.yml",
        "FlareExposure_Low.yml",
        "FlareExposure_OpenWeb.yml",
        "FlareExposure_IllicitNetworks.yml",
        "FlareExposure_LeakedCredentials.yml",
        "FlareExposure_LookalikeDomains.yml",
    ]
    for filename in non_dap_files:
        rule = yaml.safe_load((rules_dir / filename).read_text())
        inv_query = rule["investigation_query_link"]
        assert 'coalesce(xdm.event.outcome, "") != "dap"' in inv_query, filename
        assert "xdm.observer.name = $xdm.observer.name" in inv_query, filename


# --- flare-search-events-by-status ---


class StatusSearchClient:
    def __init__(self, pages: dict[str | None, dict]):
        self.pages = pages
        self.calls: list[dict] = []

    def get_dap_sync_events(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages[kwargs["from_cursor"]]


def _item(uid: str) -> dict:
    return {"metadata": {"uid": uid}}


def test_search_by_status_pages_through_results_and_dedupes():
    client = StatusSearchClient(
        {
            None: {"items": [_item("a"), _item("b")], "next": "c1"},
            "c1": {"items": [_item("b"), _item("c")], "next": None},
        }
    )
    result = flare_search_events_by_status_command(client, {}, {"status": "Ignored", "from": "2026-01-01T00:00:00Z"})
    assert result.outputs == {"Status": "ignored", "From": "2026-01-01T00:00:00Z", "Complete": True, "UIDs": ["a", "b", "c"]}
    assert all(call["statuses"] == ["ignored"] and call["matched_at_gte"] == "2026-01-01T00:00:00Z" for call in client.calls)


def test_search_by_status_defaults_to_the_configured_initial_backfill():
    client = StatusSearchClient({None: {"items": [], "next": None}})
    result = flare_search_events_by_status_command(client, {"first_fetch": "7 days"}, {"status": "remediated"})
    assert result.outputs["UIDs"] == []
    assert result.outputs["From"] == client.calls[0]["matched_at_gte"]


def test_search_by_status_rejects_other_statuses():
    with pytest.raises(DemistoException, match="status must be one of"):
        flare_search_events_by_status_command(StatusSearchClient({}), {}, {"status": "open"})


def test_search_by_status_reports_an_incomplete_search_when_max_pages_is_reached():
    client = StatusSearchClient({None: {"items": [_item("a")], "next": "c1"}, "c1": {"items": [_item("b")], "next": "c2"}})
    result = flare_search_events_by_status_command(
        client, {}, {"status": "ignored", "from": "2026-01-01T00:00:00Z", "max_pages": "2"}
    )
    assert result.outputs["Complete"] is False
    assert result.outputs["UIDs"] == ["a", "b"]


# --- Default classifier and mapper packaging ---


PACK_DIR = Path(__file__).resolve().parents[2]
INTEGRATION_YML = PACK_DIR / "Integrations/FlareExposureEventCollector/FlareExposureEventCollector.yml"
CLASSIFIER_PATH = PACK_DIR / "Classifiers/classifier-Flare_Exposure_Classifier.json"
MAPPER_PATH = PACK_DIR / "Classifiers/classifier-mapper-incoming-Flare_Incoming_Mapper.json"


def test_integration_yaml_points_at_packaged_classifier_and_mapper() -> None:
    text = INTEGRATION_YML.read_text(encoding="utf-8")
    assert re.search(r"^defaultclassifier:\s*Flare_Exposure_Classifier\s*$", text, re.M)
    assert re.search(r"^defaultmapperin:\s*Flare_Incoming_Mapper\s*$", text, re.M)


def test_classifier_and_mapper_ids_match_integration_defaults() -> None:
    classifier = json.loads(CLASSIFIER_PATH.read_text(encoding="utf-8"))
    mapper = json.loads(MAPPER_PATH.read_text(encoding="utf-8"))
    assert classifier["id"] == "Flare_Exposure_Classifier"
    assert mapper["id"] == "Flare_Incoming_Mapper"
    assert classifier["defaultIncidentType"] == "Flare Issue"
    assert "Flare Issue" in mapper["mapping"]


def test_only_one_flare_issue_classifier_and_mapper_packaged() -> None:
    classifiers_dir = PACK_DIR / "Classifiers"
    found_classifiers = []
    found_mappers = []
    paths = sorted(classifiers_dir.glob("classifier-Flare*.json")) + sorted(
        classifiers_dir.glob("classifier-mapper-*Flare*.json")
    )
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("type") == "classification":
            found_classifiers.append(payload["id"])
        elif payload.get("type") == "mapping-incoming":
            found_mappers.append(payload["id"])
    assert found_classifiers == ["Flare_Exposure_Classifier"]
    assert found_mappers == ["Flare_Incoming_Mapper"]


def test_new_instance_defaults_are_global_metadata_not_instance_specific() -> None:
    """
    XSIAM reads defaultclassifier/defaultmapperin from integration definition on each new instance.
    Packaging must ship the referenced content; there is no first-instance-only hook in the integration code.
    """
    text = INTEGRATION_YML.read_text(encoding="utf-8")
    assert "defaultclassifier:" in text
    assert "defaultmapperin:" in text
    assert CLASSIFIER_PATH.is_file()
    assert MAPPER_PATH.is_file()
