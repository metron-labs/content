"""Unit tests for Flare Event issue severity aggregation."""

from __future__ import annotations

from pathlib import Path

import pytest

from FlareExposureEventCollector import (
    DEFAULT_XSIAM_ISSUE_SEVERITY_ENUM,
    SEVERITY_RANK,
    highest_event_severity,
    highest_flare_severity_name,
    highest_flare_severity_xsiam_enum,
    merge_event_severity,
    xsiam_issue_severity_enum,
)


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
