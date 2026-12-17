import json

import demistomock as demisto  # noqa: F401
from CommonServerPython import *

DAP_POPULATION_ALERT_PREFIX = "Flare - Event"
DAP_ALERT_DEFINITION_PREFIX = "Flare - Alert"
DAP_PREPARED_FIELDS_PREFIX = "Flare.DAPPreparedFields"
DAP_POPULATION_PREFIX = "Flare.DAPFindingPopulation"
DAP_TOP_LEVEL_SETISSUE_FIELDS = frozenset(
    {"domain", "email", "username", "sourceip", "destinationip", "severity"}
)
DAP_SETISSUE_PRESERVE_FROM_CORRELATION = frozenset({"username"})
DAP_BACKFILL_CANARY_FIELDS = frozenset({"flareeventuid", "flaregroupingname"})
DAP_POPULATION_FIELD_CLINAMES: tuple[str, ...] = (
    "flareissuemode",
    "flareeventtype",
    "flarematchedat",
    "flareestimatedcreatedat",
    "flareeventuid",
    "flaretenantid",
    "flareinstancetag",
    "flareportalurl",
    "flareexposurecategory",
    "flarefulleventtype",
    "flaregroupingname",
    "flaregroupingkey",
    "flaregroupingid",
    "flareidentifiernames",
    "flareidentifierids",
    "domain",
    "email",
    "username",
    "sourceip",
    "destinationip",
    "flareeventtitle",
    "flareeventcontent",
    "flareeventdetails",
    "flareeventstatus",
    "flareactorname",
    "flaresourceurl",
    "flaresourcehighlight",
    "flaretags",
    "flareissuetags",
    "flareremediatedat",
    "flareignoredat",
    "flaretenantnotes",
    "flareraweventlog",
    "flarelistingtitle",
    "flarelistingcontent",
    "flarelistingurl",
    "flarelistingcurrency",
    "flarelistingprice",
    "flarelistingactorname",
    "flarelistingactorid",
    "flarelistingclassification",
    "flarelistingcontextcategory",
    "flarelistingshipfrom",
    "flarelistingshipto",
    "flarelistingrawtitle",
    "flarelistingsourceidentifiers",
    "flareeventurl",
    "flareactorid",
    "flarecontextcategory",
    "flarecredentialemails",
    "flarecredentialusernames",
    "flarecredentialdomains",
    "flarecredentialpassword",
    "flarecredentialhashtype",
    "flarecredentialimportedat",
    "flarecredentialleakedat",
    "flarecredentialsourceid",
    "flarecredentialsourcename",
    "flarecredentialsourcetype",
    "flareidentityname",
    "flareprofilename",
    "flareprofileplatform",
    "flaresocialplatform",
    "flarelookalikedomain",
    "flarelookaliketarget",
    "flarelookalikednsa",
    "flarelookalikednsmx",
    "flareservicehost",
    "flareserviceport",
    "flareserviceips",
    "flarebucketname",
    "flarebucketprovider",
    "flareransomgroup",
    "flarefinancialinstitution",
    "flarefinancialrecordtype",
    "flareinfecteddevicetype",
    "flareinfectedmalware",
)


def parse_dap_event_promotion_alert_name(alert_name: str) -> tuple[str, str] | None:
    """Return (instance_tag, flare_event_uid) from a Flare Event issue name."""
    name = str(alert_name or "").strip()
    if not is_dap_event_promotion_issue_name(name):
        return None
    after_prefix = name[len(DAP_POPULATION_ALERT_PREFIX) :]
    if after_prefix.startswith(" - "):
        body = after_prefix[3:]
    elif after_prefix.lstrip().startswith("-"):
        body = after_prefix.lstrip()[1:].lstrip()
    else:
        return None
    if not body.strip():
        return None
    # Split from the right on " - " so instance names containing "-" or " - " stay intact
    # and blank instance names ("Flare - Event -  - <uid>") yield ("", "<uid>").
    if " - " in body:
        instance_tag, event_uid = body.rsplit(" - ", 1)
        instance_tag = instance_tag.strip()
        event_uid = event_uid.strip()
        if not event_uid:
            return None
        return instance_tag, event_uid
    trimmed = body.strip()
    if trimmed.startswith("- "):
        trimmed = trimmed[2:].strip()
    elif trimmed == "-" or trimmed.endswith(" -"):
        return None
    return ("", trimmed) if trimmed else None


def is_dap_event_promotion_issue_name(alert_name: str) -> bool:
    """True for Flare - Flare Event issues only (not Alert Definition Exposure)."""
    name = str(alert_name or "").strip()
    if not name.startswith(DAP_POPULATION_ALERT_PREFIX):
        return False
    return not name.startswith(DAP_ALERT_DEFINITION_PREFIX)


def flare_integration_using_candidates(explicit: str, alert_name: str) -> list[str]:
    """Build ordered Flare integration instance names for flare-populate-dap-finding-fields."""
    seen: set[str] = set()
    candidates: list[str] = []

    def add(value: str) -> None:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            candidates.append(text)

    add(explicit)
    parsed = parse_dap_event_promotion_alert_name(alert_name)
    if parsed:
        add(parsed[0])
    return candidates


def normalize_field_map(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if str(k).strip() and str(v or "").strip()}


def fields_from_entry_context(ec: dict[str, Any]) -> dict[str, str]:
    prepared = normalize_field_map(ec.get(DAP_PREPARED_FIELDS_PREFIX))
    if prepared:
        return prepared

    nested_prefix = f"{DAP_POPULATION_PREFIX}.Fields."
    flattened: dict[str, str] = {}
    for key, value in ec.items():
        if not str(key).startswith(nested_prefix):
            continue
        cli_name = str(key)[len(nested_prefix) :]
        text = str(value or "").strip()
        if cli_name and text:
            flattened[cli_name] = text
    if flattened:
        return flattened

    block = ec.get(DAP_POPULATION_PREFIX)
    if isinstance(block, dict):
        nested = normalize_field_map(block.get("Fields"))
        if nested:
            return nested
    return {}


def extract_prepared_fields(res: list[dict[str, Any]] | dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    if is_error(res):
        return {}, {"ok": False, "reason": "integration_error", "detail": get_error(res)}
    entries = res if isinstance(res, list) else [res]
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        ec = entry.get("EntryContext") or {}
        fields = fields_from_entry_context(ec)
        if fields:
            return fields, {"ok": True, "field_count": len(fields)}
        block = ec.get(DAP_POPULATION_PREFIX)
        if isinstance(block, dict) and block.get("ok") is False:
            return {}, block
    return {}, {"ok": False, "reason": "missing_fields_in_context"}


def incident_rows_from_get_incidents(res: Any) -> list[dict[str, Any]]:
    if is_error(res):
        return []
    entries = res if isinstance(res, list) else [res]
    rows: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        contents = entry.get("Contents")
        if isinstance(contents, dict):
            data = contents.get("data") or contents.get("incidents")
            if isinstance(data, list):
                rows.extend(item for item in data if isinstance(item, dict))
    return rows


def issue_custom_fields_from_row(row: dict[str, Any]) -> dict[str, str]:
    values: dict[str, str] = {}
    for block_key in ("CustomFields", "customFields"):
        block = row.get(block_key)
        if isinstance(block, dict):
            values.update(normalize_field_map(block))
    for cli in DAP_POPULATION_FIELD_CLINAMES:
        raw = row.get(cli)
        if raw is not None and str(raw).strip():
            values[cli] = str(raw).strip()
    return values


def fetch_incident_row(incident_id: str) -> dict[str, Any]:
    populate = ",".join(DAP_POPULATION_FIELD_CLINAMES)
    res = demisto.executeCommand(
        "getIncidents",
        {
            "query": f"id:{incident_id}",
            "size": 1,
            "populateFields": populate,
        },
    )
    rows = incident_rows_from_get_incidents(res)
    return rows[0] if rows else {}


def load_issue_custom_fields(incident_id: str) -> dict[str, str]:
    incident = demisto.incident() or {}
    if str(incident.get("id") or "").strip() == str(incident_id).strip():
        return issue_custom_fields_from_row(incident)
    row = fetch_incident_row(incident_id)
    return issue_custom_fields_from_row(row)


def needs_dap_finding_backfill(existing: dict[str, str]) -> bool:
    """True when at least one layout canary field is empty on the issue."""
    return any(not str(existing.get(key) or "").strip() for key in DAP_BACKFILL_CANARY_FIELDS)


def build_set_issue_command_args(incident_id: str, fields: dict[str, str]) -> dict[str, Any]:
    """Build setIssue args: top-level issue fields at root; pack fields under customFields."""
    args: dict[str, Any] = {"id": incident_id}
    custom: dict[str, str] = {}
    for key, value in fields.items():
        if key in DAP_TOP_LEVEL_SETISSUE_FIELDS:
            args[key] = value
        else:
            custom[key] = value
    if custom:
        args["customFields"] = custom
    return args

def run_populate_command(cmd_args: dict[str, str]) -> tuple[dict[str, str], dict[str, Any]]:
    res = demisto.executeCommand("Flare|||flare-populate-dap-finding-fields", cmd_args)
    if is_error(res):
        res = demisto.executeCommand("flare-populate-dap-finding-fields", cmd_args)
    return extract_prepared_fields(res)




_FLARE_SEVERITY_TO_XSIAM: dict[str, str] = {
    "critical": "Critical",
    "sev_050_critical": "Critical",
    "sev_040_critical": "Critical",
    "high": "High",
    "sev_040_high": "High",
    "sev_035_high": "High",
    "medium": "Medium",
    "sev_030_medium": "Medium",
    "low": "Low",
    "sev_020_low": "Low",
    "info": "Informational",
    "informational": "Informational",
    "sev_010_info": "Informational",
    "sev_010_informational": "Informational",
}


def normalize_flare_severity(raw_value: Any) -> str:
    """Map Flare severity (Critical, High, Medium, Low, Info/Informational) to XSIAM severity."""
    text = str(raw_value or "").strip()
    if not text:
        return ""
    return _FLARE_SEVERITY_TO_XSIAM.get(text.lower(), text)


def filter_prepared_for_existing(prepared: dict[str, str], existing: dict[str, str]) -> dict[str, str]:
    """Drop empty values and keys already populated on the issue (preserving existing correlation values).

    `severity` is normalized from Flare values and allowed through so XSIAM reflects Flare severity.
    """
    filtered: dict[str, str] = {}
    for key, value in prepared.items():
        text = str(value or "").strip()
        if not text:
            continue
        if key == "severity":
            text = normalize_flare_severity(text)
            if not text or str(existing.get(key) or "").strip() == text:
                continue
            filtered[key] = text
            continue
        if str(existing.get(key) or "").strip():
            continue
        filtered[key] = text
    return filtered


def populate_dap_finding_fields_for_issue(
    *,
    incident_id: str,
    alert_name: str,
    fetch_full: bool,
    flare_instance: str,
) -> CommandResults:
    if not is_dap_event_promotion_issue_name(alert_name):
        return_error(f"Issue name is not a Flare Event issue: {alert_name!r}")

    using_candidates = flare_integration_using_candidates(flare_instance, alert_name)
    attempts: list[dict[str, str]] = []
    for using in using_candidates:
        attempts.append(
            {
                "incident_id": incident_id,
                "alert_name": alert_name,
                "fetch_full_event": "true" if fetch_full else "false",
                "using": using,
            }
        )
    attempts.append(
        {
            "incident_id": incident_id,
            "alert_name": alert_name,
            "fetch_full_event": "true" if fetch_full else "false",
        }
    )

    prepared: dict[str, str] = {}
    last_meta: dict[str, Any] = {"ok": False, "reason": "population_not_attempted"}
    for cmd_args in attempts:
        prepared, last_meta = run_populate_command(cmd_args)
        if prepared:
            break

    if not prepared:
        return_error(f"Could not prepare Flare Finding fields: {json.dumps(last_meta, sort_keys=True)}")

    existing = load_issue_custom_fields(incident_id)
    to_write = filter_prepared_for_existing(prepared, existing)
    if not to_write:
        return CommandResults(
            readable_output=(
                f"No Flare Finding fields to write for issue {incident_id}: "
                f"all {len(prepared)} prepared values are already populated or preserved from correlation."
            ),
            outputs_prefix="Flare.DAPFindingPopulation",
            outputs={
                "Applied": False,
                "Skipped": True,
                "PreparedCount": len(prepared),
                "WrittenCount": 0,
                "IncidentId": incident_id,
            },
        )

    payload = build_set_issue_command_args(incident_id, to_write)
    custom_count = len(payload.get("customFields") or {})
    top_level = len([k for k in to_write if k in DAP_TOP_LEVEL_SETISSUE_FIELDS])
    set_res = demisto.executeCommand("setIssue", payload)
    if is_error(set_res):
        return_error(f"setIssue failed: {get_error(set_res)}")

    written = custom_count + top_level
    return CommandResults(
        readable_output=(
            f"Populated {written} Flare Finding fields via setIssue for issue {incident_id} "
            f"({len(prepared)} prepared; existing correlation fields preserved)."
        ),
        outputs_prefix="Flare.DAPFindingPopulation",
        outputs={
            "Applied": True,
            "PreparedCount": len(prepared),
            "WrittenCount": written,
            "IncidentId": incident_id,
        },
    )


def main() -> None:
    args = demisto.args()
    incident = demisto.incident() or {}
    incident_id = str(args.get("incident_id") or incident.get("id") or "").strip()
    alert_name = str(args.get("alert_name") or incident.get("name") or "").strip()
    fetch_full = str(args.get("fetch_full_event") or "true").lower() not in {"false", "0", "no"}
    flare_instance = str(args.get("flare_instance") or incident.get("sourceInstance") or "").strip()

    if not incident_id:
        return_error("incident_id is required.")
    if not alert_name:
        row = fetch_incident_row(incident_id)
        alert_name = str(row.get("name") or row.get("incident_name") or "").strip()
    if not alert_name:
        return_error("alert_name is required (or issue must be loadable via getIncidents).")

    return_results(
        populate_dap_finding_fields_for_issue(
            incident_id=incident_id,
            alert_name=alert_name,
            fetch_full=fetch_full,
            flare_instance=flare_instance,
        )
    )


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()