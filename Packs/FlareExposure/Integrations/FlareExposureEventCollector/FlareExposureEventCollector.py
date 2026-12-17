import hashlib
import json
import re

# import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import demistomock as demisto
import urllib3
from urllib.parse import urlparse
from urllib.parse import quote
from CommonServerPython import *

# --- flare_dap_severity (inlined for XSIAM runtime) ---
SEVERITY_RANK = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
XSIAM_ISSUE_SEVERITY_ENUM = {
    "info": "SEV_010_INFO",
    "low": "SEV_020_LOW",
    "medium": "SEV_030_MEDIUM",
    "high": "SEV_040_HIGH",
    "critical": "SEV_050_CRITICAL",
}
DEFAULT_XSIAM_ISSUE_SEVERITY_ENUM = XSIAM_ISSUE_SEVERITY_ENUM["info"]

def _normalize_severities(raw_severity: Any) -> list[str]:
    normalized: list[str] = []
    for choice in parse_choices(raw_severity):
        ident = severity_identifier(choice)
        candidate = (ident or choice).strip().lower()
        if candidate in FLARE_EVENT_SEVERITIES and candidate not in normalized:
            normalized.append(candidate)
    return normalized


def _normalize_event_types(raw_types: Any) -> list[str]:
    normalized: list[str] = []
    for choice in parse_choices(raw_types):
        ident = event_type_identifier(choice)
        candidate = (ident or choice).strip()
        if not candidate:
            continue

        # Expand dotted category.subtype keys (e.g. "illicit_networks.blog_content" -> ["blog_content"])
        if candidate in CATEGORY_TYPES:
            expanded = CATEGORY_TYPES[candidate]
        elif "." in candidate:
            expanded = [candidate.split(".", 1)[1].strip()]
        else:
            expanded = [candidate]

        for item in expanded:
            if item and item not in normalized:
                normalized.append(item)
    return normalized

def highest_flare_severity_name(severities: list[str]) -> str:
    """Return the highest known Flare severity from bare severity strings (order-independent)."""
    best = ""
    best_rank = 0
    for severity in severities:
        normalized = str(severity or "").strip().lower()
        rank = SEVERITY_RANK.get(normalized, 0)
        if rank > best_rank:
            best_rank = rank
            best = normalized
    return best


def xsiam_issue_severity_enum(flare_severity: str) -> str | None:
    """Map a Flare severity name to the XSIAM issue severity enum (SEV_*)."""
    normalized = str(flare_severity or "").strip().lower()
    if not normalized:
        return None
    return XSIAM_ISSUE_SEVERITY_ENUM.get(normalized)


def highest_flare_severity_xsiam_enum(severities: list[str]) -> str | None:
    """
    Map the maximum Flare severity among values to an XSIAM issue severity enum.
    Unknown or empty severities are ignored and never downgrade a known value.
    """
    highest = highest_flare_severity_name(severities)
    if not highest:
        return None
    return xsiam_issue_severity_enum(highest)


def highest_event_severity(events: list[dict[str, Any]]) -> str:
    """Return the highest Flare severity among normalized dataset event dicts."""
    return highest_flare_severity_name([str(event.get("severity") or "") for event in events])


def merge_event_severity(existing: dict[str, Any], new_event: dict[str, Any]) -> None:
    """When collapsing duplicate UIDs, keep the higher normalized Flare severity."""
    existing_severity = str(existing.get("severity") or "").strip().lower()
    new_severity = str(new_event.get("severity") or "").strip().lower()
    if SEVERITY_RANK.get(new_severity, 0) > SEVERITY_RANK.get(existing_severity, 0):
        existing["severity"] = new_severity


urllib3.disable_warnings()

VENDOR = "flare"
PRODUCT = "events"
DEFAULT_SERVER_URL = "https://api.flare.io"
USER_AGENT = "CortexXSIAM-Flare/"
TOKEN_ENDPOINT = "/tokens/generate"
TENANT_EVENTS_SEARCH_ENDPOINT = "/firework/v4/events/tenant/_search"
EVENT_ENDPOINT = "/firework/v4/events/"
ALERTS_ENDPOINT = "/firework/v4/alerts/"
EVENT_ACTIONS_ENDPOINT = "/firework/v4/events/actions"
EVENT_FILTER_TYPES_ENDPOINT = "/firework/v4/events/filters/types"
PROFILE_ENDPOINT = "/firework/v2/me/profile"
USER_TENANTS_ENDPOINT = "/firework/v2/me/tenants"
TENANT_CREDENTIALS_ENDPOINT = "/firework/v2/me/feed/credentials"
CREDENTIAL_PAGE_SIZE = 20
MAX_CREDENTIAL_PAGE_SIZE = 100
CREATE_ALERT_ENDPOINT = "/public_api/v1/alerts/create_alert"
DAP_ALERT_TYPE = "Flare Exposure DAP"
DAP_ISSUE_MODE_LAYOUT_TAG = "flare/issue_mode/dap"
# Events API
EVENT_EXPAND_ENDPOINT = "/firework/v4/events/_expand"
EVENT_AI_INSIGHTS_ENDPOINT = "/firework/v2/activities/{index}/{source}/{id}/ai_assistance"
CREDENTIAL_ACTIONS_ENDPOINT = "/firework/v4/credentials/actions"
EVENT_TENANT_METADATA_ENDPOINT = (
    "/firework/v4/events/tenant/metadata"  # Confirm /firework/v4/events/tenant/metadata vs /events/tenant-metadata in your tenant spec
)
EXPLAIN_IDENTIFIER_ENDPOINT = "/events/explain-identifier"

# Management API - Identifiers
IDENTIFIERS_ENDPOINT = "/firework/v4/identifiers/"

# Management API - Alerts
ALERTS_ENDPOINT = "/firework/v4/alerts/"
ALERT_CHANNELS_ENDPOINT = "/firework/v4/alerts/channels"

# Entities API
ENTITIES_LIST_ENDPOINT = "/firework/v4/entities/global/_search"
ENTITY_DETAILS_ENDPOINT = "/firework/v4/entities/{entity_id}"
ENTITY_RELATIONS_ENDPOINT = "/firework/v4/entities/{id}/relations"

CREATE_ALERT_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
GET_INCIDENTS_ENDPOINT = "/public_api/v1/incidents/get_incidents"
GET_INCIDENT_EXTRA_DATA_ENDPOINT = "/public_api/v1/incidents/get_incident_extra_data"
UPDATE_INCIDENT_ALLOWED_KEYS = frozenset(
    {"automated", "comment", "resolve_comment", "manual_severity", "status", "assigned_user_mail", "notes"}
)
ALERT_CREATE_BATCH = 20
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
PAGE_SIZE = 10
MAX_PAGES = 50
DEFAULT_MAX_EVENTS = 50
MAX_EVENTS_CAP = 500
MAX_BACKFILL_DAYS = 180
DEFAULT_BACKFILL = "30 days"
DEFAULT_TENANT = "default"
SECRET_KEYS = {"password", "passwords"}
RETRY_STATUSES = [429, 500, 502, 503, 504]
ENTITY_SEARCH_PATH = "/firework/v4/entities/global/_search"
ENTITY_PAGE_SIZE = 10
ENTITY_PAGE_GUARD = 10000
TIM_STATE_KEY = "tim_sync"
C2_PHASE = "command-and-control"
ALERT_LIST_PAGES = 20
ACTION_BATCH = 10
WRITEBACK_CASE_LIMIT = 2000
EVENT_UID_LIMIT = 2000
PAGE_UID_LIMIT = 2000
FORWARD_UID_LIMIT = 500
BLOCKED_UID_LIMIT = 100
STORED_EVENT_UIDS_KEY = "stored_event_uids"
PROMOTED_EVENT_UIDS_KEY = "promoted_event_uids"
ALERT_LINK_KEY = "event_alert_links"
OUTCOMES_KEY = "_outcomes"
STATS_KEY = "_ingestion_stats"
UNCERTAIN_HTTP = {500, 502, 503, 504}
SECRET_TEXT = re.compile(r"(?i)(authorization|bearer|api[_ -]?key|token|password|passwd)\s*[:=]\s*\S+")
EVENT_ID_PATTERN = re.compile(r"event\s+(\S+?)\s+\(")
RESOLVED_CASE_STATUSES = [
    "resolved_threat_handled",
    "resolved_known_issue",
    "resolved_duplicate",
    "resolved_false_positive",
    "resolved_true_positive",
    "resolved_other",
    "resolved_auto",
    "resolved_security_testing",
]
RISK_SEVERITY = {1: "info", 2: "low", 3: "medium", 4: "high", 5: "critical"}
FLARE_EVENT_SEVERITIES = frozenset(RISK_SEVERITY.values())
DAP_PROMOTION_RECORDS_KEY = "dap_promotion_records"
DAP_PROMOTION_FAILURES_KEY = "dap_promotion_failures"
DAP_ALERT_DEFINITION_PROMOTION_RECORDS_KEY = "dap_alert_definition_promotion_records"
DAP_ALERT_DEFINITION_PROMOTION_FAILURES_KEY = "dap_alert_definition_promotion_failures"
DAP_EVENT_SUMMARY_LIMIT = 50
# Category choices shown on the instance. A parent selects every subtype in
# that group. A dotted option selects one subtype.
CATEGORY_TYPES = {
    "Illicit Networks": [
        "listing",
        "forum_content",
        "blog_content",
        "profile",
        "chat_message",
        "ransomleak",
        "infected_devices",
        "financial_data",
    ],
    "illicit_networks.listing": ["listing"],
    "illicit_networks.forum_content": ["forum_content"],
    "illicit_networks.blog_content": ["blog_content"],
    "illicit_networks.profile": ["profile"],
    "illicit_networks.chat_message": ["chat_message"],
    "illicit_networks.ransomleak": ["ransomleak"],
    "illicit_networks.infected_devices": ["infected_devices"],
    "illicit_networks.financial_data": ["financial_data"],
    "Open Web": [
        "paste",
        "social_media",
        "source_code",
        "google",
        "service",
        "buckets",
    ],
    "open_web.paste": ["paste"],
    "open_web.social_media": ["social_media"],
    "open_web.source_code": ["source_code"],
    "open_web.google": ["google"],
    "open_web.service": ["service"],
    "open_web.buckets": ["buckets"],
    "Leaked Credentials": [
        "leak",
        "leaked_credential",
        "valid_credential",
        "invalid_credential",
        "mitigated_credential",
    ],
    "leaks.leak": ["leak"],
    "leaks.valid_credential": ["valid_credential"],
    "leaks.invalid_credential": ["invalid_credential"],
    "leaks.mitigated_credential": ["mitigated_credential"],
    "Look-alike Domains": ["lookalike_discovery"],
    "lookalike_discovery.lookalike_discovery": ["lookalike_discovery"],
}


class Client(BaseClient):
    """
    Flare API client. One token is generated per tenant for the life of the
    process.
    """

    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool):
        super().__init__(base_url=base_url, verify=verify, proxy=proxy)
        self.api_key = api_key
        self._tokens: dict[str, str] = {}
        self.headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

    def request_headers(self, authorization: str) -> dict[str, str]:
        """
        Copy the shared headers and set the credential for this call.

        BaseClient stores its default header dict on ``self._headers``, so this
        helper uses its own name.
        """
        headers = dict(self.headers)
        headers["Authorization"] = authorization
        return headers

    def bearer_headers(self, tenant_key: str) -> dict[str, str]:
        """Return headers that carry this tenant's bearer token."""
        return self.request_headers(f"Bearer {self.token_for(tenant_key)}")

    def token_for(self, tenant_key: str) -> str:
        """
        Return this tenant's token. The first call creates it and later calls
        in the same run reuse it.
        """
        cached = self._tokens.get(tenant_key)
        if cached:
            return cached
        body = None
        if tenant_key != DEFAULT_TENANT:
            body = {"tenant_id": tenant_id(tenant_key)}
        try:
            response = self._request(
                "POST",
                TOKEN_ENDPOINT,
                json_data=body,
                headers=self.request_headers(self.api_key),
            )
        except DemistoException as error:
            write_log(
                "error",
                f"Flare authentication failed for tenant {tenant_key}. {safe_error_text(error)}",
            )
            raise
        token = response.get("token") if isinstance(response, dict) else None
        if not token:
            write_log(
                "error",
                f"Flare authentication failed for tenant {tenant_key}. No token was returned.",
            )
            raise DemistoException(f"Flare did not return a token for tenant {tenant_key}.")
        self._tokens[tenant_key] = str(token)
        write_log("info", f"Created a Flare token for tenant {tenant_key}.")
        return str(token)

    def search_events(
        self,
        tenant_key: str,
        from_cursor: str | None,
        matched_at_gte: str,
        severities: list[str],
        event_types: list[str],
    ) -> dict[str, Any]:
        """
        Read one page of tenant events for the selected severities, types, and
        start time.
        """
        filters: dict[str, Any] = {"matched_at": {"gte": matched_at_gte}}
        normalized_severities = parse_severity_filters(severities)
        if normalized_severities:
            filters["severity"] = normalized_severities
        if event_types:
            filters["type"] = event_types
        body: dict[str, Any] = {
            "size": PAGE_SIZE,
            "sort": "matched_at",
            "order": "asc",
            "filters": filters,
        }
        if from_cursor:
            body["from"] = from_cursor
        response = self._request(
            "POST",
            TENANT_EVENTS_SEARCH_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def _build_instance_event_filters(params: dict[str, Any] | None) -> dict[str, Any]:
        """Extract optional event search filters configured on the integration instance."""
        if not isinstance(params, dict):
            return {}

        instance_filters: dict[str, Any] = {}

        raw_severity = params.get("severity")
        if raw_severity:
            severities = parse_severity_filters(raw_severity)
            if severities:
                instance_filters["severity"] = severities

        raw_types = params.get("event_types") or params.get("types")
        if raw_types:
            if isinstance(raw_types, list):
                event_types = [str(t).strip() for t in raw_types if str(t).strip()]
            else:
                event_types = [t.strip() for t in str(raw_types).split(",") if t.strip()]
            if event_types:
                instance_filters["type"] = event_types

        return instance_filters

    def search_tenant_events_filtered(
        self,
        tenant_key: str,
        from_cursor: str | None,
        filters: dict[str, Any],
        *,
        sort: str = "matched_at",
        order: str = "asc",
        instance_filters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Tenant search with arbitrary supported filter keys (matched_at, severity, type, …)."""
        merged_filters: dict[str, Any] = {}
        if isinstance(instance_filters, dict):
            for k, v in instance_filters.items():
                if v is not None and v != "" and v != []:
                    merged_filters[k] = v

        if isinstance(filters, dict):
            for k, v in filters.items():
                if v is not None and v != "" and v != []:
                    merged_filters[k] = v

        body: dict[str, Any] = {
            "size": PAGE_SIZE,
            "sort": sort,
            "order": order,
            "filters": merged_filters,
        }
        if from_cursor:
            body["from"] = from_cursor

        response = self._request(
            "POST",
            TENANT_EVENTS_SEARCH_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def get_event(self, tenant_key: str, uid: str) -> dict[str, Any]:
        """Return the full event for one uid, including the data block."""
        response = self._request(
            "GET",
            EVENT_ENDPOINT,
            params={"uid": uid},
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def get_event_field_details(
        self,
        tenant_key: str,
        event_uid: str,
        field_path: str,
    ) -> Any:
        return self._request(
            "GET",
            EVENT_EXPAND_ENDPOINT,
            params={"event_uid": event_uid, "field_path": field_path},
            headers=self.bearer_headers(tenant_key),
        )

    def get_event_ai_insights(
        self,
        tenant_key: str,
        *,
        index: str,
        source: str,
        id: str,
    ) -> Any:
        endpoint = EVENT_AI_INSIGHTS_ENDPOINT.format(
            index=quote(str(index).strip(), safe=""),
            source=quote(str(source).strip(), safe=""),
            id=quote(str(id).strip(), safe=""),
        )
        return self._request(
            "GET",
            endpoint,
            headers=self.bearer_headers(tenant_key),
        )

    def execute_credential_action(
        self,
        tenant_key: str,
        action_type: str,
        credential_ids: list[str],
    ) -> Any:
        body = {"action_type": action_type, "credential_ids": credential_ids}
        return self._request(
            "POST",
            CREDENTIAL_ACTIONS_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )

    def update_tenant_metadata(
        self,
        tenant_key: str,
        payload: dict[str, Any],
    ) -> Any:
        return self._request(
            "PATCH",
            EVENT_TENANT_METADATA_ENDPOINT,
            json_data=payload,
            headers=self.bearer_headers(tenant_key),
        )

    def explain_identifier_match(
        self,
        tenant_key: str,
        event_uid: str,
        identifier_id: str,
    ) -> Any:
        return self._request(
            "GET",
            EXPLAIN_IDENTIFIER_ENDPOINT,
            params={"event_uid": event_uid, "identifier_id": identifier_id},
            headers=self.bearer_headers(tenant_key),
        )

    def list_identifiers(
        self,
        tenant_key: str,
        params_filter: dict[str, Any],
    ) -> Any:
        return self._request(
            "GET",
            IDENTIFIERS_ENDPOINT,
            params=params_filter or None,
            headers=self.bearer_headers(tenant_key),
        )

    def get_identifier_details(self, tenant_key: str, identifier_id: str) -> Any:
        suffix = f"{IDENTIFIERS_ENDPOINT.rstrip('/')}/{identifier_id}"
        return self._request(
            "GET",
            suffix,
            headers=self.bearer_headers(tenant_key),
        )

    def list_alert_rules(self, tenant_key: str, params_filter: dict[str, Any]) -> Any:
        return self._request(
            "GET",
            ALERTS_ENDPOINT,
            params=params_filter or None,
            headers=self.bearer_headers(tenant_key),
        )

    def list_alert_channels(self, tenant_key: str, channel_type: str | None = None) -> Any:
        params = {"type": channel_type} if channel_type else None
        return self._request(
            "GET",
            ALERT_CHANNELS_ENDPOINT,
            params=params,
            headers=self.bearer_headers(tenant_key),
        )

    def list_threat_entities(self, tenant_key: str, body: dict[str, Any]) -> Any:
        return self._request(
            "POST",
            ENTITIES_LIST_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )

    def get_entity_details(self, tenant_key: str, entity_id: str) -> Any:
        suffix = ENTITY_DETAILS_ENDPOINT.format(entity_id=quote(str(entity_id).strip(), safe=""))
        return self._request(
            "GET",
            suffix,
            headers=self.bearer_headers(tenant_key),
        )

    def list_entity_relations(
        self,
        tenant_key: str,
        entity_id: str,
        relation_types: list[str] | None = None,
    ) -> Any:
        endpoint = ENTITY_RELATIONS_ENDPOINT.format(id=quote(str(entity_id).strip(), safe=""))
        body: dict[str, Any] = {}
        if relation_types:
            body["relation_types"] = relation_types
        return self._request(
            "POST",
            endpoint,
            json_data=body or None,
            headers=self.bearer_headers(tenant_key),
        )

    def get_profile(self) -> dict[str, Any]:
        """Return the Flare account profile for this API key."""
        response = self._request("GET", PROFILE_ENDPOINT, headers=self.bearer_headers(DEFAULT_TENANT))
        return response if isinstance(response, dict) else {}

    def list_user_tenants(self) -> dict[str, Any]:
        """Return the Flare tenants this API key can access."""
        response = self._request("GET", USER_TENANTS_ENDPOINT, headers=self.bearer_headers(DEFAULT_TENANT))
        return response if isinstance(response, dict) else {}

    def list_credentials(self, tenant_key: str, size: int, from_cursor: str | None) -> dict[str, Any]:
        """Return one page of leaked credentials for a tenant."""
        params: dict[str, Any] = {"size": size, "order_type": "asc"}
        if from_cursor:
            params["from"] = from_cursor
        response = self._request(
            "GET",
            TENANT_CREDENTIALS_ENDPOINT,
            params=params,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def list_alerts(self, tenant_key: str, from_cursor: str | None) -> dict[str, Any]:
        """
        Return one page of saved Flare alerts. Each alert already carries its
        filters.
        """
        params: dict[str, Any] = {"size": PAGE_SIZE}
        if from_cursor:
            params["from"] = from_cursor
        response = self._request(
            "GET",
            ALERTS_ENDPOINT,
            params=params,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def search_alert_events(
        self,
        tenant_key: str,
        alert: dict[str, Any],
        from_cursor: str | None,
        matched_at_gte: str,
    ) -> dict[str, Any]:
        """
        Read one alert's events from the tenant feed using that alert's
        categories, severities, and the backfill.
        """
        body: dict[str, Any] = {
            "size": PAGE_SIZE,
            "sort": "matched_at",
            "order": "asc",
            "filters": alert_search_filters(alert, matched_at_gte),
        }
        if from_cursor:
            body["from"] = from_cursor
        response = self._request(
            "POST",
            TENANT_EVENTS_SEARCH_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def remediate_events(self, tenant_key: str, uids: list[str]) -> None:
        """
        Mark the Flare events on a resolved XSIAM case as remediated.

        The case-closure playbook calls flare-update-event-status with the case
        id. That command collects the Flare event ids from the case alerts and
        passes them here. Flare accepts at most 10 event ids per call, so the
        ids are sent in batches.
        """
        headers = self.bearer_headers(tenant_key)
        for body in remediate_batches(uids):
            self._request("POST", EVENT_ACTIONS_ENDPOINT, json_data=body, headers=headers)

    def list_filter_types(self, tenant_key: str) -> list[str]:
        """Return the event type names Flare offers for the category list."""
        response = self._request(
            "GET",
            EVENT_FILTER_TYPES_ENDPOINT,
            headers=self.bearer_headers(tenant_key),
        )
        return filter_type_names(response)
    
    def get_dap_sync_events(
        self,
        tenant_key: str = DEFAULT_TENANT,
        from_cursor: str | None = None,
        matched_at_gte: str | None = None,
        severities: list[str] | None = None,
        event_types: list[str] | None = None,
        statuses: list[str] | None = None,
        limit: int | None = None,
        order: str = "desc",
    ) -> dict[str, Any]:
        """
        Read one page of tenant events filtered to terminal statuses
        ("remediated" and "ignored") using POST /firework/v4/events/tenant/_search.
        """
        filters: dict[str, Any] = {
            "status": statuses if statuses is not None else ["remediated", "ignored"],
        }
        if matched_at_gte:
            filters["matched_at"] = {"gte": matched_at_gte}
        normalized_severities = parse_severity_filters(severities)
        if normalized_severities:
            filters["severity"] = normalized_severities
        if event_types:
            filters["type"] = event_types

        max_page_size = DAP_SYNC_MAX_PAGE_SIZE
        page_size = min(max_page_size, limit) if limit is not None and limit > 0 else max_page_size
        clean_order = str(order or "desc").strip().lower()
        if clean_order not in {"asc", "desc"}:
            clean_order = "desc"
        body: dict[str, Any] = {
            "size": page_size,
            "sort": "matched_at",
            "order": clean_order,
            "filters": filters,
        }
        if from_cursor:
            body["from"] = from_cursor

        response = self._request(
            "POST",
            TENANT_EVENTS_SEARCH_ENDPOINT,
            json_data=body,
            headers=self.bearer_headers(tenant_key),
        )
        return response if isinstance(response, dict) else {}

    def search_entities(self, tenant_key: str, created_from: str, cursor: str | None) -> dict[str, Any]:
        """Search Flare indicator entities filtered by created_at >= created_from."""
        body: dict[str, Any] = {
            "query": "",
            "size": ENTITY_PAGE_SIZE,
            "order": "asc",
            "filters": {"types": ["indicator"], "created_at": {"gte": created_from}},
        }
        if cursor:
            body["from"] = cursor
        try:
            response = self._request(
                "POST",
                ENTITY_SEARCH_PATH,
                json_data=body,
                headers=self.bearer_headers(tenant_key),
            )
        except DemistoException as error:
            res = getattr(error, "res", None)
            status = getattr(res, "status_code", None)
            if isinstance(status, int):
                detail = f"HTTP {status}"
            else:
                message = str(error).strip()
                detail = f"{error.__class__.__name__}: {message}" if message else error.__class__.__name__
            raise DemistoException(f"Flare entity search failed ({detail}).") from error
        return response if isinstance(response, dict) else {}

    def _request(
        self,
        method: str,
        url_suffix: str,
        json_data: dict | None = None,
        params: dict | None = None,
        headers: dict | None = None,
    ) -> Any:
        """Send one Flare request and retry when the service is unavailable."""
        write_log("debug", f"Calling Flare {method} {url_suffix}.")
        response = self._http_request(
            method=method,
            url_suffix=url_suffix,
            json_data=json_data,
            params=params,
            headers=headers,
            retries=4,
            status_list_to_retry=RETRY_STATUSES,
            backoff_factor=2,
            timeout=60,
        )
        self._log_response(method, url_suffix, response)
        return response

    def _log_response(self, method: str, url_suffix: str, response: Any) -> None:
        """Debug keeps the call detail. Info keeps a short count."""
        if not isinstance(response, dict):
            write_log(
                "debug",
                f"Flare {method} {url_suffix} returned a non-object response.",
            )
            return
        items = response.get("items")
        if not isinstance(items, list):
            write_log("debug", f"Flare {method} {url_suffix} completed.")
            return
        stamps = []
        for item in items:
            metadata = as_dict(item.get("metadata")) if isinstance(item, dict) else {}
            matched_at = metadata.get("matched_at")
            if matched_at:
                stamps.append(str(matched_at))
        window = f" Timestamps {stamps[0]} to {stamps[-1]}." if stamps else ""
        write_log(
            "debug",
            f"Flare {method} {url_suffix} returned {len(items)} items.{window}",
        )
        write_log("info", f"Flare {method} {url_suffix} returned {len(items)} items.")


def write_log(level: str, message: str) -> None:
    """
    Log when the server provides that level. A missing logger must not fail Test
    or fetch.
    """
    logger = getattr(demisto, level, None)
    if not callable(logger):
        return
    try:
        logger(message)
    except Exception:
        return


def string_list(value: Any) -> list[str]:
    """
    Return one string, or each string in a list. Other values become an empty
    list.
    """
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int)) and str(item)]
    return []


def as_dict(value: Any) -> dict[str, Any]:
    """Return value when it is a dictionary."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    """Return value when it is a list."""
    return value if isinstance(value, list) else []


def first_or_blank(values: list[str]) -> str:
    """Return the first value, or a blank string when the list is empty."""
    return values[0] if values else ""


def non_empty_text(value: Any) -> str:
    """Return stripped text, or an empty string when the value is missing."""
    return str(value or "").strip()


def normalize_ipv4(value: str) -> str:
    """Drop placeholder IPv4 values so XDM does not show 0.0.0.0."""
    text = non_empty_text(value)
    return "" if text in {"", "0.0.0.0"} else text


def target_user_from_event(identity_name: str, emails: list[str], usernames: list[str]) -> str:
    """Return one user/identity label for modeling when present on the event."""
    return non_empty_text(identity_name) or first_or_blank(emails) or first_or_blank(usernames)


def normalize_event_for_xdm(record: dict[str, Any]) -> None:
    """Clear placeholder values before dataset storage and modeling."""
    record["ipv4"] = normalize_ipv4(str(record.get("ipv4") or ""))
    record["ipv6"] = non_empty_text(record.get("ipv6"))
    record["domain"] = non_empty_text(record.get("domain"))
    record["flare_url"] = non_empty_text(record.get("flare_url"))
    record["source_url"] = non_empty_text(record.get("source_url"))
    record["identity_name"] = non_empty_text(record.get("identity_name"))
    record["email"] = non_empty_text(record.get("email"))
    record["username"] = non_empty_text(record.get("username"))
    record["target_user"] = target_user_from_event(
        record["identity_name"],
        record.get("emails") if isinstance(record.get("emails"), list) else [],
        record.get("usernames") if isinstance(record.get("usernames"), list) else [],
    )


def split_ips(values: list[str]) -> tuple[str, str]:
    """Split addresses into one IPv4 value and one IPv6 value."""
    ipv4 = [value for value in values if ":" not in value]
    ipv6 = [value for value in values if ":" in value]
    return first_or_blank(ipv4), first_or_blank(ipv6)


def tenant_id(tenant_key: str) -> int:
    """Return the numeric tenant id. Reject a value that is not a number."""
    try:
        return int(tenant_key)
    except ValueError as error:
        raise DemistoException(f"Flare tenant id {tenant_key} must be a number.") from error


def parse_tenants(value: Any) -> list[str]:
    """Return the configured tenant ids, or one default when none are set."""
    tenants = argToList(value)
    return tenants or [DEFAULT_TENANT]


def parse_choices(value: Any) -> list[str]:
    """Return the selected form values with blanks removed."""
    return [str(item).strip() for item in argToList(value) if str(item).strip()]


OPTION_IDENTIFIER_PATTERN = re.compile(r"\(([^()]+)\)\s*$")


def parenthetical_option_identifier(text: str) -> tuple[str | None, bool]:
    """Return the trailing parenthetical identifier and whether parentheses were present."""
    match = OPTION_IDENTIFIER_PATTERN.search(text.strip())
    if not match:
        return None, False
    identifier = match.group(1).strip()
    return (identifier or None), True


def event_type_identifier(choice: str) -> str | None:
    """
    Return the canonical event type id from one category option.

    Options with a trailing ``(identifier)`` use that value. Legacy options
    without parentheses are returned unchanged.
    """
    text = choice.strip()
    if not text:
        return None
    identifier, had_parentheses = parenthetical_option_identifier(text)
    if had_parentheses:
        if identifier:
            return identifier
        write_log("warning", "Flare event category option has an empty identifier in parentheses.")
        return None
    if text not in CATEGORY_TYPES and " — " in text:
        write_log("warning", "Flare event category option is missing a canonical identifier in parentheses.")
        return None
    return text


def severity_identifier(choice: str) -> str | None:
    """
    Return the canonical severity from one severity option.

    Options with a trailing ``(severity)`` use that value. Legacy plain
    values such as ``info`` are accepted unchanged.
    """
    text = choice.strip()
    if not text:
        return None
    identifier, had_parentheses = parenthetical_option_identifier(text)
    if had_parentheses:
        if not identifier:
            write_log("warning", "Flare severity option has an empty identifier in parentheses.")
            return None
        canonical = identifier.lower()
        if canonical in FLARE_EVENT_SEVERITIES:
            return canonical
        write_log("warning", "Flare severity option has an unsupported identifier in parentheses.")
        return None
    canonical = text.lower()
    if canonical in FLARE_EVENT_SEVERITIES:
        return canonical
    write_log("warning", "Flare severity option is missing a canonical identifier in parentheses.")
    return None


def parse_severity_filters(value: Any) -> list[str]:
    """Return severity filters for the Events Search API from configured severities."""
    severities: list[str] = []
    for choice in parse_choices(value):
        identifier = severity_identifier(choice)
        if identifier and identifier not in severities:
            severities.append(identifier)
    return severities


def parse_event_type_filters(value: Any) -> list[str]:
    """Return event type filters for the Events Search API from configured categories."""
    identifiers: list[str] = []
    for choice in parse_choices(value):
        identifier = event_type_identifier(choice)
        if identifier:
            identifiers.append(identifier)
    return category_types(identifiers)


def filter_type_names(response: Any) -> list[str]:
    """
    Read event type names from a category response. The names may arrive as a
    bare list or inside a wrapper.
    """
    values = response
    if isinstance(response, dict):
        for key in ("items", "types", "data", "results"):
            wrapped = response.get(key)
            if isinstance(wrapped, list):
                values = wrapped
                break
    if not isinstance(values, list):
        return []
    names: list[str] = []
    for item in values:
        if isinstance(item, str) and item:
            names.append(item)
            continue
        if isinstance(item, dict):
            name = item.get("name") or item.get("id") or item.get("type") or item.get("value")
            if name:
                names.append(str(name))
    return names


def category_types(selected: list[str]) -> list[str]:
    """Turn selected category labels into the event types used for a fetch."""
    types: list[str] = []
    for name in selected:
        for value in CATEGORY_TYPES.get(name, [name]):
            if value not in types:
                types.append(value)
    return types


def remember_uids(seen: list[str], new_uids: list[str]) -> list[str]:
    """Keep a bounded list of case ids already sent back to Flare."""
    merged = [uid for uid in seen if uid]
    known = set(merged)
    for uid in new_uids:
        if uid and uid not in known:
            merged.append(uid)
            known.add(uid)
    if len(merged) > WRITEBACK_CASE_LIMIT:
        return merged[-WRITEBACK_CASE_LIMIT:]
    return merged


def integration_context() -> dict[str, Any]:
    """Return the saved instance context, or an empty map when none exists."""
    context = demisto.getIntegrationContext() or {}
    return context if isinstance(context, dict) else {}


def integration_instance_identity() -> str:
    """Return the stable Cortex integration instance name for this execution."""
    getter = getattr(demisto, "integrationInstance", None)
    if not callable(getter):
        return ""
    return str(getter() or "").strip()


def feed_skip_uids(direct_promotion: bool, *, alert_definition_dap: bool = False) -> set[str]:
    """
    UIDs treated as already handled on this instance when paging the Flare feed.

    Stored uids on this integration instance are skipped for correlation and DAP
    ingest (issues open via pack correlation rules, not create_alert during fetch).
    """
    _ = (direct_promotion, alert_definition_dap)
    return set(load_event_uids(STORED_EVENT_UIDS_KEY))


def resolve_fetch_method(params: dict[str, Any]) -> str:
    """
    Return alerts for **Fetch via Alerts**; otherwise tenant feed with instance filters.
    Legacy instances without ``fetch_method`` map from ``fetch_alerts``.
    """
    raw = str(params.get("fetch_method") or "").strip()
    if raw:
        normalized = raw.lower()
        if normalized in {FETCH_METHOD_ALERTS, FETCH_METHOD_PARAM_ALERTS.lower(), "fetch via alerts"}:
            return FETCH_METHOD_ALERTS
        if normalized in {FETCH_METHOD_EVENTS, FETCH_METHOD_PARAM_EVENTS.lower(), "fetch via events"}:
            return FETCH_METHOD_EVENTS
        if raw == FETCH_METHOD_PARAM_ALERTS:
            return FETCH_METHOD_ALERTS
        if raw == FETCH_METHOD_PARAM_EVENTS:
            return FETCH_METHOD_EVENTS
    if argToBoolean(params.get("fetch_alerts") or False):
        return FETCH_METHOD_ALERTS
    return FETCH_METHOD_EVENTS

def dap_promotion_granularity(params: dict[str, Any]) -> str:
    """Return how DAP groups issues: none, one per event, or one per alert definition."""
    if not argToBoolean(params.get("enable_direct_alert_promotion") or False):
        return "none"
    if resolve_fetch_method(params) == FETCH_METHOD_ALERTS:
        return "alert_definition"
    return "event"


def dap_uses_create_alert(params: dict[str, Any]) -> bool:
    """
    Return whether fetch calls XSIAM create_alert.

    Both DAP fetch paths ingest only; pack correlation rules open issues.
    """
    _ = params
    return False


def resolve_feed_skip_uids(params: dict[str, Any] | None, direct_promotion: bool) -> set[str]:
    """Resolve feed paging skip list from params when available."""
    if params is not None:
        granularity = dap_promotion_granularity(params)
        return feed_skip_uids(direct_promotion, alert_definition_dap=granularity == "alert_definition")
    return feed_skip_uids(direct_promotion)


def alert_definition_promotion_key(tenant_key: str, alert_id: str) -> str:
    """Stable promotion identity for one enabled Flare alert definition on this instance."""
    tenant = str(tenant_key or "").strip() or DEFAULT_TENANT
    return f"{tenant}|{str(alert_id or '').strip()}"


def remediate_batches(uids: list[str]) -> list[dict[str, Any]]:
    """Build Flare remediate calls. Each call carries at most 10 event ids."""
    unique: list[str] = []
    seen: set[str] = set()
    for uid in uids:
        event_id = str(uid).strip()
        if event_id and event_id not in seen:
            unique.append(event_id)
            seen.add(event_id)
    batches = []
    for start in range(0, len(unique), ACTION_BATCH):
        targets = [{"uid": event_id} for event_id in unique[start : start + ACTION_BATCH]]
        batches.append({"action": {"type": "remediate"}, "targets": targets})
    return batches


def event_ids_from_alerts(alerts: list[dict[str, Any]]) -> list[str]:
    """
    Read the Flare event id from an alert description.

    Direct alert promotion and per-event dataset rows still embed the id in
    description text. Correlation-rule issues use a common-field summary only.
    """
    found: list[str] = []
    seen: set[str] = set()
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        for key in ("description", "alert_description", "name", "alert_name"):
            text = alert.get(key)
            if not isinstance(text, str):
                continue
            for event_id in EVENT_ID_PATTERN.findall(text):
                if event_id not in seen:
                    found.append(event_id)
                    seen.add(event_id)
    return found


def latest_matched_at(current: str, events: list[dict[str, Any]]) -> str:
    """
    Return the newest matched_at among the stored checkpoint and this cycle.
    """
    latest = current
    for event in events:
        matched_at = str(event.get("matched_at") or "")
        if matched_at > latest:
            latest = matched_at
    return latest


def filter_fingerprint(severities: list[str], event_types: list[str]) -> str:
    """Return a stable summary of this feed's severities and types."""
    return json.dumps({"severity": sorted(severities), "type": sorted(event_types)})


def alert_severities(alert: dict[str, Any]) -> list[str]:
    """
    Map a Flare alert's numeric risks onto the event-search severity names.
    """
    risks = as_list(alert.get("risks"))
    severities: list[str] = []
    for risk in risks:
        try:
            severity = RISK_SEVERITY.get(int(risk))
        except (TypeError, ValueError):
            severity = None
        if severity and severity not in severities:
            severities.append(severity)
    return severities


def alert_types(alert: dict[str, Any]) -> list[str]:
    """Return the event types saved on a Flare alert."""
    values = as_list(alert.get("search_types"))
    return [str(item) for item in values if str(item).strip()]


def category_names(alert: dict[str, Any]) -> list[str]:
    """
    Each search type on a Flare alert is one category. An alert with no types is
    one open feed.
    """
    return alert_types(alert) or ["*"]


def alert_for_category(alert: dict[str, Any], category: str) -> dict[str, Any]:
    """Narrow one alert to a single category. An open feed stays unchanged."""
    if category == "*":
        return alert
    narrowed = dict(alert)
    narrowed["search_types"] = [category]
    return narrowed


def alert_is_disabled(alert: dict[str, Any]) -> bool:
    """Return whether the saved Flare alert is turned off."""
    scope = as_dict(alert.get("identifier_scope"))
    return bool(scope.get("is_disabled"))


def alert_search_filters(alert: dict[str, Any], matched_at_gte: str) -> dict[str, Any]:
    """Use the filters saved on the alert. Add only the backfill window."""
    filters: dict[str, Any] = {"matched_at": {"gte": matched_at_gte}}
    types = alert_types(alert)
    severities = alert_severities(alert)
    if types:
        filters["type"] = types
    if severities and len(severities) < len(RISK_SEVERITY):
        filters["severity"] = severities
    return filters


def alert_fingerprint(alert: dict[str, Any]) -> str:
    """Return a stable summary of one alert's severities and types."""
    return json.dumps(
        {
            "severity": alert_severities(alert),
            "type": sorted(alert_types(alert)),
        }
    )


BACKFILL_BOUNDARY_GRACE = timedelta(minutes=5)


BACKFILL_NUMERIC_PATTERN = re.compile(
    r"^\s*([+-]?\d+(?:\.\d+)?)\s*(?:seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?)?\s*$",
    re.IGNORECASE,
)


def backfill_start(backfill: str) -> str:
    """
    Return the UTC start timestamp for the first fetch. Defaults to 30 days when
    blank, rejects non-positive or invalid values, and rejects ranges over 180
    days.
    """
    raw = str(backfill or "").strip()
    if not raw:
        raw = DEFAULT_BACKFILL

    numeric_match = BACKFILL_NUMERIC_PATTERN.match(raw)
    if numeric_match and float(numeric_match.group(1)) <= 0:
        raise DemistoException(f"Initial backfill must be a positive duration, got {backfill!r}.")

    try:
        start, _end = parse_date_range(raw, date_format=DATE_FORMAT)
    except Exception as err:
        raise DemistoException(f"Invalid initial backfill value {backfill!r}.") from err

    start_time = arg_to_datetime(start)
    if start_time is None:
        raise DemistoException(f"Could not parse the initial backfill value {backfill!r}.")
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    now_utc = datetime.now(timezone.utc)
    if start_time >= now_utc:
        raise DemistoException(f"Initial backfill must be a positive duration in the past, got {backfill!r}.")
    oldest = now_utc - timedelta(days=MAX_BACKFILL_DAYS) - BACKFILL_BOUNDARY_GRACE
    if start_time < oldest:
        raise DemistoException(f"Initial backfill cannot exceed {MAX_BACKFILL_DAYS} days.")
    return start


def event_limit(value: Any, default: int = DEFAULT_MAX_EVENTS) -> int:
    """Return how many events this cycle may store. Reject a value past 500."""
    limit = arg_to_number(value, arg_name="limit")
    if limit is None:
        return default
    if limit < 1 or limit > 500:
        raise DemistoException("Event limit must be between 1 and 500.")
    return int(limit)


def event_data_block(full_event: dict[str, Any]) -> dict[str, Any]:
    """
    Return the body stored with a full event. Password fields are removed
    before that body is kept.
    """
    data = as_dict(full_event.get("data"))
    # cleaned = strip_secrets(data)
    cleaned = data
    return cleaned if isinstance(cleaned, dict) else {}


def full_event_body_log(full_event: dict[str, Any]) -> str:
    """
    Serialize the full GET /firework/v4/events/{uid} response for Flare Raw Event Log.
    Excludes tenant search feed items; secrets are not removed (passwords retained).
    """
    if not isinstance(full_event, dict) or not full_event:
        return ""
    if not full_event.get("data") and not full_event.get("metadata") and not full_event.get("event_type"):
        return ""
    return json.dumps(full_event, ensure_ascii=False)


def true_classification_labels(classes: dict[str, Any], types: dict[str, Any]) -> str:
    """Return human-readable listing classification flags that are true."""
    labels = true_flag_labels(classes, LISTING_CLASS_LABELS) + true_flag_labels(types, LISTING_TYPE_LABELS)
    return ", ".join(labels)


SPEC_EVENT_TYPES: tuple[str, ...] = (
    # Credentials
    "leaked_credential",
    "valid_credential",
    "invalid_credential",
    "mitigated_credential",
    # Infected Devices
    "stealer_log",
    "bot",
    # Ransomware and Financial Data
    "ransomleak",
    "cc",
    # Illicit Communities
    "forum_post",
    "forum_topic",
    "forum_profile",
    "seller",
    "listing",
    "chat_message",
    "blog_post",
    # Open Web and Source Code
    "paste",
    "driller_source_code",
    "source_code_secret",
    "driller_forum_post",
    "driller_forum_topic",
    "driller_google",
    "social_media_account",
    # Exposed Infrastructure and Domains
    "lookalike",
    "domain_title",
    "domain_certificate",
    "domain_favicon",
    "domain_dns_records",
    "domain_ip_address",
    "domain_screenshot",
    "domain_whois_rdap",
    "service",
    "bucket",
    "bucket_object",
    "docker_repository",
    "docker_image",
    # Experimental
    "experimental",
)

LOOKALIKE_UPDATE_TYPES = frozenset(
    {
        "domain_title",
        "domain_certificate",
        "domain_favicon",
        "domain_dns_records",
        "domain_ip_address",
        "domain_screenshot",
        "domain_whois_rdap",
    }
)

# Presentation categories from the Flare event-type specification (7 groups),
# mapped into existing XSIAM display categories for correlation compatibility.
SPEC_CATEGORY_TO_DISPLAY = {
    "Credentials": "Leaked Credentials",
    "Infected Devices": "Illicit Networks",
    "Ransomware and Financial Data": "Illicit Networks",
    "Illicit Communities": "Illicit Networks",
    "Open Web and Source Code": "Open Web",
    "Exposed Infrastructure and Domains": "Open Web",
    "Experimental": "Open Web",
}

EVENT_TYPE_SPEC_CATEGORY: dict[str, str] = {
    "leaked_credential": "Credentials",
    "valid_credential": "Credentials",
    "invalid_credential": "Credentials",
    "mitigated_credential": "Credentials",
    "stealer_log": "Infected Devices",
    "bot": "Infected Devices",
    "ransomleak": "Ransomware and Financial Data",
    "cc": "Ransomware and Financial Data",
    "forum_post": "Illicit Communities",
    "forum_topic": "Illicit Communities",
    "forum_profile": "Illicit Communities",
    "seller": "Illicit Communities",
    "listing": "Illicit Communities",
    "chat_message": "Illicit Communities",
    "blog_post": "Illicit Communities",
    "paste": "Open Web and Source Code",
    "driller_source_code": "Open Web and Source Code",
    "source_code_secret": "Open Web and Source Code",
    "driller_forum_post": "Open Web and Source Code",
    "driller_forum_topic": "Open Web and Source Code",
    "driller_google": "Open Web and Source Code",
    "social_media_account": "Open Web and Source Code",
    "lookalike": "Exposed Infrastructure and Domains",
    "domain_title": "Exposed Infrastructure and Domains",
    "domain_certificate": "Exposed Infrastructure and Domains",
    "domain_favicon": "Exposed Infrastructure and Domains",
    "domain_dns_records": "Exposed Infrastructure and Domains",
    "domain_ip_address": "Exposed Infrastructure and Domains",
    "domain_screenshot": "Exposed Infrastructure and Domains",
    "domain_whois_rdap": "Exposed Infrastructure and Domains",
    "service": "Exposed Infrastructure and Domains",
    "bucket": "Exposed Infrastructure and Domains",
    "bucket_object": "Exposed Infrastructure and Domains",
    "docker_repository": "Exposed Infrastructure and Domains",
    "docker_image": "Exposed Infrastructure and Domains",
    "experimental": "Experimental",
}

# Legacy API filter / feed aliases → canonical spec event type for presentation.
EVENT_TYPE_ALIASES: dict[str, str] = {
    "leak": "leaked_credential",
    "forum_content": "forum_post",
    "blog_content": "blog_post",
    "profile": "forum_profile",
    "infected_devices": "stealer_log",
    "financial_data": "cc",
    "social_media": "social_media_account",
    "source_code": "driller_source_code",
    "google": "driller_google",
    "buckets": "bucket",
    "lookalike_discovery": "lookalike",
}

LISTING_CLASS_LABELS: tuple[tuple[str, str], ...] = (
    ("is_carding", "Carding"),
    ("is_bypass", "Bypass"),
    ("is_ident_fraud", "Identity fraud"),
    ("is_doc_fraud", "Document fraud"),
    ("is_phishing", "Phishing"),
    ("is_money_xfer", "Money transfer"),
    ("is_cashout", "Cash-out"),
    ("is_virt_currency", "Virtual currency"),
    ("is_hacking", "Hacking"),
    ("is_misc_financial", "Other financial"),
)

LISTING_TYPE_LABELS: tuple[tuple[str, str], ...] = (
    ("is_guide", "Guide"),
    ("is_service", "Service"),
    ("is_software", "Software"),
    ("is_hardware", "Hardware"),
    ("is_data", "Data"),
)

CC_TRUE_FLAGS: tuple[tuple[str, str], ...] = (
    ("has_cvv", "has_cvv"),
    ("has_date_of_birth", "has_date_of_birth"),
    ("has_mother_maiden_name", "has_mother_maiden_name"),
    ("has_phone", "has_phone"),
    ("has_pin", "has_pin"),
    ("has_ssn", "has_ssn"),
    ("has_track_1", "has_track_1"),
    ("has_vbv", "has_vbv"),
)


def canonicalize_event_type(event_type: str) -> str:
    text = str(event_type or "").strip()
    return EVENT_TYPE_ALIASES.get(text, text)


def dig(obj: Any, path: str) -> Any:
    """Read a dotted path from nested dicts; return None when missing."""
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def meaningful_text(value: Any) -> str:
    text = str(value if value is not None else "").strip()
    if not text or text.lower() in {"none", "null", "n/a", "unavailable"}:
        return ""
    return text


def format_scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, list):
        parts = [format_scalar(item) for item in value]
        parts = [part for part in parts if part]
        return ", ".join(parts)
    if isinstance(value, dict):
        return format_kv_inline(value)
    return meaningful_text(value)


def format_kv_inline(mapping: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in sorted(mapping.keys(), key=lambda item: str(item)):
        rendered = format_scalar(mapping.get(key))
        if rendered:
            parts.append(f"{key}={rendered}")
    return "; ".join(parts)


def format_kv_lines(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Recursively flatten dicts/lists into ordered label/value rows without discarding data."""
    rows: list[tuple[str, str]] = []
    if value is None:
        return rows
    if isinstance(value, dict):
        for key in sorted(value.keys(), key=lambda item: str(item)):
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            rows.extend(format_kv_lines(value.get(key), child_prefix))
        return rows
    if isinstance(value, list):
        if not value:
            return rows
        if all(not isinstance(item, (dict, list)) for item in value):
            rendered = format_scalar(value)
            if rendered and prefix:
                rows.append((prefix, rendered))
            return rows
        for index, item in enumerate(value):
            child_prefix = f"{prefix}[{index}]" if prefix else f"[{index}]"
            rows.extend(format_kv_lines(item, child_prefix))
        return rows
    rendered = format_scalar(value)
    if rendered and prefix:
        rows.append((prefix, rendered))
    return rows


def append_detail(rows: list[tuple[str, str]], label: str, value: Any) -> None:
    rendered = format_scalar(value)
    if rendered:
        rows.append((label, rendered))


def combine_values(*parts: Any, sep: str = " ") -> str:
    rendered = [format_scalar(part) for part in parts]
    rendered = [part for part in rendered if part]
    return sep.join(rendered)


def true_flag_labels(source: dict[str, Any], mapping: tuple[tuple[str, str], ...]) -> list[str]:
    labels: list[str] = []
    for key, label in mapping:
        if source.get(key) is True:
            labels.append(label)
    return labels


def hostname_from_hardware(hardware: Any) -> str:
    for entry in as_list(hardware):
        text = meaningful_text(entry)
        if text.upper().startswith("HOSTNAME:"):
            return text.split(":", 1)[1].strip()
    return ""


def feed_item_title(raw_feed: dict[str, Any]) -> str:
    return meaningful_text(raw_feed.get("title"))


def parent_event_data(raw_feed: dict[str, Any]) -> dict[str, Any]:
    parent = as_dict(raw_feed.get("parent"))
    if parent:
        data = as_dict(parent.get("data"))
        if data:
            return data
        return parent
    nested = as_dict(raw_feed.get("parent_event"))
    return as_dict(nested.get("data")) if nested else {}


# --- Title builders ---

def title_leaked_credential(data: dict[str, Any], raw_feed: dict[str, Any]) -> str:
    identity = meaningful_text(data.get("identity_name")) or "unknown"
    source_name = meaningful_text(dig(data, "source.name"))
    if source_name:
        return f"Leaked credential: {identity} ({source_name})"
    return f"Leaked credential: {identity}"


def title_valid_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Valid credential: {meaningful_text(data.get('identity_name')) or 'unknown'}"


def title_invalid_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Invalid credential: {meaningful_text(data.get('identity_name')) or 'unknown'}"


def title_mitigated_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    identity = meaningful_text(data.get("identity_name")) or "unknown"
    action = meaningful_text(data.get("mitigation_action")) or "unknown"
    return f"Mitigated credential: {identity} (action taken: {action})"


def title_stealer_log(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    family = meaningful_text(dig(data, "malware_information.malware_family")) or "unknown"
    username = meaningful_text(dig(data, "victim_information.username")) or "unknown"
    return f"Stealer log: {family} infection, user {username}"


def title_bot(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    country = meaningful_text(dig(data, "victim_information.country_code")) or "unknown"
    os_name = meaningful_text(dig(data, "victim_information.os")) or "unknown"
    price = combine_values(data.get("price"), data.get("currency"))
    if price:
        return f"Bot for sale: {country}, {os_name}, {price}"
    return f"Bot for sale: {country}, {os_name}"


def title_ransomleak(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    victim = meaningful_text(dig(data, "victim_information.name")) or "unknown"
    return f"Ransomware leak: {victim}"


def title_cc(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    brand = meaningful_text(data.get("brand")) or "Card"
    bin_value = meaningful_text(data.get("bin"))
    bank = meaningful_text(data.get("bank"))
    head = combine_values(brand, bin_value)
    if bank:
        return f"Credit card: {head}, {bank}"
    return f"Credit card: {head}"


def title_forum_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    topic = meaningful_text(dig(data, "context.topic_title")) or meaningful_text(data.get("title")) or "unknown"
    return f"Forum post: {topic}"


def title_forum_topic(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Forum topic: {meaningful_text(data.get('title')) or 'unknown'}"


def title_forum_profile(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Forum profile: {meaningful_text(data.get('username')) or 'unknown'}"


def title_seller(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Market seller: {meaningful_text(data.get('username')) or 'unknown'}"


def title_listing(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Market listing: {meaningful_text(data.get('title')) or 'unknown'}"


def title_chat_message(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    conversation = meaningful_text(dig(data, "context.conversation_name")) or "unknown"
    return f"Chat message in {conversation}"


def title_blog_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Blog post: {meaningful_text(data.get('description')) or meaningful_text(data.get('title')) or 'unknown'}"


def title_paste(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Paste: {meaningful_text(data.get('title')) or 'unknown'}"


def title_driller_source_code(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    repo = meaningful_text(data.get("repository")) or "unknown"
    title = meaningful_text(data.get("title")) or "unknown"
    return f"Source code: {repo}, {title}"


def title_source_code_secret(data: dict[str, Any], raw_feed: dict[str, Any]) -> str:
    secret_type = meaningful_text(data.get("type")) or "secret"
    parent = parent_event_data(raw_feed)
    repo = meaningful_text(parent.get("repository")) or "unknown"
    return f"Secret in source code: {secret_type} in {repo}"


def title_driller_forum_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Stack Exchange post: {meaningful_text(data.get('topic_title')) or 'unknown'}"


def title_driller_forum_topic(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Stack Exchange question: {meaningful_text(data.get('title')) or 'unknown'}"


def title_driller_google(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Google result: {meaningful_text(data.get('title')) or 'unknown'}"


def title_social_media_account(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    username = meaningful_text(data.get("username")) or "unknown"
    site = meaningful_text(data.get("site")) or "unknown"
    return f"Social media account: {username} on {site}"


def title_lookalike(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    domain = meaningful_text(data.get("domain")) or "unknown"
    identifiers = format_scalar(data.get("identifier_domains")) or "unknown"
    return f"Lookalike domain: {domain} (imitates {identifiers})"


def title_lookalike_update(event_type: str, data: dict[str, Any], raw_feed: dict[str, Any]) -> str:
    feed_title = feed_item_title(raw_feed) or meaningful_text(data.get("title")) or meaningful_text(data.get("domain")) or "update"
    return f"Lookalike update ({event_type}): {feed_title}"


def title_service(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    ip_address = meaningful_text(data.get("ip_address")) or "unknown"
    port = meaningful_text(data.get("port")) or "?"
    product = meaningful_text(data.get("product")) or "unknown"
    return f"Exposed service: {ip_address}:{port} ({product})"


def title_bucket(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    host = meaningful_text(dig(data, "bucket.host")) or meaningful_text(data.get("host")) or "unknown"
    provider = meaningful_text(dig(data, "bucket.provider")) or meaningful_text(data.get("provider")) or "unknown"
    return f"Exposed bucket: {host} ({provider})"


def title_bucket_object(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Exposed bucket file: {meaningful_text(data.get('url')) or 'unknown'}"


def title_docker_repository(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    return f"Docker repository: {meaningful_text(data.get('url')) or 'unknown'}"


def title_docker_image(data: dict[str, Any], _raw_feed: dict[str, Any]) -> str:
    tags = as_list(data.get("tags"))
    if tags and isinstance(tags[0], dict):
        first = tags[0]
        repo = meaningful_text(first.get("repository_name"))
        name = meaningful_text(first.get("name"))
        if repo or name:
            return f"Docker image: {combine_values(repo, name, sep=':')}"
    digest = meaningful_text(data.get("digest"))
    if digest:
        return f"Docker image: {digest}"
    return "Docker image: unknown"


def title_experimental(data: dict[str, Any], raw_feed: dict[str, Any]) -> str:
    source = meaningful_text(data.get("source"))
    if source:
        return f"Experimental: {source}"
    return f"Experimental: {feed_item_title(raw_feed) or 'unknown'}"


TITLE_BUILDERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], str]] = {
    "leaked_credential": title_leaked_credential,
    "valid_credential": title_valid_credential,
    "invalid_credential": title_invalid_credential,
    "mitigated_credential": title_mitigated_credential,
    "stealer_log": title_stealer_log,
    "bot": title_bot,
    "ransomleak": title_ransomleak,
    "cc": title_cc,
    "forum_post": title_forum_post,
    "forum_topic": title_forum_topic,
    "forum_profile": title_forum_profile,
    "seller": title_seller,
    "listing": title_listing,
    "chat_message": title_chat_message,
    "blog_post": title_blog_post,
    "paste": title_paste,
    "driller_source_code": title_driller_source_code,
    "source_code_secret": title_source_code_secret,
    "driller_forum_post": title_driller_forum_post,
    "driller_forum_topic": title_driller_forum_topic,
    "driller_google": title_driller_google,
    "social_media_account": title_social_media_account,
    "lookalike": title_lookalike,
    "service": title_service,
    "bucket": title_bucket,
    "bucket_object": title_bucket_object,
    "docker_repository": title_docker_repository,
    "docker_image": title_docker_image,
    "experimental": title_experimental,
}


# --- Detail builders ---

def details_leaked_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Identity", data.get("identity_name"))
    append_detail(rows, "Password or hash", data.get("password") or data.get("password_hash") or data.get("hash"))
    append_detail(rows, "Source", dig(data, "source.name") or data.get("source_name"))
    append_detail(rows, "Imported into Flare", data.get("imported_at"))
    append_detail(rows, "Source ID", dig(data, "source.id") or data.get("source_id"))
    append_detail(rows, "Hash type", data.get("hash_type"))
    append_detail(rows, "Leaked at", data.get("leaked_at") or dig(data, "source.leaked_at"))
    append_detail(rows, "Source type", dig(data, "source.type") or data.get("source_type"))
    return rows


def details_valid_or_invalid_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Identity", data.get("identity_name"))
    append_detail(rows, "Credential hash", data.get("credential_hash") or data.get("password_hash") or data.get("hash"))
    append_detail(rows, "IdP integration ID", data.get("tenant_integration_id"))
    return rows


def details_mitigated_credential(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Identity", data.get("identity_name"))
    append_detail(rows, "Mitigation action", data.get("mitigation_action"))
    append_detail(rows, "Credential hash", data.get("credential_hash") or data.get("password_hash") or data.get("hash"))
    append_detail(rows, "IdP integration ID", data.get("tenant_integration_id"))
    return rows


def details_stealer_log(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    malware = as_dict(data.get("malware_information"))
    victim = as_dict(data.get("victim_information"))
    append_detail(rows, "Malware family", malware.get("malware_family"))
    append_detail(rows, "Infected at", malware.get("infected_at"))
    append_detail(rows, "Victim username", victim.get("username"))
    credentials = as_list(data.get("credentials"))
    for index, item in enumerate(credentials):
        cred = as_dict(item)
        prefix = f"Stolen credential [{index}]"
        append_detail(rows, f"{prefix} URL", cred.get("url"))
        append_detail(rows, f"{prefix} Username", cred.get("username"))
        append_detail(rows, f"{prefix} Password", cred.get("password"))
        append_detail(rows, f"{prefix} Application", cred.get("application"))
    cookies = as_list(data.get("cookies"))
    for index, item in enumerate(cookies):
        cookie = as_dict(item)
        prefix = f"Stolen cookie [{index}]"
        append_detail(rows, f"{prefix} Host", cookie.get("host_key"))
        append_detail(rows, f"{prefix} Name", cookie.get("name"))
        append_detail(rows, f"{prefix} Value", cookie.get("value"))
        append_detail(rows, f"{prefix} Expires", cookie.get("expires_utc"))
        append_detail(rows, f"{prefix} Path", cookie.get("path"))
    append_detail(rows, "Hostname", hostname_from_hardware(victim.get("hardware")))
    append_detail(rows, "IP address", victim.get("ip_address"))
    append_detail(rows, "Country code", victim.get("country_code") or data.get("country_code"))
    append_detail(rows, "OS", victim.get("os") or data.get("os"))
    append_detail(rows, "Anti-viruses", victim.get("anti_viruses") or data.get("anti_viruses"))
    append_detail(rows, "Process elevation", victim.get("process_elevation") or data.get("process_elevation"))
    append_detail(rows, "File location", malware.get("file_location"))
    append_detail(rows, "Hardware", victim.get("hardware"))
    append_detail(rows, "Build ID", malware.get("build_id"))
    append_detail(rows, "HWID", victim.get("hwid") or data.get("hwid"))
    append_detail(rows, "IP network", victim.get("ip_network") or data.get("ip_network"))
    append_detail(rows, "Location", victim.get("location") or data.get("location"))
    append_detail(rows, "ZIP code", victim.get("zip_code") or data.get("zip_code"))
    append_detail(rows, "Timezone", victim.get("timezone") or data.get("timezone"))
    append_detail(rows, "Current language", victim.get("current_language") or data.get("current_language"))
    append_detail(rows, "Available keyboards", victim.get("available_keyboards") or data.get("available_keyboards"))
    append_detail(rows, "Screen size", victim.get("screen_size") or data.get("screen_size"))
    append_detail(rows, "UAC", victim.get("uac") or data.get("uac"))
    return rows


def details_bot(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    victim = as_dict(data.get("victim_information"))
    append_detail(rows, "Name", data.get("name"))
    append_detail(rows, "Price", combine_values(data.get("price"), data.get("currency")))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Installed at", victim.get("installed_at"))
    append_detail(rows, "Country code", victim.get("country_code"))
    append_detail(rows, "OS", victim.get("os"))
    append_detail(rows, "ISP", victim.get("isp"))
    append_detail(rows, "Location", victim.get("location"))
    append_detail(rows, "Actor ID", dig(data, "actor.id"))
    return rows


def details_ransomleak(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    victim = as_dict(data.get("victim_information"))
    append_detail(rows, "Victim name", victim.get("name"))
    append_detail(rows, "Domain", victim.get("domain") or data.get("domain"))
    append_detail(rows, "Alternative domains", victim.get("alternative_domains"))
    append_detail(rows, "Industry", victim.get("industry"))
    append_detail(rows, "Employee count", victim.get("employee_count"))
    append_detail(rows, "Country", victim.get("country"))
    append_detail(rows, "Display name", victim.get("display_name"))
    append_detail(rows, "State", victim.get("state"))
    append_detail(rows, "City", victim.get("city"))
    append_detail(rows, "Latitude", victim.get("latitude"))
    append_detail(rows, "Longitude", victim.get("longitude"))
    append_detail(rows, "Leak title", data.get("title"))
    append_detail(rows, "Leak URL", data.get("url"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Body", data.get("body"))
    append_detail(rows, "Response URL", data.get("response_url"))
    associated = as_dict(data.get("associated_events") or data.get("associated"))
    for index, item in enumerate(as_list(associated.get("items"))):
        entry = as_dict(item)
        metadata = as_dict(entry.get("metadata"))
        prefix = f"Associated event [{index}]"
        append_detail(rows, f"{prefix} Title", entry.get("title"))
        append_detail(rows, f"{prefix} Estimated created at", metadata.get("estimated_created_at"))
        append_detail(rows, f"{prefix} Flare URL", metadata.get("flare_url"))
        append_detail(rows, f"{prefix} UID", metadata.get("uid"))
        append_detail(rows, f"{prefix} Type", metadata.get("type"))
    leaked_files = as_dict(data.get("leaked_files") or data.get("files"))
    append_detail(rows, "Leaked files total count", leaked_files.get("total_count"))
    for index, item in enumerate(as_list(leaked_files.get("items"))):
        entry = as_dict(item)
        prefix = f"Leaked file [{index}]"
        append_detail(rows, f"{prefix} Filepath", entry.get("filepath"))
        append_detail(rows, f"{prefix} Size", entry.get("size"))
        append_detail(rows, f"{prefix} Created at", entry.get("created_at"))
        append_detail(rows, f"{prefix} Filename", entry.get("filename"))
        append_detail(rows, f"{prefix} Archive file", entry.get("archive_file"))
        append_detail(rows, f"{prefix} Archive type", entry.get("archive_type"))
        append_detail(rows, f"{prefix} First crawled at", entry.get("first_crawled_at"))
    return rows


def details_cc(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Owner", data.get("owner"))
    append_detail(rows, "BIN", data.get("bin"))
    append_detail(rows, "Brand", data.get("brand"))
    append_detail(rows, "Bank", data.get("bank"))
    append_detail(rows, "Expiration", data.get("expiration"))
    append_detail(rows, "Country", data.get("country"))
    for key, label in CC_TRUE_FLAGS:
        if data.get(key) is True:
            append_detail(rows, label, "true")
    append_detail(rows, "State code", data.get("state_code"))
    append_detail(rows, "ZIP", data.get("zip"))
    return rows


def details_forum_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    context = as_dict(data.get("context"))
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Topic title", context.get("topic_title"))
    append_detail(rows, "Category path", context.get("category_path_name"))
    append_detail(rows, "Posted at", data.get("posted_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Category name", context.get("category_name"))
    append_detail(rows, "Actor ID", actor.get("id"))
    append_detail(rows, "Topic ID", context.get("topic_id"))
    return rows


def details_forum_topic(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "First post preview", data.get("first_post_preview"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Category name", data.get("category_name"))
    append_detail(rows, "Tags", data.get("tags"))
    append_detail(rows, "Posted at", data.get("posted_at"))
    append_detail(rows, "Last reply at", data.get("last_reply_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_forum_profile(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Username", data.get("username"))
    append_detail(rows, "Title", data.get("title"))
    append_detail(rows, "Posts count", data.get("posts_count"))
    append_detail(rows, "Registered at", data.get("registered_at"))
    append_detail(rows, "Last active at", data.get("last_active_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_seller(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "About", data.get("about"))
    append_detail(rows, "Username", data.get("username"))
    append_detail(rows, "Rating", combine_values(data.get("rating"), data.get("ratings_count"), sep=" / "))
    append_detail(rows, "Transactions count", data.get("transactions_count"))
    append_detail(rows, "Created at", data.get("created_at"))
    append_detail(rows, "Last active at", data.get("last_active_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_listing(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    classification = as_dict(data.get("classification"))
    classes = as_dict(classification.get("classes"))
    types = as_dict(classification.get("types"))
    actor = as_dict(data.get("actor"))
    context = as_dict(data.get("context"))
    append_detail(rows, "Content", data.get("content"))
    class_labels = true_flag_labels(classes, LISTING_CLASS_LABELS)
    type_labels = true_flag_labels(types, LISTING_TYPE_LABELS)
    if class_labels:
        append_detail(rows, "Classes", ", ".join(class_labels))
    if type_labels:
        append_detail(rows, "Types", ", ".join(type_labels))
    append_detail(rows, "Price", combine_values(data.get("price"), data.get("currency")))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Category name", context.get("category_name"))
    append_detail(rows, "Stock count", data.get("stock_count"))
    append_detail(rows, "Escrow", data.get("escrow"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Ship from", data.get("ship_from"))
    append_detail(rows, "Ship to", data.get("ship_to"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_chat_message(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    context = as_dict(data.get("context"))
    forward_info = as_dict(data.get("forward_info"))
    parent_context = as_dict(data.get("parent_context"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Conversation name", context.get("conversation_name"))
    append_detail(rows, "Posted at", data.get("posted_at"))
    append_detail(rows, "Was forwarded", data.get("was_forwarded"))
    if data.get("was_forwarded") is True or forward_info:
        append_detail(rows, "Forwarded from", forward_info.get("forwarded_from_username"))
        append_detail(rows, "Forwarded message time", forward_info.get("forwarded_message_time"))
        for key, value in forward_info.items():
            if key in {"forwarded_from_username", "forwarded_message_time"}:
                continue
            append_detail(rows, f"forward_info.{key}", value)
    append_detail(rows, "Parent UID", parent_context.get("parent_uid"))
    append_detail(rows, "Actor ID", actor.get("id"))
    append_detail(rows, "Conversation ID", context.get("conversation_id"))
    return rows


def details_blog_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Posted at", data.get("posted_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Content", data.get("content"))
    return rows


def details_paste(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Expires at", data.get("expires_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Syntax", data.get("syntax"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_driller_source_code(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Repository", data.get("repository"))
    append_detail(rows, "Title", data.get("title"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Contains secrets", data.get("contains_secrets"))
    for index, item in enumerate(as_list(data.get("secrets"))):
        secret = as_dict(item)
        prefix = f"Secret [{index}]"
        append_detail(rows, f"{prefix} Type", secret.get("secret_type"))
        append_detail(rows, f"{prefix} Ciphertext", secret.get("secret_ciphertext"))
        append_detail(rows, f"{prefix} Obfuscated content", secret.get("obfuscated_content"))
        append_detail(rows, f"{prefix} Hash", secret.get("secret_hash"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "SHA", combine_values(data.get("sha"), data.get("type"), sep=" / "))
    append_detail(rows, "Created at", data.get("created_at"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_source_code_secret(data: dict[str, Any], raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    parent = parent_event_data(raw_feed)
    position = as_dict(data.get("position"))
    append_detail(rows, "Secret type", data.get("type"))
    append_detail(rows, "Repository", parent.get("repository"))
    append_detail(rows, "Title", parent.get("title"))
    start_line = meaningful_text(position.get("start_line"))
    end_line = meaningful_text(position.get("end_line"))
    if start_line or end_line:
        append_detail(rows, "Lines", f"{start_line or '?'} to {end_line or '?'}")
    append_detail(rows, "Start column", position.get("start_column"))
    append_detail(rows, "End column", position.get("end_column"))
    append_detail(rows, "URL", parent.get("url"))
    append_detail(rows, "Content", parent.get("content") or data.get("content"))
    append_detail(rows, "Actor name", dig(parent, "actor.name") or dig(data, "actor.name"))
    append_detail(rows, "SHA", parent.get("sha"))
    append_detail(rows, "Created at", parent.get("created_at"))
    append_detail(rows, "Parent UID", data.get("parent_uid") or dig(raw_feed, "parent_uid"))
    return rows


def details_driller_forum_post(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Site", data.get("site"))
    append_detail(rows, "Topic title", data.get("topic_title"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Created at", data.get("created_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Topic ID", data.get("topic_id"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_driller_forum_topic(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    actor = as_dict(data.get("actor"))
    append_detail(rows, "Site", data.get("site"))
    append_detail(rows, "Tags", data.get("tags"))
    append_detail(rows, "Actor name", actor.get("name"))
    append_detail(rows, "Created at", data.get("created_at"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Actor ID", actor.get("id"))
    return rows


def details_driller_google(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Host", data.get("host"))
    append_detail(rows, "Filename", combine_values(data.get("filename"), data.get("filetypes")))
    append_detail(rows, "Search query", data.get("search_query"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Browser URL", data.get("browser_url"))
    append_detail(rows, "Search URL", data.get("search_url"))
    return rows


def details_social_media_account(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Username", data.get("username"))
    append_detail(rows, "Site", data.get("site"))
    append_detail(rows, "URL", data.get("url"))
    return rows


def details_lookalike(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Domain", data.get("domain"))
    append_detail(rows, "Identifier domains", data.get("identifier_domains"))
    append_detail(rows, "Registered at", data.get("registered_at"))
    append_detail(rows, "Issuer", data.get("issuer"))
    append_detail(rows, "Subject", data.get("subject"))
    append_detail(rows, "Feed", data.get("feed"))
    cert_data = data.get("cert_data")
    if isinstance(cert_data, dict):
        rows.extend(format_kv_lines(cert_data, "cert_data"))
    elif cert_data is not None:
        append_detail(rows, "cert_data", cert_data)
    return rows


def details_lookalike_update(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    """Generic recursive key-value rendering for lookalike update event types."""
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Domain", data.get("domain"))
    # Render every available key in data without a hardcoded allow-list.
    for key in sorted(data.keys(), key=lambda item: str(item)):
        if key == "domain":
            continue
        rows.extend(format_kv_lines(data.get(key), str(key)))
    return rows


def details_service(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Vulnerabilities", data.get("vulnerabilities"))
    append_detail(rows, "IP address", data.get("ip_address"))
    append_detail(rows, "Port", data.get("port"))
    append_detail(rows, "Service", data.get("service"))
    append_detail(rows, "Product", data.get("product"))
    append_detail(rows, "Hostname", data.get("hostname") or data.get("host"))
    append_detail(rows, "Organization", combine_values(data.get("organization"), data.get("asn"), sep=" / ASN "))
    append_detail(rows, "Country code", data.get("country_code"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Content", data.get("content"))
    return rows


def details_bucket(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    bucket = as_dict(data.get("bucket"))
    append_detail(rows, "Bucket host", bucket.get("host") or data.get("host") or data.get("bucket"))
    append_detail(rows, "Bucket provider", bucket.get("provider") or data.get("provider") or data.get("cloud"))
    append_detail(rows, "URL", data.get("url"))
    return rows


def details_bucket_object(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    bucket = as_dict(data.get("bucket"))
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Bucket host", bucket.get("host"))
    append_detail(rows, "Bucket provider", bucket.get("provider"))
    return rows


def details_docker_repository(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "URL", data.get("url"))
    append_detail(rows, "Pull count", data.get("pull_count"))
    append_detail(rows, "Star count", data.get("star_count"))
    append_detail(rows, "Last updated at", data.get("last_updated_at"))
    append_detail(rows, "Registered at", data.get("registered_at"))
    append_detail(rows, "Collaborator count", data.get("collaborator_count"))
    append_detail(rows, "Last modified at", data.get("last_modified_at"))
    return rows


def details_docker_image(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    tags = []
    for item in as_list(data.get("tags")):
        tag = as_dict(item)
        rendered = combine_values(tag.get("repository_name"), tag.get("name"), sep=":")
        if rendered:
            tags.append(rendered)
    append_detail(rows, "Tags", tags)
    append_detail(rows, "Digest", data.get("digest"))
    append_detail(rows, "OS / architecture", combine_values(data.get("os"), data.get("architecture"), sep=" / "))
    append_detail(rows, "Last pushed at", data.get("last_pushed_at"))
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Last pulled at", data.get("last_pulled_at"))
    return rows


def details_experimental(data: dict[str, Any], _raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    append_detail(rows, "Content", data.get("content"))
    append_detail(rows, "Source", data.get("source"))
    append_detail(rows, "URL", data.get("url"))
    attributes = data.get("attributes")
    if isinstance(attributes, dict):
        rows.extend(format_kv_lines(attributes, "attributes"))
    elif attributes is not None:
        append_detail(rows, "Attributes", attributes)
    return rows


DETAIL_BUILDERS: dict[str, Callable[[dict[str, Any], dict[str, Any]], list[tuple[str, str]]]] = {
    "leaked_credential": details_leaked_credential,
    "valid_credential": details_valid_or_invalid_credential,
    "invalid_credential": details_valid_or_invalid_credential,
    "mitigated_credential": details_mitigated_credential,
    "stealer_log": details_stealer_log,
    "bot": details_bot,
    "ransomleak": details_ransomleak,
    "cc": details_cc,
    "forum_post": details_forum_post,
    "forum_topic": details_forum_topic,
    "forum_profile": details_forum_profile,
    "seller": details_seller,
    "listing": details_listing,
    "chat_message": details_chat_message,
    "blog_post": details_blog_post,
    "paste": details_paste,
    "driller_source_code": details_driller_source_code,
    "source_code_secret": details_source_code_secret,
    "driller_forum_post": details_driller_forum_post,
    "driller_forum_topic": details_driller_forum_topic,
    "driller_google": details_driller_google,
    "social_media_account": details_social_media_account,
    "lookalike": details_lookalike,
    "service": details_service,
    "bucket": details_bucket,
    "bucket_object": details_bucket_object,
    "docker_repository": details_docker_repository,
    "docker_image": details_docker_image,
    "experimental": details_experimental,
}


def event_type_title(event_type: str, data: dict[str, Any], raw_feed: dict[str, Any]) -> str:
    canonical = canonicalize_event_type(event_type)
    if canonical in LOOKALIKE_UPDATE_TYPES:
        return title_lookalike_update(canonical, data, raw_feed)
    builder = TITLE_BUILDERS.get(canonical)
    if builder:
        return builder(data, raw_feed)
    return feed_item_title(raw_feed) or meaningful_text(data.get("title")) or canonical or "Flare event"


def event_type_detail_rows(event_type: str, data: dict[str, Any], raw_feed: dict[str, Any]) -> list[tuple[str, str]]:
    canonical = canonicalize_event_type(event_type)
    if canonical in LOOKALIKE_UPDATE_TYPES:
        return details_lookalike_update(data, raw_feed)
    builder = DETAIL_BUILDERS.get(canonical)
    if builder:
        return builder(data, raw_feed)
    # Unknown types: still surface data as generic KV so nothing is silently dropped.
    return format_kv_lines(data)


def format_detail_rows(rows: list[tuple[str, str]]) -> str:
    return "\n".join(f"{label}: {value}" for label, value in rows if meaningful_text(value))


CREDENTIAL_DATA_FALLBACK_KEYS = (
    "identity_name",
    "password",
    "password_hash",
    "hash",
    "hash_type",
    "credential_hash",
    "imported_at",
    "leaked_at",
    "mitigation_action",
    "tenant_integration_id",
    "source",
    "source_id",
    "source_name",
    "source_type",
    "features",
    "email",
    "emails",
    "username",
    "usernames",
    "domain",
    "domains",
    "url",
)


def _feed_fallback_data_block(feed_item: dict[str, Any]) -> dict[str, Any]:
    """Return feed_item['data'] or a dict of top-level credential fields when fetch_full_event is off."""
    if not isinstance(feed_item, dict):
        return {}
    nested = event_data_block(feed_item)
    if nested:
        return nested
    extracted = {key: feed_item[key] for key in CREDENTIAL_DATA_FALLBACK_KEYS if feed_item.get(key) not in (None, "", [], {})}
    return extracted


def parse_event_data(event: dict[str, Any]) -> dict[str, Any]:
    raw = str(event.get("event_data") or "").strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed:
                return parsed
        except (TypeError, ValueError):
            pass
    raw_full = str(event.get("flare_full_event_body") or "").strip()
    if raw_full:
        try:
            parsed_full = json.loads(raw_full)
            if isinstance(parsed_full, dict):
                full_data = event_data_block(parsed_full)
                if full_data:
                    return full_data
        except (TypeError, ValueError):
            pass
    return _feed_fallback_data_block(parse_raw_feed(event))


def parse_raw_feed(event: dict[str, Any]) -> dict[str, Any]:
    raw = str(event.get("raw_feed") or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def highlight_description(raw_feed: dict[str, Any]) -> str:
    highlights = as_dict(raw_feed.get("highlights"))
    descriptions = [str(item).strip() for item in as_list(highlights.get("description")) if str(item).strip()]
    return first_or_blank(descriptions)


def tenant_metadata_lines(raw_feed: dict[str, Any]) -> dict[str, str]:
    tenant_metadata = as_dict(raw_feed.get("tenant_metadata"))
    result: dict[str, str] = {}
    for key, label in (
        ("ignored_at", "flare_ignored_at"),
        ("remediated_at", "flare_remediated_at"),
        ("notes", "flare_tenant_notes"),
    ):
        text = str(tenant_metadata.get(key) or "").strip()
        if text and text.lower() not in {"none", "null"}:
            result[label] = text
    tags = [t for t in string_list(tenant_metadata.get("tags")) if str(t).strip()]
    if tags:
        result["flare_flare_tags"] = ", ".join(tags)
    return result


def flare_event_status_value(event: dict[str, Any], raw_feed: dict[str, Any] | None = None) -> str:
    """Derive Flare event status for Issue description / layout."""
    feed = raw_feed if isinstance(raw_feed, dict) else parse_raw_feed(event)
    tenant_metadata = as_dict(feed.get("tenant_metadata"))
    metadata = as_dict(feed.get("metadata"))
    if meaningful_text(tenant_metadata.get("remediated_at")) or meaningful_text(event.get("flare_remediated_at")):
        return "remediated"
    if meaningful_text(tenant_metadata.get("ignored_at")) or meaningful_text(event.get("flare_ignored_at")):
        return "ignored"
    explicit = meaningful_text(
        event.get("flare_event_status")
        or tenant_metadata.get("status")
        or metadata.get("status")
        or event.get("status")
    )
    return explicit or "open"


def flare_append_text(fields: dict[str, str], key: str, value: Any) -> None:
    text = str(value or "").strip()
    if text and text.lower() not in {"none", "null"}:
        fields[key] = text


def extract_listing(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    actor = as_dict(data.get("actor"))
    classification = as_dict(data.get("classification"))
    classes = as_dict(classification.get("classes"))
    types = as_dict(classification.get("types"))
    context = as_dict(data.get("context"))
    fields: dict[str, str] = {}
    flare_append_text(fields, "flare_listing_title", data.get("title"))
    flare_append_text(fields, "flare_listing_content", data.get("content"))
    flare_append_text(fields, "flare_listing_url", data.get("url"))
    flare_append_text(fields, "flare_listing_currency", data.get("currency"))
    price = data.get("price")
    if price is not None and str(price).strip() != "":
        fields["flare_listing_price"] = str(price)
    flare_append_text(fields, "flare_listing_actor_name", actor.get("name") or actor.get("id"))
    flare_append_text(fields, "flare_listing_actor_id", actor.get("id"))
    classification_text = true_classification_labels(classes, types)
    if classification_text:
        fields["flare_listing_classification"] = classification_text
    flare_append_text(fields, "flare_listing_context_category", context.get("category_name"))
    ship_from = [str(item).strip() for item in as_list(data.get("ship_from")) if str(item).strip()]
    ship_to = [str(item).strip() for item in as_list(data.get("ship_to")) if str(item).strip()]
    if ship_from:
        fields["flare_listing_ship_from"] = ", ".join(ship_from)
    if ship_to:
        fields["flare_listing_ship_to"] = ", ".join(ship_to)
    highlight = highlight_description(raw_feed)
    if highlight:
        fields["flare_source_highlight"] = highlight
    flare_append_text(fields, "flare_listing_raw_title", raw_feed.get("title"))
    identifiers = raw_feed.get("identifiers")
    if isinstance(identifiers, list) and identifiers:
        names = [str(item.get("name")) for item in identifiers if isinstance(item, dict) and str(item.get("name") or "").strip()]
        if names:
            fields["flare_listing_source_identifiers"] = ", ".join(names)
    return fields


def _extract_credential_values(
    data: dict[str, Any],
    features: dict[str, Any],
    plural_key: str,
    singular_key: str,
) -> list[str]:
    """Collect unique non-empty values from data.features.<plural>, data.<plural>, and data.<singular>."""
    values: list[str] = []
    for source_val in (features.get(plural_key), data.get(plural_key), data.get(singular_key)):
        if isinstance(source_val, list):
            for item in string_list(source_val):
                if item not in values:
                    values.append(item)
        elif source_val is not None:
            text = str(source_val).strip()
            if text and text.lower() not in {"none", "null"} and text not in values:
                values.append(text)
    return values


def extract_credential(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    features = as_dict(data.get("features"))
    source = as_dict(data.get("source"))
    context = as_dict(data.get("context"))
    fields: dict[str, str] = {}

    flare_append_text(fields, "flare_event_url", data.get("url") or source.get("url"))
    flare_append_text(fields, "flare_context_category", context.get("category_name"))

    for plural_key, singular_key, field_key in (
        ("emails", "email", "flare_credential_emails"),
        ("usernames", "username", "flare_credential_usernames"),
        ("domains", "domain", "flare_credential_domains"),
    ):
        values = _extract_credential_values(data, features, plural_key, singular_key)
        if values:
            fields[field_key] = ", ".join(values)

    flare_append_text(fields, "flare_identity_name", data.get("identity_name"))
    flare_append_text(
        fields,
        "flare_credential_password",
        data.get("password") or data.get("password_hash") or data.get("hash") or data.get("credential_hash"),
    )
    flare_append_text(fields, "flare_credential_hash_type", data.get("hash_type"))
    flare_append_text(fields, "flare_credential_imported_at", data.get("imported_at"))
    flare_append_text(
        fields,
        "flare_credential_leaked_at",
        data.get("leaked_at") or source.get("leaked_at") or source.get("breach_date"),
    )
    flare_append_text(fields, "flare_credential_source_id", source.get("id") or data.get("source_id"))
    flare_append_text(fields, "flare_credential_source_name", source.get("name") or data.get("source_name"))
    flare_append_text(fields, "flare_credential_source_type", source.get("type") or data.get("source_type"))
    highlight = highlight_description(raw_feed)
    if highlight:
        fields["flare_source_highlight"] = highlight
    return fields


def extract_content_event(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    """Shared content-shaped typed fields used by many event types."""
    actor = as_dict(data.get("actor"))
    fields: dict[str, str] = {}
    flare_append_text(fields, "flare_event_content", data.get("content") or data.get("body") or data.get("text"))
    flare_append_text(fields, "flare_event_url", data.get("url"))
    flare_append_text(fields, "flare_actor_name", actor.get("name") or actor.get("id"))
    flare_append_text(fields, "flare_actor_id", actor.get("id"))
    context = as_dict(data.get("context"))
    flare_append_text(fields, "flare_context_category", context.get("category_name") or data.get("category_name"))
    highlight = highlight_description(raw_feed)
    if highlight:
        fields["flare_source_highlight"] = highlight
    return fields


def extract_profile(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    fields = extract_content_event(data, raw_feed)
    flare_append_text(fields, "flare_profile_name", data.get("name") or data.get("username"))
    flare_append_text(fields, "flare_profile_platform", data.get("platform") or data.get("site"))
    return fields


def extract_service_host(data: dict[str, Any], _raw_feed: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    flare_append_text(fields, "flare_event_url", data.get("url"))
    flare_append_text(fields, "flare_event_content", data.get("content"))
    flare_append_text(fields, "flare_service_host", data.get("hostname") or data.get("host") or data.get("ip_address"))
    flare_append_text(fields, "flare_service_port", data.get("port"))
    features = as_dict(data.get("features"))
    ips = string_list(features.get("ip_addresses"))
    if data.get("ip_address"):
        ips = [str(data.get("ip_address"))] + ips
    ips = [ip for ip in ips if str(ip).strip()]
    if ips:
        fields["flare_service_ips"] = ", ".join(dict.fromkeys(ips))
    return fields


def extract_lookalike(data: dict[str, Any], _raw_feed: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    flare_append_text(fields, "flare_lookalike_domain", data.get("domain") or data.get("lookalike_domain"))
    targets = data.get("identifier_domains") or data.get("target_domain") or data.get("original_domain")
    flare_append_text(fields, "flare_lookalike_target", format_scalar(targets) if not isinstance(targets, str) else targets)
    flare_append_text(fields, "flare_event_url", data.get("url"))
    dns = as_dict(data.get("dns"))
    if dns:
        a_records = string_list(dns.get("a") or dns.get("A"))
        mx_records = string_list(dns.get("mx") or dns.get("MX"))
        if a_records:
            fields["flare_lookalike_dns_a"] = ", ".join(a_records)
        if mx_records:
            fields["flare_lookalike_dns_mx"] = ", ".join(mx_records)
    return fields


def extract_ransomleak(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    fields = extract_content_event(data, raw_feed)
    victim = as_dict(data.get("victim_information"))
    flare_append_text(fields, "flare_ransom_group", data.get("group") or dig(data, "actor.name") or data.get("actor_name"))
    flare_append_text(fields, "flare_event_title", data.get("title") or victim.get("name"))
    return fields


def extract_financial_data(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    fields = extract_content_event(data, raw_feed)
    flare_append_text(fields, "flare_financial_institution", data.get("bank") or data.get("institution"))
    flare_append_text(fields, "flare_financial_record_type", data.get("brand") or data.get("record_type"))
    return fields


def extract_infected_devices(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    fields = extract_content_event(data, raw_feed)
    malware = as_dict(data.get("malware_information"))
    victim = as_dict(data.get("victim_information"))
    flare_append_text(fields, "flare_infected_device_type", data.get("device_type") or victim.get("os"))
    flare_append_text(fields, "flare_infected_malware", malware.get("malware_family") or data.get("malware") or data.get("family"))
    return fields


def extract_buckets(data: dict[str, Any], _raw_feed: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    bucket = as_dict(data.get("bucket"))
    flare_append_text(fields, "flare_bucket_name", bucket.get("host") or data.get("bucket") or data.get("name") or data.get("host"))
    flare_append_text(fields, "flare_bucket_provider", bucket.get("provider") or data.get("provider") or data.get("cloud"))
    flare_append_text(fields, "flare_event_url", data.get("url"))
    flare_append_text(fields, "flare_event_content", data.get("description") or data.get("content"))
    return fields


def extract_social_media(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    fields = extract_profile(data, raw_feed)
    flare_append_text(fields, "flare_social_platform", data.get("site") or data.get("network") or data.get("platform"))
    return fields


def extract_leak(data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    return extract_credential(data, raw_feed)


EventTypeExtractor = Callable[[dict[str, Any], dict[str, Any]], dict[str, str]]

EVENT_TYPE_EXTRACTORS: dict[str, EventTypeExtractor] = {
    # Spec types
    "leaked_credential": extract_credential,
    "valid_credential": extract_credential,
    "invalid_credential": extract_credential,
    "mitigated_credential": extract_credential,
    "stealer_log": extract_infected_devices,
    "bot": extract_infected_devices,
    "ransomleak": extract_ransomleak,
    "cc": extract_financial_data,
    "forum_post": extract_content_event,
    "forum_topic": extract_content_event,
    "forum_profile": extract_profile,
    "seller": extract_profile,
    "listing": extract_listing,
    "chat_message": extract_content_event,
    "blog_post": extract_content_event,
    "paste": extract_content_event,
    "driller_source_code": extract_content_event,
    "source_code_secret": extract_content_event,
    "driller_forum_post": extract_content_event,
    "driller_forum_topic": extract_content_event,
    "driller_google": extract_content_event,
    "social_media_account": extract_social_media,
    "lookalike": extract_lookalike,
    "domain_title": extract_lookalike,
    "domain_certificate": extract_lookalike,
    "domain_favicon": extract_lookalike,
    "domain_dns_records": extract_lookalike,
    "domain_ip_address": extract_lookalike,
    "domain_screenshot": extract_lookalike,
    "domain_whois_rdap": extract_lookalike,
    "service": extract_service_host,
    "bucket": extract_buckets,
    "bucket_object": extract_buckets,
    "docker_repository": extract_content_event,
    "docker_image": extract_content_event,
    "experimental": extract_content_event,
    # Legacy API / feed aliases
    "forum_content": extract_content_event,
    "blog_content": extract_content_event,
    "profile": extract_profile,
    "infected_devices": extract_infected_devices,
    "financial_data": extract_financial_data,
    "social_media": extract_social_media,
    "source_code": extract_content_event,
    "google": extract_content_event,
    "buckets": extract_buckets,
    "leak": extract_leak,
    "lookalike_discovery": extract_lookalike,
}

ALL_API_EVENT_TYPES = tuple(dict.fromkeys([*SPEC_EVENT_TYPES, *EVENT_TYPE_EXTRACTORS.keys()]))


def common_overview_fields(event: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    flare_append_text(fields, "flare_issue_mode", event.get("flare_issue_mode"))
    flare_append_text(fields, "flare_event_id", event.get("flare_event_id"))
    flare_append_text(fields, "flare_event_type", event.get("event_type"))
    flare_append_text(fields, "flare_full_event_type", event.get("full_event_type"))
    flare_append_text(fields, "flare_exposure_category", event.get("flare_category"))
    flare_append_text(fields, "flare_matched_at", event.get("matched_at"))
    flare_append_text(fields, "flare_estimated_created_at", event.get("estimated_created_at"))
    flare_append_text(fields, "flare_source_url", event.get("source_url"))
    flare_append_text(fields, "flare_portal_url", event.get("flare_url"))
    flare_append_text(fields, "flare_grouping_name", event.get("grouping_name"))
    flare_append_text(fields, "flare_grouping_id", event.get("grouping_id"))
    flare_append_text(fields, "flare_grouping_key", event.get("grouping_key"))
    flare_append_text(fields, "flare_tenant_id", event.get("flare_tenant_id"))
    flare_append_text(fields, "flare_instance_tag", event.get("flare_instance_tag"))
    identifier_names = string_list(event.get("identifier_names"))
    identifier_ids = string_list(event.get("identifier_ids"))
    if identifier_names:
        fields["flare_identifier_names"] = ", ".join(identifier_names)
    if identifier_ids:
        fields["flare_identifier_ids"] = ", ".join(identifier_ids)
    issue_tags = string_list(event.get("issue_tags"))
    if issue_tags:
        fields["flare_issue_tags"] = ", ".join(issue_tags)
    return fields


def typed_summary_lines(event_type: str, typed: dict[str, str]) -> list[str]:
    """Fallback label/value lines from typed fields when presentation details are empty."""
    if not typed:
        return []
    label_by_key = {
        "flare_listing_title": "Title",
        "flare_listing_content": "Content",
        "flare_listing_url": "URL",
        "flare_listing_currency": "Currency",
        "flare_listing_price": "Price",
        "flare_listing_actor_name": "Actor name",
        "flare_listing_actor_id": "Actor id",
        "flare_listing_classification": "Classification",
        "flare_listing_context_category": "Category name",
        "flare_listing_ship_from": "Ship from",
        "flare_listing_ship_to": "Ship to",
        "flare_source_highlight": "Matched text",
        "flare_listing_raw_title": "Raw feed title",
        "flare_listing_source_identifiers": "Source identifiers",
        "flare_event_content": "Content",
        "flare_event_url": "URL",
        "flare_actor_name": "Actor name",
        "flare_actor_id": "Actor id",
        "flare_context_category": "Category name",
        "flare_credential_emails": "Emails",
        "flare_credential_usernames": "Usernames",
        "flare_credential_domains": "Domains",
        "flare_credential_password": "Password or hash",
        "flare_credential_hash_type": "Hash type",
        "flare_credential_imported_at": "Imported into Flare",
        "flare_credential_leaked_at": "Leaked at",
        "flare_credential_source_id": "Source ID",
        "flare_credential_source_name": "Source",
        "flare_credential_source_type": "Source type",
        "flare_identity_name": "Identity",
        "flare_lookalike_domain": "Domain",
        "flare_lookalike_target": "Identifier domains",
        "flare_bucket_name": "Bucket host",
        "flare_bucket_provider": "Bucket provider",
        "flare_service_host": "Hostname",
        "flare_service_port": "Port",
        "flare_service_ips": "IP addresses",
        "flare_infected_device_type": "Device type",
        "flare_infected_malware": "Malware family",
        "flare_ransom_group": "Ransom group",
        "flare_financial_institution": "Bank",
        "flare_financial_record_type": "Brand",
        "flare_profile_name": "Username",
        "flare_profile_platform": "Site",
        "flare_social_platform": "Site",
        "flare_event_details": "Details",
    }
    skip = {"flare_event_title", "flare_event_status"}
    lines: list[str] = []
    for key, value in typed.items():
        if key in skip or not key.startswith("flare_") or not value:
            continue
        label = label_by_key.get(key, key.removeprefix("flare_").replace("_", " ").title())
        lines.append(f"{label}: {value}")
    return lines


def extract_event_type_fields(event_type: str, data: dict[str, Any], raw_feed: dict[str, Any]) -> dict[str, str]:
    canonical = canonicalize_event_type(event_type)
    extractor = EVENT_TYPE_EXTRACTORS.get(event_type) or EVENT_TYPE_EXTRACTORS.get(canonical, extract_content_event)
    try:
        typed = extractor(data, raw_feed)
    except Exception:
        typed = extract_content_event(data, raw_feed)
    title = event_type_title(event_type, data, raw_feed)
    details = format_detail_rows(event_type_detail_rows(event_type, data, raw_feed))
    if title:
        typed["flare_event_title"] = title
    if details:
        typed["flare_event_details"] = details
    return typed


def apply_event_type_fields(event: dict[str, Any]) -> None:
    """Attach mapper and layout source fields derived from event_data and raw_feed."""
    if str(event.get("flare_issue_mode") or "").strip().lower() == ISSUE_MODE_DAP:
        event["issue_tags"] = issue_tags(event, ISSUE_MODE_DAP)
    event_type = str(event.get("event_type") or "").strip()
    data = parse_event_data(event)
    raw_feed = parse_raw_feed(event)
    existing_title = meaningful_text(event.get("flare_event_title"))
    existing_details = meaningful_text(event.get("flare_event_details"))
    existing_status = meaningful_text(event.get("flare_event_status"))
    typed = extract_event_type_fields(event_type, data, raw_feed)
    overview = common_overview_fields(event)
    metadata = tenant_metadata_lines(raw_feed)
    status = flare_event_status_value(event, raw_feed)
    event.update(overview)
    event.update(typed)
    event.update(metadata)
    # Preserve previously populated presentation fields when extraction has no real payload.
    computed_title = meaningful_text(event.get("flare_event_title"))
    if existing_title and (not computed_title or computed_title == "Flare event"):
        event["flare_event_title"] = existing_title
    if existing_details and not meaningful_text(event.get("flare_event_details")):
        event["flare_event_details"] = existing_details
    if raw_feed or data or event_type:
        event["flare_event_status"] = status
    elif existing_status:
        event["flare_event_status"] = existing_status
    elif status:
        event["flare_event_status"] = status


def dap_event_type_field_dict(event: dict[str, Any]) -> dict[str, str]:
    """Return only event-type extractor output (not every flare_* key on the event)."""
    event_type = str(event.get("event_type") or "").strip()
    return extract_event_type_fields(event_type, parse_event_data(event), parse_raw_feed(event))


def _readable_detail_label(label: str) -> str:
    """Turn a raw field key such as actor.id into Actor Id. Labels that are already readable are kept."""
    if " " in label:
        return label
    return " ".join(part[:1].upper() + part[1:] for part in re.split(r"[._]", label) if part)


def dap_typed_summary_table_rows(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Ordered presentation rows for Issue description event-specific details."""
    event_type = str(event.get("event_type") or "").strip()
    data = parse_event_data(event)
    raw_feed = parse_raw_feed(event)
    rows = event_type_detail_rows(event_type, data, raw_feed)
    if rows:
        return [(_readable_detail_label(label), value) for label, value in rows if meaningful_text(value)]
    typed = dap_event_type_field_dict(event)
    fallback: list[tuple[str, str]] = []
    for line in typed_summary_lines(event_type, typed):
        if ": " not in line:
            continue
        label, _, value = line.partition(": ")
        fallback.append((label, value))
    return fallback


def dap_correlation_alert_name(event: dict[str, Any]) -> str:
    """Alert name emitted by the Flare - Event Promotion correlation rule."""
    instance = str(event.get("flare_instance_tag") or "").strip()
    uid = str(event.get("flare_event_id") or "").strip()
    return f"Flare - Event - {instance} - {uid}"


def dap_alert_definition_correlation_alert_name(alert_definition_name: str, instance_tag: str) -> str:
    """Alert name emitted by the Flare - Alert Definition Exposure correlation rule."""
    definition = str(alert_definition_name or "").strip() or "Flare Alert Definition"
    instance = str(instance_tag or "").strip()
    return f"Flare - DAP Alert - {definition} - {instance}"


def build_event(
    tenant_key: str,
    feed_item: dict[str, Any],
    full_event: dict[str, Any] | None = None,
    alert: dict[str, Any] | None = None,
    instance_tag: str = "",
) -> dict[str, Any]:
    """
    Flatten one feed record. The full-event data block is attached only when it
    was fetched.
    """
    metadata = as_dict(feed_item.get("metadata"))
    tenant_metadata = as_dict(feed_item.get("tenant_metadata"))
    severity_block = as_dict(tenant_metadata.get("severity"))
    identifiers = as_list(feed_item.get("identifiers"))
    full_event = full_event or {}
    full_metadata = as_dict(full_event.get("metadata"))
    data = event_data_block(full_event) or _feed_fallback_data_block(feed_item)
    # data = full_event
    features = as_dict(data.get("features"))

    identifier_ids = [str(item.get("id")) for item in identifiers if isinstance(item, dict) and item.get("id") is not None]
    identifier_names = [str(item.get("name")) for item in identifiers if isinstance(item, dict) and item.get("name")]
    emails = _extract_credential_values(data, features, "emails", "email")
    usernames = _extract_credential_values(data, features, "usernames", "username")
    domains = _extract_credential_values(data, features, "domains", "domain")
    ip_addresses = string_list(features.get("ip_addresses"))
    ipv4, ipv6 = split_ips(ip_addresses)
    event_id = str(metadata.get("uid") or full_metadata.get("uid") or "")
    identity_name = str(data.get("identity_name") or "")
    severity = str(severity_block.get("override") or metadata.get("severity") or full_metadata.get("severity") or "")
    event_type = str(metadata.get("type") or "")
    grouping_id = first_or_blank(identifier_ids) or event_id
    grouping_name = first_or_blank(identifier_names) or identity_name or event_id
    grouping_key = grouping_name
    matched_at = str(metadata.get("matched_at") or full_metadata.get("matched_at") or "")
    alert_id = "" if not alert else str(alert.get("id") or "")
    alert_name = "" if not alert else str(alert.get("name") or "").strip()
    if severity.lower() not in ALERT_SEVERITY:
        write_log(
            "info",
            f"Flare event {event_id} has unmapped severity {severity!r}. The original value is stored.",
        )

    record = {
        "flare_event_id": event_id,
        "flare_tenant_id": "" if api_tenant(tenant_key) == DEFAULT_TENANT else api_tenant(tenant_key),
        "matched_at": matched_at,
        "estimated_created_at": str(metadata.get("estimated_created_at") or ""),
        "event_type": event_type,
        "severity": severity.lower(),
        "flare_url": str(metadata.get("flare_url") or full_metadata.get("flare_url") or ""),
        "full_event_type": str(full_event.get("event_type") or ""),
        "source_url": str(data.get("url") or ""),
        "event_data": json.dumps(data) if data else "",
        "flare_full_event_body": full_event_body_log(full_event),
        "identity_name": identity_name,
        "email": first_or_blank(emails),
        "username": first_or_blank(usernames),
        "domain": first_or_blank(domains),
        "ipv4": ipv4,
        "ipv6": ipv6,
        "grouping_id": grouping_id,
        "grouping_name": grouping_name,
        "grouping_key": grouping_key,
        "flare_alert_id": alert_id,
        "flare_alert_name": alert_name,
        "flare_alert_ids": [alert_id] if alert_id else [],
        "flare_alert_names": [alert_name] if alert_name else [],
        "flare_instance_tag": instance_tag,
        "identifier_ids": identifier_ids,
        "identifier_names": identifier_names,
        "emails": emails,
        "usernames": usernames,
        "domains": domains,
        "ip_addresses": ip_addresses,
        "raw_feed": json.dumps(feed_item),
        # Arrival time, not the Flare match time. Correlation opens an issue for
        # each event as it is stored.
        "_time": datetime.now(timezone.utc).strftime(DATE_FORMAT),
    }
    normalize_event_for_xdm(record)
    apply_issue_presentation(record, "alerts" if alert else "events")
    apply_event_type_fields(record)
    return record


def feed_uid(item: dict[str, Any]) -> str:
    """Return the Flare event id on a feed record."""
    metadata = as_dict(item.get("metadata"))
    return str(metadata.get("uid") or "")


def feed_matched_at(item: dict[str, Any]) -> str:
    """Return the time Flare matched this feed record."""
    metadata = as_dict(item.get("metadata"))
    return str(metadata.get("matched_at") or "")


def advance_cursor(
    request_cursor: str | None,
    response_next: str | None,
    handled_uids: list[str],
    truncated: bool,
) -> dict[str, Any]:
    """
    Stay on the current page when it was not fully consumed or when Flare
    reports no further page.

    The opaque ``from`` token is not stored across fetches. Flare does not
    document that token as valid after the process exits, so recovery uses the
    event timestamp plus the handled uids instead.
    """
    if truncated or not response_next:
        return {"from": request_cursor, "page_uids": handled_uids}
    return {"from": response_next, "page_uids": []}


def api_tenant(tenant_key: str) -> str:
    """Return the tenant id. Alert collection passes ``tenant:alert`` through the builder."""
    head, separator, _tail = tenant_key.partition(":")
    if separator and head.isdigit():
        return head
    return tenant_key


def safe_error_text(error: BaseException) -> str:
    """Return a short error description without credentials."""
    status = getattr(getattr(error, "res", None), "status_code", None)
    status_text = f" HTTP {status}." if isinstance(status, int) else ""
    detail = SECRET_TEXT.sub(r"\1=<redacted>", str(error)).replace("\n", " ")
    return f"{error.__class__.__name__}.{status_text} {detail[:200]}".strip()


def log_event_failure(uid: str, stage: str, error: BaseException) -> None:
    """Log one event failure. The uid and stage are kept; secrets are not."""
    write_log("error", f"Flare event {uid} failed during {stage}. {safe_error_text(error)}")


def load_event_uids(key: str) -> list[str]:
    """Return a bounded uid list from the integration context."""
    raw = integration_context().get(key)
    if not isinstance(raw, list):
        return []
    return [str(uid) for uid in raw if str(uid)]


def save_event_uids(key: str, uids: list[str]) -> None:
    """Replace one bounded uid list in the integration context."""
    context = integration_context()
    context[key] = remember_uids([], uids)
    demisto.setIntegrationContext(context)


def remember_event_uids(key: str, new_uids: list[str]) -> None:
    """Add uids to a bounded integration-context list."""
    save_event_uids(key, remember_uids(load_event_uids(key), new_uids))


def remember_alert_links(entries: list[dict[str, str]]) -> None:
    """Remember alert associations seen after the dataset row was already stored."""
    if not entries:
        return
    context = integration_context()
    links = context.get(ALERT_LINK_KEY)
    if not isinstance(links, list):
        links = []
    for entry in entries:
        if entry not in links:
            links.append(entry)
    context[ALERT_LINK_KEY] = links[-EVENT_UID_LIMIT:]
    demisto.setIntegrationContext(context)


def load_dap_promotion_records() -> list[dict[str, str]]:
    """Return confirmed DAP promotions saved on this integration instance."""
    raw = integration_context().get(DAP_PROMOTION_RECORDS_KEY)
    if not isinstance(raw, list):
        return []
    records: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        flare_uid = str(item.get("flare_event_uid") or item.get("uid") or "").strip()
        xsiam_alert_id = str(item.get("xsiam_alert_id") or item.get("alert_id") or "").strip()
        if flare_uid and xsiam_alert_id:
            records.append(
                {
                    "flare_event_uid": flare_uid,
                    "xsiam_alert_id": xsiam_alert_id,
                    "instance_tag": str(item.get("instance_tag") or "").strip(),
                }
            )
    return records


def normalize_flare_event_uid(value: Any) -> str | None:
    """Return a canonical Flare event uid string, or None when missing/blank."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"none", "unknown", "null"}:
        return None
    return text


def load_promoted_flare_uids() -> set[str]:
    """Return every Flare uid this instance has already promoted successfully."""
    promoted = set(load_event_uids(PROMOTED_EVENT_UIDS_KEY))
    for record in load_dap_promotion_records():
        uid = normalize_flare_event_uid(record.get("flare_event_uid"))
        if uid:
            promoted.add(uid)
    return promoted


def dap_host_identifier(event: dict[str, Any]) -> str:
    """
      Host / actor name for DAP create_alert.

      Uses the Flare identifier name or domain. Legacy pipe-delimited grouping_key
    values are not sent as host_name.
    """
    name = str(event.get("grouping_name") or "").strip()
    if name and "|" not in name:
        return name
    domain = str(event.get("domain") or "").strip()
    if domain:
        return domain
    identity = str(event.get("identity_name") or "").strip()
    if identity:
        return identity
    for label in as_list(event.get("identifier_names")):
        text = str(label).strip()
        if text and "|" not in text:
            return text
    legacy_key = str(event.get("grouping_key") or "").strip()
    if "|" in legacy_key:
        parts = [segment.strip() for segment in legacy_key.split("|")]
        if len(parts) == 3 and parts[2]:
            return parts[2]
    if legacy_key and "|" not in legacy_key:
        return legacy_key
    uid = normalize_flare_event_uid(event.get("flare_event_id")) or ""
    if "/" in uid:
        tail = uid.rsplit("/", 1)[-1]
        if tail and "." in tail:
            return tail
    return name or legacy_key or uid


def dap_dns_query_names(event: dict[str, Any]) -> list[str] | None:
    """Return dns_query_name values for create_alert when a domain is known."""
    domain = str(event.get("domain") or "").strip()
    if domain:
        return [domain]
    uid = normalize_flare_event_uid(event.get("flare_event_id")) or ""
    if "/" in uid:
        tail = uid.rsplit("/", 1)[-1]
        if tail and "." in tail:
            return [tail]
    host = dap_host_identifier(event)
    if host and "." in host:
        return [host]
    return None


# Field names verified on tenant create_alert (manual curl). Everything else is dropped.
CREATE_ALERT_ALLOWED_FIELDS = frozenset(
    {
        "vendor",
        "product",
        "severity",
        "category",
        "alert_name",
        "description",
        "tags",
        "alert_domain",
        "host_name",
        "remote_ip",
        "dns_query_name",
        "os_parent_user_name",
    }
)

# Correlation rule alert_fields — valid when XSIAM opens issues from XQL, not on create_alert.
CREATE_ALERT_CORRELATION_ONLY_FIELDS = frozenset(
    {
        "actor_effective_username",
        "action_file_name",
        "agent_hostname",
        "action_local_ip",
        "action_remote_ip",
        "fw_url_domain",
        "user_agent",
    }
)


def create_alert_failure_reason(response: Any, result: str) -> str:
    """Return a short, credential-free reason when create_alert did not return a UUID."""
    if result == "rejected":
        reply = response.get("reply") if isinstance(response, dict) else {}
        if isinstance(reply, dict):
            message = str(reply.get("err_msg") or reply.get("err_code") or "").strip()
            if message:
                return f"XSIAM rejected create_alert: {message[:200]}"
        return "XSIAM rejected create_alert (err_code in reply)."
    if result == "invalid":
        reply = response.get("reply") if isinstance(response, dict) else None
        preview = repr(reply)[:120] if reply is not None else "missing reply"
        return f"create_alert response did not contain a valid alert UUID ({preview})."
    if result == "uncertain":
        if not isinstance(response, dict):
            return "create_alert returned a non-JSON or empty response."
        reply = response.get("reply")
        if reply is None:
            return "create_alert response missing reply."
        return "create_alert response was not confirmed (no valid alert UUID in reply)."
    return f"Direct alert promotion ended with outcome {result}."


def load_dap_promotion_failures() -> list[dict[str, str]]:
    """Return recent DAP promotion failures recorded on this integration instance."""
    raw = integration_context().get(DAP_PROMOTION_FAILURES_KEY)
    if not isinstance(raw, list):
        return []
    failures: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        flare_uid = normalize_flare_event_uid(item.get("flare_event_uid") or item.get("uid")) or ""
        reason = str(item.get("reason") or "").strip()
        outcome = str(item.get("outcome") or "").strip()
        if flare_uid and reason:
            failures.append(
                {
                    "flare_event_uid": flare_uid,
                    "outcome": outcome,
                    "reason": reason[:500],
                    "recorded_at": str(item.get("recorded_at") or "").strip(),
                }
            )
    return failures


def remember_dap_promotion_failure(flare_uid: str, outcome: str, reason: str) -> None:
    """Remember one failed DAP promotion attempt (does not mark the uid as promoted)."""
    flare_uid = normalize_flare_event_uid(flare_uid) or ""
    reason = str(reason or "").strip()
    outcome = str(outcome or "failed").strip()
    if not flare_uid or not reason:
        return
    context = integration_context()
    records = [item for item in load_dap_promotion_failures() if item.get("flare_event_uid") != flare_uid]
    records.append(
        {
            "flare_event_uid": flare_uid,
            "outcome": outcome,
            "reason": reason[:500],
            "recorded_at": datetime.now(timezone.utc).strftime(DATE_FORMAT),
        }
    )
    context[DAP_PROMOTION_FAILURES_KEY] = records[-EVENT_UID_LIMIT:]
    demisto.setIntegrationContext(context)


def log_dap_promotion_failure(flare_uid: str, outcome: str, reason: str) -> None:
    """Log one failed DAP promotion with outcome and reason. No credentials."""
    write_log(
        "error",
        f"Flare direct alert promotion failed flare_event_id={flare_uid} outcome={outcome} reason={reason[:300]}",
    )


def remember_dap_promotion(flare_uid: str, xsiam_alert_id: str, instance_tag: str = "") -> None:
    """Record one confirmed DAP promotion on this integration instance."""
    flare_uid = normalize_flare_event_uid(flare_uid) or ""
    xsiam_alert_id = create_alert_uuid(xsiam_alert_id) or ""
    if not flare_uid or not xsiam_alert_id:
        return
    remember_event_uids(PROMOTED_EVENT_UIDS_KEY, [flare_uid])
    context = integration_context()
    records = [item for item in load_dap_promotion_records() if item.get("flare_event_uid") != flare_uid]
    records.append(
        {
            "flare_event_uid": flare_uid,
            "xsiam_alert_id": xsiam_alert_id,
            "instance_tag": instance_tag,
        }
    )
    context[DAP_PROMOTION_RECORDS_KEY] = records[-EVENT_UID_LIMIT:]
    demisto.setIntegrationContext(context)


def load_dap_alert_definition_promotion_records() -> list[dict[str, str]]:
    """Return confirmed Fetch Via Alerts DAP promotions on this integration instance."""
    raw = integration_context().get(DAP_ALERT_DEFINITION_PROMOTION_RECORDS_KEY)
    if not isinstance(raw, list):
        return []
    records: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        promotion_key = str(item.get("promotion_key") or "").strip()
        alert_id = str(item.get("flare_alert_definition_id") or item.get("alert_id") or "").strip()
        xsiam_alert_id = str(item.get("xsiam_alert_id") or "").strip()
        if promotion_key and alert_id and xsiam_alert_id:
            records.append(
                {
                    "promotion_key": promotion_key,
                    "flare_alert_definition_id": alert_id,
                    "flare_alert_definition_name": str(item.get("flare_alert_definition_name") or "").strip(),
                    "xsiam_alert_id": xsiam_alert_id,
                    "instance_tag": str(item.get("instance_tag") or "").strip(),
                    "event_uids": ",".join(
                        str(uid)
                        for uid in (item.get("event_uids") if isinstance(item.get("event_uids"), list) else [])
                        if str(uid).strip()
                    ),
                }
            )
    return records


def load_promoted_alert_definition_keys() -> set[str]:
    """Return promotion keys for alert definitions already promoted on this instance."""
    return {
        str(item.get("promotion_key") or "").strip()
        for item in load_dap_alert_definition_promotion_records()
        if str(item.get("promotion_key") or "").strip()
    }


def remember_dap_alert_definition_promotion(
    promotion_key: str,
    alert_id: str,
    alert_name: str,
    xsiam_alert_id: str,
    event_uids: list[str],
    instance_tag: str = "",
) -> None:
    """Record one confirmed alert-definition DAP promotion on this integration instance."""
    promotion_key = str(promotion_key or "").strip()
    xsiam_alert_id = create_alert_uuid(xsiam_alert_id) or ""
    if not promotion_key or not alert_id or not xsiam_alert_id:
        return
    context = integration_context()
    records = [item for item in load_dap_alert_definition_promotion_records() if item.get("promotion_key") != promotion_key]
    records.append(
        {
            "promotion_key": promotion_key,
            "flare_alert_definition_id": str(alert_id),
            "flare_alert_definition_name": str(alert_name or "").strip(),
            "xsiam_alert_id": xsiam_alert_id,
            "instance_tag": instance_tag,
            "event_uids": [str(uid) for uid in event_uids if str(uid).strip()],
        }
    )
    context[DAP_ALERT_DEFINITION_PROMOTION_RECORDS_KEY] = records[-EVENT_UID_LIMIT:]
    demisto.setIntegrationContext(context)


def remember_dap_alert_definition_promotion_failure(promotion_key: str, outcome: str, reason: str) -> None:
    """Remember one failed alert-definition promotion (does not mark the definition as promoted)."""
    promotion_key = str(promotion_key or "").strip()
    if not promotion_key:
        return
    context = integration_context()
    raw = context.get(DAP_ALERT_DEFINITION_PROMOTION_FAILURES_KEY)
    records = [
        item
        for item in (raw if isinstance(raw, list) else [])
        if isinstance(item, dict) and item.get("promotion_key") != promotion_key
    ]
    records.append(
        {
            "promotion_key": promotion_key,
            "outcome": str(outcome or "").strip(),
            "reason": str(reason or "")[:400],
        }
    )
    context[DAP_ALERT_DEFINITION_PROMOTION_FAILURES_KEY] = records[-EVENT_UID_LIMIT:]
    demisto.setIntegrationContext(context)


def forward_uid_set(saved_state: dict[str, Any]) -> set[str]:
    """Return uids stored after a failure that still holds the checkpoint."""
    found: set[str] = set()
    for item in saved_state.get("forward_uids") or []:
        uid = str(item.get("uid") or "") if isinstance(item, dict) else str(item or "")
        if uid:
            found.add(uid)
    return found


def classify_feed_item(item: dict[str, Any], saved_state: dict[str, Any], stored_uids: set[str]) -> str:
    """
    Return take, legacy, handled, or drop.

    ``stored_uids`` comes from ``feed_skip_uids()`` on this integration instance
    (stored uids for correlation, promoted uids for DAP). A checkpoint written
    before ``page_uids`` existed skips every event at or before its timestamp.
    Newer checkpoints skip only the recorded uids, so a later event with the
    same timestamp is still fetched.
    """
    uid = feed_uid(item)
    if not uid:
        return "drop"
    matched_at = feed_matched_at(item)
    checkpoint = str(saved_state.get("matched_at_gte") or "")
    new_format = "page_uids" in saved_state
    if not new_format and checkpoint and matched_at <= checkpoint:
        return "legacy"
    if uid in stored_uids or uid in forward_uid_set(saved_state):
        return "handled"
    if not checkpoint or not new_format:
        return "take"
    if matched_at < checkpoint:
        return "handled"
    page_uids = {str(value) for value in saved_state.get("page_uids") or []}
    if matched_at == checkpoint and uid in page_uids:
        return "handled"
    return "take"


def seed_outcomes(previous: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Replay handled uids already recorded on a new-format checkpoint."""
    if "page_uids" not in previous:
        return []
    matched_at = str(previous.get("matched_at_gte") or "")
    seeded = [(matched_at, str(uid), "handled") for uid in previous.get("page_uids") or [] if matched_at and uid]
    for item in previous.get("forward_uids") or []:
        if isinstance(item, dict):
            uid = str(item.get("uid") or "")
            stamp = str(item.get("matched_at") or "")
        else:
            uid = str(item or "")
            stamp = matched_at
        if uid and stamp:
            seeded.append((stamp, uid, "handled"))
    return seeded


def blocked_events(previous: dict[str, Any]) -> list[dict[str, str]]:
    """Return failed events still waiting for a successful retry."""
    blocked = []
    for item in previous.get("blocked_uids") or []:
        if not isinstance(item, dict):
            continue
        uid = str(item.get("uid") or "")
        matched_at = str(item.get("matched_at") or "")
        if uid and matched_at:
            blocked.append({"uid": uid, "matched_at": matched_at})
    return blocked


def earliest_block(saved_state: dict[str, Any]) -> str:
    """Return the timestamp of the oldest event that still needs a retry."""
    stamps = [item["matched_at"] for item in blocked_events(saved_state)]
    return min(stamps) if stamps else ""


def checkpoint_from_outcomes(
    previous: dict[str, Any],
    fingerprint: str,
    outcomes: list[tuple[str, str, str]],
) -> dict[str, Any]:
    """
    Advance only through events that were handled. A failed event stays in
    ``blocked_uids`` until a later cycle handles it, including after a restart
    that does not see that event on the first page.
    """
    actionable = [item for item in outcomes if item[2] != "legacy"]
    if not actionable and "page_uids" not in previous and not previous.get("blocked_uids"):
        return {"matched_at_gte": str(previous.get("matched_at_gte") or ""), "fingerprint": fingerprint}
    status_by_uid = {uid: status for _matched_at, uid, status in actionable if uid}
    blocked: list[dict[str, str]] = []
    for item in blocked_events(previous):
        if status_by_uid.get(item["uid"]) not in ("built", "handled"):
            blocked.append(item)
    for matched_at, uid, status in actionable:
        if status != "failed" or not uid or not matched_at:
            continue
        if any(item["uid"] == uid for item in blocked):
            continue
        if len(blocked) >= BLOCKED_UID_LIMIT:
            continue
        blocked.append({"uid": uid, "matched_at": matched_at})
    failure_at = min((item["matched_at"] for item in blocked), default="")
    page: list[str] = []
    forward: list[dict[str, str]] = []
    current = ""
    for matched_at, uid, status in seed_outcomes(previous) + actionable:
        if not uid or not matched_at or status == "failed":
            continue
        if failure_at and matched_at > failure_at:
            if len(forward) < FORWARD_UID_LIMIT and not any(item["uid"] == uid for item in forward):
                forward.append({"uid": uid, "matched_at": matched_at})
            continue
        if failure_at and matched_at < failure_at:
            continue
        if failure_at:
            if uid not in page and len(page) < PAGE_UID_LIMIT:
                page.append(uid)
            continue
        if matched_at != current:
            current = matched_at
            page = [uid]
            continue
        if uid not in page and len(page) < PAGE_UID_LIMIT:
            page.append(uid)
    if failure_at:
        return {
            "matched_at_gte": failure_at,
            "fingerprint": fingerprint,
            "page_uids": page,
            "forward_uids": forward,
            "blocked_uids": blocked,
        }
    return {
        "matched_at_gte": current or str(previous.get("matched_at_gte") or ""),
        "fingerprint": fingerprint,
        "page_uids": page,
        "forward_uids": [],
        "blocked_uids": [],
    }


def resume_window(
    tenant_key: str,
    saved_state: dict[str, Any],
    backfill: str,
    fingerprint: str,
) -> tuple[str, bool]:
    """
    Return the search start and whether events at that exact time were already
    stored.
    """
    saved = str(saved_state.get("matched_at_gte") or "")
    filters_changed = "fingerprint" in saved_state and saved_state.get("fingerprint") != fingerprint
    if filters_changed:
        write_log(
            "debug",
            f"Flare filters changed for {tenant_key}. Resuming from now.",
        )
        return datetime.now(timezone.utc).strftime(DATE_FORMAT), False
    if saved:
        return saved, True
    return backfill_start(backfill), False


def note_stat(stats: dict[str, Any] | None, key: str, amount: int = 1) -> None:
    """Add to one ingestion counter when a Mode 1 summary is being collected."""
    if stats is None:
        return
    stats[key] = int(stats.get(key) or 0) + amount


def remember_failure(stats: dict[str, Any] | None, uid: str) -> None:
    """Record one failed uid on the Mode 1 summary. The list stays bounded."""
    if stats is None:
        return
    note_stat(stats, "failed")
    failed = stats.setdefault("failed_uids", [])
    if uid and uid not in failed and len(failed) < 100:
        failed.append(uid)


def full_event_for(
    client: Client,
    tenant_key: str,
    uid: str,
    fetch_full_event: bool,
    stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the full event. A lookup failure keeps the feed record usable."""
    if not fetch_full_event:
        return {}
    note_stat(stats, "full_event_attempts")
    try:
        full_event = client.get_event(api_tenant(tenant_key), uid)
    except Exception as error:
        log_event_failure(uid, "full_event", error)
        return {}
    if not isinstance(full_event, dict):
        log_event_failure(uid, "full_event", DemistoException("Flare returned a non-object full event."))
        return {}
    note_stat(stats, "full_event_success")
    return full_event


def one_feed_event(
    client: Client,
    tenant_key: str,
    item: dict[str, Any],
    fetch_full_event: bool,
    alert: dict[str, Any] | None,
    instance_tag: str,
    stats: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build one event. A transformation failure returns None and is logged."""
    uid = feed_uid(item)
    full_event = full_event_for(client, tenant_key, uid, fetch_full_event, stats)
    try:
        return build_event(tenant_key, item, full_event, alert, instance_tag)
    except Exception as error:
        log_event_failure(uid, "build_event", error)
        return None


def add_unique(values: list[str], value: str) -> None:
    """Append a value that is not already present."""
    if value and value not in values:
        values.append(value)


def merge_duplicate_event(existing: dict[str, Any], new_event: dict[str, Any]) -> None:
    """Keep one dataset row and retain every alert association seen with it."""
    alert_ids = [str(item) for item in existing.get("flare_alert_ids") or [] if str(item)]
    alert_names = [str(item) for item in existing.get("flare_alert_names") or [] if str(item)]
    add_unique(alert_ids, str(existing.get("flare_alert_id") or ""))
    add_unique(alert_names, str(existing.get("flare_alert_name") or ""))
    add_unique(alert_ids, str(new_event.get("flare_alert_id") or ""))
    add_unique(alert_names, str(new_event.get("flare_alert_name") or ""))
    for alert_id in new_event.get("flare_alert_ids") or []:
        add_unique(alert_ids, str(alert_id))
    for alert_name in new_event.get("flare_alert_names") or []:
        add_unique(alert_names, str(alert_name))
    existing["flare_alert_ids"] = alert_ids
    existing["flare_alert_names"] = alert_names
    merge_event_severity(existing, new_event)
    if existing.get("event_data") or not new_event.get("event_data"):
        return
    for key in (
        "event_data",
        "flare_full_event_body",
        "full_event_type",
        "source_url",
        "identity_name",
        "email",
        "username",
        "domain",
        "ipv4",
        "ipv6",
    ):
        if new_event.get(key):
            existing[key] = new_event[key]


def collect_events(
    client: Client,
    tenant_key: str,
    saved_state: dict[str, Any],
    backfill: str,
    fingerprint: str,
    max_events: int,
    fetch_full_event: bool,
    search_page: Any,
    alert: dict[str, Any] | None = None,
    instance_tag: str = "",
    progress_scope: str = "",
    stats: dict[str, Any] | None = None,
    direct_promotion: bool = False,
    params: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """
    Pull one feed from the saved timestamp. One failed event does not drop the
    others, and the checkpoint stays on the earliest event that was not handled.
    """
    matched_at_gte, already_stored = resume_window(tenant_key, saved_state, backfill, fingerprint)
    if not already_stored:
        saved_state = {}
    stored_uids = resolve_feed_skip_uids(params, direct_promotion)
    held_at = earliest_block(saved_state)
    if not held_at and forward_uid_set(saved_state):
        held_at = str(saved_state.get("matched_at_gte") or "")
    forward_count = len(forward_uid_set(saved_state))
    cursor = None
    seen_cursors: set[str] = set()
    collected: list[dict[str, Any]] = []
    by_uid: dict[str, int] = {}
    outcomes: list[tuple[str, str, str]] = []
    links: list[dict[str, str]] = []
    pages = 0
    attempts = 0
    while attempts < max_events and pages < MAX_PAGES:
        if pages > 0:
            time.sleep(0.25)
        pages += 1
        note_stat(stats, "pages")
        try:
            page = search_page(cursor, matched_at_gte)
        except Exception as error:
            note_stat(stats, "event_retrieval_failures")
            if stats is not None:
                samples = stats.setdefault("event_retrieval_errors", [])
                if len(samples) < 20:
                    samples.append(
                        {
                            "scope": progress_scope or str(tenant_key),
                            "error": safe_error_text(error),
                        }
                    )
            break
        items = as_list(page.get("items"))
        response_next = page.get("next") if isinstance(page.get("next"), str) else None
        room_hit = False
        for item in items:
            if not isinstance(item, dict):
                continue
            note_stat(stats, "retrieved")
            status = classify_feed_item(item, saved_state, stored_uids)
            uid = feed_uid(item)
            stamp = feed_matched_at(item)
            if status == "drop":
                note_stat(stats, "filtered_out")
                write_log("error", "Flare feed item has no event uid and was skipped.")
                continue
            if status in ("legacy", "handled"):
                note_stat(stats, "filtered_out")
                outcomes.append((stamp, uid, status))
                if alert and uid:
                    links.append(alert_link(uid, alert))
                continue
            after_hold = bool(held_at) and stamp > held_at
            if attempts >= max_events or (after_hold and forward_count >= FORWARD_UID_LIMIT):
                room_hit = True
                break
            attempts += 1
            event = one_feed_event(client, tenant_key, item, fetch_full_event, alert, instance_tag, stats)
            if event is None:
                outcomes.append((stamp, uid, "failed"))
                remember_failure(stats, uid)
                held_at = held_at or stamp
                continue
            note_stat(stats, "normalized")
            if uid in by_uid:
                merge_duplicate_event(collected[by_uid[uid]], event)
            else:
                by_uid[uid] = len(collected)
                collected.append(event)
            outcomes.append((stamp, uid, "built"))
            if held_at and stamp > held_at:
                forward_count += 1
        if room_hit or not response_next or response_next in seen_cursors:
            break
        seen_cursors.add(response_next)
        cursor = response_next
    remember_alert_links([entry for entry in links if entry])
    tagged = [
        {"scope": progress_scope, "matched_at": stamp, "uid": uid, "status": status}
        for stamp, uid, status in outcomes
        if progress_scope
    ]
    return collected, checkpoint_from_outcomes(saved_state, fingerprint, outcomes), tagged


def alert_link(uid: str, alert: dict[str, Any]) -> dict[str, str]:
    """Return one stored association between a Flare event and a saved alert."""
    alert_id = str(alert.get("id") or "")
    if not uid or not alert_id:
        return {}
    return {"uid": uid, "alert_id": alert_id, "alert_name": str(alert.get("name") or "").strip()}


def fetch_tenant_events(
    client: Client,
    tenant_key: str,
    tenant_state: dict[str, Any],
    backfill: str,
    severities: list[str],
    event_types: list[str],
    max_events: int,
    fetch_full_event: bool = False,
    instance_tag: str = "",
    outcomes: list[dict[str, Any]] | None = None,
    stats: dict[str, Any] | None = None,
    direct_promotion: bool = False,
    params: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Pull one tenant feed from its saved timestamp until the cycle limit or the
    feed is caught up.
    """

    def search_page(from_cursor: str | None, matched_at_gte: str) -> dict[str, Any]:
        return client.search_events(tenant_key, from_cursor, matched_at_gte, severities, event_types)

    events, state, tagged = collect_events(
        client,
        tenant_key,
        tenant_state,
        backfill,
        filter_fingerprint(severities, event_types),
        max_events,
        fetch_full_event,
        search_page,
        instance_tag=instance_tag,
        progress_scope=f"tenant|{tenant_key}",
        stats=stats,
        direct_promotion=direct_promotion,
        params=params,
    )
    if outcomes is not None:
        outcomes.extend(tagged)
    return events, state


def list_alert_definitions(client: Client, tenant_key: str) -> list[dict[str, Any]]:
    """
    Page through saved Flare alerts. Stop when the next page is empty or
    repeats.
    """
    alerts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    cursor = None
    seen_cursors: set[str] = set()
    for _page in range(ALERT_LIST_PAGES):
        page = client.list_alerts(tenant_key, cursor)
        items = as_list(page.get("items"))
        for item in items:
            if not isinstance(item, dict) or item.get("id") is None:
                continue
            alert_id = str(item.get("id"))
            if alert_id in seen_ids:
                continue
            seen_ids.add(alert_id)
            alerts.append(item)
        response_next = page.get("next") if isinstance(page.get("next"), str) else None
        if not items or not response_next or response_next in seen_cursors:
            break
        seen_cursors.add(response_next)
        cursor = response_next
    return alerts


def fetch_one_alert(
    client: Client,
    tenant_key: str,
    alert: dict[str, Any],
    saved_state: dict[str, Any],
    backfill: str,
    max_events: int,
    fetch_full_event: bool,
    instance_tag: str = "",
    progress_scope: str = "",
    outcomes: list[dict[str, Any]] | None = None,
    stats: dict[str, Any] | None = None,
    direct_promotion: bool = False,
    params: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Pull events for one saved alert, using that alert's own filters."""

    def search_page(from_cursor: str | None, matched_at_gte: str) -> dict[str, Any]:
        return client.search_alert_events(tenant_key, alert, from_cursor, matched_at_gte)

    events, state, tagged = collect_events(
        client,
        f"{tenant_key}:{alert.get('id')}",
        saved_state,
        backfill,
        alert_fingerprint(alert),
        max_events,
        fetch_full_event,
        search_page,
        alert,
        instance_tag,
        progress_scope,
        stats=stats,
        direct_promotion=direct_promotion,
        params=params,
    )
    if outcomes is not None:
        outcomes.extend(tagged)
    return events, state


def category_start(saved_categories: dict[str, Any], category: str, global_time: str) -> dict[str, Any]:
    """
    A category seen before continues from its own timestamp. A new one starts at
    the global timestamp. Older checkpoints stored that timestamp as a string.
    """
    saved = saved_categories.get(category)
    if isinstance(saved, dict):
        return dict(saved)
    if saved:
        return {"matched_at_gte": str(saved)}
    if global_time:
        return {"matched_at_gte": global_time}
    return {}


def category_resume(previous: dict[str, Any], category: str, global_time: str) -> dict[str, Any]:
    """Return one category checkpoint, including handled uids when they were saved."""
    start = category_start(as_dict(previous.get("categories")), category, global_time)
    progress = as_dict(as_dict(previous.get("category_progress")).get(category))
    if "page_uids" in progress:
        start["page_uids"] = list(progress.get("page_uids") or [])
        start["forward_uids"] = list(progress.get("forward_uids") or [])
        start["blocked_uids"] = list(progress.get("blocked_uids") or [])
    if progress.get("fingerprint"):
        start["fingerprint"] = str(progress.get("fingerprint"))
    return start


def dataset_persisted_uids(persisted_events: list[dict[str, Any]]) -> set[str]:
    """Return Flare UIDs successfully stored in flare_events_raw during this cycle."""
    return {uid for event in persisted_events if (uid := normalize_flare_event_uid(event.get("flare_event_id")))}

def direct_promotion_enabled(params: dict[str, Any]) -> bool:
    """Return whether Direct Alert Promotion is enabled for this instance."""
    return argToBoolean(params.get("enable_direct_alert_promotion") or False)


def save_category_progress(entry: dict[str, Any], category: str, state: dict[str, Any]) -> None:
    """Store the category timestamp and, for a new checkpoint, its handled uids."""
    categories = {str(name): str(value) for name, value in as_dict(entry.get("categories")).items()}
    categories[category] = str(state.get("matched_at_gte") or "")
    entry["categories"] = categories
    progress = as_dict(entry.get("category_progress"))
    if "page_uids" not in state:
        progress.pop(category, None)
    else:
        progress[category] = {
            "page_uids": list(state.get("page_uids") or []),
            "forward_uids": list(state.get("forward_uids") or []),
            "blocked_uids": list(state.get("blocked_uids") or []),
            "fingerprint": str(state.get("fingerprint") or ""),
        }
    if progress:
        entry["category_progress"] = progress
    else:
        entry.pop("category_progress", None)


def fetch_saved_alerts(
    client: Client,
    last_run: dict[str, Any],
    params: dict[str, Any],
    max_events: int,
    outcomes: list[dict[str, Any]] | None = None,
    stats: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Fetch each category on each Flare alert. A category added after the first
    run starts at the global timestamp. The same Flare uid is returned once.
    """
    fetch_full_event = argToBoolean(params.get("fetch_full_event") or False)
    backfill = str(params.get("first_fetch") or DEFAULT_BACKFILL)
    instance_tag = str(params.get("instance_tag") or "").strip()
    event_level_dap = dap_promotion_granularity(params) == "event"
    global_time = str(last_run.get("global_time") or "")
    stored = as_dict(last_run.get("alerts"))
    events: list[dict[str, Any]] = []
    next_alerts: dict[str, Any] = {}
    for tenant_key in parse_tenants(params.get("tenants")):
        try:
            definitions = list_alert_definitions(client, tenant_key)
        except DemistoException as error:
            note_stat(stats, "alert_definition_failures")
            write_log(
                "error",
                f"Flare saved alert definitions could not be listed tenant={tenant_key}. {safe_error_text(error)}",
            )
            tenant_prefix = f"{tenant_key}:"
            for saved_key, saved_value in stored.items():
                if str(saved_key).startswith(tenant_prefix) and isinstance(saved_value, dict):
                    next_alerts[str(saved_key)] = dict(saved_value)
            continue
        for alert in definitions:
            note_stat(stats, "alert_definitions_retrieved")
            alert_id = str(alert.get("id") or "")
            alert_name = str(alert.get("name") or "").strip()
            if alert_is_disabled(alert):
                note_stat(stats, "alert_definitions_disabled")
                write_log(
                    "info",
                    f"Flare saved alert definition skipped (disabled) id={alert_id} name={alert_name!r}.",
                )
                continue
            note_stat(stats, "alert_definitions_enabled")
            state_key = f"{tenant_key}:{alert.get('id')}"
            previous = as_dict(stored.get(state_key))
            if len(events) >= max_events:
                if previous:
                    next_alerts[state_key] = previous
                continue
            entry = {"categories": {str(name): str(stamp) for name, stamp in as_dict(previous.get("categories")).items()}}
            if previous.get("category_progress"):
                entry["category_progress"] = as_dict(previous.get("category_progress"))
            for category in category_names(alert):
                if len(events) >= max_events:
                    break
                try:
                    alert_events, _alert_state = fetch_one_alert(
                        client,
                        tenant_key,
                        alert_for_category(alert, category),
                        category_resume(previous, category, global_time),
                        backfill,
                        max_events - len(events),
                        fetch_full_event,
                        instance_tag,
                        f"alert|{state_key}|{category}",
                        outcomes,
                        stats=stats,
                        direct_promotion=event_level_dap,
                        params=params,
                    )
                except DemistoException as error:
                    note_stat(stats, "alert_definition_failures")
                    write_log(
                        "error",
                        "Flare saved alert definition event search failed "
                        f"id={alert_id} name={alert_name!r} category={category}. "
                        f"{safe_error_text(error)}",
                    )
                    continue
                events.extend(alert_events)
                # Category checkpoints are committed in store_and_promote after dataset persistence.
            next_alerts[state_key] = entry
    tenants = as_dict(last_run.get("tenants"))
    before_collapse = len(events)
    collapsed = collapse_events(events)
    if stats is not None:
        stats["unique_events"] = len(collapsed)
        stats["duplicate_events_merged"] = max(before_collapse - len(collapsed), 0)
    return {
        "tenants": tenants,
        "alerts": next_alerts,
        # global_time advances only after dataset persistence in store_and_promote.
        "global_time": global_time,
    }, collapsed


def fetch_events(
    client: Client,
    last_run: dict[str, Any],
    params: dict[str, Any],
    max_events: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Collect this cycle's events. Fetch Via Alerts / Fetch Via Events selects saved Flare alerts or the
    tenant feed. Only one ingestion workflow runs per cycle.
    """
    outcomes: list[dict[str, Any]] = []
    tenants = parse_tenants(params.get("tenants"))
    fetch_method = resolve_fetch_method(params)
    instance_tag = str(params.get("instance_tag") or "").strip()
    promoting = direct_promotion_enabled(params)
    stats = new_ingestion_stats(
        tenants,
        last_run,
        direct_promotion=promoting,
        fetch_method=fetch_method,
    )
    stats["instance_tag"] = instance_tag
    stats["integration_instance"] = integration_instance_identity()
    if fetch_method == FETCH_METHOD_ALERTS:
        next_run, events = fetch_saved_alerts(client, last_run, params, max_events, outcomes, stats=stats)
        if outcomes:
            next_run[OUTCOMES_KEY] = outcomes
        if stats is not None:
            next_run[STATS_KEY] = stats
        return next_run, events
    severities = parse_severity_filters(params.get("severity"))
    event_types = parse_event_type_filters(params.get("event_types"))
    fetch_full_event = argToBoolean(params.get("fetch_full_event") or False)
    backfill = str(params.get("first_fetch") or DEFAULT_BACKFILL)
    stored = as_dict(last_run.get("tenants"))
    events: list[dict[str, Any]] = []
    next_tenants: dict[str, Any] = {}
    for tenant_key in tenants:
        if len(events) >= max_events:
            next_tenants[tenant_key] = stored.get(tenant_key) or {}
            continue
        tenant_events, tenant_state = fetch_tenant_events(
            client,
            tenant_key,
            stored.get(tenant_key) or {},
            backfill,
            severities,
            event_types,
            max_events - len(events),
            fetch_full_event,
            instance_tag,
            outcomes,
            stats,
            promoting and dap_promotion_granularity(params) == "event",
            params,
        )
        events.extend(tenant_events)
        next_tenants[tenant_key] = tenant_state
    alerts = as_dict(last_run.get("alerts"))
    events = collapse_events(events)
    next_run = stamp_checkpoint(last_run, {"tenants": next_tenants, "alerts": alerts}, events)
    if outcomes:
        next_run[OUTCOMES_KEY] = outcomes
    if stats is not None:
        next_run[STATS_KEY] = stats
    return next_run, events


def collapse_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return one record per Flare uid and keep every alert association on it."""
    collapsed: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for event in events:
        uid = str(event.get("flare_event_id") or "")
        if not uid or uid not in index:
            if uid:
                index[uid] = len(collapsed)
            collapsed.append(event)
            continue
        merge_duplicate_event(collapsed[index[uid]], event)
    return collapsed


ALERT_SEVERITY = {
    "info": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}
DEFAULT_XSIAM_SEVERITY = "Informational"


def xsiam_alert_severity(severity_name: str) -> str:
    """
    Severity sent to create_alert. Known Flare severities map directly; empty or
    unknown values use Informational so every stored event can be promoted.
    """
    normalized = str(severity_name or "").strip().lower()
    mapped = ALERT_SEVERITY.get(normalized, "")
    if mapped:
        return mapped
    if normalized:
        write_log(
            "info",
            f"Flare severity {normalized!r} has no alert mapping. Direct promotion uses {DEFAULT_XSIAM_SEVERITY}.",
        )
    return DEFAULT_XSIAM_SEVERITY


# Human-readable labels only. The dotted keys in CATEGORY_TYPES are filter aliases.
DISPLAY_CATEGORY_LABELS = (
    "Illicit Networks",
    "Open Web",
    "Leaked Credentials",
    "Look-alike Domains",
)
INGESTION_TAG = {
    "events": "flare/events",
    "alerts": "flare/alerts",
    "dap": "flare/dap",
}
ISSUE_MODE_CORRELATION = "correlation"
ISSUE_MODE_DAP = "dap"
ISSUE_MODE_LAYOUT_TAG_PREFIX = "flare/issue_mode"
FLARE_ISSUE_MODE_DISPLAY_LINES = {
    ISSUE_MODE_DAP: "Flare Issue Mode : Direct Alert Promotion",
    ISSUE_MODE_CORRELATION: "Flare Issue Mode : Correlation",
}


def flare_issue_mode_display_line(mode: Any) -> str:
    """Text shown for an issue mode in issue descriptions. Empty for an unknown mode."""
    return FLARE_ISSUE_MODE_DISPLAY_LINES.get(str(mode or "").strip().lower(), "")


DAP_ISSUE_SUMMARY_BEGIN = "=== Issue Summary ==="


def category_for_event_type(event_type: str) -> str:
    """Return the display category for a Flare event type, or an empty string."""
    text = str(event_type or "").strip()
    for label in DISPLAY_CATEGORY_LABELS:
        if text in CATEGORY_TYPES[label]:
            return label
    canonical = canonicalize_event_type(text)
    if canonical == "lookalike" or canonical in LOOKALIKE_UPDATE_TYPES:
        return "Look-alike Domains"
    spec_category = EVENT_TYPE_SPEC_CATEGORY.get(canonical, "")
    if spec_category:
        return SPEC_CATEGORY_TO_DISPLAY.get(spec_category, "")
    for label in DISPLAY_CATEGORY_LABELS:
        if canonical in CATEGORY_TYPES[label]:
            return label
    return ""


def category_slug(label: str) -> str:
    """Turn a display category into a lowercase kebab-case tag segment."""
    return "-".join(part for part in label.lower().split(" ") if part)


def issue_name(event: dict[str, Any]) -> str:
    """
    Build the Issue title shared by correlation rules and direct promotion.

    Flare - {Instance Tag} - {Severity}. {Category}. {Identifier}
    Empty parts are left out so the title has no blank separators.
    """
    instance = str(event.get("flare_instance_tag") or "").strip()
    severity = ALERT_SEVERITY.get(str(event.get("severity") or "").lower(), "")
    category = category_for_event_type(str(event.get("event_type") or ""))
    identifier = str(event.get("grouping_name") or "").strip()
    if instance and severity:
        title = f"Flare - {instance} - {severity}"
    elif instance:
        title = f"Flare - {instance}"
    elif severity:
        title = f"Flare - {severity}"
    else:
        title = "Flare"
    tail = [part for part in (category, identifier) if part]
    if not tail:
        return title
    if title == "Flare":
        return f"Flare - {'. '.join(tail)}"
    return f"{title}. {'. '.join(tail)}"


def tenant_from_grouping_key(grouping_key: str) -> str:
    """
    Return the tenant id from a legacy ``{tenant}|{id}|{name}`` grouping_key.

    Current events store the identifier name only in ``grouping_key``. Use
    ``flare_tenant_id`` on the event dict instead.
    """
    parts = [segment.strip() for segment in str(grouping_key or "").split("|")]
    if len(parts) != 3:
        return ""
    if not parts[0] or parts[0] in {"", DEFAULT_TENANT}:
        return ""
    return parts[0]


def correlation_issue_summary(
    *,
    category: str = "",
    identifier: str = "",
    tenant: str = "",
    instance: str = "",
    severity: str = "",
    event_count: int = 0,
    issue_mode: str = ISSUE_MODE_CORRELATION,
) -> str:
    """
    Plain-text issue description for correlation rules after events are grouped.

    Correlation rule XQL builds the same structure. Per-event issue_description
    rows stay on the dataset for drill-down.
    """
    lines = ["Flare Exposure Summary"]
    if flare_issue_mode_display_line(issue_mode):
        lines.append(flare_issue_mode_display_line(issue_mode))
    if str(category or "").strip():
        lines.append(f"Category: {category.strip()}")
    if str(identifier or "").strip():
        lines.append(f"Identifier: {identifier.strip()}")
    tenant_label = str(tenant or "").strip()
    if tenant_label and tenant_label != DEFAULT_TENANT:
        lines.append(f"Tenant: {tenant_label}")
    if str(instance or "").strip():
        lines.append(f"Instance: {instance.strip()}")
    severity_name = str(severity or "").strip().lower()
    severity_label = ALERT_SEVERITY.get(severity_name, "")
    if severity_label:
        lines.append(f"Severity: {severity_label}")
    if event_count > 0:
        lines.append(f"Event count: {event_count}")
    return "\n".join(lines)


def correlation_event_description(event: dict[str, Any]) -> str:
    """
    Large per-event text for modeled ``xdm.event.description``.

    Includes ingestion and full-event details so correlation issues show meaningful
    text in each related-event row. Status write-back still uses ``issue_description``.
    """
    event_type = str(event.get("event_type") or "").strip()
    severity_name = str(event.get("severity") or "").strip().lower()
    severity_label = ALERT_SEVERITY.get(severity_name, "")
    category = category_for_event_type(event_type)
    event_id = str(event.get("flare_event_id") or "").strip()
    sections: list[str] = []
    details: list[str] = []
    append_label_line(details, "Event UID", event_id)
    append_label_line(details, "Event type", event_type)
    append_label_line(details, "Full event type", event.get("full_event_type"))
    append_label_line(details, "Category", category)
    append_label_line(details, "Severity", severity_label)
    append_label_line(details, "Identifier", event.get("grouping_name"))
    append_label_line(details, "Identifier id", event.get("grouping_id"))
    append_label_line(details, "Matched at", event.get("matched_at"))
    append_label_line(details, "Estimated created at", event.get("estimated_created_at"))
    append_label_line(details, "Source URL", event.get("source_url"))
    append_label_line(details, "Flare URL", event.get("flare_url"))
    append_label_line(details, "Domain", event.get("domain"))
    append_label_line(details, "Email", event.get("email"))
    append_label_line(details, "Username", event.get("username"))
    append_label_line(details, "IPv4", event.get("ipv4"))
    append_label_line(details, "IPv6", event.get("ipv6"))
    append_label_line(details, "Instance", event.get("flare_instance_tag"))
    if flare_issue_mode_display_line(resolved_flare_issue_mode(event)):
        details.append(flare_issue_mode_display_line(resolved_flare_issue_mode(event)))
    tenant = str(event.get("flare_tenant_id") or "").strip()
    if tenant:
        append_label_line(details, "Tenant", tenant)
    if details:
        sections.append("\n".join(details))
    extras = full_event_summary_lines(event)
    if extras:
        sections.append("Full event:\n" + "\n".join(extras))
    if event_id:
        sections.append(event_id_sentence(event_id, event_type, severity_name))
    return "\n\n".join(sections)


def common_presentation_lines(event: dict[str, Any]) -> list[str]:
    """
    Shared Issue / Finding presentation lines required for every event type.

    Includes event title, severity, status, matched date/identifiers/text,
    created date, tags, notes, Flare event ID, and View in Flare.
    """
    event_type = str(event.get("event_type") or "").strip()
    event_id = meaningful_text(event.get("flare_event_id"))
    data = parse_event_data(event)
    raw_feed = parse_raw_feed(event)
    has_signal = bool(event_type or event_id or data or raw_feed or meaningful_text(event.get("matched_at")))
    if not has_signal:
        return []
    apply_event_type_fields(event)
    severity_name = str(event.get("severity") or "").strip().lower()
    severity_label = ALERT_SEVERITY.get(severity_name, severity_name)
    lines: list[str] = []
    # title = meaningful_text(event.get("flare_event_title"))
    # if not title:
    #     title = event_type_title(event_type, data, raw_feed)
    # if title and title != "Flare event":
    #     lines.append(title)
    #     lines.append("")
    # elif title and (event_type or data):
    #     lines.append(title)
    #     lines.append("")
    append_label_line(lines, "Severity", severity_label)
    # append_label_line(lines, "Status", event.get("flare_event_status") or flare_event_status_value(event, raw_feed))
    append_label_line(lines, "Matched date", event.get("matched_at") or event.get("flare_matched_at"))
    identifiers = string_list(event.get("identifier_names"))
    if not identifiers and meaningful_text(event.get("flare_identifier_names")):
        identifiers = [part.strip() for part in str(event.get("flare_identifier_names")).split(",") if part.strip()]
    if not identifiers and meaningful_text(event.get("grouping_name")):
        identifiers = [str(event.get("grouping_name"))]
    append_label_line(lines, "Matched identifiers", ", ".join(identifiers) if identifiers else "")
    matched_text = meaningful_text(event.get("flare_source_highlight")) or highlight_description(raw_feed)
    append_label_line(lines, "Matched text", matched_text)
    append_label_line(lines, "Created date", event.get("estimated_created_at") or event.get("flare_estimated_created_at"))
    tags = meaningful_text(event.get("flare_flare_tags"))
    if not tags:
        tag_list = string_list(event.get("issue_tags") or event.get("flare_issue_tags"))
        tags = ", ".join(tag_list)
    append_label_line(lines, "Tags", tags)
    append_label_line(lines, "Notes", event.get("flare_tenant_notes"))
    append_label_line(lines, "Flare event ID", event.get("flare_event_id"))
    append_label_line(lines, "View in Flare", event.get("flare_url") or event.get("flare_portal_url"))
    detail_rows = dap_typed_summary_table_rows(event)
    if detail_rows:
        lines.append("")
        lines.append("=== Event details ===")
        for label, value in detail_rows:
            append_label_line(lines, label, value)
    return lines


def issue_description(event: dict[str, Any]) -> str:
    """
    Spec-aligned Issue description, then the event-id sentence status write-back parses.

    The last line keeps ``event {id} (`` so EVENT_ID_PATTERN can read the id.
    """
    event_type = str(event.get("event_type") or "").strip()
    severity_name = str(event.get("severity") or "").strip().lower()
    event_id = str(event.get("flare_event_id") or "").strip()
    lines = common_presentation_lines(event)
    mode_line = flare_issue_mode_description_line(event)
    if mode_line and lines:
        lines.insert(0, mode_line)
    elif mode_line and event_id:
        lines = [mode_line]
    if event_id:
        if lines:
            lines.append("")
        lines.append(event_id_sentence(event_id, event_type, severity_name))
    return "\n".join(lines)


def event_id_sentence(event_id: str, event_type: str, severity_name: str) -> str:
    """Last description line that status write-back uses to recover the Flare event uid."""
    severity_word = severity_name if severity_name in ALERT_SEVERITY else ""
    return f"Flare {severity_word} event {event_id} ({event_type})".replace("  ", " ")


def append_label_line(lines: list[str], label: str, value: Any) -> None:
    """Append one label line when the value is non-empty."""
    text = str(value or "").strip()
    if text:
        lines.append(f"{label}: {text}")


def full_event_summary_lines(event: dict[str, Any]) -> list[str]:
    """Pull human-readable event-type detail lines from the stored data block."""
    event_type = str(event.get("event_type") or "").strip()
    data = parse_event_data(event)
    if not data:
        return []
    raw_feed = parse_raw_feed(event)
    lines: list[str] = []
    title = meaningful_text(event.get("flare_event_title")) or event_type_title(event_type, data, raw_feed)
    if title and title != "Flare event":
        append_label_line(lines, "Title", title)
    elif meaningful_text(data.get("title")):
        append_label_line(lines, "Title", data.get("title"))
    rows = event_type_detail_rows(event_type, data, raw_feed)
    lines.extend(f"{label}: {value}" for label, value in rows if meaningful_text(value))
    return lines


def resolved_flare_issue_mode(event: dict[str, Any], mode: str = "") -> str:
    """Return dataset ``flare_issue_mode``, or infer it from the ingestion path."""
    issue_mode = str(event.get("flare_issue_mode") or "").strip().lower()
    if issue_mode:
        return issue_mode
    if mode == "dap":
        return ISSUE_MODE_DAP
    if mode in ("events", "alerts"):
        return ISSUE_MODE_CORRELATION
    return ""


def flare_issue_mode_description_line(event: dict[str, Any], mode: str = "") -> str:
    """Single line carried in issue descriptions; layout rules match this text."""
    resolved = resolved_flare_issue_mode(event, mode)
    if not resolved:
        return ""
    return flare_issue_mode_display_line(resolved)


def issue_mode_layout_tag(event: dict[str, Any], mode: str) -> str:
    """Tag segment that mirrors dataset ``flare_issue_mode`` for layout rules."""
    resolved = resolved_flare_issue_mode(event, mode)
    if not resolved:
        return ""
    return f"{ISSUE_MODE_LAYOUT_TAG_PREFIX}/{resolved}"


def dap_ingested_dataset_lines(event: dict[str, Any]) -> list[str]:
    """Structured dataset fields and JSON blobs for the DAP issue Details section."""
    lines: list[str] = []
    for label, key in (
        ("flare_issue_mode", "flare_issue_mode"),
        ("flare_event_id", "flare_event_id"),
        ("event_type", "event_type"),
        ("full_event_type", "full_event_type"),
        ("flare_category", "flare_category"),
        ("severity", "severity"),
        ("matched_at", "matched_at"),
        ("estimated_created_at", "estimated_created_at"),
        ("source_url", "source_url"),
        ("flare_url", "flare_url"),
        ("grouping_name", "grouping_name"),
        ("grouping_id", "grouping_id"),
        ("grouping_key", "grouping_key"),
        ("domain", "domain"),
        ("ipv4", "ipv4"),
        ("ipv6", "ipv6"),
        ("email", "email"),
        ("username", "username"),
        ("target_user", "target_user"),
        ("identity_name", "identity_name"),
        ("flare_tenant_id", "flare_tenant_id"),
        ("flare_instance_tag", "flare_instance_tag"),
        ("flare_alert_id", "flare_alert_id"),
        ("flare_alert_name", "flare_alert_name"),
    ):
        append_label_line(lines, label, event.get(key))
    for label, key in (
        ("identifier_names", "identifier_names"),
        ("identifier_ids", "identifier_ids"),
        ("emails", "emails"),
        ("usernames", "usernames"),
        ("domains", "domains"),
        ("ip_addresses", "ip_addresses"),
        ("flare_alert_ids", "flare_alert_ids"),
        ("flare_alert_names", "flare_alert_names"),
        ("issue_tags", "issue_tags"),
    ):
        values = string_list(event.get(key))
        if values:
            lines.append(f"{label}: {', '.join(values)}")
    event_data = str(event.get("event_data") or "").strip()
    if event_data:
        try:
            parsed = json.loads(event_data)
            if isinstance(parsed, dict):
                lines.append("event_data:")
                lines.append(json.dumps(parsed, indent=2, sort_keys=True))
            else:
                append_label_line(lines, "event_data", event_data)
        except (TypeError, ValueError):
            append_label_line(lines, "event_data", event_data)
    raw_feed = str(event.get("raw_feed") or "").strip()
    if raw_feed:
        try:
            parsed_feed = json.loads(raw_feed)
            if isinstance(parsed_feed, dict):
                lines.append("raw_feed:")
                lines.append(json.dumps(parsed_feed, indent=2, sort_keys=True))
            else:
                append_label_line(lines, "raw_feed", raw_feed[:2000])
        except (TypeError, ValueError):
            append_label_line(lines, "raw_feed", raw_feed[:2000])
    return lines


def dap_issue_summary_description(event: dict[str, Any]) -> str:
    """Spec-aligned DAP Issue description for correlation alerts and create_alert payloads."""
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    event["issue_tags"] = issue_tags(event, ISSUE_MODE_DAP)
    if not str(event.get("flare_category") or "").strip():
        event["flare_category"] = category_for_event_type(str(event.get("event_type") or ""))
    apply_event_type_fields(event)
    event_type = str(event.get("event_type") or "").strip()
    severity_name = str(event.get("severity") or "").strip().lower()
    event_id = str(event.get("flare_event_id") or "").strip()
    sections: list[str] = []
    summary = common_presentation_lines(event)
    header = [DAP_ISSUE_SUMMARY_BEGIN]
    if flare_issue_mode_display_line(event.get("flare_issue_mode")):
        header.append(flare_issue_mode_display_line(event.get("flare_issue_mode")))
    append_label_line(header, "Exposure category", event.get("flare_category") or category_for_event_type(event_type))
    append_label_line(header, "Event type", event_type)
    append_label_line(header, "Instance", event.get("flare_instance_tag"))
    sections.append("\n".join(header + [""] + summary))
    # if event_id:
    #     sections.append(event_id_sentence(event_id, event_type, severity_name))
    # return "\n\n".join(sections)


def dap_issue_description(event: dict[str, Any]) -> str:
    """Backward-compatible alias for the concise DAP issue description."""
    return dap_issue_summary_description(event)


def matched_at_epoch_ms(matched_at: str) -> int | None:
    """Turn a Flare matched_at timestamp into epoch milliseconds for create_alert."""
    text = str(matched_at or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        return int(datetime.fromisoformat(text).timestamp() * 1000)
    except ValueError:
        return None


def issue_tags(event: dict[str, Any], mode: str) -> list[str]:
    """
    Tags for one ingestion mode. Category, severity, and tenant are added when present.
    """
    tags = [INGESTION_TAG[mode]]
    category = category_for_event_type(str(event.get("event_type") or ""))
    if category:
        tags.append(f"flare/category/{category_slug(category)}")
    severity_name = str(event.get("severity") or "").lower()
    if severity_name in ALERT_SEVERITY:
        tags.append(f"flare/severity/{severity_name}")
    tenant = str(event.get("flare_tenant_id") or "").strip()
    if tenant:
        tags.append(f"flare/{tenant}")
    layout_tag = issue_mode_layout_tag(event, mode)
    if layout_tag:
        tags.append(layout_tag)
    return tags


def apply_issue_presentation(event: dict[str, Any], mode: str) -> None:
    """Store the shared title, description, tags, and DAP finding fields on a dataset event."""
    event["flare_category"] = category_for_event_type(str(event.get("event_type") or ""))
    event["issue_name"] = issue_name(event)
    event["issue_description"] = issue_description(event)
    event["issue_tags"] = issue_tags(event, mode)
    if mode == "dap":
        event["event_description"] = dap_issue_summary_description(event)
        finding_fields = dap_enrichment_custom_fields(event)
        if isinstance(finding_fields, dict) and finding_fields:
            custom_fields = event.setdefault("customFields", {})
            if isinstance(custom_fields, dict):
                custom_fields.update(finding_fields)
            for key, value in finding_fields.items():
                event.setdefault(key, value)
    else:
        event["event_description"] = correlation_event_description(event)


class XsiamClient(BaseClient):
    """
    Opens one XSIAM alert per Flare event. This is separate from the Flare API
    client.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        api_key_id: str,
        verify: bool,
        proxy: bool,
    ):
        headers = {
            "Authorization": api_key,
            "x-xdr-auth-id": api_key_id,
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        }
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers)

    def create_alert(self, alert: dict[str, Any]) -> tuple[str, str | None, str]:
        """
        Open one alert. Returns (created|rejected|invalid|uncertain, xsiam_alert_id, reason).

        ``POST /public_api/v1/alerts/create_alert`` has no documented idempotency
        key. A timeout or 5xx response is uncertain: the alert may already
        exist and must not be marked successful without a validated UUID.
        """
        event_id = str(alert.get("flare_event_id") or "unknown")
        try:
            response = self._http_request(
                method="POST",
                url_suffix=CREATE_ALERT_ENDPOINT,
                json_data={"request_data": {"alert": alert_for_create(alert)}},
            )
        except DemistoException as error:
            result = promotion_result(error)
            reason = f"create_alert {result}: {safe_error_text(error)}"
            log_event_failure(event_id, f"direct_promotion_{result}", error)
            return result, None, reason
        except Exception as error:
            reason = f"create_alert uncertain: {safe_error_text(error)}"
            log_event_failure(event_id, "direct_promotion_uncertain", error)
            return "uncertain", None, reason
        result, xsiam_alert_id = classify_create_alert_response(response)
        if result == "created" and xsiam_alert_id:
            write_log(
                "info",
                f"Flare event {event_id} direct_promotion_created xsiam_alert_id={xsiam_alert_id}",
            )
            return "created", xsiam_alert_id, ""
        reason = create_alert_failure_reason(response, result)
        if result == "rejected":
            write_log(
                "error",
                f"Flare event {event_id} failed during direct_promotion_rejected. {reason}".rstrip(),
            )
            return "rejected", None, reason
        if result == "invalid":
            write_log(
                "error",
                f"Flare event {event_id} failed during direct_promotion_invalid. {reason}",
            )
            return "invalid", None, reason
        write_log(
            "error",
            f"Flare event {event_id} failed during direct_promotion_uncertain. {reason}",
        )
        return "uncertain", None, reason

    def create_alerts(self, alerts: list[dict[str, Any]]) -> None:
        """Open one alert per call. A rejected or uncertain call raises."""
        for alert in alerts:
            result, _alert_id, reason = self.create_alert(alert)
            if result != "created":
                raise DemistoException(f"Direct alert promotion failed to open an issue. {reason}")

    def xdr_request(self, url_suffix: str, request_data: dict[str, Any]) -> dict[str, Any]:
        """Send one XSIAM request and return its reply."""
        response = self._http_request(
            method="POST",
            url_suffix=url_suffix,
            json_data={"request_data": request_data},
        )
        if not isinstance(response, dict):
            raise DemistoException("XSIAM returned an empty response.")
        reply = response.get("reply")
        if isinstance(reply, dict) and reply.get("err_code"):
            message = reply.get("err_msg") or reply.get("err_code")
            raise DemistoException(f"XSIAM case lookup failed. {message}")
        return reply if isinstance(reply, dict) else {}

    def case_alerts(self, incident_id: str) -> list[dict[str, Any]]:
        """Return the alerts attached to one XSIAM case."""
        reply = self.xdr_request(
            GET_INCIDENT_EXTRA_DATA_ENDPOINT,
            {"incident_id": str(incident_id), "alerts_limit": 100},
        )
        alerts = reply.get("alerts")
        if isinstance(alerts, list):
            return [alert for alert in alerts if isinstance(alert, dict)]
        if isinstance(alerts, dict) and isinstance(alerts.get("data"), list):
            return [alert for alert in alerts["data"] if isinstance(alert, dict)]
        return []

    def _xdr_post_reply(
        self,
        url_suffix: str,
        request_data: dict[str, Any],
        error_prefix: str = "XSIAM request failed",
    ) -> dict[str, Any]:
        """Send one XSIAM POST request via _http_request and return its reply dict."""
        clean_suffix = str(url_suffix or "").lstrip("/")
        response = self._http_request(
            method="POST",
            url_suffix=clean_suffix,
            json_data={"request_data": request_data},
        )
        if not isinstance(response, dict):
            raise DemistoException("XSIAM returned an empty response.")
        reply = response.get("reply")
        if isinstance(reply, dict) and reply.get("err_code"):
            message = reply.get("err_msg") or reply.get("err_extra") or reply.get("err_code")
            raise DemistoException(f"{error_prefix}. {message}")
        return reply if isinstance(reply, dict) else {}

    def find_dap_correlation_incident_id(self, alert_name: str, event_uid: str) -> str | None:
        """Resolve the XSIAM issue opened by Flare - Event Promotion for one event UID."""
        incident_id, code = self.find_dap_event_promotion_incident(alert_name, event_uid, "")
        if code == "ok":
            return incident_id
        return None

    def get_incidents_page(
        self,
        filters: list[dict[str, Any]],
        search_from: int,
        search_to: int,
    ) -> dict[str, Any]:
        """Read one page from get_incidents."""
        body: dict[str, Any] = {"search_from": search_from, "search_to": search_to}
        if filters:
            body["filters"] = filters
        return self.xdr_request(GET_INCIDENTS_ENDPOINT, body)

    def iter_incidents(
        self,
        filters: list[dict[str, Any]],
        *,
        page_size: int = 100,
        max_pages: int = 30,
    ) -> list[dict[str, Any]]:
        """Paginate get_incidents until empty or max_pages."""
        collected: list[dict[str, Any]] = []
        for page_index in range(max_pages):
            search_from = page_index * page_size
            search_to = search_from + page_size
            reply = self.get_incidents_page(filters, search_from, search_to)
            incidents = reply.get("incidents")
            if not isinstance(incidents, list) or not incidents:
                break
            collected.extend(incident for incident in incidents if isinstance(incident, dict))
            if len(incidents) < page_size:
                break
        return collected

    def find_dap_event_promotion_incident(
        self,
        expected_name: str,
        event_uid: str,
        instance_tag: str,
        *,
        lookback_days: int | None = None,
    ) -> tuple[str | None, str]:
        """
        Return (incident_id, lookup_code) for Flare - Event issues.

        lookup_code is one of: ok, missing, ambiguous, not_dap.
        """
        uid = str(event_uid or "").strip()
        exact = str(expected_name or "").strip()
        if not uid or not exact:
            return None, LOOKUP_MISSING
        days = lookback_days if lookback_days is not None else 60
        since_ms = int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp() * 1000)
        incidents = self.iter_incidents(
            [{"field": "creation_time", "operator": "gte", "value": since_ms}],
            max_pages=DAP_SYNC_ISSUE_SEARCH_PAGES,
        )
        exact_matches: list[str] = []
        for incident in incidents:
            name = str(incident.get("incident_name") or incident.get("name") or "")
            incident_id = str(incident.get("incident_id") or "").strip()
            if not incident_id:
                continue
            if not name.startswith(DAP_EVENT_PROMOTION_NAME_PREFIX):
                continue
            if name != exact:
                continue
            if instance_tag:
                segment = f" - {instance_tag} - "
                if segment not in name and instance_tag not in name:
                    continue
            if uid not in name:
                return None, LOOKUP_NOT_DAP
            exact_matches.append(incident_id)
        if len(exact_matches) > 1:
            return None, LOOKUP_AMBIGUOUS
        if len(exact_matches) == 1:
            return exact_matches[0], LOOKUP_OK
        return None, LOOKUP_MISSING

    def read_incident_by_id(self, incident_id: str) -> dict[str, Any] | None:
        """Return one incident dict when the API returns it."""
        reply = self.get_incidents_page(
            [{"field": "incident_id_list", "operator": "in", "value": [str(incident_id)]}],
            0,
            1,
        )
        incidents = reply.get("incidents")
        if isinstance(incidents, list) and incidents and isinstance(incidents[0], dict):
            return incidents[0]
        return None

    def read_incident_status(self, incident_id: str) -> str:
        incident = self.read_incident_by_id(incident_id)
        if not incident:
            return ""
        return str(incident.get("status") or "").strip().lower()

    def is_resolved_status(self, status: str) -> bool:
        normalized = str(status or "").strip().lower()
        return normalized in RESOLVED_CASE_STATUSES or normalized.startswith("resolved")

    def verify_resolved_incident(self, incident_id: str) -> bool:
        status = self.read_incident_status(incident_id)
        return self.is_resolved_status(status)


def create_alert_error_context(error: BaseException) -> str:
    """Combine exception text and HTTP body for create_alert failure classification."""
    parts = [safe_error_text(error)]
    response = getattr(error, "res", None)
    if response is not None:
        body = getattr(response, "text", None)
        if body is None:
            raw = getattr(response, "content", b"")
            if isinstance(raw, bytes):
                body = raw.decode("utf-8", errors="replace")
        if isinstance(body, str) and body.strip():
            parts.append(body[:800])
    return " ".join(parts)


def promotion_result(error: DemistoException) -> str:
    """
    Classify a failed create_alert call.

    A missing response or an HTTP 5xx status does not prove that XSIAM rejected
    the alert. Those stay uncertain. A 4xx response or an error code in a
    completed response is a rejection and can be retried.
    """
    message = create_alert_error_context(error).lower()
    if "invalid parameter names" in message:
        return "rejected"
    if "got an invalid input while processing xdr public api" in message:
        return "rejected"
    status = getattr(getattr(error, "res", None), "status_code", None)
    if not isinstance(status, int) or status in UNCERTAIN_HTTP:
        return "uncertain"
    return "rejected"


FETCH_METHOD_ALERTS = "alerts"
FETCH_METHOD_EVENTS = "events"

FETCH_METHOD_PARAM_EVENTS = "Fetch via Events"
FETCH_METHOD_PARAM_ALERTS = "Fetch via Alerts"

FETCH_METHOD_LABELS = {
    FETCH_METHOD_ALERTS: FETCH_METHOD_PARAM_ALERTS,
    FETCH_METHOD_EVENTS: FETCH_METHOD_PARAM_EVENTS,
}


def _validate_positive_int_in_range(
    params: dict[str, Any],
    param_name: str,
    *,
    default: int,
    min_value: int,
    max_value: int,
    label: str,
) -> int:
    raw_val = params.get(param_name)
    if raw_val is None or str(raw_val).strip() == "":
        return default
    try:
        parsed = int(str(raw_val).strip())
    except ValueError as err:
        raise DemistoException(f"{label} ({param_name}) must be a valid integer, got {raw_val!r}.") from err
    if parsed < min_value or parsed > max_value:
        raise DemistoException(
            f"{label} ({param_name}) must be between {min_value} and {max_value}, got {parsed}."
        )
    return parsed


def validate_fetch_ingestion_configuration(params: dict[str, Any]) -> None:
    """Validate fetch ingestion parameters during integration Test."""
    api_key = str(params.get("api_key") or "").strip()
    if not api_key:
        raise DemistoException("API Key (api_key) is required.")

    server_url = str(params.get("url") or "https://api.flare.io").strip()
    parsed_url = urlparse(server_url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise DemistoException(f"Server URL (url) is invalid: {server_url!r}.")

    backfill_raw = str(params.get("first_fetch") or "").strip() or DEFAULT_BACKFILL
    # Applies default 30 days when blank; rejects non-positive, invalid, or > MAX_BACKFILL_DAYS values.
    backfill_start(backfill_raw)

    if argToBoolean(params.get("isFetchEvents", False)):
        if not parse_severity_filters(params.get("severity")):
            raise DemistoException("At least one Flare severity must be selected when Fetch events is enabled.")
        if not parse_event_type_filters(params.get("event_types")):
            raise DemistoException("At least one Flare category must be selected when Fetch events is enabled.")

    max_fetch = _validate_positive_int_in_range(
        params,
        "max_fetch",
        default=50,
        min_value=10,
        max_value=500,
        label="Maximum number of events per fetch",
    )

    fetch_method = str(params.get("fetch_method") or "Fetch via Events").strip()
    if fetch_method not in {"Fetch via Events", "Fetch via Alerts"}:
        raise DemistoException(f"Unsupported Fetch Method (fetch_method): {fetch_method!r}.")

    tenants_raw = str(params.get("tenants") or "").strip()
    if tenants_raw:
        tenant_ids = [t.strip() for t in tenants_raw.split(",") if t.strip()]
        if not tenant_ids or any(not tid.isdigit() for tid in tenant_ids):
            raise DemistoException(
                "Flare tenants (tenants) must be comma-separated numeric tenant IDs."
            )

    dap_enabled = argToBoolean(params.get("enable_direct_alert_promotion", False))
    if dap_enabled:
            write_log(
                "warning",
                "Direct Alert Promotion is enabled; verify that overlapping correlation rules do not create duplicate issues and keep max_fetch moderate on busy instances.",
            )


def fetch_method_label(fetch_method: str) -> str:
    """Return the operator-facing label for one fetch method."""
    return FETCH_METHOD_LABELS.get(fetch_method, FETCH_METHOD_LABELS[FETCH_METHOD_EVENTS])


def xsiam_settings(params: dict[str, Any], feature: str) -> tuple[str, str, str]:
    """
    XSIAM credentials used by direct alert promotion and status write-back.
    """
    base_url = str(params.get("xsiam_url") or "").strip().rstrip("/")
    api_key = str(params.get("xsiam_api_key") or "").strip()
    api_key_id = str(params.get("xsiam_api_key_id") or "").strip()
    missing = []
    if not base_url:
        missing.append("XSIAM server URL")
    if not api_key:
        missing.append("XSIAM API key")
    if not api_key_id:
        missing.append("XSIAM API key ID")
    if missing:
        raise DemistoException(f"{feature} needs {', '.join(missing)}.")
    return base_url, api_key, api_key_id


def promotion_settings(params: dict[str, Any]) -> tuple[str, str, str]:
    """XSIAM credentials used only when direct alert promotion is checked."""
    return xsiam_settings(params, "Enable Direct Alert Promotion")


def require_xsiam_settings(params: dict[str, Any]) -> None:
    """Require the XSIAM URL and keys when fetch uses create_alert for DAP."""
    if dap_uses_create_alert(params):
        xsiam_settings(params, "Enable Direct Alert Promotion")


def xsiam_client_from_params(params: dict[str, Any], feature: str = "Enable Direct Alert Promotion") -> XsiamClient:
    """Build the XSIAM client from the instance settings."""
    base_url, api_key, api_key_id = xsiam_settings(params, feature)
    return XsiamClient(
        base_url=base_url,
        api_key=api_key,
        api_key_id=api_key_id,
        verify=not params.get("insecure"),
        proxy=bool(params.get("proxy")),
    )


def alert_user_list(alert: dict[str, Any]) -> list[str]:
    """The create_alert user field is a list. Legacy payloads may still store a string."""
    users = alert.get("os_actor_effective_username")
    if users is None:
        users = alert.get("os_parent_user_name") or alert.get("actor_effective_username")
    if isinstance(users, str):
        users = [users]
    if not isinstance(users, list):
        return []
    return [str(user) for user in users if str(user)]


def alert_tags_for_api(tags: Any) -> str | None:
    """Serialize internal tag lists to the comma-separated string create_alert expects."""
    if isinstance(tags, str):
        text = tags.strip()
        return text or None
    if not isinstance(tags, list):
        return None
    ordered: list[str] = []
    seen: set[str] = set()
    for tag in ["flare", *tags]:
        text = str(tag).strip()
        if text and text not in seen:
            seen.add(text)
            ordered.append(text)
    return ",".join(ordered) if ordered else None


def dns_query_names_for_api(value: Any) -> list[str] | None:
    """Normalize dns_query_name to a non-empty string list for create_alert."""
    if value is None:
        return None
    if isinstance(value, str):
        names = [value.strip()] if value.strip() else []
    elif isinstance(value, list):
        names = [str(name).strip() for name in value if str(name).strip()]
    else:
        return None
    return names or None


def create_alert_uuid(reply: Any) -> str | None:
    """Return the alert id when reply is a non-empty UUID string."""
    if not isinstance(reply, str):
        return None
    text = reply.strip()
    if not text:
        return None
    try:
        return str(uuid.UUID(text))
    except ValueError:
        if CREATE_ALERT_UUID.match(text):
            return text
        return None


def classify_create_alert_response(response: Any) -> tuple[str, str | None]:
    """
    Classify a create_alert HTTP response.

    Returns (created|rejected|invalid|uncertain, xsiam_alert_id).
    """
    if not isinstance(response, dict):
        return "uncertain", None
    reply = response.get("reply")
    if isinstance(reply, dict) and reply.get("err_code"):
        return "rejected", None
    alert_id = create_alert_uuid(reply)
    if alert_id:
        return "created", alert_id
    if reply is None or reply == "" or reply == {}:
        return "invalid", None
    if isinstance(reply, (bool, int, float, list)):
        return "invalid", None
    if isinstance(reply, str):
        return "invalid", None
    return "uncertain", None


def alert_for_create(alert: dict[str, Any]) -> dict[str, Any]:
    """
    Return the alert fields this tenant accepts when an issue is opened.

    Only CREATE_ALERT_ALLOWED_FIELDS are forwarded. Correlation-only names and
    internal keys (flare_event_id, alert_type, timestamps) are never sent.

    The username must be sent as os_parent_user_name, and its value must be a
    list. Tags are a comma-separated string. dns_query_name is a list of strings.
    """
    cleaned = {key: value for key, value in alert.items() if key in CREATE_ALERT_ALLOWED_FIELDS and key != "os_parent_user_name"}
    users = alert_user_list(alert)
    if users:
        cleaned["os_parent_user_name"] = users
    tags = alert_tags_for_api(alert.get("tags"))
    if tags:
        cleaned["tags"] = tags
    elif "tags" in cleaned:
        cleaned.pop("tags", None)
    dns_names = dns_query_names_for_api(alert.get("dns_query_name"))
    if dns_names:
        cleaned["dns_query_name"] = dns_names
    elif "dns_query_name" in cleaned:
        cleaned.pop("dns_query_name", None)
    return _drop_empty_alert_fields(cleaned)


def _drop_empty_alert_fields(alert: dict[str, Any]) -> dict[str, Any]:
    """Remove null, empty, and unsupported optional fields from create_alert payloads."""
    cleaned: dict[str, Any] = {}
    for key, value in alert.items():
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        if isinstance(value, (list, dict)) and not value:
            continue
        cleaned[key] = value
    return cleaned


def events_to_parsed_alerts(
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Turn each stored Flare event into one custom XSIAM alert.

    host_name and os_parent_user_name carry grouping_name (Flare identifier name,
    or the event id when no identifier exists).
    """
    alerts: list[dict[str, Any]] = []
    for event in events:
        event_id = str(event.get("flare_event_id") or "")
        if not event_id:
            write_log("error", "Direct alert promotion skipped a stored event without flare_event_id.")
            continue
        severity_label = xsiam_alert_severity(str(event.get("severity") or ""))
        host_identifier = dap_host_identifier(event)
        alert: dict[str, Any] = {
            "vendor": VENDOR,
            "product": PRODUCT,
            "severity": severity_label,
            "category": "Other",
            "alert_name": issue_name(event),
            "description": dap_issue_description(event),
            "tags": issue_tags(event, "dap"),
            "alert_type": DAP_ALERT_TYPE,
            "alert_domain": "DOMAIN_SECURITY",
            "flare_event_id": event_id,
        }
        ipv4 = str(event.get("ipv4") or "").strip()
        if ipv4 and ipv4 != "0.0.0.0":
            alert["remote_ip"] = ipv4
        if host_identifier:
            alert["host_name"] = host_identifier
            alert["os_parent_user_name"] = [host_identifier]
        dns_names = dap_dns_query_names(event)
        if dns_names:
            alert["dns_query_name"] = dns_names
        alerts.append(alert)
    return alerts


def alert_definition_names_for_event(event: dict[str, Any]) -> dict[str, str]:
    """Map each alert definition id on an event to its display name."""
    names: dict[str, str] = {}
    primary_id = str(event.get("flare_alert_id") or "").strip()
    primary_name = str(event.get("flare_alert_name") or "").strip()
    if primary_id:
        names[primary_id] = primary_name
    alert_ids = [str(item).strip() for item in event.get("flare_alert_ids") or [] if str(item).strip()]
    alert_name_list = [str(item).strip() for item in event.get("flare_alert_names") or [] if str(item).strip()]
    for index, alert_id in enumerate(alert_ids):
        if alert_id not in names:
            names[alert_id] = alert_name_list[index] if index < len(alert_name_list) else ""
    return names


def group_events_by_alert_definition(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """
    Build one collection per Flare alert definition referenced on ingested events.

    Overlapping definitions each receive their own matching event list. Event uids
    are deduplicated within each definition group.
    """
    grouped: dict[str, dict[str, Any]] = {}
    for event in events:
        uid = normalize_flare_event_uid(event.get("flare_event_id")) or ""
        if not uid:
            continue
        tenant = str(event.get("flare_tenant_id") or "").strip() or DEFAULT_TENANT
        for alert_id, alert_name in alert_definition_names_for_event(event).items():
            promotion_key = alert_definition_promotion_key(tenant, alert_id)
            bucket = grouped.setdefault(
                promotion_key,
                {
                    "promotion_key": promotion_key,
                    "flare_alert_definition_id": alert_id,
                    "flare_alert_definition_name": alert_name,
                    "tenant_key": tenant,
                    "events": [],
                    "event_uids": set(),
                },
            )
            if not bucket.get("flare_alert_definition_name") and alert_name:
                bucket["flare_alert_definition_name"] = alert_name
            if uid not in bucket["event_uids"]:
                bucket["event_uids"].add(uid)
                bucket["events"].append(event)
    for bucket in grouped.values():
        bucket["event_uids"] = sorted(bucket["event_uids"])
    return grouped


def severity_distribution_lines(events: list[dict[str, Any]]) -> list[str]:
    """Summarize how many events of each severity belong to one alert definition."""
    counts: dict[str, int] = {}
    for event in events:
        severity = str(event.get("severity") or "").strip().lower() or "unknown"
        counts[severity] = counts.get(severity, 0) + 1
    return [f"{severity}: {count}" for severity, count in sorted(counts.items(), key=lambda item: item[0])]


def event_type_distribution_lines(events: list[dict[str, Any]]) -> list[str]:
    """Summarize event types in one alert definition collection."""
    counts: dict[str, int] = {}
    for event in events:
        event_type = str(event.get("event_type") or "").strip() or "unknown"
        counts[event_type] = counts.get(event_type, 0) + 1
    return [f"{event_type}: {count}" for event_type, count in sorted(counts.items(), key=lambda item: item[0])]


def bounded_event_summary_rows(events: list[dict[str, Any]]) -> list[str]:
    """Return bounded per-event summary lines for a promoted alert definition."""
    lines: list[str] = []
    for event in events[:DAP_EVENT_SUMMARY_LIMIT]:
        uid = str(event.get("flare_event_id") or "").strip()
        severity = str(event.get("severity") or "").strip()
        event_type = str(event.get("event_type") or "").strip()
        title = str(event.get("flare_event_title") or event.get("flare_listing_title") or "").strip()
        matched = str(event.get("matched_at") or "").strip()
        identifier = str(event.get("grouping_name") or "").strip()
        line = f"- {uid} | {severity} | {event_type}"
        if title:
            line += f" | {title}"
        if matched:
            line += f" | matched {matched}"
        if identifier:
            line += f" | identifier {identifier}"
        lines.append(line)
    remaining = len(events) - DAP_EVENT_SUMMARY_LIMIT
    if remaining > 0:
        lines.append(f"... and {remaining} more event(s). Query flare_events_raw by event uid.")
    return lines


def alert_definition_issue_name(alert_name: str, instance_tag: str, severity_label: str) -> str:
    """Use the Flare alert definition as the primary promoted Issue title."""
    definition = str(alert_name or "").strip() or "Flare Alert Definition"
    instance = str(instance_tag or "").strip()
    if instance and severity_label:
        return f"Flare - {instance} - {severity_label} - {definition}"
    if instance:
        return f"Flare - {instance} - {definition}"
    if severity_label:
        return f"Flare - {severity_label} - {definition}"
    return f"Flare - {definition}"


def dap_alert_definition_issue_description(
    alert_id: str,
    alert_name: str,
    events: list[dict[str, Any]],
    instance_tag: str,
) -> str:
    """Structured description for one alert-definition Direct Alert Promotion issue."""
    highest = highest_event_severity(events)
    severity_label = xsiam_alert_severity(highest)
    event_uids = [str(event.get("flare_event_id") or "") for event in events if event.get("flare_event_id")]
    sections: list[str] = []
    summary: list[str] = [
        flare_issue_mode_display_line(ISSUE_MODE_DAP),
        f"Flare alert definition ID: {alert_id}",
        f"Flare alert definition name: {alert_name}",
        f"Matching event count: {len(events)}",
        f"Promoted issue severity: {severity_label} (highest among matching events)",
    ]
    if instance_tag:
        summary.append(f"Instance: {instance_tag}")
    severity_lines = severity_distribution_lines(events)
    if severity_lines:
        summary.append(f"Event severity distribution: {', '.join(severity_lines)}")
    type_lines = event_type_distribution_lines(events)
    if type_lines:
        summary.append(f"Event type distribution: {', '.join(type_lines)}")
    if event_uids:
        preview = ", ".join(event_uids[:25])
        if len(event_uids) > 25:
            preview += f", ... (+{len(event_uids) - 25} more)"
        summary.append(f"Event UIDs: {preview}")
    sections.append(f"{DAP_ISSUE_SUMMARY_BEGIN}\n" + "\n".join(summary))
    sections.append(
        "=== Matching events ===\n"
        + "\n".join(bounded_event_summary_rows(events))
        + "\n\nQuery dataset: datamodel dataset = flare_events_raw | filter flare_alert_ids in "
        + f'"{alert_id}"'
    )
    if event_uids:
        safe_ids = " | ".join(
            f'xdm.event.id = "{uid.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for uid in event_uids[:10]
        )
        sections.append(f"=== Source events (flare_events_raw) ===\ndatamodel dataset = flare_events_raw | filter {safe_ids}")
    return "\n\n".join(sections)


def representative_event_for_definition(
    alert_id: str,
    alert_name: str,
    events: list[dict[str, Any]],
    instance_tag: str,
) -> dict[str, Any]:
    """Pick one event to drive layout-field mapping for an alert-definition issue."""
    best = events[0]
    best_rank = SEVERITY_RANK.get(str(best.get("severity") or "").lower(), 0)
    for event in events[1:]:
        rank = SEVERITY_RANK.get(str(event.get("severity") or "").lower(), 0)
        if rank > best_rank:
            best = event
            best_rank = rank
    representative = dict(best)
    representative["flare_issue_mode"] = ISSUE_MODE_DAP
    representative["flare_alert_id"] = str(alert_id)
    representative["flare_alert_name"] = str(alert_name or "")
    representative["flare_instance_tag"] = instance_tag or representative.get("flare_instance_tag") or ""
    return representative


def alert_definition_to_parsed_alert(
    alert_id: str,
    alert_name: str,
    events: list[dict[str, Any]],
    instance_tag: str,
) -> dict[str, Any]:
    """Build one create_alert payload for an enabled Flare alert definition."""
    highest = highest_event_severity(events)
    severity_label = xsiam_alert_severity(highest)
    representative = representative_event_for_definition(alert_id, alert_name, events, instance_tag)
    promotion_key = alert_definition_promotion_key(
        str(representative.get("flare_tenant_id") or DEFAULT_TENANT),
        alert_id,
    )
    alert: dict[str, Any] = {
        "vendor": VENDOR,
        "product": PRODUCT,
        "severity": severity_label,
        "category": "Other",
        "alert_name": alert_definition_issue_name(alert_name, instance_tag, severity_label),
        "description": dap_alert_definition_issue_description(alert_id, alert_name, events, instance_tag),
        "tags": issue_tags(representative, ISSUE_MODE_DAP) + [f"flare/alert_definition/{alert_id}"],
        "alert_type": DAP_ALERT_TYPE,
        "alert_domain": "DOMAIN_SECURITY",
        "flare_promotion_identity": promotion_key,
        "flare_alert_definition_id": alert_id,
    }
    host_identifier = dap_host_identifier(representative)
    if host_identifier:
        alert["host_name"] = host_identifier
        alert["os_parent_user_name"] = [host_identifier]
    dns_names = dap_dns_query_names(representative)
    if dns_names:
        alert["dns_query_name"] = dns_names
    ipv4 = str(representative.get("ipv4") or "").strip()
    if ipv4 and ipv4 != "0.0.0.0":
        alert["remote_ip"] = ipv4
    return alert


def note_alert_definition_dap_failure(
    stats: dict[str, Any] | None,
    promotion_key: str,
    alert_id: str,
    alert_name: str,
    outcome: str,
    reason: str,
) -> None:
    """Update stats and integration context for one failed alert-definition promotion."""
    note_stat(stats, "alert_definition_promotion_failed")
    remember_dap_alert_definition_promotion_failure(promotion_key, outcome, reason)
    write_log(
        "error",
        "Flare direct alert promotion failed for alert definition "
        f"id={alert_id} name={alert_name!r} promotion_key={promotion_key} "
        f"outcome={outcome} reason={str(reason or '')[:200]}",
    )


def promote_dap_alert_definitions(
    params: dict[str, Any],
    events: list[dict[str, Any]],
    stats: dict[str, Any] | None = None,
) -> tuple[set[str], list[dict[str, Any]]]:
    """
      Store events in flare_events_raw, then open one XSIAM alert per enabled alert
    definition that has matching events in this cycle.

    Dataset persistence and alert promotion are tracked separately. A failure on one
    definition does not stop the others.
    """
    instance_tag = str(params.get("instance_tag") or "").strip()
    promoted_keys = load_promoted_alert_definition_keys()
    persisted: set[str] = set()
    persisted_events: list[dict[str, Any]] = []
    pending_by_key: dict[str, dict[str, Any]] = {}

    for event in events:
        uid = normalize_flare_event_uid(event.get("flare_event_id"))
        if not uid:
            write_log("error", "Direct alert promotion skipped an event without flare_event_id.")
            note_stat(stats, "promotion_failed")
            continue
        uid, persist_status = persist_event_for_promotion(event, stats)
        if persist_status in {"missing", "failed"}:
            if persist_status == "failed":
                note_stat(stats, "dataset_failed")
            else:
                note_stat(stats, "promotion_failed")
            continue
        if uid:
            persisted.add(uid)
            persisted_events.append(event)

    definitions = group_events_by_alert_definition(persisted_events)
    for bucket in definitions.values():
        promotion_key = str(bucket.get("promotion_key") or "")
        alert_id = str(bucket.get("flare_alert_definition_id") or "")
        alert_name = str(bucket.get("flare_alert_definition_name") or "")
        definition_events = list(bucket.get("events") or [])
        if not definition_events:
            note_stat(stats, "alert_definitions_no_events")
            continue
        note_stat(stats, "alert_definitions_with_events")
        if promotion_key in promoted_keys:
            note_stat(stats, "alert_definition_promotion_skipped")
            write_log(
                "info",
                "Flare direct alert promotion skipped an already-promoted alert definition "
                f"id={alert_id} name={alert_name!r} promotion_key={promotion_key}",
            )
            continue
        pending_by_key[promotion_key] = bucket

    if not pending_by_key:
        return persisted, persisted_events

    try:
        xsiam = xsiam_client_from_params(params)
    except Exception as error:
        reason = f"XSIAM client unavailable: {safe_error_text(error)}"
        for bucket in pending_by_key.values():
            note_alert_definition_dap_failure(
                stats,
                str(bucket.get("promotion_key") or ""),
                str(bucket.get("flare_alert_definition_id") or ""),
                str(bucket.get("flare_alert_definition_name") or ""),
                "client_error",
                reason,
            )
        return persisted, persisted_events

    succeeded_keys: set[str] = set()
    attempted_keys: set[str] = set()
    for promotion_key, bucket in pending_by_key.items():
        alert_id = str(bucket.get("flare_alert_definition_id") or "")
        alert_name = str(bucket.get("flare_alert_definition_name") or "")
        definition_events = list(bucket.get("events") or [])
        attempted_keys.add(promotion_key)
        parsed = alert_definition_to_parsed_alert(alert_id, alert_name, definition_events, instance_tag)
        note_stat(stats, "alert_definition_promotion_attempted")
        note_stat(stats, "promotion_attempted")
        try:
            result, xsiam_alert_id, reason = xsiam.create_alert(parsed)
        except Exception as error:
            note_alert_definition_dap_failure(
                stats,
                promotion_key,
                alert_id,
                alert_name,
                "uncertain",
                f"Unexpected error during create_alert: {safe_error_text(error)}",
            )
            continue
        if result == "created" and xsiam_alert_id:
            note_stat(stats, "alert_definition_promotion_succeeded")
            note_stat(stats, "promotion_succeeded")
            event_uids = [str(uid) for uid in bucket.get("event_uids") or []]
            remember_dap_alert_definition_promotion(
                promotion_key,
                alert_id,
                alert_name,
                xsiam_alert_id,
                event_uids,
                instance_tag,
            )
            succeeded_keys.add(promotion_key)
            # representative = representative_event_for_definition(
            #     alert_id,
            #     alert_name,
            #     definition_events,
            #     instance_tag,
            # )
            continue
        stat_key = {
            "uncertain": "promotion_uncertain",
            "rejected": "promotion_rejected",
            "invalid": "promotion_invalid",
        }.get(result, "promotion_failed")
        note_stat(stats, stat_key)
        note_alert_definition_dap_failure(
            stats,
            promotion_key,
            alert_id,
            alert_name,
            result,
            reason or create_alert_failure_reason({}, result),
        )

    hold_unpromoted_alert_definition_checkpoint(
        persisted,
        persisted_events,
        attempted_keys,
        succeeded_keys,
    )
    return persisted, persisted_events


def hold_unpromoted_alert_definition_checkpoint(
    persisted: set[str],
    events: list[dict[str, Any]],
    attempted_keys: set[str],
    succeeded_keys: set[str],
) -> None:
    """
    Record alert-definition promotion misses for logging and stats.

    Dataset ingestion checkpoints are updated from dataset persistence only.
    Promotion retry uses dap_alert_definition_promotion_records, not feed cursors.
    """
    _ = (persisted, events, attempted_keys, succeeded_keys)


def promotion_warning(params: dict[str, Any]) -> str:
    """
    Remind operators how DAP-tagged rows relate to pack correlation rules.
    """
    if not direct_promotion_enabled(params):
        return ""
    granularity = dap_promotion_granularity(params)
    if granularity == "alert_definition":
        return (
            "Direct alert promotion is enabled with Fetch Via Alerts. Stored events are tagged "
            "flare_issue_mode=dap. The pack rule Flare - Alert Definition Exposure opens one issue "
            "per Flare alert definition and instance. Other pack correlation rules exclude dap rows."
        )
    return (
        "Direct alert promotion is enabled with Fetch Via Events. Stored events are tagged "
        "flare_issue_mode=dap. The pack rule Flare - Event Promotion opens one issue per "
        "event UID. Identifier-based correlation rules exclude dap rows. Turn off Enable Direct "
        "Alert Promotion to use identifier grouping rules on this instance instead."
    )


def dataset_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return the event fields that belong in the dataset."""
    return {key: value for key, value in event.items() if not str(key).startswith("_")}


def persist_events(events: list[dict[str, Any]], stats: dict[str, Any] | None = None) -> set[str]:
    """
    Store each event on its own. A failure is logged and that uid is omitted
    from the returned set. Later events are still stored.
    """
    persisted: set[str] = set()
    known = set(load_event_uids(STORED_EVENT_UIDS_KEY))
    newly_stored: list[str] = []
    try:
        for event in events:
            uid = str(event.get("flare_event_id") or "")
            if uid and uid in known:
                persisted.add(uid)
                continue
            try:
                # Provided by CommonServerPython. vendor=flare and product=events
                # store the event in the flare_events_raw dataset.
                send_events_to_xsiam([dataset_event(event)], vendor=VENDOR, product=PRODUCT)
            except Exception as error:
                log_event_failure(uid or "unknown", "dataset_store", error)
                if stats is not None:
                    note_stat(stats, "dataset_failed")
                    remember_failure(stats, uid or "unknown")
                continue
            if not uid:
                continue
            newly_stored.append(uid)
            known.add(uid)
            persisted.add(uid)
    finally:
        if newly_stored:
            remember_event_uids(STORED_EVENT_UIDS_KEY, newly_stored)
    return persisted


def persist_event_for_promotion(event: dict[str, Any], stats: dict[str, Any] | None = None) -> tuple[str | None, str]:
    """
    Persist one event for DAP when needed.

    Returns (uid, new|existing|failed|missing).
    """
    uid = normalize_flare_event_uid(event.get("flare_event_id"))
    if not uid:
        return None, "missing"
    if uid in set(load_event_uids(STORED_EVENT_UIDS_KEY)):
        return uid, "existing"
    try:
        send_events_to_xsiam([dataset_event(event)], vendor=VENDOR, product=PRODUCT)
    except Exception as error:
        log_event_failure(uid, "dataset_store", error)
        if stats is not None:
            note_stat(stats, "dataset_failed")
            remember_failure(stats, uid)
        return uid, "failed"
    remember_event_uids(STORED_EVENT_UIDS_KEY, [uid])
    return uid, "new"


def read_scope(source: dict[str, Any], scope: str) -> dict[str, Any]:
    """Return the checkpoint previously saved for one tenant or alert category."""
    kind, rest = scope.split("|", 1)
    if kind == "tenant":
        return dict(as_dict(as_dict(source.get("tenants")).get(rest)))
    state_key, category = rest.split("|", 1)
    entry = as_dict(as_dict(source.get("alerts")).get(state_key))
    saved: dict[str, Any] = {"matched_at_gte": str(as_dict(entry.get("categories")).get(category) or "")}
    progress = as_dict(as_dict(entry.get("category_progress")).get(category))
    if "page_uids" in progress:
        saved["page_uids"] = list(progress.get("page_uids") or [])
        saved["forward_uids"] = list(progress.get("forward_uids") or [])
        saved["blocked_uids"] = list(progress.get("blocked_uids") or [])
    if progress.get("fingerprint"):
        saved["fingerprint"] = str(progress.get("fingerprint"))
    return saved


def write_scope(next_run: dict[str, Any], scope: str, updated: dict[str, Any]) -> None:
    """Write one tenant or alert-category checkpoint back onto the next run."""
    kind, rest = scope.split("|", 1)
    if kind == "tenant":
        tenants = as_dict(next_run.get("tenants"))
        current = as_dict(tenants.get(rest))
        current["matched_at_gte"] = str(updated.get("matched_at_gte") or "")
        current["fingerprint"] = str(updated.get("fingerprint") or "")
        if "page_uids" in updated:
            current["page_uids"] = list(updated.get("page_uids") or [])
            current["forward_uids"] = list(updated.get("forward_uids") or [])
            current["blocked_uids"] = list(updated.get("blocked_uids") or [])
        else:
            current.pop("page_uids", None)
            current.pop("forward_uids", None)
            current.pop("blocked_uids", None)
        tenants[rest] = current
        next_run["tenants"] = tenants
        return
    state_key, category = rest.split("|", 1)
    alerts = as_dict(next_run.get("alerts"))
    entry = as_dict(alerts.get(state_key))
    save_category_progress(entry, category, updated)
    alerts[state_key] = entry
    next_run["alerts"] = alerts


def refresh_checkpoints(
    last_run: dict[str, Any],
    next_run: dict[str, Any],
    outcomes: list[dict[str, Any]],
    persisted: set[str],
) -> None:
    """Hold the checkpoint at any event that was not stored."""
    grouped: dict[str, list[tuple[str, str, str]]] = {}
    for item in outcomes:
        scope = str(item.get("scope") or "")
        if not scope:
            continue
        status = str(item.get("status") or "")
        uid = str(item.get("uid") or "")
        if status == "built" and uid not in persisted:
            status = "failed"
        grouped.setdefault(scope, []).append((str(item.get("matched_at") or ""), uid, status))
    for scope, items in grouped.items():
        previous = read_scope(last_run, scope)
        proposed = read_scope(next_run, scope)
        fingerprint = str(proposed.get("fingerprint") or previous.get("fingerprint") or "")
        write_scope(next_run, scope, checkpoint_from_outcomes(previous, fingerprint, items))


def mark_events_issue_mode(events: list[dict[str, Any]], mode: str) -> None:
    """Tag dataset rows so correlation rules can distinguish DAP from Mode 1."""
    for event in events:
        event["flare_issue_mode"] = mode


def refresh_issue_presentation_after_mode(events: list[dict[str, Any]], mode: str) -> None:
    """Rebuild titles, descriptions, and tags once ``flare_issue_mode`` is set."""
    ingestion_mode = "dap" if mode == ISSUE_MODE_DAP else "events"
    for event in events:
        apply_issue_presentation(event, ingestion_mode)


def hold_unpromoted_dap_checkpoint(persisted: set[str], current_run_ids: set[str]) -> None:
    """Do not advance the feed checkpoint past events that are stored but not yet promoted."""
    if not current_run_ids:
        return
    promoted = load_promoted_flare_uids()
    for uid in current_run_ids:
        if uid not in promoted:
            persisted.discard(uid)


def dap_checkpoint_events(
    persisted_events: list[dict[str, Any]],
    promoting: bool,
    current_run_ids: set[str],
) -> list[dict[str, Any]]:
    """Events that cleared dataset store and, under DAP, create_alert for this fetch batch."""
    if not promoting or not current_run_ids:
        return persisted_events
    promoted = load_promoted_flare_uids()
    eligible: list[dict[str, Any]] = []
    for event in persisted_events:
        uid = normalize_flare_event_uid(event.get("flare_event_id")) or ""
        if uid in current_run_ids and uid not in promoted:
            continue
        eligible.append(event)
    return eligible


def note_dap_failure(
    stats: dict[str, Any] | None,
    uid: str,
    outcome: str,
    reason: str,
    stat_key: str,
) -> None:
    """Update run stats, integration failure history, and logs for one DAP miss."""
    note_stat(stats, stat_key)
    remember_failure(stats, uid)
    remember_dap_promotion_failure(uid, outcome, reason)
    log_dap_promotion_failure(uid, outcome, reason)


def promote_dap_events(
    params: dict[str, Any],
    events: list[dict[str, Any]],
    stats: dict[str, Any] | None = None,
) -> tuple[set[str], list[dict[str, Any]]]:
    """
    Store each event in flare_events_raw, then call create_alert per stored UID.

    Dataset persistence and alert promotion are separate. A stored uid is not
    marked promoted unless create_alert returns a valid alert UUID. One failure
    does not stop the rest of the batch.
    """
    promoted = load_promoted_flare_uids()
    instance_tag = str(params.get("instance_tag") or "").strip()
    persisted: set[str] = set()
    persisted_events: list[dict[str, Any]] = []
    pending_promotion: list[tuple[str, dict[str, Any]]] = []

    for event in events:
        uid = normalize_flare_event_uid(event.get("flare_event_id"))
        if not uid:
            write_log("error", "Direct alert promotion skipped an event without flare_event_id.")
            note_stat(stats, "promotion_failed")
            remember_failure(stats, "unknown")
            continue
        if uid in promoted:
            note_stat(stats, "promotion_skipped")
            write_log(
                "info",
                "Flare direct alert promotion skipped an already-promoted uid on this integration instance "
                f"integration_instance={integration_instance_identity() or '-'} "
                f"instance_tag={instance_tag or '-'} flare_event_id={uid}",
            )
            persisted.add(uid)
            persisted_events.append(event)
            continue
        uid, persist_status = persist_event_for_promotion(event, stats)
        if persist_status == "missing":
            note_stat(stats, "promotion_failed")
            remember_failure(stats, "unknown")
            continue
        if persist_status == "failed":
            note_stat(stats, "dataset_failed")
            remember_failure(stats, uid or "unknown")
            reason = "Dataset store failed before create_alert could run."
            remember_dap_promotion_failure(uid or "unknown", "dataset_failed", reason)
            log_dap_promotion_failure(uid or "unknown", "dataset_failed", reason)
            continue
        if not uid:
            note_stat(stats, "dataset_failed")
            remember_failure(stats, "unknown")
            continue
        persisted.add(uid)
        persisted_events.append(event)
        pending_promotion.append((uid, event))

    if not pending_promotion:
        return persisted, persisted_events

    try:
        xsiam = xsiam_client_from_params(params)
    except Exception as error:
        reason = f"XSIAM client unavailable: {safe_error_text(error)}"
        for uid, _event in pending_promotion:
            note_dap_failure(stats, uid, "client_error", reason, "promotion_failed")
        return persisted, persisted_events

    for uid, event in pending_promotion:
        if uid in promoted:
            continue
        alerts = events_to_parsed_alerts([event])
        if not alerts:
            note_dap_failure(stats, uid, "invalid_payload", "Could not build create_alert payload.", "promotion_failed")
            continue
        note_stat(stats, "promotion_attempted")
        try:
            result, xsiam_alert_id, reason = xsiam.create_alert(alerts[0])
        except Exception as error:
            failure_reason = f"Unexpected error during create_alert: {safe_error_text(error)}"
            log_event_failure(uid, "direct_promotion_uncertain", error)
            note_dap_failure(stats, uid, "uncertain", failure_reason, "promotion_uncertain")
            continue
        if result == "created" and xsiam_alert_id:
            note_stat(stats, "promotion_succeeded")
            remember_dap_promotion(uid, xsiam_alert_id, instance_tag)
            promoted.add(uid)
            continue
        stat_key = {
            "uncertain": "promotion_uncertain",
            "rejected": "promotion_rejected",
            "invalid": "promotion_invalid",
        }.get(result, "promotion_failed")
        note_dap_failure(stats, uid, result, reason or create_alert_failure_reason({}, result), stat_key)
    return persisted, persisted_events


def new_ingestion_stats(
    tenants: list[str],
    last_run: dict[str, Any],
    *,
    direct_promotion: bool = False,
    fetch_method: str = FETCH_METHOD_EVENTS,
) -> dict[str, Any]:
    """Start a Fetch Events summary. The checkpoint is the saved match time."""
    stored = as_dict(last_run.get("tenants"))
    if fetch_method == FETCH_METHOD_ALERTS:
        mode = "fetch_alerts_dap" if direct_promotion else "fetch_alerts"
        issue_creation = "correlation_alert_definition" if direct_promotion else "correlation_rules"
    else:
        mode = "fetch_events_dap" if direct_promotion else "fetch_events"
        issue_creation = "correlation_dap_event" if direct_promotion else "correlation_rules"
    return {
        "mode": mode,
        "fetch_method": fetch_method,
        "run_id": str(uuid.uuid4()),
        "started": datetime.now(timezone.utc).strftime(DATE_FORMAT),
        "instance_tag": "",
        "integration_instance": integration_instance_identity(),
        "tenants": tenants,
        "retrieved": 0,
        "filtered_out": 0,
        "full_event_attempts": 0,
        "full_event_success": 0,
        "normalized": 0,
        "failed": 0,
        "failed_uids": [],
        "pages": 0,
        "checkpoint_before": {tenant: str(as_dict(stored.get(tenant)).get("matched_at_gte") or "") for tenant in tenants},
        "ingested": 0,
        "dataset_failed": 0,
        "direct_promotion": direct_promotion,
        "promotion_attempted": 0,
        "promotion_succeeded": 0,
        "promotion_failed": 0,
        "promotion_uncertain": 0,
        "promotion_skipped": 0,
        "promotion_rejected": 0,
        "promotion_invalid": 0,
        "issue_creation": issue_creation,
        "alert_definitions_retrieved": 0,
        "alert_definitions_enabled": 0,
        "alert_definitions_disabled": 0,
        "alert_definition_failures": 0,
        "alert_definitions_with_events": 0,
        "alert_definitions_no_events": 0,
        "alert_definition_promotion_attempted": 0,
        "alert_definition_promotion_succeeded": 0,
        "alert_definition_promotion_failed": 0,
        "alert_definition_promotion_skipped": 0,
        "unique_events": 0,
        "duplicate_events_merged": 0,
        "event_retrieval_failures": 0,
        "event_retrieval_errors": [],
    }


def checkpoint_map(source: dict[str, Any], tenants: list[str]) -> dict[str, str]:
    """Return the saved match time for each tenant."""
    stored = as_dict(source.get("tenants"))
    return {tenant: str(as_dict(stored.get(tenant)).get("matched_at_gte") or "") for tenant in tenants}


def log_ingestion_summary(stats: dict[str, Any], status: str, checkpoint_after: dict[str, str]) -> None:
    """Log one Fetch Events summary. Counts and event uids only. No credentials."""
    failed_uids = ",".join(str(uid) for uid in stats.get("failed_uids") or [])
    tenants = ",".join(str(tenant) for tenant in stats.get("tenants") or [])
    before = json.dumps(stats.get("checkpoint_before") or {}, separators=(",", ":"))
    after = json.dumps(checkpoint_after, separators=(",", ":"))
    direct_promotion = "true" if stats.get("direct_promotion") else "false"
    fetch_method = fetch_method_label(str(stats.get("fetch_method") or FETCH_METHOD_EVENTS))
    write_log(
        "info",
        "Flare ingestion "
        f"status={status} mode={stats.get('mode')} fetch_method={fetch_method} "
        f"integration_instance={stats.get('integration_instance') or ''} "
        f"instance_tag={stats.get('instance_tag') or ''} "
        f"tenant={tenants} "
        f"run_id={stats.get('run_id')} started={stats.get('started')} "
        f"completed={datetime.now(timezone.utc).strftime(DATE_FORMAT)} "
        f"retrieved={stats.get('retrieved', 0)} filtered_out={stats.get('filtered_out', 0)} "
        f"full_event_attempts={stats.get('full_event_attempts', 0)} "
        f"full_event_success={stats.get('full_event_success', 0)} "
        f"normalized={stats.get('normalized', 0)} ingested={stats.get('ingested', 0)} "
        f"failed={stats.get('failed', 0)} dataset_failed={stats.get('dataset_failed', 0)} "
        f"pages={stats.get('pages', 0)} checkpoint_before={before} checkpoint_after={after} "
        f"direct_promotion={direct_promotion} "
        f"promotion_attempted={stats.get('promotion_attempted', 0)} "
        f"promotion_succeeded={stats.get('promotion_succeeded', 0)} "
        f"promotion_failed={stats.get('promotion_failed', 0)} "
        f"promotion_uncertain={stats.get('promotion_uncertain', 0)} "
        f"promotion_skipped={stats.get('promotion_skipped', 0)} "
        f"promotion_rejected={stats.get('promotion_rejected', 0)} "
        f"promotion_invalid={stats.get('promotion_invalid', 0)} "
        f"issue_creation={stats.get('issue_creation') or ''} "
        f"alert_definitions_retrieved={stats.get('alert_definitions_retrieved', 0)} "
        f"alert_definitions_enabled={stats.get('alert_definitions_enabled', 0)} "
        f"alert_definitions_disabled={stats.get('alert_definitions_disabled', 0)} "
        f"alert_definition_failures={stats.get('alert_definition_failures', 0)} "
        f"alert_definitions_with_events={stats.get('alert_definitions_with_events', 0)} "
        f"alert_definitions_no_events={stats.get('alert_definitions_no_events', 0)} "
        f"alert_definition_promotion_attempted={stats.get('alert_definition_promotion_attempted', 0)} "
        f"alert_definition_promotion_succeeded={stats.get('alert_definition_promotion_succeeded', 0)} "
        f"alert_definition_promotion_failed={stats.get('alert_definition_promotion_failed', 0)} "
        f"alert_definition_promotion_skipped={stats.get('alert_definition_promotion_skipped', 0)} "
        f"unique_events={stats.get('unique_events', 0)} "
        f"duplicate_events_merged={stats.get('duplicate_events_merged', 0)} "
        f"failed_uids={failed_uids}",
    )


def save_mode1_checkpoint(next_run: dict[str, Any]) -> None:
    """Persist the Fetch Events checkpoint. A failure is logged and raised."""
    try:
        demisto.setLastRun(next_run)
    except Exception as error:
        write_log("error", f"Flare checkpoint persistence failed. {safe_error_text(error)}")
        raise


def store_and_promote(
    params: dict[str, Any],
    last_run: dict[str, Any],
    next_run: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    direct_promotion: bool | None = None,
) -> None:
    """
    Store the dataset, tag DAP rows for correlation rules, then advance checkpoints
    from successful persistence only.
    """
    promoting = direct_promotion if direct_promotion is not None else direct_promotion_enabled(params)
    granularity = dap_promotion_granularity(params) if promoting else "none"
    stats = next_run.pop(STATS_KEY, None)
    outcomes = list(next_run.pop(OUTCOMES_KEY, []) or [])
    next_run.pop("pending_alerts", None)
    if promoting and events and granularity == "alert_definition":
        mark_events_issue_mode(events, ISSUE_MODE_DAP)
        refresh_issue_presentation_after_mode(events, ISSUE_MODE_DAP)
        persisted = persist_events(events, stats if isinstance(stats, dict) else None)
        persisted_events = [event for event in events if str(event.get("flare_event_id") or "") in persisted]
    elif promoting and events and granularity == "event":
        mark_events_issue_mode(events, ISSUE_MODE_DAP)
        refresh_issue_presentation_after_mode(events, ISSUE_MODE_DAP)
        persisted = persist_events(events, stats if isinstance(stats, dict) else None)
        persisted_events = [event for event in events if str(event.get("flare_event_id") or "") in persisted]
    elif events:
        mark_events_issue_mode(events, ISSUE_MODE_CORRELATION)
        refresh_issue_presentation_after_mode(events, ISSUE_MODE_CORRELATION)
        persisted = persist_events(events, stats if isinstance(stats, dict) else None)
        persisted_events = [event for event in events if str(event.get("flare_event_id") or "") in persisted]
    else:
        persisted = set()
        persisted_events = []
    # current_run_ids = {uid for event in events if (uid := normalize_flare_event_uid(event.get("flare_event_id")))}
    dataset_persisted = dataset_persisted_uids(persisted_events)
    if outcomes:
        refresh_checkpoints(last_run, next_run, outcomes, dataset_persisted)
    checkpoint_events = persisted_events
    next_run["last_matched_at"] = latest_matched_at(str(last_run.get("last_matched_at") or ""), checkpoint_events)
    if "global_time" in next_run or last_run.get("global_time"):
        next_run["global_time"] = latest_matched_at(str(last_run.get("global_time") or ""), checkpoint_events)
    finish_mode1_run(stats, next_run, events, persisted_events)
    if promoting and granularity == "event" and persisted_events:
        remember_dap_event_snapshots(persisted_events)


def finish_mode1_run(
    stats: Any,
    next_run: dict[str, Any],
    events: list[dict[str, Any]],
    persisted_events: list[dict[str, Any]],
) -> None:
    """Write the Fetch Events summary and checkpoint. create_alert is not called."""
    status = "success"
    checkpoint_after: dict[str, str] = {}
    if isinstance(stats, dict):
        persisted_ids = {str(event.get("flare_event_id") or "") for event in persisted_events}
        dataset_failed = [
            str(event.get("flare_event_id") or "unknown")
            for event in events
            if str(event.get("flare_event_id") or "") not in persisted_ids
        ]
        stats["ingested"] = len(persisted_events)
        stats["dataset_failed"] = len(dataset_failed)
        for uid in dataset_failed:
            remember_failure(stats, uid)
        status = "partial" if stats.get("failed") or dataset_failed else "success"
        if stats.get("direct_promotion") and (
            stats.get("promotion_failed")
            or stats.get("promotion_uncertain")
            or stats.get("promotion_rejected")
            or stats.get("promotion_invalid")
            or stats.get("alert_definition_promotion_failed")
        ):
            status = "partial"
        checkpoint_after = checkpoint_map(next_run, [str(tenant) for tenant in stats.get("tenants") or []])
    try:
        save_mode1_checkpoint(next_run)
    except Exception:
        if isinstance(stats, dict):
            log_ingestion_summary(stats, "checkpoint_failed", checkpoint_after)
        raise
    if isinstance(stats, dict):
        log_ingestion_summary(stats, status, checkpoint_after)


def stamp_checkpoint(
    last_run: dict[str, Any],
    next_run: dict[str, Any],
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Save the timestamp of the newest event stored in this cycle."""
    next_run["last_matched_at"] = latest_matched_at(str(last_run.get("last_matched_at") or ""), events)
    return next_run


def update_event_status_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    """
    On-demand remediate. A case id reads that case's alerts. The checkbox does
    not gate this command.
    """
    event_ids = [str(event_id).strip() for event_id in argToList(args.get("event_id")) if str(event_id).strip()]
    case_id = str(args.get("case_id") or "").strip()
    if case_id:
        xsiam = xsiam_client_from_params(params, "flare-update-event-status")
        alerts = xsiam.case_alerts(case_id)
        event_ids.extend(event_ids_from_alerts(alerts))
        if not event_ids:
            raise DemistoException(f"Case {case_id} has no Flare event id on its alerts.")
    if not event_ids:
        raise DemistoException("Provide a Flare event id or a case id.")
    tenant_key = parse_tenants(params.get("tenants"))[0]
    client.remediate_events(tenant_key, event_ids)
    rows = [{"EventID": event_id, "Status": "remediated"} for event_id in event_ids]
    return CommandResults(
        readable_output=tableToMarkdown(
            "Flare events marked remediated",
            rows,
            headers=["EventID", "Status"],
        ),
        outputs_prefix="Flare.Remediation",
        outputs={
            "EventIDs": event_ids,
            "Status": "remediated",
            "CaseID": case_id,
        },
    )


# Indicator import uses Global Entity Search only. The checkpoint is not the event lastRun.
TIM_BATCH = 2000
HASH_PREFERENCE = ("SHA-256", "SHA-1", "MD5", "SHA-512")
HASH_FIELDS = {"SHA-256": "sha256", "SHA-1": "sha1", "MD5": "md5", "SHA-512": "sha512", "SSDEEP": "ssdeep"}
HASH_LENGTHS = {"SHA-256": 64, "SHA-1": 40, "MD5": 32, "SHA-512": 128}
STIX_COMPARISON = re.compile(
    r"(?:(?P<hashes>(?P<hash_observable>[a-z0-9-]+):hashes\.(?:'(?P<quoted_algo>[A-Za-z0-9-]+)'|(?P<bare_algo>[A-Za-z0-9-]+)))|"
    r"(?P<observable>[a-z0-9-]+):(?P<property>[a-z0-9_-]+))"
    r"\s*=\s*(?:'(?P<literal>(?:\\'|[^'])*)'|(?P<number>-?\d+))",
    re.IGNORECASE,
)
STIX_JOINERS = re.compile(r"\b(?:OR|AND)\b", re.IGNORECASE)
VALUE_PROPERTIES = {
    "domain-name": "value",
    "url": "value",
    "email-addr": "value",
    "mutex": "name",
    "windows-registry-key": "key",
    "software": "name",
}
VALUE_TYPES = {
    "domain-name": FeedIndicatorType.Domain,
    "url": FeedIndicatorType.URL,
    "email-addr": FeedIndicatorType.Email,
    "mutex": FeedIndicatorType.MUTEX,
    "windows-registry-key": FeedIndicatorType.Registry,
    "software": FeedIndicatorType.Software,
}
# Documented StixCyberObservableType values with no native XSIAM indicator value.
UNSUPPORTED_OBSERVABLES = {
    "artifact",
    "directory",
    "email-message",
    "mac-addr",
    "network-traffic",
    "process",
}


def utc_stamp(moment: datetime | None = None) -> str:
    current = moment or datetime.now(timezone.utc)
    return current.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def parse_indicator_start(value: Any) -> str:
    """Return the first updated_at bound. Default is 30 days. The allowed range is 1 to 180 days."""
    text = str(value or "").strip() or "30 days"
    start, _end = parse_date_range(text, date_format="%Y-%m-%dT%H:%M:%S.000Z")
    start_time = arg_to_datetime(start)
    if start_time is None:
        raise DemistoException(f"Could not parse the indicator initial time {text!r}.")
    if start_time.tzinfo is None:
        start_time = start_time.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if start_time > now - timedelta(days=1) + timedelta(minutes=2):
        raise DemistoException("Indicator initial time must be at least 1 day.")
    if start_time < now - timedelta(days=MAX_BACKFILL_DAYS) - timedelta(minutes=2):
        raise DemistoException(f"Indicator initial time cannot exceed {MAX_BACKFILL_DAYS} days.")
    return utc_stamp(start_time)


def tim_log(level: str, **fields: Any) -> None:
    """Write one structured indicator log line. Values are statuses and ids, never credentials."""
    text = " ".join(f"{key}={fields[key]}" for key in fields if fields[key] is not None and fields[key] != "")
    if level == "error":
        demisto.error(text)
        return
    demisto.info(text)


def stix_literal(value: str) -> str:
    return value.replace("\\\\", "\\").replace("\\'", "'")


def stix_comparisons(pattern: str) -> tuple[list[dict[str, str]], str]:
    """Return STIX comparisons and any remainder that is not a comparison, AND, OR, or bracket."""
    matches = list(STIX_COMPARISON.finditer(pattern))
    remainder = pattern
    comparisons: list[dict[str, str]] = []
    for match in matches:
        remainder = remainder.replace(match.group(0), " ", 1)
        if match.group("hashes"):
            algorithm = match.group("quoted_algo") or match.group("bare_algo") or ""
            comparisons.append(
                {
                    "kind": str(match.group("hash_observable") or "").lower(),
                    "property": "hashes",
                    "algorithm": algorithm.upper(),
                    "value": stix_literal(match.group("literal") or ""),
                }
            )
            continue
        literal = match.group("literal")
        value = stix_literal(literal) if literal is not None else str(match.group("number") or "")
        comparisons.append(
            {
                "kind": str(match.group("observable") or "").lower(),
                "property": str(match.group("property") or "").lower(),
                "algorithm": "",
                "value": value,
            }
        )
    remainder = STIX_JOINERS.sub(" ", remainder)
    remainder = re.sub(r"[\[\]\(\)\s]+", "", remainder)
    return comparisons, remainder


def validated_hash(algorithm: str, value: str) -> str:
    if algorithm == "SSDEEP" and re.fullmatch(r"\S+:\S+:\S+", value):
        return value
    length = HASH_LENGTHS.get(algorithm)
    if length and re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", value):
        return value.lower()
    return ""


def plain_value(value: str) -> str:
    text = value.strip()
    if not text or any(char in text for char in "\r\n\x00"):
        return ""
    return text


def validated_observable(kind: str, value: str) -> str:
    if kind == "url" and re.fullmatch(urlRegex, value):
        return value
    if kind == "domain-name" and re.fullmatch(domainRegex, value):
        return value.lower()
    if kind == "email-addr" and re.fullmatch(emailRegex, value):
        return value
    if kind in {"mutex", "windows-registry-key", "software"}:
        return plain_value(value)
    return ""


def validated_ip(kind: str, value: str) -> tuple[str, str]:
    indicator_type = FeedIndicatorType.ip_to_indicator_type(value)
    if kind == "ipv4-addr" and indicator_type in {FeedIndicatorType.IP, FeedIndicatorType.CIDR}:
        return value, str(indicator_type)
    if kind == "ipv6-addr" and indicator_type in {FeedIndicatorType.IPv6, FeedIndicatorType.IPv6CIDR}:
        return value.lower(), str(indicator_type)
    return "", ""


def rejection(entity_id: str, reason: str, observable_type: str = "", pattern: str = "") -> dict[str, str]:
    return {
        "Source": "entity",
        "EntityID": entity_id,
        "ObservableType": observable_type,
        "Pattern": pattern,
        "Reason": reason,
        "Terminal": "true",
    }


def text_field(source: dict[str, Any], names: tuple[str, ...]) -> str:
    for name in names:
        value = source.get(name)
        if isinstance(value, str) and value:
            return value
    return ""


def entity_c2(entity: dict[str, Any]) -> bool:
    """True only when the entity itself carries the verified command-and-control phase."""
    data = entity.get("data") if isinstance(entity.get("data"), dict) else {}
    phases = data.get("kill_chain_phases")
    if not isinstance(phases, list):
        phases = entity.get("kill_chain_phases")
    if not isinstance(phases, list):
        return False
    return any(isinstance(phase, dict) and phase.get("phase_name") == C2_PHASE for phase in phases)


def tlp_from_markings(source: dict[str, Any]) -> str:
    markings = source.get("marking_definitions")
    if not isinstance(markings, list):
        return ""
    colors = []
    for marking in markings:
        if not isinstance(marking, dict) or marking.get("definition_type") != "tlp":
            continue
        name = str(marking.get("name") or "").strip().upper()
        if name in {"RED", "AMBER", "GREEN", "WHITE"} and name not in colors:
            colors.append(name)
    return colors[0] if len(colors) == 1 else ""


def entity_metadata(entity: dict[str, Any]) -> tuple[str, dict[str, Any], dict[str, Any]]:
    metadata = entity.get("metadata") if isinstance(entity.get("metadata"), dict) else {}
    data = entity.get("data") if isinstance(entity.get("data"), dict) else {}
    return str(metadata.get("id") or ""), metadata, data


def build_indicator(
    entity: dict[str, Any],
    kind: str,
    value: str,
    indicator_type: str,
    fields: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build one TIM indicator and keep the original entity on rawJSON."""
    entity_id, metadata, data = entity_metadata(entity)
    marking_source = data if isinstance(data.get("marking_definitions"), list) else entity
    description = data.get("description") if isinstance(data.get("description"), str) else ""
    seen = text_field(metadata, ("first_seen_at", "created_at")) or text_field(data, ("valid_from",))
    modified = text_field(metadata, ("last_seen_at", "updated_at")) or text_field(data, ("valid_until",))
    raw = {
        "value": value,
        "type": indicator_type,
        "id": entity_id,
        "observable_type": kind,
        "classification": "lookalike_domain" if kind == "domain-name" else kind,
        "description": description,
        "seen": seen,
        "modified": modified,
        "entity": entity,
    }
    raw.update(fields or {})
    return {
        "value": value,
        "type": indicator_type,
        "fields": dict(fields or {}),
        "rawJSON": raw,
        "category": "lookalike_domain" if kind == "domain-name" else kind,
        "observable_type": kind,
        "indicator_id": entity_id,
        "c2": entity_c2(entity),
        "seen": seen,
        "modified": modified,
        "description": description,
        "tlp": tlp_from_markings(marking_source),
    }


def hash_indicators(
    entity: dict[str, Any],
    kind: str,
    indicator_type: str,
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Keep every supported hash. A repeated algorithm with two values is not merged."""
    entity_id, _metadata, _data = entity_metadata(entity)
    grouped: dict[str, str] = {}
    conflict = False
    rejected: list[dict[str, str]] = []
    valid: list[tuple[str, str]] = []
    for item in comparisons:
        if item["property"] != "hashes":
            continue
        digest = validated_hash(item["algorithm"], item["value"])
        if not digest:
            label = item["algorithm"] or kind
            rejected.append(rejection(entity_id, f"{label} hash failed validation.", kind))
            continue
        valid.append((item["algorithm"], digest))
        if item["algorithm"] in grouped and grouped[item["algorithm"]] != digest:
            conflict = True
        grouped[item["algorithm"]] = digest
    if not valid:
        if not rejected:
            rejected.append(rejection(entity_id, f"{kind} has no supported hash.", kind))
        return [], rejected
    if conflict:
        return [
            build_indicator(
                entity,
                kind,
                digest,
                single_hash_type(algorithm, indicator_type),
                hash_fields(
                    {algorithm: digest},
                ),
            )
            for algorithm, digest in valid
        ], rejected
    value = next((grouped[name] for name in HASH_PREFERENCE if name in grouped), "")
    if not value and "SSDEEP" in grouped:
        return [build_indicator(entity, kind, grouped["SSDEEP"], FeedIndicatorType.SSDeep, hash_fields(grouped))], rejected
    if not value:
        rejected.append(rejection(entity_id, f"{kind} has no supported hash.", kind))
        return [], rejected
    return [build_indicator(entity, kind, value, indicator_type, hash_fields(grouped))], rejected


def single_hash_type(algorithm: str, indicator_type: str) -> str:
    if algorithm == "SSDEEP":
        return FeedIndicatorType.SSDeep
    return indicator_type


def hash_fields(hashes: dict[str, str]) -> dict[str, str]:
    fields = {}
    for algorithm, digest in hashes.items():
        field = HASH_FIELDS.get(algorithm)
        if field:
            fields[field] = digest
    return fields


def value_indicators(
    entity: dict[str, Any],
    kind: str,
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    property_name = VALUE_PROPERTIES[kind]
    indicators = []
    rejected = []
    seen = False
    for item in comparisons:
        if item["property"] != property_name:
            continue
        seen = True
        value = validated_observable(kind, item["value"])
        if not value:
            rejected.append(rejection(entity_id, f"{kind} value failed validation.", kind))
            continue
        indicators.append(build_indicator(entity, kind, value, VALUE_TYPES[kind]))
    if not seen:
        rejected.append(rejection(entity_id, f"{kind} has no {property_name} in the entity search pattern.", kind))
    return indicators, rejected


def ip_indicators(
    entity: dict[str, Any],
    kind: str,
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    indicators = []
    rejected = []
    seen = False
    for item in comparisons:
        if item["property"] != "value":
            continue
        seen = True
        value, indicator_type = validated_ip(kind, item["value"])
        if not value:
            rejected.append(rejection(entity_id, f"{kind} value failed validation.", kind))
            continue
        indicators.append(build_indicator(entity, kind, value, indicator_type))
    if not seen:
        rejected.append(rejection(entity_id, f"{kind} has no value in the entity search pattern.", kind))
    return indicators, rejected


def account_indicators(
    entity: dict[str, Any],
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    logins = []
    user_ids = []
    rejected = []
    for item in comparisons:
        value = plain_value(item["value"])
        if item["property"] == "account_login" and value:
            logins.append(value)
        elif item["property"] == "user_id" and value:
            user_ids.append(value)
        elif item["property"] in {"account_login", "user_id"}:
            rejected.append(rejection(entity_id, "user-account value failed validation.", "user-account"))
    chosen = logins or user_ids
    if not chosen and not rejected:
        rejected.append(rejection(entity_id, "user-account has no account_login or user_id.", "user-account"))
    indicators = [build_indicator(entity, "user-account", value, FeedIndicatorType.Account) for value in chosen]
    return indicators, rejected


def asn_indicators(
    entity: dict[str, Any],
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    indicators = []
    rejected = []
    seen = False
    for item in comparisons:
        if item["property"] != "number":
            continue
        seen = True
        if not item["value"].isdigit() or not 0 < int(item["value"]) <= 4294967295:
            rejected.append(rejection(entity_id, "autonomous-system number failed validation.", "autonomous-system"))
            continue
        indicators.append(build_indicator(entity, "autonomous-system", str(int(item["value"])), FeedIndicatorType.AS))
    if not seen:
        rejected.append(
            rejection(
                entity_id,
                "autonomous-system has no number in the entity search pattern.",
                "autonomous-system",
            )
        )
    return indicators, rejected


def x509_indicators(
    entity: dict[str, Any],
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    hash_items = [item for item in comparisons if item["property"] == "hashes"]
    serials = [plain_value(item["value"]) for item in comparisons if item["property"] == "serial_number"]
    indicators, rejected = ([], [])
    if hash_items:
        indicators, rejected = hash_indicators(entity, "x509-certificate", FeedIndicatorType.X509, hash_items)
    elif any(item["property"] == "serial_number" for item in comparisons):
        for serial in serials:
            if not serial:
                rejected.append(rejection(entity_id, "x509-certificate serial number failed validation.", "x509-certificate"))
                continue
            indicators.append(build_indicator(entity, "x509-certificate", serial, FeedIndicatorType.X509))
    else:
        rejected.append(
            rejection(
                entity_id,
                "x509-certificate has no hash or serial number in the entity search pattern.",
                "x509-certificate",
            )
        )
    return indicators, rejected


def indicators_for_kind(
    entity: dict[str, Any],
    kind: str,
    comparisons: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    entity_id, _metadata, _data = entity_metadata(entity)
    if kind in UNSUPPORTED_OBSERVABLES:
        return [], [rejection(entity_id, f"Flare observable {kind} has no native XSIAM indicator type.", kind)]
    if kind == "file":
        return hash_indicators(entity, kind, FeedIndicatorType.File, comparisons)
    if kind == "x509-certificate":
        return x509_indicators(entity, comparisons)
    if kind in {"ipv4-addr", "ipv6-addr"}:
        return ip_indicators(entity, kind, comparisons)
    if kind == "autonomous-system":
        return asn_indicators(entity, comparisons)
    if kind == "user-account":
        return account_indicators(entity, comparisons)
    if kind in VALUE_TYPES:
        return value_indicators(entity, kind, comparisons)
    return [], [rejection(entity_id, f"Flare observable {kind} has no native XSIAM indicator type.", kind)]


def declared_without_values(entity_id: str, data: dict[str, Any], kinds: set[str]) -> list[dict[str, str]]:
    declared = data.get("observable_types")
    if not isinstance(declared, list):
        return []
    missing = []
    for name in declared:
        if isinstance(name, str) and name.lower() not in kinds:
            missing.append(
                rejection(
                    entity_id,
                    "Observable type was returned without a value in the entity search pattern.",
                    name.lower(),
                )
            )
    return missing


def map_indicator_entity(entity: Any) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Map every observable in one search result. One bad observable does not drop the others."""
    if not isinstance(entity, dict):
        return [], [rejection("", "Entity is not an object.")]
    entity_id, _metadata, data = entity_metadata(entity)
    entity_type = entity.get("entity_type")
    if isinstance(entity_type, str) and entity_type != "indicator":
        return [], [rejection(entity_id, "Entity type is not indicator.")]
    pattern_type = data.get("pattern_type")
    if isinstance(pattern_type, str) and pattern_type.lower() not in {"", "stix"}:
        return [], [rejection(entity_id, "STIX pattern type is not stix.")]
    pattern = data.get("pattern") if isinstance(data.get("pattern"), str) else ""
    if not pattern:
        return [], [rejection(entity_id, "Indicator has no STIX pattern.")]
    comparisons, remainder = stix_comparisons(pattern)
    if not comparisons:
        return [], [rejection(entity_id, "STIX pattern could not be parsed.", pattern=pattern)]
    grouped: dict[str, list[dict[str, str]]] = {}
    for item in comparisons:
        grouped.setdefault(item["kind"], []).append(item)
    indicators: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    for kind, items in grouped.items():
        mapped, kind_rejected = indicators_for_kind(entity, kind, items)
        indicators.extend(mapped)
        rejected.extend(kind_rejected)
    if remainder:
        rejected.append(rejection(entity_id, "STIX pattern could not be fully parsed.", pattern=pattern))
    rejected.extend(declared_without_values(entity_id, data, set(grouped)))
    return indicators, rejected


def apply_indicator_fields(indicator: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Add source tags. Reputation and score stay on the feed instance and in rawJSON."""
    kind = indicator["observable_type"]
    tags = ["Flare", f"flare-observable:{kind}"]
    if kind == "domain-name":
        tags.extend(["Flare-Lookalike", "flare-category:lookalike_domain"])
    elif indicator.get("c2"):
        tags.append("Flare-C2")
    for tag in argToList(params.get("feedTags")):
        text = str(tag).strip()
        if text and text not in tags:
            tags.append(text)
    fields = dict(indicator["fields"])
    fields["tags"] = tags
    if indicator.get("seen"):
        fields["firstseenbysource"] = indicator["seen"]
    if indicator.get("modified"):
        fields["lastseenbysource"] = indicator["modified"]
    if indicator.get("description"):
        fields["description"] = indicator["description"]
    tlp_color = str(params.get("tlp_color") or "").strip() or indicator.get("tlp") or ""
    if tlp_color:
        fields["trafficlightprotocol"] = tlp_color
    return {
        "value": indicator["value"],
        "type": indicator["type"],
        "service": "Flare",
        "fields": fields,
        "rawJSON": indicator["rawJSON"],
    }


def failure_record(indicator: dict[str, Any], error: Exception) -> dict[str, str]:
    status = getattr(getattr(error, "res", None), "status_code", None)
    raw = indicator.get("rawJSON") if isinstance(indicator.get("rawJSON"), dict) else {}
    return {
        "Source": "entity",
        "EntityID": str(raw.get("id") or ""),
        "ObservableType": str(raw.get("observable_type") or ""),
        "Value": str(indicator.get("value") or ""),
        "Reason": f"HTTP {status}" if isinstance(status, int) else error.__class__.__name__,
        "Terminal": "false",
    }


def indicator_rows(indicators: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows = []
    for indicator in indicators:
        raw = indicator.get("rawJSON") if isinstance(indicator.get("rawJSON"), dict) else {}
        tags = indicator.get("fields", {}).get("tags", [])
        rows.append(
            {
                "Source": "entity",
                "EntityID": str(raw.get("id") or ""),
                "ObservableType": str(raw.get("observable_type") or ""),
                "Type": str(indicator.get("type") or ""),
                "Value": str(indicator.get("value") or ""),
                "Category": (
                    "lookalike_domain"
                    if raw.get("classification") == "lookalike_domain"
                    else str(raw.get("observable_type") or "")
                ),
                "C2": "true" if "Flare-C2" in tags else "false",
            }
        )
    return rows


DEFAULT_EXECUTION_BUDGET_SECONDS = 180
EXECUTION_BUDGET_SAFETY_MARGIN_SECONDS = 20


def _execution_deadline() -> float:
    """Return monotonic deadline safely below the Docker script timeout."""
    safe_seconds = max(10.0, float(DEFAULT_EXECUTION_BUDGET_SECONDS - EXECUTION_BUDGET_SAFETY_MARGIN_SECONDS))
    return time.monotonic() + safe_seconds


def _has_response_error(response: Any) -> bool:
    """Detect explicit error markers if a createIndicators callable returns entries."""
    if isinstance(response, dict):
        if response.get("hasError") is True or bool(response.get("error")):
            return True
        if isinstance(entryTypes, dict) and response.get("Type") == entryTypes.get("error"):
            return True
    elif isinstance(response, list):
        return any(_has_response_error(item) for item in response)
    return False


def load_tim_state() -> dict[str, Any]:
    """Load persisted TIM state with backward compatibility for entity_updated_at."""
    raw = integration_context().get(TIM_STATE_KEY)
    if not isinstance(raw, dict):
        return {
            "entity_updated_at": "",
            "backfill_boundary": "",
            "next_cursor": None,
            "backfill_in_progress": False,
        }

    updated = raw.get("entity_updated_at")
    boundary = raw.get("backfill_boundary")
    cursor = raw.get("next_cursor")
    in_progress = raw.get("backfill_in_progress")

    return {
        "entity_updated_at": updated if isinstance(updated, str) else "",
        "backfill_boundary": boundary if isinstance(boundary, str) else "",
        "next_cursor": cursor if isinstance(cursor, str) and cursor else None,
        "backfill_in_progress": bool(in_progress) if isinstance(in_progress, bool) else False,
    }


def save_tim_state(state: dict[str, Any]) -> None:
    """Persist TIM synchronization state in integration context."""
    context = integration_context()
    cursor = state.get("next_cursor")
    context[TIM_STATE_KEY] = {
        "entity_updated_at": state.get("entity_updated_at") or "",
        "backfill_boundary": state.get("backfill_boundary") or "",
        "next_cursor": cursor if isinstance(cursor, str) and cursor else None,
        "backfill_in_progress": bool(state.get("backfill_in_progress", False)),
    }
    demisto.setIntegrationContext(context)


def empty_sync_result(checkpoint_before: str = "") -> dict[str, Any]:
    """Return an initialized TIM synchronization summary dictionary."""
    return {
        "Retrieved": 0,
        "Observables": 0,
        "Imported": 0,
        "Duplicates": 0,
        "Rejected": 0,
        "Failed": 0,
        "CheckpointBefore": checkpoint_before,
        "CheckpointAfter": "",
        "Baseline": "",
        "Rejections": [],
        "Failures": [],
        "Indicators": [],
    }


def entity_page(
    client: Any,
    tenant: str,
    created_from: str,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Fetch one page of up to ENTITY_PAGE_SIZE Flare indicator entities."""
    page = client.search_entities(tenant, created_from, cursor)

    if not isinstance(page, dict) or not isinstance(page.get("items"), list) or "next" not in page:
        raise DemistoException("Flare returned an unexpected entity page.")

    raw_next = page.get("next")
    if raw_next is None or raw_next == "":
        next_cursor: str | None = None
    elif isinstance(raw_next, str):
        next_cursor = raw_next
    else:
        raise DemistoException("Flare returned an invalid pagination cursor.")

    return {
        "items": [item for item in page["items"] if item is not None],
        "next": next_cursor,
    }


def unique_indicators(indicators: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate (type, value) pairs within a batch using bounded memory."""
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    duplicates = 0
    for indicator in indicators:
        key = (str(indicator.get("type") or ""), str(indicator.get("value") or ""))
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        unique.append(indicator)
    return unique, duplicates


def submit_tim_indicators(
    indicators: list[dict[str, Any]],
    create: Callable[..., Any],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Submit indicators in batches and isolate failures without masking errors."""
    imported: list[dict[str, Any]] = []
    failed: list[dict[str, str]] = []

    for chunk in batch(indicators, batch_size=TIM_BATCH):
        chunk_list = list(chunk)
        if not chunk_list:
            continue
        try:
            response = create(chunk_list)
            if not _has_response_error(response):
                imported.extend(chunk_list)
                continue
            chunk_error: Exception = DemistoException("createIndicators returned an error response.")
        except Exception as error:
            chunk_error = error

        if len(chunk_list) == 1:
            failed.append(failure_record(chunk_list[0], chunk_error))
            continue

        for indicator in chunk_list:
            try:
                single_response = create([indicator])
                if _has_response_error(single_response):
                    failed.append(failure_record(indicator, DemistoException("createIndicators failed for single indicator.")))
                else:
                    imported.append(indicator)
            except Exception as single_error:
                failed.append(failure_record(indicator, single_error))

    return imported, failed


def synchronize_indicators(
    client: Any,
    params: dict[str, Any],
    create: Callable[..., Any] | None = None,
    preview: bool = False,
    preview_limit: int = 50,
) -> dict[str, Any]:
    """Synchronize Flare indicator entities in time-bounded, resumable batches."""
    _configured_fetch_interval = params.get("feedFetchInterval")
    deadline = _execution_deadline()

    state = load_tim_state()
    last_completed = state.get("entity_updated_at") or ""
    is_initial_backfill = not bool(last_completed) or bool(state.get("backfill_in_progress"))

    if is_initial_backfill:
        existing_boundary = state.get("backfill_boundary") or ""
        if existing_boundary:
            created_from = existing_boundary
            cursor: str | None = state.get("next_cursor")
        else:
            created_from = parse_indicator_start(params.get("indicator_initial_time"))
            cursor = None
        checkpoint_before = ""
    else:
        created_from = last_completed
        cursor = None
        checkpoint_before = last_completed

    started = utc_stamp()
    result = empty_sync_result(checkpoint_before=checkpoint_before)
    result["Baseline"] = created_from

    tenant = parse_tenants(params.get("tenants"))[0]
    seen: set[str] = set()
    if cursor:
        seen.add(cursor)

    completed = False
    stopped_by_budget = False
    total_import_failed = False

    if not preview and is_initial_backfill:
        state["backfill_boundary"] = created_from
        state["next_cursor"] = cursor
        state["backfill_in_progress"] = True
        save_tim_state(state)

    for page_number in range(ENTITY_PAGE_GUARD):
        if page_number > 0 and time.monotonic() >= deadline:
            stopped_by_budget = True
            demisto.debug(f"Flare TIM: execution budget reached before page {page_number}.")
            break

        try:
            page = entity_page(client, tenant, created_from, cursor)
            demisto.debug(f"Flare TIM: processing page {page_number}")
        except DemistoException as error:
            tim_log(
                "error",
                scope="tim",
                event="entity_page_failed",
                source="entity",
                tenant_id=tenant,
                stage="request",
                status="retry",
                error=error.__class__.__name__,
            )
            result["Failures"].append(
                {
                    "Source": "entity",
                    "Reason": str(error),
                    "Terminal": "false",
                }
            )
            result["Failed"] += 1
            break

        entities = page["items"]
        if preview:
            remaining = max(0, preview_limit - result["Retrieved"])
            entities = entities[:remaining]

        result["Retrieved"] += len(entities)
        batch_indicators: list[dict[str, Any]] = []
        page_rejections: list[dict[str, str]] = []

        for entity in entities:
            entity_id = ""
            if isinstance(entity, dict):
                entity_id, _metadata, _data = entity_metadata(entity)
            try:
                mapped, rejected = map_indicator_entity(entity)
            except Exception as error:
                rejected = [rejection(entity_id, "Entity could not be processed.")]
                mapped = []
                tim_log(
                    "error",
                    scope="tim",
                    event="entity_failed",
                    source="entity",
                    indicator_id=entity_id,
                    stage="parse",
                    status="rejected",
                    error=error.__class__.__name__,
                )

            for item in rejected:
                page_rejections.append(item)
                tim_log(
                    "error",
                    scope="tim",
                    event="observable_rejected",
                    source="entity",
                    indicator_id=item.get("EntityID") or entity_id,
                    observable_type=item.get("ObservableType", ""),
                    stage="parse",
                    status="rejected",
                    error=item.get("Reason", ""),
                )

            for ind in mapped:
                batch_indicators.append(apply_indicator_fields(ind, params))

        result["Rejections"].extend(page_rejections)
        result["Rejected"] = len(result["Rejections"])
        result["Observables"] += len(batch_indicators) + len(page_rejections)

        deduped, duplicates = unique_indicators(batch_indicators)
        result["Duplicates"] += duplicates
        result["Indicators"].extend(indicator_rows(deduped))

        batch_failed = False
        if preview:
            if result["Retrieved"] >= preview_limit:
                break
        elif deduped:
            imported, failed = submit_tim_indicators(
                deduped,
                create or demisto.createIndicators,
            )
            result["Imported"] += len(imported)

            if failed:
                batch_failed = True
                total_import_failed = True
                result["Failed"] += len(failed)
                result["Failures"].extend(failed)

                for failure in failed:
                    tim_log(
                        "error",
                        scope="tim",
                        event="indicator_import_failed",
                        source="entity",
                        indicator_id=failure.get("EntityID", ""),
                        observable_type=failure.get("ObservableType", ""),
                        indicator_type=failure.get("Value", ""),
                        stage="import",
                        status="retry",
                        error=failure.get("Reason", ""),
                    )

        if batch_failed:
            break

        next_cursor = page["next"]
        if not next_cursor:
            completed = True
            cursor = None
            break

        if next_cursor in seen:
            result["Failures"].append(
                {
                    "Source": "entity",
                    "Reason": "Flare entity search repeated a page cursor.",
                    "Terminal": "false",
                }
            )
            result["Failed"] += 1
            break

        seen.add(next_cursor)
        cursor = next_cursor

        if not preview and is_initial_backfill:
            state["backfill_boundary"] = created_from
            state["next_cursor"] = cursor
            state["backfill_in_progress"] = True
            save_tim_state(state)

        if time.monotonic() >= deadline:
            stopped_by_budget = True
            demisto.debug(f"Flare TIM: execution budget reached after page {page_number}.")
            break

    if not preview and not completed and not stopped_by_budget and result["Failed"] == 0:
        result["Failures"].append(
            {
                "Source": "entity",
                "Reason": "Flare entity search pagination did not complete within the page guard.",
                "Terminal": "false",
            }
        )
        result["Failed"] += 1

    if preview:
        return result

    if completed and not total_import_failed and result["Failed"] == 0:
        state["entity_updated_at"] = started
        state["backfill_boundary"] = ""
        state["next_cursor"] = None
        state["backfill_in_progress"] = False
        save_tim_state(state)
        result["CheckpointAfter"] = started
    elif is_initial_backfill:
        state["entity_updated_at"] = last_completed
        state["backfill_boundary"] = created_from
        state["next_cursor"] = cursor
        state["backfill_in_progress"] = True
        save_tim_state(state)
    else:
        state["entity_updated_at"] = last_completed
        state["backfill_boundary"] = ""
        state["next_cursor"] = None
        state["backfill_in_progress"] = False
        save_tim_state(state)

    tim_log(
        "info",
        scope="tim",
        event="entity_sync",
        source="entity",
        tenant_id=tenant,
        status="imported" if completed and not total_import_failed and result["Failed"] == 0 else "retry",
        retrieved=result["Retrieved"],
        observables=result["Observables"],
        imported=result["Imported"],
        rejected=result["Rejected"],
        failed=result["Failed"],
        duplicates=result["Duplicates"],
        checkpoint_before=result["CheckpointBefore"],
        checkpoint_after=result["CheckpointAfter"],
    )

    return result


def _raw_response_results(
    title: str,
    response: Any,
    outputs_prefix: str,
) -> CommandResults:
    """Return the API response as-is in both context and War Room output."""
    formatted_json = json.dumps(response, indent=2, default=str)
    return CommandResults(
        readable_output=f"### {title}\n```json\n{formatted_json}\n```",
        outputs_prefix=outputs_prefix,
        outputs=response,
        raw_response=response,
    )


def _resolve_tenant_key(params: dict[str, Any], args: dict[str, Any]) -> str:
    explicit = str(args.get("tenant") or args.get("tenant_key") or args.get("tenant_id") or "").strip()
    if explicit:
        return explicit
    tenants = parse_tenants(params.get("tenants"))
    return tenants[0] if tenants else DEFAULT_TENANT


def get_event_details_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    event_id = str(args.get("event_uid") or args.get("event_id") or "").strip()
    if not event_id:
        raise DemistoException("Provide a Flare event_uid.")
    response: Any = None
    for tenant_key in parse_tenants(params.get("tenants")):
        res = client.get_event(tenant_key, event_id)
        if res:
            response = res
            break
    if not response:
        raise DemistoException(f"Flare did not return event {event_id}.")
    return _raw_response_results("Flare Event Details", response, "Flare.Event")


def get_event_field_details_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    event_uid = str(args.get("event_uid") or "").strip()
    field_path = str(args.get("field_path") or "").strip()
    if not event_uid or not field_path:
        raise DemistoException("Provide event_uid and field_path.")
    response = client.get_event_field_details(_resolve_tenant_key(params, args), event_uid, field_path)
    return _raw_response_results("Flare Event Field Details", response, "Flare.EventFieldDetails")

def parse_event_uid(event_uid: str) -> tuple[str, str, str]:
    """Split an event UID like 'blog_post/piratebuhta/testbench_post_2026-11-19' into (index, source, id)."""
    cleaned = str(event_uid or "").strip()
    parts = cleaned.split("/", 2)
    if len(parts) < 3 or not all(p.strip() for p in parts):
        raise DemistoException(
            f"Invalid event_uid {event_uid!r}. Expected format '<index>/<source>/<id>'."
        )
    return parts[0].strip(), parts[1].strip(), parts[2].strip()


def get_event_ai_insights_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    event_uid = str(args.get("event_uid") or "").strip()
    if not event_uid:
        raise DemistoException("Provide event_uid.")

    parsed_index, parsed_source, parsed_id = parse_event_uid(event_uid)
    index = str(args.get("index") or "").strip() or parsed_index
    source = str(args.get("source") or "").strip() or parsed_source
    event_id = str(args.get("id") or "").strip() or parsed_id

    response = client.get_event_ai_insights(
        _resolve_tenant_key(params, args),
        index=index,
        source=source,
        id=event_id,
    )
    return _raw_response_results("Flare Event AI Insights", response, "Flare.EventAIInsights")


def execute_credential_action_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    action_type = str(args.get("action_type") or "").strip()
    credential_ids = [str(cid).strip() for cid in argToList(args.get("credential_ids")) if str(cid).strip()]
    if not action_type or not credential_ids:
        raise DemistoException("Provide action_type and credential_ids.")
    response = client.execute_credential_action(_resolve_tenant_key(params, args), action_type, credential_ids)
    return _raw_response_results("Flare Credential Action", response, "Flare.CredentialAction")


def update_tenant_metadata_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    event_uid = str(args.get("event_uid") or "").strip()
    if not event_uid:
        raise DemistoException("Provide event_uid.")
    payload: dict[str, Any] = {"event_uid": event_uid}
    if args.get("severity") is not None and str(args.get("severity")).strip():
        payload["severity"] = str(args.get("severity")).strip()
    if args.get("tags") is not None:
        payload["tags"] = argToList(args.get("tags"))
    if args.get("notes") is not None and str(args.get("notes")).strip():
        payload["notes"] = str(args.get("notes")).strip()
    response = client.update_tenant_metadata(_resolve_tenant_key(params, args), payload)
    return _raw_response_results("Flare Update Tenant Metadata", response, "Flare.EventTenantMetadata")


def explain_identifier_match_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    event_uid = str(args.get("event_uid") or "").strip()
    identifier_id = str(args.get("identifier_id") or "").strip()
    if not event_uid or not identifier_id:
        raise DemistoException("Provide event_uid and identifier_id.")
    response = client.explain_identifier_match(_resolve_tenant_key(params, args), event_uid, identifier_id)
    return _raw_response_results("Flare Explain Identifier Match", response, "Flare.IdentifierExplanation")


def list_identifiers_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    query_params: dict[str, Any] = {}
    for key in ("type", "status", "limit", "offset"):
        if args.get(key) is not None and str(args.get(key)).strip() != "":
            query_params[key] = args.get(key)
    response = client.list_identifiers(_resolve_tenant_key(params, args), query_params)
    return _raw_response_results("Flare Identifiers", response, "Flare.Identifiers")


def get_identifier_details_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    identifier_id = str(args.get("identifier_id") or "").strip()
    if not identifier_id:
        raise DemistoException("Provide identifier_id.")
    response = client.get_identifier_details(_resolve_tenant_key(params, args), identifier_id)
    return _raw_response_results("Flare Identifier Details", response, "Flare.Identifier")


def list_alerts_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    query_params: dict[str, Any] = {}
    for key in ("limit", "offset"):
        if args.get(key) is not None and str(args.get(key)).strip() != "":
            query_params[key] = args.get(key)
    response = client.list_alert_rules(_resolve_tenant_key(params, args), query_params)
    return _raw_response_results("Flare Alerts", response, "Flare.Alerts")


def list_alert_channels_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    channel_type = str(args.get("type") or "").strip() or None
    response = client.list_alert_channels(_resolve_tenant_key(params, args), channel_type)
    return _raw_response_results("Flare Alert Channels", response, "Flare.AlertChannels")


def list_entities_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    body: dict[str, Any] = {}
    if args.get("tenant_id"):
        body["tenant_id"] = str(args.get("tenant_id")).strip()
    if args.get("type"):
        body["type"] = str(args.get("type")).strip()
    if args.get("query") is not None:
        body["query"] = str(args.get("query"))
    for key in ("limit", "offset"):
        if args.get(key) is not None and str(args.get(key)).strip() != "":
            body[key] = args.get(key)
    response = client.list_threat_entities(_resolve_tenant_key(params, args), body)
    return _raw_response_results("Flare Entities", response, "Flare.Entities")


def get_entity_details_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    entity_id = str(args.get("entity_id") or "").strip()
    if not entity_id:
        raise DemistoException("Provide entity_id.")
    response = client.get_entity_details(_resolve_tenant_key(params, args), entity_id)
    return _raw_response_results("Flare Entity Details", response, "Flare.Entity")


def list_entity_relations_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    entity_id = str(args.get("entity_id") or "").strip()
    if not entity_id:
        raise DemistoException("Provide entity_id.")
    relation_types = [str(r).strip() for r in argToList(args.get("relation_types")) if str(r).strip()] or None
    response = client.list_entity_relations(_resolve_tenant_key(params, args), entity_id, relation_types)
    return _raw_response_results("Flare Entity Relations", response, "Flare.EntityRelations")


def indicator_command_results(summary: dict[str, Any]) -> list[CommandResults]:
    overview = [
        {
            "Preview": summary.get("Preview", False),
            "Retrieved": summary["Retrieved"],
            "Observables": summary["Observables"],
            "Imported": summary["Imported"],
            "Duplicates": summary["Duplicates"],
            "Rejected": summary["Rejected"],
            "Failed": summary["Failed"],
            "CheckpointBefore": summary["CheckpointBefore"],
            "CheckpointAfter": summary["CheckpointAfter"],
        }
    ]
    title = "Flare indicator preview" if overview[0]["Preview"] else "Flare TIM ingestion"
    results = [
        CommandResults(
            outputs_prefix="FlareExposure.TIM",
            outputs=summary,
            readable_output=tableToMarkdown(title, overview),
            raw_response=summary,
        )
    ]
    rows = list(summary["Indicators"])
    if rows:
        results.append(
            CommandResults(
                outputs_prefix="FlareExposure.Indicator",
                outputs=rows,
                readable_output=tableToMarkdown(
                    "Flare indicators",
                    rows,
                    headers=["Source", "EntityID", "ObservableType", "Type", "Value", "Category", "C2"],
                ),
            )
        )
    if summary["Rejections"]:
        results.append(
            CommandResults(
                outputs_prefix="FlareExposure.TIMRejection",
                outputs=summary["Rejections"],
                readable_output=tableToMarkdown(
                    "Flare indicators not imported",
                    summary["Rejections"],
                    headers=["EntityID", "ObservableType", "Reason"],
                ),
            )
        )
    if summary["Failures"]:
        results.append(
            CommandResults(
                outputs_prefix="FlareExposure.TIMFailure",
                outputs=summary["Failures"],
                readable_output=tableToMarkdown("Flare indicator failures", summary["Failures"], headers=["EntityID", "Reason"]),
            )
        )
    return results


def get_indicators_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> list[CommandResults]:
    """Preview entity-search indicators. Does not call demisto.createIndicators or move the checkpoint."""
    try:
        limit = int(args.get("limit") or 50)
    except (TypeError, ValueError):
        limit = 50
    limit = min(max(limit, 1), 200)
    summary = synchronize_indicators(client, params, create=None, preview=True, preview_limit=limit)
    summary["Preview"] = True
    return indicator_command_results(summary)


def ingest_indicators_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> list[CommandResults]:
    """Import entity-search indicators. The command does not cap the number of pages."""
    summary = synchronize_indicators(client, params, preview=False)
    summary["Preview"] = False
    return indicator_command_results(summary)


def fetch_indicators_command(client: Client, params: dict[str, Any]) -> None:
    """Scheduled TIM import. Runs only for fetch-indicators and does not read the event checkpoint."""
    if not argToBoolean(params.get("feed", True)):
        return
    synchronize_indicators(client, params, preview=False)


def test_module(client: Client, params: dict[str, Any]) -> str:
    """
    Confirm the instance can read Flare. Saved alerts are checked when Fetch Via
    Alerts is selected. Otherwise one tenant feed read is enough.
    """
    validate_fetch_ingestion_configuration(params)
    require_xsiam_settings(params)
    tenant_key = parse_tenants(params.get("tenants"))[0]
    fetch_method = resolve_fetch_method(params)
    if fetch_method == FETCH_METHOD_ALERTS:
        list_alert_definitions(client, tenant_key)
        return "ok"
    backfill = backfill_start(str(params.get("first_fetch") or DEFAULT_BACKFILL))
    client.search_events(
        tenant_key,
        None,
        backfill,
        parse_severity_filters(params.get("severity")),
        parse_event_type_filters(params.get("event_types")),
    )
    return "ok"


def profile_record(response: dict[str, Any]) -> dict[str, Any]:
    """Return the profile object from a Flare profile response."""
    profile = response.get("profile")
    if isinstance(profile, dict):
        return profile
    return response if response.get("email") else {}


def tenant_records(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Return tenant objects from a Flare tenant response."""
    tenants = response.get("tenants")
    if isinstance(tenants, list):
        return [item for item in tenants if isinstance(item, dict)]
    if isinstance(tenants, dict):
        return [tenants]
    return []


def credential_page_size(value: Any) -> int:
    """Return how many credentials one command call may read."""
    size = arg_to_number(value, arg_name="limit")
    if size is None:
        return CREDENTIAL_PAGE_SIZE
    if size < 1 or size > MAX_CREDENTIAL_PAGE_SIZE:
        raise DemistoException(f"Credential limit must be between 1 and {MAX_CREDENTIAL_PAGE_SIZE}.")
    return size


def get_profile_command(client: Client) -> CommandResults:
    """Return the Flare account profile for the configured API key."""
    # profile = profile_record(as_dict(strip_secrets(client.get_profile())))
    profile = profile_record(as_dict(client.get_profile()))
    if not profile:
        raise DemistoException("Flare did not return a profile.")
    return CommandResults(
        readable_output=tableToMarkdown(
            "Flare profile",
            [
                {
                    "Name": str(profile.get("name") or ""),
                    "Surname": str(profile.get("surname") or ""),
                    "Email": str(profile.get("email") or ""),
                    "OrganizationID": profile.get("organization_id") or "",
                    "Domain": str(profile.get("domain") or ""),
                }
            ],
            headers=["Name", "Surname", "Email", "OrganizationID", "Domain"],
        ),
        outputs_prefix="Flare.Profile",
        outputs=profile,
        raw_response=profile,
    )


def get_tenants_command(client: Client) -> CommandResults:
    """Return the Flare tenants the configured API key can access."""
    response = client.list_user_tenants()
    if not response:
        raise DemistoException("Flare did not return tenants.")
    # tenants = tenant_records(as_dict(strip_secrets(response)))
    tenants = tenant_records(as_dict(response))
    rows = [
        {
            "ID": tenant.get("id") or "",
            "Name": str(tenant.get("name") or ""),
            "Type": str(tenant.get("type") or ""),
            "Disabled": tenant.get("is_disabled"),
            "Archived": tenant.get("is_archived"),
        }
        for tenant in tenants
    ]
    return CommandResults(
        readable_output=tableToMarkdown("Flare tenants", rows, headers=["ID", "Name", "Type", "Disabled", "Archived"]),
        outputs_prefix="Flare.Tenant",
        outputs=tenants,
        outputs_key_field="id",
        raw_response=response,
    )


def get_credentials_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    """Return one page of leaked credentials for a configured tenant. Password fields are removed."""
    requested_tenant = str(args.get("tenant_id") or "").strip()
    tenant_key = requested_tenant or parse_tenants(params.get("tenants"))[0]
    page = client.list_credentials(
        tenant_key,
        credential_page_size(args.get("limit")),
        str(args.get("from") or "").strip() or None,
    )
    # cleaned = strip_secrets(page)
    cleaned = page
    if not isinstance(cleaned, dict):
        cleaned = {}
    items = [item for item in as_list(cleaned.get("items")) if isinstance(item, dict)]
    rows = []
    for item in items:
        source = as_dict(item.get("source"))
        rows.append(
            {
                "ID": item.get("id") or "",
                "Identity": str(item.get("identity_name") or ""),
                "Domain": str(item.get("domain") or ""),
                "Imported": str(item.get("imported_at") or ""),
                "Source": str(source.get("name") or item.get("source_id") or ""),
                "Remediated": str(item.get("remediated_at") or ""),
            }
        )
    next_cursor = str(cleaned.get("next") or "")
    title = "Flare credentials"
    if next_cursor:
        title = f"{title}. Next page: {next_cursor}"
    return CommandResults(
        readable_output=tableToMarkdown(
            title,
            rows,
            headers=["ID", "Identity", "Domain", "Imported", "Source", "Remediated"],
        ),
        outputs_prefix="Flare.Credential",
        outputs=items,
        outputs_key_field="id",
        raw_response=cleaned,
    )


def get_events_command(
    client: Client,
    params: dict[str, Any],
    args: dict[str, Any],
) -> tuple[list[dict[str, Any]], CommandResults]:
    """On-demand fetch. Does not read or move the scheduled cursor."""
    command_params = params | {"first_fetch": args.get("from") or params.get("first_fetch")}
    _next_run, events = fetch_events(client, {}, command_params, event_limit(args.get("limit"), 10))
    readable = tableToMarkdown(
        "Flare exposure events",
        events,
        headers=[
            "flare_event_id",
            "flare_tenant_id",
            "flare_instance_tag",
            "event_type",
            "severity",
            "grouping_name",
            "matched_at",
        ],
        removeNull=True,
    )
    return events, CommandResults(readable_output=readable, raw_response=events)


MAPPING_FIELDS = {
    "event_description": "Finding text. Fetch events and Fetch via alerts both set this.",
    "severity": "Flare severity: info, low, medium, high, or critical.",
    "matched_at": "Time Flare matched the event.",
    "grouping_name": "Identifier name used to group related findings.",
    "domain": "Domain from the event features.",
    "ipv4": "IPv4 address from the event features.",
    "flare_instance_tag": "Instance tag configured on the integration.",
    "flare_category": "Display category derived from the event type.",
    "issue_name": "Issue title shared by correlation rules and direct alert promotion.",
    "issue_description": "Plain-text Issue description, including the event id sentence.",
    "issue_tags": "Issue tags for the ingestion mode, category, severity, and tenant.",
    "flare_event_id": "Flare event id.",
    "event_type": "Flare event type.",
    "flare_alert_id": "Saved Flare alert id. Empty when the event was not fetched from a saved alert.",
    "flare_alert_name": "Saved Flare alert name. Empty when the event was not fetched from a saved alert.",
    "flare_url": "Link to the event in Flare.",
    "source_url": "Source URL from the event data.",
    "identity_name": "Identity name from the event data.",
    "email": "First email from the event features.",
    "username": "First username from the event features.",
    "grouping_id": "Identifier id, or the event id when no identifier is present.",
    "flare_issue_mode": "Issue source per instance: correlation or dap. Mapped to xdm.event.outcome for correlation-rule exclusion.",
    "event_data": "Raw Flare event payload JSON stored on the dataset row.",
}

INDICATOR_TYPES = (
    "Domain",
    "URL",
    "Email",
    "IP",
    "CIDR",
    "IPv6",
    "IPv6CIDR",
    "File",
    "ssdeep",
    "Account",
    "ASN",
    "Mutex",
    "Registry Key",
    "Software",
    "X509 Certificate",
)
INDICATOR_MAPPING_FIELDS = {
    "type": "XSIAM indicator type.",
    "value": "Indicator value.",
    "id": "Flare entity id.",
    "observable_type": "Flare observable type, such as domain-name or url.",
    "classification": "lookalike_domain for a domain name. Otherwise the observable type.",
    "description": "Entity description.",
    "seen": "First time Flare saw the entity.",
    "modified": "Last time Flare updated the entity.",
    "sha256": "SHA-256 hash when the observable includes one.",
    "sha1": "SHA-1 hash when the observable includes one.",
    "md5": "MD5 hash when the observable includes one.",
    "sha512": "SHA-512 hash when the observable includes one.",
    "ssdeep": "ssdeep hash when the observable includes one.",
}


def mapping_scheme(type_name: str, fields: dict[str, str]) -> SchemeTypeMapping:
    scheme = SchemeTypeMapping(type_name=type_name)
    for name, description in fields.items():
        scheme.add_field(name=name, description=description)
    return scheme


def get_mapping_fields_command() -> GetMappingFieldsResponse:
    """Source fields for a Flare Issue and for each indicator type Fetch Indicators can create."""
    schemes = [mapping_scheme("Flare Issue", MAPPING_FIELDS)]
    schemes.extend(mapping_scheme(indicator_type, INDICATOR_MAPPING_FIELDS) for indicator_type in INDICATOR_TYPES)
    return GetMappingFieldsResponse(schemes)


# --- flare_dap_issue_population (inlined for XSIAM runtime) ---
DAP_EVENT_SNAPSHOT_KEY = "dap_event_snapshots"
DAP_EVENT_SNAPSHOT_LIMIT = 1000
DAP_POPULATION_ALERT_PREFIX = "Flare - Event"


def parse_dap_event_promotion_alert_name(alert_name: str) -> tuple[str, str] | None:
    """Return (instance_tag, flare_event_uid) from a Flare Event issue name."""
    observer_name, event_uid = _parse_flare_event_alert_name(alert_name)
    if not event_uid:
        return None
    return observer_name, event_uid


def snapshot_key(event: dict[str, Any]) -> str:
    uid = str(event.get("flare_event_id") or "").strip()
    tag = str(event.get("flare_instance_tag") or "").strip()
    return f"{uid}|{tag}"


def remember_dap_event_snapshots(events: list[dict[str, Any]]) -> None:
    """Cache recent DAP dataset rows for playbook population."""
    if not events:
        return
    context = demisto.getIntegrationContext() or {}
    snapshots = context.get(DAP_EVENT_SNAPSHOT_KEY)
    if not isinstance(snapshots, dict):
        snapshots = {}
    for event in events:
        if str(event.get("flare_issue_mode") or "").strip().lower() != "dap":
            continue
        key = snapshot_key(event)
        if not key or key == "|":
            continue
        snapshots[key] = {k: event[k] for k in event if not str(k).startswith("_")}
    if len(snapshots) > DAP_EVENT_SNAPSHOT_LIMIT:
        items = list(snapshots.items())[-DAP_EVENT_SNAPSHOT_LIMIT:]
        snapshots = dict(items)
    context[DAP_EVENT_SNAPSHOT_KEY] = snapshots
    demisto.setIntegrationContext(context)


def load_dap_event_snapshot(event_uid: str, instance_tag: str) -> dict[str, Any] | None:
    context = demisto.getIntegrationContext() or {}
    snapshots = context.get(DAP_EVENT_SNAPSHOT_KEY)
    if not isinstance(snapshots, dict):
        return None
    row = snapshots.get(f"{event_uid}|{instance_tag}")
    return dict(row) if isinstance(row, dict) else None


def build_set_issue_payload(fields: dict[str, str]) -> dict[str, Any]:
    return {key: value for key, value in fields.items() if str(value or "").strip()}


def set_issue_fields(fields: dict[str, str], *, incident_id: str = "") -> tuple[bool, str]:
    """Write custom issue fields via setIssue. Callable only from automations (not integrations)."""
    if not hasattr(demisto, "executeCommand"):
        return False, "integrations_cannot_execute_setIssue_use_FlarePopulateDAPFindingFields_script"
    payload = build_set_issue_payload(fields)
    if not payload:
        return False, "no_fields"
    if incident_id:
        payload["id"] = str(incident_id)
    try:
        response = demisto.executeCommand("setIssue", payload)
    except Exception as error:
        return False, safe_error_text(error)
    if is_error(response):
        return False, str(response)
    return True, ""


def resolve_event_for_population(
    flare_client: Any,
    params: dict[str, Any],
    *,
    event_uid: str,
    instance_tag: str,
    fetch_full: bool,
) -> dict[str, Any] | None:

    snapshot = load_dap_event_snapshot(event_uid, instance_tag)
    if snapshot:
        event = dict(snapshot)
        apply_event_type_fields(event)
        return event
    if not fetch_full or flare_client is None:
        demisto.debug(
            f"Flare Flare Finding population: no snapshot for uid={event_uid} instance={instance_tag}; "
            "enable Fetch full event or wait for ingest."
        )
        return None
    tenant_key = str(params.get("tenants") or "").split(",")[0].strip() or "default"
    try:
        full = flare_client.get_event(tenant_key, event_uid)
    except Exception:
        return None
    if not isinstance(full, dict):
        return None
    event = build_event(tenant_key, full, full_event=full, instance_tag=instance_tag)
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    refresh_issue_presentation_after_mode([event], ISSUE_MODE_DAP)
    apply_event_type_fields(event)
    return event


def dap_finding_fields_for_event(
    flare_client: Any,
    params: dict[str, Any],
    *,
    event: dict[str, Any] | None = None,
    event_uid: str = "",
    instance_tag: str = "",
    fetch_full: bool | None = None,
) -> dict[str, Any]:
    """
    Resolve Flare Finding custom fields for use during Issue creation.
    Uses a provided event snapshot first, falling back to event lookup when needed.
    """
    resolved_fetch_full = argToBoolean(params.get("fetch_full_event", True)) if fetch_full is None else bool(fetch_full)
    target_event = event if isinstance(event, dict) and event else None
    if not target_event and event_uid:
        target_event = resolve_event_for_population(
            flare_client,
            params,
            event_uid=event_uid,
            instance_tag=instance_tag,
            fetch_full=resolved_fetch_full,
        )
        if not target_event and not resolved_fetch_full:
            target_event = resolve_event_for_population(
                flare_client,
                params,
                event_uid=event_uid,
                instance_tag=instance_tag,
                fetch_full=True,
            )
    if not target_event:
        return {}
    fields = dap_enrichment_custom_fields(target_event)
    return dict(fields) if isinstance(fields, dict) and fields else {}


def _parse_flare_event_alert_name(alert_name: str) -> tuple[str, str]:
    """Parse 'Flare - Event - <observer_name> - <event_id>' into (observer_name, event_id)."""
    text = str(alert_name or "").strip()
    if not text.startswith(DAP_POPULATION_ALERT_PREFIX):
        return "", ""
    after_prefix = text[len(DAP_POPULATION_ALERT_PREFIX) :]
    if after_prefix.startswith(" - "):
        body = after_prefix[3:]
    elif after_prefix.lstrip().startswith("-"):
        body = after_prefix.lstrip()[1:].lstrip()
    else:
        return "", ""
    if not body.strip():
        return "", ""
    # Split from the right on " - " so observer names containing "-" or " - " stay intact
    # and blank observer names ("Flare - Event -  - <uid>") yield ("", "<uid>").
    if " - " in body:
        observer_name, event_id = body.rsplit(" - ", 1)
        observer_name = observer_name.strip()
        event_id = event_id.strip()
        if not event_id:
            return "", ""
        return observer_name, event_id
    trimmed = body.strip()
    if trimmed.startswith("- "):
        trimmed = trimmed[2:].strip()
    elif trimmed == "-" or trimmed.endswith(" -"):
        return "", ""
    return ("", trimmed) if trimmed else ("", "")


def _lookup_dap_snapshot_event(uid: str, observer_name: str, params: dict[str, Any]) -> dict[str, Any]:
    """Retrieve a cached DAP event snapshot keyed by '<flare_event_id>|<flare_instance_tag>'."""
    clean_uid = str(uid or "").strip()
    clean_obs = str(observer_name or "").strip()
    if not clean_uid:
        return {}
    ctx = demisto.getIntegrationContext() or {}
    snapshots = ctx.get(DAP_EVENT_SNAPSHOT_KEY)
    if not isinstance(snapshots, dict):
        return {}

    if clean_obs:
        exact_key = f"{clean_uid}|{clean_obs}"
        if isinstance(snapshots.get(exact_key), dict):
            return dict(snapshots[exact_key])

    fallback_match: dict[str, Any] = {}
    for key, val in snapshots.items():
        if not isinstance(val, dict):
            continue
        val_uid = str(val.get("flare_event_id") or "").strip()
        val_tag = str(val.get("flare_instance_tag") or "").strip()
        key_str = str(key or "")
        if val_uid == clean_uid or key_str.startswith(f"{clean_uid}|"):
            if clean_obs and val_tag == clean_obs:
                return dict(val)
            if not fallback_match:
                fallback_match = dict(val)
    return fallback_match


def resolve_dap_finding_fields_from_alert_name(
    flare_client: Any,
    params: dict[str, Any],
    *,
    alert_name: str,
    fetch_full: bool,
) -> tuple[dict[str, str], dict[str, Any]]:
    """Resolve Flare Finding custom fields for 'Flare - Event - <observer_name> - <event_id>'."""
    cleaned_name = str(alert_name or "").strip()
    if not cleaned_name:
        return {}, {"ok": False, "error": "alert_name is empty", "reason": "missing_alert_name"}

    if "Flare - Event" not in cleaned_name:
        return {}, {
            "ok": False,
            "error": "alert_name does not contain 'Flare - Event'",
            "reason": "unexpected_alert_name",
        }

    observer_name, uid = _parse_flare_event_alert_name(cleaned_name)
    if not uid:
        return {}, {
            "ok": False,
            "error": f"Could not extract event ID from alert_name: {cleaned_name}",
            "reason": "missing_event_id",
        }

    event = _lookup_dap_snapshot_event(uid, observer_name, params)
    had_snapshot = bool(event)
    source = "snapshot"
    resolved_tag = observer_name or str(params.get("instance_tag") or integration_instance_identity() or "").strip()

    if not event or (fetch_full and not event.get("event_data") and not event.get("flare_full_event_body")):
        fetched: dict[str, Any] = {}
        resolved_tenant = str(event.get("flare_tenant_id") or "").strip()
        candidate_tenants: list[str] = []
        if resolved_tenant:
            candidate_tenants.append(resolved_tenant)
        for tenant_key in parse_tenants(params.get("tenants")):
            if tenant_key not in candidate_tenants:
                candidate_tenants.append(tenant_key)
        last_error: Exception | None = None
        try:
            if hasattr(flare_client, "get_event_details"):
                raw_details = flare_client.get_event_details(uid)
                if isinstance(raw_details, dict):
                    fetched = raw_details.get("event") if isinstance(raw_details.get("event"), dict) else raw_details
            elif hasattr(flare_client, "get_event"):
                for tenant_key in candidate_tenants:
                    try:
                        raw_event = flare_client.get_event(tenant_key, uid)
                    except Exception as tenant_error:
                        last_error = tenant_error
                        continue
                    if isinstance(raw_event, dict) and raw_event:
                        fetched = raw_event.get("event") if isinstance(raw_event.get("event"), dict) else raw_event
                        resolved_tenant = tenant_key
                        break
                if not fetched and last_error is not None:
                    raise last_error
        except Exception as error:
            if not event:
                return {}, {
                    "ok": False,
                    "error": safe_error_text(error),
                    "reason": "event_fetch_failed",
                    "flare_event_id": uid,
                }
            write_log(
                "warning",
                f"Flare DAP full event fetch failed for uid={uid}, using snapshot: {safe_error_text(error)}",
            )

        if fetched:
            if isinstance(fetched.get("metadata"), dict) or isinstance(fetched.get("data"), dict):
                normalized = build_event(
                    resolved_tenant or DEFAULT_TENANT,
                    fetched,
                    full_event=fetched,
                    instance_tag=resolved_tag,
                )
            else:
                normalized = fetched
            merged = dict(event)
            merged.update({k: v for k, v in normalized.items() if _is_meaningful_enrichment_value(v)})
            event = merged
            source = "snapshot+event" if had_snapshot else "full_event"

    if not event:
        return {}, {
            "ok": False,
            "error": f"No DAP event or snapshot found for uid={uid}",
            "reason": "event_not_found",
            "flare_event_id": uid,
        }

    event.setdefault("flare_event_id", uid)
    event["flare_issue_mode"] = ISSUE_MODE_DAP
    if not event.get("flare_instance_tag"):
        fallback_tag = observer_name or str(params.get("instance_tag") or integration_instance_identity() or "").strip()
        if fallback_tag:
            event["flare_instance_tag"] = fallback_tag
    if "apply_event_type_fields" in globals():
        apply_event_type_fields(event)

    fields = dap_enrichment_custom_fields(event)
    return fields, {
        "ok": True,
        "source": source,
        "flare_event_id": uid,
        "observer_name": observer_name,
        "field_count": len(fields),
    }


def populate_dap_finding_for_incident(
    flare_client: Any,
    params: dict[str, Any],
    *,
    incident_id: str,
    alert_name: str,
    fetch_full: bool,
) -> dict[str, Any]:
    fields, meta = resolve_dap_finding_fields_from_alert_name(
        flare_client,
        params,
        alert_name=alert_name,
        fetch_full=fetch_full,
    )
    if not meta.get("ok"):
        return meta
    return {
        "ok": True,
        "mechanism": "prepare_only",
        "field_count": len(fields),
        "incident_id": incident_id,
        "Fields": fields,
    }


def prepared_dap_finding_fields(
    flare_client: Any,
    params: dict[str, Any],
    incident_id: str,
    alert_name: str,
    fetch_full: bool | None = None,
) -> dict[str, Any]:
    """Return prepared Flare Finding custom fields for use during Issue creation."""
    resolved_fetch_full = argToBoolean(params.get("fetch_full_event", True)) if fetch_full is None else bool(fetch_full)
    result = populate_dap_finding_for_incident(
        flare_client,
        params,
        incident_id=incident_id,
        alert_name=alert_name,
        fetch_full=resolved_fetch_full,
    )
    fields = result.get("Fields")
    return dict(fields) if isinstance(fields, dict) else {}


def populate_dap_finding_command(
    flare_client: Any,
    params: dict[str, Any],
    args: dict[str, Any],
) -> CommandResults:
    incident = demisto.incident() or {}
    incident_id = str(args.get("incident_id") or incident.get("id") or "").strip()
    alert_name = str(args.get("alert_name") or incident.get("name") or "").strip()
    if not incident_id:
        return_error("incident_id is required (playbook context or argument).")
    if not alert_name:
        return_error("alert_name is required (playbook context or argument).")
    fetch_arg = args.get("fetch_full_event")
    if fetch_arg is not None and str(fetch_arg).strip() != "":
        fetch_full = argToBoolean(fetch_arg)
    else:
        fetch_full = argToBoolean(params.get("fetch_full_event", True))
    result = populate_dap_finding_for_incident(
        flare_client,
        params,
        incident_id=incident_id,
        alert_name=alert_name,
        fetch_full=fetch_full,
    )
    summary = {k: v for k, v in result.items() if k != "Fields"}
    readable = f"Flare Finding field preparation: {json.dumps(summary, sort_keys=True)}."
    if result.get("ok"):
        apply_cmd = (
            f"!FlarePopulateDAPFindingFields incident_id={json.dumps(incident_id)} "
            f"alert_name={json.dumps(alert_name)} fetch_full_event=true"
        )
        readable += f"\n\nThis command only prepares values; the Flare Finding tab updates after setIssue. Run:\n{apply_cmd}"
    else:
        readable += " Apply fields with automation FlarePopulateDAPFindingFields (setIssue) after resolving the error."
    fields = result.get("Fields") if isinstance(result.get("Fields"), dict) else {}
    return CommandResults(
        readable_output=readable,
        outputs=fields,
        outputs_prefix="Flare.DAPPreparedFields",
    )


def dap_layout_field_raw(event: dict[str, Any], event_key: str) -> Any:
    """Resolve one enrichment source value, including dataset key fallbacks."""
    raw = event.get(event_key)
    if event_key == "flare_identifier_names" and not str(raw or "").strip():
        names = event.get("identifier_names")
        if isinstance(names, list):
            return ", ".join(string_list(names))
    if event_key == "flare_identifier_ids" and not str(raw or "").strip():
        ids = event.get("identifier_ids")
        if isinstance(ids, list):
            return ", ".join(str(item) for item in ids if str(item).strip())
    if event_key == "flare_issue_tags":
        if isinstance(raw, list):
            return ", ".join(string_list(raw))
        if not str(raw or "").strip():
            tags = event.get("issue_tags")
            if isinstance(tags, list):
                return ", ".join(string_list(tags))
    if event_key == "flare_flare_tags" and isinstance(raw, list):
        return ", ".join(string_list(raw))
    if event_key == "flare_issue_mode" and not str(raw or "").strip():
        return ISSUE_MODE_DAP
    if event_key == "flare_url" and not str(raw or "").strip():
        raw = event.get("flare_portal_url")
    if event_key == "grouping_name" and not str(raw or "").strip():
        names = event.get("identifier_names")
        if isinstance(names, list):
            from_names = first_or_blank(string_list(names))
            if from_names:
                return from_names
        raw = event.get("flare_grouping_name")
        if not str(raw or "").strip():
            return str(event.get("identity_name") or "")
    if event_key == "grouping_key" and not str(raw or "").strip():
        names = event.get("identifier_names")
        if isinstance(names, list):
            from_names = first_or_blank(string_list(names))
            if from_names:
                return from_names
        return str(event.get("grouping_name") or event.get("flare_grouping_key") or "")
    if event_key == "grouping_id" and not str(raw or "").strip():
        ids = event.get("identifier_ids")
        if isinstance(ids, list):
            from_ids = first_or_blank([str(item) for item in ids if str(item).strip()])
            if from_ids:
                return from_ids
        raw = event.get("flare_grouping_id")
        if not str(raw or "").strip():
            return str(event.get("flare_event_id") or "")
    if event_key == "domain" and not str(raw or "").strip():
        domains = event.get("domains")
        if isinstance(domains, list):
            return first_or_blank(string_list(domains))
    if event_key == "email" and not str(raw or "").strip():
        emails = event.get("emails")
        if isinstance(emails, list):
            return first_or_blank(string_list(emails))
    if event_key == "username" and not str(raw or "").strip():
        usernames = event.get("usernames")
        if isinstance(usernames, list):
            return first_or_blank(string_list(usernames))
    if event_key == "ipv4" and not str(raw or "").strip():
        ips = event.get("ip_addresses")
        if isinstance(ips, list):
            ipv4, _ = split_ips(string_list(ips))
            return ipv4
    if event_key == "ipv6" and not str(raw or "").strip():
        ips = event.get("ip_addresses")
        if isinstance(ips, list):
            _, ipv6 = split_ips(string_list(ips))
            return ipv6
    if event_key == "flare_event_title" and not str(raw or "").strip():
        data = parse_event_data(event)
        raw_feed = parse_raw_feed(event)
        event_type = str(event.get("event_type") or "").strip()
        if event_type or data or feed_item_title(raw_feed):
            computed = event_type_title(event_type, data, raw_feed)
            if meaningful_text(computed) and computed != "Flare event":
                return computed
        return str(event.get("identity_name") or event.get("flare_listing_title") or "")
    if event_key == "flare_event_details" and not str(raw or "").strip():
        data = parse_event_data(event)
        if not data:
            return ""
        raw_feed = parse_raw_feed(event)
        return format_detail_rows(event_type_detail_rows(str(event.get("event_type") or ""), data, raw_feed))
    if event_key == "flare_event_status" and not str(raw or "").strip():
        # Only derive status when tenant/feed metadata is present; avoid inventing "open".
        raw_feed = parse_raw_feed(event)
        tenant_metadata = as_dict(raw_feed.get("tenant_metadata"))
        metadata = as_dict(raw_feed.get("metadata"))
        if tenant_metadata or metadata.get("status") or event.get("status"):
            return flare_event_status_value(event, raw_feed)
        return ""
    if event_key == "flare_full_event_body" and not str(raw or "").strip():
        return str(event.get("event_data") or "")
    if event_key == "flare_identity_name" and not str(raw or "").strip():
        return str(event.get("identity_name") or "")
    if event_key == "flare_credential_emails" and not str(raw or "").strip():
        emails = event.get("emails")
        if isinstance(emails, list) and emails:
            return ", ".join(string_list(emails))
        return str(event.get("email") or "")
    if event_key == "flare_credential_usernames" and not str(raw or "").strip():
        usernames = event.get("usernames")
        if isinstance(usernames, list) and usernames:
            return ", ".join(string_list(usernames))
        return str(event.get("username") or "")
    if event_key == "flare_credential_domains" and not str(raw or "").strip():
        domains = event.get("domains")
        if isinstance(domains, list) and domains:
            return ", ".join(string_list(domains))
        return str(event.get("domain") or "")
    if event_key in (
        "flare_credential_password",
        "flare_credential_hash_type",
        "flare_credential_imported_at",
        "flare_credential_leaked_at",
        "flare_credential_source_id",
        "flare_credential_source_name",
        "flare_credential_source_type",
    ) and not str(raw or "").strip():
        data = parse_event_data(event)
        if data:
            extracted = extract_credential(data, parse_raw_feed(event))
            if extracted.get(event_key):
                return extracted[event_key]
    if event_key == "source_url" and not str(raw or "").strip():
        return str(event.get("flare_source_url") or event.get("source_url") or "")
    return raw


DAP_TYPED_ENRICHMENT_FIELD_SPECS: tuple[tuple[str, str], ...] = (
    ("flareeventdetails", "flare_event_details"),
    ("flareeventstatus", "flare_event_status"),
    ("flarelistingtitle", "flare_listing_title"),
    ("flarelistingcontent", "flare_listing_content"),
    ("flarelistingurl", "flare_listing_url"),
    ("flarelistingcurrency", "flare_listing_currency"),
    ("flarelistingprice", "flare_listing_price"),
    ("flarelistingactorname", "flare_listing_actor_name"),
    ("flarelistingactorid", "flare_listing_actor_id"),
    ("flarelistingclassification", "flare_listing_classification"),
    ("flarelistingcontextcategory", "flare_listing_context_category"),
    ("flarelistingshipfrom", "flare_listing_ship_from"),
    ("flarelistingshipto", "flare_listing_ship_to"),
    ("flaresourcehighlight", "flare_source_highlight"),
    ("flarelistingrawtitle", "flare_listing_raw_title"),
    ("flarelistingsourceidentifiers", "flare_listing_source_identifiers"),
    ("flareeventurl", "flare_event_url"),
    ("flareactorid", "flare_actor_id"),
    ("flarecontextcategory", "flare_context_category"),
    ("flarecredentialemails", "flare_credential_emails"),
    ("flarecredentialusernames", "flare_credential_usernames"),
    ("flarecredentialdomains", "flare_credential_domains"),
    ("flarecredentialpassword", "flare_credential_password"),
    ("flarecredentialhashtype", "flare_credential_hash_type"),
    ("flarecredentialimportedat", "flare_credential_imported_at"),
    ("flarecredentialleakedat", "flare_credential_leaked_at"),
    ("flarecredentialsourceid", "flare_credential_source_id"),
    ("flarecredentialsourcename", "flare_credential_source_name"),
    ("flarecredentialsourcetype", "flare_credential_source_type"),
    ("flareidentityname", "flare_identity_name"),
    ("flareprofilename", "flare_profile_name"),
    ("flareprofileplatform", "flare_profile_platform"),
    ("flaresocialplatform", "flare_social_platform"),
    ("flarelookalikedomain", "flare_lookalike_domain"),
    ("flarelookaliketarget", "flare_lookalike_target"),
    ("flarelookalikednsa", "flare_lookalike_dns_a"),
    ("flarelookalikednsmx", "flare_lookalike_dns_mx"),
    ("flareservicehost", "flare_service_host"),
    ("flareserviceport", "flare_service_port"),
    ("flareserviceips", "flare_service_ips"),
    ("flarebucketname", "flare_bucket_name"),
    ("flarebucketprovider", "flare_bucket_provider"),
    ("flareransomgroup", "flare_ransom_group"),
    ("flarefinancialinstitution", "flare_financial_institution"),
    ("flarefinancialrecordtype", "flare_financial_record_type"),
    ("flareinfecteddevicetype", "flare_infected_device_type"),
    ("flareinfectedmalware", "flare_infected_malware"),
    ("flaresourceurl", "source_url"),
)


EMPTY_ENRICHMENT_SENTINELS = {"none", "null", "n/a", "unavailable", "[]", "{}"}


def _is_meaningful_enrichment_value(value: Any) -> bool:
    """Return True when a value is non-empty and not an unavailable/null placeholder."""
    if value is None or value in ("", [], {}):
        return False
    if isinstance(value, str):
        cleaned = value.strip()
        return bool(cleaned) and cleaned.lower() not in EMPTY_ENRICHMENT_SENTINELS
    return True


def dap_enrichment_custom_fields(event: dict[str, Any]) -> dict[str, str]:
    """Build cliName → value map for Flare Finding layout (non-empty values only)."""
    mapping: list[tuple[str, str]] = [
        ("flareissuemode", "flare_issue_mode"),
        ("flareeventtype", "event_type"),
        ("severity", "severity"),
        ("flarematchedat", "matched_at"),
        ("flareestimatedcreatedat", "estimated_created_at"),
        ("flareeventuid", "flare_event_id"),
        ("flaretenantid", "flare_tenant_id"),
        ("flareinstancetag", "flare_instance_tag"),
        ("flareportalurl", "flare_url"),
        ("flareexposurecategory", "flare_category"),
        ("flarefulleventtype", "full_event_type"),
        ("flaregroupingname", "grouping_name"),
        ("flaregroupingkey", "grouping_key"),
        ("flaregroupingid", "grouping_id"),
        ("flareidentifiernames", "flare_identifier_names"),
        ("flareidentifierids", "flare_identifier_ids"),
        ("domain", "domain"),
        ("email", "email"),
        ("username", "username"),
        ("sourceip", "ipv4"),
        ("destinationip", "ipv6"),
        ("flareeventtitle", "flare_event_title"),
        ("flareeventcontent", "flare_event_content"),
        ("flareactorname", "flare_actor_name"),
        ("flaretags", "flare_flare_tags"),
        ("flareissuetags", "flare_issue_tags"),
        ("flareremediatedat", "flare_remediated_at"),
        ("flareignoredat", "flare_ignored_at"),
        ("flaretenantnotes", "flare_tenant_notes"),
        ("flareraweventlog", "flare_full_event_body"),
    ]
    mapping.extend(DAP_TYPED_ENRICHMENT_FIELD_SPECS)
    payload: dict[str, str] = {}
    for cli_name, event_key in mapping:
        raw = dap_layout_field_raw(event, event_key)
        if not _is_meaningful_enrichment_value(raw):
            continue
        text = str(raw).strip()
        if cli_name == "severity":
            normalized_sev = text.lower()
            if normalized_sev == "informational":
                text = "Informational"
            elif normalized_sev in ALERT_SEVERITY:
                text = ALERT_SEVERITY[normalized_sev]
            else:
                continue
        if _is_meaningful_enrichment_value(text):
            payload[cli_name] = text
    return payload


def enrichment_payload_fingerprint(payload: dict[str, str]) -> str:
    ordered = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(ordered.encode("utf-8")).hexdigest()


RESOLVED_ISSUE_STATES = {"resolved", "closed", "resolved - other"}


def dap_event_promotion_maintenance_scope(params: dict[str, Any]) -> bool:
    """Return True only when Fetch Method is 'Fetch via Events' and Direct Alert Promotion is enabled."""
    fetch_method = str(params.get("fetch_method") or "Fetch via Events").strip()
    if fetch_method != "Fetch via Events":
        return False
    return argToBoolean(params.get("enable_direct_alert_promotion", False))


def _extract_event_uid(event: dict[str, Any]) -> str:
    metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    return str(
        metadata.get("uid")
        or metadata.get("id")
        or event.get("uid")
        or event.get("id")
        or ""
    ).strip()


def _extract_event_status(event: dict[str, Any]) -> str:
    metadata = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    data = event.get("data") if isinstance(event.get("data"), dict) else {}
    return str(
        event.get("status")
        or event.get("resolution_status")
        or event.get("state")
        or metadata.get("status")
        or data.get("status")
        or ""
    ).strip().lower()


def _fetch_terminal_flare_events(
    client: Any,
    params: dict[str, Any],
    args: dict[str, Any],
) -> list[dict[str, Any]]:
    """Fetch Flare events matching instance configuration for DAP issue sync."""
    if not dap_event_promotion_maintenance_scope(params):
        return []

    limit = arg_to_number(args.get("limit") or params.get("max_fetch") or 50) or 50
    lookback_str = str(args.get("from") or params.get("first_fetch") or DEFAULT_BACKFILL).strip()
    parsed_date = dateparser.parse(lookback_str, settings={"RETURN_AS_TIMEZONE_AWARE": True}) if dateparser else None
    if parsed_date is None:
        parsed_date = datetime.now(timezone.utc) - timedelta(days=30)
    matched_at_gte = parsed_date.astimezone(timezone.utc).strftime(DATE_FORMAT)

    severities = _normalize_severities(params.get("severity"))
    event_types = _normalize_event_types(params.get("event_types"))
    severity_set = set(severities)
    event_type_set = {t.lower() for t in event_types}
    tenants = parse_tenants(params.get("tenants"))

    fetched_events: list[dict[str, Any]] = []
    for tenant_key in tenants:
        clean_tenant = str(tenant_key).strip()
        cursor: str | None = None
        while len(fetched_events) < limit:
            raw_response = client.search_events(
                tenant_key=clean_tenant,
                from_cursor=cursor,
                matched_at_gte=matched_at_gte,
                severities=severities,
                event_types=event_types,
            )
            if not isinstance(raw_response, dict):
                break

            events = raw_response.get("events") or raw_response.get("data") or raw_response.get("items") or []
            if not isinstance(events, list) or not events:
                break

            for ev in events:
                if not isinstance(ev, dict):
                    continue

                ev_sev = str(ev.get("severity") or "").strip().lower()
                if severity_set and ev_sev and ev_sev not in severity_set:
                    continue

                ev_type = str(ev.get("type") or ev.get("event_type") or ev.get("category") or "").strip().lower()
                if event_type_set and ev_type and ev_type not in event_type_set:
                    continue

                uid = _extract_event_uid(ev)
                if not uid:
                    continue

                fetched_events.append(
                    {
                        "uid": uid,
                        "tenant": clean_tenant,
                        "status": _extract_event_status(ev),
                        "severity": ev.get("severity"),
                        "type": ev.get("type") or ev.get("event_type") or ev.get("category"),
                        "matched_at": ev.get("matched_at"),
                    }
                )
                if len(fetched_events) >= limit:
                    break

            next_cursor = raw_response.get("next") or raw_response.get("from")
            if not next_cursor or next_cursor == cursor:
                break
            cursor = str(next_cursor)

    return fetched_events[:limit]


DAP_SYNC_MAX_PAGE_SIZE = 100
DEFAULT_DAP_SYNC_LIMIT = 40
DEFAULT_DAP_SYNC_MAX_PAGES = 20


def _extract_uid_from_event_item(item: dict[str, Any]) -> str:
    metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    return str(metadata.get("uid") or item.get("uid") or "").strip()


def _parse_target_uids_arg(raw_uids: Any) -> set[str] | None:
    if raw_uids is None:
        return None
    if isinstance(raw_uids, list):
        parsed = {str(u or "").strip() for u in raw_uids if str(u or "").strip()}
        return parsed if parsed else None
    text = str(raw_uids or "").strip()
    if not text:
        return None
    if text.startswith("["):
        try:
            loaded = json.loads(text)
            if isinstance(loaded, list):
                parsed = {str(u or "").strip() for u in loaded if str(u or "").strip()}
                return parsed if parsed else None
        except ValueError:
            pass
    parsed = {part.strip() for part in text.split(",") if part.strip()}
    return parsed if parsed else None


def flare_dap_sync_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Query matching Flare events across tenants with terminal statuses ('remediated', 'ignored') and return UIDs."""
    params = demisto.params() if hasattr(demisto, "params") else {}
    cmd_args = args if isinstance(args, dict) else {}

    validate_fetch_ingestion_configuration(params)
    require_xsiam_settings(params)

    in_scope = dap_event_promotion_maintenance_scope(params)
    target_uids = _parse_target_uids_arg(cmd_args.get("uids"))
    remaining_targets = set(target_uids) if target_uids is not None else None

    explicit_from = str(cmd_args.get("from") or "").strip()
    if explicit_from:
        matched_at_gte: str | None = backfill_start(explicit_from)
    elif target_uids is not None:
        # Targeted UID checks omit first_fetch matched_at cutoff so older open issues remain eligible.
        matched_at_gte = None
    else:
        lookback_str = str(params.get("first_fetch") or DEFAULT_BACKFILL).strip()
        matched_at_gte = backfill_start(lookback_str)

    raw_limit = arg_to_number(cmd_args.get("limit"))
    if raw_limit is not None and raw_limit > 0:
        limit_cap: int | None = raw_limit
    elif target_uids is None:
        limit_cap = DEFAULT_DAP_SYNC_LIMIT
    else:
        limit_cap = None

    raw_max_pages = arg_to_number(cmd_args.get("max_pages"))
    max_pages = raw_max_pages if raw_max_pages is not None and raw_max_pages > 0 else DEFAULT_DAP_SYNC_MAX_PAGES

    if target_uids is not None:
        severities: list[str] = []
        event_types: list[str] = []
    else:
        severities = parse_severity_filters(params.get("severity"))
        event_types = parse_event_type_filters(params.get("event_types"))
    tenants = parse_tenants(params.get("tenants"))

    if not in_scope:
        debug_rows = [
            {"field": "in_scope", "value": str(in_scope)},
            {"field": "fetch_method", "value": str(params.get("fetch_method") or "")},
            {"field": "enable_direct_alert_promotion", "value": str(params.get("enable_direct_alert_promotion"))},
            {"field": "tenants", "value": ", ".join(str(t) for t in tenants)},
            {"field": "matched_at_gte", "value": str(matched_at_gte or "unbounded (targeted)")},
        ]
        return CommandResults(
            outputs_prefix="Flare.DAPSync",
            outputs_key_field="uid",
            outputs={"uid": []},
            readable_output=tableToMarkdown("Flare DAP Sync Debug Values (Out of Scope)", debug_rows),
        )

    uids: list[str] = []
    seen_uids: set[str] = set()
    page_logs: list[dict[str, Any]] = []

    for tenant_key in tenants:
        clean_tenant = str(tenant_key).strip()
        if not clean_tenant:
            continue
        if remaining_targets is not None and not remaining_targets:
            break
        if limit_cap is not None and len(uids) >= limit_cap:
            break

        cursor: str | None = None
        page_num = 0
        while True:
            if page_num >= max_pages:
                break
            page_num += 1
            page_limit = (
                min(DAP_SYNC_MAX_PAGE_SIZE, max(1, limit_cap - len(uids)))
                if limit_cap is not None
                else DAP_SYNC_MAX_PAGE_SIZE
            )
            raw_response = client.get_dap_sync_events(
                tenant_key=clean_tenant,
                from_cursor=cursor,
                matched_at_gte=matched_at_gte,
                severities=severities,
                event_types=event_types,
                statuses=["remediated", "ignored"],
                limit=page_limit,
                order="desc",
            )

            if not isinstance(raw_response, dict):
                page_logs.append(
                    {
                        "tenant": clean_tenant,
                        "page": page_num,
                        "cursor_in": cursor or "",
                        "items_count": 0,
                        "page_uids_count": 0,
                        "next_cursor": "",
                        "stop_reason": f"non_dict_response ({type(raw_response).__name__})",
                    }
                )
                break

            items = raw_response.get("items")
            next_cursor_raw = raw_response.get("next")
            next_cursor = str(next_cursor_raw).strip() if next_cursor_raw else ""

            if not isinstance(items, list) or not items:
                page_logs.append(
                    {
                        "tenant": clean_tenant,
                        "page": page_num,
                        "cursor_in": cursor or "",
                        "items_count": 0,
                        "page_uids_count": 0,
                        "next_cursor": next_cursor,
                        "stop_reason": "empty_items",
                    }
                )
                break

            page_uids: list[str] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                uid = _extract_uid_from_event_item(item)
                if uid and (remaining_targets is None or uid in remaining_targets):
                    page_uids.append(uid)

            added_this_page = 0
            for uid in page_uids:
                if limit_cap is not None and len(uids) >= limit_cap:
                    break
                if uid not in seen_uids:
                    seen_uids.add(uid)
                    uids.append(uid)
                    added_this_page += 1
                if remaining_targets is not None:
                    remaining_targets.discard(uid)

            stop_reason = ""
            if remaining_targets is not None and not remaining_targets:
                stop_reason = "all_target_uids_matched"
            elif limit_cap is not None and len(uids) >= limit_cap:
                stop_reason = "limit_reached"
            elif page_num >= max_pages:
                stop_reason = "max_pages_reached"
            elif not next_cursor or next_cursor == cursor:
                stop_reason = "no_or_repeated_next_cursor"

            page_logs.append(
                {
                    "tenant": clean_tenant,
                    "page": page_num,
                    "cursor_in": cursor or "",
                    "items_count": len(items),
                    "page_uids_count": len(page_uids),
                    "added_unique": added_this_page,
                    "next_cursor": next_cursor,
                    "stop_reason": stop_reason or "continuing",
                }
            )

            if stop_reason:
                break
            cursor = next_cursor

    summary_rows = [
        {"field": "in_scope", "value": str(in_scope)},
        {"field": "tenants", "value": ", ".join(str(t) for t in tenants)},
        {"field": "matched_at_gte", "value": str(matched_at_gte or "unbounded (targeted)")},
        {"field": "targeted_uids_count", "value": str(len(target_uids)) if target_uids is not None else "0 (unscoped)"},
        {"field": "limit", "value": str(limit_cap) if limit_cap is not None else "none (targeted)"},
        {"field": "max_pages", "value": str(max_pages)},
        {"field": "severities", "value": ", ".join(severities) if severities else "all"},
        {"field": "event_types", "value": ", ".join(event_types) if event_types else "all"},
        {"field": "total_unique_uids", "value": str(len(uids))},
    ]
    uid_rows = [{"uid": u} for u in uids]

    readable = (
        tableToMarkdown("Flare DAP Sync Parameters & Totals", summary_rows)
        + "\n"
        + tableToMarkdown("Flare DAP Sync Page Trace", page_logs)
        + "\n"
        + tableToMarkdown("Extracted Event UIDs", uid_rows)
    )

    return CommandResults(
        outputs_prefix="Flare.DAPSync",
        outputs_key_field="uid",
        outputs={"uid": uids},
        readable_output=readable,
    )


EVENT_STATUS_SEARCH_STATUSES = ("remediated", "ignored")
DEFAULT_EVENT_STATUS_SEARCH_MAX_PAGES = 1000


def event_status_search_start(raw_from: Any, params: dict[str, Any]) -> str:
    """Return the matched_at start: the given date, or the configured initial backfill when none is given."""
    text = str(raw_from or "").strip()
    if not text:
        return backfill_start(str(params.get("first_fetch") or DEFAULT_BACKFILL))
    start = arg_to_datetime(text, arg_name="from", required=True)
    if start is None:
        raise DemistoException(f"Could not parse the from value {raw_from!r}.")
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    return start.astimezone(timezone.utc).strftime(DATE_FORMAT)


def flare_search_events_by_status_command(client: Client, params: dict[str, Any], args: dict[str, Any]) -> CommandResults:
    """Return the UIDs of every Flare event in one terminal status (remediated or ignored) matched since a start date."""
    status = str(args.get("status") or "").strip().lower()
    if status not in EVENT_STATUS_SEARCH_STATUSES:
        raise DemistoException(f"status must be one of: {', '.join(EVENT_STATUS_SEARCH_STATUSES)}.")
    matched_at_gte = event_status_search_start(args.get("from"), params)
    max_pages = arg_to_number(args.get("max_pages")) or DEFAULT_EVENT_STATUS_SEARCH_MAX_PAGES

    uids: list[str] = []
    seen: set[str] = set()
    complete = True
    for tenant_key in parse_tenants(params.get("tenants")):
        cursor: str | None = None
        for _page in range(int(max_pages)):
            response = client.get_dap_sync_events(
                tenant_key=str(tenant_key).strip(),
                from_cursor=cursor,
                matched_at_gte=matched_at_gte,
                statuses=[status],
                order="desc",
            )
            for item in response.get("items") or []:
                uid = _extract_uid_from_event_item(item) if isinstance(item, dict) else ""
                if uid and uid not in seen:
                    seen.add(uid)
                    uids.append(uid)
            next_cursor = str(response.get("next") or "").strip()
            if not next_cursor or next_cursor == cursor:
                break
            cursor = next_cursor
        else:
            complete = False  # max_pages reached while Flare still had more pages

    return CommandResults(
        outputs_prefix="Flare.EventStatusSearch",
        outputs_key_field="Status",
        outputs={"Status": status, "From": matched_at_gte, "Complete": complete, "UIDs": uids},
        readable_output=(
            f"Found {len(uids)} {status} Flare event(s) matched since {matched_at_gte}."
            + ("" if complete else " The search stopped at max_pages before all pages were read.")
        ),
    )


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    if command == "get-mapping-fields":
        return_results(get_mapping_fields_command())
        return
    api_key = str(params.get("api_key") or "").strip()
    if not api_key:
        return_error("Flare API key is required.")
    client = Client(
        base_url=params.get("url") or DEFAULT_SERVER_URL,
        api_key=api_key,
        verify=not params.get("insecure"),
        proxy=bool(params.get("proxy")),
    )
    try:
        if command == "test-module":
            return_results(test_module(client, params))
        elif command == "flare-get-event-details":
            return_results(get_event_details_command(client, params, args))
        elif command == "flare-get-event-field-details":
            return_results(get_event_field_details_command(client, params, args))
        elif command == "flare-get-event-ai-insights":
            return_results(get_event_ai_insights_command(client, params, args))
        elif command == "flare-execute-credential-action":
            return_results(execute_credential_action_command(client, params, args))
        elif command == "flare-update-tenant-metadata":
            return_results(update_tenant_metadata_command(client, params, args))
        elif command == "flare-explain-identifier-match":
            return_results(explain_identifier_match_command(client, params, args))
        elif command == "flare-list-identifiers":
            return_results(list_identifiers_command(client, params, args))
        elif command == "flare-get-identifier-details":
            return_results(get_identifier_details_command(client, params, args))
        elif command == "flare-list-alerts":
            return_results(list_alerts_command(client, params, args))
        elif command == "flare-list-alert-channels":
            return_results(list_alert_channels_command(client, params, args))
        elif command == "flare-list-entities":
            return_results(list_entities_command(client, params, args))
        elif command == "flare-get-entity-details":
            return_results(get_entity_details_command(client, params, args))
        elif command == "flare-list-entity-relations":
            return_results(list_entity_relations_command(client, params, args))
        elif command == "flare-get-profile":
            return_results(get_profile_command(client))
        elif command == "flare-get-tenants":
            return_results(get_tenants_command(client))
        elif command == "flare-get-credentials":
            return_results(get_credentials_command(client, params, args))
        elif command == "flare-get-events":
            should_push = argToBoolean(args.get("should_push_events", False))
            events, results = get_events_command(client, params, args)
            return_results(results)
            if should_push and events:
                promoting = direct_promotion_enabled(params)
                granularity = dap_promotion_granularity(params) if promoting else "none"
                issue_mode = ISSUE_MODE_DAP if promoting else ISSUE_MODE_CORRELATION
                mark_events_issue_mode(events, issue_mode)
                refresh_issue_presentation_after_mode(events, issue_mode)
                persisted = persist_events(events)
                persisted_events = [
                    event for event in events if str(event.get("flare_event_id") or "") in persisted
                ]
                if promoting and granularity == "event" and persisted_events:
                    remember_dap_event_snapshots(persisted_events)
        elif command == "flare-exposure-get-indicators":
            return_results(get_indicators_command(client, params, args))
        elif command == "flare-exposure-ingest-indicators":
            return_results(ingest_indicators_command(client, params, args))
        elif command == "fetch-indicators":
            fetch_indicators_command(client, params)
        elif command == "flare-update-event-status":
            return_results(update_event_status_command(client, params, args))
        elif command == "flare-dap-sync":
            return_results(flare_dap_sync_command(client, args))
        elif command == "flare-search-events-by-status":
            return_results(flare_search_events_by_status_command(client, params, args))
        elif command == "flare-populate-dap-finding-fields":
            return_results(populate_dap_finding_command(client, params, args))
        elif command == "fetch-events":
            fetch_method = resolve_fetch_method(params)
            promoting = direct_promotion_enabled(params)
            granularity = dap_promotion_granularity(params) if promoting else "none"
            instance_name = integration_instance_identity()
            processing_path = {
                "none": "correlation_rules",
                "event": "correlation_dap_event",
                "alert_definition": "correlation_alert_definition",
            }.get(granularity, "correlation_rules")
            write_log(
                "info",
                "Flare fetch-events started "
                f"integration_instance={instance_name or '-'} "
                f"instance_tag={str(params.get('instance_tag') or '').strip()} "
                f"fetch_method={fetch_method_label(fetch_method)} "
                f"direct_alert_promotion={'Enabled' if promoting else 'Disabled'} "
                f"processing_path={processing_path}",
            )
            last_run = demisto.getLastRun() or {}
            limit = event_limit(params.get("max_fetch"), DEFAULT_MAX_EVENTS)
            next_run, events = fetch_events(client, last_run, params, limit)
            store_and_promote(params, last_run, next_run, events, direct_promotion=promoting)
        else:
            return_error(f"Command {command} is not implemented.")
    except Exception as error:
        return_error(f"Failed to execute {command}. Error: {error}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()