Flare exposure event collector and threat intelligence integration for Cortex XSIAM.
This integration uses the Flare Firework v4 API and writes events to `flare_events_raw` (vendor: `flare`, product: `events`).

## Configure Flare on Cortex XSIAM

1. Navigate to **Settings** > **Configurations** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for **Flare**.
3. Click **Add instance** and configure the parameters below:

    | **Parameter** | **Description** | **Default** | **Required** |
    | --- | --- | --- | --- |
    | Instance tag | Text written onto every event as `flare_instance_tag` and carried to issues for filtering. | — | False |
    | Server URL | Flare API base URL. | `https://api.flare.io` | False |
    | API Key | Flare API key from your Flare profile page (exchanged via `POST /tokens/generate`). | — | True |
    | Flare tenants | Comma-separated numeric tenant IDs. Leave empty to use the API key's default tenant. | — | False |
    | Fetch Method | `Fetch via Events` (tenant feed using instance severity/category filters) or `Fetch via Alerts` (saved Flare alert definitions using each definition's own categories and severities). | `Fetch via Events` | False |
    | Enable Direct Alert Promotion | Tags ingested rows with `flare_issue_mode=dap` so pack DAP correlation rules (`Flare - Event` or `Flare - Alert`) open issues instead of identifier-grouped correlation rules. | `false` | False |
    | Enable Status Write-back - Auto Closure/Remediation | Not used by event fetch. Outbound remediation can be run on demand via `flare-update-event-status`. | `false` | False |
    | Flare severity | Severities to ingest (`Info`, `Low`, `Medium`, `High`, `Critical`). Empty ingests all. | All | False |
    | Flare category | Flare categories/subtypes (19 selectable entries such as `illicit_networks.listing`, `open_web.paste`, `leaks.valid_credential`, `lookalike_discovery.lookalike_discovery`). Empty ingests all. | All | False |
    | Initial backfill | First-fetch window (1–180 days, e.g., `7 days`, `30 days`). | `30 days` | False |
    | Maximum number of events per fetch | Upper bound per fetch cycle across all tenants (10–500). | `50` | False |
    | Events Fetch Interval | Minutes between scheduled event fetches. | `15` | False |
    | Fetch full event | When enabled, enriches each feed event with `GET /firework/v4/events/` and stores the `data` block (`event_data`) and typed fields. | `false` | False |
    | Fetch indicators | Enables scheduled indicator ingestion into XSIAM Threat Intelligence Management. | `false` | False |
    | Indicator Reputation | Reputation applied to indicators from this instance (`None`, `Good`, `Suspicious`, `Bad`). | Not set | False |
    | Source Reliability | Reliability rating of the indicator feed (`A`–`F`). | `F - Reliability cannot be judged` | True |
    | Feed Expiration Policy / Interval | Indicator expiration policy (`indicatorType`, `never`, `interval`, `suddenDeath`) and interval in minutes. | `indicatorType` / `20160` | False |
    | Feed Fetch Interval | Minutes between indicator fetches (independent of event fetch interval). | `720` | False |
    | Bypass exclusion list | When enabled, ignores the indicator exclusion list. | `false` | False |
    | Tags | Comma-separated tags added to imported indicators. | — | False |
    | Indicator initial time | First-fetch window for indicators (1–180 days). | `30 days` | False |
    | Trust any certificate (not secure) | Skip TLS certificate verification. | `false` | False |
    | Use system proxy settings | Route requests through the XSIAM system proxy. | `false` | False |
    | Classifier / Mapper (incoming) | Packaged defaults are `Flare_Exposure_Classifier` and `Flare_Incoming_Mapper`. Keep defaults. | Pack defaults | False |

4. Click **Test** to validate the Flare API key, tenant access, and fetch configuration.

---

## Ingestion Modes & Data Storage

### Fetch via Events
Exchanges the API key at `POST /tokens/generate` and polls `POST /firework/v4/events/tenant/_search` with the instance's severity and category filters. When **Fetch full event** is enabled, each event is enriched via `GET /firework/v4/events/?uid=` and its `data` block is stored in `event_data` along with event-type-specific extracted fields (21 supported event types).

### Fetch via Alerts
Lists saved alert definitions via `GET /firework/v4/alerts/`, skips disabled alerts, and searches `POST /firework/v4/events/tenant/_search` per category using each alert definition's own categories (`search_types`) and severities (`risks` `1`–`5`). Instance severity/category filters are not sent. Each stored event records `flare_alert_id`/`flare_alert_name` (and `flare_alert_ids`/`flare_alert_names` when multiple alerts match the same UID). Each category maintains an independent checkpoint.

### Checkpointing & Deduplication
- Checkpoints advance only after successful dataset persistence, retaining UIDs handled at the latest `matched_at` timestamp so same-timestamp events are not skipped.
- A single event failure does not drop other events on the page; failed events remain retryable while succeeding events are tracked (up to 2,000 recent UIDs per instance in integration context).
- Changing severity or category filters resets the tenant feed cursor to start from the current time rather than replaying historical backfill.
- **Note on sensitive fields**: Raw event/profile/credential API payloads are returned as provided by Flare (`strip_secrets` is not applied in the current implementation).

---

## Correlation Rules & DAP Workflows

### Correlation Mode (`Enable Direct Alert Promotion` unchecked)
Events are written with `flare_issue_mode=correlation`. Eight scheduled correlation rules (4 severity rules: `Flare - Critical Events`, `Flare - High Events`, `Flare - Medium`, `Flare - Low and Info Events`; and 4 category rules: `Flare - Open Web Events`, `Flare - Illicit Network Events`, `Flare - Leaked Credentials Events`, `Flare - Look-alike Domain Events`) run every 10 minutes over a 24-hour window, excluding rows where `xdm.event.outcome = "dap"`. Events sharing a Flare identifier (`xdm.target.resource.name` / `grouping_name`) and instance tag are grouped into one issue with 24-hour suppression.

### Direct Alert Promotion (`Enable Direct Alert Promotion` checked)
Events are written to `flare_events_raw` with `flare_issue_mode=dap` (`xdm.event.outcome = "dap"`). Issues are opened by scheduled correlation rules rather than `create_alert` during fetch:
- **Fetch via Events + DAP**: Enable **`Flare - Event`** (`FlareExposure_FlareEvent.yml`), which opens one issue per `xdm.event.id` and `xdm.observer.name` (`Flare - Event - <instance> - <uid>`) with user-defined severity (`flare_severity`).
- **Fetch via Alerts + DAP**: Enable **`Flare - Alert`** (`FlareExposure_FlareAlert.yml`), which opens one issue per `flare_alert_id` and `xdm.observer.name`.

### Flare Finding Field Enrichment (DAP)
Because integration commands cannot call `setIssue`, DAP field population uses a two-step workflow:
1. **`Flare - Event` correlation rule / `Flare Finding Field Population` trigger** runs the **`Flare - Issue Finding Enrichment`** playbook.
2. The playbook executes **`FlarePopulateDAPFindingFields`**, which calls `flare-populate-dap-finding-fields` (reading the cached integration snapshot or falling back to `GET /firework/v4/events/`), normalizes `severity`, preserves correlation `username`, skips already-populated fields, and writes remaining fields via `setIssue`.
3. **`Flare_Event_Layout_Rule`** applies the **`Flare_Event`** layout (**Flare Finding** tab) when `alert_name` contains `Flare - Event` and `alert_description` contains `Flare Issue Mode: Direct Alert Promotion (dap)`.

---

## Threat Intelligence Management (TIM)

When **Fetch indicators** is enabled (or via `flare-exposure-ingest-indicators`), the integration queries `POST /firework/v4/entities/global/_search` (`filters.types = ["indicator"]`, `filters.updated_at.gte`) and submits parsed STIX observables via `demisto.createIndicators`.
- Supported XSIAM indicator types: `Domain` (tagged `Flare-Lookalike`), `URL`, `Email`, `IP`, `CIDR`, `IPv6`, `IPv6CIDR`, `File`, `ssdeep`, `Account`, `ASN`, `Mutex`, `Registry Key`, `Software`, `X509 Certificate`.
- Unsupported observable types (`artifact`, `directory`, `email-message`, `mac-addr`, `network-traffic`, `process`) are skipped and reported without failing other observables in the same entity.
- TIM checkpointing (`tim_sync.entity_updated_at`) is stored in integration context independently of the event `lastRun` cursor.
- Importing indicators does not block traffic or files; enforcement requires an External Dynamic List / Generic Export Indicators policy outside this pack.

---

## Commands

### Event & Account Commands

| **Command** | **Description** | **Key Arguments** | **Context Prefix** |
| --- | --- | --- | --- |
| `flare-get-events` | On-demand event fetch (does not move scheduled cursor). | `should_push_events` (required), `limit` (default `10`), `from` | — |
| `flare-search-events-by-status` | Returns the UIDs of Remediated or Ignored events matched since a start date (defaults to the initial backfill). | `status` (required), `from`, `max_pages` | `Flare.EventStatusSearch` |
| `flare-get-event-details` | Retrieves full raw Flare event details. | `event_id` (required; also accepts `event_uid`) | `Flare.Event` |
| `flare-get-event-field-details` | Expands nested field arrays/details on an event. | `event_uid` (required), `field_path` (required), `tenant` | `Flare.EventFieldDetails` |
| `flare-get-event-ai-insights` | Retrieves AI-generated summary/analysis for an event (`<index>/<source>/<id>`). | `event_uid` (required) | `Flare.EventAIInsights` |
| `flare-get-profile` | Retrieves the Flare account profile for the API key. | — | `Flare.Profile` |
| `flare-get-tenants` | Lists Flare tenants accessible by the API key. | — | `Flare.Tenant` |
| `flare-get-credentials` | Retrieves one page of leaked credentials for a tenant. | `tenant_id`, `limit` (1–100, default `20`), `from` | `Flare.Credential` |
| `get-mapping-fields` | Returns mappable fields for `Flare Issue` and supported indicator types. | — | — |

### Remediation, Triage & DAP Commands

| **Command** | **Description** | **Key Arguments** | **Context Prefix** |
| --- | --- | --- | --- |
| `flare-update-event-status` | Marks Flare event(s) remediated by `event_id` (CSV) or XSIAM `case_id`. | `event_id`, `case_id` | — |
| `flare-execute-credential-action` | Executes lifecycle actions on leaked credential IDs. | `action_type` (required), `credential_ids` (required), `tenant` | `Flare.CredentialAction` |
| `flare-update-tenant-metadata` | Updates severity, tags, or notes on a Flare event. | `event_uid` (required), `severity`, `tags`, `notes`, `tenant` | `Flare.EventTenantMetadata` |
| `flare-explain-identifier-match` | Explains why an event matched a monitored identifier. | `event_uid` (required), `identifier_id` (required), `tenant` | `Flare.IdentifierExplanation` |
| `flare-populate-dap-finding-fields` | Prepares Flare Finding field values from snapshot or full-event API (does not call `setIssue`; pair with `FlarePopulateDAPFindingFields`). | `incident_id`, `alert_name`, `fetch_full_event` (default `true`) | `Flare.DAPPreparedFields` |
| `flare-dap-sync` | Queries Flare for terminal (`remediated`/`ignored`) event UIDs in DAP scope. | `limit` (default `40`), `from`, `uids` | `Flare.DAPSync` |

### Identifier, Alert & Entity Commands

| **Command** | **Description** | **Key Arguments** | **Context Prefix** |
| --- | --- | --- | --- |
| `flare-list-identifiers` | Lists tenant-monitored identifiers. | `type`, `status`, `limit`, `offset`, `tenant` | `Flare.Identifiers` |
| `flare-get-identifier-details` | Retrieves full metadata and scope for an identifier. | `identifier_id` (required), `tenant` | `Flare.Identifier` |
| `flare-list-alerts` | Lists configured Flare alert rules. | `limit`, `offset`, `tenant` | `Flare.Alerts` |
| `flare-list-alert-channels` | Lists notification channels (Slack, Email, Webhook, Jira, Teams). | `type`, `tenant` | `Flare.AlertChannels` |
| `flare-list-entities` | Searches threat entities (actors, malware, infrastructure, ransomware). | `tenant_id`, `type`, `query`, `limit`, `offset`, `tenant` | `Flare.Entities` |
| `flare-get-entity-details` | Retrieves full profile metadata for a threat entity. | `entity_id` (required), `tenant` | `Flare.Entity` |
| `flare-list-entity-relations` | Retrieves graph relationships linked to a threat entity. | `entity_id` (required), `relation_types`, `tenant` | `Flare.EntityRelations` |

### Indicator (TIM) Commands

| **Command** | **Description** | **Key Arguments** | **Context Prefix** |
| --- | --- | --- | --- |
| `flare-exposure-get-indicators` | Previews indicators from Global Entity Search without importing or advancing checkpoint. | `limit` (default `50`, max `200`) | `FlareExposure.TIM`, `FlareExposure.Indicator`, `FlareExposure.TIMRejection` |
| `flare-exposure-ingest-indicators` | Imports indicators from Global Entity Search into XSIAM TIM and advances checkpoint on success. | — | `FlareExposure.TIM`, `FlareExposure.TIMRejection` |

#### Command Examples
```text
!flare-get-events should_push_events=false limit=10 from="7 days"
!flare-get-event-details event_id="listing/alphabet_market/example_uid"
!flare-update-event-status event_id="listing/alphabet_market/example_uid"
!flare-exposure-get-indicators limit=50
!flare-exposure-ingest-indicators
```

---

## Troubleshooting

- **No issues opened in DAP mode**: Verify `Enable Direct Alert Promotion` is checked on the integration instance and that `Flare - Event` (for Fetch via Events) or `Flare - Alert` (for Fetch via Alerts) correlation rule is enabled.
- **Flare Finding tab fields are empty on a `Flare - Event` issue**: Confirm the `Flare Finding Field Population` trigger is active and run `!FlarePopulateDAPFindingFields incident_id=<id> alert_name="<issue name>" fetch_full_event=true`.
- **`flare-dap-sync` returns empty UIDs**: `flare-dap-sync` only runs when `Fetch Method` is `Fetch via Events` and `Enable Direct Alert Promotion` is enabled on the target instance.
- **Case-closure write-back (`case_id`) fails**: `flare-update-event-status` with `case_id` requires Cortex XSIAM API credentials (`xsiam_url`, `xsiam_api_key`, `xsiam_api_key_id`) which are currently commented out in `FlareExposureEventCollector.yml`; for issue-level write-back without Cortex API credentials, use `flare-execute-event-action` or `flare-update-event-status event_id=<uid>`.
- **Fetch timeout on high-volume instances**: Lower `Maximum number of events per fetch` (e.g., `50`–`100`) or disable `Fetch full event` if per-event enrichment latency causes fetch timeouts.
