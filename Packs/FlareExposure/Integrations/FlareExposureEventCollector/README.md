Flare exposure event collector and threat intelligence integration for Cortex XSIAM.
This integration uses the Flare Firework v4 API and writes events to `flare_events_raw` (vendor: `flare`, product: `events`).

## Configure Flare on Cortex XSIAM

1. Navigate to **Settings** > **Configurations** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for **Flare**.
3. Click **Add instance** and configure the parameters below:

    | **Parameter** | **Description** | **Default** | **Required** |
    | --- | --- | --- | --- |
    | Instance tag | Unique label written onto every event as `flare_instance_tag` and carried to issues for filtering. Write-back uses this tag to select the Flare instance that collected the issue. Use a different tag on each Flare instance. | — | True |
    | Server URL | Flare API base URL. | `https://api.flare.io` | False |
    | API Key | Flare API key from your Flare profile page (exchanged via `POST /tokens/generate`). | — | True |
    | Flare tenants | Comma-separated numeric tenant IDs. Leave empty to use the API key's default tenant. | — | False |
    | Fetch Method | `Fetch via Events` (tenant feed using instance severity/category filters) or `Fetch via Alerts` (saved Flare alert definitions using each definition's own categories and severities). | `Fetch via Events` | False |
    | Enable Direct Alert Promotion | Tags ingested rows with `flare_issue_mode=dap` so pack DAP correlation rules (`Flare - Event` or `Flare - Alert`) open issues instead of identifier-grouped correlation rules. | `false` | False |
    | Enable Status Write-back - Auto Closure/Remediation | When enabled, resolving a Flare issue can mark its contributing Flare events as remediated. Attach `FlareIssueClosureWriteback` to the issue Status field. Event fetch does not use this setting. | `false` | False |
    | Flare severity | Severities to collect (`Critical`, `High`, `Medium`, `Low`, `Info`). Select at least one when Fetch events is enabled. | None | False |
    | Flare category | Exposure categories and subtypes to collect (19 options). Select at least one when Fetch events is enabled. | None | False |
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

4. Click **Test** to validate the Instance tag, Flare API key, tenant access, and fetch configuration.
5. Enable only the correlation rules that match the chosen mode. Overlapping rules can open duplicate issues.
6. Changing **Flare severity** or **Flare category** on an active instance restarts feed collection from the current time. It does not replay the historical backfill.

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
3. **`Flare_Event_Layout_Rule`** applies the **`Flare_Event`** layout when `alert_name` contains `Flare - Event` and `alert_description` contains `Direct Alert Promotion`. Blank fields stay hidden.

## View and investigate

Cortex XSIAM opens Flare issues. It does not create cases directly. XSIAM may group related issues into a case when they share an identifier or another entity.

1. Open the issue under **Cases & Issues > Issues**.
2. Check the issue description for the issue mode, identifier, instance, severity, and event count.
3. On a **Flare - Event** issue, open the **Flare Finding** tab.
4. Use the drill-down or investigation query to inspect the matching rows in `flare_events_raw`.
5. Use the Flare portal URL, when present, to open the event in Flare.

Query collected events even when no rule has opened an issue:

```xql
dataset = flare_events_raw
| sort desc _time
| limit 100
```

```xql
dataset = flare_events_raw
| filter severity in ("Critical", "High")
| sort desc _time
| limit 100
```

### Issue severity

| Correlation rule | XSIAM issue severity |
| --- | --- |
| Flare - Critical Events | Critical |
| Flare - High Events | High |
| Flare - Medium | Medium |
| Flare - Low and Info Events | Low if the group contains any Low event. Informational if the group contains only Info events. |
| Flare - Open Web Events, Flare - Illicit Network Events, Flare - Leaked Credentials Events, Flare - Look-alike Domain Events | User-defined from the highest Flare severity in the group. The same value is written in the issue description. |
| Flare - Event | User-defined from the event severity: Critical, High, Medium, Low, or Informational. |
| Flare - Alert | User-defined from the highest Flare severity in the group. The issue description records that value as `Highest event severity`. |

### Exposure categories

The instance offers 19 category options:

- **Illicit Networks**: Market, Forum Posts, Blog Posts, Profiles, Chats, Ransom Leaks, Infected Devices, Financial Data
- **Open Web**: Pastes, Web Accounts, Source Code, Google, Hosts, Buckets
- **Leaked Credentials**: Leaks, Valid Credentials, Invalid Credentials, Mitigated Credentials
- **Look-alike Domains**: Look-alike Domains

### Evidence

- **Always collected**: event UID, severity, category and type, matched identifiers, extracted observables (domain, email, username, IP, URL), match timestamp, and Flare portal URL.
- **Fetch full event**: adds event title, content, threat actor, source highlight, tags, tenant notes, remediation and ignore timestamps, and the raw event log.

### Flare Finding layout

The layout tabs are **Legacy Summary**, **Flare Finding**, and **War Room**. The **Flare Finding** tab contains:

- **Overview**: Flare Issue Mode, Event Type, Exposure Category, Full Event Type, Severity, Event Status, Matched At, Estimated Created At, Event UID, Tenant ID, Instance Tag, and Flare Portal URL.
- **Identifiers and Observables**: Grouping Name, Grouping Key, Grouping ID, identifier names and IDs, Domain, Email, Username, Source IP, and Destination IP.
- **Event Details and Raw Log**: Flare Raw Event Log.
- **Tags and Metadata**: Flare Tags, Issue Tags, Remediated At, Ignored At, and Tenant Notes.
- **Event-Type Details**: event title, content, actor, and the other fields for that event type.

## Status write-back

When **Enable Status Write-back - Auto Closure/Remediation** is on and `FlareIssueClosureWriteback` is attached to the issue **Status** field, changing a Flare issue to a status that contains `resolved` marks its contributing Flare events as remediated on the Flare instance that collected them.

1. Enable the write-back setting on the Flare integration instance.
2. Set a unique **Instance tag** on each Flare instance. Write-back uses that tag (`xdm.observer.name` on the contributing events) to select the instance.
3. In **Settings > Configurations > Object Setup > Issues > Fields**, open the **Status** field and set the field-change script to `FlareIssueClosureWriteback`.
4. Resolve the issue. The War Room shows `Flare.StatusWriteback` with `IssueID`, `SucceededUIDs`, `FailedUIDs`, and `Errors`.

---

## Threat Intelligence Management (TIM)

When **Fetch indicators** is enabled (or via `flare-exposure-ingest-indicators`), the integration queries `POST /firework/v4/entities/global/_search` (`filters.types = ["indicator"]`, `filters.updated_at.gte`) and submits parsed STIX observables via `demisto.createIndicators`.

- Supported XSIAM indicator types: `Domain` (tagged `Flare-Lookalike`), `URL`, `Email`, `IP`, `CIDR`, `IPv6`, `IPv6CIDR`, `File`, `ssdeep`, `Account`, `ASN`, `Mutex`, `Registry Key`, `Software`, `X509 Certificate`.
- Unsupported observable types (`artifact`, `directory`, `email-message`, `mac-addr`, `network-traffic`, `process`) are skipped and reported without failing other observables in the same entity.
- TIM checkpointing (`tim_sync.entity_updated_at`) is stored in integration context independently of the event `lastRun` cursor.
- Importing indicators does not block traffic or files; enforcement requires an External Dynamic List / Generic Export Indicators policy outside this pack.

---

## Commands

`fetch-events` and `fetch-indicators` are the scheduled collectors. They are not run from the War Room. `test-module` validates the API key and fetch settings.

### Event and account commands

| **Command** | **Description** | **Arguments** | **Context** |
| --- | --- | --- | --- |
| `flare-get-events` | Reads Flare events on demand. Does not move the scheduled fetch cursor. | `should_push_events` (required, default `false`): `true` stores the events in XSIAM. `limit` (default `10`). `from` (for example `12 hours` or `7 days`; defaults to the instance backfill). | War Room table only |
| `flare-get-event-details` | Retrieves one Flare event, including its data block. | `event_id` (required). The command also accepts `event_uid`. | `Flare.Event` |
| `flare-get-event-field-details` | Expands a field path inside a Flare event. | `event_uid` (required), `field_path` (required), `tenant` | `Flare.EventFieldDetails` |
| `flare-get-event-ai-insights` | Retrieves the AI summary, analysis, or remediation advice for an event. | `event_uid` (required), in the form `<index>/<source>/<id>` | `Flare.EventAIInsights` |
| `flare-get-profile` | Retrieves the Flare account profile for the configured API key. | — | `Flare.Profile` |
| `flare-get-tenants` | Lists the Flare tenants the configured API key can access. | — | `Flare.Tenant` |
| `flare-get-credentials` | Retrieves one page of leaked credentials for a tenant. | `tenant_id` (defaults to the first configured tenant), `limit` (default `20`, maximum `100`), `from` (page cursor from the previous call) | `Flare.Credential` |
| `get-mapping-fields` | Returns the `Flare Issue` fields and the indicator fields the incoming mapper can read. | — | Mapping fields |

### Status, remediation, and DAP commands

| **Command** | **Description** | **Arguments** | **Context** |
| --- | --- | --- | --- |
| `flare-search-events-by-status` | Returns the UIDs of every Flare event in one terminal status, matched on or after a start date. Reads every page until `max_pages`. | `status` (required: `remediated` or `ignored`), `from` (ISO-8601 or a relative time; defaults to the configured initial backfill), `max_pages` (default `1000`) | `Flare.EventStatusSearch` (`Status`, `From`, `Complete`, `UIDs`). `Complete` is `false` when the search stopped at `max_pages`. |
| `flare-update-event-status` | Marks Flare events remediated. | `event_id` (one id, or several comma-separated ids), `case_id` (marks every Flare event on that XSIAM case). Provide one of the two. | `Flare.Remediation` (`EventIDs`, `Status`, `CaseID`) |
| `flare-execute-credential-action` | Runs a lifecycle action on leaked credential ids. | `action_type` (required), `credential_ids` (required, comma-separated), `tenant` | `Flare.CredentialAction` |
| `flare-update-tenant-metadata` | Updates severity, tags, or notes on a Flare event. | `event_uid` (required), `severity`, `tags`, `notes`, `tenant` | `Flare.EventTenantMetadata` |
| `flare-explain-identifier-match` | Explains why an event matched a monitored identifier. | `event_uid` (required), `identifier_id` (required), `tenant` | `Flare.IdentifierExplanation` |
| `flare-populate-dap-finding-fields` | Prepares Flare Finding field values from the integration snapshot, or from the full-event API when the snapshot is missing. Does not call `setIssue`. Apply the fields with `FlarePopulateDAPFindingFields` or the `Flare - Issue Finding Enrichment` playbook. | `incident_id` (defaults to the current issue), `alert_name` (defaults to the current issue name), `fetch_full_event` (default `true`) | `Flare.DAPPreparedFields` |

### Identifier, alert, and entity commands

| **Command** | **Description** | **Arguments** | **Context** |
| --- | --- | --- | --- |
| `flare-list-identifiers` | Lists tenant-monitored identifiers. | `type`, `status`, `limit`, `offset`, `tenant` | `Flare.Identifiers` |
| `flare-get-identifier-details` | Retrieves metadata, monitoring settings, and scope for one identifier. | `identifier_id` (required), `tenant` | `Flare.Identifier` |
| `flare-list-alerts` | Lists configured Flare alert rules. | `limit`, `offset`, `tenant` | `Flare.Alerts` |
| `flare-list-alert-channels` | Lists notification channels such as Slack, Email, Webhook, Jira, or Teams. | `type`, `tenant` | `Flare.AlertChannels` |
| `flare-list-entities` | Searches threat entities such as actors, malware, infrastructure, or ransomware groups. | `tenant_id`, `type`, `query`, `limit`, `offset`, `tenant` | `Flare.Entities` |
| `flare-get-entity-details` | Retrieves profile metadata for one threat entity. | `entity_id` (required), `tenant` | `Flare.Entity` |
| `flare-list-entity-relations` | Retrieves relationships linked to a threat entity. | `entity_id` (required), `relation_types`, `tenant` | `Flare.EntityRelations` |

### Indicator commands

| **Command** | **Description** | **Arguments** | **Context** |
| --- | --- | --- | --- |
| `flare-exposure-get-indicators` | Previews indicator entities from Global Entity Search. Does not import them or move the indicator checkpoint. | `limit` (default `50`, maximum `200`) | `FlareExposure.TIM`, `FlareExposure.Indicator`, `FlareExposure.TIMRejection`, `FlareExposure.TIMFailure` |
| `flare-exposure-ingest-indicators` | Imports indicator entities from Global Entity Search into XSIAM Threat Intelligence Management and advances the checkpoint on success. | — | `FlareExposure.TIM`, `FlareExposure.Indicator`, `FlareExposure.TIMRejection`, `FlareExposure.TIMFailure` |

#### Command examples

```text
!flare-get-events should_push_events=false limit=10 from="7 days"
!flare-get-event-details event_id="listing/alphabet_market/example_uid"
!flare-search-events-by-status status=remediated from="30 days"
!flare-update-event-status event_id="listing/alphabet_market/example_uid"
!flare-exposure-get-indicators limit=50
!flare-exposure-ingest-indicators
```

---

## Troubleshooting

- **Test fails because Instance tag is required**: Enter a unique **Instance tag**, then click **Test**.
- **Test fails with a severity or category error**: Fetch events is on, and no Flare severity or category is selected. Select at least one of each, then click **Test**.
- **No issues appear**: Events may be ingesting while the matching correlation rules are disabled or set for the other mode. Check `flare_events_raw`. In correlation mode, enable the severity or category rules. In Direct Alert Promotion mode, enable `Flare - Event` for Fetch via Events, or `Flare - Alert` for Fetch via Alerts.
- **Duplicate issues**: Severity rules and category rules are both enabled. Enable one of those two sets.
- **Flare Finding tab is missing or empty**: The issue is not a `Flare - Event` issue, or enrichment did not run. Confirm the issue name, check that the `Flare Finding Field Population` trigger is active, and run `!FlarePopulateDAPFindingFields incident_id=<id> alert_name="<issue name>" fetch_full_event=true`.
- **Event details or raw logs are sparse**: **Fetch full event** is off. Enable it for later fetches, or run `!flare-get-event-details event_id="<event_uid>"`.
- **Resolving an issue does not remediate the Flare event**: Confirm write-back is enabled and `FlareIssueClosureWriteback` is attached to the Status field. Otherwise run `!flare-update-event-status event_id="<event_uid>"`.
- **Case-closure write-back (`case_id`) fails**: `flare-update-event-status` with `case_id` needs the XSIAM API settings (`xsiam_url`, `xsiam_api_key`, `xsiam_api_key_id`), which are commented out in `FlareExposureEventCollector.yml`. Without those settings, mark the event with `flare-update-event-status event_id=<uid>`.
- **Fetch timeout on high-volume instances**: Lower `Maximum number of events per fetch` (for example, `50`–`100`) or disable `Fetch full event`.
- **Indicators appear in TIM but do not block traffic**: Indicator import does not enforce blocks. Use an External Dynamic List or a Generic Export Indicators policy.
