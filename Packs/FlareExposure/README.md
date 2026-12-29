# Flare

[![Flare](Author_image.png)](https://flare.io)

Collects Flare threat exposure events and threat intelligence indicators into Cortex XSIAM, normalizes events to XDM, opens issues via scheduled correlation rules (identifier-grouped or Direct Alert Promotion), and enriches DAP issues with structured Flare Finding fields.

- **Vendor / Product / Dataset**: `flare` / `events` / `flare_events_raw`
- **Minimum Version**: Cortex XSIAM 8.4.0+ (8.15.0+ for DAP correlation rules, playbook, and automation)

---

## Implemented Components

### Integration

- **Flare (`Integrations/FlareExposureEventCollector`)**:
  - **Event Ingestion (`fetch-events`, `flare-get-events`)**: Polls Flare Firework v4 (`POST /firework/v4/events/tenant/_search`) using either **Fetch via Events** (tenant feed with instance severity/category filters) or **Fetch via Alerts** (saved Flare alert definitions via `GET /firework/v4/alerts/`). Optionally enriches each event via `GET /firework/v4/events/` when **Fetch full event** is enabled, extracts fields across 21 supported Flare event types, and writes rows to `flare_events_raw`.
  - **Threat Intelligence Management (`fetch-indicators`, `flare-exposure-get-indicators`, `flare-exposure-ingest-indicators`)**: Pulls STIX indicator entities from `POST /firework/v4/entities/global/_search` into XSIAM TIM (`domain-name` observables are tagged `Flare-Lookalike`). Does not block traffic or files directly (use Generic Export Indicators / EDL outside this pack for enforcement).
  - **DAP Finding Preparation (`flare-populate-dap-finding-fields`)**: Caches recent DAP event snapshots to prepare Flare Finding field values for automation-driven `setIssue`.
  - **Terminal event lookup (`flare-search-events-by-status`)**: Queries Flare for `remediated` or `ignored` event UIDs. This command returns UIDs only.
  - **Triage, Metadata, Account & Entity Commands**: `flare-get-event-details`, `flare-get-event-field-details`, `flare-get-event-ai-insights`, `flare-execute-credential-action`, `flare-update-tenant-metadata`, `flare-explain-identifier-match`, `flare-update-event-status`, `flare-list-identifiers`, `flare-get-identifier-details`, `flare-list-alerts`, `flare-list-alert-channels`, `flare-list-entities`, `flare-get-entity-details`, `flare-list-entity-relations`, `flare-get-profile`, `flare-get-tenants`, `flare-get-credentials`, and `get-mapping-fields`.

### Parsing & Modeling Rules

- **Parsing Rule (`FlareExposureParsingRule`)**: Targets `flare_events_raw` (`vendor="flare"`, `product="events"`), keeps rows where `matched_at != null`, and sets `_time = current_time()` while preserving Flare's match timestamp in `matched_at`.
- **Modeling Rule (`FlareExposureModelingRule`)**: Normalizes `flare_events_raw` fields onto XDM (`xdm.event.id`, `xdm.event.type`, `xdm.alert.name`, `xdm.alert.severity`, `xdm.alert.subcategory`, `xdm.target.resource.*`, `xdm.target.domain/ipv4/ipv6/url/user.*`, `xdm.observer.name`, `xdm.event.outcome = flare_issue_mode`, `xdm.event.operation_sub_type = flare_alert_id`, `xdm.source.cloud.project_id = flare_tenant_id`).

### Correlation Rules (10 Scheduled Rules — `*/10 * * * *`)

| Rule File | Rule Name | Scope | Severity |
| --- | --- | --- | --- |
| `FlareExposure_Critical.yml` | `Flare - Critical Events` | Non-DAP (`xdm.event.outcome != "dap"`), `critical` | `SEV_050_CRITICAL` |
| `FlareExposure_High.yml` | `Flare - High Events` | Non-DAP, `high` | `SEV_040_HIGH` |
| `FlareExposure_Medium.yml` | `Flare - Medium` | Non-DAP, `medium` | `SEV_030_MEDIUM` |
| `FlareExposure_Low.yml` | `Flare - Low and Info Events` | Non-DAP, `low` and `info` | User Defined (`low`, or `informational` when the group is only Info) |
| `FlareExposure_OpenWeb.yml` | `Flare - Open Web Events` | Non-DAP, `Open Web` category | User Defined (highest Flare severity in the group) |
| `FlareExposure_IllicitNetworks.yml` | `Flare - Illicit Network Events` | Non-DAP, `Illicit Networks` category | User Defined (highest Flare severity in the group) |
| `FlareExposure_LeakedCredentials.yml` | `Flare - Leaked Credentials Events` | Non-DAP, `Leaked Credentials` category | User Defined (highest Flare severity in the group) |
| `FlareExposure_LookalikeDomains.yml` | `Flare - Look-alike Domain Events` | Non-DAP, `Look-alike Domains` category | User Defined (highest Flare severity in the group) |
| `FlareExposure_FlareEvent.yml` | `Flare - Event` | DAP tenant-feed rows (`outcome = "dap"`, no `operation_sub_type`), 1 issue per `xdm.event.id` + `xdm.observer.name`; invokes `Flare - Issue Finding Enrichment` | User Defined (`flare_severity`) |
| `FlareExposure_FlareAlert.yml` | `Flare - Alert` | DAP alert-definition rows (`outcome = "dap"` with `operation_sub_type`), 1 issue per `flare_alert_id` + `xdm.observer.name` | User Defined (highest Flare severity in the group) |

### Automations (`Scripts/`)

- **`FlarePopulateDAPFindingFields`**: Calls `flare-populate-dap-finding-fields` on the Flare integration, filters out empty/already-populated fields, preserves correlation `username`, normalizes Flare `severity` to XSIAM severity (`Critical`/`High`/`Medium`/`Low`/`Informational`), and writes values via `setIssue`.
- **`FlareIssueClosureWriteback`**: Field-change script for the issue Status field. When write-back is enabled on the Flare instance that collected the issue, and the new status contains `resolved`, it marks the issue's contributing Flare events remediated on that instance only.

### Playbooks & Triggers

- **`Flare - Issue Finding Enrichment` (`playbook-Flare_Issue_Finding_Enrichment.yml`)**: Runs `FlarePopulateDAPFindingFields` on `Flare - Event` issues. Activated by the `Flare Finding Field Population` trigger (`Trigger_-_Flare_DAP_Finding_Field_Population.json`, active by default) and attached directly to the `Flare - Event` correlation rule.

### Layouts, Classifiers, Mappers & Fields

- **Layout & Layout Rule**: `Flare_Event` (`layoutscontainer-Flare_Event.json`) with tabs **Legacy Summary**, **Flare Finding**, and **War Room**. The **Flare Finding** tab contains Overview, Identifiers and Observables, Event Details and Raw Log, Tags and Metadata, and Event-Type Details. `Flare_Event_Layout_Rule` applies the layout when `alert_name` contains `Flare - Event` and `alert_description` contains `Direct Alert Promotion`.
- **Classifier & Mapper**: `Flare_Exposure_Classifier` and `Flare_Incoming_Mapper` (configured as integration defaults `defaultclassifier` / `defaultmapperin`) mapping to Incident Type `Flare Issue` and 63 custom `Flare_*` incident fields.

---

## Setup & Validation

1. Install the **Flare** pack in Cortex XSIAM and configure a **Flare** integration instance under **Settings** > **Configurations** > **Data Collection** > **Automation & Feed Integrations** (see `Integrations/FlareExposureEventCollector/README.md` for all parameters). Set a unique **Instance tag** on each instance.
2. Choose your ingestion mode:
   - **Correlation mode** (`Enable Direct Alert Promotion` unchecked): Enable the desired severity or category correlation rules.
   - **Direct Alert Promotion (DAP)** (`Enable Direct Alert Promotion` checked): Enable `Flare - Event` (for **Fetch via Events**) or `Flare - Alert` (for **Fetch via Alerts**). Ensure the `Flare Finding Field Population` trigger is enabled for automatic field enrichment on `Flare - Event` issues.
   - Select at least one **Flare severity** and one **Flare category** when Fetch events is enabled.
   - For XSIAM to Flare write-back, enable **Enable Status Write-back - Auto Closure/Remediation** and attach `FlareIssueClosureWriteback` to the issue Status field.
3. Before uploading or packaging changes, validate the pack with `demisto-sdk`:

```bash
demisto-sdk validate -i Packs/FlareExposure
```
