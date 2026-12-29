Collects threat exposure events and threat intelligence indicators from Flare into Cortex XSIAM.
The integration exchanges your **API Key** for a Firework v4 token, polls the Flare event feed, and writes normalized events to the `flare_events_raw` dataset (`vendor="flare"`, `product="events"`). Enable **Fetch full event** to also query `GET /firework/v4/events/` and store the `data` block and event-type fields alongside each event.

**Collection Modes (`Fetch Method`)**
- **Fetch via Events**: Queries the tenant event feed using your configured **Flare severity**, **Flare category**, and **Initial backfill** settings.
- **Fetch via Alerts**: Reads enabled saved Flare alert definitions (`GET /firework/v4/alerts/`) and pulls matching events using each alert definition's own categories and severities instead of the instance filters.

**Instance Tag & Tenant Scoping**
**Instance tag** is required. Set it to a short identifier unique to the instance. It is stored on every event as `flare_instance_tag` and carried onto issues (`user_agent`) for filtering and write-back. Provide comma-separated numeric tenant IDs in **Flare tenants**, or leave blank to use the API key's default tenant.

**Direct Alert Promotion (DAP)**
When **Enable Direct Alert Promotion** is enabled, events are tagged `flare_issue_mode=dap` (`xdm.event.outcome = "dap"`). Enable the pack's scheduled correlation rule **Flare - Event** (for Fetch via Events) or **Flare - Alert** (for Fetch via Alerts) to open issues while standard identifier-grouped correlation rules exclude `dap` rows. **Flare - Issue Finding Enrichment** (`FlarePopulateDAPFindingFields`) populates the **Flare Finding** tab on `Flare - Event` issues.

**Status Write-back & Indicators**
- **Enable Status Write-back - Auto Closure/Remediation** is not used during event fetch; outbound remediation can be run on demand via `flare-update-event-status`.
- Enable **Fetch indicators** to import STIX observables from Flare Global Entity Search into Cortex XSIAM Threat Intelligence Management on an independent checkpoint.