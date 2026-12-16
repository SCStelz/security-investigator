---
name: detection-authoring
description: "Create, deploy, update, and manage custom detection rules in Microsoft Defender XDR via the Graph API (/beta/security/rules/detectionRules), or hand the analyst a prefilled Detection Wizard link to review and Save. Covers query adaptation from Sentinel KQL to custom detection format, deployment via PowerShell (Invoke-MgGraphRequest), manifest-driven batch deployment, wizard-link generation/validation (wizard_link.py), and lifecycle management (list, enable/disable, delete). Companion scripts: Deploy-CustomDetections.ps1, wizard_link.py."
---

# Custom Detection Authoring — Instructions

## Purpose

This skill deploys **custom detection rules** to Microsoft Defender XDR via the Microsoft Graph API (`/beta/security/rules/detectionRules`). It handles:

- **Query adaptation** — Converting Sentinel KQL queries into custom detection format
- **Wizard-link hand-off** — Turning a validated manifest rule into a prefilled Detection Wizard link the analyst reviews and Saves (no Graph consent, no tenant change by the agent)
- **Single-rule deployment** — Creating one rule via Graph API
- **Batch deployment** — Deploying multiple rules from a JSON manifest
- **Lifecycle management** — Listing, updating, enabling/disabling, and deleting rules
- **Validation** — Dry-run queries in Advanced Hunting before deployment

**Entity Type:** Custom detection rules (Defender XDR)

> **Starting from threat intelligence?** A Microsoft Perception threat-intelligence report (via `perception-extract-threat-intel`) lists TTPs with *Detection opportunity* and *Telemetry*; use a TTP row as the seed for `kql-query-authoring`, then author the rule here (manifest + [wizard link](#deployment-paths--graph-api-vs-detection-wizard-link)).

> **Writing new detection queries from scratch?** This skill focuses on deploying and managing detection rules — not query creation. If you need to write detection KQL from scratch (schema validation, community examples, performance optimization), use the **kql-query-authoring** skill first with CD intent markers (say "create custom detection queries for [scenario]"). It will produce Sentinel-format queries with `cd-metadata` blocks ready for this skill to adapt and deploy.

---

## 📑 TABLE OF CONTENTS

1. **[Prerequisites](#prerequisites)** — Auth, scopes, PowerShell modules
2. **[Critical Rules](#-critical-rules---read-first-)** — Mandatory constraints (includes query adaptation checklist)
3. **[Naming Convention](#naming-convention)** — Standardized `displayName` format (no prefixes, no MITRE IDs, colon separators)
4. **[API Reference](#api-reference)** — Graph API schema and field values
4. **[Frequency & Lookback](#frequency--lookback)** — Schedule periods, lookback windows, NRT constraints
5. **[Deployment Paths](#deployment-paths--graph-api-vs-detection-wizard-link)** — Graph API script vs prefilled Detection Wizard link
5. **[Deployment Workflow](#deployment-workflow)** — Step-by-step process
6. **[Batch Deployment](#batch-deployment)** — Manifest-driven multi-rule deployment
7. **[Lifecycle Management](#lifecycle-management)** — CRUD operations
8. **[Existing Rule Discovery](#existing-rule-discovery)** — Search Analytic Rules & Custom Detections by table, EventID, or keyword
9. **[Known Pitfalls](#known-pitfalls)** — Lessons learned (20 pitfalls documented)
10. **[CD Metadata Contract](#cd-metadata-contract)** — Schema for query file ↔ detection skill coordination

---

## Prerequisites

### Required PowerShell Module

```powershell
# Microsoft.Graph.Authentication — provides Invoke-MgGraphRequest
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

### Required Graph API Scopes

| Operation | Scope | Type |
|-----------|-------|------|
| List / Get rules | `CustomDetection.Read.All` | Delegated |
| Create / Update / Delete | `CustomDetection.ReadWrite.All` | Delegated |

### Authentication

**🔴 Always sign in through [Connect-TenantGraph.ps1](Connect-TenantGraph.ps1), never a bare `Connect-MgGraph`.** The Graph PowerShell SDK keeps one user-wide token cache (`~/.graph`), so a plain `Connect-MgGraph` (or reusing an existing context) can silently target whichever tenant you used last, which matters when several tenant windows share one machine. The helper takes the target tenant from `config.json` (`tenant_id`) or `-TenantId`, drops any session for another tenant, signs in with `-TenantId ... -ContextScope Process` (token held in memory for this PowerShell session only, so it is never written to the shared cache), then reads `/v1.0/organization` and **throws if the tenant Graph reports is not the target**, before any rule is created, changed or deleted. Cost: one interactive sign-in per PowerShell session.

```powershell
. .\.github\skills\detection-authoring\Connect-TenantGraph.ps1

# Read-only
Connect-TenantGraph -Scopes 'CustomDetection.Read.All'

# Full CRUD (add -TenantId <guid> to override config.json; add -UseDeviceCode on a headless host)
Connect-TenantGraph -Scopes 'CustomDetection.ReadWrite.All'
```

State the confirmed tenant name, default domain and ID back to the user before deploying (two tenants can have near-identical display names, so the domain and GUID matter). If the helper reports a wrong-tenant error, stop: do not retry with a bare `Connect-MgGraph`.

**Operational rules**
- **One PowerShell process per tenant session, and one sign-in per job.** A Process-scope token lives only in that process, so list, validate and deploy in the **same** `pwsh` session or script; separate `pwsh -Command` calls each prompt again. A Graph `-DryRun` or `-VerifyOnly` requests only the read-only `CustomDetection.Read.All` scope, and a later real deploy reconnects because `CustomDetection.ReadWrite.All` is then missing, so a dry run plus a deploy is **two** sign-ins. For a bulk deploy use the offline `-PreflightOnly` first, test, then deploy: one sign-in.
- **Headless hosts (agent terminals, no browser window):** browser sign-in fails with `A window handle must be configured`. Pass `-UseDeviceCode` (the helper also falls back to it automatically). In this mode the helper runs the OAuth device-code flow itself: it prints the code first, copies it to the clipboard and opens the sign-in page in the default browser (`-NoLaunch` skips both), and waits for the sign-in. Never pipe a sign-in call to `Out-Null`.
- **Device code lifetime:** Microsoft's code is valid for about **15 minutes**; the Graph SDK's own device-code mode gives up after 120 seconds, which is why the helper runs the flow itself. If a code lapses it requests a new one (up to `-MaxDeviceCodeAttempts`, default 3) and prints a new banner; ask the user again with the new code. The token from this flow is not refreshed, so re-run the sign-in for a session longer than about an hour.
- **Extra scopes in the token are expected and are not a cache problem.** Entra returns every scope already consented to the *Microsoft Graph Command Line Tools* app for the user or tenant, so even a fresh Process-scope device-code session can carry many more than requested (observed: about 20, including `Application.ReadWrite.All` and `User.ReadWrite.All`). The helper reports them as a note. `-ContextScope` and a new process do not remove them; the fixes are to review or revoke the grants (Entra admin center → Enterprise applications → Microsoft Graph Command Line Tools → Permissions) or to use a dedicated app registration (`Connect-MgGraph -ClientId`). Treat broad existing grants as a finding to raise with the tenant owner, and still request only the scope the task needs.

> **Why `Invoke-MgGraphRequest`?** `az rest` returns 403 for custom detection endpoints (no `CustomDetection.*` scopes). `Invoke-MgGraphRequest` uses interactive delegated auth with consent, which works. **Graph MCP reads:** with `CustomDetection.Read.All` consented on your Graph MCP app registration, reading custom detections through Graph MCP works (observed in one lab tenant: the same 68 rules as `Invoke-MgGraphRequest`); without it the call returns 403 naming the scope. If you add the scope after first sign-in, call `request_access` once so the token picks it up. Create, update and delete stay on `Invoke-MgGraphRequest` (Graph MCP is read-only here, and `CustomDetection.ReadWrite.All` should not be consented), and `Invoke-MgGraphRequest` remains the default route and fallback.

### Companion Script

[Connect-TenantGraph.ps1](Connect-TenantGraph.ps1) — tenant-safe Graph sign-in (dot-source it; used by every snippet and by the deploy script). See [Authentication](#authentication).

[Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) — PowerShell script for manifest-driven batch deployment (`-TenantId` optional, defaults to `config.json`). See [Batch Deployment](#batch-deployment).

[wizard_link.py](wizard_link.py) — Python helper (stdlib only, no Graph scopes) that validates a manifest rule and builds a prefilled **Detection Wizard link**. See [Deployment Paths](#deployment-paths--graph-api-vs-detection-wizard-link).

---

## ⚠️ CRITICAL RULES — READ FIRST ⚠️

### Mandatory Query Requirements

Custom detection queries have strict requirements that differ from Sentinel analytic rules:

| Requirement | Detail |
|-------------|--------|
| **🔴 Author-only by default** | The default behavior is to **author, validate, and write the manifest only** — do NOT call the Graph API to deploy rules unless the user explicitly says "deploy", "create the rule", "push to Defender", or similar deployment-intent language. If deployment intent is ambiguous, ask before calling the API. Generating a **Detection Wizard link** (see [Deployment Paths](#deployment-paths--graph-api-vs-detection-wizard-link)) changes no tenant state and is allowed in author mode. |
| **🔴 Sign-in is a hand-off to the user: put the device code in front of them, with `ask_user`** | Any Graph sign-in (`Connect-TenantGraph`, `Deploy-CustomDetections.ps1`, including `-DryRun`) may need a **device code** that only the user can enter. The helper prints a boxed `ACTION REQUIRED` banner (tenant, URL, code), copies the code to the clipboard and opens the sign-in page in the user's browser, and the code is valid for **about 15 minutes**. A code in a tool result or in your reasoning is **not visible to the user**, so: **(1)** run the command in **async** mode (never blocking), **(2)** read its output within about 10 seconds, **(3)** call **`ask_user`** with the code, the URL, the tenant (name, domain, ID from `config.json`) and "sign in with an account for this tenant; I'll continue when you confirm", then **(4)** after the answer, poll the command to completion. If the user says the code expired or the output shows a new banner, ask again with the new code (a new code is requested automatically, up to 3 times). Never wait for the user to ask for the code. A sign-in that needs the write scope after a dry run prompts again; say so. |
| **Timestamp column must be projected as-is** | The query MUST project the timestamp column **exactly as it appears in the source table** — `TimeGenerated` for Sentinel/LA tables, `Timestamp` for XDR-native tables. Do not alias one to the other (e.g., `Timestamp = TimeGenerated` causes `400 Bad Request`). See [Pitfall 1](#pitfall-1-timestamp-vs-timegenerated). |
| **Event-unique columns (per table type)** | Required columns that uniquely identify the event differ by table family. A bare `summarize count()` or `make_set()` loses these columns and fails. `summarize` with `arg_max` IS allowed — see [Pitfall 3](#pitfall-3-summarize--allowed-only-with-row-level-output). See table below for per-type requirements. |
| **Impacted asset identifier column** | The query must project at least one column whose name matches a valid `impactedAssets` identifier (e.g., `AccountUpn`, `DeviceName`, `DeviceId`, or a [cloud asset](#cloud-asset-types-wizard-link-and-graph) column such as `AmazonResourceId`). See [Impacted Asset Types](#impacted-asset-types) and [Pitfall 9](#pitfall-9-impactedassets-identifier-must-be-a-predefined-api-value). Queries without `project` or `summarize` typically return these columns automatically. |
| **🔴 `entityMappings` binds the column — send it explicitly** | `impactedAssets` only declares the asset *type*. The actual query-column→entity binding lives in a **separate `entityMappings` structure**. The API auto-derives `entityMappings` from `impactedAssets` for recognized tables, but this **silently fails for some connector tables** (e.g. GSA `NetworkAccess*`), dropping `impactedAssets` to `[]` with **no error**. Always send `entityMappings` alongside `impactedAssets`. See [Pitfall 19](#pitfall-19-impactedassets-alone-is-silently-dropped--entitymappings-is-the-real-binding). |
| **`impactedAssets` must be non-empty** | Keep at least one `impactedAssets` entry in every manifest rule; the scripts enforce it and every detection should declare the entity it impacts. Older API versions rejected `[]` with `400 BadRequest`; that no longer reproduces. See [Pitfall 13](#pitfall-13-impactedassets-must-be-non-empty). |
| **No `let` statements (NRT)** | **NRT rules (`schedule: "0"`) reject `let` entirely** — the API returns a generic `400 Bad Request`. This is **not documented by Microsoft** (empirically discovered Feb 2026) but consistently reproducible. Inline all dynamic arrays/lists directly in `where` clauses. Non-NRT rules (1H+) tolerate `let`. |
| **Unique `displayName` AND `title`** | Both the rule `displayName` and the alert `title` must be unique across all custom detections. Duplicate `displayName` returns `409 Conflict`. Duplicate `title` returns `400 Bad Request`. |
| **🔴 Naming convention for `displayName`** | Follow the standardized naming convention documented in [Naming Convention](#naming-convention) below. No schedule prefixes, no MITRE IDs, no tactic labels — the portal columns already display these. Use clean, descriptive title-case names with colon (`:`) as the only sub-separator. |
| **150 alerts per run** | Each rule generates a maximum of 150 alerts per execution. Tune the query to avoid alerting on normal day-to-day activity. |
| **🔴 No response actions** | All rules deployed by this skill MUST use `"responseActions": []`. Automated response actions (isolate device, disable user, block file, etc.) are **PROHIBITED** — they must only be configured manually by a human operator in the Defender portal after the rule is validated. Never populate `responseActions` in manifests or API calls. |
| **🔴 "Tested" means executed and reviewed, not schema-checked** | Before any (bulk) deploy, run each rule's query in Advanced Hunting over 30 days, read the rows, and present a per-rule table (rows, entities, alerts per day, verdict) for the user to approve. A `getschema` or compile check only proves the query parses: report it as "schema-checked", never as "tested". See [Test before you deploy](#test-before-you-deploy-required-for-any-bulk-deploy). |
| **First run = 30-day backfill** | When a new rule is saved, it immediately runs against the past 30 days of data. Expect a burst of initial alerts if the query has broad coverage. |

**Required event-unique columns by table type** ([MS Learn source](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#required-columns-in-the-query-results)):

| Table Family | Required Columns (besides timestamp) |
|-------------|---------------------------------------|
| **MDE tables** (Device\*) | `DeviceId` AND `ReportId` |
| **Alert\* tables** | None (just timestamp) |
| **Observation\* tables** | `ObservationId` |
| **All other XDR tables** | `ReportId` |
| **Sentinel/LA tables** (AuditLogs, SigninLogs, SecurityEvent, OfficeActivity, etc.) | `ReportId` recommended (use proxy: `CorrelationId`, `OfficeObjectId`, `CallerProcessId`) but not strictly mandated by the docs |

### Query Adaptation Checklist

When converting a Sentinel query to custom detection format:

1. ✅ Remove bare `summarize` — project raw rows instead. Exception: `summarize` with `arg_max` is allowed for threshold-based detections (see [Pitfall 3](#pitfall-3-summarize--allowed-only-with-row-level-output))
2. ✅ Project the timestamp column as-is: `TimeGenerated = TimeGenerated` for Sentinel/LA tables, `Timestamp` for XDR tables. Never alias one to the other.
3. ✅ Project the **impacted asset identifier column** — the column name must match a valid identifier from [Impacted Asset Types](#impacted-asset-types). Examples: `DeviceName = Computer` for device-focused detections, `AccountUpn = UserId` for user-focused. See [Pitfall 9](#pitfall-9-impactedassets-identifier-must-be-a-predefined-api-value). **Also populate `entityMappings`** binding that column to the entity (see [Entity Mappings](#entity-mappings--required-column-binding) and [Pitfall 19](#pitfall-19-impactedassets-alone-is-silently-dropped--entitymappings-is-the-real-binding)) — `impactedAssets` alone is silently dropped on some connector tables.
4. ✅ Project **event-unique columns** per table type — `DeviceId` + `ReportId` for MDE tables; `ReportId` for other XDR tables; recommended proxy `ReportId` for Sentinel tables (e.g., `ReportId = CorrelationId`). **Caveat:** proxy columns may contain empty strings for some events — acceptable but means those rows won't be individually identifiable in alert details.
5. ✅ Add a time filter as the first `where` clause — prefer `ingestion_time() > ago(1h)` over `Timestamp > ago(1h)` (see tip below). **NRT exception:** For NRT rules (`schedule: "0"`), omit **all** time filters — `ingestion_time()` causes `400 Bad Request` in NRT mode (see [Pitfall 17](#pitfall-17-ingestion_time-rejected-in-nrt-rules)). `Timestamp > ago(...)` is accepted but unnecessary.
6. ✅ Remove `let` variables for NRT rules — **NRT rejects `let` entirely** (generic 400 error, undocumented). Inline all dynamic arrays directly in `where` clauses. Non-NRT rules tolerate `let`.
7. ✅ Validate via Advanced Hunting dry-run before deployment
8. ✅ For NRT rules: avoid `tostring()` on dynamic columns — use native string columns instead (e.g., `Properties` instead of `tostring(Properties_d)`). See [Pitfall 11](#pitfall-11-tostring-on-dynamic-columns-rejected-in-nrt-mode).
9. ✅ For NRT rules: verify the table's ingestion lag justifies NRT. See [Pitfall 12](#pitfall-12-nrt-supported--nrt-practical--check-ingestion-lag).
10. ✅ Count unique `{{Column}}` references across `title` AND `description` combined — **max 3 unique columns total** (shared across both fields, not per-field). Exceeding this returns `400 Bad Request`: *"Dynamic properties in alertTitle and alertDescription must not exceed 3 fields"*. See [Pitfall 14](#pitfall-14-max-3-unique-dynamic-columns-across-title--description).

> **Performance tip (from MS Learn):** "Avoid filtering custom detections by using the `Timestamp` column. The data used for custom detections is prefiltered based on the detection frequency." Use `ingestion_time()` instead — it aligns with the platform's pre-filtering for better performance. For scheduled rules, match the time filter to the run frequency (`ingestion_time() > ago(1h)` for 1H rules). For NRT rules, no time filter is needed. **⚠️ PowerShell note:** When building `queryText` containing backslashes (file paths, regex), always use single-quoted here-strings (`@'...'@`) to avoid escape sequence mangling — see [Pitfall 15](#pitfall-15-powershell-double-quoted-here-strings-mangle-kql-backslashes).

### Example Adaptation

**Before (Sentinel KQL — uses summarize):**
```kql
let _Lookback = 7d;
SecurityEvent
| where TimeGenerated > ago(_Lookback)
| where EventID == 4799
| where TargetSid == "S-1-5-32-544"
| where SubjectUserSid != "S-1-5-18"
| where AccountType != "Machine"
| where not(SubjectUserSid endswith "-500")
| project TimeGenerated, Computer, Actor = SubjectUserName, ...
| summarize EnumerationCount = count(), Processes = make_set(CallerProcess)
    by Actor, ActorDomain, ActorSID
```

**After (Custom Detection — row-level, mandatory columns):**
```kql
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID == 4799
| where TargetSid == "S-1-5-32-544"
| where SubjectUserSid != "S-1-5-18"
| where AccountType != "Machine"
| where not(SubjectUserSid endswith "-500")
| project
    TimeGenerated = TimeGenerated,
    DeviceName = Computer,
    AccountName = SubjectUserName,
    AccountDomain = SubjectDomainName,
    AccountSid = SubjectUserSid,
    CallerProcess = CallerProcessName,
    ReportId = CallerProcessId
```

**Key changes:**
- Removed `let _Lookback` → hardcoded `ago(1h)`
- Removed `summarize` → raw `project`
- Added `TimeGenerated = TimeGenerated` (identity projection — mandatory)
- Added `DeviceName = Computer` (impacted asset identifier — device-focused detection)
- Added `ReportId = CallerProcessId` (proxy ReportId — event-unique identifier)

---

## Naming Convention

The `displayName` should be a clean, title-case description of **what the detection finds**. The portal columns already show Scheduling Type, Tactics, and Techniques — don't repeat them in the name.

| Rule | Example |
|------|---------|
| Use colon (`:`) for sub-detail | `Event Log Clearing: Security or System Log Wiped` |
| Threat actor/family in parentheses at end | `Credential Dumping Tool Execution (Storm-2885)` |
| TI rules: `Threat Intelligence: {IoC} Match on {Table}` | `Threat Intelligence: IP Match on CloudAppEvents` |
| **No** schedule prefixes (`NRT —`, `1H —`) | Portal **Scheduling Type** column covers this |
| **No** MITRE IDs (`T1036 —`) | Portal **Techniques** column covers this |
| **No** tactic labels (`(Collection)`, `(Exfiltration)`) | Portal **Tactics** column covers this |
| **No** em dash (`—`) separator | Use colon (`:`) instead |

---

## API Reference

### Endpoint

```
POST   /beta/security/rules/detectionRules          — Create
GET    /beta/security/rules/detectionRules           — List all
GET    /beta/security/rules/detectionRules/{id}      — Get by ID
PATCH  /beta/security/rules/detectionRules/{id}      — Update
DELETE /beta/security/rules/detectionRules/{id}      — Delete
```

### Schedule Periods

| Value | Meaning | Notes |
|-------|---------|-------|
| `"0"` | NRT (Near Real-Time / Continuous) | Runs continuously. See [NRT Constraints](#nrt-constraints). |
| `"1H"` | Every 1 hour | Most common for custom detections |
| `"3H"` | Every 3 hours | |
| `"12H"` | Every 12 hours | |
| `"24H"` | Every 24 hours | Daily |

### Alert Severity Values

| Value | Use Case |
|-------|----------|
| `"informational"` | Baseline queries, low-noise canaries |
| `"low"` | Suspicious but may be benign |
| `"medium"` | Likely malicious, needs investigation |
| `"high"` | High-confidence detection, immediate response |

### Alert Category Values

`category` is a **case-sensitive, single-value, server-validated enum** accepting two groups:

- **MITRE tactics** (title case): `InitialAccess`, `Execution`, `Persistence`, `PrivilegeEscalation`, `DefenseEvasion`, `CredentialAccess`, `Discovery`, `LateralMovement`, `Collection`, `Exfiltration`, `CommandAndControl`, `Impact`, `Reconnaissance`, `ResourceDevelopment`
- **Non-tactic threat categories**: `Malware`, `Ransomware`, `SuspiciousActivity`, `UnwantedSoftware` — these **hide the MITRE techniques field** in the portal ([MS Learn](https://learn.microsoft.com/defender-xdr/custom-detection-rules#2-create-new-rule-and-provide-alert-details)); prefer a tactic when you want techniques to display.

> **Portal label note:** The portal labels this control **"Tactic"** (UX rename, 2026), but the **API field stays `category`** — single-value, automation unaffected. Validation details in [Pitfall 18](#pitfall-18-category-and-mitretechniques-are-server-side-validated).

### Impacted Asset Types

**Device asset:**
```json
{
    "@odata.type": "#microsoft.graph.security.impactedDeviceAsset",
    "identifier": "<identifier>"
}
```

Valid device identifiers: `deviceId`, `deviceName`, `remoteDeviceName`, `targetDeviceName`, `destinationDeviceName`

**Choosing the device identifier — prefer `deviceId` on Defender device tables.** When the query reads a Defender XDR table that outputs `DeviceId` (`DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents`, `DeviceLogonEvents`, …), set `identifier: deviceId` and project `DeviceId`. It binds the alert to the MDE machine entity by its unique, stable ID (`entityIdFields: DeviceId`), whereas `deviceName` binds a host-name field that can be a short name or FQDN, reused, or renamed, and correlates less reliably. Keep `DeviceName` in the output for alert-title placeholders. Use `deviceName` only where `DeviceId` does not exist (Sentinel / Log Analytics tables such as `SecurityEvent`, where the examples below alias `DeviceName = Computer`). `query_file_wizard_links.py` upgrades a `deviceName` identifier to `deviceId` for Defender tables when it knows the output columns (`--cols-file`), but the metadata is the source for Graph deployments, so author `deviceId` directly rather than relying on the upgrade.

**User asset:**
```json
{
    "@odata.type": "#microsoft.graph.security.impactedUserAsset",
    "identifier": "<identifier>"
}
```

Valid user identifiers: `accountObjectId`, `accountSid`, `accountUpn`, `accountName`, `accountDomain`, `accountId`, `requestAccountSid`, `requestAccountName`, `requestAccountDomain`, `recipientObjectId`, `processAccountObjectId`, `initiatingAccountSid`, `initiatingProcessAccountUpn`, `initiatingAccountName`, `initiatingAccountDomain`, `servicePrincipalId`, `servicePrincipalName`, `targetAccountUpn`

**Mailbox asset:**
```json
{
    "@odata.type": "#microsoft.graph.security.impactedMailboxAsset",
    "identifier": "<identifier>"
}
```

Valid mailbox identifiers: `accountUpn`, `fileOwnerUpn`, `initiatingProcessAccountUpn`, `lastModifyingAccountUpn`, `targetAccountUpn`, `senderFromAddress`, `senderDisplayName`, `recipientEmailAddress`, `senderMailFromAddress`

#### Cloud asset types (wizard link and Graph)

Use these when the alert subject is a cloud resource or app rather than a device, user or mailbox (for example `AWSCloudTrail` rows keyed by the affected ARN). They are **not** in the Graph `impactedAsset` enum (`impactedAmazonResourceAsset` returns `Invalid OData type`), so on the Graph path they exist only as `entityMappings`; the wizard picker offers all four. Both paths are verified (wizard links loaded and saved; Graph tested live 2026-12-11).

| cd-metadata `type` | Identifiers (case-sensitive, lowerCamel; the wizard field is the PascalCase form) | Graph `entityMappings` key | Graph column property |
|---|---|---|---|
| `azureResource` | `resourceId` | `azureResources` | `resourceIdColumn` |
| `amazonResource` | `amazonResourceId` | `amazonResources` | `amazonResourceIdColumn` |
| `cloudApplication` | `appId`, `name`, `saasId`†, `instanceName`† | `cloudApplications` | `appIdColumn`, `nameColumn` (one entity when both are listed) |
| `googleCloudResource` | `fullResourceName`, `location`†, `locationType`†, `projectId`†, `projectNumber`†, `resourceName`†, `resourceType`† | `googleCloudResources` | `fullResourceNameColumn` |

† Wizard link only. The Graph API accepts these properties but **silently drops them** (POST succeeds, `GET` omits them), so `Deploy-CustomDetections.ps1` rejects them rather than lose them.

The query column defaults to the PascalCase identifier (`amazonResourceId` → `AmazonResourceId`); name another column with `column:`. Example for AWS CloudTrail rows:

```yaml
impactedAssets:
  - type: amazonResource
    identifier: amazonResourceId
    column: AffectedResourceArn
```

**Graph path.** `Deploy-CustomDetections.ps1` writes these assets to `entityMappings` only and leaves them out of `impactedAssets`. Cloud-only rules deploy with an empty `impactedAssets` on `GET`; a repeated identifier property (two `amazonResource` columns) becomes two entities. Manual equivalent: `"entityMappings": { "amazonResources": [ { "amazonResourceIdColumn": "AffectedResourceArn" } ] }`. The API does not check that a mapped column exists in the query output, so project every mapped column.

**Wizard path.** A rule can combine these with device, user or mailbox assets. The wizard accepts several identifiers in one entity; the helper emits one identifier per `impactedAssets` entry, and a manifest rule can carry a wizard-native `entityDefinitions` array to group identifiers. The wizard message "No impacted assets mapped" means a mapped column is not in the query's output (for example the table lacks the column or does not exist in the tenant). When a new entity type appears in a saved wizard link or Perception report, decode it with `wizard_link.py decode` and extend `CLOUD_ASSETS` in `wizard_link.py` rather than guessing.

### Newer Wizard Features (Learn, Dec 2026)

Learn's current wizard order is **General → Alert settings → Incident settings (preview) → Automated actions → Scope → Review and create**, and a rule can also be started from **Custom detection rules → + Create detection rule** (write or paste the query in the wizard) instead of from Advanced hunting.

| Feature | What Learn says | In this skill |
|---|---|---|
| **Alert grouping** (Incident settings, preview) | Off by default. When on: time frame (required, default 5 hours) and one of three modes: all entities match (default and recommended), all alerts from the rule into one incident, or selected entity types and details match. Up to 150 alerts per incident, then a new incident starts. Closed incidents are never reopened (a new incident is created). Defender correlation can still link alerts or merge incidents. | Not generated by the wizard link or the manifest. Graph exposes it as `detectionAction.incidentConfiguration.alertGroupingConfiguration` (with `lookbackDuration`, e.g. `PT5H`) and `isExcludedFromIncidentCorrelation`. Verify the property shape in a lab tenant before using it. |
| **Event grouping** | Graph `alertTemplate.eventGroupingKind`: `singleAlert` groups the matching events of one run into one alert; the default is `alertPerEvent`. | Not used by the deploy script (default `alertPerEvent`). |
| **Several identifiers per entity** (preview) | Up to **4** identifier and column pairs per entity, e.g. one Device mapped to `DeviceName` plus `DeviceId`. | The wizard path already supports this through `entityDefinitions`; the Graph path in `Deploy-CustomDetections.ps1` maps one identifier per entity. |
| **Same entity type more than once** (preview) | e.g. a Device for `DeviceName` and another Device for `RemoteDeviceName`, or several IP entities (`IPAddress`, `LocalIP`, `RemoteIP`). | Repeated entity types are accepted on the wizard path. |
| **New identifiers** (preview) | User: `ObjectGuid`, `AadTenantId`, `PUID`, `IsDomainJoined`, `DisplayName`. Device: `AzureID`, `OMSAgentID`, `OSFamily`, `OSVersion`, `IsDomainJoined`. Cloud Application: `InstanceName`, `SaasId`. File: `Directory`. Process: `ElevationToken`, `CreationTimeUtc`. Registry value: `Value`, `ValueType`. Mailbox: `DisplayName`, `Upn`, `ExternalDirectoryObjectId`, `RiskLevel`. Mail cluster and Mail message: several new fields. | Not added to the valid-identifier lists in this file or in `wizard_link.py`. Add one only after confirming that the wizard link and Graph accept it (an unknown identifier fails with a silent `400`). |
| **`SentinelScope_CF`** | With Sentinel scoping configured, project `SentinelScope_CF` in the query or the alerts are unscoped and hidden from scoped analysts. | Add the column to the query when the tenant uses Sentinel scoping. |

### Entity Mappings — Required Column Binding

`impactedAssets` declares the asset *type*; **`entityMappings` binds the query *column* to the entity** (both under `detectionAction.alertTemplate`). The API usually auto-derives `entityMappings` from `impactedAssets`, but that **silently fails on some connector tables** (e.g. GSA `NetworkAccess*`) — dropping `impactedAssets` to `[]` with no error. See [Pitfall 19](#pitfall-19-impactedassets-alone-is-silently-dropped--entitymappings-is-the-real-binding).

**You rarely write this by hand** — [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) auto-generates `entityMappings` from each manifest `impactedAssets` entry (identifier→column lookup lives in the script) and merges any explicit `entityMappings` you add for related evidence. Only for **manual `Invoke-MgGraphRequest` POSTs** do you send it yourself:

```json
"entityMappings": {
    "accounts": [ { "upnColumn": "AccountUpn" } ],
    "hosts":    [ { "deviceIdColumn": "DeviceId" } ],
    "ips":      [ { "addressColumn": "IPAddress" } ]
}
```

The column value is the query output column name (PascalCase per the [Pitfall 9](#pitfall-9-impactedassets-identifier-must-be-a-predefined-api-value) convention: `accountUpn` → `AccountUpn`). Send only populated entity types — the API fills the rest. Related-evidence types include `ips`, `urls`, `cloudApplications`, `dns`, `oAuthApplications`.

> **Deprecation:** Graph docs mark `alertTemplate.impactedAssets`, `category` and `mitreTechniques` deprecated in favour of `entityMappings` and `tactics` (announced removal 2026-10-01; the live beta API still accepted all three on 2026-12-11, and responses carry `Sunset: 2028-02-01`). `entityMappings` is the forward-compatible binding, which is why cloud entities exist only there.

### Minimal Valid POST Body

```json
{
    "displayName": "Rule Name",
    "isEnabled": true,
    "queryCondition": {
        "queryText": "SecurityEvent\r\n| where TimeGenerated > ago(1h)\r\n| ..."
    },
    "schedule": {
        "period": "1H"
    },
    "detectionAction": {
        "alertTemplate": {
            "title": "Alert Title",
            "description": "Alert description text.",
            "severity": "medium",
            "category": "Discovery",
            "recommendedActions": null,
            "mitreTechniques": ["T1069.001"],
            "impactedAssets": [
                {
                    "@odata.type": "#microsoft.graph.security.impactedDeviceAsset",
                    "identifier": "deviceName"
                }
            ],
            "entityMappings": {
                "hosts": [ { "nameColumn": "DeviceName" } ]
            }
        },
        "responseActions": []
    }
}
```

> **`impactedAssets`**: Keep at least 1 manifest entry (the scripts enforce it). The API itself stopped rejecting an empty array (see the update in [Pitfall 13](#pitfall-13-impactedassets-must-be-non-empty)); the older `400 BadRequest` no longer reproduces. Each entry maps to a device, user or mailbox asset, or to a [cloud asset type](#cloud-asset-types-wizard-link-and-graph) (`entityMappings` only).

> **`recommendedActions`**: Can be `null` or a string. The portal sets it to `null` by default.

> **`responseActions`**: **Must always be `[]`** — response actions are prohibited in LLM-authored detections (see [Critical Rules](#-critical-rules---read-first-)). Must be `[]`, not `null` — sending `null` causes `400 Bad Request`. See [Pitfall 10](#pitfall-10-powershell-empty-array-swallowing--organizationalscope).

> **`organizationalScope`**: Omit this field entirely for tenant-wide rules (the API default). Including `"organizationalScope": null` explicitly may cause `400 Bad Request` in some API versions.

> **Custom details (not shown above):** The API also supports a `customDetails` array of key-value pairs surfaced in the alert side panel. Each rule supports up to 20 KVPs with a combined 4KB size limit. Keys are display labels; values are query column names. See [MS Learn](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#add-custom-details-preview).

> **Related evidence (not shown above):** Beyond `impactedAssets`, the entity mapping also supports linking **related evidence** entities (Process, File, Registry value, IP, OAuth application, DNS, Security group, URL, Mail cluster, Mail message). These provide correlation context but are not impacted assets. See [MS Learn](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#link-entities).

### Dynamic Alert Titles and Descriptions

Alert titles and descriptions can reference query result columns using `{{ColumnName}}` syntax, making alerts self-descriptive:

```json
{
    "title": "Admin Group Enumeration by {{AccountName}} on {{DeviceName}}",
    "description": "User {{AccountName}} enumerated group {{TargetGroupName}} on the device."
}
```

| Constraint | Limit |
|------------|-------|
| Max unique dynamic columns | **3 unique `{{Column}}` references TOTAL across `title` AND `description` combined** — NOT per field.  E.g., the example above uses `AccountName` + `DeviceName` in title and `AccountName` + `TargetGroupName` in description = 3 unique columns (AccountName is reused). Exceeding this returns `400 Bad Request` with "Dynamic properties in alertTitle and alertDescription must not exceed 3 fields". |
| | **⚠️ Discrepancy with MS Learn docs:** The [official documentation](https://learn.microsoft.com/defender-xdr/custom-detection-rules) states "The number of columns you can reference in each field is limited to three" (i.e., 3 per field). However, the Graph API empirically enforces **3 unique columns total** across both fields combined (confirmed Feb 2026). The portal UI may enforce the per-field limit differently than the API. Use 3 unique total as the safe limit for Graph API deployments. |
| Format | `{{ExactColumnName}}` — must match a column in query output |
| Markup | Plain text only — HTML, Markdown, and code are sanitized |
| URLs | Must use percent-encoding format |

---

## Frequency & Lookback

### Lookback Windows by Frequency

Each frequency has a built-in lookback window. Results outside this window are ignored even if the query requests them:

| Frequency | Lookback Period | Query Filter Recommendation |
|-----------|----------------|-----------------------------|
| NRT (Continuous) | Streaming | No time filter needed — events processed as collected |
| Every 1 hour | Past **4 hours** | `ago(4h)` or `ago(1h)` |
| Every 3 hours | Past **12 hours** | `ago(12h)` or `ago(3h)` |
| Every 12 hours | Past **48 hours** | `ago(48h)` or `ago(12h)` |
| Every 24 hours | Past **30 days** | `ago(30d)` or `ago(24h)` |
| Custom (Sentinel only) | Customizable, not a fixed multiple (see below) | Match lookback |

**Custom (Sentinel-only) lookback limits, per Learn:** sub-hourly frequencies are limited to a lookback under 48 hours; frequencies longer than one day allow up to 14 days; daily or shorter allow up to 30 days. Learn's wording for the last two ranges is ambiguous (they overlap), so treat them as a ceiling and confirm in the wizard. The older "4× frequency (<daily) or 30d" shorthand is not in Learn and was removed. Defender-data rules always use the fixed lookbacks in the table above.

> **`ingestion_time()` and the lookback (Learn):** custom detections evaluate `ingestion_time()` to allow for ingestion delay, so events whose `Timestamp` or `TimeGenerated` is older than the lookback can still be evaluated. Learn also says the service prefilters data by the lookback, so a `Timestamp`/`TimeGenerated` filter is only needed to narrow the window further.

> **Tip:** Match the query time filter to the run frequency (`ago(1h)` for 1H rules), not the full lookback window. The lookback ensures late-arriving data is caught, but your filter should target the detection window.

### NRT Constraints

NRT (Continuous, `period: "0"`) rules have stricter requirements than scheduled rules:

| Constraint | Detail |
|------------|--------|
| **Single table only** | Query must reference exactly one table — no joins or unions |
| **No `let` statements** | `let` variables are silently rejected — the API returns a generic `400 Bad Request` with no useful error message. **Always inline dynamic arrays/lists directly in `where` clauses.** This constraint is **not listed in the [official NRT docs](https://learn.microsoft.com/defender-xdr/custom-detection-rules#queries-you-can-run-continuously)** (which list only 4 constraints) but is consistently reproducible via Graph API (empirically confirmed Feb 2026). |
| **No `externaldata`** | Cannot use the `externaldata` operator |
| **No comments** | Query text must not contain any comment lines (`//`) |
| **Supported operators only** | Limited to [supported KQL features](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/data-collection-transformations-structure#supported-kql-features). **`tostring()` on dynamic columns is rejected** — use native string columns instead (e.g., `Properties` instead of `tostring(Properties_d)`). See [Pitfall 11](#pitfall-11-tostring-on-dynamic-columns-rejected-in-nrt-mode). |
| **No time filter needed** | NRT processes events as they stream in. The platform pre-filters automatically. `Timestamp > ago(1h)` is unnecessary but harmless. **However, `ingestion_time()` is rejected** when an NRT rule is enabled (`400 Bad Request`; a disabled create passes, which is a false pass). Learn's sample uses it but also uses `summarize`, which NRT rejects, so it is not a counter-example. See [Pitfall 17](#pitfall-17-ingestion_time-rejected-in-nrt-rules). |
| **Generally available columns only** | Learn: only generally available columns support Continuous (NRT) frequency. |

### NRT-Supported Tables

Not all tables support NRT frequency. Use NRT only with these tables:

**Defender XDR tables:**
`AlertEvidence`, `CloudAppEvents`, `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceFileEvents`, `DeviceImageLoadEvents`, `DeviceLogonEvents`, `DeviceNetworkEvents`, `DeviceNetworkInfo`, `DeviceInfo`, `DeviceProcessEvents`, `DeviceRegistryEvents`, `EmailAttachmentInfo`, `EmailEvents`\*, `EmailPostDeliveryEvents`, `EmailUrlInfo`, `IdentityDirectoryEvents`, `IdentityLogonEvents`, `IdentityQueryEvents`, `UrlClickEvents`

\* `EmailEvents`: `LatestDeliveryLocation` and `LatestDeliveryAction` columns are excluded from NRT.

**Sentinel tables:**
`ABAPAuditLog_CL`, `ABAPChangeDocsLog_CL`, `AuditLogs`, `AWSCloudTrail`, `AWSGuardDuty`, `AzureActivity`, `CommonSecurityLog`, `GCPAuditLogs`, `MicrosoftGraphActivityLogs`, `OfficeActivity`, `Okta_CL`, `OktaV2_CL`, `ProofpointPOD`, `ProofPointTAPClicksPermitted_CL`, `ProofPointTAPMessagesDelivered_CL`, `SecurityAlert`, `SecurityEvent`, `SigninLogs`

> **Important:** `SecurityEvent` and `SigninLogs` support NRT — our Event ID 4799/4702 queries can run as NRT if they meet the single-table/no-joins constraint.

> **Generally available columns only.** Learn: "Only generally available columns support **Continuous (NRT)** frequency." A query that reads a preview column on an otherwise NRT-supported table is not NRT-eligible; use 1H.

### NRT Cost and Migration (Learn, Dec 2026)

Learn states that Continuous (NRT) "has minimal to no impact on your resource usage" and recommends it for any qualifying rule. The custom detection rules page also has a **Migrate now** button that lists every existing rule whose KQL fits NRT and converts the ones you select. So NRT is not a cost trade-off; the only reason to stay on 1H is that the table's ingestion lag erases the speed benefit ([Pitfall 12](#pitfall-12-nrt-supported--nrt-practical--check-ingestion-lag)). Note that **Migrate now** judges the KQL only, not ingestion lag or the extra constraints in this section that Learn does not list (`let`, `tostring()`, `ingestion_time()`).

### Ingestion Lag Consideration — NRT Suitability

A table being NRT-supported means the API **accepts** NRT rules — not that NRT is the right choice. If a table's ingestion lag exceeds the detection frequency benefit, NRT adds no detection speed. See [Pitfall 12](#pitfall-12-nrt-supported--nrt-practical--check-ingestion-lag) for a per-table ingestion lag assessment and recommendation matrix. **Rule of thumb: if ingestion lag > 30 min, use 1H scheduled instead** (the reason is latency, not rule cost).

### Custom Frequency (Sentinel Data Only)

For rules based entirely on Sentinel-ingested data, a custom frequency is available:
- **Range:** 5 minutes to 14 days
- **Lookback:** can be customized for Sentinel-only rules, within the limits in [Lookback Windows by Frequency](#lookback-windows-by-frequency). The Graph API takes `schedule.lookback` (an ISO 8601 duration that must be at least `schedule.frequency`; the service derives a default when omitted, which is not documented and has not been verified here)
- **Requirement:** Data must be available in Microsoft Sentinel (not XDR-only tables). Defender data does not support scoping when a custom frequency is used

---

## Deployment Paths — Graph API vs Detection Wizard Link

A validated rule (manifest entry) can leave this skill by **two paths**. Pick by what the user asked for, not by habit.

| | **A. Graph API (script)** | **B. Detection Wizard link** |
|---|---|---|
| Trigger words | "deploy", "create the rule", "push", "make it live", "batch deploy" | "author", "draft", "prepare", "give me a link", "open in the wizard", or no deployment intent stated |
| Who creates the rule | The agent, via `Deploy-CustomDetections.ps1` / `Invoke-MgGraphRequest` | **The analyst**, by clicking Save in the Defender portal (attributed to them in audit logs) |
| Needs | PowerShell, `Microsoft.Graph.Authentication`, `CustomDetection.ReadWrite.All`, interactive sign-in | Nothing: a browser signed in to the target tenant |
| Tenant change by the agent | Yes (gated, see [Deployment Workflow](#deployment-workflow)) | **None** — generating a link is read-only |
| Rules per run | Many (manifest) | **One per link** (run once per rule) |
| Best for | Batch, CI, repeatable rollout | Single rule, review-first, environments without Graph consent, demos |
| Failure mode | `400`/`409` learned after the POST | The wizard shows problems before Save |

**Default:** when the user asked to *author/draft/prepare* a detection, finish with the manifest **and offer the wizard link**. Never deploy via Graph without deployment intent.

### Wizard link commands

```powershell
python .github/skills/detection-authoring/wizard_link.py validate <manifest.json> [--index N]
python .github/skills/detection-authoring/wizard_link.py from-manifest <manifest.json> --index N --out-dir temp/wizard_links
python .github/skills/detection-authoring/wizard_link.py selftest
# Attach a link to every cd_ready query in query files or folders (v2: NRT/scheduled adaptation, no tid, idempotent):
python .github/skills/detection-authoring/query_file_wizard_links.py queries/<domain>/<file>.md [--dry-run] [--refresh] [--check]
#   --report r.json            per-query status (ok / existing / skip + reason + adaptations)
#   --emit-json q.json --chunk 14000   write the converted detection-form KQL (chunked) so it can be executed in Advanced Hunting first
#   --annotate-file a.json     [{id, miss:[cols], cols:[output cols]}] hand-written column data (legacy)
#   --cols-file cols.json      {id: {cols:[...]}} from run_ah_columns.py -> computes required columns per table family, maps device entities to deviceId on Defender tables
#   --only-ids ids.json        process only these query IDs and leave every other link untouched
#   --exclude-file ids.txt     skip queries that failed execution testing
#   --manifest-out m.json      write the converted rules as a Deploy-CustomDetections manifest (only status "ok" rules; add --refresh when links already exist, and --dry-run to leave the .md untouched)
# Execute the converted queries and get their output columns (Device* tables via your `az login`; see the script docstring for other tables):
python .github/skills/detection-authoring/query_file_wizard_links.py queries --dry-run --refresh --emit-json temp/all_q.json --quiet
python .github/skills/detection-authoring/run_ah_columns.py temp/all_q.json temp/cols.json --only-device
```

**`query_file_wizard_links.py` rules of thumb.** Every new `cd_ready: true` query in `queries/**` gets a link from this helper (never hand-typed). It converts the hunting KQL to detection form (NRT: no time filter and no `let`/`union`/`join`/`summarize`/dynamic `tostring`, otherwise it falls back to `1H` and says so in the link line; scheduled: `ingestion_time() > ago(<frequency>)`), keeps the metadata schedule in step, prunes the link when a query is set to `cd_ready: false`, and **skips and lists** anything it cannot convert safely (no impacted entity, variable or multi-window time logic, placeholders). Execute the converted queries (`--emit-json`, then `run_ah_columns.py`, or `RunAdvancedHuntingQuery` with `| getschema | project ColumnName` for non-Device tables) and pass the result with `--cols-file`. **Fix the query rather than leave a note:** the query itself must output the columns the rule needs, so the link carries no "before saving" warning (the helper only adds that warning for what is still missing). Run `wizard_link.py verify <file>` (exit 0) afterwards. Pitfall: tool outputs are limited to ~20 KB, so read emitted chunks one file at a time.

**Required output columns by table family** (what `--cols-file` checks):

| Tables | Output must contain | Impacted entity |
|---|---|---|
| Defender device tables (`DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents`, …) | `Timestamp`, `ReportId`, `DeviceId` | Machine → **`DeviceId`** (unique and stable; a name can be reused or renamed) |
| Other Defender XDR tables (`EmailEvents`, `UrlClickEvents`, `CloudAppEvents`, `EntraIdSignInEvents`, …) | `Timestamp` (or `TimeGenerated`), `ReportId` | user / mailbox column the query outputs (`AccountObjectId`, `AccountUpn`, `RecipientEmailAddress`) |
| Sentinel / Log Analytics tables (`SigninLogs`, `AuditLogs`, `SecurityEvent`, `AzureActivity`, …) | `TimeGenerated` as-is (never alias `Timestamp`); a proxy `ReportId` (e.g. `CorrelationId`) is only recommended | column the query outputs |

Patterns that satisfy this without changing what the hunt returns:
- **Row-level `project`:** append `ReportId`, `DeviceId` (and `Timestamp`) to the final `project`.
- **`summarize`:** add `arg_max(Timestamp, ReportId, DeviceId)` (add `DeviceName` too when it is not a `by` key); if a `bin(Timestamp, …)` is a `by` key use `ReportId = take_any(ReportId)` instead; for Sentinel tables add `TimeGenerated = max(TimeGenerated)`. Add `DeviceId` to the `by` list when `DeviceName` is already there.
- **Joins:** take `ReportId`, `DeviceId` and the time from the device-side event (right-hand columns are suffixed `ReportId1`/`TimeGenerated1`).
- **Unions over tables with different `ReportId` types** (Device tables are `long`, Email/Url tables are `string`): use `ReportId = tostring(ReportId)` in every branch.
- **Snapshot tables** (`DeviceTvm*`) have no `Timestamp` or `ReportId` and cannot back a custom detection: set `cd_ready: false`.
- **No row-level entity** (a source IP with a list of targets, a Key Vault or an MCP server URL): set `cd_ready: false` and say why in `adaptation_notes` (a Sentinel analytics rule can map those entities). Cloud resources and apps are mappable: use `azureResource`, `amazonResource`, `googleCloudResource` or `cloudApplication` (see [Cloud asset types](#cloud-asset-types-wizard-link-and-graph)) when the query outputs the resource ARN, resource ID, project or app identifier.
- **Entity column with another name** (`ActorName`, `UserUpn`, `CallerObjectId`): keep the metadata identifier a valid wizard one (`accountUpn`, `accountObjectId`, `deviceName`) and name the column: `identifier: accountUpn` plus `column: ActorName`. Custom `_CL` tables and the legacy `impacted_entities: [{entity_type, column}]` form are understood (entity types User, Device, Mailbox, CloudApplication, AzureResource, AmazonResource, GoogleCloudResource).
- **Baseline / first-seen queries:** a `let` reference set that is used through `leftanti`, `in (...)` or `toscalar(...)` keeps its own window (up to 30 days) and only the main event window is rewritten to `ingestion_time()`. A baseline longer than 30 days (beyond Advanced Hunting retention), or a comparison window outside such a `let`, is skipped: set `cd_ready: false`.

- `validate` ports the deploy script's pre-flight checks (non-empty `impactedAssets`, case-sensitive identifier enum, ≤ 3 unique `{{Column}}` across title + description, schedule/severity/category enums, no `responseActions`, NRT query rules) so **no link is produced for a rule the API would reject**.
- `from-manifest` reads the **same manifest** as `Deploy-CustomDetections.ps1` (no second format), refuses rules that fail validation, prints what it could **not** carry, and writes `<slug>.txt` (the link) and `<slug>.rule.json`. `?tid=` defaults to `tenant_id` from `config.json`.
- Link format: `https://security.microsoft.com/v2/custom_detection?tid=<tenant>#customDetectionRule=<base64url(gzip(JSON))>`. The fragment is client-side only (never sent to a server).

**🔴 Never type, retype or paste a wizard token yourself.** It is 1–3 KB of base64; one altered character silently breaks the link. Generate it with the helper, write it to a file, and put it in Markdown with a placeholder: write `{{WIZARD_LINK}}` where the link belongs, then run `wizard_link.py insert <report.md> --link-file <link.txt>` and `wizard_link.py verify <report.md> --link-file <link.txt>` (exit code 0 required). In chat, point to the saved file; show the raw link only if the user asks.

### What a link carries (and does not)

Carried: rule name, KQL, rule description, **alert title and alert description (including dynamic `{{Column}}` text)**, frequency (**NRT**, 1H, 3H, 12H, 24H), severity, category (tactic), MITRE techniques, recommended actions, impacted/related entities mapped from `impactedAssets` + `entityMappings`.
**Not carried** (the helper prints a note for each): custom details, response actions (always empty by policy), entity types without a verified wizard mapping (skipped, never guessed). Rule description shows `{{Col}}` placeholders as `<Col>`; the alert description keeps them. Perception provenance keys (`source`, `reportId`, `candidateId`, `sessionId`) are **not** emitted for repo-authored rules. Use path A if a *Not carried* item matters.

> **Observed, not documented.** The link format was reverse-engineered from Perception's reports. The helper fails loudly if a payload no longer decodes, and path A remains the fallback. Experiment status: see [Pitfall 20](#pitfall-20-the-detection-wizard-link-format-is-observed-not-documented).

### After the analyst saves

State clearly that nothing is deployed until they click Save in the portal (review the prefilled entities, schedule and alert details; the first run backfills 30 days, see [Critical Rules](#-critical-rules---read-first-)). On request, confirm the rule exists with a **read-only** `GET /beta/security/rules/detectionRules` (see [List All Rules](#list-all-rules)) and run the existing duplicate-`displayName` check.

---

## Deployment Workflow

> **🔴 DEPLOYMENT GATE:** Only proceed to Steps 2-3 (API calls) when the user has **explicitly requested deployment**. Trigger phrases: "deploy", "create the rule", "push", "POST it", "make it live". If the user asked to "author", "write", "create a manifest", "prepare", or "draft" a detection — stop after validation (Step 1) and manifest generation. Present the manifest JSON for review, **offer the [wizard link](#deployment-paths--graph-api-vs-detection-wizard-link) (it changes no tenant state, so it is allowed in author mode)**, and wait for explicit deployment confirmation before any Graph call.

### Single Rule Deployment

**Step 1: Validate the query in Advanced Hunting**

Run the adapted query with a 1h lookback to validate schema:

```
Use RunAdvancedHuntingQuery with the adapted KQL query.
Confirm: 0 or more results, correct column schema (TimeGenerated, DeviceName, AccountName, etc.)
```

Then run with 30d lookback to confirm it returns real data:

```
Change ago(1h) to ago(30d) for the validation run.
Verify results contain expected columns and realistic data.
```

**Step 2: Check for duplicates, then build and POST the rule**

```powershell
. .\.github\skills\detection-authoring\Connect-TenantGraph.ps1
Connect-TenantGraph -Scopes 'CustomDetection.ReadWrite.All' | Out-Null

# Pre-flight: check if rule name already exists
$ruleName = "Rule Name"
$existing = (Invoke-MgGraphRequest -Method GET `
    -Uri "/beta/security/rules/detectionRules" -OutputType PSObject).value `
    | Where-Object { $_.displayName -eq $ruleName }
if ($existing) {
    Write-Host "Rule '$ruleName' already exists (ID: $($existing.id)). Skipping POST."
    return
}

$body = @{
    displayName = $ruleName
    isEnabled = $true
    queryCondition = @{
        queryText = "SecurityEvent`r`n| where TimeGenerated > ago(1h)`r`n| ..."
    }
    schedule = @{ period = "1H" }
    detectionAction = @{
        alertTemplate = @{
            title = "Alert Title"
            description = "Description"
            severity = "medium"
            category = "Discovery"
            recommendedActions = $null
            mitreTechniques = @("T1069.001")
            impactedAssets = @(
                @{
                    "@odata.type" = "#microsoft.graph.security.impactedDeviceAsset"
                    identifier = "deviceName"
                }
            )
        }
        responseActions = @()
    }
} | ConvertTo-Json -Depth 10

$result = Invoke-MgGraphRequest -Method POST `
    -Uri "/beta/security/rules/detectionRules" `
    -Body $body -ContentType "application/json" -OutputType PSObject
```

**Step 3: Verify creation**

```powershell
$rules = Invoke-MgGraphRequest -Method GET `
    -Uri "/beta/security/rules/detectionRules" -OutputType PSObject
$rules.value | Select-Object id, displayName, isEnabled,
    @{N='Schedule';E={$_.schedule.period}},
    @{N='Status';E={$_.lastRunDetails.status}} | Format-Table -AutoSize
```

---

## Batch Deployment

Use the companion script [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) for manifest-driven batch deployment.

> **🔴 Sign-in hand-off:** the script signs in first and may need a device code that only the user can enter (valid about 15 minutes). Start it in **async** mode, read the output within about 10 seconds and put the code, URL and target tenant in front of the user with **`ask_user`** (a code in tool output is not visible to them); then poll to completion. See the "Sign-in is a hand-off" rule in the critical rules and [Authentication](#authentication).

> **Manifest storage:** Save manifest JSON files in the `temp/` folder (gitignored). Manifests are deployment artifacts, not versioned query definitions.

### Manifest Format

See [example-manifest.json](example-manifest.json) for a complete 2-rule reference covering NRT and scheduled (with `summarize`/`arg_max`) patterns.

The script reads a JSON file containing an array of rule definitions:

```json
[
    {
        "displayName": "Admin Group Enumeration by Non-Admin User",
        "title": "Admin Group Enumeration by {{AccountName}} on {{DeviceName}}",
        "queryText": "SecurityEvent\r\n| where TimeGenerated > ago(1h)\r\n| ...",
        "schedule": "0",
        "severity": "medium",
        "category": "Discovery",
        "mitreTechniques": ["T1069.001", "T1087.001"],
        "description": "User {{AccountName}} enumerated the local Administrators group.",
        "recommendedActions": "Verify whether the user has a legitimate reason to enumerate admin group membership.",
        "impactedAssets": [
            { "type": "device", "identifier": "deviceName" },
            { "type": "user", "identifier": "accountSid" }
        ],
        "responseActions": []
    }
]
```

### Bulk-deploy the `cd_ready` queries of a query file

**One command. Never hand-decode wizard links or hand-write or hand-edit a manifest from a `queries/` file.** `Deploy-CustomDetections.ps1 -QueryFile` builds the manifest from the file's `cd-metadata` blocks (the same conversion the links use: NRT/scheduled adaptation, entity mappings; the `.md` is not modified). It already applies the naming convention (an em or en dash in a title becomes a colon) and binds device entities by `deviceId` on Defender device tables whose projection includes `DeviceId`, so no manual manifest edits are needed (title-casing is the only style point left to review). It then runs the wizard pre-flight validation and stops on a failure, lists what was skipped (`cd_ready: false` or not safely convertible), and (unless `-PreflightOnly`) signs in tenant-safely and runs the deploy. **After each rule is created it reads the saved rule back in the same session** (display name, schedule, enabled, query text, severity, `impactedAssets`, entity mappings, no response actions) and reports `Verified: OK` or the mismatch with what it observed (for example `[observed: impactedAssets=0; entityMappings: accounts=1]`); report that column to the user, and fix or delete a rule that does not read back clean. **`entityMappings` is the real entity binding:** the API can return `impactedAssets` empty for some identifiers (observed for `servicePrincipalId`) while the mapping is stored, so a rule is only flagged when the mappings are missing or incomplete (or, if the API returns no mappings, when `impactedAssets` is empty). Do not run a separate Graph call to double-check a read-back: it needs a second sign-in, and the message already says what was observed. No second sign-in is needed. To check rules that were **already deployed** (read-only, creates nothing, read-only scope), add `-VerifyOnly`: it finds each rule by display name (case-insensitive) and reports `Verified: OK`, the mismatch, or `NotFound`. Usage:

```powershell
# 1. Pre-flight: NO sign-in. Builds the manifest, validates every rule offline, writes temp/<file>_tests.json
.\.github\skills\detection-authoring\Deploy-CustomDetections.ps1 -QueryFile .\queries\<domain>\<file>.md -PreflightOnly
# 2. (no script) run each rule's test_kql in Advanced Hunting, review the rows, present the table, get approval
# 3. Real deploy: the ONLY Graph sign-in of the job, only on explicit deploy wording (all rules, or a numbered subset)
.\.github\skills\detection-authoring\Deploy-CustomDetections.ps1 -QueryFile .\queries\<domain>\<file>.md
.\.github\skills\detection-authoring\Deploy-CustomDetections.ps1 -QueryFile .\queries\<domain>\<file>.md -OnlyIndex 1,3
# Later: read back rules that already exist (read-only; creates nothing; its own read-only sign-in)
```

**Payload schema (`-Schema`).** Learn's `detectionRule` reference (Graph beta) now documents `isEnabled`, `schedule.period`, `schedule.nextRunDateTime`, `responseActions`, `detectorId` and `lastRunDetails` as **deprecated, with removal dated 2026-10-01**. Their replacements are `status` (`enabled`, `disabled`, `autoDisabled`), `schedule.frequency` and `schedule.lookback` (ISO 8601 durations such as `PT1H`, `P1D`), `detectionAction.automatedActions`, `detectionAction.incidentConfiguration` and `detectionAction.organizationalScope`. As of the last tenant run the legacy payload is still accepted, so `-Schema Legacy` (the default) keeps sending it. `-Schema Current` sends `status` and `schedule.frequency` instead (and no `responseActions`). **Verified Dec 2026 (Graph):** `Current` creates 1H rules and NRT rules (`frequency` `PT0S`) and both read back OK. Learn still does not document `PT0S`, and the deprecated fields' behaviour after the removal date is unknown. The read-back (post-create and `-VerifyOnly`) accepts either shape, so rules deployed either way verify. If a deploy starts failing with a `400` that names `isEnabled` or `period`, rerun with `-Schema Current`.

```powershell
# Test the documented replacement fields (creates real rules; delete them afterwards)
.\.github\skills\detection-authoring\Deploy-CustomDetections.ps1 -QueryFile .\queries\<domain>\<file>.md -OnlyIndex 1 -Schema Current -Force
```

**Plan for exactly one sign-in.** Do **not** run a Graph `-DryRun` first: it needs its own read-only sign-in and a later deploy needs a second (write scope). The deploy already skips rules that exist (they show as Skipped) and the offline pre-flight has already validated the rules, so a dry run adds nothing. Use `-DryRun` only if the user explicitly asks to see which rules already exist in the tenant before testing, and say it costs an extra sign-in.

The script runs **no query** and compiles nothing; testing (step 2) is your job and is **required before a real deploy** (next section). Tell the user what was skipped and why. The manual pieces (`--manifest-out`, `wizard_link.py validate`) remain available for custom flows, and the sign-in hand-off rule above still applies (async run, `ask_user` for the device code).

### Test before you deploy (required for any bulk deploy)

**"Tested" means the query was executed and its rows were reviewed. A `| getschema`, compile or column check is NOT a test** (it only proves the query parses and outputs the columns the rule needs; the wizard-link column check uses it, which is a different purpose). Never tell the user the queries were tested after a schema-only check; say "schema-checked" instead.

For every rule in the manifest (`-QueryFile` writes `temp/<file>_tests.json`, one entry per rule in manifest order, each with `test_kql`: the detection-form query widened to the 30 days Advanced Hunting keeps; NRT rules are unchanged):

1. **Run `test_kql` for real** with `RunAdvancedHuntingQuery` (parameter `kqlQuery`): get the **row count**, and the **daily volume** (`| summarize Rows = count(), Entities = dcount(<impacted entity column>) by bin(Timestamp, 1d)`) to estimate alerts per day against the 150-alerts-per-run cap.
2. **Read the actual rows** (`| take 10` plus the top entities by count) and judge them: what is the benign explanation, which process, user, device or file dominates, is it plausibly noise?
3. **Interpret by rule type:** 0 rows is the expected result for IOC and indicator sweeps and for rare-behavior detections, but it proves only "no hits in 30 days", not that the logic works; say so. Hits on a behavior rule must be explained before deploying. A rule that would exceed the alert cap, or that is dominated by one benign entity, needs tuning first (suggest the exclusion, do not silently add it).
4. **Present one table** before asking to deploy: rule, schedule, rows in 30 days, distinct entities, alerts per day estimate, one-line verdict (**deploy**, **tune first**, **hold**), and any sample evidence. Deploy only the rules the user approves from that table (`-OnlyIndex`).
5. A query that fails to run, or lacks a required column, gets **fixed or excluded** (`--exclude-file`), never deployed.

Record what was run: the number of queries executed, and which returned rows. If time or the query-rate limit (45 calls per minute) prevents running everything, say which rules were **not** tested and do not deploy those without the user's explicit approval.

### Usage

```powershell
# Dry-run — validate all queries in Advanced Hunting without creating rules
.\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json -DryRun

# Deploy all rules from manifest (skips existing rules by default)
.\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json

# Deploy and overwrite — attempt POST even if rule name exists (may cause 409)
.\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json -Force
```

---

## Lifecycle Management

### List All Rules

```powershell
$rules = Invoke-MgGraphRequest -Method GET `
    -Uri "/beta/security/rules/detectionRules" -OutputType PSObject
$rules.value | Select-Object id, displayName, isEnabled,
    @{N='Schedule';E={$_.schedule.period}},
    @{N='LastRun';E={$_.lastRunDetails.status}},
    @{N='Created';E={$_.createdDateTime}} | Format-Table -AutoSize
```

### Get Rule by ID

```powershell
$rule = Invoke-MgGraphRequest -Method GET `
    -Uri "/beta/security/rules/detectionRules/5632" -OutputType PSObject
$rule | ConvertTo-Json -Depth 10
```

### Update Rule (PATCH)

`PATCH /beta/security/rules/detectionRules/{id}` — send only the fields you want to change. All fields are optional.

**Updatable fields:**

| Field Path | Type | Notes |
|-----------|------|-------|
| `displayName` | String | Rule name — follow [Naming Convention](#naming-convention) |
| `isEnabled` | Boolean | Enable/disable without deleting. **Deprecated** (removal was dated 2026-10-01); `status` replaces it |
| `status` | String | `enabled`, `disabled` (read-only `autoDisabled`). Not yet tested here |
| `queryCondition.queryText` | String | KQL query — validates before saving |
| `schedule.period` | String | `0` (NRT), `1H`, `3H`, `12H`, `24H`. **Deprecated**; `schedule.frequency` (ISO 8601, e.g. `PT1H`) replaces it |
| `schedule.lookback` | String | ISO 8601 duration, at least `frequency`; not supported for NRT rules. Not yet tested here |
| `detectionAction.alertTemplate.title` | String | Alert title (supports `{{Column}}` variables) |
| `detectionAction.alertTemplate.description` | String | Alert description (supports `{{Column}}` variables) |
| `detectionAction.alertTemplate.severity` | String | `informational`, `low`, `medium`, `high` |
| `detectionAction.alertTemplate.category` | String | ATT&CK tactic (e.g., `CredentialAccess`) |
| `detectionAction.alertTemplate.recommendedActions` | String | `null` to clear |
| `detectionAction.alertTemplate.impactedAssets` | Array | `null` to clear |
| `detectionAction.responseActions` | Array | **Always `[]`** — see critical rules |

**Examples:**

```powershell
# Rename a rule
$body = @{ displayName = 'Cloud Password Spray: Multi-Account Failed Auth from Single IP' } | ConvertTo-Json
Invoke-MgGraphRequest -Method PATCH `
    -Uri "/beta/security/rules/detectionRules/6044" `
    -Body $body -ContentType "application/json"

# Change schedule and severity
$body = @{
    schedule = @{ period = "24H" }
    detectionAction = @{
        alertTemplate = @{ severity = "high" }
    }
} | ConvertTo-Json -Depth 10
Invoke-MgGraphRequest -Method PATCH `
    -Uri "/beta/security/rules/detectionRules/5632" `
    -Body $body -ContentType "application/json"

# Batch rename (loop pattern)
$renames = @{
    'Old Rule Name' = 'New Rule Name'
    'Another Old Name' = 'Another New Name'
}
$rules = (Invoke-MgGraphRequest -Method GET `
    -Uri "/beta/security/rules/detectionRules" -OutputType PSObject).value
foreach ($old in $renames.Keys) {
    $rule = $rules | Where-Object { $_.displayName -eq $old }
    if (-not $rule) { continue }
    $body = @{ displayName = $renames[$old] } | ConvertTo-Json
    Invoke-MgGraphRequest -Method PATCH `
        -Uri "/beta/security/rules/detectionRules/$($rule.id)" `
        -Body $body -ContentType "application/json"
}
```

### Delete Rule

```powershell
Invoke-MgGraphRequest -Method DELETE `
    -Uri "/beta/security/rules/detectionRules/5632"
```

> **⚠️ Deletion propagation delay:** After deleting a rule, the name remains reserved for ~30-60 seconds. Creating a rule with the same `displayName` during this window returns `409 Conflict` — but the rule may still be created despite the error. Always verify with a GET after creation.

### Enable/Disable Without Deleting

```powershell
# Disable
Invoke-MgGraphRequest -Method PATCH `
    -Uri "/beta/security/rules/detectionRules/5632" `
    -Body '{"isEnabled": false}' -ContentType "application/json"

# Enable
Invoke-MgGraphRequest -Method PATCH `
    -Uri "/beta/security/rules/detectionRules/5632" `
    -Body '{"isEnabled": true}' -ContentType "application/json"
```

---

## Existing Rule Discovery

Before authoring new custom detections, check what Analytic Rules (Sentinel) and Custom Detection rules (Defender XDR) already exist for the same table, EventID, or keyword. This avoids duplicating coverage and helps identify gaps.

### Step 0: Construct the Analytic Rules URL (once per session)

```powershell
$cfg = Get-Content config.json | ConvertFrom-Json
$sub = $cfg.subscription_id
$rg  = $cfg.azure_mcp.resource_group
$ws  = $cfg.azure_mcp.workspace_name
$arUrl = "https://management.azure.com/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.OperationalInsights/workspaces/$ws/providers/Microsoft.SecurityInsights/alertRules?api-version=2024-09-01"

# Verify (should return rule count)
az rest --method get --url $arUrl --query "length(value)" -o tsv 2>$null
```

> All patterns below reuse `$arUrl`. The Sentinel REST API returns the full KQL query text for every rule — there is no server-side content filtering, so we pull all rules in one call and filter client-side with JMESPath `contains()`.

### Search Analytic Rules by Table Name or Keyword

```powershell
# Which rules reference a specific table? (e.g., SecurityEvent)
az rest --method get --url $arUrl `
  --query "value[?properties.query && contains(properties.query, 'SecurityEvent')].{name: properties.displayName, severity: properties.severity, enabled: properties.enabled}" `
  -o table 2>$null
```

### Search Analytic Rules by EventID

```powershell
# Which rules reference a specific EventID?
az rest --method get --url $arUrl `
  --query "value[?properties.query && contains(properties.query, '<EventID>')].{name: properties.displayName, severity: properties.severity, enabled: properties.enabled}" `
  -o table 2>$null
```

To see the surrounding KQL context of a match:

```powershell
az rest --method get --url $arUrl `
  --query "value[?properties.query && contains(properties.query, '<EventID>')].properties.query" `
  -o tsv 2>$null | Select-String -Pattern '<EventID>' -Context 1,1
```

### Search Analytic Rules for ASIM Parser Dependencies

```powershell
$rules = az rest --method get --url $arUrl `
  --query "value[?properties.enabled==``true`` && properties.query].{displayName: properties.displayName, query: properties.query}" `
  -o json 2>$null | ConvertFrom-Json

$asimRules = $rules | Where-Object { $_.query -match '_Im_|_ASim_' }
$asimRules | ForEach-Object {
    $schemas = [regex]::Matches($_.query, '_Im_(\w+)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
    Write-Host "$($_.displayName): $($schemas -join ', ')"
}
```

### Dump All Enabled Rule Queries for Local Search

```powershell
az rest --method get --url $arUrl `
  --query "value[?properties.enabled==``true`` && properties.query].{name: properties.displayName, query: properties.query}" `
  -o json > temp/analytic_rule_queries.json

# Then search locally for any pattern
Get-Content temp/analytic_rule_queries.json | Select-String -Pattern 'EventID\s*(==|in\s*\(|has|contains)' -AllMatches
```

### Search Custom Detection Rules (Graph API)

**⚠️ Important:** Use `Invoke-MgGraphRequest` via the terminal (default route). Graph MCP can also read this endpoint, but only if `CustomDetection.Read.All` is consented on your Graph MCP app registration (otherwise 403 naming the scope; after adding it, call `request_access` once). Never use Graph MCP to create, update or delete rules.

```powershell
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
. .\.github\skills\detection-authoring\Connect-TenantGraph.ps1
Connect-TenantGraph -Scopes 'CustomDetection.Read.All' | Out-Null

$response = Invoke-MgGraphRequest -Method GET `
    -Uri '/beta/security/rules/detectionRules?$select=id,displayName,isEnabled,queryCondition,schedule,lastRunDetails,createdDateTime,lastModifiedDateTime' `
    -OutputType PSObject
```

Then filter by table name or keyword:

```powershell
# Which CD rules reference SecurityEvent?
$response.value | Where-Object { $_.queryCondition.queryText -match 'SecurityEvent' } |
    Select-Object displayName, isEnabled, @{N='Query';E={$_.queryCondition.queryText}}

# Which CD rules reference a specific EventID?
$response.value | Where-Object { $_.queryCondition.queryText -match '4688|ProcessCreate' } |
    Select-Object displayName, isEnabled, @{N='Query';E={$_.queryCondition.queryText}}
```

Identify stale rules (no run in 90 days):

```powershell
$cutoff = (Get-Date).AddDays(-90).ToString('yyyy-MM-ddTHH:mm:ssZ')
$response.value | Where-Object {
    $_.lastRunDetails.lastRunDateTime -and $_.lastRunDetails.lastRunDateTime -lt $cutoff
} | Select-Object displayName, isEnabled,
    @{N='LastRun';E={$_.lastRunDetails.lastRunDateTime}},
    @{N='Status';E={$_.lastRunDetails.status}}
```

### Key API Fields for Rule Discovery

| Source | Field Path | Content |
|--------|------------|---------|
| **Analytic Rules** (REST) | `properties.displayName` | Rule name |
| | `properties.query` | Full KQL query text |
| | `properties.severity` | High / Medium / Low / Informational |
| | `properties.enabled` | `true` / `false` |
| **Custom Detections** (Graph) | `displayName` | Rule name |
| | `queryCondition.queryText` | Full KQL query (AH syntax) |
| | `schedule.period` | `PT1H`, `PT24H`, `PT0S` (continuous) |
| | `lastRunDetails.lastRunDateTime` | Last execution timestamp |
| | `lastRunDetails.status` | `completed`, `failed`, `running` |
| | `isEnabled` | `true` / `false` |

> **Tip:** JMESPath `contains()` (used in `az rest --query`) is case-sensitive. For case-insensitive search, dump to JSON and use PowerShell `-match` instead.

---

## Known Pitfalls

### Pitfall 1: `Timestamp` vs `TimeGenerated` — Project As-Is

The query must project the timestamp column **exactly as it appears in the source table**. Do NOT alias one to the other.

| Source Table Type | Correct | Wrong |
|-------------------|---------|-------|
| Sentinel/LA tables (SecurityEvent, SigninLogs, AuditLogs, etc.) | `TimeGenerated = TimeGenerated` | `Timestamp = TimeGenerated` |
| XDR-native tables (DeviceEvents, DeviceProcessEvents, etc.) | `Timestamp` (native) | `TimeGenerated = Timestamp` |

The MS Learn docs confirm: "`Timestamp` or `TimeGenerated` — This column sets the timestamp for generated alerts. The query shouldn't manipulate this column and should return it exactly as it appears in the raw event." Aliasing across types causes `400 Bad Request`.

### Pitfall 2: Silent Rule Creation on Error Responses (400 AND 409)

**The API can silently create a rule even when it returns an error.** This applies to both `400 Bad Request` and `409 Conflict` responses.

**Cause A — 400 with partial validation:** A POST may pass structural validation (creating the rule) but fail a secondary check (e.g., `let` variable in NRT query, >3 dynamic fields). The API returns `400 Bad Request` — but the rule was already created. A subsequent retry with a fixed query then hits `409 Conflict` because the rule exists.

**Cause B — Deletion propagation delay:** Deleting a rule leaves a name reservation for ~30-60 seconds. POSTing a rule with the same `displayName` in this window returns `409 Conflict` — but the API may still create the rule.

**Cause C — Silent success + accidental retry:** When running `Invoke-MgGraphRequest` in a terminal, the POST may succeed but the output buffer splits across calls, making it look like nothing happened. Re-running the same POST produces a 409 because the rule was already created seconds earlier.

**Prevention:**
1. **Always run a GET before POST** to check if the rule name already exists (see [Step 2](#single-rule-deployment))
2. **Always verify with GET after ANY error response (400 or 409)** — the rule may have been created despite the error
3. **Never re-run a POST** without first checking via GET whether the previous attempt succeeded
4. **If a rule was silently created with a bad query**, use PATCH to update the `queryCondition.queryText` rather than deleting and re-creating

### Pitfall 3: `summarize` — Allowed Only With Row-Level Output

Custom detection queries must return row-level results with required columns (`TimeGenerated`, `DeviceName`, `ReportId`). A bare `summarize count()` or `make_set()` as the final operator fails validation because the output lacks these columns.

**However, `summarize` with `arg_max` IS allowed** when used to return the required columns alongside aggregation:

```kql
// ✅ ALLOWED — uses arg_max to preserve row-level columns
DeviceEvents
| where ingestion_time() > ago(1d)
| where ActionType == "AntivirusDetection"
| summarize (Timestamp, ReportId)=arg_max(Timestamp, ReportId), count() by DeviceId
| where count_ > 5
```

This pattern counts by entity but still returns `Timestamp`, `ReportId`, and `DeviceId` per row — satisfying the requirement. Use this for threshold-based detections ("alert when count > N").

### Pitfall 4: `az rest` Cannot Access This API; Graph MCP Is Read-Only and Scope-Gated

`az rest` lacks the `CustomDetection.ReadWrite.All` scope. Only `Invoke-MgGraphRequest` with interactive delegated auth works for create/update/delete. Graph MCP can read rules when `CustomDetection.Read.All` is consented on your Graph MCP app registration (403 naming the scope otherwise; call `request_access` once after adding the scope), but its read-only allow-list means it never writes.

### Pitfall 5: `recommendedActions` Type

The `recommendedActions` field is a `String` (not an array). Set to `null` if not needed. The portal always sets it to `null`.

### Pitfall 6: Query Newlines in JSON

The `queryText` JSON field requires `\r\n` (CRLF) line breaks on the wire. **When using `ConvertTo-Json` on a PowerShell hashtable** (the recommended approach), this is handled automatically — multiline here-string content in the hashtable value is serialized with correct CRLF encoding. No manual newline insertion is needed.

If manually constructing a raw JSON string body (not recommended), use PowerShell backtick escapes `` `r`n `` to produce CRLF in the output.

### Pitfall 7: Duplicate Name AND Title Check

The API enforces unique `displayName` AND unique `title` (alert title) across all custom detections. Duplicate `displayName` returns `409 Conflict`. Duplicate `title` returns `400 Bad Request`. The batch deployment script checks for `displayName` duplicates by default — use `-Force` to override. The MS Learn docs state both should be unique: "Detection name... make it unique" and "Alert title... make it unique".

### Pitfall 8: Alert Deduplication

Custom detections automatically deduplicate alerts. If a detection fires twice on events with the **same entities, custom details, and dynamic details**, only one alert is created. This can happen when the lookback period is longer than the run frequency (e.g., 1H frequency with 4H lookback means 3 hours of overlap). Different events on the same entity produce separate alert entries under the same alert.

### Pitfall 9: `impactedAssets` Identifier Must Be a Predefined API Value

**The `identifier` field in `impactedAssets` must use one of the predefined values from the [Impacted Asset Types](#impacted-asset-types) section — NOT arbitrary query column names.** Using a custom column name (e.g., `"identifier": "TargetComputer"` or `"identifier": "Actor"`) causes a silent `400 InvalidInput` with an **empty error message**.

This aligns with the [MS Learn docs](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules#required-columns-in-the-query-results) which list specific "strong identifier" columns for impacted assets. The portal wizard enforces this via a dropdown; the Graph API rejects non-matching values silently.

**Identifier values must use camelCase** as listed in the [Impacted Asset Types](#impacted-asset-types) section (e.g., `recipientEmailAddress`, not `RecipientEmailAddress`). The API treats identifier values as case-sensitive when matching to the predefined list.

Additionally, the query MUST project a column whose name matches the chosen identifier. If you use `"identifier": "accountUpn"`, the query must project an `AccountUpn` column (alias if needed: `AccountUpn = UserId`). The column name match is case-insensitive — `AccountUpn` in the query matches `accountUpn` in the identifier.

| Wrong | Correct |
|-------|---------|
| `"identifier": "UserId"` | `"identifier": "accountUpn"` + project `AccountUpn = UserId` |
| `"identifier": "Actor"` | `"identifier": "accountUpn"` + rename `Actor` → `AccountUpn` |
| `"identifier": "TargetComputer"` | `"identifier": "deviceName"` + project `DeviceName = Computer` |
| `"identifier": "TargetUPN"` | `"identifier": "accountUpn"` + rename `TargetUPN` → `AccountUpn` || `"identifier": "initiatingProcessAccountName"` | `"identifier": "accountName"` + project `AccountName = InitiatingProcessAccountName` |

> **⚠️ `InitiatingProcess*` column trap (Apr 2026):** Device\* tables project many `InitiatingProcess*` columns (e.g., `InitiatingProcessAccountName`, `InitiatingProcessAccountSid`, `InitiatingProcessAccountUpn`, `InitiatingProcessAccountObjectId`). Only **three** of these are valid user identifiers: `initiatingProcessAccountUpn`, **and the `initiatingAccount*` variants** (`initiatingAccountSid`, `initiatingAccountName`, `initiatingAccountDomain`). Notably, `initiatingProcessAccountName` is **NOT** valid — it looks correct because the column exists, but the API enum uses `accountName` instead. The API rejects invalid identifiers with a silent `400 InvalidInput` (empty error message), making this very hard to debug. **Always alias the column:** `AccountName = InitiatingProcessAccountName`.
> **DeviceId requirement:** For XDR-native tables (Device\*, Email\*, CloudAppEvents) with a device-type impactedAsset, the query must project `DeviceId` (not just `DeviceName`). Sentinel/LA tables (SecurityEvent, AuditLogs) do not require `DeviceId`.

### Pitfall 10: PowerShell Empty Array Swallowing & `organizationalScope`

**Root cause (Feb 2026):** When using PowerShell `if/else` expressions to assign empty arrays, PowerShell swallows `@()` and produces `$null` instead:

```powershell
# ❌ BUG — $x becomes $null, NOT an empty array
$x = if ($false) { @($items) } else { @() }
# Result: $null

# ✅ CORRECT — assign first, then overwrite conditionally
$x = @()
if ($condition) { $x = @($items) }
# Result: empty Object[] (serializes to [])
```

This caused array fields like `responseActions` and `mitreTechniques` to serialize as `null` instead of `[]`, which the API rejects with `400 Bad Request`.

**Combined with `organizationalScope: null`** — including this field explicitly (even as `null`) was also rejected. The fix: omit `organizationalScope` entirely and use direct assignment for array fields.

**Symptoms:** All rules in a batch return `400 Bad Request`, but some may be silently created (see [Pitfall 2](#pitfall-2-silent-rule-creation-on-error-responses-400-and-409)). Manual deployment of the same rule body (without the null fields) succeeds.

**Fixed in:** [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) — array fields now use direct assignment, `organizationalScope` removed from body.

### Pitfall 11: `tostring()` on Dynamic Columns Rejected in NRT Mode

**Root cause (Feb 2026):** NRT rules (`schedule: "0"`) reject `tostring()` wrapping dynamic-typed columns. The API returns a generic `400 Bad Request` with no useful error message — similar to the `let` rejection described in [NRT Constraints](#nrt-constraints). The same query deploys successfully as a scheduled rule (1H+).

**Example — AzureActivity table:**

```kql
// ❌ FAILS in NRT mode — tostring() on dynamic column
AzureActivity
| where OperationNameValue =~ "MICROSOFT.SECURITY/PRICINGS/WRITE"
| where tostring(Properties_d.pricings_pricingTier) == "Free"

// ✅ WORKS — use the native string column instead
AzureActivity
| where OperationNameValue =~ "MICROSOFT.SECURITY/PRICINGS/WRITE"
| where Properties has '"pricingTier":"Free"'
```

**Workarounds:**
1. **Prefer native string columns** — many Sentinel tables have both a dynamic column (e.g., `Properties_d`) and a string column (e.g., `Properties`). Use the string column with `has` or `contains` for NRT.
2. **Switch to 1H schedule** — if `tostring()` is required for precise extraction, use a scheduled rule where it works reliably.

**Ingestion lag consideration:** Even when a table is NRT-supported, check whether ingestion lag makes NRT impractical — see [Ingestion Lag Consideration](#ingestion-lag-consideration--nrt-suitability).

### Pitfall 12: NRT-Supported ≠ NRT-Practical — Check Ingestion Lag

A table appearing in the [NRT-Supported Tables](#nrt-supported-tables) list means the API **accepts** NRT rules for that table — it does NOT mean NRT adds value. Tables with significant ingestion lag negate the benefit of continuous detection.

| Table | Typical Ingestion Lag | NRT Practical? | Recommendation |
|-------|-----------------------|----------------|----------------|
| `DeviceEvents`, `DeviceProcessEvents` | < 5 min | ✅ Yes | NRT is effective |
| `SigninLogs`, `AuditLogs` | 5-15 min | ⚠️ Marginal | 1H is usually sufficient |
| `AzureActivity` | 3-20 min ([docs](https://learn.microsoft.com/azure/azure-monitor/logs/data-ingestion-time)) | ⚠️ Marginal | Evaluate per use case |
| `SecurityEvent` | < 5 min | ✅ Yes | NRT is effective |
| `OfficeActivity` | 15-60 min | ⚠️ Marginal | Evaluate per use case |

**Rule of thumb:** If the table's ingestion lag exceeds 30 minutes, use a 1H scheduled rule instead of NRT. The detection latency is dominated by ingestion lag, not rule frequency. (Learn says NRT itself has minimal to no resource impact, so lag is the only reason to prefer 1H; see [NRT Cost and Migration](#nrt-cost-and-migration-learn-dec-2026).)

### Pitfall 13: `impactedAssets` Must Be Non-Empty (historical)

**Root cause (Feb 2026):** The Graph API rejected an empty `impactedAssets` array (`"impactedAssets": []`) with `400 BadRequest` / `InvalidInput`: *"The field ImpactedAssets must be a string or array type with a minimum length of '1'."* The `"message"` was often **empty** with raw JSON strings and only surfaced when the body was built from a PowerShell hashtable and `ConvertTo-Json`.

**Re-tested 2026-12-11 (beta):** no longer rejected. A POST with `impactedAssets: []`, with the key omitted, and with no entities at all all succeeded (`impactedAssets` is deprecated in favour of `entityMappings`, see [Entity Mappings](#entity-mappings--required-column-binding)). Cloud-only rules rely on this. The scripts still require one manifest entity because an alert without an entity is not useful.

Choose the asset type that matches the detection focus:

| Detection Focus | Asset Type | Example Identifier |
|----------------|------------|--------------------|
| Email-based threats | `impactedMailboxAsset` | `recipientEmailAddress`, `senderFromAddress` |
| User activity | `impactedUserAsset` | `accountUpn`, `accountObjectId` |
| Endpoint/device | `impactedDeviceAsset` | `deviceId`, `deviceName` |
| Cloud resource or app | none (`entityMappings` only, see [Cloud asset types](#cloud-asset-types-wizard-link-and-graph)) | `amazonResourceId`, `resourceId`, `appId` |

**Prevention:** include at least one `impactedAssets` entry in manifests; [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) checks this at manifest load time.

### Pitfall 14: Max 3 Unique Dynamic Columns Across Title + Description

The Graph API enforces **3 unique `{{Column}}` references** across `title` and `description` **combined** (not per field). Exceeding this returns `400 Bad Request` — often with an empty error message via `Invoke-MgGraphRequest`.

**⚠️ MS Learn discrepancy:** Docs say 3 per field; the API empirically enforces 3 unique total across both fields (confirmed Mar 2026).

| Scenario | Unique Columns | Result |
|----------|---------------|--------|
| `title`: `{{A}} {{B}}`, `description`: `{{A}} {{C}}` | A, B, C = 3 | ✅ Accepted |
| `title`: `{{A}} {{B}}`, `description`: `{{C}} {{D}}` | A, B, C, D = 4 | ❌ 400 Bad Request |

**Counting:** Reuse across fields is free (`{{A}}` in both = 1). Count distinct names, not occurrences.

**Workaround:** Replace excess `{{Column}}` refs with static text, or use `customDetails` (up to 20 KVPs) to surface extra columns in the alert side panel. [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) validates this at manifest load time.

### Pitfall 15: PowerShell Double-Quoted Here-Strings — Variable Interpolation & Escaping Traps

**When building `queryText` in PowerShell, always use single-quoted here-strings (`@'...'@`), NEVER double-quoted (`@"..."@`).** Two distinct failure modes make double-quoted here-strings unreliable for KQL:

**Risk 1 — `$variable` interpolation:** PowerShell double-quoted strings interpolate `$var` references. KQL uses `$left` and `$right` in join syntax and `$` as a dynamic property prefix. Inside `@"..."@`, PowerShell replaces these with empty strings (undefined variables → `$null` → empty), silently producing broken KQL with no compile-time warning.

**Risk 2 — LLM/human escaping confusion (confirmed Mar 2026):** When writing KQL inside a double-quoted context, an LLM (or human) instinctively adapts backslash escaping — writing `\skills` (single backslash) instead of `\\skills` (double backslash), because most languages interpret `\\` → `\` in double-quoted strings. **PowerShell does NOT do this** (backtick `` ` `` is the escape character, not backslash), so the single `\` passes through literally to the KQL parser, which rejects `\s` as an invalid escape sequence → `400 Bad Request: "syntax errors"`.

**Byte-level proof (Mar 2026):** When identical `\\skills` content is deliberately placed in both here-string types, PowerShell produces identical bytes — confirming PowerShell itself does not mangle backslashes. The difference arises from what gets *written into* the string (by the LLM or human), not from PowerShell processing it. This makes the bug extremely hard to diagnose: the query looks correct in terminal output, and the root cause is an invisible content difference between attempts.

| Here-String Type | `$left` / `$right` | Backslash Content | Practical Safety |
|-----------------|---------------------|-------------------|------------------|
| `@'...'@` (single-quoted) | Literal `$left` ✅ | What you write is what you get | ✅ Safe — no interpretation |
| `@"..."@` (double-quoted) | Interpolated → empty ❌ | What you write is what you get — but LLMs write different content | ❌ Fragile — two failure modes |

**Rule:** For ANY `queryText`, **always use `@'...'@`**. This eliminates both `$` interpolation bugs and escaping confusion. Applies to inline PowerShell, the batch deployment script, and any LLM-generated deployment commands.

**Additional validated finding:** `ingestion_time()` IS accepted by the CD API for **scheduled (non-NRT) rules** (tested and confirmed Mar 2026). However, **NRT rules reject `ingestion_time()`** with `400 Bad Request` — empirically confirmed Apr 2026, reproducible on retry. See [Pitfall 17](#pitfall-17-ingestion_time-rejected-in-nrt-rules).

### Pitfall 16: StrictMode `.Count` on Pipeline Scalars

PowerShell pipelines returning exactly 1 result unwrap to a scalar. Under `Set-StrictMode -Version Latest`, `.Count` on a scalar throws a terminating error. **Always wrap in `@()` when `.Count` will be accessed** — applies to pipelines, `ConvertFrom-Json` (single-element JSON arrays), and `Get-*` cmdlets.

```powershell
# ❌  $x is scalar string when 1 result → .Count fails
$x = ... | Sort-Object -Unique
# ✅  $x is always Object[]
$x = @(... | Sort-Object -Unique)
```

**Fixed in** [Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) (Mar 2026): dynamic column validation, manifest load, and existing rule fetch all wrapped in `@()`.

### Pitfall 17: `ingestion_time()` Rejected in NRT Rules

> **Re-tested Dec 2026 (Graph, `-Schema Current` and Legacy): the pitfall holds, with one nuance.** The check runs when the rule is **enabled**, not when it is created.
>
> | Test | Result |
> |---|---|
> | NRT + `ingestion_time()`, created **disabled** | Accepted (false pass: the check is skipped) |
> | NRT + `ingestion_time()`, created enabled, or PATCHed to enabled | ❌ `400`: `Runtime scalar function provider not found for function: ingestion_time` |
> | Learn NRT sample (`ingestion_time()` + `summarize arg_max`), created enabled | ❌ `400`: `Multi events operators are not supported` (fails on `summarize` first, so it is **not** a valid counter-example) |
> | NRT control without `ingestion_time()`, enabled | ✅ Accepted |
>
> Do not conclude `ingestion_time()` works in NRT from a disabled create. Learn's sample is described as NRT-compatible, but its `summarize` is rejected by the NRT pipeline too. Not tested: the Detection Wizard in the portal. `Deploy-CustomDetections.ps1` and `wizard_link.py validate` both reject NRT + `ingestion_time()` before deploy.

**NRT rules (`schedule: "0"`) reject `ingestion_time()` with `400 Bad Request`.** The NRT Constraints table notes that `Timestamp > ago(...)` is "unnecessary but harmless" — however, `ingestion_time()` is NOT harmless in NRT mode. It is a function call (not a column filter), and the NRT streaming pipeline rejects it outright.

**Empirically confirmed (Apr 2026):** Four-attempt A/B test on the same query (`DeviceProcessEvents` with vssadmin/bcdedit destructive command detection):

| Attempt | `ingestion_time()` present | Result |
|---------|---------------------------|--------|
| 1st deploy | Yes | ❌ `400 Bad Request` |
| 2nd deploy | Removed | ✅ Created |
| Delete + redeploy | Restored | ❌ `400 Bad Request` |
| Delete + redeploy | Removed | ✅ Created |

**Root cause hypothesis:** NRT rules process events via streaming ingestion — `ingestion_time()` likely depends on a materialized ingestion timestamp that isn't available (or isn't filterable) in the NRT streaming pipeline.

**Fix:** For NRT rules, omit `ingestion_time()` entirely. If you need a time filter, use `Timestamp > ago(...)` instead (accepted but unnecessary since NRT pre-filters automatically).

| Rule type | `ingestion_time()` | `Timestamp > ago(...)` |
|-----------|-------------------|------------------------|
| Scheduled (1H+) | ✅ Accepted (preferred) | ✅ Accepted |
| NRT (`"0"`) | ❌ **400 Bad Request** | ✅ Accepted (unnecessary) |

### Pitfall 18: `category` and `mitreTechniques` Are Server-Side Validated

Both fields are validated against fixed allowlists — invalid values return `400 Bad Request` (with **descriptive** messages, unlike [Pitfall 13](#pitfall-13-impactedassets-must-be-non-empty)), not silently accepted.

- **`category`** — title-case and case-sensitive (`defenseevasion` → *"Invalid alert category."*), single-value (arrays rejected). Full accepted set in [Alert Category Values](#alert-category-values).
- **`mitreTechniques`** — invalid IDs → *"Mitre techniques (...) are invalid."* The **accepted set tracks the tenant's ATT&CK version**: legacy IDs (e.g. `T1003.001`) always work; newer sub-techniques (e.g. `T1556.009`, `T1659`) work only on refreshed tenants (expanded set rolling out via preview as of June 2026).

> **Fallback rule:** If a newer sub-technique returns *"Mitre techniques ... are invalid"*, fall back to the parent technique (`T1556.009` → `T1556`) or a legacy ID. Don't assume the newest ATT&CK values are available everywhere.

### Pitfall 19: `impactedAssets` Alone Is Silently Dropped — `entityMappings` Is the Real Binding

Entity extraction uses **two** parallel structures under `detectionAction.alertTemplate`: `impactedAssets` (the asset *type*) and `entityMappings` (the query-*column*→entity binding). The API auto-derives `entityMappings` from `impactedAssets` for recognized tables — so `impactedAssets` alone works on Device\*, CloudAppEvents, Email\*, SigninLogs. **But auto-derivation silently fails on some connector tables** (confirmed on GSA `NetworkAccessGenerativeAIInsights` / `NetworkAccessTraffic`, even with a single-table query):

- POST/PATCH **succeeds with no error**, but a follow-up `GET` shows `impactedAssets: []` → the alert gets no impacted assets. **That empty `GET` is the diagnosis signature.**

**Fix:** send `entityMappings` explicitly (what the portal does). **[Deploy-CustomDetections.ps1](Deploy-CustomDetections.ps1) does this automatically** from the manifest — so this only bites **manual `Invoke-MgGraphRequest` POSTs**, which must include `entityMappings` themselves (see [Entity Mappings](#entity-mappings--required-column-binding)):

```powershell
$body = @'
{ "detectionAction": {
    "alertTemplate": {
      "impactedAssets": [ { "@odata.type": "#microsoft.graph.security.impactedUserAsset", "identifier": "accountUpn" } ],
      "entityMappings": { "accounts": [ { "upnColumn": "AccountUpn" } ] }
    },
    "responseActions": [] } }
'@
Invoke-MgGraphRequest -Method PATCH -Uri "/beta/security/rules/detectionRules/<id>" -Body $body -ContentType "application/json"
```

> Not an API change — `entityMappings` was always the binding; it only surfaces when auto-derivation fails on an unrecognized table.

### Pitfall 20: The Detection Wizard Link Format Is Observed, Not Documented

`https://security.microsoft.com/v2/custom_detection?tid=<tenant>#customDetectionRule=<token>` (token = base64url of gzip of a flat JSON rule definition) is how Microsoft Perception's Detection Authoring Agent hands out rules. It is **not a documented contract**, so it can change without notice.

- **Fails loudly:** `wizard_link.py` refuses payloads that don't decode or lack `name`/`queryText`, and re-decodes every token it builds. If a link stops opening prefilled, fall back to path A and re-run `selftest`.
- **Provenance:** never copy Perception's `source: DaaReport` / `reportId` / `candidateId` / `sessionId` into repo-authored rules. Verified: a payload without them (and without frequency keys) opens and saves. `?tid=` is optional (links without it also opened).
- **Size:** Perception links are 1.5–3 KB; a ~14 KB link was verified to open and save (lab tenant, 2026-11-19), so the helper warns above 14,000 characters (`MAX_URL_CHARS`) and recommends path A.
- **Verified in the wizard (lab tenant, 2026-11-19):** minimal payload without provenance keys; frequencies 1H/3H/12H/24H (`frequencyInMinutes` + `intervalHours`); **NRT = `frequencyInMinutes: 0` and `intervalHours: 0`** (a `schedule: "0"` key is ignored and defaults to hourly); **dynamic alert text uses `alertTitle` / `alertDescription`** (plain `title` / `description` keys are ignored and the alert title defaults to the rule name); links up to ~14 KB. The wizard may also *recommend* NRT for a query it considers well optimized; that is only a suggestion. **NRT + `let` (E-NRT, 2026-11-20):** a link with `frequencyInMinutes: 0` / `intervalHours: 0` **and a `let` query silently opens as "Every hour"** (no error; it saves as an hourly rule), and a link with the frequency keys omitted also opens hourly. Only the same rule with the `let` inlined opened as NRT. So a Perception candidate that is NRT in intent but uses `let` (and omits the frequency keys) will not be NRT in the wizard: inline the `let` values and add the 0/0 keys, or accept hourly and say so.
- **Still unverified** (kept as data at the top of `wizard_link.py`): `User.Name` / `User.NTDomain` and `Mailbox.DisplayName`. Unmapped entity types are skipped with a note, never guessed.
- **Run the KQL in Advanced Hunting first.** A query with a bad column (or one that otherwise does not compile) still opens the wizard, but its **Alert settings page shows "Supported entities could not be loaded"** and no entity mapping, which looks like a link-format failure but is not. (Seen in testing when a column that is not in the table was projected.) Verify every projected column against the table schema before generating the link.
- **Verified end to end** (manifest → `from-manifest` → wizard → Save): a 12-hour mailbox rule (`MailboxPrimaryAddress` = `RecipientEmailAddress`), and an NRT rule with dynamic alert text and entities Device (`HostName`, `DeviceId`), User (`UPN`) and related-evidence IP (`Address`), each mapped to the right query column.
- **One rule per link;** use the manifest + Graph script for batches.

---

## CD Metadata Contract

Query files in `queries/` can include per-query **cd-metadata blocks** that provide structured data for the detection authoring skill. This is the producer/consumer contract between the **KQL Query Authoring** skill (producer) and the **Detection Authoring** skill (consumer).

### When cd-metadata is present

When a query in `queries/` includes a cd-metadata block, the detection authoring skill uses it to:
- Pre-populate manifest fields (`schedule`, `severity`, `category`, `title`, `impactedAssets`, etc.)
- Skip manual CD-readiness assessment — the block declares readiness explicitly
- Generate the adapted CD query by applying the [Query Adaptation Checklist](#query-adaptation-checklist) to the Sentinel query in the same section

### Schema

The cd-metadata block is an HTML comment with YAML content, placed immediately after the per-query metadata fields (`Severity`, `MITRE`, `Tuning Notes`) and before the KQL code block:

```markdown
### Query N: [Title]

**Purpose:** ...
**Severity:** High
**MITRE:** T1053.005, T1059.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Encoded PowerShell in Scheduled Task on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId      # Defender device table: bind by DeviceId (project DeviceId; DeviceName stays available for the title)
recommendedActions: "Investigate the scheduled task XML. Decode the base64 payload and check for malicious content."
adaptation_notes: "Straightforward — already row-level, add mandatory columns"
-->

```kql
// Query code...
```
```

### Field Reference

| Field | Required | Type | Description |
|-------|----------|------|-------------|
| `cd_ready` | Yes | `true` / `false` | Whether this query can be adapted for custom detection deployment |
| `schedule` | If cd_ready | `"0"` / `"1H"` / `"3H"` / `"12H"` / `"24H"` | Detection frequency. `"0"` = NRT (single-table, no joins/unions) |
| `category` | If cd_ready | string | Alert category (see [API Reference](#api-reference) for valid values) |
| `title` | No | string | Dynamic alert title with `{{ColumnName}}` placeholders. Falls back to query heading if omitted. **Limit: max 3 unique `{{Column}}` references across `title` AND `description` combined** (see [Pitfall 14](#pitfall-14-max-3-unique-dynamic-columns-across-title--description)) |
| `impactedAssets` | If cd_ready | array | Asset entities to extract. Each entry: `type` (`device`/`user`/`mailbox`, or a cloud type `azureResource`/`amazonResource`/`googleCloudResource`/`cloudApplication`) + `identifier` (predefined API value, e.g., `accountUpn`, `deviceId` — **prefer `deviceId` over `deviceName` for Defender device tables**, `deviceName` only for Sentinel/LA tables without `DeviceId`; see [Impacted Asset Types](#impacted-asset-types); cloud identifiers in [Cloud asset types](#cloud-asset-types-wizard-link-and-graph)). The deploy script derives the required `entityMappings` column binding from these automatically (see [Entity Mappings](#entity-mappings--required-column-binding) / [Pitfall 19](#pitfall-19-impactedassets-alone-is-silently-dropped--entitymappings-is-the-real-binding)). Optional per-entry `column` overrides the derived (PascalCase) column name |
| `recommendedActions` | No | string | Triage guidance shown in the alert. Omit if not needed |
| `responseActions` | No | array | **PROHIBITED** — must always be omitted or empty `[]`. Response actions must only be configured manually in the Defender portal |
| `adaptation_notes` | No | string | Human-readable notes on what adaptation is needed (for the summary table) |

### Queries NOT suitable for CD

For queries that cannot be adapted (baseline queries, statistical aggregations), use:

```markdown
<!-- cd-metadata
cd_ready: false
adaptation_notes: "Statistical baseline query — requires summarize with dcount, not suitable for CD"
-->
```

This explicitly documents the assessment so the detection skill doesn't re-evaluate it each time.

### How the detection skill consumes cd-metadata

1. **User says "deploy query 8 as a custom detection"** → Skill reads the query file, finds the cd-metadata block for Query 8
2. **Pre-populates manifest entry** from cd-metadata fields (schedule, category, severity, title, impactedAssets). For one or many queries of a file, run `Deploy-CustomDetections.ps1 -QueryFile <file> -DryRun` (see [Bulk-deploy](#bulk-deploy-the-cd_ready-queries-of-a-query-file)) instead of building entries by hand
3. **Applies [Query Adaptation Checklist](#query-adaptation-checklist)** to the Sentinel KQL query in that section
4. **Writes manifest JSON** to `temp/` for review. Only deploys via Graph API if the user explicitly requested deployment (see [Deployment Gate](#deployment-workflow))

If a query file has **no cd-metadata blocks**, the skill assesses CD-readiness manually based on the query structure and the [Query Adaptation Checklist](#query-adaptation-checklist).
