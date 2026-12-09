# AI-Enabled Device Code Phishing — Hunting & Detection Queries

**Created:** 2026-04-06  
**Platform:** Both  
**Tables:** EntraIdSignInEvents, CloudAppEvents, UrlClickEvents, SigninLogs, AADNonInteractiveUserSignInLogs  
**Keywords:** device code phishing, EvilToken, PhaaS, OAuth device authorization, token theft, dynamic code generation, device registration, inbox rules, email exfiltration, Graph API reconnaissance, Railway.com, Vercel, Cloudflare Workers, browser-in-the-browser, clipboard hijack, 50199, Cmsi:cmsi, MailItemsAccessed, PRT persistence  
**MITRE:** T1566.002, T1528, T1550.001, T1098.005, T1114.002, T1114.003, T1071.001, T1087.003, T1098  
**Domains:** identity, email  
**Timeframe:** Last 30 days (configurable)

---

## Overview

Queries derived from the Microsoft Security blog: [Inside an AI-enabled device code phishing campaign (April 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/).

This campaign represents a significant escalation from the [Storm-2372 device code phishing campaign (Feb 2025)](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/), driven by the **EvilToken** Phishing-as-a-Service (PhaaS) toolkit with:

- **Dynamic device code generation** — codes generated at click time (not pre-embedded in email), defeating the 15-minute expiry window
- **AI-generated hyper-personalized lures** — role-aligned themes (RFPs, invoices, manufacturing workflows)
- **Automated backend infrastructure** — Railway.com, Vercel, Cloudflare Workers, AWS Lambda nodes for short-lived polling
- **Browser-in-the-browser** — simulated browser windows hosting the auth handoff
- **Post-compromise automation** — Graph API reconnaissance, persona identification, targeted financial exfiltration

### Attack Chain Phases

| Phase | Activity | MITRE Technique |
|-------|----------|-----------------|
| 1. **Recon** | GetCredentialType endpoint probing (10-15d before phish) | T1589.002 |
| 2. **Initial Access** | Phishing emails with URLs/PDFs/HTML → redirect chain through serverless platforms | T1566.002 |
| 3. **Dynamic Code Gen** | Backend generates live device code at click time via `/api/device/start/` | T1528 |
| 4. **Exploitation** | Clipboard hijack + microsoft.com/devicelogin → user pastes code + MFA | T1550.001 |
| 5. **Validation** | Polling `/state` endpoint every 3-5s for token capture | T1528 |
| 6. **Persistence** | Device registration (PRT), malicious inbox rules, email exfiltration | T1098.005, T1114.002, T1114.003 |

### IOC IP Ranges

| IP Range | Infrastructure | Description |
|----------|---------------|-------------|
| `160.220.232.0/24` | Railway.com | Threat actor sign-in infrastructure |
| `160.220.234.0/24` | Railway.com | Threat actor sign-in infrastructure |
| `89.150.45.0/24` | HZ Hosting | Threat actor sign-in infrastructure |
| `185.81.113.0/24` | HZ Hosting | Threat actor sign-in infrastructure |
| `8.228.105.0/24` | — | Threat actor sign-in infrastructure |

### IOC Domains (Redirect Infrastructure)

| Domain Pattern | Type | Purpose |
|---------------|------|---------|
| `*.vercel.app` | Serverless hosting | Redirect chain / phishing page hosting |
| `*.workers.dev` | Cloudflare Workers | Redirect chain |
| `*.railway.app` | Railway.com PaaS | Backend polling / token capture |
| `graph-microsoft[.]com` | Brand impersonation | Phishing domain |
| `portal-azure[.]com` | Brand impersonation | Phishing domain |
| `office365-login[.]com` | Brand impersonation | Phishing domain |
| `office-verify[.]net` (with randomized subdomains) | Brand impersonation | Phishing domain |

### Table Compatibility Notes

> **`EntraIdSignInEvents`** is the current table name (replaces deprecated `AADSignInEventsBeta` since Dec 9, 2025). **Case-sensitive**: use exactly `EntraIdSignInEvents` (capital `I` in `SignIn`). The table includes the `RiskLevelDuringSignIn` column that `AADSignInEventsBeta` lacked. Schema verified in workspace 2026-04-06.
>
> For **Data Lake** / **Sentinel** queries (90d lookback), use `SigninLogs` + `AADNonInteractiveUserSignInLogs` as equivalents.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [ErrorCode 50199 Followed by Success (Device Code Auth Pause)](#query-1-errorcode-50199-followed-by-success-device-code-auth-pause) | Investigation | `EntraIdSignInEvents` |
| 2 | [Device Code Flow via EndpointCall (Cmsi:cmsi Indicator)](#query-2-device-code-flow-via-endpointcall-cmsicmsi-indicator) | Investigation | `EntraIdSignInEvents` |
| 3 | [Device Code Auth Summary per User (Hunting)](#query-3-device-code-auth-summary-per-user-hunting) | Dashboard | `EntraIdSignInEvents` |
| 4 | [Sign-Ins from EvilToken/Campaign IOC IP Ranges](#query-4-sign-ins-from-eviltokencampaign-ioc-ip-ranges) | Investigation | `EntraIdSignInEvents` |
| 4 | [b: IOC IP Ranges — Data Lake 90-Day Lookback](#query-4b-ioc-ip-ranges--data-lake-90-day-lookback) | Investigation | `AADNonInteractiveUserSignInLogs` + `SigninLogs` |
| 5 | [URL Clicks to Serverless Redirect Infrastructure](#query-5-url-clicks-to-serverless-redirect-infrastructure) | Investigation | `UrlClickEvents` |
| 6 | [URL Click Correlated with Risky Sign-In (Full Kill Chain)](#query-6-url-click-correlated-with-risky-sign-in-full-kill-chain) | Investigation | `EntraIdSignInEvents` + `UrlClickEvents` |
| 7 | [Suspicious Device Registration (PRT Persistence)](#query-7-suspicious-device-registration-prt-persistence) | Investigation | `CloudAppEvents` |
| 8 | [Malicious Inbox Rules with Special-Character Names](#query-8-malicious-inbox-rules-with-special-character-names) | Detection | `CloudAppEvents` |
| 9 | [All Inbox Rule Modifications with Suspicious Properties (Broader Hunt)](#query-9-all-inbox-rule-modifications-with-suspicious-properties-broader-hunt) | Detection | `CloudAppEvents` |
| 10 | [Email Exfiltration — MailItemsAccessed from Uncommon ISP](#query-10-email-exfiltration--mailitemsaccessed-from-uncommon-isp) | Investigation | `CloudAppEvents` |
| 11 | [Anomalous Graph API Mail Access Volume (Nobelium-Pattern Exfiltration)](#query-11-anomalous-graph-api-mail-access-volume-nobelium-pattern-exfiltration) | Dashboard | `CloudAppEvents` |
| 12 | [Device Code Auth → Post-Compromise Activity Chain](#query-12-device-code-auth--post-compromise-activity-chain) | Investigation | `CloudAppEvents` + `EntraIdSignInEvents` |


## Phase 1-4 Detection: Device Code Authentication

### Query 1: ErrorCode 50199 Followed by Success (Device Code Auth Pause)

**Purpose:** Detects the telltale device code phishing pattern — ErrorCode 50199 (user interaction required / device code input pause) followed by a successful auth (ErrorCode 0) within the same session. This is the signature of a user pasting a device code at `microsoft.com/devicelogin`.  
**Severity:** Medium  
**MITRE:** T1528, T1550.001

> **Validation (2026-04-06):** 49 results in 30d via Advanced Hunting — confirmed active device code auth in the environment.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Device code auth pattern detected for {{AccountUpn}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Summarize+has_all pattern returns one row per session. Adapting for CD requires restructuring to row-level output — use arg_max for latest event per CorrelationId."
-->
```kql
// Device code phishing: ErrorCode 50199 (user pause) + success (0) in same session
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026) — adapted with correct table name
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode in (0, 50199)
| summarize
    ErrorCodes = make_set(ErrorCode),
    Timestamps = make_list(Timestamp),
    IPs = make_set(IPAddress),
    Apps = make_set(Application)
    by AccountUpn, CorrelationId, SessionId, bin(Timestamp, 1h)
| where ErrorCodes has_all (0, 50199)
| project AccountUpn, CorrelationId, SessionId, Timestamp, IPs, Apps
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1U0W4aMRD8ldU9gXqCAzVVg9RKNCQKD6lQIVKlEkWOb-Hc-uyLvSallH_v-uCARHnIB5QXwB7P7oxnvUmMKDEZJJfOWXdhc4SzrHd-DldWa_uEOTysYRqkRO-hNcKVkgg1bBiogIkIHttJmjwGdOsZ_iam6nZhD5QRWBXKF8osB_CyRosPO6hqDngHvimTtUEZ8NwYeF5Q1swNk060oIV15YDpF2hyPvt99A2G-UoYyZ1eB0Ncp8ZObXASB3CjpLPeLgimKINTtIYv2i6hNayc0tDP-h_aMA_9rPceRC4qYp4nxcqkdQ4lAYkHjRBNmptLQ06M86lamrG5XKEhPzd_4alAh9zxEj1xr_ekSmy14TOIpW31ivYRczSA9bWydOdDDfChLIVTf7gM8OeA9PAJSvEL7z1S67DaTnewGZfyJMrqANPKU-uw3ODGk2c848kwzx1b2-wPq-oZgP9rJUWU094hOAZDKS1bfFuZlCPA9ugaMM5TNre-pvjzQZlj_RRe1--hEP5eaP3ChcrZn9H1t5U6KcMC01oFZ9EFjSP00qkqHuJEjpCY1QMVCIRak-A7zV_JKIeRCJ1pIvF6YpVhjJCRHBw-BuU4Nd1nhMpUgZpoL05mSTQxXwQNIs7Q8VaBgx_Dx-GInZ4OQAdm3CKonQbPCRQU2FG7YMb9GPmYfv572ocgKJsR6EhbdnebPALKdNgrNsLRTJHG2qaTg7G1xo289o8F8PjBZnO8ne224fhv-NsMX8T-0cj12NwoEwh9MviQpUktcSX0NT9cvNTrZHtjp7jC-G6xqyXmKpSN4xeCcGld3LhgP_g1UkIPa6kMKRU5nKEsjOJ6zPgjmfXO-h95i7_Psk6W9ZK7NInHaM0PqjIq-huRm_3qbF3FWNyy2qRBjvMrhTpn2Ca5nXzl7WMaki3r8EPPL0gyIBdwe7f9B8PDYchhBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

### Query 2: Device Code Flow via EndpointCall (Cmsi:cmsi Indicator)

**Purpose:** Directly identifies device code authentication flow events using the `EndpointCall` field containing `Cmsi:cmsi` — the Entra ID server-side marker for the CMSI (Client Message Security Identifier) flow used in device code auth. This is more reliable than ErrorCode-based detection because it catches all device code flows regardless of outcome.  
**Severity:** Medium  
**MITRE:** T1528, T1550.001

> **Validation (2026-04-06):** 25 unique users with device code flow activity in 30d. Top user: 24 successful attempts.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Device code flow authentication by {{AccountUpn}} from {{IPAddress}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Row-level output per sign-in. Filter to ErrorCode == 0 for CD to reduce noise (successful auth only). Add risk columns for triage."
-->
```kql
// Device code flow detection via EndpointCall marker
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where EndpointCall has "Cmsi:cmsi"
| where ErrorCode == 0
| project
    Timestamp, AccountUpn, IPAddress, Country, City, Application,
    RiskLevelDuringSignIn, RiskState, DeviceName, DeviceTrustType,
    IsManaged, IsCompliant, SessionId, UserAgent, Browser
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UXY_aOhD9K6M8LVK6C6u2qpB6JQpbNVKpVoWVrnSprrz2ENw6djp22CLKf-8xsE0_3vtUhEgYj8_MOWfsfeFVw8W4mPHWaqZpMEyvXXigrVV0400brE9T5RxdTJtoxxo_VHljtUpBBkVZfO5Ydkv-koBydUVnIJ2B1hnIcGKdbPC_QzZKPrGsPLbdOpXWQZoxANbsDQv9O3tPE7NVXrOhN51P1tfH3EXoRPOY5lZLiGGdaMG6E5t29MqFmi4mrVhH18Pr54OVv_FJVGUWtvaVv9myT3Hlv9LDhoUJkBxzc_8n2_DFgP4hVYeL0WbQ5_zU8kZFWhXfpVgVP-SJBDkK-PIlDXO8lfAR3Fee8FmiQEyqaUuaaB3A5671JVW3E2OEYywhPoKywwuoIKttXZYZ3ZUniPc2fnrLW3YzsPX1iVJ5DC-SSlye1X8HTx_fl9LFtNy1fMao4lx5VbNB6TgNDWoon0pIGCMqVYjfRZZJzTn6SsID_sFm6RzPOGqxbe4oj4wVkHM7sga5dm05wuzefdWlTV44UTgNAx_1py6ifcLyz-ICwhls9klZnzP6kVt118PR0_MWGErVjNDYluVJRP3zKBFG6JgznS8qTKyzKEdzUAPjfkqqx4ZlcGqrixgx639r_5KWGxsJ3ybAYWGIde8YJZTv_X5yr_L-ftDvWStAkk0E8noDYTI988vRiACslRiH_iisKXRJh4YvobZyLGlpk_vhbPZH6hdl73e03_czdTjQWkKD2PfZOhweMf9a-KcsXAvjavR6V_m59V3iWIyfD8sCSoG0cm9wiyE0uhyerVlA2cwNvjRsbNc8ejbF0a6D5IWp8JG4cvAbNZHS2CS8ZL3xFvWA-F-xHD27foElPJ8NL4fDUfGhLPK2tMPtCl8yxZy5P0fz_QD0u9NRP8Uq8zp7ibR9cXf7Dsv9iBUH8IiTGBm3fpKODx8O3wCx0H8nSwYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

### Query 3: Device Code Auth Summary per User (Hunting)

**Purpose:** Summary view of all device code authentication activity per user for triage — shows attempt volume, success/fail ratio, geographic spread, and apps accessed. Useful for identifying both legitimate device code usage (conference rooms, IoT) and suspicious activity.  
**Severity:** Informational  
**MITRE:** T1528

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Statistical summary query — aggregates with make_set and dcount, not suitable for row-level CD alert."
-->
```kql
// Device code auth summary per user — hunting view
// Platform: Defender XDR Advanced Hunting
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where EndpointCall has "Cmsi:cmsi"
| summarize
    AttemptCount = count(),
    SuccessCount = countif(ErrorCode == 0),
    FailCount = countif(ErrorCode != 0),
    ErrorCodes = make_set(ErrorCode),
    IPs = make_set(IPAddress, 10),
    Countries = make_set(Country, 10),
    Apps = make_set(Application, 5),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by AccountUpn
| extend SuccessRate = round(100.0 * SuccessCount / AttemptCount, 1)
| order by AttemptCount desc
```

---

## Phase 1: IOC-Based Detection

### Query 4: Sign-Ins from EvilToken/Campaign IOC IP Ranges

**Purpose:** Detects sign-ins from the specific IP ranges identified as threat actor infrastructure in the April 2026 blog (Railway.com PaaS, HZ Hosting). These IPs were observed serving device code polling and token capture backends.  
**Severity:** High  
**MITRE:** T1566.002, T1528

> **Validation (2026-04-06):** 0 results in 30d (AH) and 90d (Data Lake) — ✅ No sign-ins from campaign IOC IPs detected. IOCs are environment-clean.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Sign-in from device code phishing IOC IP {{IPAddress}} by {{AccountUpn}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Simple single-table filter. High-confidence IOC match. Update IP ranges as new campaign IOCs are published."
-->
```kql
// Sign-ins from EvilToken / AI device code phishing campaign IOC IPs
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
// ⚠️ Update IOC list as new indicators are published
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where IPAddress has_any (
    "160.220.232.", "160.220.234.",  // Railway.com
    "89.150.45.", "185.81.113.",      // HZ Hosting
    "8.228.105."                      // Additional campaign infra
)
| project
    Timestamp, AccountUpn, IPAddress, Country, City, ErrorCode,
    Application, RiskLevelDuringSignIn, RiskState, SessionId,
    DeviceName, UserAgent
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVUYW_aMBD9K6d8aqUsTWiLWD9MYtCpkdYNFSpNG1Vl7Evi1diZ7cAixn_fOUBptf6DRUIk53vnu3fvbhNptsToKprKUr_LtYPCmiVcr6SamSfUZyO2rBmdQf51BPkE7pgu0UVx9KtB287wtyfw2Rl0ePkPHs5gmIPAleQI3AiEupKukroE_jqym2sKM1HMF8Yur2CMBWqBFr6N72AoVkxzFHDTaE_gzndqGsvxCm4lt8aZwsMUeWOlb-GjMiWcDGsrFfTSXv-0A8ybXp-l86bAtID7WjCP3eVKOg_MgcY1SC0kZ95YB8xSts2CTisUc32tvWW5CIXm-nqF2lPKf2BdIfnJwIqXRj96ucSTU_gArDQnWXV69MknQyEsOgcVc49Mt3Ay10DPPMr6adLr0e-8l8yj-JXlorMA5X_HpFqzNuFmeQAO3ifZZZpcXB5gg8tkkCVZdr5DhYeQN9_hxrgdc3sgRR8kWRqA8OZDMMpXhqKYOnZL6sKyue7qqq35idzvYs6ocOfJLYYh54YadV_r-Fh1DKNgtC29UI9iuLbW2BFpIt4FGNa1CtzThTHcSff0GVeoxtRRXe5Y35mnnhoXU7OdI9dc7OHjTmRfSM4x3Du0w5JaREK1jcIxOm5lHUKTXMfoKWsH7pVmfYXgauSykDwo3XZKBykoDNlIfCQRX1lkJBZOCtlR4bxtuG86DXQxjqqDRSfDF22DCWPT-EU7ThOYVeiCOBysg0rMgnJf0W3hL8zJq-ExSgUb0wJ8N1-c1d3lC8bpU7iEKmYKrZ9Jr54Hm1LranxzEPeTvdk8t2q7hUVLhmMft9tD3P-LysIiLTrN21zfSt14Wn1X_TSOpPYUk6kb2kFkypJ0T8-UNBtWEHFTybI6sDYiyZbGBnOuaaaYIm6JaTpfSm9xhrzSkq6iYD-iWXbZ7ydp2qNjeu8Nooc4Ctz5ltai1N1QBs_N3jpr69DrIPvo4JmLTxKVILdNdD_5QsfHdkZbKsENnUNa38Q6bh-2fwGUsW-CCwYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

### Query 4b: IOC IP Ranges — Data Lake 90-Day Lookback

**Purpose:** Extended lookback for IOC IPs using Sentinel Data Lake (SigninLogs). Use when Advanced Hunting's 30-day window isn't sufficient.  
**Severity:** High  
**MITRE:** T1566.002, T1528

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Sentinel Data Lake query for 90d lookback. Not suitable for CD (CD uses Advanced Hunting)."
-->
```kql
// IOC IP ranges — 90-day lookback via Sentinel Data Lake
// Platform: Microsoft Sentinel (Data Lake)
let IOC_IPs = dynamic(["160.220.232.", "160.220.234.", "89.150.45.", "185.81.113.", "8.228.105."]);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(90d)
| where IPAddress has_any (IOC_IPs)
| project
    TimeGenerated, UserPrincipalName, IPAddress, ResultType,
    AppDisplayName, tostring(parse_json(LocationDetails).countryOrRegion),
    tostring(parse_json(LocationDetails).city),
    RiskLevelDuringSignIn, RiskState,
    tostring(parse_json(DeviceDetail).operatingSystem),
    UserAgent
| order by TimeGenerated desc
```

---

## Phase 2: Phishing Redirect Infrastructure Detection

### Query 5: URL Clicks to Serverless Redirect Infrastructure

**Purpose:** Detects user clicks on URLs hosted on the serverless platforms and brand-impersonating domains used in this campaign's redirect chain (Vercel, Cloudflare Workers, Railway.com, fake Microsoft/Azure domains). These platforms are used to host the intermediate redirect logic that delivers victims to the device code phishing page.  
**Severity:** Medium  
**MITRE:** T1566.002

> **Validation (2026-04-06):** 20 results in 30d — clicks to `*.vercel.app` domains detected (various clone/impersonation sites).

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "URL click to suspicious redirect infrastructure by {{AccountUpn}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Single-table UrlClickEvents filter. Broad serverless domain filter may have FP from legitimate dev apps — tune with exclusion list per org."
-->
```kql
// Detect clicks to phishing redirect infrastructure
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
UrlClickEvents
| where Timestamp > ago(30d)
| where Url has_any (
        ".vercel.app", ".workers.dev", ".railway.app",          // Serverless hosting
        "graph-microsoft.", "portal-azure.", "office365-login.", // Brand impersonation
        "office-verify."                                        // Randomized subdomain pattern
    )
    or UrlChain has_any (
        ".vercel.app", ".workers.dev", ".railway.app",
        "graph-microsoft.", "portal-azure.", "office365-login.",
        "office-verify."
    )
| project
    Timestamp, AccountUpn, Url, UrlChain, ActionType,
    ThreatTypes, DetectionMethods, IPAddress,
    IsClickedThrough, Workload
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW_bOBD9KwNdagOy46SoDzks4CYtamBTBImzLVAXBUONJG4oUiUpZ1XX_30fJTlKD13soXtbXRLPx-PMvDfkPjGi4uQ8ubv5nS60kg-egqVbdjt2mr2nG86UYxlobXInfHCNDI3jJE2-NuzaDf8VkH5yQpccYph8AqlL5UtlCnJHCPUDxNYg61qLkFtXnSM_Z5Oxo4-XN7TKdsJIzuhdYwIwuthb2zjJ53SlpLPe5gF1ysap0NJrbQuarGqnNJ0tzpbTrblzumvozY5N8FvznR5LdowiCvZBWfMlqIonU_qNRGEnp-V0jEEulcJ_EaalydbQ8G2TOcYiWc9FXW-TNBoerXtg5-cZ7waLE0o_ivYY8_TFDsa5ltb3jY3ghRN1OauO3c17vNq6IPRMfMPIBpPNcyX55fLVDG0r01mB_toJk5GqatRjjYg9Pofvs2YoQOUtcuhffkC-AbCt1DcQ4pt7_CuUoVqEwG44Ytr_sS7O7qKM_l80wF81oX8axVMP36l29k9otbdsoBAfRFWntJLSQot3tUlji-lTn9EVR71pax4O2ZSORYgGnw57gYArDqXNYFlfr7LMQQRD-Np3QuUMebYpypQ-YCbaigxb5hrNl-ylU3UEwa71gJ4aj2UZ1s0awgb3qgJJ-BlKJj_KrR72zFPUyH1UyuyZUrClPasdLEQUAZQnid6FKswLP26x7Nid_NERmeLWsE2Wa4G1-dBTmUIvPYPSVinl4oHHnT1ZRZqOp03nGBZ7fl4fvF0NuEJiO10nykBqFSoQgcdKIrcSfhEoY63Qq6edwrCr7gKKiVAVmCZpMx4vpFoUPMdshWYXNiro4w3YTTOm-sbXSirb-J_dXnTf0n4_quJwOAL-z9Z_w1buGE-Oke3aXCnTBPbJ-XKRJt1pO6Hf4XmA6XS-GIi45bjgoQULsZimOjJ0gboK66JjbVRQQoNHzB3-SgXHG5alUTgMcJ-Szemr5XK-WJwln9MEbwkQ8VapmGhNjNgP1rjwUUggMjlGrrO3inWGsH1yd_0e7lEyyQHF-5X3jCcUuuLD58PfLcg6tZEHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

### Query 6: URL Click Correlated with Risky Sign-In (Full Kill Chain)

**Purpose:** Connects the dots across the full attack chain — a user clicks a URL (phishing link), then within minutes performs a successful risky sign-in (device code auth from threat actor infrastructure). This is the highest-confidence detection for an active device code phishing compromise.  
**Severity:** High  
**MITRE:** T1566.002, T1528, T1550.001

> **Validation (2026-04-06):** 50+ results in 30d — URL-click-to-risky-sign-in correlations found (requires investigation to distinguish legitimate risky sign-ins from actual phishing).

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "URL click followed by risky sign-in for {{AccountUpn}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Multi-table join (UrlClickEvents + EntraIdSignInEvents). CD supports let blocks and joins. High-signal but may need tuning on time window."
-->
```kql
// Kill chain: URL click → risky sign-in within minutes
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026) — adapted for EntraIdSignInEvents
let suspiciousUserClicks = materialize(UrlClickEvents
    | where Timestamp > ago(30d)
    | extend AccountUpn = tolower(AccountUpn)
    | project ClickTime = Timestamp, ActionType, UrlChain, NetworkMessageId, Url, AccountUpn);
let interestedUsersUpn = suspiciousUserClicks
    | where isnotempty(AccountUpn)
    | distinct AccountUpn;
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode == 0
| where AccountUpn in~ (interestedUsersUpn)
| where RiskLevelDuringSignIn in (10, 50, 100)  // Low=10, Medium=50, High=100
| extend AccountUpn = tolower(AccountUpn)
| join kind=inner suspiciousUserClicks on AccountUpn
| where (Timestamp - ClickTime) between (-2min .. 7min)
| project
    Timestamp, AccountUpn, RiskLevelDuringSignIn,
    SessionId, IPAddress, ClickTime, Url, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VYW8iNxD9K6P9tEgbbkFN2lJRiZKcgpqcogBSpd6p8tkD-Ni1t7YXSjnut9_zbghpyofr90YiC2P7zZs3s8_7xIiSk0Eyf7yjcaHlmsbWOS5EYEVbHVb0qP16R1O9NBcTQ-nbuijoV41_45XQppNkyZ81u92M_wrAefOmXZRxcUARVjaw7-t-78c-uQbNRzRtmgR4lNrUgf17g9MPSL2wrhzQNS_YKHb02_UjjdRGGAlOt7UJ2iybvVNbO8kDutfSWW8XgaYsa6fDjn4p7JLSUeV0Qf28f9WJBPLedySUqGJtyEE3JjgxUbG2ibnZsAngUHAgX_tKS21rP_fsGl08DamEKk6LQv_N6dwVTfx4jPD3mbYrdkzgxz5oa_4IuuS0Qz-TWNq0t-oc90Es1EYjKS3qmVcG6MEWdssuPQWft1fOfmIZ2g7NgInt8eGDKKsMMDHZbFdxRpFX1D6jdxy21q3v2Xux5Ilq1rIXOTs_tdVqg7KAxSpW61s25yR4VaU3NnBZhd05ykpDAQPOpzWkO6v4t8h23HPjnHVjq6DAkPJT_IWS2nyh9N81vQCJI33HGy6uMSxm2bLBOUp7eUaX-PTyvEOEEbuz22EM3rPSdTmMa7d6uUKsSf7NffxMnywSrLVRQ20MpvrsjFnzAutEOH1uNl2chqBDH9FiZvC-6OMdom6XvsezSfc0Mm07_jErR_jsvA5Ze2SKsUEr4thMHkZKQUyfnXI_DdMjV9aFiYILuLrga_bS6Sr2EF4wtihUBk9hxaQsvoj4nra_F9FHRAgC3tCYxfMLSjX0aF0DJxoLSauV9nCKJRXarDtZRHjtHlSxi8YRz_haSvBFjleGkyreaMkk4wSJGva2cLYEnGMRQC_AFbRZOOGDq2WoHXe6NENyTHtDe4XmQ8oLac1CK4YlkeLAzQvYeIowEUZvYvyU6pm_tCU6U2rPXWgmCnZhpkNxtODWKxe2iCOk6OPuFf-YYb8_9fBwOKL8L_1_k37hGPeWkbuJuW-rSAZXeZY0xrERxS3uFoR63fxJ4ClelHi1QN3I5Kj7GHfC0roYHjsGrYALYtRogC2lDo5nLFdGIxvwfk9mvcurq26e97GM7_0f2udljlgv-ZAlESLscPtpo2Nt8dT-KRo9Po4K2pQcd07UW82FwrZ9Mn94h-XTfCQHVORH3jMuZ-jKhw-Hr96FAp_0BwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Phase 6: Post-Compromise Detection

### Query 7: Suspicious Device Registration (PRT Persistence)

**Purpose:** Detects device registration events initiated by the "Device Registration Service" account — a post-compromise technique where threat actors register a new device to generate a Primary Refresh Token (PRT) for long-term persistent access. In the campaign, this occurred within 10 minutes of token capture.  
**Severity:** High  
**MITRE:** T1098.005

> **Validation (2026-04-06):** 0 results in 30d — ✅ No suspicious device registration activity detected.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Suspicious device registration for {{UserPrincipalName}}"
impactedAssets:
  - type: user
    identifier: accountUpn
adaptation_notes: "Single-table CloudAppEvents with JSON parsing. Row-level output. High-signal — device registration by 'Device Registration Service' is uncommon."
-->
```kql
// Post-compromise: Suspicious device registration (PRT persistence)
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
CloudAppEvents
| where Timestamp > ago(30d)
| where AccountDisplayName == "Device Registration Service"
| extend ApplicationId_ = tostring(ActivityObjects[0].ApplicationId)
| extend ServiceName_ = tostring(ActivityObjects[0].Name)
| extend DeviceName = tostring(parse_json(tostring(RawEventData.ModifiedProperties))[1].NewValue)
| extend DeviceId = tostring(parse_json(tostring(parse_json(tostring(RawEventData.ModifiedProperties))[6].NewValue))[0])
| extend DeviceObjectId_ = tostring(parse_json(tostring(RawEventData.ModifiedProperties))[0].NewValue)
| extend UserPrincipalName = tostring(RawEventData.ObjectId)
| project
    Timestamp, ServiceName_, DeviceName, DeviceId,
    DeviceObjectId_, UserPrincipalName, IPAddress, City, CountryCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXWsaQRT9K5d9UtiYNbShFVKwsSU-JJVoSiGGMJm9rpPuzmxnZrVi_e8940eiUQiEPtYHYWfuPefecz9mHmlRcNSK-pUrlVSmctThiZJM15wp563wymiq9a4H1GPrcMRacj2Ko18V29mAf3u4Hx9Tzzh_JE1RWlMoxy3agkxXkHYPstyCHOqAkgs_MrZoIYwR65Qt_ehcUzudCNikdFFpr3S2tO2bykoQXSppjTMjT32WlVV-Rp9zk1GtXVqV00lycgrw89xUabssv0xYezfUf2g6ZssENHYhonuvCq7V6ROJzNSa4_qzTVtKA-KOcmUuZleQjM7OaBgdkqrPNhwOo-AOdZAEgTZXcnnfTe_pjDzEsmCutaVXE0T87eGRpXe3yV1jx7i-hbJGDvSvYQSbbddVoKvAnx1LYR3fPzqja09n12K6VKgjvGhcmlSNFKc9a1Apr9jV67dNwPP0u8irAxTd9DWCt5GebpHWkeE-8yr7F_K-jSw5nOGNY9sDhFSlyF9quYO6iWXpjYEIX0NN-A3QY86Loox3yhlvVSh-kjJe-bzIL94PJKZur52mlp2L6RytgP_QsHZ2blLGrNoq5w47aVUZ-goT22EfmuXgaPJyRDAZyivhMXUPM_Jjfq3hSazGhIbVSdJ8R4LK3Z1AoBxrhcWxnis_tiw8_Lyxbh0DJl6Q5ukmMm8oY80gY1wg7ULYGSIYIdsxDcxPXu2SOmFvUG50dgSM4nm1BHwJZRrU1cs0JOQXKtMxvpQjI7E0LLKcKnxraiZUKF15xtUI9IFAitJXlhuQUuTok4Hy-Yu1eUjIENF8vleuxWKD878m_6Qm4EUCWs66-nJlFrVOkzhSGrQTkV_gpcBRs5Gsde9DzvBQQPSxysabcpwjoczYcLz12OG2UN7yYKMUoG6jQTP5-KGRJO-juzhCRkDDk7Wsj9HBYr4-HczK0CqhC6KNZTf9qjhPYTaPbnpX6-udJokWiN-1nWM8sN5WvLhb_AWLF47QrwcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.** (entity mapped to the query's own column)

### Query 8: Malicious Inbox Rules with Special-Character Names

**Purpose:** Detects inbox rules created via Exchange Online where the rule name consists entirely of special characters (e.g., `..`, `//`, `!!`). This is a campaign-specific post-compromise IOC — threat actors use special-character-only rule names to hide rules in the UI and avoid keyword-based detection. These rules typically forward, redirect, or delete inbound email.  
**Severity:** High  
**MITRE:** T1114.003, T1564.008

> **Validation (2026-04-06):** 0 results in 30d — ✅ No special-character inbox rules detected.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Suspicious inbox rule with special-character name by {{AccountDisplayName}}"
impactedAssets:
  - type: mailbox
    identifier: accountUpn
adaptation_notes: "Single-table with mv-expand + regex filter. High-confidence IOC — legitimate rules virtually never use special-char-only names."
-->
```kql
// Post-compromise: Inbox rules with special-character-only names (evasion)
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
CloudAppEvents
| where Timestamp > ago(30d)
| where ApplicationId == "20893" // Microsoft Exchange Online
| where ActionType in (
    "New-InboxRule", "Set-InboxRule", "Set-Mailbox",
    "Set-TransportRule", "New-TransportRule",
    "Enable-InboxRule", "UpdateInboxRules"
)
| where isnotempty(IPAddress)
| mv-expand ActivityObjects
| extend name = tostring(parse_json(ActivityObjects).Name)
| extend value = tostring(parse_json(ActivityObjects).Value)
| where name == "Name"
| extend RuleName = value
// Match rule names containing ONLY special characters
| where RuleName matches regex @"^[!@#$%^&*()_+=\{\}\[\]|\\:;""'<,>.?/~` -]+$"
| project
    Timestamp, AccountDisplayName, ActionType, RuleName,
    IPAddress, CountryCode, City
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW8bNwz-K8y12-z1_JZ2QZctXT07RQ0sL6idYUOUZoqO9qnTSTdJZ_vger991Pn8sqwF9m1fZsCAQYkPyYcPKa8izTOMTqMLrqSQpnAw0g9mCe8KhQ4W0qcwzlFIrlqDlFsuPFq4JB8XxdEfBdpygktPAJ0OXBvnW8JkuTWZdHhaQ9k9lKuhxBaqZbQqIeTgoIFz7qTRTaYDmOJ-amx2CkOcok4o7C_Dd9BP5lwLTOBtob3Us-ru2BRWULwLKaxxZuphjKKw0pfwozIzaPRzKxUcd49PCHygTJH08_x8jto7pj_CIkWLQGjoPCVw72WGjSa8Aj4zjV7a3N8hN-KJh1ujBM7OgEXH3ZffPmcRUB77-OdLKpHw4EorqfEAQATfSZmHeNBgGujDoktctCq2Au8sisk0Rv8p0wWXioxk2PoG68Ry7XJj_f5ygHxs3rqca_6g8DH8TZ5wjzujYxHTB7VLp43HLPdlY3TdTxKLzlXH2byFy5zrpKpuTrRfPXxAseGW1EHdq1oMZ-BJIpaIbuTcOrz_4IxuPHJqtoO8mge-c66Kf-38c7h8kPUmcGhUgA0l7XBDkZebvKoQlZYuuBdppdlalsJoz6WmuHB1-dOvWw3DTsMHEtohZgGFnC3OcAmvWfT-9uj1k6dfvP_y60bz_tkZYyvG1ozdMnb3kdHn9DtKLfrq-_hV-4fOn79B6-7Z002yNE2htE3rJqRM53mWx8S1MDQDQ-lyxcsQNT5QV7zLpW76rmUxDIKfLQcmoWsDIo9GORQ8RCeszAMEDfQQfWCUZLofYmGRFEIdkfyxxGsGfIp78gJ3TjoCoUmTFmnUzfQTBNLot2ftGNr07XRiODpqtmGSSgrugIOgermc6VblOZUC8r9vGhhdDYAVx93eC0og5AgEbAi4oMPPLJ2DFnsDqUywLpLmMlRxM4IgaT43MoHfsVwYm7QeuKPyk4oaoilkiW7r6MucdoMibFpcC26TmPqfUN3Cx2AsuSlyrAgtCBkzGuU2cc8VWj-RXoVFPC5cXm_iPfOf2Z4bkh9KWK3-qYb1egv9f1__m75OLdILqUU50hdSF57ezNOTbhxJTcnSxnlLzxaZeu1u3agxzjG8WtSlVM7Sbf8G1JuZscE8MEptUqTDTHqLExSplhSHkG6jSa_Xe9Hudp_T8aT3zUn4_TK6i6PQKF_SU0qbLLiH26vaGvZF9Regelmi7eVR8kaiSujmant2bWXGbVlvEvKpZXeT62hNhbm-c0j_BrwtcH23_gsM3eANXggAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `AccountUpn`, `ReportId`.**

### Query 9: All Inbox Rule Modifications with Suspicious Properties (Broader Hunt)

**Purpose:** Broader detection of inbox rule creation/modification with extraction of forwarding, redirect, and delete-message properties. Catches both the special-character campaign IOC and other suspicious inbox rule patterns (forwarding to external addresses, auto-delete rules). Use this for comprehensive post-compromise triage.  
**Severity:** Medium  
**MITRE:** T1114.003, T1020

> **Validation (2026-04-06):** 4 results in 30d — legitimate transport rules found (SAP compromise rule + email restriction rules).

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "Collection"
title: "Inbox rule modification by {{AccountDisplayName}}: {{ActionType}}"
impactedAssets:
  - type: mailbox
    identifier: accountUpn
adaptation_notes: "Uses make_bag which CD supports. Consider filtering to only forwarding/redirect properties for production CD to reduce FP."
-->
```kql
// Post-compromise: All inbox rule modifications with property extraction
// Platform: Defender XDR Advanced Hunting
CloudAppEvents
| where Timestamp > ago(30d)
| where ApplicationId == "20893" // Microsoft Exchange Online
| where ActionType in (
    "New-InboxRule", "Set-InboxRule", "Set-Mailbox",
    "Set-TransportRule", "New-TransportRule",
    "Enable-InboxRule", "UpdateInboxRules"
)
| where isnotempty(IPAddress)
| mv-expand ActivityObjects
| extend name = tostring(parse_json(ActivityObjects).Name)
| extend value = tostring(parse_json(ActivityObjects).Value)
| where name in (
    "Name", "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo",
    "ForwardingSmtpAddress", "DeleteMessage", "MarkAsRead"
)
| summarize
    Properties = make_bag(pack(name, value))
    by Timestamp, AccountDisplayName, ActionType, IPAddress, CountryCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VS2_bRhD-KwOeJICSpbiHVIALqJKD6CDbsOmiQBkYK-5I3Hhf3V3KZlX9987yYSlODj30WN44j29mvnnsIdFMYTJL5lLCSm_MK9xXEmFtuNiKggVhtIcXEUp4qLwVhTCVhztnLLog0MPgV2cYRwefKx2GSZr8WaGrM3wNBHpxAXfGh1FhlHVGCY8ziIFEE8jFQOr7QLZFr4FAHCuiJtcRSrKwNU7NYIlb1DHo78t7mPM90wXyJgOhd7leSFPxubXXe9TB5_pveCnRIYXdoY9wT0EoHAzhF2A7M7gshycbcpNdOisOV1eQJx8mH3--zBOgFNaicMabbYDr16JkhAe3WgqNZwBNwlltYzwY5Broy5MbfBk1_EZ68yQl0QOGH4nWTEgSkqD3jdLMMe2tceFkHCHfi3uXa802Et_DP1rOAr4JfZ7k-qx24bUJqGyoB6u7OecOvW_Uaj_CV8s0b6rbi1Dfbr5i0XJLXaJmQJwjuIJA_XZE9MAy5_Hpqzd68M5pOL4h2-GZ757J6l87_xaNz7JuAn9DNQnaej8Z98Icz0z7e49cOALp_zv13M9DYEWpaFoaVQ_U6SmhBxVsR0jrukSJAdf0z3ZdsDVzz3N_j4y_0eorpZgTf2GLeLY2V6DYMz5tWKy1eB7EItKWh-Gwtd7UkNGY-sCUTYn4wtB8L4W3ktU3jflp1FJ4a1gKi2jo6oXhSPsYt2yJvnDCRmvayn5jOVXQIIDZnq9k4bCZ_4vz3WxX87SR0Wf7xk8KruM2hTgmvKFnpFp--o2mwsewYKEoiYGNIbxQIniLhWByRPsUsSmxgipmYqdhdbto4MiUxP50gM6ytSyQD92OwSkdGqRmtJxmEljLCxIzrApm1ObWONM0waNHSkP4WA00hwpL1F7sCfrb2wU0m1TNmEhlksrJRJDxdK5-fM1iAw-H7_t2PM4aed-747EH_L9N_3Gbtg7pOdJFvdJroauAPplNP07SRGiKStv22VSOZJfjSdeCB9yjo2tD_CuiqlJ9b4gP3BkXFQsjZdsRUioRHGZYlFpQKML6I8mm0-lP48nkktTZdPJhknxJE7otBEsPl9CieevI8tBJ4xQQbnf4k954xT8JlJwsD73uzgk6KHW36vHZbsfr0erkSGX5OTFIL29wFR6_HP8B9Ctyzt4HAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `AccountUpn`, `ReportId`.**

### Query 10: Email Exfiltration — MailItemsAccessed from Uncommon ISP

**Purpose:** Detects email access (MailItemsAccessed via Exchange Online) where the ISP is uncommon for the user — a strong indicator of token replay from threat actor infrastructure. The campaign used stolen tokens to access email from infrastructure IPs that the user had never previously used.  
**Severity:** High  
**MITRE:** T1114.002

> **Validation (2026-04-06):** 0 results in 30d — ✅ No uncommon-ISP mail access detected.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "Mail accessed from uncommon ISP for {{AccountDisplayName}}"
impactedAssets:
  - type: mailbox
    identifier: accountUpn
adaptation_notes: "Simple single-table filter using built-in UncommonForUser enrichment. High-signal — ISP anomaly on mail access is a strong token-replay indicator."
-->
```kql
// Post-compromise: Email exfiltration via MailItemsAccessed from uncommon ISP
// Platform: Defender XDR Advanced Hunting
// Source: Microsoft Security Blog (April 2026)
CloudAppEvents
| where Timestamp > ago(30d)
| where ApplicationId == "20893" // Microsoft Exchange Online
| where ActionType == "MailItemsAccessed"
| where isnotempty(IPAddress)
| where UncommonForUser has "ISP"
| project
    Timestamp, AccountDisplayName, ActionType, IPAddress,
    CountryCode, City, UncommonForUser, UserAgent
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UwY7aMBD9FSsnkNJdoKtVi7SVKLBaDrSosFKlZlW5ziRx69ip7VAiyr_3OcBCd9tD7-UAyH7zZubNG28jzUuKhtG05FKx6SaTylvupdEsqQe9_hWb42LmqXQjIcg5SllmTcnutTBlCdhsuYji6HtNtlnRxoPr8pItjPMvAKgAlY6GbM9P5_xryf9GXp-RJzrwKe4zY8shm1BGOiXLPk4-sFG65log6q7WXuq8xS5NbQVSzqWwxpnMsyWJ2krfsLfK5KwzqixqGfQG191Ej5Wp01FVTdekvUv0T_ajIEsMbORCnZ-9LKnTZW8Yz02nX3RPGIQpKdpuZim7uWFJNOi9ev0yiRjqOOWfbkTBwcfeayU1nRGIELtqKtpHP5Mjic4qctrgrvJNZ7YYpakF4qyY40Bujb130KfgDoxBwJYDk_hKwiea4bNCS87zsopRgjAQbyJdpXjzDm6Iz8qK2WOqeB86DmjbjE2KyzFEjZ9mxgG-Rzn0hDFsrWhCTlhZBVLYY0IehThGrSV42ynrPHdC8McT5bqHXn1BwRqQ5GQV2KM9r0PzB-9y5rw1Osc00zAoQEzGvPlGmlkKDe_95gtL3KOWgJA6sxxxtfC1pQu2AqmAVlzmOrCnIDUKDC2Pw8-xiX1HLePvJFARuAIpHisseMo0rfGvsrSWpnaqadkvIBpXZP1KehVWc36S6U_70Ta-3T6f4253ZPqv_z_qn1nCg6ZFM9NzqWtPLhpe9-JIak92zdUdnhgc9S96B4WXgQnLAHkLmRdH4cfcU25sOD5_WnFdSm9pRaLQEpnA9Sla9fv9q4tebxA9xBGWB3R47KSWISQgtofTsJgHX3wxm-gInqW3klQK5PZ4t7Cy5LY5bDBiDi65r3S0QztuhEnjyYZOtHvY_QJGOhJzDgYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `AccountUpn`, `ReportId`.**

---

## Cross-Phase: Correlated Hunting

### Query 11: Anomalous Graph API Mail Access Volume (Nobelium-Pattern Exfiltration)

**Purpose:** Identifies users with unusually high MailItemsAccessed volume or multi-country email access via Exchange Online — patterns consistent with automated email exfiltration using stolen tokens (similar to Nobelium/Storm-0558 techniques, now used in device code phishing post-compromise).  
**Severity:** Medium  
**MITRE:** T1114.002, T1071.001

> **Validation (2026-04-06):** 4 results in 30d — users with >100 mail access events detected. Requires baseline comparison for anomaly confirmation.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Statistical aggregation query — uses dcount and summarize for baseline analysis. Not suitable for row-level CD."
-->
```kql
// Graph API mail access volume anomaly (exfiltration indicator)
// Platform: Defender XDR Advanced Hunting
CloudAppEvents
| where Timestamp > ago(30d)
| where ApplicationId == "20893" // Microsoft Exchange Online
| where ActionType == "MailItemsAccessed"
| where isnotempty(IPAddress)
| summarize
    TotalAccess = count(),
    DistinctIPs = dcount(IPAddress),
    DistinctCountries = dcount(CountryCode),
    Countries = make_set(CountryCode, 5),
    IPs = make_set(IPAddress, 5),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by AccountDisplayName
| where TotalAccess > 100 or DistinctCountries > 2
| order by TotalAccess desc
```

### Query 12: Device Code Auth → Post-Compromise Activity Chain

**Purpose:** Correlates users who authenticated via device code flow with subsequent suspicious CloudAppEvents activity (mail access, send, search). This connects the initial access vector to post-compromise activity for full kill-chain visibility.  
**Severity:** High  
**MITRE:** T1528, T1114.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table correlation using let + in~ operator. Statistical output (summarize per user). For CD, would need to restructure as a join with row-level output."
-->
```kql
// Device code auth users → subsequent mail/search activity
// Platform: Defender XDR Advanced Hunting
let deviceCodeUsers = EntraIdSignInEvents
| where Timestamp > ago(30d)
| where EndpointCall has "Cmsi:cmsi"
| where ErrorCode == 0
| distinct AccountUpn;
CloudAppEvents
| where Timestamp > ago(30d)
| where AccountId in~ (deviceCodeUsers)
| where ActionType in ("MailItemsAccessed", "Send", "SearchQueryInitiatedExchange")
| summarize
    EventCount = count(),
    ActionTypes = make_set(ActionType),
    IPs = make_set(IPAddress, 5),
    Countries = make_set(CountryCode, 5)
    by AccountId
| order by EventCount desc
```

---

## Defender XDR Alert Coverage Reference

The following built-in Defender detections cover this campaign's TTPs. Use these alert names to cross-reference with SecurityAlert/SecurityIncident tables:

| Tactic | Alert / Detection | Product |
|--------|-------------------|---------|
| Initial Access | Predelivery protection for device code phishing emails | Defender for Office 365 |
| Credential Access | Anomalous OAuth device code authentication activity | Defender for Identity |
| Initial Access / Credential Access | Suspicious Azure authentication through possible device code phishing | Defender XDR |
| Credential Access | User account compromise via OAuth device code phishing | Defender XDR |
| Credential Access | Suspicious device code authentication following a URL click in an email from rare sender | Defender XDR |
| Defense Evasion | Malicious sign-in from an IP address associated with recognized threat actor infrastructure | Defender XDR |
| Defense Evasion | Activity from Anonymous IP address (anonymizedIPAddress) | Entra ID Protection |
| Defense Evasion / Credential Access | Microsoft Entra threat intelligence (investigationsThreatIntelligence) | Entra ID Protection |

---

## Mitigation Checklist

| Priority | Action | Reference |
|----------|--------|-----------|
| 🔴 **Critical** | Block device code flow via Conditional Access (except IoT/conference rooms) | [Authentication flows CA](https://learn.microsoft.com/entra/identity/conditional-access/concept-authentication-flows) |
| 🔴 **Critical** | Implement phishing-resistant MFA (FIDO2/passkeys) | [Enable FIDO2](https://learn.microsoft.com/entra/identity/authentication/how-to-enable-passkey-fido2) |
| 🟠 **High** | Configure Safe Links in Defender for Office 365 (enables device code phishing alerts) | [Safe Links](https://learn.microsoft.com/defender-office-365/safe-links-about) |
| 🟠 **High** | Configure anti-phishing policies | [Anti-phishing policies](https://learn.microsoft.com/defender-office-365/anti-phishing-policies-about) |
| 🟠 **High** | Enable sign-in risk-based Conditional Access (block High, MFA for Medium) | [Risk policies](https://learn.microsoft.com/azure/active-directory/identity-protection/howto-identity-protection-configure-risk-policies) |
| 🟠 **High** | Enable Continuous Access Evaluation (CAE) | [CAE overview](https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation) |
| 🟡 **Medium** | If compromise detected: revoke refresh tokens (`revokeSignInSessions`) | [Revoke sessions](https://learn.microsoft.com/graph/api/user-revokesigninsessions) |
| 🟡 **Medium** | User education: do NOT enter codes from unfamiliar prompts | [Phishing protection](https://support.microsoft.com/en-us/security/protect-yourself-from-phishing) |
