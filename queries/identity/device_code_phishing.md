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

> **Note:** Events are grouped into fixed 1-hour bins, so a 50199 and its success that fall either side of the hour are not matched.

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
// Narrow to sessions that had a pause first; summarizing every sign-in exceeds query limits
let PausedSessions = EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode == 50199
| distinct CorrelationId;
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode in (0, 50199)
| where CorrelationId in (PausedSessions)
| summarize
    ErrorCodes = make_set(ErrorCode),
    FirstPause = minif(Timestamp, ErrorCode == 50199),
    LastSuccess = maxif(Timestamp, ErrorCode == 0),
    IPs = make_set(IPAddress),
    Apps = make_set(Application),
    ReportId = take_any(ReportId)
    by AccountUpn, CorrelationId, SessionId, bin(Timestamp, 1h)
| where ErrorCodes has_all (0, 50199) and LastSuccess > FirstPause
| project AccountUpn, CorrelationId, SessionId, Timestamp, ReportId, IPs, Apps
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UwW7bMAz9FcInBzAyp1iHtUMKBE2LBdiGYklPS1GoNh1rkyVXotJmWf59lF03zlAMPew4X2yLj0-PT6S2kRYVRqfRhbXGnpsc4TgdnZzApVHKPGAOdxuY-yxD5yCe4lpmCA1s4qmEK-EdDqIkuvdoNwt8JKZSSG0gn3OWNNrBGC40WTHL53KlZ_pijZrcUv-ChxItgtQrdMTIW5IVxgM4A7Ey8agc7DF7geNxqzHEcsl5OiPWZC0qEUhm-Yel_of7SQ1xmrR79gAHOzagw6IbqPNVJaz8iUsN_DyTBksq8QNvHVL8vDpIWtiltI4atgCTWhbxgoU6ElWdvOBEl_dJOOoOK_A__iUx7ZJmVwdiZleTPLfM0MUndX0A4H8ls6buDvIVa2OJXRgDBZjQm7hbG7QQbqNJlhmv6brWyaF5CTx5Fj7vpO5rfvlMHJTC3QqleicDQucHDpz1fAwctTXfkVvldTp6GrpSkuBV0hjCLW-9wim6zMo6pHPjT5GY3wGVCIRKkVAIeTszWbC9LqUrufmgFkRoNSz9UTp6C38OX8yKLbcUY0QWyMHivZeWx_HNAaHUtSdmC1MIRW9kBXde40LhFYgwqvsu46OHB0kspFHq-AIA1xY-hAVLBNnW4Hh4BHk23hTM2IiqRRi4Ff_2dQjiNs2scaagYWaqN21QmZXUQ_aKjbC0kKSwsamXGKR1buSNf1xAYSxst_tz2u06jv-Gv87wIuhHnW1m-rPUntBFp-_SJGpKXAv10XjLS6Nh-mTsHNdoJW3Y1Qpz6avO8XNBuDI2BM7ZD75IpVCTplSGVJIsLjArteT9mPFbtBgdH73nEL-P02GajqKbJApptJliwZdZ8Dcgt0-ri00d2uKaq4065Cy_lKhyhm2j66svHN53Q7TjOtzE8WUUnZL1uLvZ_QaWEJR2yAYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| project
    Timestamp, AccountUpn, ErrorCode, IPAddress, Country, City, Application,
    RiskLevelDuringSignIn, RiskState, DeviceName, DeviceTrustType,
    IsManaged, IsCompliant, SessionId, UserAgent, Browser, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UXYsbORD8K808rWGyay-XcBgScOwNGTiHJfZCIA5BK7XHumikuZbGe8bxf0_JH5l8vN_TGeMZt1rVXVUt7QuvGi7GxYy3VjNNg2F648ITba2iO2_aYH2aKufoatpEO9b4ocobq1UKMijK4p-OZbfkfxNQbm7oDKQz0DoDGU6skw3-d8hGyReWlce2e6fSOkgzBsCavWGhD7P3NDFb5TUbetv5ZH19zF2ETjSPaW61hBjWiRasO7FpR69dqOlq0op1dDu8fTFY-TufRFVmYWtf-bst-xRX_is9bViYAMkxN_c52YavBvSKVB2uRptBn_NTyxsVaVV8l2JV_JAnEuQo4MuXNMzxVsLf4L7yhM8SBWJSTVvSROsAPg-tL6m6nxgjHGMJ8RGUHV5ABVlt67LM6K48Qby38ctfvGU3A1tfnyiVx_AiqcTlWf138PTyvpQupuWu5TNGFefKq5oNSsdpaFBD-VRCwhhRqUL8IbJMas7R1xKe8A81uA2SKgPDpXM846jFtrm3PDxWQNPtyBrssmvLEbb3c6C6tMkLJzKnseCjE9RFECEs_ywzIJzBZp-U9TmjH75Vdzsc_XHeAmupmhFa3LI8i6h_HirCMB1zpvNFhdl1FuVoDpLg3s9LdWlYBqe2uohhs_639q9pubGR8G0CvBaGbI-OUUL53vlnjyrv70f-kbUCJNlEIK83ECbTM78ckgjAWolx6I_CmkKXdGj4Gmorx5KWNrkfTml_uH5R9nFH-30_XYcDrSU0iH2fssPhgvm_hf-VhWthXJJe7yo_t75LHIvxi2FZQCmQVu4t7jOERtfDszULKJu5wZeGje2ai2dTHPI6SF6YCh-JKwe_URMpjU3CS9Ybb1EPiB-L5ej57Z9YwvP58Ho4HBWfyiJvSzvcs_AlU8yZ-3M03xRAz1dAccmszJvsJdL2xcP9Oyz3I1YcwCNOYmTc_0k6Pnw6fANlJcxqVQYAAA) — prefilled every 1 h rule (adapted: successful sign-ins only, ErrorCode == 0; time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    DeviceName, UserAgent, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVUYW_aMBD9K6d8aqUsTWiLWD9MYtCpkdYNFSpNG1Vl7Evi1diZ7cAixn_fOUBptf6DRUIk53tn33vvvIk0W2J0FU1lqd_l2kFhzRKuV1LNzBPqsxFb1ozWIP86gnwCd0yX6KI4-tWgbWf42xP47Aw6vPwHD2cwzEHgSnIEbgRCXUlXSV0Cf13ZzTWVmSjmC2OXVzDGArVAC9_GdzAUK6Y5CrhptCdwlzs1jeV4BbeSW-NM4WGKvLHSt_BRmRJOhrWVCnppr3_aAeZNr8_SeVNgWsB9LZjHbnMlnQfmQOMapBaSM2-sA2bptM2CVisUc32tvWW5CI3m-nqF2tOR_8C6QsqTgRUvjX70coknp_ABWGlOsur0mJNPhkJYdA4q5h6ZbuFkroGeeZT106TXo995L5lH8avIRRcBOv8dk2rN2oSb5QE4eJ9kl2lycXmADS6TQZZk2fkOFR5C3nyHG-N2zO2BVH2QZGkAwpsPwei8MjTF1FEtqQvL5rrrq7bmJ3K_qzmjxp2ntBiGnBsS6r7W8bHrGEYhaFt6IY1iuLbW2BF5It4VGNa1CtzThjHcSff0GVeoxqSoLnes78JTT8LFJLZzlJqLPXzcmewL2TmGe4d2WJJEhMDaWJ8LsqxtFI7RcSvrsAkZd4yezu_AvXKvrxBcjVwWkgfP287zIAUVpBjZkMziK4uMbMPJKztSnLcN903nhq7G0X-w6Az5QkCYMDaNXwhzmsCsQhds4mAd_GIW1MWKdgt_YWJejZFRKsSYFuC7SeOs7jZfME6fwiXUMVNo_Ux69TzidLSuxzdHcj_jm82zaNstLFoKHBXdbg91_y8qC4t05Wne5vpW6sbTJXjVT-NIak81mbqh24hCWZLu6ZmSe8NlRNxUsqwOrI3IvKWxIZxrmi6miFtimtaX0lucIa-0pK2o2I9oll32-0ma9miZ3nuD6CGOAne-pQtS6m48Q-ZmH521ddA6DEB0yMzFJ4lKUNomup98oeWjnNGWWnBD55AucmIdtw_bv-FfPesVBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
// These two columns are dynamic in SigninLogs and string in the other table; align them or union splits them
union (SigninLogs | extend LocationDetails = tostring(LocationDetails), DeviceDetail = tostring(DeviceDetail)),
    AADNonInteractiveUserSignInLogs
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
    IsClickedThrough, Workload, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW_bOBD9KwNdagOy46SoDzks4CYtamBTBImzLVAXBUONJG4oUiUpZ1XX_30fJTlKD13soXtbXRLPx-PMvDfkPjGi4uQ8ubv5nS60kg-egqVbdjt2mr2nG86UYxlobXInfHCNDI3jJE2-NuzaDf8VkH5yQpccYph8AqlL5UtlCnJHCPUDxNYg61qLkFtXnSM_Z5Oxo4-XN7TKdsJIzuhdYwIwuthb2zjJ53SlpLPe5gF1ysap0NJrbQuarGqnNJ0tzpbTrblzumvozY5N8FvznR5LdowiCvZBWfMlqIonU_qNRGEnp-V0jEEulcJ_EaalydbQ8G2TOcYiWc9FXW-TNBoerXtg5-cZ7waLE0o_ivYY8_TFDsa5ltb3jY3ghRN1OauO3c17vNq6IPRMfMPIBpPNcyX55fLVDG0r01mB_toJk5GqatRjjYg9Pofvs2YoQOUtcuhffkC-AbCt1DcQ4pt7_CuUoVqEwG44Ytr_sS7O7qKM_l80wF81oX8axVMP36l29k9otbdsoBAfRFWntJLSQot3tUlji-lTn9EVR71pax4O2ZSORYgGnw57gYArDqXNYFlfr7LMQQRD-Np3QuUMebYpypQ-YCbaiizF-sXu1hn2zTWaL9lLp-oIh63roT01HmszLJ41hF3u9QW68DOUTH4UXj1snKeolvuomdkzzWBfe347WMgpAihPElMQqjAv_LjPsuN58kdHaYr7wzZZrgUW6ENPKuofuJS2SikXDzxu78kqEnY8bTrH2Njz8_rg7WrAZRLb6TpRBqKrUIEIPFYSWZbwi0AZa4VePe0Uxl51V1FMhL7AOUmb8Xg11aLgOWYrNLuwUUEf78JumjHVN75WUtnG_-weo_uW9vtRH4fDEfB_tv4btnLHeHyMbNfmSpkmsE_Ol4s06U7bCf0ODwVMp_PFQMQtx1UPLViIxTTVkaEL1FVYFx1ro4ISGjxi7vBXKjjesCyNwmGA-5RsTl8tl_PF4iz5nCZ4VYCIV0vFRGtixH6wxtWPQgKRyTFynb1VrDOE7ZO76_dwj5JJDijer7xnPKbQFR8-H_4GHLzbYJsHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    DeviceObjectId_, UserPrincipalName, IPAddress, City, CountryCode, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXWsaQRT9K5d9UtiYNbShDaRgY0t8SCpqSiGGMJm9rpPuzmxnZrVi_e8940eiRgiEPtYHYWfuPefecz9mHmlRcHQW9StXKqlM5ajNEyWZepwp563wymiqdXsD6rJ1OGItuR7F0a-K7WzAvz3cj4-pa5w_kqYorSmU4zPagkxXkPYFZLkFOdQBJRd-ZGxxhjBGrFO29KPdo1Y6EbBJ6bLSXulsads3lZUgulLSGmdGnvosK6v8jD7nJqNaq7Qqp5Pk5BTgF7mp0lZZfpmw9m6o_9B0zJYJaOxCRPdeFVyr0ycSmak1x_Vnm5aUBsRt5cpczK4hGZ2f0zA6JFWfbTgcRsEd6iAJAm2u5PK-k97TOXmIZcFca0mvJoj428MjS-9uk7vGjnF9C2WNHOhfwwg2266rQFeBPzuWwjq-f3RG157OemK6VKgtvGhcmVSNFKdda1Apr9jV67dNwPP0u8irAxSd9DWCt5GebpHWkeFL5lX2e_K-jSw5nOGNY9sFhFSlyPe13EHdxLL0xkCEr6Em_AboMedFUcY75Yy3KhQ_SRmvfPbyi18GElOn20pTy87FdIFWwH9oWDu7MClue1waC19Mra1ybrOTVpWhwzC7bfahbQ4OKS-HBTOivBIe8_cwIz_m11qfxGpgaFidJM13JKjc3Q4EyrFWWCHrCfNjy8LDzxvr1jFg9gVpnm4i84Yy1gwyxgUEKISdIYIR8h7TwPzk1VapEzYI5UZnR8AonpdMwJfQqEEdvUxDohBCZTrGl3JkJNaHRZZThW9NzYQKpSvPuBqBPhBIUfrKcgNSihwdM1A-31ugh4QMEc3nLwq3WGxw_tfkn9QEvEhAy1lHX63MorPTJI6UBu1E5Jd4M3DUbCRr3fuQMzwZEH2ssvGmHBdIKDM2HG89e7gtlLc82CgFqNto0Ew-fmgkyfvoLo6QEdDweC3rY3SwmK9PB7MytErogmhj2Um_Ks5TmM2jm-71-nqnSaIF4nct5xhPrbcVL-4WfwEv7JXCuQcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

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
  - type: user
    identifier: accountObjectId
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
    Timestamp, AccountDisplayName, AccountObjectId, ActionType, RuleName,
    IPAddress, CountryCode, City, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbY8bNRD-K3OmQEI3b9dyKoErDcmhRiJ3VZNDoPP18HknWZdde7G9SVZp-O2MN6-EVuIbX4gUKRrPPDPzzONxVkyLDFmXjUSqpDKFg6F-NEt4W6ToYKF8AuMcpRJpo58IK6RHC9cU41jE_ijQlhNcegJoteCNcb4hTZZbkymH3S2UPUC5LZTcQTWMTksINTio4Vw4ZXSd6wCWCj81NuvCAKeoY0r7y-At9OK50BJjeF1or_Ss8h2bwkrKN1LSGmemHsYoC6t8CT-kZga1Xm5VCuft8wsC76emiHt5fjVH7R3XH2CRoEUgNHSeCnjwKsNaHV6CmJlaJ6kffCiMeBLBaxjD5SVwdt5-8c0zzoDqOOS_WlKLhAc3OlUajwBkiJ2UecgHNa6BPpxd46JRsRV45ywi0xj9x0wjoVIykmEXG6wTK7TLjfUH5wB5at6FXGnxmOIp_G0eC497o-OM66PeldPGY5b7sjZ804tji85Vx9m8gctc6Ljqbk603zy-R7nhltRB06tGDJfgSSKWiK7lwjp8eO-Mrp0E1ZtBXvWj2LlIi38d_HNwPqp6kzgMKsCGlva4ocnrTV1VikpLI-FlUml2K0tptBdKU164uf7p152GYa_hIwntEbOAQsEWZ7iEV5y9uzt79dmTz9998VWt_vD0kvMV52vO7zi__8Dp0_2WSmNffhe9bH7f-vM3aNw_fbIplm5TaG0zugkp03mR5RFxLQ3dgYFyeSrKkHVv25AxjKMjuUX74rYq2M8wgn4IsmXfxOTWJzbJGYNshjHd8sDFAJ20Kg9gdNcH6APZpODD_ZYWSTw0LCVO1b8lxyd44DXQ6pQjELqEyiJtATP9CLe0FZqzZgRN-rZaEZyd1ZswSRQldyBAEhVCzXSjipwqCfnflxAMb_rAi_N25zkVEGoEAjYEXNDhJ_bR0fS9gUTFuG2Srmzo4nYIQe1iblQMv2O5MDZuPApH7ccVNURTqBLdLtCXOa2NlLBppy2EpdFYjKlv6SMwlsJSCqwILQgZM7rlTeJepGj9RPk07Ohx4fLtkj4w_4nFuiH5sYTV6p9CWa930P_P9b-Z69QiPZ5alkM9Urrw9Jx2L9oRU5qKpWX0ml40MnWa7e2gxjjH8KDRlBI1S3bz69NsZsYGc9-k6aZEOsyUtzhBmWhFeQjpjk06nc7zZrv9jI4nna8vwu8X7D5iYVC-pFeWllwID96rrTVsDsK-dWjZznMY_6gwjcltxXoiDme0J7rsZPmwNbXjes4h_T3wtsD1_fov01z6YG8IAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
  - type: user
    identifier: accountObjectId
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
    by Timestamp, ReportId, AccountDisplayName, AccountObjectId, ActionType, IPAddress, CountryCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VS2_bOBD-KwOdZEB27KaHroEsoLVTVAcngaMuFlgVAS2OLTYUqSUpJ6rr_75DPWIn7WEPe6xumsc3M988eAgUKzGYB7GUkKiNfoZ1LRFWmoutyJkTWll4Eq6A-9pWIhe6tnBndIXGCbQQ_mE042jgU63cKIiCf2o0TYrPjkAvLuBOWzfOdVkZXQqLc_CBRBvI-EDlj4GqDr0BAjEs95pMeSjJ3Fabcg5L3KLyQf9ariHme6Zy5G0GQu0ytZC65nFVXe9ROZup7_BUoEEKu0Pr4R6cKDEcwe_Adjq8LEYnG3KTfToJh6sryIJ30w-_XWYBUAorkRtt9dbB9XNeMMKDWyWFwjOANuG0qXw8CDMF9GXBDT6NW349vVkQkege3c9EKyYkCUkw-HppapiylTbuZOwh34oHl2vFNhLfwn-uOHP4IrRZkKmz2oVV2mFZuSZM7mLODVrbqsv9GJ8rpnhb3V645nbzFfOOW-oSNQP8HMEVOOq3IaLDihmLD1-tVuEbp9HkhmxHZ757Juv_7PynNz7Lug38imoSdPV-1OaJGZ7q7neNXBgCGf57dWxj51helDQtrWoA6vWU0H3pqp6QznWJEh2u6J_t-mArZh5ju0bGX2i1dVkyI75hh3i2NldQskd82DBfa_4Y-iKijofRqLPeNJDSmFrHyiqCNfouJzyiFuSaJn0pbCVZc9M69rKOo85omMIIXnoZwcJbmWahOdKq-gVcos2NqLw1LeywzJyKaxFAb8-3NTfYrsbF-dp2W3taVu-zfaEuAtPTHoGfIN4yNy476oZlJ04msGAuL4icjSY8VyDYCnPB5JhWzWNTYjmRwcROQXK7aOHIlMT2dJvOsq2YIx86K-EpHZqxduqMYhJYxwsSM6x2etzl1jrToMFni5SGsL4aaG8YFqis2BP067MGNLZUzYRIZZLKSYWT_qomPz90vreHw4-NPB7nrXzo3fE4AP5q0__cpq1BeqlU3iRqJVTt0Abz2YdpFAhFUWkRP-nakOxyMu1bcI97NHSIiP-SqKrLoTfEB-608YqFlrLrCClL4QymmBdKUCjC-jtIZ7PZ-8l0eknqdDZ9Nw2-RAGdHYKlN00o0T6DZHnopX4KCJdKNMFgmfCPAiUns0MQM-51CfdP-OsjEBypGBsTb_QUO1Pj8cvxX_FojsnvBwAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
  - type: user
    identifier: accountObjectId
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
    Timestamp, AccountDisplayName, AccountObjectId, ActionType, IPAddress,
    CountryCode, City, UncommonForUser, UserAgent, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2UUW_aMBSF_4rlJ5AyCqyqNqROYkBVHlirQqVJSzV5zk3iLbEz22GNGP99xwEKa7eHvY8HQPa5370-vtcbrkVJfMRnpVAFmz2mqvBWeGU0i-thf3DOFtiYeyrdWEpyjhKWWlOyey1NWUI2X97yiH-vyTYrevRgnZ2xW-P8KwgqSJWjEdvx6ZS_VuJv8PoEHuvAK4RPjS1HbEop6YQs-zi9Y-NkLbRE1HWtvdJZq12a2kqkXChpjTOpZ0uStVW-Ye8Lk7HOuLKoZdgfXnRjPSlMnYyrarYm7V2sf7IfOVlioJELdX72qqROl71jIjOdQd49ahBWKNmeZp6wy0sW82H_zdvXMWeo45h_9ihzAR670YXSdAKQIXbVVLSLfmFHzE8qctpgr_JNZ347ThILxUkxhwu5MvbewZ9cOBCDgS0DN_GVpI81w2eFIzkvyipCCdLAvKlyVSGaD-iGp7WbLyFinkQndUbsKXe0Y02C1DYTk2BzApej56VgAd_jDAZH7I4qYwFFz9i6oCk5aVUV8OicKXlkdIzabhGtCazzsklC6zwztbu3wecUugZuHbsIndOu18GXfVsL5rw1OsNFJ-EOITEp8-YbaWYpeLFrRZ9bEh61BIXSqRWIq6WvLfXYClAJG4XKdKAngJoChJbj8HM4xO5ELfF3CPyELkeKpwpzkTBNa_yrLK2VqV3RtPQeTBMFWb9SvghTuzja9KfRaQ--2by84u32QPrv_z_6n1rCW6dlM9cLpWtPjo8u-hFX2pNdi-Iarw-WBr3-3uFlIGEsYG-usvxg_ER4yowNy6evLrZL5S2tSOZaIRNYn_hqMBic9_r9IX-IOMYIOLyDSqsQEhSb_WoYURDDvPGDcp5cKSoSyDZ8LJKwh_Eb8WdTzrc4hBvjfvGGwx3aPmx_ARckqaofBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| where isnotempty(AccountObjectId)
| distinct AccountObjectId; // CloudAppEvents identifies users by ObjectId, not UPN
CloudAppEvents
| where Timestamp > ago(30d)
| where AccountObjectId in (deviceCodeUsers)
| where ActionType in ("MailItemsAccessed", "Send", "SearchQueryInitiatedExchange")
| summarize
    EventCount = count(),
    ActionTypes = make_set(ActionType),
    IPs = make_set(IPAddress, 5),
    Countries = make_set(CountryCode, 5)
    by AccountObjectId, AccountDisplayName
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
