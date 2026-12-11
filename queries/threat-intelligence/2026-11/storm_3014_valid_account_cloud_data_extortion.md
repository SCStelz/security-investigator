# Storm-3014 — Valid-Account Cloud Data Theft and Extortion Hunts

**Created:** 2026-12-10  
**Source date:** 2026-11-23  
**Platform:** Microsoft Defender XDR  
**Tables:** EntraIdSignInEvents, GraphAPIAuditEvents, DeviceLogonEvents, DeviceProcessEvents, CloudAppEvents  
**Keywords:** Storm-3014, valid accounts, high-risk sign-in, VPN, Citrix, virtual desktop, My Apps, Remote Desktop, RemoteInteractive, PowerShell remote session, Rclone, Ngrok, Mimikatz, SharpHound, Advanced IP Scanner, Graph directory enumeration, SharePoint FileDownloaded, OneDrive, MailItemsAccessed, Power Platform, Power Automate, data theft, extortion, ransom note  
**MITRE:** T1078.004, T1059.001, T1526, T1021.001, T1213, T1213.002  
**Domains:** identity, endpoint, cloud  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-3014* (Defender TI actor profile; catalog entry created 2026-11-23, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-3014** is a financially motivated data-theft and extortion actor that Microsoft describes as targeting financial and consulting services in Africa and North America (first active in 2026). It signs in with valid credentials through enterprise portals, VPN and virtual-desktop infrastructure, navigates from the My Apps page into cloud and Azure resources, performs cloud reconnaissance, collects sensitive data from SharePoint, OneDrive, Exchange and Power BI, and abuses Power Platform connections and Power Automate flows (including SQL-connector queries). Microsoft observed no malware or ransomware; the actor relies on legitimate administration tools plus dual-use tooling (PowerShell, Remote Desktop, WinRAR, Ngrok, Advanced IP Scanner, Mimikatz, Impacket, BloodHound or SharpHound, Rclone) and, in at least one case, used a compromised internal service account to deliver ransom notes.

The profile supplies **no concrete IOCs, CVEs or hunting queries**, so coverage here is **behavioral**: successful high-risk cloud sign-ins, directory-wide Graph enumeration, remote-interactive fan-out, transfer and tunneling tools launched from remote PowerShell sessions, a sweep for the named dual-use tools, bulk SharePoint and OneDrive downloads, downloads that follow a high-risk sign-in from the same source, and broad multi-mailbox access. Power Platform flow and connection abuse is described in the source but is not covered by these queries (see General Tuning Notes).

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Successful cloud sign-in with the highest aggregate risk level (T1078.004) — Query 1 |
| Discovery | Directory-wide Microsoft Graph enumeration of users and service principals (T1526) — Query 2 |
| Lateral movement | Successful Remote Desktop logons by one account and source across many devices (T1021.001) — Query 3 |
| Execution / tooling | Rclone or Ngrok launched by PowerShell inside a remote session (T1059.001) — Query 4 |
| Tooling | Execution of the dual-use tools the source names (tool attribution only; no technique mapped in the source) — Query 5 |
| Collection | Bulk distinct-file SharePoint and OneDrive downloads by one account and source (T1213.002) — Query 6 |
| Collection | SharePoint and OneDrive downloads that follow a high-risk sign-in from the same source (T1078.004, T1213.002) — Query 7 |
| Collection | Broad multi-mailbox message access by one account and source (T1213) — Query 8 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **No IOCs in the source** | Every query is behavioral and uses suggested engineering thresholds, not source-published values. Tune thresholds to your baseline before promoting to a detection. |
| **High audit volume does not prove exfiltration or administrator rights** | The source explicitly warns that hundreds of Power Platform audit operations alone do not establish bulk transfer or Power Platform Administrator access; require execution and destination evidence before treating activity as theft. |
| **Tool presence is not attribution** | Rclone, Ngrok, Advanced IP Scanner and similar tools have legitimate uses; Query 4 and Query 5 are leads that need user, process ancestry, timing and network-destination context. |
| **Graph enumeration is noisy** | Query 2 matches any principal that reads many distinct user and service-principal paths in 30 minutes; first-party and line-of-business apps routinely do this. Baseline per application before alerting. |
| **Service-initiated mailbox access** | Query 8 requires an Entra account on the event; Exchange-internal service activity (no `AccountObjectId`) can match the multi-mailbox pattern and is excluded. |
| **Tumbling versus sliding windows** | Queries 2, 6 and 8 bucket events in fixed 30-minute windows rather than a sliding window, so a burst split across a window boundary can fall below the threshold. |
| **Risk level can lag** | `RiskLevelAggregated` is a point-in-time value on the sign-in row; confirm current user risk state in Microsoft Entra ID Protection before acting. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Successful cloud sign-in with the highest aggregate risk level](#query-1-successful-cloud-sign-in-with-the-highest-aggregate-risk-level) | Investigation | `EntraIdSignInEvents` |
| 2 | [Directory-wide Microsoft Graph enumeration of users and service pri...](#query-2-directory-wide-microsoft-graph-enumeration-of-users-and-service-principals) | Investigation | `GraphAPIAuditEvents` |
| 3 | [Successful Remote Desktop logons by one account and source across m...](#query-3-successful-remote-desktop-logons-by-one-account-and-source-across-many-devices) | Triage | `DeviceLogonEvents` |
| 4 | [Rclone or Ngrok launched by PowerShell inside a remote session](#query-4-rclone-or-ngrok-launched-by-powershell-inside-a-remote-session) | Investigation | `DeviceProcessEvents` |
| 5 | [Execution of the dual-use tools named in the profile](#query-5-execution-of-the-dual-use-tools-named-in-the-profile) | Investigation | `DeviceProcessEvents` |
| 6 | [Bulk distinct-file SharePoint and OneDrive downloads by one account...](#query-6-bulk-distinct-file-sharepoint-and-onedrive-downloads-by-one-account-and-source) | Investigation | `CloudAppEvents` + `DistinctDownloadEvents` |
| 7 | [SharePoint and OneDrive downloads after a high-risk sign-in from th...](#query-7-sharepoint-and-onedrive-downloads-after-a-high-risk-sign-in-from-the-same-source) | Investigation | `CloudAppEvents` + `EntraIdSignInEvents` |
| 8 | [Broad multi-mailbox message access by one account and source](#query-8-broad-multi-mailbox-message-access-by-one-account-and-source) | Investigation | `CloudAppEvents` |


## IOC Reference

> The Microsoft Threat Intelligence *Actor Profile: Storm-3014* lists **no indicators**: the profile's indicator array is empty and its description and tradecraft name no IP addresses, domains, URLs, sender addresses, hashes, file names, registry keys or certificate thumbprints. Indicators for this actor are therefore not included, and none are invented. Tool names the source attributes to the actor (Rclone, Ngrok, Advanced IP Scanner, Mimikatz, Impacket, BloodHound, SharpHound, WinRAR) are used only as behavioral pivots in Queries 4 and 5; they are not indicators.

---

## Query 1: Successful cloud sign-in with the highest aggregate risk level

**Purpose:** Finds successful Microsoft Entra sign-ins whose aggregate risk level is the highest value (100), the entry condition for the valid-credential access path the source describes (portal, VPN or virtual-desktop sign-in, then My Apps and cloud resources). A hit is a successful session from a high-risk context, not proof of Storm-3014 activity; pivot to Queries 6, 7 and 8 for the same account.  
**Severity:** Medium  
**MITRE:** T1078.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Successful high-risk sign-in by {{AccountUpn}} to {{Application}}"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "Confirm the user's current risk state in Microsoft Entra ID Protection, review the session's IP, device and application, and revoke sessions and require re-authentication if the sign-in is not recognised. Then run Queries 6, 7 and 8 for the same account to check for data collection."
adaptation_notes: "Single table; executed in Advanced Hunting (30 days). The risk predicate was baselined against live sign-in data and can match. The risk value is point-in-time and can lag Entra ID Protection; exclude approved test accounts via an allow list when promoting. False-positive rate against real activity was not measured."
-->

```kql
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode == 0 and RiskLevelAggregated == 100
| where isnotempty(AccountObjectId)
| project Timestamp, ReportId, AccountObjectId, AccountUpn, IPAddress, Application, ApplicationId, ResourceDisplayName, ResourceId, RiskLevelAggregated, ErrorCode, CorrelationId, SessionId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VS2_bOBD-KwNd6gCyIWOLtmjRAkaSogKa1Bs7vbTFgiFH9mwoUh1STgWv_3uHkh_p47DHPSyggzQznMf3fRxtM6dqzF5mi1ZrDKFqLWjrWwOBVm5MDh4oriGuEda0WmOIoFYrxpWKCEzhHixu0GZ59rVF7pb4LUqySxdZlWYhKUp3uUEXw2f3DzyskRHIrSQNefdXpBpHZ_BGUvrRdH12irlk9nzuDcLr11CAcgZupNj7VGt2qG-Sc1oUj1IH5yPWTexGM6196-KHu79Rx9L0uRv26QuWUjdEVTc53GDjWfw5_HTgaLhtXA7lfGYMCz5ibhpLWqUBfvhIR24w-JY1XlBorOquBdqTsQ_4dYj8NGwO554Z7THfQir2r4IvtxYvMGimJrkF5bfkTIBwIu6KNPvgqwg9AQcKg6DjA_6WOIHsB3I3yrYII0H1LO8dwh13oL0zlMpC5bm3SyCZsWY0EkHKgurbgEbt5TIMDaZv-Q4DjBLSyubwcX4NkmVDHFtlxxJxH31z6LYv6-CqS-CGnvpBkLzHMZxNYCYNx9S7ejx_GOCCin0tnjTTuB9V2o-izBxEHkkFvgJ5FtFzPf6jmD6V5iNtKHavoKGNxEQPf4qeSdp-lsPzvosXx9mD8JrmTfKYCDXKIsclRfvTRTo1cLhMdx1stydh7XapklhOMtrtDgn_J_s_SXbFKKvO6a50V-TaiCF7-azIM5KqLEC9k77FNJ0Uex4XAj1LOSGxRkNtfSD4XNhZeU6O0lHCddZPJ_6aIuMS9dqRFJN0n7LltHj-YlIUT7MvsgxQ-7pGZ9DMdKJKQrJz7yriuu-6DchPAuhW9omLgwZk5cW0fn-RTnkBc5bFqYelxrghfBiGH0CWTOU8F3o3JCwnfNTjLZgMcsjfHw-Eve1rS7KWGceqTUTH_RGgaki_vxbCbSIrTbVyFNBMYJl0wa37t9QkFvUa9X3vNSoqEYK1w0yJt1Q9dhdYkaM9Yp-2e-uya9LVvRXQjpGleUtojYRts9v5tbhP9zbbCd9hFgLK3y5yi7svu-8sj6ADSgcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** A small number of rows is normal in any tenant with Identity Protection enabled. Review each account's current risk state and whether the source IP and application are expected for the user.

---

## Query 2: Directory-wide Microsoft Graph enumeration of users and service principals

**Purpose:** Detects cloud and SaaS reconnaissance (T1526) as a Microsoft Graph pattern: one account and source IP reads at least 100 distinct `users` paths and at least 100 distinct `servicePrincipals` paths with successful GET requests inside one 30-minute window.  
**Severity:** Low  
**MITRE:** T1526

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed in Advanced Hunting. The 100/100 distinct-path thresholds are suggested engineering values, not source values; lower thresholds (100 distinct paths of either family) were far noisier in testing, so this is a baselining query, not a detection candidate. First-party and line-of-business apps routinely enumerate the directory; baseline per ApplicationId and add an approved-application allow list before any promotion. The predicate was proven to match live Graph traffic."
-->

```kql
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where RequestMethod == "GET" and ResponseStatusCode == "200"
| where RequestUri has_any ("users", "servicePrincipals")
| where isnotempty(AccountObjectId) and isnotempty(IpAddress)
| extend UriPath = extract(@"(?i)^(?:https?://[^/]+)?(/[^?#]*)", 1, RequestUri)
| extend ResourcePath = replace_regex(UriPath, @"(?i)^/(?:v1\.0|beta)/", "/")
| extend RouteFamily = tolower(tostring(split(ResourcePath, "/")[1]))
| where RouteFamily in ("users", "serviceprincipals") and isnotempty(ResourcePath)
| summarize DistinctPaths = dcount(ResourcePath), UserPaths = dcountif(ResourcePath, RouteFamily == "users"), SpPaths = dcountif(ResourcePath, RouteFamily == "serviceprincipals"), PathSamples = make_set(ResourcePath, 10), arg_max(Timestamp, ReportId, ApplicationId, RequestUri) by AccountObjectId, IpAddress, WindowStart = bin(Timestamp, 30m)
| where UserPaths >= 100 and SpPaths >= 100
| project Timestamp, ReportId, AccountObjectId, IpAddress, DistinctPaths, UserPaths, SpPaths, PathSamples, ApplicationId, WindowStart
| order by DistinctPaths desc
```

**Expected results:** Some rows are expected from legitimate directory-sync, reporting and line-of-business apps. Investigate principals that are interactive users, an unfamiliar `ApplicationId`, or a source IP that also appears in Query 1.

---

## Query 3: Successful Remote Desktop logons by one account and source across many devices

**Purpose:** Detects remote-interactive lateral movement (T1021.001): one account logs on successfully over RemoteInteractive from one remote IP to at least 5 distinct devices within 30 minutes. Prioritise first-time source and destination pairs followed by scripting, collection or transfer-tool activity (Queries 4 to 6).  
**Severity:** Low  
**MITRE:** T1021.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "LateralMovement"
title: "Remote Desktop fan-out from {{RemoteIP}} by {{AccountName}} across {{DistinctDevices}} devices"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Identify whether the account and source are an approved administrator or jump host. If not, review the account's recent sign-ins, isolate the target devices as needed, and check each target for PowerShell, archive, tunneling or transfer-tool activity (Queries 4 and 5)."
adaptation_notes: "Self-join over DeviceLogonEvents, so scheduled 1H rather than NRT. Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (a 5-device, 25-minute fan-out matched; a 2-device fan-out and a 5-device fan-out spread over hours did not). The telemetry baseline confirmed RemoteInteractive LogonSuccess rows carry RemoteIP, so the predicate can match. The 5-device threshold and 30-minute window are suggested engineering values; add an approved admin-and-jump-host allow list when promoting. False-positive rate against real activity was not measured."
-->

```kql
let FanoutWindow = 30m;
let MinDevices = 5;
let Logons = materialize(
    DeviceLogonEvents
    | where Timestamp > ago(30d)
    | where ActionType == "LogonSuccess" and LogonType == "RemoteInteractive"
    | where isnotempty(AccountSid) and isnotempty(RemoteIP) and isnotempty(DeviceId)
    | project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, AccountDomain, AccountName, RemoteIP, RemoteDeviceName, LogonId
);
Logons
| project AccountSid, RemoteIP, AnchorTime = Timestamp, AnchorReportId = ReportId
| join kind=inner (Logons) on AccountSid, RemoteIP
| where Timestamp >= AnchorTime and Timestamp <= AnchorTime + FanoutWindow
| summarize DistinctDevices = dcount(DeviceId), TargetDevices = make_set(DeviceName, 20), WindowStart = min(Timestamp), WindowEnd = max(Timestamp), arg_max(Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, RemoteDeviceName, LogonId) by AccountSid, RemoteIP, AnchorTime, AnchorReportId
| where DistinctDevices >= MinDevices
| summarize arg_max(Timestamp, *) by AccountSid, RemoteIP
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, AccountName, AccountDomain, RemoteIP, RemoteDeviceName, LogonId, DistinctDevices, TargetDevices, WindowStart, WindowEnd
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227bRhD9lQFfKrW0ISd1HtwqgFEliIA4cGsBfYgCY0sOxbXJXXV3KUVR9e89y-VNipMGaB9rGAY9O5zLObNnuI-UKDm6iu6qJGFrs6qg37jUjmnG9tHpNRV6pZWlP3akFZNIEl0pR0KlZHVlEm8y2loqhdpRyhuJOFEc_Vmx2S34o0Pwgh29FkpX7nepUr2lKT2flD8tlT-4kWoW3oL5sjG-DUmniOrYSFHITzxaKsJPcK4dXm1YORvMf9E2Z8Mk1Yqtk1rdO1nyaEwvSaz06CIfH_tdJ95psVszTae0jOqADQrLqO6vNvUeAZe5QkECL294GZ2ktgoO5drtRtcBpjuZjutQg6MmzO1nB6GxedoVujb6gRNHCzRinSjXMbhZa-PmaUytd_v0DjzG1Oftnme6FFJ1_wa_toj2aRijbnueLtUYZAQilqqvZpiiD3OtklwbXylIGxQc7G3ZOGsffcgHLRU9YiSmUik2NArZxpi0J9P4dwLUXQZ6OR3m9pD2Zz8fnf1wNIM-lq3KUhiMFs0kZkYlrp_EtE7fkxLTQpgVDzxK8cj3llufAN6zCTxDhjsnjPN-Uo26mrrTVyqtY3w8OkOK-yPbN1N-9E_L-RfJHfv7_E9MnrLXw38KF0jor_Exsk909P0Xsw_n7N9N_Vfg-OrUx6e9nfB-RO6ASyieqQpEtImRay8t0L0ZO3RiydTZzmQvHVR4XRMFlXrDJVSMRouLybOL88nkYnx1pLTQX-svhO0UuoAUb3BdPhMkyowu65dDRprfktMkEISFdXRJadNcK9S0lS7HJXw-8WNaObbndGukNtJJi3jSWHfmhbQTe4xt6gVWCd8krQVcKNNFobecel4bANQqpgRmrnWWtCFnhLIZmzOndUF1xdLtaPQrNoVEKT_6Wl-MzwGlKNi4hXSFX00n-ygT6gy3OPS637ecHg4--X4_4B-mZjft9yes4qhfVXW2_5n7T5jLDGPzq2Q3VzehrOjqxSSOagQ3oniDYmACXA3udwxAEM1_Juhty8YvAHmljbe-DXjfNHDDo5TO8IKTXEnkQrT3UUdB9AEXkRNdwjflNGx5uETzFC_LbOcVzEHECH-e_JoxHioSa-jQBriIFPACeyMckMDvQ4XNkmvrzmmeEbZ3DM42krfDiN_50Un8dFi5UpgfCIe02s9O7eZqTem4FJYUM-qN61KSnJNHYpHkrWOGxLfgydzlXBR-TyQ5xiYmV2FzFuDs23jy0S9rojwabjfjDN01GL3fN1b_zQPIblCAVNw5z9PXkosUnvvoDQB4Fz4dexWNDiDaXlssxejKmYoPHw5_A94ikaViCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a tenant without administrators fanning out over RDP. A hit is one account and source reaching 5 or more devices in 30 minutes; confirm whether it is an approved administrator or jump host.

---

## Query 4: Rclone or Ngrok launched by PowerShell inside a remote session

**Purpose:** Finds the transfer and tunneling tools the source attributes to the actor (Rclone, Ngrok) launched by PowerShell where the initiating process is in a remote session, which ties tooling to a remote-access path (VPN, virtual desktop or RDP). A clean result is the expected outcome.  
**Severity:** Medium  
**MITRE:** T1059.001

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Execution"
title: "Rclone or Ngrok launched by PowerShell in a remote session on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Review the command line, the initiating PowerShell command and the remote session source (IP and device). Confirm whether the tool is approved for the user; if not, isolate the device, preserve the process and network evidence, and check the account's sign-ins (Query 1) and data access (Queries 6 to 8)."
adaptation_notes: "Single table, so NRT is allowed. Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (Rclone and Ngrok launched by powershell.exe and pwsh.exe in a remote session matched; a cmd.exe parent, a non-remote session and an unrelated file name did not). The telemetry baseline confirmed IsInitiatingProcessRemoteSession is populated and that PowerShell-in-remote-session ProcessCreated rows exist, so the predicate can match. Developers legitimately use Ngrok and Rclone; add an approved-user or approved-device allow list when promoting. False-positive rate against real activity was not measured."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("rclone.exe", "rclone", "ngrok.exe", "ngrok")
| where InitiatingProcessFileName in~ ("powershell.exe", "powershell", "pwsh.exe", "pwsh")
| where IsInitiatingProcessRemoteSession == true
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, FileName, FolderPath, ProcessCommandLine, AccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine, IsInitiatingProcessRemoteSession, InitiatingProcessRemoteSessionIP, InitiatingProcessRemoteSessionDeviceName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VyW7bMBD9lYEutQElcA4t2hQ5BFkQA03gJm4vcQ4MNbbYUKRKjrzAdb-9Q9K2nA1p7wV0EDn7e4_kMjOiwuwwu5baGgTr4Gri7ANo0RhZYgH3CxjYGbqbErUGZbwqEAQ4rCwhePReWZPl2c8G3WKIc-JkpzhVEgfOSjafTdGQH5lfMCvRIRxL4ojhokY4OoJRtnY7cSgIi1HWep4rjVfcHlf9DZ1R5mKP-zjHUZbDZp3-Tei6NcXlKOu2yfpGkRKkzGRd8Gn2Okzpw5RtmnZvvZ75csfKq8c1_LMq1xGnmwRTGJhcgyGidvYHSoKhqtCTqOocrrG2jvpFDgnA9i_0me8gl2-x4T-rC3QDQWUOGyxtVQlTfFEmRknbGPpWm_x1EF4wPUry1mQvxD-y9wdvebSDsphco_EUvXSqDiOzpM6VKTxQiQygMH6MDrg5oMYY1JwSyFqdHLxtnGSNEjl13xDyro0GIYn13UlSz5PQu68pPTEawtS270BaaBwUf-bZKcg5SMkSSMWadt3X1m9PyBhdM1fQ-T64ymGqHDVCQ4H-gWwdzt_16aC7D8cgNQrDkb7RFAqGVnBes2a4V9uQtBXuM1ZCo6OhIv1Px_hZ88DfctmysFptcv8n4u-IGDvkS9DIRd9cKhPmzQ57eaYMoZsKfcFopJ2I6g1O0SlaMKQVFqqpNnCf8DU4sS4YzuYoG0r3a6XI4RBlaRRX4US32fCg9_7Tfq93kN3xkUHuo0JTYJHuCR_kwHTiLHYs03EGHc_zEzh34N74RVLZ64lK1px2-oPoUUS9MEwn1oyVqwJbHOWSQBj5AJioma4pgzW2ydB4dJ9BjcFYytnDap45WlK-nPlF9pmmzQ3ZoaBBmln3AOxXMNbsGnZZNvJhLa14273z4NXE7PF7BZ2v4WmCg27qWJCANf_REjTyIajjYzewyI8Vs3KK4whPhPF2ud4NVy-jeilkyShunfvFuUJdsOcyu7CertKTunOjrVgG_th75NcxPACru9UfsjP4g3oHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is Rclone or Ngrok started from remote PowerShell; the command line shows the destination and configuration.

---

## Query 5: Execution of the dual-use tools named in the profile

**Purpose:** Broader sweep for the named dual-use tools regardless of parent or session: Rclone, Ngrok, Mimikatz, SharpHound (the BloodHound collector) and Advanced IP Scanner, matched on the process file name, the Advanced IP Scanner installer name prefix, or the original file name from version info (which catches renamed binaries). The source attributes these tools to the actor but supplies no hashes, paths or command lines.  
**Severity:** Medium  
**MITRE:** N/A (the source attributes the tools without mapping techniques)

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Tool-name sweep, not a detection candidate: the source gives no hashes or command lines and the tools have legitimate uses (Ngrok and Rclone by developers, Advanced IP Scanner by administrators). Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (Rclone, a versioned Advanced IP Scanner installer name, a renamed binary with original file name ngrok.exe, and SharpHound matched; chrome.exe and a look-alike file name did not). ProcessVersionInfoOriginalFileName is not populated for every process, so a renamed binary without version info would not match. Impacket tooling, WinRAR and port-scanner variants are not included because the source names no executable for them."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("rclone.exe", "rclone", "ngrok.exe", "ngrok", "mimikatz.exe", "sharphound.exe", "advanced_ip_scanner.exe", "advanced_ip_scanner_console.exe")
    or FileName startswith "advanced_ip_scanner"
    or ProcessVersionInfoOriginalFileName in~ ("rclone.exe", "ngrok.exe", "mimikatz.exe", "sharphound.exe", "advanced_ip_scanner.exe")
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, ProcessVersionInfoOriginalFileName, ProcessCommandLine, AccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Expected results:** 0 rows in a tenant where these tools are not in use. A hit needs context: who ran it, from where, with what command line, and whether the device also appears in Queries 3 or 4.

---

## Query 6: Bulk distinct-file SharePoint and OneDrive downloads by one account and source

**Purpose:** Detects collection from SharePoint and OneDrive (T1213.002): one account downloads at least 100 download events covering at least 50 distinct files from one source IP inside a 30-minute window.  
**Severity:** Low  
**MITRE:** T1213.002, T1213

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Bulk SharePoint or OneDrive downloads by {{AccountDisplayName}} ({{DistinctFiles}} files)"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Identify the account and source IP, check the account's recent sign-ins for risk (Query 1) and any preceding remote-access activity, review the downloaded sites and file paths, and revoke sessions if the activity is not expected. Confirm whether a sync client or backup job explains the volume."
adaptation_notes: "Single table with summarize, so scheduled 1H. Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (5 events over 5 distinct files matched at a 5/5 threshold; 5 events over one repeated file did not). The telemetry baseline confirmed FileDownloaded rows for SharePoint and OneDrive carry the organisation, object and event identifiers, so the predicate can match. The 100-event and 50-file thresholds are suggested engineering values from the Perception proposal; the detection form buckets by fixed 30-minute windows. Approved sync and backup service accounts should be allow-listed when promoting. False-positive rate against real activity was not measured."
-->

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "FileDownloaded"
| where Application in~ ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| where isnotempty(AccountId) and isnotempty(IPAddress)
| extend Raw = parse_json(RawEventData)
| extend FileObjectId = tostring(Raw.ObjectId), ProviderEventId = tostring(Raw.Id), SiteUrl = tostring(Raw.SiteUrl)
| where isnotempty(FileObjectId) and isnotempty(ProviderEventId)
| summarize DistinctDownloadEvents = dcount(ProviderEventId), DistinctFiles = dcount(FileObjectId), FileSamples = make_set(FileObjectId, 20), arg_max(Timestamp, ReportId, AccountObjectId, AccountDisplayName, Application, ApplicationId, SiteUrl) by AccountId, IPAddress, WindowStart = bin(Timestamp, 30m)
| where DistinctDownloadEvents >= 100 and DistinctFiles >= 50
| order by DistinctFiles desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VTW_bOBD9KwNd1gYUQ07RHgKkgBu3qA9tsrWLPdRFQJMjmzFFqiRlV_V6f_sOKVmRk_QP9CYN3wzfvPngIdGswOQqeVepLQjpvNTcX-RSIcw3zOKdkdoD0wJuNU6t3CEIs9fKMOFgVYPRCIxzU7UoZyrLMUmTHxXaeoE_PQW_UaYSk7J8v0Pt3VL_C_sNWgSp10g3Gn3vZYGDIbwFtjaD8Wb4iJnwAFjUJcL1NSyTD0Rt2jJAsUx6yLJUkrMAp8j_wWCZfJLcGmdy30_mViupcZmk0Ad06eXGwrvKEcS5ZdJjIp02HovS14NJk_FMDGPSvZPZ3UQIS67RkdJHOv_C9nANJbMO7x-c0QMyRC2mzLM-MCR3u3pATqHJwxvnLYkU8KOTfZjCnTU7KdDGGM-RETOXHr9a9fSsNb-cVv_6Z5k9uTRGcFVRMCt_IUzb1jmVpik13S6iUs-8084jXNoDnnFIoyJzVpQNpmBbvHd4jkrhMiMks-v7gv0cLKiVnCeXFL5gaWxEtAV7dGkNRKJUrP5MQ5D2G-jsJ-BPuoWe76qfQlfuFP6RmiZj7pn1xHQldZ_Jq6zoSf4bsd5ewzjLou7n4tDB64xmylbU--i4lWXgRZM1RU8JOeBGKYyTArk1xW9nd7AYX45fjbLscnh1NruPQ808KGTORy4nM2BDkZsdhl56RL3OurUBeWQbCYTYzS4gjWgcHRUfGOlwUUhdeYR9lGtEWTGF1i-kV90e6rGnYXx58RwOz0t4PMLgcDjTjkyR1fB00Z-nX26Rlq3m9Ux_imcuuXqTpQmRR7tj6iOFIdN4lLUSzDGQ8DXlr8z-JMwN87g2NlhvOjXosJDe4gL5Rku6hgJ9SzoR6Dh-J9-pOZGboqAthqLZ2QRNZoLSlnkNfvPSO0G5pcA3yLd9wF8OKBg5gpNrfUHJx6VspdvC4O_wrsC4WU9M11AGrAiaWixoWV1QFBpICubljrJMyb6TuI83iO7loNikVIwSX7uS-Q1NcfgnvNmS_BQlpAEyb9k1AWkpAm1F2tkliYRiBDdG59IWYboJaKlOrtYcuJLYtPCK8W1VwoNZBS_FQkoh5M6oqsBQxCCTr6eYSy1b8b4dWmt4_EjLrw5th5yJDxKVINghmTARzmaCQE8WXXKkPnATRzszufK2wuP34__qMOM49AcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a tenant without bulk downloads. A hit is an account pulling 50 or more distinct files in 30 minutes from one IP.

---

## Query 7: SharePoint and OneDrive downloads after a high-risk sign-in from the same source

**Purpose:** Associates the high-risk successful sign-in (Query 1) with collection: the same account downloads at least 10 distinct files from SharePoint or OneDrive within 30 minutes of that sign-in and from the same source IP.  
**Severity:** Low  
**MITRE:** T1078.004, T1213.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Downloads of {{DistinctFiles}} files by {{AccountUpn}} after a high-risk sign-in"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Treat the account as potentially compromised: confirm its Entra ID Protection risk state, revoke sessions, review the downloaded files and sites, and check the same source IP for other accounts (Query 1) and for mailbox access (Query 8)."
adaptation_notes: "Join of EntraIdSignInEvents and CloudAppEvents, so scheduled 1H. Executed in Advanced Hunting (30 days); the join logic was proven with a synthetic datatable (3 files within 30 minutes from the same source matched at a 3-file threshold; 2 files, and 3 files two hours later, did not). Both source predicates were baselined against live data (see Queries 1 and 6). The 10-file threshold and 30-minute window are suggested engineering values. Association by account and IP is not proof the session is the attacker's. False-positive rate against real activity was not measured."
-->

```kql
let MinFiles = 10;
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode == 0 and RiskLevelAggregated == 100
| where isnotempty(AccountObjectId)
| extend ActorKey = tolower(AccountObjectId), SourceIP = parse_ipv6(trim(@"\s+", IPAddress))
| where isnotempty(SourceIP)
| project ActorKey, SourceIP, AuthenticationTime = Timestamp, AccountUpn, RiskLevelAggregated
| join kind=inner (
    CloudAppEvents
    | where Timestamp > ago(30d)
    | where ActionType == "FileDownloaded" and Application in~ ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
    | where isnotempty(AccountObjectId)
    | extend Raw = parse_json(RawEventData), ActorKey = tolower(AccountObjectId), SourceIP = parse_ipv6(trim(@"\s+", IPAddress))
    | extend FileKey = strcat(tostring(Raw.OrganizationId), "|", tostring(Raw.ObjectId)), SiteUrl = tostring(Raw.SiteUrl)
    | where isnotempty(SourceIP)
    | project Timestamp, ReportId, ActorKey, SourceIP, IPAddress, FileKey, SiteUrl, Application, AccountId, AccountObjectId, AccountDisplayName
) on ActorKey, SourceIP
| where Timestamp >= AuthenticationTime and Timestamp <= AuthenticationTime + 30m
| summarize DistinctFiles = dcount(FileKey), arg_max(Timestamp, ReportId, AccountObjectId, AccountDisplayName, IPAddress, SiteUrl, Application) by ActorKey, AuthenticationTime, AccountUpn, RiskLevelAggregated
| where DistinctFiles >= MinFiles
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVWwW7bRhD9lQFPFMIYVFykgVsHVS0HFRrXri2fwsBYk0Np7eUuO7uUrCjqt3eWIimqlttceqovppYPb968mZ3hOtCiwOAkuJkLwisjtQOhM7jUOCa5QMjMUisjMgsid0ggYC5n89ck7SNYOdOvpYacTAFujmCZC6ypKMUgCv6okFZTfHJMr9DBhdQfpEILpzCMf0j0uXYkJtkNs0z0-QK1s4n-Css5EoLUM7ROGn3nZIHhAN6DmJlwOB_sMOdEhs5MhnB6CnGt-5p1fcQFqtFsRjgTDjP_chjHPWqrjcOidKtwlKam0u7y_gFTN8lqbhaMzDRKnaFfccVqnVFmifQMHcFNnevkikGlIIt3sly8DR3JIvwpCZLEvkqCCCZXoywjtHYwOKiiZanflmQ8fRd_FySCUcUuaydT4Z2ZsjEc2P-zThQlv98KvC11dMgJT__AJYZHqbNTqTXXM0w08N-ZMlU2Ksu2DP7sW0rRx7Fir2pV1vVIAl_scdM-HDyoC8QxVKOfif_k-MGFTMlYkzvoNeGlVlKjd68P6NoyNwQ_V5Yh1ibB34T8Y4G3wKbI12LZle7BGh3yQW3BWDgxiP6zJtgT4X3axrCO2JrQGX5g172ao0uaCS2_1I7V4ZLgq-fbB7VqvBzp8JZULbkHaY5ftqrXhVtE24m9BrvG0hDHiQ62Z5di1ObUqYn6he8adUu052d3MJa2VGL1G4-URA-A2-V5yN1t6jTC-9ND18S33g7z40HMKziOC09pq6IQJL8gsAgnderauZXV0sImOzZb0OyuEE_hCx79a2p7ph3yagD3q17mz2V_063fmrSfDRvVTmQe1lTxZUWbkiw9M4_skbUmlcxg69neG_tVmrLevFLdBgh_97MehgNYSjeH1CiF9TQ42e0FsZXZ3ygOFArreDxD1miDvBZXr5TeOODr3t19H4JjHsdQSF15fSbnMMzWyvHVPrSU2OwjzlUoJDeVTvnFN-7kMMt6vefRZtPI4Rqs1zuf-fzFbdjy_1_MzAl50et0NdEXW4bg5G0cBRwIaSHULwzmo-FR3Bhzw-1J0q38V4FZtnadsTczQ_70rEuYXxbSEU4xnWvJYZjoUzAdxt-_O4rj7_j1dPhmeMzPb4LP3MOYmqLgkYrZdhcxPJgScjJee-uZsFDy0ONbJJRasb8FT7pCWsxO-IfOJRUgnYX6-wQmY7gihteEsK2ZY7EREC7MI7vB5fOx6gOJyzpW1u29pgbeRcv3m2H-MZ1j-njA0XqxGT6nVq7t9UNdCgYUQqp78-QhHLwFvBv4evi83GqMudSy8eDTujn1u5ktubVIHXKSfZCoMoatg5HI_LtJ5jt2f3gFGy6p5TZG_pxzVOHm8-YvxYbRtz0KAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is 10 or more distinct files downloaded within 30 minutes after a high-risk successful sign-in from the same IP.

---

## Query 8: Broad multi-mailbox message access by one account and source

**Purpose:** Detects Exchange Online collection (T1213): one Entra account reads at least 100 distinct messages across at least 3 mailboxes from one source IP inside a 30-minute window, using successful `MailItemsAccessed` events with the `Bind` access type.  
**Severity:** Low  
**MITRE:** T1213

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Multi-mailbox access by {{AccountDisplayName}} ({{DistinctMailboxes}} mailboxes)"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Identify the account and source IP and whether it is a delegate, eDiscovery or migration account. If not, check the account's sign-in risk (Query 1), review the mailboxes accessed, and revoke sessions and restrict mailbox permissions."
adaptation_notes: "Single table with mv-expand and summarize, so scheduled 1H. Executed in Advanced Hunting (30 days). Tuning found by testing: without requiring an Entra account on the event (AccountObjectId), Exchange-internal service activity with no account identity matches the pattern, so the filter excludes it. The untuned version proved the predicate can match real MailItemsAccessed data, and the telemetry baseline confirmed ResultStatus, OperationProperties (Bind), MailboxGuid and Folders are populated. The 3-mailbox and 100-message thresholds are suggested engineering values; allow-list approved delegate, migration and eDiscovery accounts when promoting. False-positive rate against real activity was not measured."
-->

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "MailItemsAccessed" and Application =~ "Microsoft Exchange Online"
| where isnotempty(AccountId) and isnotempty(AccountObjectId) and isnotempty(IPAddress)
| extend Raw = parse_json(RawEventData)
| where tostring(Raw.ResultStatus) == "Succeeded"
| where tostring(Raw.OperationProperties) has "Bind"
| extend MailboxGuid = tolower(tostring(Raw.MailboxGuid)), MailboxOwnerUPN = tostring(Raw.MailboxOwnerUPN)
| where isnotempty(MailboxGuid)
| mv-expand Folder = Raw.Folders
| mv-expand Item = Folder.FolderItems
| extend MessageKey = strcat(MailboxGuid, "|", tostring(Item.Id))
| where isnotempty(tostring(Item.Id))
| summarize DistinctMailboxes = dcount(MailboxGuid), DistinctMessages = dcount(MessageKey), MailboxSamples = make_set(MailboxGuid, 20), arg_max(Timestamp, ReportId, AccountObjectId, AccountDisplayName, Application, ApplicationId, MailboxOwnerUPN) by AccountId, IPAddress, WindowStart = bin(Timestamp, 30m)
| where DistinctMailboxes >= 3 and DistinctMessages >= 100
| order by DistinctMessages desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W0W4bNxD8lcW9VALOhhQDfTDgAIrltELh2LUV5CEKDPq4khgfySvJs6wo7rd3yDtJZ8v5g77puMPl7OxyqE1mhObsNPvgrJCk6zKoIy1UeW-fSLP3YsEkigK_6H5N1qQvW5tAwkjytnYFZ3n2T81uPeWngFTnpa3lqKouHtkEPzM_abVkx6TMgn1Q1twFpbnXp_ckFrY3XPb3mFERAdN1xXR2RrPsElQmgbUfJQ4sZ1k6GOlLVYgIprN_I1AVzno7D3TxVCwFjqIrUyrDs6zDwBuLZFVY90ZNFRPZT_kOI1f337l4Kz65HknpQCbRRsmM-I1Y0RlVwnm---6t6WEh1T8WQXTqC9YHByFi_PiGPfS-DSLUvt_Ue1ujTpaxzl9suqrYpbqvncXPoBh7l8Jj8wdl2n0tq8umkX_USoJdsKVdseu9SNeB9Pv5dsfVyrD7fP0p7TpEb8P9N6XtpowA_XjET1VU8aMtJTskjbmaD_8SEXuNeBNrIan_3aqasfyL10CCHMage2YOJX7OsnzPPCY4Riffpvs2zNdaC6d-MI0VhtYUoT2CPU6VaUReVJrvgQ2_Lm7HeC_xrdBVmUBaPPCd51dFvBsAK9ziToun3hQXxgfsyOmGK-swlzm9GtTdAnhUpVh_wsXOuxflxUfEv-5mvOG7e5HTbtBz-oLJsitMqgsgfK9Ml9HJQHeUPZTr_RmdpEt0IBAiw8EA9uHqksfsC6eqSA4mMuaAqvzr20yFLUtOJkG96fDd8KR_mlzpwgQndt7kWEhPIlDJwod4CMn28K2rIRwdo4M6Ib3jPHdWp7yNw0EL2JdXEvaHeo-0MnVgWiVZcqo95gcjkzxqXpd0YFvEyQyxIywpLJniXd0aa4DdHUMFUeI-T1UooyFfvrDivQVvNodtfn6m3mZzoDyWdxX1t_n_l3nuGM-VKdYTc5kO8Nnp74M8UyawexTln-CCpeHxoJXsFlmdCmvoBQfdCnkuAi-si6vnO7UQ1Co4nnKxNArHINHXLCmYfcOcc2G1homxbF46hLOJBGc1XyfCh69rFCV-4XoB4EgFuBf0kVzyAhxyYnS-sOCIB9qRVovmgdjmOqbJnGB3ORVLLh66x_zmyauFOVKGnPIP1Ps7vuM0hPU4flS8SuB9v0Src54YAWIf0DssxVLateimsf_t5OKN0qoBRPFjqWE95rkyqhXg66Zdjc8-9Pjs2e2QE_lRcSkB22QjIWNsIgF6ZX7ZM_rnR-CGfyDB1fz87fk_JP4Tm9wIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a tenant without bulk mailbox collection. A hit is an account reading 100 or more messages across 3 or more mailboxes in 30 minutes.

---

## General Tuning Notes

1. **No IOC refresh needed.** The source publishes no indicators; if Microsoft adds infrastructure indicators later, add a sweep and extend it to the Sentinel Data Lake for more than 30 days.
2. **Thresholds are suggested.** All fan-out, bulk and breadth thresholds (5 devices, 100 events and 50 files, 3 mailboxes and 100 messages, 10 files after sign-in, 100 user and 100 service-principal paths) are engineering values, not source values. Tune them to your baseline.
3. **Power Platform telemetry.** The source's flow and connection abuse (created or edited Power Automate flows, created, deleted or modified connections, SQL-connector queries) is not covered because flow and connection lifecycle operations are not reliably present in `CloudAppEvents`; it needs Power Platform audit data. Add queries when that data is ingested.
4. **Deferred behaviors** (list for a later extension): Power Platform flow and connection lifecycle abuse (note 3); internal service-account mail delivering ransom notes (T1657; needs an `EmailEvents` baseline of service-account senders); My Apps and portal navigation (T1538; needs application-session telemetry beyond sign-in rows); WinRAR or other archive use; Impacket and BloodHound collection beyond the Query 5 name sweep; Power BI and SQL-connector data access.
5. **CD-readiness summary.** Queries 1, 3, 4, 6, 7 and 8 are `cd_ready: true`; Queries 2 and 5 are hunting leads only. Each query was executed in Advanced Hunting, and every query that returned no rows was proven with a synthetic positive and negative. False-positive rates against real activity were not measured. Before promoting, restore the detection-style time predicate (`ingestion_time() > ago(...)`) in place of `Timestamp > ago(30d)`; the Detection Wizard link does this adaptation.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-3014* (Defender TI catalog; public URL not supplied)
- MITRE ATT&CK — [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/), [T1526 Cloud Service Discovery](https://attack.mitre.org/techniques/T1526/), [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1213.002 SharePoint](https://attack.mitre.org/techniques/T1213/002/)
- Microsoft Learn — [Advanced hunting schema reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
