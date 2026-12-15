# Storm-0940 (ORB07) — Password Spraying, OAuth Persistence and Credential-Theft Threat Hunts

**Created:** 2026-12-14  
**Platform:** Microsoft Defender XDR  
**Tables:** EntraIdSignInEvents, CloudAppEvents, DeviceProcessEvents, DeviceFileEvents, DeviceEvents, DeviceLogonEvents, DeviceNetworkInfo, DeviceNetworkEvents, DeviceImageLoadEvents, AlertInfo, AlertEvidence  
**Keywords:** Storm-0940, ORB07, CovertNetwork-1658, xlogin, Quad7, password spraying, password guessing, low-attempt spray, valid accounts, OAuth application credential addition, additional cloud credentials, existing service principal, cloud application integration, Microsoft Graph mailbox access, MailItemsAccessed, application mailbox fan-out, Impacket, LSASS memory, ReadProcessMemoryApiCall, minidump, NTDS.dit, ntdsutil ifm, PsExec, PSEXESVC, WMI, WmiPrvSE, lateral tool transfer, InfestedShuttle, ArdentSeat, HackTool:Win64/InfestedShuttle, HackTool:Win64/ArdentSeat, AsrLsassCredentialTheftBlocked, ingress tool transfer  
**MITRE:** T1190, T1078, T1110.003, T1110.001, T1098.001, T1671, T1114.002, T1530, T1105, T1003.001, T1003.003, T1021, T1569.002, T1059.003, T1047, T1570, T1090.002, T1071.001, T1567  
**Domains:** identity, endpoint, cloud  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-0940* (Defender TI Actor Profile, alias ORB07; profile created 2026-10-20, catalog updated 2026-12-05). The public article URL was not supplied with the source record; indicators were transcribed from the profile's Indicators section and not re-checked against a public page. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-0940** (also tracked as **ORB07**) is a China-based espionage actor, active since at least 2021, that mostly targets organizations in the United States and Hong Kong. It gains access through **low-volume password spraying** (very few attempts per account across many accounts), occasional **concentrated password guessing**, and exploitation of firewall/VPN edge applications. On premises it uses **Impacket** to dump LSASS memory and `NTDS.dit`, moves laterally with **PsExec and WMI**, and deploys the paired **InfestedShuttle** (Go reverse-shell backdoor) and **ArdentSeat** (connector) tools, usually on different hosts. In the cloud, a privileged account is used to **add a password credential to an existing OAuth application or service principal**, which then reads and exfiltrates mailbox data over Microsoft Graph. Historical spraying used the **CovertNetwork-1658** network (also known as xlogin / Quad7) between August 2023 and October 2024; commercial VPNs and compromised routers obscure source infrastructure. The profile supplies no CVE, command syntax, exploit request, Graph endpoint or specific hunting query, and does not describe a new campaign.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Exploit Public-Facing Application — firewall / VPN edge (T1190); Valid Accounts (T1078) — not hunted here: no appliance telemetry is ingested and no CVE is supplied |
| Credential access | Password Spraying (T1110.003) — covered by the companion ARTEX campaign Query 6; Password Guessing (T1110.001) — Query 1; LSASS Memory (T1003.001) — Queries 6, 7, 9; NTDS (T1003.003) — Query 8 |
| Persistence | Additional Cloud Credentials (T1098.001) and Cloud Application Integration (T1671) — Queries 2, 3 |
| Execution / lateral movement | PsExec service execution (T1569.002), Windows command shell (T1059.003), WMI (T1047), Remote Services (T1021), Lateral Tool Transfer (T1570) — Queries 9–12 |
| Collection / exfiltration | Remote Email Collection (T1114.002), Data from Cloud Storage (T1530), Exfiltration Over Web Service (T1567) — Queries 3, 4 |
| Command and control | Ingress Tool Transfer (T1105) — Query 5; External Proxy (T1090.002) and Web Protocols over Graph (T1071.001) — not hunted: behavior-only, no distinguishing telemetry |
| Named tooling | InfestedShuttle / ArdentSeat — Query 14 (AV signature); Impacket, PsExec, WMI, command shell — Queries 6–11 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **`TenantId` is empty in `EntraIdSignInEvents` and `CloudAppEvents` in many tenants** | Proposed detections that filter or join on `TenantId` can never match. These hunts do not use it. Baseline `countif(isnotempty(TenantId))` before reusing any proposed rule |
| **`CloudAppEvents.ObjectId` / `ObjectName` can be empty for Entra application-credential events** | The target object is in `RawEventData.ObjectId` (for example `Application_<guid>`); the target app's client ID is in `OAuthAppId`. Query 2 reads both |
| **`DeviceFileEvents.RequestSourceIP` and `FileOriginIP` can be unpopulated** | Queries 5 and 12 depend on them and are `cd_ready: false` when the baseline shows 0 populated rows. Query 5 keys on `FileOriginUrl` only |
| **Failures-then-success is dominated by automation** | Workload identities that retry from shared cloud egress produce thousands of matches. Query 1 requires a **rare source IP** (few distinct accounts) and uses the whole window as a baseline |
| **Application mailbox access is high volume** | Long-standing integrations touch thousands of mailboxes. Query 4 only flags an application **first seen in the last 7 days** |
| **`comsvcs.dll MiniDump` usually carries a PID, not the word `lsass`** | Query 9 / the LSASS-intent branch only matches command lines that contain `lsass` (for example a PowerShell wrapper); the API-read Query 6 is the more reliable surface |
| **ASR LSASS blocks from `svchost.exe`** | Frequent on some server builds; Query 7 reports them and is not promoted to a detection |
| **`DeviceNetworkInfo.IPAddresses` is a JSON string** | Parse with `parse_json()` before `mv-expand` (Query 9) |
| **Advanced Hunting limits** | 30-day window, 45 calls per minute per tenant; pre-filter 30M-row sign-in tables before joins |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Concentrated password failures from a rare source IP, followed by s...](#query-1-concentrated-password-failures-from-a-rare-source-ip-followed-by-success) | Investigation | `EntraIdSignInEvents` |
| 2 | [Password credential added to an existing application or service pri...](#query-2-password-credential-added-to-an-existing-application-or-service-principal) | Investigation | `CloudAppEvents` |
| 3 | [Credential added to an application, then mailbox reads by that appl...](#query-3-credential-added-to-an-application-then-mailbox-reads-by-that-application-within-an-hour) | Investigation | `CloudAppEvents` |
| 4 | [Newly seen application reading many mailboxes](#query-4-newly-seen-application-reading-many-mailboxes) | Investigation | `CloudAppEvents` |
| 5 | [Executable downloaded from a URL, then run with LSASS-dump intent](#query-5-executable-downloaded-from-a-url-then-run-with-lsass-dump-intent) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 6 | [LSASS memory read followed by a dump-style file from the same process](#query-6-lsass-memory-read-followed-by-a-dump-style-file-from-the-same-process) | Investigation | `DeviceEvents` + `DeviceFileEvents` |
| 7 | [Attack surface reduction LSASS credential-theft judgments](#query-7-attack-surface-reduction-lsass-credential-theft-judgments) | Investigation | `DeviceEvents` |
| 8 | [Native directory-database extraction (`ntdsutil ifm create full`)](#query-8-native-directory-database-extraction-ntdsutil-ifm-create-full) | Investigation | `DeviceProcessEvents` |
| 9 | [Remote logon from a device that just ran an LSASS dump command](#query-9-remote-logon-from-a-device-that-just-ran-an-lsass-dump-command) | Investigation | `DeviceLogonEvents` + multi |
| 10 | [Commands launched by a PsExec service](#query-10-commands-launched-by-a-psexec-service) | Investigation | `DeviceProcessEvents` |
| 11 | [Command shell launched by the WMI provider host](#query-11-command-shell-launched-by-the-wmi-provider-host) | Investigation | `DeviceProcessEvents` |
| 12 | [Executable copied from an internal host, then run by PsExec or WMI](#query-12-executable-copied-from-an-internal-host-then-run-by-psexec-or-wmi) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 13 | [Published indicator sweep — Storm-0940 SHA-256](#query-13-published-indicator-sweep--storm-0940-sha-256) | Investigation | `DeviceEvents` + multi |
| 14 | [Storm-0940 tooling signatures and actor alerts](#query-14-storm-0940-tooling-signatures-and-actor-alerts) | Detection | `AlertInfo` + `DeviceEvents` |


## IOC Reference

The profile lists **one** concrete indicator. It is public; the same value already appears as an active record in Defender Threat Intelligence. Operators rotate indicators — refresh from current Microsoft TI / VirusTotal before relying on it.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `472A513EB60CBA4A2320EBBC10D84679EBAA1A8F90E5A3764902A456B3936A17` | Structured Storm-0940 profile indicator, source `riskiq`; first seen 2024-08-13, last seen 2026-06-10. No malware family, C2 or delivery role is supplied |
| AV signature (label, not an IOC) | `HackTool:Win64/InfestedShuttle`, `HackTool:Win64/ArdentSeat` | Defender Antivirus detection names given in the profile; no hash, filename or address is supplied for either tool |
| Alert (label, not an IOC) | `Storm-0940 actor activity detected` | Defender alert named in the profile's recommended actions |
| Infrastructure (narrative only) | CovertNetwork-1658 / xlogin / Quad7 (TCP 7777) | Historical spraying network, August 2023 – October 2024; no addresses supplied |

---

## Query 1: Concentrated password failures from a rare source IP, followed by success

**Purpose:** Hunts Storm-0940's occasional **password guessing** (T1110.001): five or more wrong-password failures (`ErrorCode 50126`) for one account from one IP inside 15 minutes, then a **successful** sign-in from that same IP within 30 minutes, where the IP is seen for **three or fewer accounts** in the window. The rare-IP condition removes shared cloud egress and automation hubs. The spray variant (many accounts, few attempts each) is covered by the companion ARTEX campaign Query 6. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1110.001, T1078

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-stage hunt (7-day burst window, 23-day baseline, prevalence join with toscalar) is not a good fit for an hourly detection and relies on the full 30-day window as baseline. Tested live (0 rows after tuning; 10 rows before the rare-IP filter, all automation egress) and proved with a synthetic positive/negative datatable. Promote only after adding a persisted allow-list of automation egress."
-->

```kql
let MinimumFailures = 5;
let FailureBurstWindow = 15m;
let FailureToSuccessWindow = 30m;
let MaxSourceAccounts = 3;
let bursts = EntraIdSignInEvents
| where Timestamp > ago(7d)
| where ErrorCode == 50126
| where isnotempty(AccountObjectId) and isnotempty(IPAddress)
| summarize Failures = count(), FirstFailure = min(Timestamp), LastFailure = max(Timestamp) by AccountObjectId, IPAddress, bin(Timestamp, FailureBurstWindow)
| where Failures >= MinimumFailures
| project AccountObjectId, IPAddress, Failures, FirstFailure, LastFailure;
let BurstAccounts = toscalar(bursts | summarize make_set(AccountObjectId));
let BurstIPs = toscalar(bursts | summarize make_set(IPAddress));
let RareIPs = EntraIdSignInEvents
| where Timestamp > ago(30d)
| where IPAddress in (BurstIPs)
| summarize SourceAccounts = dcount(AccountObjectId) by IPAddress
| where SourceAccounts <= MaxSourceAccounts;
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where ErrorCode == 0 and AccountObjectId in (BurstAccounts) and IPAddress in (BurstIPs)
| join kind=inner bursts on AccountObjectId, IPAddress
| where Timestamp > LastFailure and Timestamp <= LastFailure + FailureToSuccessWindow
| join kind=inner RareIPs on IPAddress
| summarize Timestamp = min(Timestamp), ReportId = take_any(ReportId), AccountUpn = take_any(AccountUpn), Successes = count() by AccountObjectId, IPAddress, FirstFailure, LastFailure, Failures, SourceAccounts
| project Timestamp, ReportId, AccountObjectId, AccountUpn, IPAddress, FirstFailure, LastFailure, Failures, Successes, SourceAccounts
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A row is a probable successful password guess: review the account's other sign-ins from the IP, the application used, MFA result, and any sign-in or user-risk detection; then pivot to Query 2 for the same account.

---

## Query 2: Password credential added to an existing application or service principal

**Purpose:** Detects Storm-0940's cloud persistence (T1098.001, T1671): a **successful** application or service-principal update that **adds** a password-type key (`KeyType=Password`) to the `KeyDescription` property. Reads the target from `RawEventData` (the `ObjectId` and `ObjectName` columns are empty for these events) and the target app's client ID from `OAuthAppId`. Expected normal results are administrators rotating secrets; unexpected actors, new secrets on dormant applications, or credentials added just before application activity are the signal.  
**Severity:** Medium  
**MITRE:** T1098.001, T1671

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Password credential added to application {{OAuthAppId}} by {{AccountDisplayName}}"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Confirm the change with the application owner. Review the actor's sign-ins (Query 1), the application's permissions and the application sign-ins and Graph/mailbox activity after the credential time (Queries 3 and 4). Remove unauthorized credentials and rotate affected ones through the Entra portal."
adaptation_notes: "Executed live: a handful of rows in 30 days, all secrets added by named administrators on test applications (benign pattern, not documented as approved). The detection form needs an approved-rotation-actor allow-list. Hunting form uses Timestamp > ago(30d); the wizard link adds the ingestion_time() predicate."
-->

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("Update application – Certificates and secrets management ", "Update application.", "Update service principal.")
| where isnotempty(OAuthAppId)
| extend Raw = parse_json(RawEventData)
| where tostring(Raw.ResultStatus) =~ "Success"
| mv-expand Property = Raw.ModifiedProperties
| where tostring(Property.Name) =~ "KeyDescription"
| extend OldKeys = parse_json(tostring(Property.OldValue)), NewKeys = parse_json(tostring(Property.NewValue))
| where gettype(OldKeys) == "array" and gettype(NewKeys) == "array"
| extend AddedKeys = set_difference(NewKeys, OldKeys)
| mv-expand AddedKey = AddedKeys
| where tostring(AddedKey) matches regex @"(?i)\bKeyType\s*=\s*Password\b"
| summarize arg_max(Timestamp, OAuthAppId, AccountObjectId, AccountDisplayName, ActionType, IPAddress) by ReportId, TargetObject = tostring(Raw.ObjectId)
| project Timestamp, ReportId, OAuthAppId, TargetObject, AccountObjectId, AccountDisplayName, IPAddress, ActionType
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bNhT9Kxd6mTQ4nr0W3Rog24yk24yhTZa4e6mKgJGubXYiqZGUP-a5v32H-rDlJsP6tKe9GDDv17nnHl5qF2mhODqPboRza2NzyiznrL0UBYk855y8IaGJN9J5qRckyrKQmfDSaDKWHNuVzJhKK3UmS1FEg-iPiu12xhuPvJeFqfJJWb5aIalL9V-0XrJlQip2Icm9l4rjhL4jsTDxeJkcfSZZcJhty-D-keI0elvmwvMJhrT6ejR-RpdsvZyHQ3bAmwMYOvGOlNBiwQrVKY0G9FSO4YnhUUcw90BJp41nVfptfD2p_BK9TfPajoYZhW_Fmi6oFNbx_QdndIyDuvsr4UUvkTfOo8Qi2Ie37KrC33nhK5fQxUfAuauyjJ1LoxCiVme8KUNfN9aU6HWLGiHwtcnRNuftsWT3RIUuZvgGw27T_8LbK3aZlWWgoKnSdnBd5LC60y4eJ4Pbb6KoOEkG9IbXnxMCtzbkiHLB3mPEcVsV8C4AT1grtmlUj7LzaIucevRwT4JeWxiO_T2YmaOCzg6hg6635JTULhKBhyRP8NjZEqjKZ0sozfKCN_RDGsXfyyRNH2AMek1T9-VF-OmuFUwNVFcpJaz8EwK0i3slNvEM-ndeqBLgDoIaQPyZqbS_fvjAme8dXElXFmIbJjno3ZABTW8Az0IxCT1s6ZZLY-u4GQpxmwf9nciuy17TUVpT-_QAHbP0ofUzfibQA7g-ZqwKWxXckyEWxhV75HF0541VZ6OXz0dfOMrCFiFoyGELhYFSPBuPXn47HI3GwDN-8c04OScBdus7M6-Kf9hTZ4dbTVVz3f1S-LDpsDWg3WZaZ0Fu9Dv0ELcDvegGmYR96JdMp_cnkNdIHJwJJAsuvuaJ5tYo6i8BioO1I6yWePMncEWZKSqlAQfKq_cMzYEfEQ7_6y2a1CG9Cui1JkmGLTe9aioeJzYE0aIAupn0xb8v-x5xu90xy34fdLXbPR7vft8V-H-U_8Eo55bxwupsO9Wvpa7w4EXnL0aDSGoPZkTxs6ksjsbDUTuVO9Sy0m8xEsW5rFQ3rkuwtjA2GG6OA4FVSW95xtlSS5RCsnfRYUgw11OK3uP6cmYU3lZIp7nWLjz5Rs-lVXVX2VLgoae19Mv6_8ko15ptIHkled1YMygF7Tu50GcSxMW_hk8JGuOF-SQaXhiSks6FqgcW-_kPWYLxJyvK5VdKyOLBbEIhuQIjJObgrEF6vArhi6QpjeeUntXxz5OAVJkVU6UFxmHCEu_foKaONb7-usDLk3nYjeagIGuqRcPAK-0t5Im1ii8LcBmCPfQ3l1q2DL7btaf1kjyP3kLxB89p_qPkIofbLpqIPNimOZw-WcPRHoJwE4d3MDr3tuL9-_3f4zgb6O0JAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** A few rows from legitimate secret creation in most tenants. Treat a row as suspicious when the actor is not an application owner or administrator, the application is rarely used, or Query 3 also returns the application.

---

## Query 3: Credential added to an application, then mailbox reads by that application within an hour

**Purpose:** Hunts the Storm-0940 cloud chain (T1098.001 → T1114.002 / T1530): the same application client ID has a **password credential added** and then **successful `MailItemsAccessed` events with `AccountType = Application`** within one hour. Joins on the target app's client ID (`OAuthAppId`), which both event types carry. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1098.001, T1671, T1114.002, T1530

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Two-event chain with a 30-day credential set (toscalar join), not suitable for an NRT or hourly rule without the 1-day / 1-hour windows from the Perception candidate. Tested live (0 rows) and proved with a synthetic positive/negative datatable. Proposed detections that required TenantId or an OAuthAppInfo mapping could never match here; this version uses OAuthAppId directly."
-->

```kql
let CredentialToReadWindow = 1h;
let credentials = CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("Update application – Certificates and secrets management ", "Update service principal.", "Update application.")
| where isnotempty(OAuthAppId)
| extend Raw = parse_json(RawEventData)
| where tostring(Raw.ResultStatus) =~ "Success"
| mv-expand Property = Raw.ModifiedProperties
| where tostring(Property.Name) =~ "KeyDescription"
| extend OldKeys = parse_json(tostring(Property.OldValue)), NewKeys = parse_json(tostring(Property.NewValue))
| where gettype(OldKeys) == "array" and gettype(NewKeys) == "array"
| extend AddedKeys = set_difference(NewKeys, OldKeys)
| mv-expand AddedKey = AddedKeys
| where tostring(AddedKey) matches regex @"(?i)\bKeyType\s*=\s*Password\b"
| summarize CredentialTime = max(Timestamp), Modifier = take_any(AccountObjectId), CredentialReportId = take_any(ReportId) by OAuthAppId = tolower(OAuthAppId);
let CredentialApps = toscalar(credentials | summarize make_set(OAuthAppId));
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "MailItemsAccessed" and AccountType == "Application"
| where isnotempty(OAuthAppId)
| extend OAuthAppId = tolower(OAuthAppId)
| where OAuthAppId in (CredentialApps)
| extend Raw = parse_json(RawEventData)
| where tostring(Raw.ResultStatus) =~ "Succeeded"
| extend MailboxGuid = tostring(Raw.MailboxGuid)
| where isnotempty(MailboxGuid)
| join kind=inner credentials on OAuthAppId
| where Timestamp > CredentialTime and Timestamp <= CredentialTime + CredentialToReadWindow
| summarize Timestamp = max(Timestamp), ReportId = take_any(ReportId), Reads = count(), Mailboxes = dcount(MailboxGuid), SourceIPs = make_set(IPAddress, 5) by OAuthAppId, CredentialTime, CredentialReportId, Modifier
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A row is an application that began reading mail right after a new secret appeared: confirm the secret with the owner, list the mailboxes read, and revoke the credential if unauthorized.

---

## Query 4: Newly seen application reading many mailboxes

**Purpose:** Hunts mass collection through a compromised or newly consented application (T1114.002, T1567): an application client ID whose **first** successful `MailItemsAccessed` (application context) in the window is within the last 7 days, and that has read **more than 5 mailboxes**. Established integrations are excluded by the first-seen condition; a fixed per-IP fan-out threshold matched over a thousand application/IP pairs from a few long-standing applications in the test tenant and was not usable. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1114.002, T1530

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline-comparison hunt (first-seen vs 30-day history); not row-level and the baseline is the 30-day Advanced Hunting limit, so an application first seen 31 days ago looks new only if the window is shorter. Tested live (0 rows after tuning) and proved with a synthetic positive/negative datatable. Extend the baseline with Sentinel data (CloudAppEvents history) before relying on it."
-->

```kql
let BaselineDays = 30d;
let RecentWindow = 7d;
let MailboxFanoutFloor = 5;
CloudAppEvents
| where Timestamp > ago(BaselineDays)
| where ActionType == "MailItemsAccessed" and AccountType == "Application"
| where isnotempty(OAuthAppId) and isnotempty(IPAddress)
| extend Raw = parse_json(RawEventData)
| where tostring(Raw.ResultStatus) =~ "Succeeded"
| extend MailboxGuid = tostring(Raw.MailboxGuid), OAuthAppId = tolower(OAuthAppId)
| where isnotempty(MailboxGuid)
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Reads = count(), Mailboxes = dcount(MailboxGuid), SourceIPs = dcount(IPAddress) by OAuthAppId
| where FirstSeen > ago(RecentWindow) and Mailboxes > MailboxFanoutFloor
| order by Mailboxes desc
```

**Expected results:** 0 rows in a clean environment. A row is a new application reading broadly: identify it in the Entra portal (owner, permissions, consent date), then pivot to Queries 2 and 3.

---

## Query 5: Executable downloaded from a URL, then run with LSASS-dump intent

**Purpose:** Hunts Storm-0940 **ingress tool transfer** followed by credential theft (T1105 → T1003.001): an `.exe` created with a **file-origin URL**, then, within 10 minutes on the same device and with the same hash, a process whose command line targets `lsass` with ProcDump (`-ma`) or `comsvcs.dll` `MiniDump`. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1105, T1003.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed live (0 rows) and proved with a synthetic datatable, but the sensor path is unproven here: in the baseline, no .exe FileCreated event carried both FileOriginUrl and FileOriginIP, so the Perception candidate (which required both) could never match; this version requires FileOriginUrl only, which is populated on only a tiny fraction of file rows. Treat as a coverage-limited hunt."
-->

```kql
let DownloadToExecutionWindow = 10m;
let downloads = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".exe"
| where isnotempty(FileOriginUrl)
| mv-expand HashKey = pack_array(iff(isnotempty(SHA1), strcat("sha1:", tolower(SHA1)), ""), iff(isnotempty(SHA256), strcat("sha256:", tolower(SHA256)), "")) to typeof(string)
| where isnotempty(HashKey)
| project DeviceId, HashKey, DownloadTime = Timestamp, FileOriginUrl, FileOriginIP;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where ProcessCommandLine has "lsass"
| where (FileName in~ ("procdump.exe", "procdump64.exe") and ProcessCommandLine has "ma") or ProcessCommandLine has_all ("comsvcs", "MiniDump")
| where isnotempty(DeviceId)
| mv-expand HashKey = pack_array(iff(isnotempty(SHA1), strcat("sha1:", tolower(SHA1)), ""), iff(isnotempty(SHA256), strcat("sha256:", tolower(SHA256)), "")) to typeof(string)
| where isnotempty(HashKey)
| join kind=inner downloads on DeviceId, HashKey
| where Timestamp >= DownloadTime and Timestamp <= DownloadTime + DownloadToExecutionWindow
| summarize arg_max(Timestamp, ReportId, DeviceName, AccountUpn, FileName, ProcessCommandLine, DownloadTime, FileOriginUrl, FileOriginIP) by DeviceId, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, AccountUpn, FileName, ProcessCommandLine, DownloadTime, FileOriginUrl, FileOriginIP
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A row is a downloaded binary that immediately targets LSASS: isolate and triage the device, review the origin URL, and treat credentials used on it as exposed.

---

## Query 6: LSASS memory read followed by a dump-style file from the same process

**Purpose:** Hunts credential dumping (T1003.001) without relying on a tool name: a process that **reads LSASS memory** (`ReadProcessMemoryApiCall` targeting `lsass.exe`) and then **creates a `.dmp` / `.mdmp` file** within five minutes, matched on the same device and the same process instance (`InitiatingProcessUniqueId`). A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1003.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "LSASS memory read followed by dump file {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Isolate the device if the dump file is unexpected. Identify the initiating process and account, collect the dump file, and treat credentials used on the device as exposed."
adaptation_notes: "Executed live (0 rows in 30 days; tens of thousands of LSASS-read events and hundreds of dump-file creations in the baseline, none matched on the same process within five minutes) and proved with a synthetic datatable. False-positive rate against real activity was not measured; crash-dump generators and security products may need exclusions. The wizard link adds the ingestion_time() predicate."
-->

```kql
let AccessToFileWindow = 5m;
let reads = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ReadProcessMemoryApiCall" and FileName =~ "lsass.exe"
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| project DeviceId, InitiatingProcessUniqueId, AccessTime = Timestamp;
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".dmp" or FileName endswith ".mdmp"
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| join kind=inner reads on DeviceId, InitiatingProcessUniqueId
| where Timestamp >= AccessTime and Timestamp <= AccessTime + AccessToFileWindow
| summarize arg_max(Timestamp, ReportId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountUpn, AccessTime) by DeviceId, InitiatingProcessUniqueId
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountUpn, AccessTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTU_bQBD9KyOfEtVNg6r2QBukCIqIVCpEgnogCG3tSbx0P9zddYJJ09_eGTt2ggqUA-qpl3x43s6-eTPzklVkhMZoP_o8Ho7HoFFbV4JDkcLMKmWXmMK3EgSkhc5f-1AqhJnkF2c1hAzB03nInU3Q-yiOfhToygneBsqpMMAw4cDEHtOhr9KkdgkDeKc_TA1H-SJPD45wIRP8tEAT_NT8hGWGDkGaOfogrbkOUmOnCwcg5razl3W3mGHCgEmZIwwGMI3OKeNZzea0KmaYy0Oh1DQCYVJgGl-Y8eAXgZUX3vfwFqfRzq3e2IA6D2WnpjVKu9XZncDIyCBFIIKbuy6MpMoJyXlIjRtMAjTHY3gUHzcCSeYE_OaD0DnpU59mwi-hC-c5JLkDprvFtnqgSf1ShoygvVTnJJd1D0d1FX5JvW6sNPCdhmMgjUG3mQprniPglkerHRwMdlVlKtvYx3uxVw_MJ2f0hdbCyTs67ebXWtx22gwxnGNuXWBWNT9WKG61ok9WpejORMge4L2F_REiKrYw4SI3u1PR5f17phDN4D1B9l_RJitwhcIj9ImTOc8iGcIJ4TwkDlMaaClU5SqUCTqTvX7_ba_f3-sCz5kt2BtUyTGaAwHBWgVsVfv0ZeM2ZD-isZB79tV5zAQgUDuRuUO7-vWskpMZJkb74ekGXgF4A9Ws137HrGhKZ3KBoKUpCBeDFiHJyCGJYmuFaSVuk_SePdLiUlcMRZ9YiB4MIVEoDFXmCxVojeAOnQVnl75HsgqFLkxkUH-3bZa3pr9aNR1cr5nuarUdgvW6yfq_Wy_erZlDQpqkHJnTmki0_74fR9IEdAuhTmzh6NFer7_pwRgX6GQoqQGZnGdNaw6p1jlpQ48P247U60YQLYPDCSZZxYvyXUZtj6IrWkVMrNbk4pjWPwwEiUbeKspaFb7RQc7qb-3cUDmFwducXAXTHoyqi2dlhZKtKq1krKOo_SCGhCaR3ehexrjWmnu3M1p0i992pmmKB7rZUoCFZGAoj3BWXVtVcLnaPOWfOSroVCTUdWzBo_RYokoJuYoa9yNY-3FNbfBD75H-rARX4Ppq_Rvtnt-tEAkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A row is a probable credential dump: preserve the file, identify the process and account, and scope other devices for the same process hash.

---

## Query 7: Attack surface reduction LSASS credential-theft judgments

**Purpose:** Lists Defender ASR `AsrLsassCredentialTheftAudited` / `AsrLsassCredentialTheftBlocked` events (T1003.001) outside a short list of benign initiating processes. It is a corroborating hunt for Queries 6 and 9: an ASR block means credential theft was attempted, not that it succeeded.  
**Severity:** Medium  
**MITRE:** T1003.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed live: a few rows in 30 days, all AsrLsassCredentialTheftBlocked from svchost.exe on several devices (repeated per device), the remaining 13 events (WaAppAgent.exe, WindowsAzureGuestAgent.exe) excluded by the default list. Noisy after tuning; svchost.exe is a frequent initiating process for this rule. Not promoted to a detection. Excluding svchost.exe would hide genuine injection into it; decide per environment."
-->

```kql
let ApprovedAsrProcesses = dynamic(["WaAppAgent.exe", "WindowsAzureGuestAgent.exe"]);
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("AsrLsassCredentialTheftAudited", "AsrLsassCredentialTheftBlocked")
| where isnotempty(DeviceId)
| where InitiatingProcessFileName !in~ (ApprovedAsrProcesses)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, InitiatingProcessFileName, InitiatingProcessAccountUpn
| order by Timestamp desc
```

**Expected results:** A small number of recurring `svchost.exe` blocks on a few devices in many tenants. Investigate a device where the initiating process changes, the block is paired with Query 6, or the device is a domain controller.

---

## Query 8: Native directory-database extraction (`ntdsutil ifm create full`)

**Purpose:** Detects `NTDS.dit` extraction through installation-media creation (T1003.003), the procedural variant of Storm-0940's Impacket-based directory-database dump: `ntdsutil.exe` with `ifm`, `create` and `full` in its command line. Impacket's remote methods leave no `ntdsutil.exe` process, so a clean result does not prove absence. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1003.003

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "CredentialAccess"
title: "ntdsutil installation-media creation by {{AccountUpn}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm whether a domain-controller backup or build job is expected. If not, isolate the domain controller, preserve the media folder, and treat all directory credentials as exposed (krbtgt rotation per Microsoft guidance)."
adaptation_notes: "Executed live (0 rows; 0 ntdsutil.exe launches in 30 days) and proved with a synthetic datatable (1 of 3 rows). False-positive rate was not measured; approved extraction accounts need an allow-list in the detection form. The wizard link adds the ingestion_time() predicate."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName =~ "ntdsutil.exe"
| where ProcessCommandLine has_all ("ifm", "create", "full")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountUpn, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTWvbQBD9K4MudUA2Lu2lgRxC3FBDE0rjnuJQ1tqRNcl-qLsjJ6rr_vbOSpadQOixpx4My-6br_eeR9vMKYvZaXatmDYImgIW7EM71orVSkUEfOKgCibvYORYx4bJAJUWioCKEcrGmJMsz340GNqFoCXbDDdU4JfgC4zx4wYdx6X7BY8VBoTzLtmirRHOzmCZ7WEXXTq9zI7ISzJ4Lf3B2W_BDcUn-ITPUUO8t1Y5_ZkcQqXid2UMjJaZdLrMcgnv2-3PqedldnLMQdF5RltzO-p7n-vutQ7-XgiBBVmMrGydw1esfeC5zmFADqfUai7jFb5x_K12-WGA_JUmc5g7YhLe3Xr_OsCFzdAYnGEsAtWJrY5Tlk4iXC9mNxNN_FwYroJv1hWQkyaNUelybFGT6lXqxFu8nU7fTeR3kksAptkK1E1QBjYqkHIMvoQbUd-Opx_eT99EmNtaFQ_I4-QE_Zo7dGPrU3guDTwSV8kg-eAQGbhzibQHJBMUPQlghIXJoYaUC2hFBbDIldcRDCqxpPMv09c9VzlEDzKegJwExsYwaI9R8JwwEqlWEV0hJc5fwijCTwwegn-ME-FaGQy8IDbpj3C0-F-4XLWw3R6F3u1ALrfbow12uyHvfxH_jYhlQNlArmjn7opcwxiz02mekWMMG2U--Sb0N50qN7jBQNyKJBWtq0GsC5l0LdTItawjLXuLlBGdpVWBWOKACywqR1JKst1mBzmyO_nPYiIFnUbd77iY8nhXUrBpz4heQabV3ipy48I7Dt5IWVgJd00NXk4NGQ33fpXmw6dalEIt9JaJkVwuvUliJOX7NHBMkwtjGGXa_r13TumNTk9JKk5KQtqLBw8kdfdjRlBdSZ9MMnoIK16zsMu98Wpp84qK4KMvGdYNaSWqnCTmUzi3Mywp7bNu6tvt_jZteSHhShWV-OQAnutLQqMFuc2GLXr4bMhxJ8LF8xhRPiYcGtzd7f4AADK0h6oGAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A row on a domain controller outside a planned build or backup is a probable `NTDS.dit` extraction.

---

## Query 9: Remote logon from a device that just ran an LSASS dump command

**Purpose:** Hunts credential reuse after dumping (T1003.001 → T1078, T1021): a device runs ProcDump (`-ma`) or `comsvcs.dll` `MiniDump` against `lsass`, and within 30 minutes another device records a **Network** or **RemoteInteractive** logon whose remote IP is an address that the first device reported in the last 30 days. The association is by source address, not by credential continuity. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1003.001, T1078, T1021

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Three-source join (process, network info, logon) with a toscalar device list; not suitable for an NRT detection. Executed live (0 rows; 0 LSASS-dump command lines in 30 days) and proved with a synthetic datatable. Shared or NAT addresses make the source-device association ambiguous; the Perception candidate's shared-address exclusion list was dropped in this hunting form."
-->

```kql
let DumpToLogonWindow = 30m;
let dumps = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and ProcessCommandLine has "lsass"
| where (FileName in~ ("procdump.exe", "procdump64.exe") and ProcessCommandLine has "ma") or ProcessCommandLine has_all ("comsvcs", "MiniDump")
| where isnotempty(DeviceId)
| project SourceDeviceId = DeviceId, DumpTime = Timestamp, DumpCommand = ProcessCommandLine, DumpActor = AccountUpn;
let SourceDevices = toscalar(dumps | summarize make_set(SourceDeviceId));
let adapters = DeviceNetworkInfo
| where Timestamp > ago(30d)
| where DeviceId in (SourceDevices)
| mv-expand Address = parse_json(IPAddresses)
| extend RemoteIP = tostring(Address.IPAddress)
| where isnotempty(RemoteIP)
| distinct SourceDeviceId = DeviceId, RemoteIP;
DeviceLogonEvents
| where Timestamp > ago(30d)
| where ActionType == "LogonSuccess" and LogonType in~ ("Network", "RemoteInteractive")
| where isnotempty(DeviceId) and isnotempty(RemoteIP)
| join kind=inner adapters on RemoteIP
| where SourceDeviceId != DeviceId
| join kind=inner dumps on SourceDeviceId
| where Timestamp > DumpTime and Timestamp <= DumpTime + DumpToLogonWindow
| summarize arg_max(Timestamp, DeviceName, AccountName, AccountDomain, LogonType, RemoteIP, SourceDeviceId, DumpTime, DumpCommand, DumpActor) by DeviceId, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, LogonType, RemoteIP, SourceDeviceId, DumpTime, DumpCommand, DumpActor
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A row is the strongest lateral-movement signal in this file: isolate the source device, review the account used on the target, and hunt the target for Queries 10–12.

---

## Query 10: Commands launched by a PsExec service

**Purpose:** Detects PsExec-style remote execution (T1569.002, T1059.003): a process created by `PSEXESVC.exe` that is `cmd.exe` or carries arguments. Storm-0940 uses PsExec to run commands on additional systems with valid local credentials. Approved administration also uses PsExec, so a clean result is zero rows only where it is not used.  
**Severity:** Medium  
**MITRE:** T1569.002, T1059.003, T1021

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "LateralMovement"
title: "Process launched by PsExec service on {{DeviceName}} ({{FileName}})"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the PsExec operator and ticket. If unexpected, review the source device and account for credential dumping (Queries 6, 8, 9) and isolate the target."
adaptation_notes: "Executed live (0 rows; 0 PSEXESVC.exe children in 30 days) and proved with a synthetic datatable (2 of 4 rows). Environments that use PsExec for administration will need an approved-operator allow-list in the detection form. The wizard link adds the ingestion_time() predicate."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName =~ "PSEXESVC.exe"
| where isnotempty(DeviceId)
| extend PayloadArguments = extract(@"^(?:""[^""]+""|\S+)\s+(.+)", 1, ProcessCommandLine)
| where FileName =~ "cmd.exe" or isnotempty(trim(@"\s+", PayloadArguments))
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, AccountUpn, ProcessCommandLine, InitiatingProcessFileName, PayloadArguments
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V224aMRD9ldE-gbJBkDZVg4RaRIiKlFRpoVWlbCK59hDc-rK1vcCW0G_veJclpJfHvvVlMR7PzJlzxuNNYpjGpJ-MrNbMCA-KFYYvUMDnEhhc-_EaOXh0S8kxSZNvBbpyhutAPucYN6-d5ej9eIkm-Mw8wGqBDmHIg7RmVuYIgwFkye7YyCELKLLk8eTEyCBZkOZ-d-ZCKnxLsGDwIzpOx5_G04-jDq7x0E16YwPqPJStGshEtKOVsKERcM1KZZkYuvtCR2QwiBbHeGi9zpK71qs-BUtu7uL39ih-H7JsetTOMn_U6tBvkkIvhQZ2Tc-lNNh-hPAUKNeixgjWHaILTuqYM0aOUX9F1q4i5s5-QR5gJjX6wHSewnvMrQsTkUJTYLOKSdN9-pTI5rYw4UNu_oQ4_TvFv6MhjV2h8Bw9dzKPGlZKB8Lmd-1w7EOpEBxqKpFYRV7Ec9Ca9U5fnHW63ZMUZr3uaVw-a_epjfI6K_Ba_dhbh7JCWLBAlMGOwkggZ85J9MAaYB2YBuv0cffseRcKjw0aCBZcYYA3HUxImBAyQmIKfOlJBw8rGRawZEoKUJaTgbAIiiuZotDDnCAuCRkTWhrpqVGqkshoD5OlQP8ZcIXMEAG-UBXu7-gIhF3F5KpsGrQyURvEAKJDxDKFLsxkUPHG7ZR4cuGeXrdYyWbzqPh2C63NppFuu203If-L9Q_EmjukYWd4OTFX0hQBfdLvpok0gdRh6o0tXL1TSTDFJToZSuJfo5CFbrQZEYf31kXDJS0dU1eEPZJEJ7QMDmfIF0ZSLgp3k-xlIfNel3p90ktu6XZiJI9GHIp6xvpqfJu5dJq0wYZpm1MyEgGIZwiSf8XQgckcCoPrnBoEaZo46i1cVV6e6qGWE1W3VT6sHiowjwLv-QdR6JwGCbTe0VMQRX-RwssUztqVk_RWUZlVyEDtQEkJfHQN5TnOpZE7yDeb3W58IqiCK8YXNKv2hyfiQqISdHKTNONv_-bQcktS-KH3SC9RcAVub7c_ARoUyyXNBgAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where PsExec is not used. Otherwise a baseline of known operators; unexpected accounts or non-business hours are the signal.

---

## Query 11: Command shell launched by the WMI provider host

**Purpose:** Detects WMI-based command execution (T1047, T1059.003): `cmd.exe` created by `WmiPrvSE.exe` with a `/c` payload. Remote WMI execution (including Impacket's `wmiexec`) runs commands this way. Origin is not proven by the process event alone; correlate with a network logon. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1047, T1059.003, T1021

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "LateralMovement"
title: "Command shell launched by WMI provider host on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review the executed command and the account. Correlate with a network logon to the device at the same time (DeviceLogonEvents) and treat the source device and credentials as suspect if the activity is unexpected."
adaptation_notes: "Executed live (0 rows; 0 WmiPrvSE-launched cmd.exe in 30 days) and proved with a synthetic datatable (1 of 3 rows). Management tooling that uses WMI will need an allow-list. The wizard link adds the ingestion_time() predicate."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName =~ "WmiPrvSE.exe" and FileName =~ "cmd.exe"
| where isnotempty(DeviceId)
| extend ExecutedCommand = extract(@"(?i)(?:^|\s)/c(?:\s+|"")(.+)", 1, ProcessCommandLine)
| where isnotempty(trim(@"[\s""]+", ExecutedCommand))
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, AccountUpn, ProcessCommandLine, InitiatingProcessFileName, ExecutedCommand
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V30_bMBD-V05-WSOyUPZD0zpVDBWmVaIbgk48ECYZ5yAejp3ZTtusdH_7zknTssF42PMeql5yP_zd950vS6Z5gWzARqYouM7A5agUKF5pkWMGVzX4HOF8MobSmpnM0EJunGcx-16hrae48JR9iDMp8MQagc4dzVB7l-o7mOdoEQ6El0ZP6xJhOISUrcNGFrnHLGXbyLGWXnIv9c065oNU-IkAwvAnJZ4X8sTOzo4SXGDKIMD9PUAUWevblpROG49F6eteC3KcRcFLuJHyjxYoKkLRtT8MDsuF771PWW9fRr39wde7NHXRriCTjJ07Ks-iXrITpSyGvRi6ftoSx1Jj9Oj53soilL2gKqHG5U4o8AeCqMklrr-h8DCVBTrPizKGUyyN9eMshq6Pzgr9xxsmYuJbmEr7L6V-DFv8d5YfgCGVbaXwEJ2wsgwqNlp7gubCTDy_4o6GRKzJwyaboqA33eu_ehMD_b1-m_T7L6MBrMUB0eoeRuu-oDCXPgcOuwJKXivDs4R6Loi8Zvru1ZZaqCoj-DAuSi5u0T9zMC9kCInAVtp1iBwNryQfrxP4bOWN1KQHkCDNMKPuxrtseQAMkwtcGY3vqIa1qAhqh0yjnxt7C8rcGJ3AAQiFXINFVykfCv9Aa8CauUuIOK7Q-qn06unb9eBmAbW4XG6VXa26Yv9l-AcZri3SotKiHuuJ1DTbjg36MZPao51x9dFUtn3TUHxGR1vpa-K3wExWRcf9iADcGBscx2RariaEvCCcFFFIb3GKIteSzqJyF6whnlwb5lv7xR67pDuFgRhaP5i1u5FS2CkpjvOGB1zfwo2i4RccvL3ZCYyeJAW8acKzZoiA--bJhTXpaaHAehMeh9h2WUftEWEk2liiRWwLkI_GJaNIyZUD7sBVrgwLSl6vgXk5I94C_ZXGRfBhFvgPOb4-xGsZtk7T6sVy_TZ8EqjzCRc5LaZN8Dj7IFFlFLlk3a7bfGPIXJF87sA5pC-PtxWuLle_AFJyl2THBgAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where WMI-launched shells are not used. A row with a command such as `whoami` or a redirect to an administrative share is remote WMI execution.

---

## Query 12: Executable copied from an internal host, then run by PsExec or WMI

**Purpose:** Hunts Storm-0940's **lateral tool transfer** (T1570), for example the InfestedShuttle backdoor: an `.exe` file created from a **private** request-source address, then a process with the **same hash** launched by `PSEXESVC.exe` or `WmiPrvSE.exe` on the same device within 10 minutes. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1570, T1021, T1569.002, T1047

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed live (0 rows) and proved with a synthetic datatable, but the sensor path is unproven here: DeviceFileEvents.RequestSourceIP was empty on all file rows in the baseline, so this hunt cannot match until SMB file-write telemetry is populated. Coverage-limited; use Queries 10 and 11 for execution."
-->

```kql
let TransferToExecutionWindow = 10m;
let copies = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated" and FileName endswith ".exe"
| where isnotempty(RequestSourceIP) and ipv4_is_private(RequestSourceIP) == true
| mv-expand HashKey = pack_array(iff(isnotempty(SHA1), strcat("sha1:", tolower(SHA1)), ""), iff(isnotempty(SHA256), strcat("sha256:", tolower(SHA256)), "")) to typeof(string)
| where isnotempty(HashKey)
| project DeviceId, HashKey, TransferTime = Timestamp, RequestSourceIP;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName in~ ("PSEXESVC.exe", "WmiPrvSE.exe")
| where isnotempty(DeviceId)
| mv-expand HashKey = pack_array(iff(isnotempty(SHA1), strcat("sha1:", tolower(SHA1)), ""), iff(isnotempty(SHA256), strcat("sha256:", tolower(SHA256)), "")) to typeof(string)
| where isnotempty(HashKey)
| join kind=inner copies on DeviceId, HashKey
| where Timestamp >= TransferTime and Timestamp <= TransferTime + TransferToExecutionWindow
| summarize arg_max(Timestamp, ReportId, DeviceName, FileName, AccountUpn, ProcessCommandLine, InitiatingProcessFileName, TransferTime, RequestSourceIP) by DeviceId, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, AccountUpn, ProcessCommandLine, InitiatingProcessFileName, TransferTime, RequestSourceIP
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment (and in any environment without request-source telemetry). A row is a binary pushed from another host and started remotely: pivot to both ends of the transfer and look for the paired connector on a different system.

---

## Query 13: Published indicator sweep — Storm-0940 SHA-256

**Purpose:** Sweeps endpoint telemetry for the single published SHA-256 (file creation, process image and parent, image loads, other device events, network-initiating process) over 30 days. The hash is not assigned to InfestedShuttle or ArdentSeat by the source; a match needs contextual validation. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1105, T1570

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-table indicator sweep (union of five tables); not a single-table NRT rule. Executed live (0 rows). SHA-256 population in the baseline was 26% of file events, 49% of process events and 99% of image-load events, so absence is bounded by hash coverage. The same hash is already an active Microsoft Defender Threat Intelligence record, so Defender will already alert on file matches. Refresh the indicator periodically."
-->

```kql
let Sha256 = "472a513eb60cba4a2320ebbc10d84679ebaa1a8f90e5a3764902a456b3936a17";
union
 (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 =~ Sha256 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceFileEvents", FileName, FolderPath, Detail = ActionType),
 (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 =~ Sha256 or InitiatingProcessSHA256 =~ Sha256 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceProcessEvents", FileName, FolderPath, Detail = ProcessCommandLine),
 (DeviceImageLoadEvents | where Timestamp > ago(30d) | where SHA256 =~ Sha256 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceImageLoadEvents", FileName, FolderPath, Detail = InitiatingProcessFileName),
 (DeviceEvents | where Timestamp > ago(30d) | where SHA256 =~ Sha256 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceEvents", FileName, FolderPath, Detail = ActionType),
 (DeviceNetworkEvents | where Timestamp > ago(30d) | where InitiatingProcessSHA256 =~ Sha256 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceNetworkEvents", FileName = InitiatingProcessFileName, FolderPath = InitiatingProcessFolderPath, Detail = RemoteUrl)
| order by Timestamp desc
```

**Expected results:** 0 rows in an environment without the sample. A hit on a device needs hash validation in Defender TI plus the process and network context before any conclusion.

---

## Query 14: Storm-0940 tooling signatures and actor alerts

**Purpose:** Finds Defender detections and alerts that name Storm-0940 tooling or the actor: `HackTool:Win64/InfestedShuttle`, `HackTool:Win64/ArdentSeat`, or an alert title that mentions `Storm-0940`. The Antivirus detection branch reads `AdditionalFields` of `AntivirusDetection` events. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1105, T1570

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-table sweep (AlertInfo, AlertEvidence, DeviceEvents). Executed live (0 rows). AlertEvidence.ThreatFamily was empty on all rows in the baseline, so that column is not used for matching; AlertEvidence is matched on Title and AdditionalFields. AV ThreatName was present on 100% of AntivirusDetection events."
-->

```kql
let Signatures = dynamic(["InfestedShuttle", "ArdentSeat", "Storm-0940"]);
union
 (AlertInfo | where Timestamp > ago(30d) | where Title has_any (Signatures) | project Timestamp, ReportId = tostring(AlertId), DeviceId = "", DeviceName = "", Source = "AlertInfo", Match = Title),
 (AlertEvidence | where Timestamp > ago(30d) | where Title has_any (Signatures) or AdditionalFields has_any (Signatures) | project Timestamp, ReportId = tostring(AlertId), DeviceId, DeviceName, Source = "AlertEvidence", Match = Title),
 (DeviceEvents | where Timestamp > ago(30d) | where ActionType == "AntivirusDetection" | where AdditionalFields has_any (Signatures) | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceEvents", Match = tostring(parse_json(AdditionalFields).ThreatName))
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. Any row is an in-product detection of this actor's tooling or an actor-named alert: open the incident and scope both ends of the backdoor/connector pair.

---

## General Tuning Notes

1. **Indicator freshness.** The only published indicator is a SHA-256 that is already an active Defender Threat Intelligence record. Operators rotate tooling; refresh from current Microsoft TI / VirusTotal before relying on Query 13.
2. **Behavior over indicators.** The profile gives no command syntax, CVE or address, so most hunts are behavioral and depend on baselines. Run a telemetry baseline (populated columns, event counts) before trusting any zero.
3. **Source-field gaps.** Queries 5 and 12 need `FileOriginUrl` / `RequestSourceIP` on file events and `cd_ready` is false where those are not populated. Query 1 and Query 3 must not use `TenantId` where it is empty.
4. **Detection promotion.** The `cd_ready: true` hunts use the 30-day hunting predicate; the Detection Wizard link adds the `ingestion_time()` predicate. False-positive rates against real activity were not measured. Add allow-lists (approved rotation actors, PsExec operators, WMI management accounts, extraction accounts) in the detection form.
5. **Perception detections kept, dropped, deferred.** Perception proposed 14 detections (13 "ready to deploy", 1 "requires tuning"). Kept and rewritten: CAND-003 (Query 1), CAND-006 (Query 2), CAND-013 (Query 3), CAND-012 (Query 4, redesigned around first-seen), CAND-018 (Query 5), CAND-008 (Query 6), CAND-019 (Query 7), CAND-009 (Query 8), CAND-010 (Query 9), CAND-004 (Query 10), CAND-005 (Query 11), CAND-011 (Query 12). **Dropped as near-duplicates of existing campaigns:** CAND-002 (many-account low-attempt spray, covered by the companion ARTEX campaign Query 6) and CAND-007 (explicit LSASS dump command, covered by the Storm-1175 campaign LSASS hunt; its logic is reused inside Queries 5 and 9). **Deferred:** none. Two additions: the SHA-256 sweep (Query 13) and the signature sweep (Query 14).
6. **Defects found in the Perception candidates against this tenant.** `TenantId` empty (CAND-003, CAND-012, CAND-013 could never match); `CloudAppEvents.ObjectId` / `ObjectName` empty (CAND-006); `FileOriginIP` and `RequestSourceIP` never populated (CAND-018, CAND-011); a fixed per-IP application mailbox fan-out matched over a thousand application/IP pairs (CAND-012). The package labelled all of these "ready to deploy".
7. **Not hunted.** Edge-appliance exploitation, external proxy infrastructure and Graph command-and-control have no distinguishing telemetry in this tenant's tables; use appliance logs and sign-in anomaly tooling.
8. **Coverage by CD readiness:** Query 2, 6, 8, 10, 11 are `cd_ready: true`; Queries 1, 3, 4, 5, 7, 9, 12, 13, 14 are `cd_ready: false` (baseline, multi-table, noisy or coverage-limited).

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-0940* (Defender Threat Intelligence catalog; public URL not supplied).
- MITRE ATT&CK — [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), [T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/), [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/), [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/), [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/), [T1569.002 Service Execution](https://attack.mitre.org/techniques/T1569/002/), [T1047 WMI](https://attack.mitre.org/techniques/T1047/), [T1570 Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/).
- Companion files: [`queries/threat-intelligence/2026-12/artex_ai_agent_pentest_framework.md`](../2026-12/artex_ai_agent_pentest_framework.md) (Storm-0940 as an ARTEX user: Query 6 spray, Query 9 credential + role pair), [`queries/threat-intelligence/2026-04/storm_1175_medusa_ransomware_campaign.md`](../2026-04/storm_1175_medusa_ransomware_campaign.md) (explicit LSASS dump command).
