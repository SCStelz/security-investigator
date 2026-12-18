# ShadowWraith (Storm-2453) — In-Memory .NET Backdoor Threat Hunts

**Created:** 2026-12-18  
**Source date:** 2026-12-16 (catalog_created; low confidence)  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents, DeviceNetworkEvents, DeviceEvents, AlertInfo, AlertEvidence  
**Keywords:** ShadowWraith, Storm-2453, Secret Blizzard, Turla, Backdoor:Win64/ShadowWraith.A!dha, Backdoor:MSIL/ShadowWraith.B!dha, .NET backdoor, in-memory C# compilation, compile after delivery, ClrUnbackedModuleLoaded, AES, RSA, XOR, HTTPS POST C2, beaconing, low-jitter beacon, rare executable, Kazuar, espionage, Secret Blizzard actor activity detected  
**MITRE:** T1071.001, T1027.004, T1027.008, T1027.013, T1140, T1132, T1573.001, T1573.002  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence catalog — Tool Profile *ShadowWraith* (intel profile created 2026-12-16, which dates this file; no article URL or publication date was supplied). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the Threat Intelligence report's recommended actions, re-tested in Microsoft Defender Advanced Hunting.

---

## Threat Overview

**ShadowWraith** is a multistage, 64-bit Windows **.NET backdoor** used by **Storm-2453**, assessed by Microsoft with moderate confidence to be a sub-cluster of the Russian state actor **Secret Blizzard** (also tracked as Turla); Storm-2453 focuses on Asia, the Middle East and Ukraine, and the parent actor on long-term intelligence collection against government, diplomatic and defense targets. The implant compiles operator-supplied C# **in memory**, keeps reusable modules resident, decrypts an embedded configuration with AES, and hides layered C2 behind AES, RSA and XOR protection delivered as encoded **HTTPS POST** requests to multiple configured destinations. The profile documents the tool's capabilities, not a dated intrusion: it gives no initial-access, persistence, C2 domain or URL, and lists only two sample hashes and two antivirus signatures.

Coverage is therefore built from what Defender actually records: the **published sample hashes**, the **antivirus signatures** and the **Secret Blizzard actor alert** the profile tells defenders to review, plus two behavioral proxies for the web-C2 channel (unbacked CLR module loads followed by sustained public web connections, and rare executables with sustained low-jitter connections). Compilation, configuration decryption, symbol stripping, AES/RSA/XOR message construction and POST body layouts need memory acquisition, instrumented execution or decrypted HTTP capture and are deferred.

### TTP Summary

| Capability | TTP |
|---|---|
| Sample identification | Two published SHA-256 values and two AV signatures — Queries 1, 2, 3 |
| Defense evasion | Compile-after-delivery, encrypted configuration, stripped payloads (T1027.004, T1027.013, T1027.008, T1140) — deferred, needs memory or instrumentation |
| C2 | Layered AES/RSA/XOR protection over HTTPS POST (T1573.001, T1573.002, T1071.001, T1132) — behavioral proxies in Queries 4 and 5 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **`has` does not match inside camel-case threat names** | `has "ShadowWraith"` matches `Backdoor:Win64/ShadowWraith.A!dha` but not a suffix form such as `...ShadowWraithLoader`; Query 2 uses `contains`, proven with a synthetic positive/negative test. |
| **Hash case** | Published values are lower-case SHA-256; Advanced Hunting stores them in either case in different tables. Query 1 uses `in~`, proven with an upper/lower-case synthetic test. |
| **Unbacked CLR modules are common** | `ClrUnbackedModuleLoaded` fires for many legitimate .NET and PowerShell scenarios and is **not** evidence of C# compilation (the Perception proposal says the same); Query 4 only reports a process that *also* makes sustained public web connections after the load. |
| **Beacon-like traffic is common** | Update agents, telemetry clients and sync tools make regular connections. Query 5 requires rare executables and a stable gap, so clean results do not prove the absence of a jittered or common-binary channel (Query 4 covers part of that). |
| **Alert titles are hints, not proof** | The Defender alert *Secret Blizzard actor activity detected* can fire for unrelated threats; Query 3 is a triage lead and the profile says it needs corroboration. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published ShadowWraith SHA-256 indicator sweep](#query-1-published-shadowwraith-sha-256-indicator-sweep) | Investigation | `DeviceFileEvents` + multi |
| 2 | [ShadowWraith antivirus detection](#query-2-shadowwraith-antivirus-detection) | Detection | `DeviceEvents` |
| 3 | [ShadowWraith and Secret Blizzard alert triage](#query-3-shadowwraith-and-secret-blizzard-alert-triage) | Detection | `AlertInfo` |
| 4 | [Unbacked CLR module load followed by sustained public web connections](#query-4-unbacked-clr-module-load-followed-by-sustained-public-web-connections) | Investigation | `DeviceEvents` + `DeviceNetworkEvents` |
| 5 | [Rare executable with sustained low-jitter public web connections](#query-5-rare-executable-with-sustained-low-jitter-public-web-connections) | Investigation | `DeviceNetworkEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Tool Profile: ShadowWraith*, transcribed from the Perception Threat Intelligence report for the catalog record; the original public source was not supplied, so values were not re-checked against a public page. The profile lists **no** C2 domain, IP or URL. The sibling structured indicator list was empty and both values come from the profile description.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `c215f5a83d31fcf0e4c09866676c553a934c0885aed6914c41cbce9b56bc7f16` | ShadowWraith executable; sample used for the profile's technical deep dive |
| SHA-256 | `5e83b384a2f3d824611152e9dc7e7537b8f97908a9e86920ad83ecffa8687b71` | ShadowWraith sample listed in the source IOC table |
| AV signature | `Backdoor:Win64/ShadowWraith.A!dha` | Antivirus detection name listed in the profile |
| AV signature | `Backdoor:MSIL/ShadowWraith.B!dha` | Antivirus detection name listed in the profile |
| Alert title | `Secret Blizzard actor activity detected` | Defender for Endpoint alert the profile says may indicate associated activity but can also fire for unrelated threats |

---

## Query 1: Published ShadowWraith SHA-256 indicator sweep

**Purpose:** Searches file, process, image-load and network events for the two published ShadowWraith SHA-256 values, as the file itself, as a loaded image or as the initiating process. A clean result is zero rows. Hashes rot; this only finds exact published samples.  
**Severity:** High  
**MITRE:** T1071.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation sweep across four tables (DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents, DeviceNetworkEvents) in one union, so it is not a single-table custom detection; to deploy, split it into one rule per table and project the required columns. in~ makes the match case-insensitive. The query was executed in Advanced Hunting without errors; synthetic datatable proof: a lower-case hash, an upper-case hash and an upper-case initiating-process hash matched, an unrelated hash did not. The two values are the only published samples; the profile lists no domain or IP, so no network indicator sweep is possible."
-->

```kql
let hashes = dynamic(["c215f5a83d31fcf0e4c09866676c553a934c0885aed6914c41cbce9b56bc7f16", "5e83b384a2f3d824611152e9dc7e7537b8f97908a9e86920ad83ecffa8687b71"]);
union
    (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in~ (hashes) | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceFileEvents", ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine),
    (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in~ (hashes) or InitiatingProcessSHA256 in~ (hashes) | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceProcessEvents", ActionType, FileName, FolderPath, SHA256 = iff(SHA256 in~ (hashes), SHA256, InitiatingProcessSHA256), InitiatingProcessFileName, InitiatingProcessCommandLine),
    (DeviceImageLoadEvents | where Timestamp > ago(30d) | where SHA256 in~ (hashes) or InitiatingProcessSHA256 in~ (hashes) | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceImageLoadEvents", ActionType, FileName, FolderPath, SHA256 = iff(SHA256 in~ (hashes), SHA256, InitiatingProcessSHA256), InitiatingProcessFileName, InitiatingProcessCommandLine),
    (DeviceNetworkEvents | where Timestamp > ago(30d) | where InitiatingProcessSHA256 in~ (hashes) | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceNetworkEvents", ActionType, FileName = InitiatingProcessFileName, FolderPath = InitiatingProcessFolderPath, SHA256 = InitiatingProcessSHA256, InitiatingProcessFileName, InitiatingProcessCommandLine)
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit is a published ShadowWraith sample: isolate the device and acquire memory before remediation, as the profile advises.

---

## Query 2: ShadowWraith antivirus detection

**Purpose:** Finds Microsoft Defender Antivirus detections whose threat name contains `ShadowWraith` (the two published signatures `Backdoor:Win64/ShadowWraith.A!dha` and `Backdoor:MSIL/ShadowWraith.B!dha` and any future variant). A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1071.001

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Malware"
title: "ShadowWraith antivirus detection {{ThreatName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Treat the device as potentially compromised by a Secret Blizzard-linked backdoor: preserve memory and volatile evidence before remediation where safe, isolate the device, review the file path, hash and initiating process, and check network connections from the same process (Queries 4 and 5)."
adaptation_notes: "ANALYST-ADDED from the TI report's recommended actions (Perception did not author an AV-signature rule). Single table, NRT: AdditionalFields.ThreatName is read with parse_json() and tostring(), which an NRT rule may not accept on a dynamic column; if the wizard rejects it, set schedule to 1H. contains is used instead of has because the signature names are camel-case. The query was executed in Advanced Hunting; AntivirusDetection rows carry AdditionalFields.ThreatName, so the predicate can match. Synthetic datatable proof: both published signatures and a differently suffixed ShadowWraith variant matched, an unrelated threat name did not. False-positive rate against real activity was not measured, but the name is specific."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "AntivirusDetection"
| extend ThreatName = tostring(parse_json(AdditionalFields).ThreatName)
| where ThreatName contains "ShadowWraith"
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, ThreatName, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVUTU8bMRD9K9M9JdI2hQqoFIlDgCIiQUWbSBwAVWY9yQ547e3Ym3RJ8987dlgS2kvvvVnjN19v3swqs6rCbJhNSqXd8oYVhRKUDbQgbjxoDFgEcjbLsx8NcjvFn0HgZ7igAj8v0AZ_Z3_BskRGGCXotK0Rjo_hLht1cc66MHdZREsMtBqmJaMKX6QAOIbgfGCy816t2OP3R-9sb6Q1RS9lzgmN9v3B1qW_TbsTp3A2KLJeku92tEm7QZO3LmBVh7a36WKsU6ya3aMUCVOq0AdV1Tl8w9pxGOscOmT3isnynX7znSJyOCfzgjh3RiNfq1DmMLkYfTw8ymFspSkVpNdrdgV6v4X_9XXqqkpZfUk2pvuDDpkJNwbP0BdMdZrSMDsnqz1cUcHOu1mQemfCNTKM_h6qF0qcRwipdrBvGHyjiF4oBbZ0UDcPhnyJGjzNrQoNo4cTVTxp53h4Q_bo4MOu52D0TpdKFKW3qKvJ-PIt6OQVpGwLsyaGhYViEiX2BzCCwqCyILkaE2SC8IzsgN3SD4QEZZDDlIL5FyHDarUd1XoNybId6nrdBfzvaZ0xysrboh3bK7JNQJ8N9_KMbEBeKHPhGt5YEl0TXCBTaIWrkuZlx-KpCjh3HM1XyiwVo_xUFBinWJSWJIMEuc2m-3uf9gd7e_vZvagaC9F95FdvVkwg2TSRGQnTaVqgPNSyycK_MqYVhitZ4Yq8kPjQgoIJFowBTgw9PyvW7w3Zp_jX8SUbj15aQaiwkhITUQtnZP8MguTQ0jzCA86c0MZYoY67KYLZHBKvZrKU5KMH7hSWC3ZBuEymWYxVp_0vlS9TDnrd8nh04prnyV6UWDyBRREEP0XF2E5PM2kshfNRSy9O0PsqF5lEKAfJ_bAfpxb5CK3IM2VJ1N2uXqzxUqVBFKUclFfwWL_ck-Eq6w7d642X51qG7kfeo1z-wA2u79e_AVBuu_44BgAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit gives the signature, the file and the device.

---

## Query 3: ShadowWraith and Secret Blizzard alert triage

**Purpose:** Lists alerts titled with `ShadowWraith` or the Defender alert `Secret Blizzard actor activity detected` with the related devices and files, the second lead the profile asks defenders to review. The actor alert can also fire for unrelated threats and needs corroboration. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1071.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Triage query over AlertInfo and AlertEvidence (alerts about alerts are not a custom detection target). ANALYST-ADDED from the TI report's recommended actions. The query was executed in Advanced Hunting without errors; synthetic datatable proof: a ShadowWraith title and the Secret Blizzard actor alert title matched, an unrelated alert title did not. The actor alert title is an exact match and will miss renamed or localized titles."
-->

```kql
AlertInfo
| where Timestamp > ago(30d)
| where Title contains "ShadowWraith" or Title =~ "Secret Blizzard actor activity detected"
| join kind=leftouter (
    AlertEvidence
    | where Timestamp > ago(30d)
    | where EntityType in ("Machine", "File")
    | summarize Devices = make_set(DeviceName, 20), Files = make_set(FileName, 20) by AlertId
) on AlertId
| project Timestamp, AlertId, Title, Severity, Category, ServiceSource, DetectionSource, Devices, Files
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit shows the alert, severity and the devices and files involved; corroborate before attributing to ShadowWraith.

---

## Query 4: Unbacked CLR module load followed by sustained public web connections

**Purpose:** Finds a process that loaded an unbacked CLR module and, within one hour afterward, made at least six successful public web connections (ports 80 or 443) to the same destination spanning at least 30 minutes, the module-associated web-C2 behavior in the Perception proposal. Unbacked CLR loading is **not** compilation evidence. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1071.001, T1027.004

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Perception proposal (ready to deploy, scheduled hourly), adapted to hunting form. Differences: the incremental NewEvidence arm, the per-anchor grouping and the ApprovedActorDestinationPairs placeholder were removed, and each process is anchored on its first unbacked CLR module load in the window instead of every load, so connections more than one hour after that first load are not counted. Marked not cd_ready because the shortened form is not the deployable detection: when promoting, restore Perception's detection form (ingestion_time based, hourly, with its incremental evidence handling and an approved-destination exclusion list). Verified in Advanced Hunting by running the hunting form; synthetic datatable proof over the same logic: a process with a module load followed by eight connections 5 minutes apart matched, as did a process whose first connection coincided with the load; five connections, a seven-minute span, connections starting two hours after the load, a private destination and a process with no module load did not. ClrUnbackedModuleLoaded events are common in .NET and PowerShell scenarios, so expect to tune with an allow-list of known updaters and management agents. False-positive rate against real activity was not measured."
-->

```kql
let WebPorts = dynamic([80, 443]);
let Anchors = DeviceEvents
    | where Timestamp > ago(30d)
    | where ActionType == "ClrUnbackedModuleLoaded"
    | where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
    | summarize ModuleTime = min(Timestamp), ModuleReportId = take_any(ReportId) by DeviceId, InitiatingProcessUniqueId;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| where RemotePort in (WebPorts)
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId) and isnotempty(RemoteIP)
| join kind=inner (Anchors) on DeviceId, InitiatingProcessUniqueId
| where Timestamp >= ModuleTime and Timestamp <= ModuleTime + 1h
| summarize ConnectionCount = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessSHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountUpn, RemoteUrl) by DeviceId, InitiatingProcessUniqueId, RemoteIP, RemotePort, ModuleTime, ModuleReportId
| where ConnectionCount >= 6 and LastSeen - FirstSeen >= 30m
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, InitiatingProcessSHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountUpn, RemoteIP, RemotePort, RemoteUrl, ModuleTime, ModuleReportId, ConnectionCount, FirstSeen, LastSeen
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit shows the process, the destination and the connection cadence; review the binary's signer and prevalence before escalating.

---

## Query 5: Rare executable with sustained low-jitter public web connections

**Purpose:** Finds a rarely seen executable (a SHA-1 seen on at most three devices in the window) that made at least six successful public web connections (ports 80 or 443) to one destination on one day, spanning at least 30 minutes with a coefficient of variation of the connection gaps of 0.2 or less, the regular cadence of a configured C2 beacon. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1071.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Perception proposal (ready to deploy, scheduled every 24 hours), adapted to hunting form: the 7-day baseline and one-day connection windows became a 30-day prevalence baseline and a per-day grouping (the proposal required the connection span to stay within a day), and the ApprovedActorDestinationPairs placeholder was removed. Marked not cd_ready because the shortened form is not the deployable detection: when promoting, restore Perception's detection form (ingestion_time based, 24-hour schedule, 7-day prevalence baseline, approved actor/destination exclusion list). Verified in Advanced Hunting by running the hunting form; synthetic datatable proof over the same logic: a rare executable beaconing every 5 minutes for eight connections matched; a jittery cadence, five connections, a seven-minute span, a hash seen on four devices, a private destination and a non-web port did not. A jittered or high-prevalence channel is not covered, and update agents or telemetry clients with a rare hash will match, so tune with an allow-list. False-positive rate against real activity was not measured."
-->

```kql
let MaxBaselineDevices = 3;
let WebPorts = dynamic([80, 443]);
let Prevalence = DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where ActionType == "ConnectionSuccess"
    | where isnotempty(InitiatingProcessSHA1) and isnotempty(DeviceId)
    | summarize BaselineDevices = dcount(DeviceId) by InitiatingProcessSHA1
    | where BaselineDevices <= MaxBaselineDevices;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| where RemotePort in (WebPorts)
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId) and isnotempty(InitiatingProcessSHA1) and isnotempty(RemoteIP)
| extend Day = bin(Timestamp, 1d)
| sort by DeviceId asc, InitiatingProcessUniqueId asc, RemoteIP asc, RemotePort asc, InitiatingProcessSHA1 asc, Day asc, Timestamp asc, ReportId asc
| serialize
| extend GapSeconds = iff(DeviceId == prev(DeviceId) and InitiatingProcessUniqueId == prev(InitiatingProcessUniqueId) and RemoteIP == prev(RemoteIP) and RemotePort == prev(RemotePort) and InitiatingProcessSHA1 == prev(InitiatingProcessSHA1) and Day == prev(Day), (Timestamp - prev(Timestamp)) / 1s, real(null))
| summarize ConnectionCount = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), PositiveGapSamples = countif(GapSeconds > 0), MeanGapSeconds = avgif(GapSeconds, GapSeconds > 0), GapStdevSeconds = stdevif(GapSeconds, GapSeconds > 0), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountUpn, RemoteUrl) by DeviceId, InitiatingProcessUniqueId, InitiatingProcessSHA1, RemoteIP, RemotePort, Day
| where ConnectionCount >= 6 and PositiveGapSamples >= 5
| where LastSeen - FirstSeen >= 30m
| where MeanGapSeconds > 0
| extend GapCV = GapStdevSeconds / MeanGapSeconds
| where GapCV <= 0.2
| join kind=inner (Prevalence) on InitiatingProcessSHA1
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, InitiatingProcessSHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountUpn, RemoteIP, RemotePort, RemoteUrl, ConnectionCount, FirstSeen, LastSeen, PositiveGapSamples, MeanGapSeconds, GapStdevSeconds, GapCV, BaselineDevices
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit shows the rare binary, the destination and the cadence; check the file's signer, origin and the hash against Query 1.

---

## General Tuning Notes

1. **IOC refresh.** Query 1 uses the only two published hashes; operators rebuild .NET implants, so refresh from current Microsoft Threat Intelligence or VirusTotal and re-run in the Sentinel Data Lake for retrospective coverage beyond the 30-day Advanced Hunting window. The profile lists no network indicators.
2. **Perception's detections.** Perception authored two behavioral detections (Queries 4 and 5; both ready to deploy, neither flagged for re-test) and deferred seven candidates (compilation, configuration decryption, stripped payloads, AES/RSA/XOR construction and POST body layout) because they could not be tied to dependable endpoint telemetry. Queries 4 and 5 were baselined and proven with synthetic positive/negative tests, but are not marked deployable because their hunting form differs from the deployable proposal (see their notes). Perception's measurements are not repeated here as tested claims. Queries 1 to 3 are analyst-added from the TI report's indicators and recommended actions.
3. **Deferred behaviors.** Not covered: in-memory C# compilation (T1027.004), encrypted embedded configuration (T1027.013, T1140), stripped payloads (T1027.008), per-message AES, RSA wrapping and XOR transport protection (T1573.001, T1573.002) and the three POST body layouts (T1132). They need .NET ETW assembly telemetry, memory acquisition, sandbox tracing or decrypted proxy captures.
4. **Unknown initial access and persistence.** The profile gives none, so no delivery or persistence hunts are included; add them if a public report supplies a mechanism.
5. **Sensor coverage.** `ClrUnbackedModuleLoaded` and `InitiatingProcessUniqueId` coverage depends on the Defender for Endpoint sensor version and platform; confirm them in your environment before relying on Query 4.
6. **Custom detection readiness.** Only Query 2 is `cd_ready: true` (restore the detection-form time predicate when promoting; NRT rules take no time filter, and set the schedule to 1H if the wizard rejects `tostring()` on the dynamic column). False-positive rates were not measured for any query.

---

## References

- Microsoft Threat Intelligence catalog — Tool Profile: *ShadowWraith* (public URL not supplied)
- MITRE ATT&CK — [Application Layer Protocol: Web Protocols (T1071.001)](https://attack.mitre.org/techniques/T1071/001/)
- MITRE ATT&CK — [Obfuscated Files or Information: Compile After Delivery (T1027.004)](https://attack.mitre.org/techniques/T1027/004/)
- MITRE ATT&CK — [Encrypted Channel (T1573)](https://attack.mitre.org/techniques/T1573/)
- Companion files: [`queries/threat-intelligence/2026-05/kazuar_secret_blizzard.md`](../2026-05/kazuar_secret_blizzard.md)
