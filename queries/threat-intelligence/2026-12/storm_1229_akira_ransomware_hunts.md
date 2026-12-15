# Storm-1229 (Akira) — Ransomware Ecosystem Threat Hunts

**Created:** 2026-12-15  
**Source date:** 2026-12-11  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents, DeviceEvents, EmailAttachmentInfo, AlertInfo, AlertEvidence, DeviceNetworkEvents  
**Keywords:** Storm-1229, Akira, PUNK SPIDER, GOLD SAHARA, Megazord, Akira_v2, ransomware-as-a-service, double extortion, data encrypted for impact, ASR ransomware, AsrRansomwareBlocked, AsrRansomwareAudited, mass file rename, extension convergence, backup deletion, shadow copy, vssadmin, wbadmin, bcdedit, inhibit system recovery, Tor, onion, leak site, Storm-1567, Storm-0844, Pistachio Tempest, SHA-256 indicator sweep  
**MITRE:** T1486, T1490, T1090, T1583, T1587.001, T1102, T1657  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-1229* (Defender TI actor profile; catalog entry created 2026-12-11, catalog updated 2026-12-15, which dates this file). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the profile's recommended actions, and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-1229** is the financially motivated operator and developer of the **Akira** ransomware-as-a-service ecosystem, tracked since March 2023 (aliases PUNK SPIDER and GOLD SAHARA). It maintains the original C++ Akira encryptor and the Rust-based **Megazord** and **Akira_v2** variants for Windows and Linux/virtualization targets, runs Tor-hosted leak and negotiation sites, uses VPN/proxy/Tor infrastructure for operational security, and handles Bitcoin ransom payments for double extortion. Affiliates including Storm-1567, Storm-0844 and Pistachio Tempest deploy the ransomware; they are not aliases of Storm-1229.

The profile supplies **no CVEs, no commands, no network infrastructure and no inline KQL**, and only 20 of 1,074 catalogued SHA-256 values are returned. Durable coverage is therefore **behavioral on the encryption stage** (ransomware-specific ASR events, same-process rename bursts, native ransomware alerts paired with file bursts), plus a retrospective hash sweep, Akira antivirus/alert triage, and two analyst-added pivots (recovery inhibition and Tor) that the profile only mentions as possibilities. Only T1486 has source-grounded behavioral coverage; the other profile techniques are operator-side (infrastructure, development, extortion) and have no victim-side procedure to hunt.

### TTP Summary

| Capability | TTP |
|---|---|
| Resource development / C2 | Tor-hosted leak sites, VPN/proxy/Tor operational security (T1583, T1090, T1102) — Query 7 (analyst-added pivot) |
| Capability development | Akira, Megazord, Akira_v2 encryptors (T1587.001) — Queries 1 and 2 |
| Impact | Files encrypted for double extortion (T1486) — Queries 3, 4 and 5 |
| Impact | Backup and shadow-copy deletion by the deployer (T1490; the source says ecosystem activity *may* include it) — Query 6 (analyst-added) |
| Financial theft | Extortion and payment handling (T1657) — not observable in victim telemetry; correlate with Queries 2 to 5 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **`has` does not match inside a camel-case threat name** | `has "Akira"` matches `Ransom:Win32/Akira.A` but **not** `Behavior:Linux/AkiraRansom.B`. Query 2 uses `contains`; a synthetic positive/negative test caught this. |
| **ASR ransomware events only exist when the rule is enabled** | `AsrRansomwareAudited` and `AsrRansomwareBlocked` appear only on devices with the advanced ransomware protection ASR rule in audit or block mode. Zero rows can mean the rule is not deployed, not that nothing happened. Check ASR rule deployment before treating Query 3 as coverage. |
| **Native ransomware alert metadata varies** | The Perception proposal required `ServiceSource = Microsoft Defender for Endpoint` and `DetectionSource = Microsoft 365 Defender`, a combination that did not occur in the test tenant. Query 5 relies on the alert `Category` / `AttackTechniques` and accepts both Defender for Endpoint and Defender XDR service sources. |
| **MSI rollback files look like a rename burst** | `msiexec.exe` renames many files to `.rbf` in one rollback directory during installs. They stay under the 3-directory threshold of Query 4; if you lower the threshold, exclude `msiexec.exe` and the `.rbf` extension. |
| **Hash values are stored in different case** | The source lists upper-case SHA-256; Advanced Hunting stores lower-case. Query 1 uses `in~`, proven with a synthetic upper/lower-case test. |
| **Partial IOC list** | The catalog reports 1,074 indicators and returns 20. A clean Query 1 does not mean the tenant is free of Akira binaries. |
| **Linux and ESXi payloads** | The profile says payloads target Linux-based virtualization hosts. File and process telemetry on unmanaged ESXi hosts is not collected; Queries 3 to 6 cover only Defender-onboarded Windows and Linux devices. |
| **Recovery inhibition is not Akira-specific** | Query 6 is a generic T1490 pivot. The source requires attribution to the affiliate or deployer, not to Storm-1229, if it fires. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published Storm-1229 SHA-256 indicator sweep](#query-1-published-storm-1229-sha-256-indicator-sweep) | Investigation | `DeviceFileEvents` + multi |
| 2 | [Akira antivirus detections and adjacent ransomware alerts](#query-2-akira-antivirus-detections-and-adjacent-ransomware-alerts) | Detection | `AlertInfo` + `DeviceEvents` |
| 3 | [ASR advanced ransomware protection audited or blocked](#query-3-asr-advanced-ransomware-protection-audited-or-blocked) | Investigation | `DeviceEvents` |
| 4 | [Same-process rename burst converging on one new extension](#query-4-same-process-rename-burst-converging-on-one-new-extension) | Investigation | `DeviceFileEvents` |
| 5 | [Native ransomware alert with an impacted-device file burst](#query-5-native-ransomware-alert-with-an-impacted-device-file-burst) | Detection | `AlertInfo` |
| 6 | [Backup and shadow-copy deletion (recovery inhibition)](#query-6-backup-and-shadow-copy-deletion-recovery-inhibition) | Investigation | `DeviceProcessEvents` |
| 7 | [Tor client or onion-service access](#query-7-tor-client-or-onion-service-access) | Investigation | `DeviceNetworkEvents` + `DeviceProcessEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Storm-1229*, transcribed from the Perception Threat Intelligence report for the catalog record; the original public source was not supplied, so values were not re-checked against a public page. The returned list is **partial (20 of 1,074)**. All are SHA-256 values from RiskIQ with no per-file role or variant assignment. The profile lists no domains, IP addresses, URLs, ransom-note names or ransom extensions. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `678EC8734367C7547794A604CC65E74A0F42320D85A6DCE20C214E3B4536BB33` | Profile-associated file hash |
| SHA-256 | `2DB4A15475F382E34875B37D7B27C3935C7567622141BC203FDE7FE602BC8643` | Profile-associated file hash |
| SHA-256 | `DC5A18D375D86D7974786896182BF828734A24331905CF7663FF9B202CD41C9B` | Profile-associated file hash |
| SHA-256 | `0EE1D284ED663073872012C7BDE7FAC5CA1121403F1A5D2D5411317DF282796C` | Profile-associated file hash |
| SHA-256 | `87B4020BCD3FAD1F5711E6801CA269EF5852256EEAF350F4DDE2DC46C576262D` | Profile-associated file hash |
| SHA-256 | `88DA2B1CEE373D5F11949C1ADE22AF0BADF16591A871978A9E02F70480E547B2` | Profile-associated file hash |
| SHA-256 | `BE8F7E1ECC66EC53C5B4481F09550D5CA29FC30716B0EBED3B90CDBC8680CFF3` | Profile-associated file hash |
| SHA-256 | `50044FE27077E363A47BF649433AF77C2377185B21075EE3C2274B920C5F1FB7` | Profile-associated file hash |
| SHA-256 | `3298D203C2ACB68C474E5FDAD8379181890B4403D6491C523C13730129BE3F75` | Profile-associated file hash |
| SHA-256 | `1B6AF2FBBC636180DD7BAE825486CCC45E42AEFBB304D5F83FAFCA4D637C13CC` | Profile-associated file hash |
| SHA-256 | `CCDA8247360A85B6C076527E438A995757B6CDF5530F38E125915D31291C00D5` | Profile-associated file hash |
| SHA-256 | `4F97BFF6F0A2A78B641380DA986B1DA5BC1B0A4194E6D52FD83BFDA4BCF43693` | Profile-associated file hash |
| SHA-256 | `46D5468D7CE212EC501A09A8AB0A692FCF3A7F9DDF1A767DC55A1C7E547FA5DF` | Profile-associated file hash |
| SHA-256 | `58087E9717F9C7BE88F068193CB88076EF34A2361E684769E9F10B682C31F1B5` | Profile-associated file hash |
| SHA-256 | `78A9F9B794A5C59FCB603012B7404175EFAA3189F6675CE2F4AC3AB78433B2BE` | Profile-associated file hash |
| SHA-256 | `78D75669390E4177597FAF9271CE3AD3A16A3652E145913DBFA9A5951972FCB0` | Profile-associated file hash |
| SHA-256 | `C9C4A8DC17A7A2472B3221084C36D7F7755EFCE0985FDB257BDF969EE00F231E` | Profile-associated file hash |
| SHA-256 | `399D586F033EC625A1F7524C86A1483808FF07E920F93E82E70CC5138FEEE72E` | Profile-associated file hash |
| SHA-256 | `3C92BFC71004340EBC00146CED294BC94F49F6A5E212016AC05E7D10FCB3312C` | Profile-associated file hash |
| SHA-256 | `E6115A717F80F28C80CE2CFA8FA7768CE7F8A73D947C98D2197823D06885017A` | Profile-associated file hash |

Antivirus and alert labels named in the profile (not indicators of compromise): `Ransom:Win32/Akira`, `Ransom:Win64/Akira`, `Ransom:Linux/Akira`, `Ransom:Win32/AkiraRansomNote`, `Behavior:Win32/AkiraNote`, `Behavior:Linux/AkiraRansom`; alerts "'Akira' ransomware was detected", "'Akira' ransomware was prevented", "Possible ransomware activity based on a known malicious extension", "Ransomware-linked threat actor detected".

---

## Query 1: Published Storm-1229 SHA-256 indicator sweep

**Purpose:** Retrospective exact-match sweep of the 20 published SHA-256 values across file, process, image-load and email-attachment telemetry. A clean result is zero rows; a hit is a profile-associated binary on a device or in a mailbox and should be treated as a ransomware precursor until proven otherwise.  
**Severity:** High  
**MITRE:** T1587.001, T1486

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-table union including EmailAttachmentInfo (no DeviceId) and a static IOC list; the Perception TI report states all 20 hashes already have active TIP coverage, so native threat-intelligence detections already cover them. Kept as a retrospective hunt. Tested: live result zero over 30 days across tables with SHA-256 populated on every table; a synthetic datatable proved the match is case-insensitive and covers SHA256 and InitiatingProcessSHA256. A 90-day Data Lake replay of the file and process tables was also zero. The source list is partial (20 of 1,074), so a clean result is not proof of absence."
-->

```kql
let AkiraHashes = dynamic([
"678EC8734367C7547794A604CC65E74A0F42320D85A6DCE20C214E3B4536BB33",
"2DB4A15475F382E34875B37D7B27C3935C7567622141BC203FDE7FE602BC8643",
"DC5A18D375D86D7974786896182BF828734A24331905CF7663FF9B202CD41C9B",
"0EE1D284ED663073872012C7BDE7FAC5CA1121403F1A5D2D5411317DF282796C",
"87B4020BCD3FAD1F5711E6801CA269EF5852256EEAF350F4DDE2DC46C576262D",
"88DA2B1CEE373D5F11949C1ADE22AF0BADF16591A871978A9E02F70480E547B2",
"BE8F7E1ECC66EC53C5B4481F09550D5CA29FC30716B0EBED3B90CDBC8680CFF3",
"50044FE27077E363A47BF649433AF77C2377185B21075EE3C2274B920C5F1FB7",
"3298D203C2ACB68C474E5FDAD8379181890B4403D6491C523C13730129BE3F75",
"1B6AF2FBBC636180DD7BAE825486CCC45E42AEFBB304D5F83FAFCA4D637C13CC",
"CCDA8247360A85B6C076527E438A995757B6CDF5530F38E125915D31291C00D5",
"4F97BFF6F0A2A78B641380DA986B1DA5BC1B0A4194E6D52FD83BFDA4BCF43693",
"46D5468D7CE212EC501A09A8AB0A692FCF3A7F9DDF1A767DC55A1C7E547FA5DF",
"58087E9717F9C7BE88F068193CB88076EF34A2361E684769E9F10B682C31F1B5",
"78A9F9B794A5C59FCB603012B7404175EFAA3189F6675CE2F4AC3AB78433B2BE",
"78D75669390E4177597FAF9271CE3AD3A16A3652E145913DBFA9A5951972FCB0",
"C9C4A8DC17A7A2472B3221084C36D7F7755EFCE0985FDB257BDF969EE00F231E",
"399D586F033EC625A1F7524C86A1483808FF07E920F93E82E70CC5138FEEE72E",
"3C92BFC71004340EBC00146CED294BC94F49F6A5E212016AC05E7D10FCB3312C",
"E6115A717F80F28C80CE2CFA8FA7768CE7F8A73D947C98D2197823D06885017A"
]);
union
    (DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in~ (AkiraHashes) | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceFileEvents", ActionType, FileName, FolderPath, SHA256),
    (DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in~ (AkiraHashes) or InitiatingProcessSHA256 in~ (AkiraHashes) | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceProcessEvents", ActionType, FileName, FolderPath, SHA256 = iff(SHA256 in~ (AkiraHashes), SHA256, InitiatingProcessSHA256)),
    (DeviceImageLoadEvents | where Timestamp > ago(30d) | where SHA256 in~ (AkiraHashes) | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceImageLoadEvents", ActionType, FileName, FolderPath, SHA256),
    (EmailAttachmentInfo | where Timestamp > ago(30d) | where SHA256 in~ (AkiraHashes) | project Timestamp, ReportId = tostring(ReportId), DeviceId = "", DeviceName = RecipientEmailAddress, Source = "EmailAttachmentInfo", ActionType = "", FileName, FolderPath = SenderFromAddress, SHA256)
| order by Timestamp desc
| take 100
```

**Expected results:** 0 rows in a clean environment. A hit on a device row: pivot to Queries 3 to 5 on the same `DeviceId`. A hit on an `EmailAttachmentInfo` row: `DeviceName` holds the recipient and `FolderPath` the sender address; check whether the attachment was delivered, opened or executed.

---

## Query 2: Akira antivirus detections and adjacent ransomware alerts

**Purpose:** Surfaces antivirus detections whose threat name contains `Akira` (including `Ransom:*/Akira`, `AkiraRansomNote`, `Behavior:Linux/AkiraRansom`), plus the profile's named native alerts ("'Akira' ransomware was detected/prevented", "Ransomware-linked threat actor detected", "Possible ransomware activity based on a known malicious extension") joined to their impacted devices. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1486, T1587.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation hunt over signals that already raise native Defender alerts; alerting on alerts would only duplicate incidents. Tested: live result zero over 30 days; baseline showed AntivirusDetection rows with a ThreatName on every row and a tenant with exactly one manual 'Ransomware' alert and no T1486-tagged alert. A synthetic datatable proved the predicate after a pitfall was caught: `has \"Akira\"` missed `Behavior:Linux/AkiraRansom.B`, so the hunt uses `contains`. The alert side matches titles by `has`, which handled all four profile titles. DeviceFileEvents SHA-256 pivots are in Query 1."
-->

```kql
let AvHits = DeviceEvents
    | where Timestamp > ago(30d)
    | where ActionType in ("AntivirusDetection", "AntivirusReport")
    | extend ThreatName = tostring(parse_json(AdditionalFields).ThreatName)
    | where ThreatName contains "Akira"
    | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "AntivirusDetection", Detail = ThreatName, FileName, FolderPath, SHA256;
let AlertHits = AlertInfo
    | where Timestamp > ago(30d)
    | where Title has "Akira" or Title has_any ("Ransomware-linked threat actor detected", "Possible ransomware activity based on a known malicious extension")
    | join kind=inner (
        AlertEvidence
        | where Timestamp > ago(30d)
        | where EntityType =~ "Machine" and EvidenceRole =~ "Impacted"
        | where isnotempty(DeviceId)
        | summarize by AlertId, DeviceId, DeviceName
    ) on AlertId
    | project Timestamp, ReportId = AlertId, DeviceId, DeviceName, Source = "AlertInfo", Detail = Title, FileName = "", FolderPath = "", SHA256 = "";
union AvHits, AlertHits
| order by Timestamp desc
| take 100
```

**Expected results:** 0 rows in a clean environment. A hit means Defender already classified a binary or behavior as Akira or ransomware-linked: confirm the remediation state, then check the same `DeviceId` with Queries 3 to 6.

---

## Query 3: ASR advanced ransomware protection audited or blocked

**Purpose:** Fires on the ransomware-specific attack surface reduction outcomes `AsrRansomwareAudited` and `AsrRansomwareBlocked`, which cover blocked or low-volume attempts that never reach a file-burst threshold. A clean result is zero rows (or the rule is not deployed; see pitfalls).  
**Severity:** High  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Impact"
title: "ASR ransomware protection triggered on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "The advanced ransomware protection ASR rule audited or blocked a file. Open the device timeline around the event, identify the initiating process and file, and check for further file modification or rename activity (Queries 4 and 5), recovery inhibition (Query 6) and the SHA-256 sweep (Query 1). Isolate the device if the activity is not an approved test."
adaptation_notes: "Single table, NRT. The Perception `let AsrActions` list is inlined because NRT rules cannot use let; the detection-form time predicate is ingestion_time() > ago(1h) instead of the hunting-form Timestamp filter. Telemetry baseline: the tenant had ASR rows for credential-theft blocking only and zero AsrRansomware* rows in 30 days, so the rule may not be deployed. A synthetic datatable proved the predicate (Audited and Blocked match case-insensitively; a different ASR action does not). False-positive rate was not measured; audit-mode noise from backup or archive tools is plausible."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("AsrRansomwareAudited", "AsrRansomwareBlocked")
| where isnotempty(DeviceId)
| project Timestamp, DeviceId, ReportId, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp desc
| take 100
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V224TMRD9ldE-NdK2AgQVgqdAqRqJa5s3yoNrz2aHeu3F9iYsIXw7x06TVrSCH-ApzpzxXM4Zz64rpzquXlTTi3NSZqmcZkNBuei7lQpMffCJdRLvSA1GElAf6Mp6fc2mqqtvA4dxzt8TYpzwUjS_WbJL8dL9pFXLiDAtt-djzyTuFx1cVtMYzvcZptuol1VNfyCvtkkuq8ltMIkO9XR9Gg-22WamoCjzK8qkuXQck-r6mnZ4Tefc-5DyaWt7j5brO3XVdCr2xnrqreHwUaW2ppmTJCqJW3wMXnOMt273oNe-65Qzb8U9hObc968EVqUE1Awmw2D5hKMO0mcr-DyVwJHAfGr5jiaHsWctjWhSKSl9TXEIjdJwYTNspfJD0h5M0ENUE-qkh5iuQbLolrRf8l7jLLf1q8Olt0PHOWWmP6Imlchx9kQfuKWoAT2HV0OICShKb8HlEU1JW1YOXnGwCQrSDw6egl9FOkDw0hx6zwjEJcO99SOblxQZ8yepUdbGyREoUpZDmkuyu4l9eFBTkMUC02Iyd-v1reibzS7If6L_SnQTGA_b6XHm3okbEsfqxaO6Epc4LJU988hdLIXMi1ycpBFMtrJodxy_VokXPmTzrOuVTgA6SYHnrFsnSIAYn6v546fPj6sveAAMKjt2hs32bQKu5ij6H3upDELu6_6CuuHqiD70vFXXlGGghDdn8VZJBT9ApQxxXlw1icGPNGOxyf7R5oz51RZRc9C6nHTLGIwGKZsh4EYoGHXe5MFR2yHJyuU9SyBBlmCKDj5hbwrm5mmJ8mxSU24fPI7I2cqVlJvFbaTjSfHKBV2cTQ-fPDumuGLud_jjyRHNorcg_G6T0pR_-6Q3umNEVI9uluAHyqYseG45jSfclIYL9Z_XN9a8IqHEO8weGNs7z8ypsDXwXFe7Xbv_COC4wbzEaYyMT0MKA2--bH4DKk-pBm4GAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. Audited means the rule would have blocked; blocked means the file was prevented from running and is not proof of successful encryption.

---

## Query 4: Same-process rename burst converging on one new extension

**Purpose:** Detects one process renaming many files from at least three different original extensions to a single new extension across at least three directories within five minutes, the file-level effect of ransomware encryption that needs no malware classification. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Rename burst to .{{NewExtension}} by one process on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "One process renamed 30 or more files from several extensions into one new extension across several directories. Inspect the initiating process and command line, the SampleFiles and SampleDirectories columns, and the device timeline. Check Queries 3, 5 and 6 on the same device. Isolate the device if the process is unknown or the extension is unexpected."
adaptation_notes: "Summarize over a single table, scheduled 1H; hunting form uses Timestamp > ago(30d), the detection form uses ingestion_time() > ago(1h). Telemetry baseline: about 120,000 FileRenamed rows in 30 days with PreviousFileName, PreviousFolderPath and InitiatingProcessUniqueId populated on every row, so the predicate can match. Live result was zero. Near-miss analysis showed 16 five-minute groups of msiexec.exe renaming files to .rbf with at least 30 files and 3 original extensions, but in at most 2 directories, below the 3-directory threshold; exclude msiexec.exe and .rbf if you lower it. A synthetic datatable proved the predicate (a 36-file, 4-directory, 4-extension burst matches; a single-directory MSI-rollback shape, a single-original-extension burst and a 12-file burst do not). False-positive rate was not measured; Perception labelled it heavy-tuning and it measured zero hits over 14 days."
-->

```kql
let MinChangedFiles = 30;
let MinDirectories = 3;
let MinOriginalExtensions = 3;
let BurstWindow = 5m;
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType =~ "FileRenamed"
| where isnotempty(DeviceId) and isnotempty(FileName) and isnotempty(PreviousFileName) and isnotempty(FolderPath)
| where isnotempty(InitiatingProcessUniqueId) or (isnotnull(InitiatingProcessId) and InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime))
| extend WriterKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), strcat("pid:", tostring(InitiatingProcessId), "@", tostring(InitiatingProcessCreationTime)))
| extend OldExtension = tolower(extract(@"\.([^.]+)$", 1, PreviousFileName)), NewExtension = tolower(extract(@"\.([^.]+)$", 1, FileName))
| where OldExtension != NewExtension
| extend CurrentPath = tolower(replace_string(FolderPath, "\\", "/")), CurrentName = tolower(FileName), OriginalName = tolower(PreviousFileName)
| extend DirectoryPath = trim_end(@"/+", iff(CurrentPath endswith strcat("/", CurrentName), substring(CurrentPath, 0, strlen(CurrentPath) - strlen(CurrentName) - 1), CurrentPath))
| extend PreviousPath = tolower(replace_string(PreviousFolderPath, "\\", "/"))
| extend OriginalDirectory = iff(isempty(PreviousPath), DirectoryPath, trim_end(@"/+", iff(PreviousPath endswith strcat("/", OriginalName), substring(PreviousPath, 0, strlen(PreviousPath) - strlen(OriginalName) - 1), PreviousPath)))
| extend OriginalFilePath = strcat(OriginalDirectory, "/", OriginalName)
| where isnotempty(DirectoryPath) and isnotempty(OriginalDirectory)
| summarize ChangedFiles = dcount(OriginalFilePath), DistinctDirectories = dcount(DirectoryPath), OriginalExtensions = dcountif(OldExtension, isnotempty(OldExtension)), SampleFiles = make_set(OriginalFilePath, 10), SampleDirectories = make_set(DirectoryPath, 10), SourceExtensions = make_set(OldExtension, 10), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessUniqueId)
    by DeviceId, WriterKey, NewExtension, WindowStart = bin(Timestamp, BurstWindow)
| where ChangedFiles >= MinChangedFiles and DistinctDirectories >= MinDirectories and OriginalExtensions >= MinOriginalExtensions
| project Timestamp, DeviceId, ReportId, DeviceName, WriterKey, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, WindowStart, NewExtension, ChangedFiles, DistinctDirectories, OriginalExtensions, SourceExtensions, SampleFiles, SampleDirectories
| order by Timestamp desc
| take 100
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-K5ywDw6qOAm6FkOGFMuSFgu2tF2boR_qLmCkc8JFIj2Siut63m_fc5RkUZYTpMA-zggQm3c8PvfcG7lMtCwpOUze49_uzJqMnBOWeFVcVdZ5kRl9R_Za6WthNP5IaJoL-uxJO2V0kiZ_VWQXF1iBnYK8OFf65Ebqa8pfqYKcOBJP93-Y6EZ0qixl3lhVSzrBG6twiixetqZj-U-M5YPSuZlj9VmJ5VO6UxnxES_vSHs30X-L-Q1ZEsBKzsPCpVcljXbECyGvzejgZqfTOc5Y4WIxI3H0j5gkbOdd8DufJJEpp42ncuYXo_q8s3xHSJ3HAt76GhsHgrcWW0zl7lV4ZYqc7FvpY2SR_Ewrr6SHP2_r0PyuFdhmDMaKUdDUVVEMFVuYWwRgY78Dsn37iSUZ-AF_OwFbCHguPljlyf5CC0RBTaejR4FNhfM2k340SSqVH06SVDxKedYoe4MlqG51M0XwfnxYq-9N7M6bIl-nGzzypjBzsiNIrcz8CHYnk_Ho4x_jT092vuVDDlIxiCogvKb5V9vp9nex7-H55qhnN4J9UlnUqOfEiU6zNCtkRpcNDV1yMUUT_iT8bW-SMOTGBiOIbKxBpaKtxw2NgfsRrra2Fy0yq8pLCJiAvSd8POdMjB5CN1f4sg76HqtF4DghqqvGp2hrKvZDqhSk4-UdsbuxWlferjjonA6KMfDWqYcZXbv-ELNxdjUMrmlZF02_PwQ4aZ-99B7yekjvYS-OXI--eHPMXw9IR2DPTsNgT3Wrt5wYDY8NrAEPDVkbSLd33ZiUQQMdWA5GXFWW0qovJDbmUJ6ZSnd4WqSBewwMnfn-dGr0-xg61L1JVeuq6Siu4bQHNhJwBWLmzgpqsZXyFolGQ3RoFvtr7T6-9Z6N1Kk3mMpm1MPYndHDGNSlvb4s5ecRN0nncVgq3tHMWH-Wg54w-zhKW1p32wm2iE4MIqHzX5XeJmXLDzbrh-bERAt8rhainctpN5z6DRmCcHF476X1YOFK6djL6GoRpWAvc14cDS41MrS7YdLUqvGKjGojikatOBQwBFzE_sR-EaHsvNwelcj3ezn7j0Lw2HhHrG8GJKZya_FtK7JhSvdqaEuJ4HJqK6yQy6yasUu4op6Sh9yFq2zvxstXXKBfiGmI8NSaUkgvCpK4BvsbSyRytGDiCYL7Vw2vuwk7jA0hhYOZYuOSLGRmDY4ZWOuyhNu40jj6jgSQVJ4d8jcUwOwWdEc4CocjK8xUWKmdKecSiUo6s4vgG9RxgCbKndAGrhRBISukc2qqshDTsTjGCkkNn11VeDQo8YWsEdbM3RiEyYKsv1C-4GfBu_glAPfGy2UcyNWKCzAmEiiWyy4vV6vW4v8x-IoYTC2hYHW2ONPnNY7k8Pl-miiNGr-Txc-oAywdjPcbdt8DGxrAAtTiAaOqsqX9RHq6xlyA4Kyc4S4KQam8pQvKbkJbgJ2PycXBd98_Tz6hXChDCWOcU16_kCBO3mxGiXI86fgJUhpLcagc4-gHBJjN8NnYRqPdEIVhjLbiZkwyU6_WLWYNgRtqVjcaUYROw4rxNGXJcF5mpqhKbhos5i15yFPBj0S2M0ZbouxW_Ib3LOs_TcWzoPtchMCScFwM9S6gdKYAu7ElNQ2_WqAIa6VvtZlr5oolnf9BRp_ZT8o55khoBPCUpsHjQPzHZbPKz1TE4VxmyE9aK5-hgVKRQ3OZtPMhFFfzdYWMcccOAz859Lai1afVv1_UzQ7xDwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit shows the writing process, the converged extension and sample paths; installers, backup and archive tools can match if their rename pattern is broad.

---

## Query 5: Native ransomware alert with an impacted-device file burst

**Purpose:** Correlates a Defender ransomware alert (category `Ransomware` or technique T1486) with at least 10 files in at least 3 directories modified or renamed by one process on the impacted device within ten minutes of the alert. It covers extension-preserving or mixed-extension encryption that Query 4 cannot see. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Ransomware alert with file burst on {{DeviceName}}: {{NativeAlertTitle}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A native ransomware alert coincides with a burst of file changes by one process on the impacted device. Open the alert, review the initiating process and sample files, confirm whether Defender blocked or remediated the activity, and isolate the device if encryption is in progress. Check recovery inhibition (Query 6) and the SHA-256 sweep (Query 1)."
adaptation_notes: "Joins AlertInfo, AlertEvidence and DeviceFileEvents; scheduled 1H. The Perception rule required ServiceSource = Microsoft Defender for Endpoint and DetectionSource = Microsoft 365 Defender; that pair did not occur in the test tenant, so the hunt accepts ServiceSource Microsoft Defender for Endpoint or Microsoft Defender XDR and filters on Category or AttackTechniques instead. Telemetry baseline: AlertEvidence Machine/Impacted rows are plentiful, but the tenant had a single manual ransomware-category alert with no impacted device and no T1486-tagged alert in 30 days, so the live result of zero cannot exercise the join. A synthetic datatable proved the join and thresholds (a Defender for Endpoint alert and a T1486-tagged Defender XDR alert on devices with a 14-file, 3 to 4 directory burst inside the window match; a non-ransomware alert, a Sentinel-source alert, a burst outside the 10-minute window and a single-directory burst do not). False-positive rate was not measured; maintenance activity on the same device within the window can qualify."
-->

```kql
let MinImpactFiles = 10;
let MinImpactDirectories = 3;
let BurstWindow = 5m;
let AlertProximity = 10m;
let AlertDevices =
    AlertInfo
    | where Timestamp > ago(30d)
    | where ServiceSource in~ ("Microsoft Defender for Endpoint", "Microsoft Defender XDR")
    | where Category =~ "Ransomware" or AttackTechniques has "T1486"
    | where isnotempty(AlertId)
    | summarize arg_max(Timestamp, Title, Category) by AlertId
    | project AlertId, AlertTimestamp = Timestamp, NativeAlertTitle = Title, NativeCategory = Category
    | join kind=inner (
        AlertEvidence
        | where Timestamp > ago(30d)
        | where EntityType =~ "Machine" and EvidenceRole =~ "Impacted"
        | where isnotempty(AlertId) and isnotempty(DeviceId)
        | summarize by AlertId, DeviceId
    ) on AlertId
    | project AlertId, DeviceId, AlertTimestamp, NativeAlertTitle, NativeCategory;
AlertDevices
| join kind=inner (
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType in~ ("FileModified", "FileRenamed")
    | where isnotempty(DeviceId) and isnotempty(FileName) and isnotempty(FolderPath)
    | where isnotempty(InitiatingProcessUniqueId) or (isnotnull(InitiatingProcessId) and InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime))
    | extend WriterKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), strcat("pid:", tostring(InitiatingProcessId), "@", tostring(InitiatingProcessCreationTime)))
    | extend NormalizedPath = tolower(replace_string(FolderPath, "\\", "/")), NormalizedName = tolower(FileName)
    | extend DirectoryPath = trim_end(@"/+", iff(NormalizedPath endswith strcat("/", NormalizedName), substring(NormalizedPath, 0, strlen(NormalizedPath) - strlen(NormalizedName) - 1), NormalizedPath))
    | where isnotempty(DirectoryPath)
    | extend ImpactFilePath = strcat(DirectoryPath, "/", NormalizedName)
) on DeviceId
| where Timestamp >= AlertTimestamp - AlertProximity and Timestamp <= AlertTimestamp + AlertProximity
| summarize ImpactFiles = dcount(ImpactFilePath), ImpactDirectories = dcount(DirectoryPath), FileActions = make_set(ActionType, 2), SampleFiles = make_set(ImpactFilePath, 10), SampleDirectories = make_set(DirectoryPath, 10), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, NativeAlertTitle, NativeCategory)
    by AlertId, AlertTimestamp, DeviceId, WriterKey, WindowStart = bin(Timestamp, BurstWindow)
| where ImpactFiles >= MinImpactFiles and ImpactDirectories >= MinImpactDirectories
| project Timestamp, DeviceId, ReportId, DeviceName, AlertId, AlertTimestamp, NativeAlertTitle, NativeCategory, WriterKey, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, WindowStart, ImpactFiles, ImpactDirectories, FileActions, SampleFiles, SampleDirectories
| order by Timestamp desc
| take 100
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X62_bNhD_Vw76JKNKmvQRDNlSzEtS1NjSdUmGDqiLgJHONhuJdEnajpu5f_vuqLesNEGxfZs_ybzjPX734N1doESGwWHwVji5RDBCWZ2thEEQKRoHK-lmIBTIbC5ih8lOgksZI0xkinC9MNYFUfB5gWZ9ibeOBKXo4Eyqked_TVwWjmB_78exalFOpMHYaSM9_XlB_oUFvpcq0Ss6fZkVx0M25Z3RtzKTbu3ltUgn3iYSNFZAP382UhOd__0bVjMkh6SaonVSqysnMwwH8ArEVIf7s0Gb7wINi7vQCxPzra8QjoMzGRtt9cTBCU5QJWhgog2cqmSupXLjIIJepr9OzsdBR8GxcDjVhhz5SpfOK8jHAZDIoXMivrnEeKYkAWthJiyxXe6_-OFgHHRcsko7zOZuHeZOJ5Uqu8gyYeQXCqSZXmXiNrwkr60T2TyCS-lSjCpDBnC9LlBLyvtzoz9RhMrjKP-oZFAQGvLy7Ck4SLSnehU5pfa40lnq-UTwwQ2F_EgqRYCFOaGK4-lSJqhirI8fG88m76lylDmX6znmoJ-JeCYVIy5UAqWOc50W9FGR7iXgD4DupTTO84SsotGNSI12BCVrzjkArR6MRHmlG5PtOHTxp6JpFsxY3Yt_zsH1e7pE5ez3ldIwZiYPe1FHLPFMJ3IiGVwuGj45R25DyVal9EHaxZrvv6Xb2wSdUgW-E252v9SRkk4SRGpK7YUQsX_6omM1VIqh51SLNN1mLC3pIRAae7Ux_dePDQqPDeE3qOyjFkptA94b6dD8ilwvcjIJH2VwBNaZWDgCeSGTQwb3UczzgtlpOiLWXlc5UD9_m6vtUdelt9pkIqXkTzgg5JfTqV6hCQ3OUxHjVSG2DhqrHPPPZ8lTyg2yohbDIW-IqbKgo7d8Z9alWiOzKyKE5M3TJyybAe5YR3TrH74KpKfM2VbOGC6uC7PbAiLY8wCnqDqUAexsE_Ls3YH9loOe_Rv10HSs63X9-hZuF460LhWwbvk1Vr4L1Y2p1F43_1dH3edgp_tIc_7X5J-2LjzpXGA1dYdsjw9JrBfKhW2vCKy-UaLgbcMTAd_KuxEzZeKGMg5dWDeoCJ4R2wWZlmKpt2Jra45o_qh429qrGx2k_YWeh_gc57rZ1DkAPXVbZncP6VgTZir5jV6zbxR81Nen-qQ1ivjh56RIu-Zz1n2R6reqamr06Se8CydowDyCa6makDRmwEGde82EoOzrTJiiyvlmOJp8jXMWWr6pvZb2B-VeFx9CqeX6vxyh786URgiiJrg9RdUqnlaJ9NQAbQNmQSdoYyPnfIV2gmNtDKYEB0WqHo23do0wLsfEeibmZ9iVszD4IXhQLCUOUhTWUW35bcTSiFEfPoekkQlZMXGwNJPPGpy1WiFnAoPDHc_NsNpzoNhzWBXJpa4KmVQLdkFPPKe3eRdGDmK9RGPz3mvJ4525QctLhJqywkze0t5UUel1ic3aQ0NyyOA_eHuCFxALRd0dLOIuDCEmPxQZaxepo74PX9BoMHpldwliUSUboXveu7PVCxq7dndXp_Jmc0j_u1m72ZRy_4_dfxq7iUGCQ8XrkTrLrQoOD_aigLZI0ivSN7R30tH-7l4RjwskE-mFpGDM5HRWhqlsL3SclywR6CE1WK-OweGHfG8MPlJZYkwNgMOXFLVMN4eg7ln8Y9oLYlqLbBGxMpcmeWbFM8E7wOMisQu_z1HVyEeEzVLiKuet-lQlhdu59Z0lz46IrFETaTJ-DOiOqRPxOtXxTZkclBokif55TeTkkmCLilFccxJ7SpEectIMp_Q5SBZMKW52F45nGN8Ag7bkEEs1k9fSc4Z50A_y-Z8FXrwZ7jx7eQB2hTgv6fsDjjb6xZPM9W560D_cFac8dlAMil20Yh4lryWmCXHeBeWjRGzV54ZyxQ4tTRnBoTML3Hzc_APHh7OgxxEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit gives the alert, the impacted device and the process responsible for the file burst; the symmetric ten-minute window is co-occurrence, not proof of ordering.

---

## Query 6: Backup and shadow-copy deletion (recovery inhibition)

**Purpose:** Analyst-added pivot for T1490. The profile says Akira ecosystem activity *may* include inhibiting system recovery but supplies no procedure, so this hunt uses well-known Windows recovery-inhibition commands: `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog/backup`, `bcdedit` recovery disablement and PowerShell `Win32_ShadowCopy` deletion. A clean result is zero rows. A hit is generic ransomware or destructive-actor behavior and must be attributed to the affiliate or deployer, not to Storm-1229.  
**Severity:** High  
**MITRE:** T1490

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Impact"
title: "Backup or shadow-copy deletion command on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A command that deletes shadow copies or backups, or disables Windows recovery, ran on this device. Confirm whether it is an approved backup or imaging task, review the account and parent process, and check for ransomware indicators (Queries 1 to 5) on the same device. Isolate the device if the command is unexpected."
adaptation_notes: "Single table, NRT. Analyst-added: the source supplies no recovery-inhibition procedure, so the commands are standard T1490 tradecraft and not Akira-specific. Telemetry baseline: about 4.2 million process events in 30 days including tens of thousands of PowerShell launches, but zero vssadmin, wbadmin, bcdedit or wmic executions, so a zero result is expected in a quiet tenant and cannot be distinguished from a coverage gap without the synthetic test. A synthetic datatable proved the predicate (five destructive command shapes match; `vssadmin list shadows`, `wbadmin start backup` and `bcdedit /enum` do not). False-positive rate was not measured; backup and imaging software legitimately removes shadow copies."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete" and ProcessCommandLine has "shadows")
    or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
    or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete" and ProcessCommandLine has_any ("catalog", "backup", "systemstatebackup"))
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "ignoreallfailures"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Win32_ShadowCopy" and ProcessCommandLine has_any ("Delete", "Remove-WmiObject"))
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
| take 100
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTZPbNgz9Kxid1jOym6TpoTvTg7ObTD3T9CPrmRziTIaiYAs1RSoEZa_qOL-9oCjZm4_t5tBDD_WJBGngAe8B1CGzqsbsMnum9LZtQNkSuFKl20-1azoo0WAgZ-HCo3Y79B2QraigaJxkefa-FdsSb4P4uMYdafzdO43Mz3doA6_sB9hX6BEuXpDBXyUY_PQRVtmOWZU12Rne4irr4w5_vHJ1LdtfyCJUiuVuD-LBWwk2r7LJyoL8nP885r4m_S3xkqeY_7ciuz9k8W9m-U7ZDi5WmVZBGbdZZbn8r-iZS2vuOGDNQQUczZN7sRW6xJLCg9jGqKMC0KrCYAnWpaC0sc6jMmatyLQe-Z6gZD9GN43bo-cKjUmRo4tmz1XaTf65SK_Jfv_k3U1P0NVDBI3Ar4fKxkivsJYkpq9r-q34E3VIWD9A413cwpJqlPrVTQ6vsHE-LMockrDPq5hODnOtXWtD2oxZ5l_BksPCSsOoQHYznJ6vf3F054_SX741eI2sPTWx5aTL5lYZoXmqSqEPGtq5AGsp9PLx0x8fzWBZYUxmLQGAVccw35JXINwlcYDSgXYUOqhVbGZt2hJPTW03MFw79XvRBuC2aQwhC-fRucZSeM6BHYSKGCopA7Qs53uhdbq1bm9BqIr9eHI0PQ8O0ClHvoRxDqRJg8Pw4Rxis8K5E4dzsRef3B9a4bsk9xwGUZ_hl8RRrrVMoySVKL-bKD_4XEynaTeDOWiDyoobbk0AyfEv9A68QJsJK8qgD0sK5s7oFAq-OjmHXEGWh8NZP8cjFJ1Y7qjoeBxd_8_4f43xtUd56qzuFvYl2TYgZ5eP8oxsQL9T5mfX-mTp-btBQSIVF_Iq2lQjrVcylzfOR_OiboQWOagpeFyirixJAPHxJut5zd7m_cStJQ9JcK4jTI5qOCkqVCoMVeGhcHLWRNZEHak-UldZDyXhLyjKwUvOwk_PatmrcwZXzq7J1_HlDvJ4A_X1kIuqES3sRITFSfNUq00UUVC8FW_iAffiDUV1vbB7ChrlIxtNmnB5b9MV6m2vY4HArt7LHVFlSUKw8wwXf8inRczlMQQHP0wSyihxeUtGpAt2RoraHyQb0LrfjUUS4K3F20aGO5aRSQEizFzjmiwNNX1zGKzLrokd_VLpKo3fZF6ULwhNKTcP2fgWnL53ZHkUIfCcGeUrKPgWj2-PfwMgivCXWQkAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit is a destructive recovery command; sequence it against Queries 3 to 5 on the same device to decide whether encryption followed.

---

## Query 7: Tor client or onion-service access

**Purpose:** Analyst-added pivot for the profile's Tor-hosted leak and negotiation infrastructure (T1583, T1090, T1102). Finds network connections to `.onion` hosts and Tor client processes. Tor use alone is not actor-specific; the profile says to require additional ransomware evidence before attribution. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1090, T1583, T1102

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation pivot; union of network and process tables and a weak, non-actor-specific signal, so not suitable as a custom detection. Tested: live result zero over 30 days; baseline showed about 1.5 million network events with about 247,000 carrying a RemoteUrl, zero .onion hosts, two rows mentioning torproject, and zero tor.exe launches. A synthetic datatable proved the predicate (an .onion URL, tor.exe and a Tor Browser Firefox launch match; an ordinary URL and an ordinary Firefox launch do not). Name- and path-based Tor detection misses renamed or bridged clients; DNS or proxy logs can add coverage."
-->

```kql
union
(DeviceNetworkEvents
 | where Timestamp > ago(30d)
 | where RemoteUrl endswith ".onion" or RemoteUrl has ".onion/"
 | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceNetworkEvents", Detail = RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where FileName =~ "tor.exe" or (FileName =~ "firefox.exe" and ProcessCommandLine has "Tor Browser") or FolderPath has "Tor Browser"
 | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Source = "DeviceProcessEvents", Detail = ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine)
| order by Timestamp desc
| take 100
```

**Expected results:** 0 rows in a clean environment. A hit shows the device and the initiating process; confirm whether Tor use is sanctioned and whether it coincides with Queries 1 to 6.

---

## General Tuning Notes

1. **IOC refresh.** Query 1 uses 20 of 1,074 catalogued hashes and operators rotate binaries. Refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and re-run in the Sentinel Data Lake for retrospective coverage beyond the 30-day Advanced Hunting window.
2. **ASR deployment.** Query 3 only has signal where the advanced ransomware protection ASR rule runs in audit or block mode. Confirm rule deployment before relying on it.
3. **Perception's detections.** Three T1486 detection proposals were kept (Queries 3 to 5) and re-tested in Advanced Hunting; none of Perception's reported measurements are repeated here as tested claims. Query 5 was widened (alert source filter) because the original filter pair did not occur in the test tenant.
4. **Deferred behaviors.** Perception deferred one proxy-routing candidate (T1090) for lack of an independent malicious-use basis; Query 7 is a weaker, analyst-added substitute. Infrastructure acquisition, malware development, negotiation services, extortion/payment handling (T1657) and recovery inhibition as a source procedure were not given candidates because the profile supplies no victim-side observable. Perception proposed 3 detections (3 kept, 0 dropped, 1 deferred); 2 analyst-added pivots and 1 IOC sweep were added.
5. **Telemetry gaps.** Linux and ESXi hosts without Defender onboarding are not covered; the profile says payloads target virtualization environments. Add hypervisor and backup-platform logs to the retention plan.
6. **Custom detection readiness.** Queries 3 to 6 are `cd_ready: true`. Restore the detection-form time predicate (`ingestion_time() > ago(<frequency>)`, or none for NRT) when promoting, and run each for 14 to 30 days against real data before saving: false-positive rates were not measured.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-1229* (Defender TI catalog; public URL not supplied)
- MITRE ATT&CK — [Data Encrypted for Impact (T1486)](https://attack.mitre.org/techniques/T1486/)
- MITRE ATT&CK — [Inhibit System Recovery (T1490)](https://attack.mitre.org/techniques/T1490/)
- MITRE ATT&CK — [Proxy (T1090)](https://attack.mitre.org/techniques/T1090/)
- Companion files: [`queries/threat-intelligence/2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md`](../2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md)
