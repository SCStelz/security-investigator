# Infostealer Hunting Campaign — PXA Stealer, Eternidade, CrystalPDF & macOS Stealers

**Created:** 2026-02-07  
**Platform:** Both  
**Tables:** DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceEvents, DeviceRegistryEvents, SecurityAlert, EmailEvents, EmailAttachmentInfo  
**Keywords:** infostealer, PXA Stealer, Eternidade, CrystalPDF, svchost masquerade, pythonw, DLL sideloading, process injection, certutil, AutoIt, credential theft, ClickFix, VBS dropper, WhatsApp abuse, scheduled task persistence, registry run key, obfuscated python, Telegram exfiltration, data staging, ZIP archive  
**MITRE:** T1036.005, T1055, T1574.002, T1059.001, T1059.006, T1053.005, T1547.001, T1140, T1560.001, T1567, T1071.001, T1204.002, T1082, T1555, T1555.003, T1539, T1005, T1070.004, T1218  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)

---

## Overview

This hunting campaign targets TTPs documented in the Microsoft Defender Security Research blog post:  
**[Infostealers without borders: macOS, Python stealers, and platform abuse](https://www.microsoft.com/en-us/security/blog/2026/02/02/infostealers-without-borders-macos-python-stealers-and-platform-abuse/)** (February 2, 2026)

### Threat Summary

| Campaign | Delivery | Key TTPs |
|----------|----------|----------|
| **PXA Stealer (Campaign 1)** | Phishing email → ZIP → Python payload | Python renamed to `svchost.exe`, DLL sideloading, registry persistence, Telegram C2 |
| **PXA Stealer (Campaign 2)** | Phishing email → redirect → MSI/payload | `cvtres.exe` injection from fake svchost, process hollowing, certutil decode |
| **Eternidade Stealer** | WhatsApp worm → VBS → batch → PowerShell | AutoIt script, MSI installer, PowerShell downloaders, WPPConnect abuse |
| **CrystalPDF** | Malvertising/SEO poisoning → fake PDF editor | Scheduled task persistence, browser credential theft, C2 connections |
| **DigitStealer** | Fake DynamicLake DMG (macOS) | curl exfiltration, credential/wallet harvesting |
| **MacSync** | ClickFix Terminal paste (macOS) | Fileless execution, curl + base64 pipeline, osascript |
| **Atomic Stealer (AMOS)** | Fake AI tool DMG (macOS) | AppleScript automation, Keychain theft |

### MITRE ATT&CK Coverage

| Tactic | Techniques Covered |
|--------|--------------------|
| **Initial Access** | T1566.001 (Phishing Attachment), T1204.002 (Malicious File) |
| **Execution** | T1059.001 (PowerShell), T1059.006 (Python), T1059.005 (VBScript) |
| **Persistence** | T1547.001 (Registry Run Keys), T1053.005 (Scheduled Tasks) |
| **Defense Evasion** | T1036.005 (Masquerading: Match Legitimate Name), T1055 (Process Injection), T1574.002 (DLL Sideloading), T1140 (Deobfuscate/Decode), T1218 (Signed Binary Proxy Execution) |
| **Credential Access** | T1555.003 (Browser Credentials), T1539 (Steal Web Session Cookie), T1555 (Credentials from Password Stores) |
| **Discovery** | T1082 (System Information Discovery) |
| **Collection** | T1005 (Data from Local System), T1560.001 (Archive via Utility) |
| **Exfiltration** | T1567 (Exfiltration Over Web Service) |
| **Command and Control** | T1071.001 (Application Layer Protocol: Web) |
| **Defense Evasion** | T1070.004 (File Deletion) |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Renamed Python Binary Masquerading as svchost.exe (Process Activity)](#query-1-renamed-python-binary-masquerading-as-svchostexe-process-activity) | Investigation | `DeviceProcessEvents` |
| 2 | [Renamed Python Binary Masquerading as svchost.exe (Network Connecti...](#query-2-renamed-python-binary-masquerading-as-svchostexe-network-connections) | Investigation | `DeviceNetworkEvents` |
| 3 | [Broad Process Masquerading Detection — FileName vs OriginalFileName...](#query-3-broad-process-masquerading-detection--filename-vs-originalfilename-mismatch) | Detection | `DeviceProcessEvents` |
| 4 | [svchost.exe Running Outside System32 (Location Anomaly)](#query-4-svchostexe-running-outside-system32-location-anomaly) | Detection | `DeviceProcessEvents` |
| 5 | [Process Injection — cvtres.exe Spawned by Fake svchost.exe](#query-5-process-injection--cvtresexe-spawned-by-fake-svchostexe) | Investigation | `DeviceProcessEvents` |
| 6 | [DLL Sideloading — Unexpected DLL Loads by Renamed Processes](#query-6-dll-sideloading--unexpected-dll-loads-by-renamed-processes) | Investigation | `DeviceEvents` |
| 7 | [certutil.exe Decoding Payloads](#query-7-certutilexe-decoding-payloads) | Investigation | `DeviceProcessEvents` |
| 8 | [Renamed AutoIt Binary Executing Scripts](#query-8-renamed-autoit-binary-executing-scripts) | Investigation | `DeviceProcessEvents` |
| 9 | [Obfuscated Python Script Execution](#query-9-obfuscated-python-script-execution) | Investigation | `DeviceProcessEvents` |
| 10 | [Registry Run Key Persistence](#query-10-registry-run-key-persistence) | Investigation | `DeviceRegistryEvents` |
| 11 | [Scheduled Task Persistence (CrystalPDF & PXA Stealer Pattern)](#query-11-scheduled-task-persistence-crystalpdf--pxa-stealer-pattern) | Detection | `DeviceEvents` |
| 12 | [Encoded PowerShell Downloading Payloads](#query-12-encoded-powershell-downloading-payloads) | Investigation | `DeviceProcessEvents` |
| 13 | [VBS/Batch Dropper Chain (Eternidade Stealer Pattern)](#query-13-vbsbatch-dropper-chain-eternidade-stealer-pattern) | Investigation | `DeviceFileEvents` |
| 14 | [Malicious PDF File Extraction (PXA Stealer Campaign 2)](#query-14-malicious-pdf-file-extraction-pxa-stealer-campaign-2) | Investigation | `DeviceProcessEvents` |
| 15 | [Sensitive Data Staging and ZIP Archiving](#query-15-sensitive-data-staging-and-zip-archiving) | Investigation | `DeviceFileEvents` |
| 16 | [Browser Credential Store Access](#query-16-browser-credential-store-access) | Investigation | `DeviceFileEvents` |
| 17 | [CrystalPDF C2 Network Connections](#query-17-crystalpdf-c2-network-connections) | Investigation | `DeviceNetworkEvents` |
| 18 | [System Discovery via WMI or Python](#query-18-system-discovery-via-wmi-or-python) | Investigation | `DeviceProcessEvents` |
| 19 | [Suspicious Path/Directory Deletion (Evidence Cleanup)](#query-19-suspicious-pathdirectory-deletion-evidence-cleanup) | Investigation | `DeviceFileEvents` |
| 20 | [Known C2 Infrastructure (IP Addresses)](#query-20-known-c2-infrastructure-ip-addresses) | Investigation | `DeviceNetworkEvents` |
| 21 | [Known C2 Domains](#query-21-known-c2-domains) | Investigation | `DeviceNetworkEvents` |
| 22 | [Known Malicious File Hashes](#query-22-known-malicious-file-hashes) | Investigation | `DeviceProcessEvents` |
| 23 | [Phishing Emails with Infostealer Payloads](#query-23-phishing-emails-with-infostealer-payloads) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 24 | [Multi-TTP Infostealer Scoring — Devices with Multiple Warning Signs](#query-24-multi-ttp-infostealer-scoring--devices-with-multiple-warning-signs) | Investigation | `DeviceProcessEvents` + `DeviceRegistryEvents` |


## 🔴 HIGH-PRIORITY QUERIES — Svchost Masquerading & Python Abuse

### Query 1: Renamed Python Binary Masquerading as svchost.exe (Process Activity)

**MITRE:** T1036.005 (Masquerading: Match Legitimate Name or Location)  
**Purpose:** Detect a Python interpreter (`pythonw.exe` or `python.exe`) renamed to `svchost.exe` launching child processes. This is the **primary PXA Stealer indicator** — the article describes the Python interpreter masquerading as `svchost.exe` to evade detection.

**Why this matters:** Legitimate `svchost.exe` is always located in `C:\Windows\System32\` and has `OriginalFileName = svchost.exe`. A Python binary renamed to `svchost.exe` will retain its original `VersionInfoOriginalFileName` of `pythonw.exe` or `python.exe`.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "PXA Stealer: Python masquerading as svchost.exe on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "High-signal detection. Minimal adaptation needed — already returns row-level events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Python interpreter masquerading as svchost.exe — child process activity
// Source: Microsoft Security Blog - PXA Stealer Campaign 1
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName endswith "svchost.exe"
| where InitiatingProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe", "python3.exe")
| project
    Timestamp,
    DeviceName,
    AccountName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V32_aQAz-V6x7AolRoLQPPEyivwTS6NBA06Slqm4XQzwld-zukjai_O_zkVBoN5D2PoQQ8dmf7e8-O2uhZYZiIL5g-BPDtPSJ0XBFWtoSJtL9ytHKmPQSpANXqMQ438ZnhMbUGoXOwVB5KsiXTdESwbuc47NnyLMzGOXaD3aYpD3alUX-hewEcJT3Ot0-qITSGFZ1ElkniTTDzkxuFQ5gQsoaZxYeZqhyy8dwlZolfIDptyHMPMqUc13LbCVpqaEb6RssSGFd-W2B2rtIv8BTgha5wCU6T0Y_esqw0YSPIJem0esnzb3TWJMn6dm3RrmjFO-ZO0AduyfyCUTioJ1InIj9itZxvrFemM-Wlkx6-gqXSPcodQmNSKy2BD5VcC3YGd4_n1eGbbHM209UPtLAnzm34zzT0KqeKxZCltowVMrwVR1YjrZ59NykMdqp9MkxjxPNHgu5NlkmdfyJ9M7lXcQfWY8GzkbD3sUlS9TmKd6gU5ZW4a5ZqDcsSeVB_k2ojQPuwVjYM98EW8-MN2_0m8pcs3hZ2G8kjK4N84Qc8NcnyGbKwowdSpV0TEp6zlMPQXCU1pNKEeJt0T-wCv_HoeIasZBxQAnNcuNt5iIk9XPyaVgBB4W8zuwpSD5er_dS2mx2gP_ZrdhdWOQIrcqxnpDOPTox6Pb7nZbY4hYyHfEiY2Ov3-7U3M2wwLDImDhunvJsR-q19Lg0ttwyukDt8LaQYZ7YISNvcY4q0cQJGfC7mHc755ftTudCPLQErzmG5DAKA2Z08FjX1nm5Cpc_kYFUFDvncXxHmMbsuRYjbvO-ek3sr1tsuA03ZOZ513ub4-Zh8xuAsKBnTgYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Indicators of Compromise:**
- `InitiatingProcessVersionInfoOriginalFileName` shows `pythonw.exe` but `InitiatingProcessFileName` is `svchost.exe`
- `InitiatingProcessFolderPath` is NOT `C:\Windows\System32\`

---

### Query 2: Renamed Python Binary Masquerading as svchost.exe (Network Connections)

**MITRE:** T1036.005, T1071.001  
**Purpose:** Detect network connections initiated by a Python interpreter disguised as `svchost.exe`. PXA Stealer uses this to communicate with C2 and exfiltrate stolen data via Telegram.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "CommandAndControl"
title: "PXA Stealer: C2 connection from Python-as-svchost on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Row-level network events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Network connections from Python masquerading as svchost.exe
// Source: Microsoft Security Blog - PXA Stealer Campaign 1
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName endswith "svchost.exe"
| where InitiatingProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe", "python3.exe")
| project
    Timestamp,
    DeviceName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_aMBD-Kyc_UYlS6Ngm8TCphVVFGh0q2TRpVJXnHMltic3sCzRi_PddIBllGn0fD8g-f77v7vOX2yirc1QDdY_VIoZpyamzcE1W-xImOvws0OuYbAI6QFiZ1AXu4BNC6w557fwPGDpr0TA5G85UW1UXygifWLJeXMBtYXkADdYcsLDwLm_48tNEcytZZq7wBgcwIeNdcAuGGZrCE5dwnbkEzmH65QpmjDpDD0OdLzUlFnpzO8IVGaz536_QcpjbX7BO0SMIG4aqmkemHFtn8A504lqX_fTsABpbYtIs2Kl3BkO4oQzvRC1AG4c1cQpz9bxg9cLdz-iD8I3twn30lIjM2Z90qQ6P2pbQmqvlTpb1Pl0bmsDf-1f7wK7YpXffRdq5BflF0k5gkaG939cqCEsdONnUyXOXxeinmtNTiBdaO3Vl6PJc2_gD2QZyj7ljHE-PtlPn-SjwyWf1XhKxMy4T4_kiwxEG42lZPanYb4QsioD9h_loX4o4_lsJurEhWUa_9HLNQ0whKSgI4tiPnSOrFQEDcEry54QgzwtLRvLCzhfDS5D2AJ8WlLGvwoFdhhZizRpWpCHCDBOv8440UCXkiDirPshnJIMqz6H45x_OuQ7ndW0gJ5vN4aG32yblfy3KwqNMBmvKsZ2QLRiDGvT6_W5b7epa6exWZoMEL_udbt3wDFdYzQbpVmYaFXmjxFDYEuerg9p6VzaW-cV-56Cc2GOEJrUknJLzq4p63VdvOt3uazmW9duerHvqoa1kkAjDCBc70UQ9QW_qaFQuqyecaJOKs1UDHsc3hFksyI26FeHu9qP38GRqK12FqxBQhif7ArcP29-pnwcLogUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 3: Broad Process Masquerading Detection — FileName vs OriginalFileName Mismatch

**MITRE:** T1036.005  
**Purpose:** Detect ANY process where the `FileName` doesn't match the `VersionInfoOriginalFileName`, indicating a renamed binary. Catches not just Python-as-svchost but any masquerading attempt (AutoIt renamed, other LOLBin abuse).

**Tuning Note:** This is a broad query. The exclusion list filters common false positives from legitimate software updaters. Review and expand the exclusion list for your environment.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregates by CurrentName/OriginalName/SHA256 with `summarize count()`. Broad detection that requires per-environment tuning of exclusion list. Better suited as a hunting query; use Q1/Q2/Q4 for targeted CD rules."
-->
```kql
// Hunt: Broad binary renaming detection — FileName vs OriginalFileName mismatch
// Catches Python-as-svchost, renamed AutoIt, and other masquerading
DeviceProcessEvents
| where Timestamp > ago(30d)
| where isnotempty(ProcessVersionInfoOriginalFileName)
| where isnotempty(FileName)
// Normalize: strip paths and compare base names
| extend OriginalName = tolower(ProcessVersionInfoOriginalFileName)
| extend CurrentName = tolower(FileName)
| where OriginalName != CurrentName
// Focus on high-value masquerading targets
| where CurrentName in~ ("svchost.exe", "csrss.exe", "lsass.exe", "services.exe",
    "smss.exe", "winlogon.exe", "explorer.exe", "taskhost.exe", "conhost.exe",
    "rundll32.exe", "dllhost.exe")
// Exclude legitimate svchost
| where not(FolderPath has "\\Windows\\System32\\" and CurrentName == "svchost.exe" and OriginalName == "svchost.exe")
| summarize
    Count = count(),
    Devices = make_set(DeviceName, 10),
    Users = make_set(AccountName, 10),
    SampleCommandLine = take_any(ProcessCommandLine),
    SampleFolderPath = take_any(FolderPath),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by CurrentName, OriginalName, SHA256
| order by Count desc
```

---

### Query 4: svchost.exe Running Outside System32 (Location Anomaly)

**MITRE:** T1036.005  
**Purpose:** Legitimate `svchost.exe` ONLY runs from `C:\Windows\System32\`. Any instance outside that path is highly suspicious — could be renamed Python, malware, or another masquerading binary.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "svchost.exe running outside System32 on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "High-signal, low-FP detection. Row-level events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: svchost.exe executing from non-standard locations
// Legitimate svchost ONLY runs from C:\Windows\System32\
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "svchost.exe"
| where FolderPath !has "\\Windows\\System32\\"
| where FolderPath !has "\\Windows\\SysWOW64\\"
// Exclude WinSxS servicing paths (legitimate during Windows Update)
| where FolderPath !has "\\WinSxS\\"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessVersionInfoOriginalFileName,
    ProcessVersionInfoProductName,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UTW8aMRD9K1OfQKKEEJIDUiuhfAgkEqJCG1XdqHK8A-vKa2_9QVhR-ts7DruFwCW9FonDjp_fjN-8mTXTPEfWZ24pMuN8G1cIn4LWUi9gEryTKcK0dB7zsy40xkZwL42GgTY5V2WTtdjPgLac4coTy8kJDIP2fdino78IPhLOrclBG_3eea5TblNQFaFLNN0d40J6mXOPNQFM7sZfwQbttpcv-0nyIHVqnl2S1HUlSaKvcCkF3lsj0LnrJWpPlL_gOUOLQLnRxTTfiR0bTfgIfGEa3V7W3IFupMI7EgM-_IZkX4-E7YGMStHec5_Bu4w7AlLyXUWvakr-9eLD5OGiV18kOa5XQgXSn1DT1RQcWnpj1LEgGgcNtZMrDTYeVHzwuUgp2nxDeiLelVpY8wOFTzTQb0ZSUZ_yorX93iocFaoCAyEMNXsvUktYf_5NWgWq9lyaPKf-j6XG1wdf0Drq0kjPzcTKhdRcHVAeAymSBrFfxUiTKjwarkIfcByfH9Z5hDiueDocdM8vyP42KLxCJ6wsosNoCI5d_DIGb3Nym0arJMPGCREIphpBn3H_0naQDjK5yFQJLriC_GACtTN0O6c9oH6oFJ4QLMaxTuG-9JnRLaBZfeYWW2AscG08eYJiLo4uT6NxnkhrW7bpPVyh9TPp1eFWsNVWMIdbgdbBer1zx2ZTs_xPsswtUliLcqRvpQ4eHeuf9nqdFpPa02ByNTTBUrDba3eq909xiVb6kh5PWWXIa2EuSYSFsfHgCueoHV4veTQ0AXLpLc5QZFpSQiL8xmannbOLdqdzzh5bjDYbUdI1GU1Km5MQ6yo6K4vYtVsuMnIqq8Gj9EaiSgm5ZkPS_W678nctYxt6hhs4h7TEvQ24edz8AZhd9pYaBgAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🟠 PROCESS INJECTION & DLL SIDELOADING

### Query 5: Process Injection — cvtres.exe Spawned by Fake svchost.exe

**MITRE:** T1055 (Process Injection)  
**Purpose:** PXA Stealer Campaign 2 uses `cvtres.exe` (Microsoft Resource File To COFF Object Conversion Utility) spawned by a fake `svchost.exe` that is NOT in `System32`. This indicates process injection or hollowing.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "Process Injection: cvtres.exe spawned by fake svchost on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "High-signal, very specific detection. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: cvtres.exe spawned by svchost.exe outside System32 (process injection)
// Source: Microsoft Security Blog - PXA Stealer Campaign 2
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName == "cvtres.exe"
| where InitiatingProcessFileName has "svchost.exe"
| where InitiatingProcessFolderPath !contains "system32"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessVersionInfoOriginalFileName,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UXW_aMBT9K3d-AolRyugekDqJ0SKQ1lKVbJq0VJPrXMjdEpvZTlrE-O-7LqGJ-jHteXnL9f0459xjb4WWOYqhuLJGoXMw0z9QeTIa4qLfOx6AKr1F18V7hMVa3mlM4HYDE_kTwZUqNc6HM9ERvwq0mwjvPXc7OoJpof2wWe3q6kYhmMI7Srj5xnnM3_Whta6g0AFKO9bccGEKq3AIF6SscWbpYYGqsOQ38DEzK3gLV19HsPAoM7Qwlvla0kpDP9ZnWJLCiuF5idq7WP-GuxQt8pQVujDlu6ccW234AHJlWv1B2q6TJpThJQsFp6cQi5pULOqcmSZP0nO_atJjUSodVzVI_73MZAnaK-lTeKOM9pL0Q3mlz76WNQrixBr4ixi480y4s__f8w2jq8BIKcPraEQO2A6_jzOrQIVlbPJc6uQT6UPmqyxfPX_a-lnGPwz5gtbximZ6aeaWVqRl9mTuYjrqn7xnG9oiwzN0ytI6bDVY-0VbQOHQNf3Zqo11je7BbA8yQWRgPJ9MYH4bJIex0eUeDnz2lLH_2k1vS1g-uRvgU-mBHFzOI7bbo9O7EKUUbJ6Qkp7BPDM-GAupyTJzx1J0mVzg4CPy2YtX9rXr1gQE3HW7rR2y2x3a_reiLS3y26TVZqYvSBdcJIbHg0GvI0h7tKXMpgycg_1Bt1eJsUCGyyhZiRwTKvKDSmMeujI2HJzhErXD81IGXpyQE-sSoUo18UBu-E1Ex72TE3HTEfzocDsuoeBto8PptopGm3XY54VUKd8BcUieJRPCLOHMrZiyLJf7l7rendgxBTdyDvnN9bbA3c3uD4fa-dHRBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 6: DLL Sideloading — Unexpected DLL Loads by Renamed Processes

**MITRE:** T1574.002 (Hijack Execution Flow: DLL Side-Loading)  
**Purpose:** Detect processes where a renamed binary loads unexpected DLLs, a technique used by PXA Stealer for defense evasion.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "DLL Sideloading: Renamed {{InitiatingProcessVersionInfoOriginalFileName}} loading DLLs on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Remove `| take 200` for production CD. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: DLL sideloading — unexpected DLL loads by processes with mismatched names
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ImageLoaded" or ActionType has "DllLoad"
| where InitiatingProcessVersionInfoOriginalFileName != InitiatingProcessFileName
| where isnotempty(InitiatingProcessVersionInfoOriginalFileName)
// Focus on known masquerading patterns
| where InitiatingProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe", "Autoit3.exe")
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UUW8TMQz-KyZPnVRtXelAqjSkat3USt2YaEFI3DRld24vcOccia_dqfS_47R366YxEDyRt9ifP9uf46wV6RxVXw0nE5iaBDOrE0MLiMpu57gHHwnvC4wZEwiIiXg93FXwAUNcAtfOxug9etVW30t01QzvWeiOjmBUEve3Uf45b_mUN2t4i4YPVoZTyI3PNcepwEI-H9EQlybG8yUSy-0HrFJ0CMKMno2lWzY5tg7gHeiFbXV76cEeNIgDYlYVCKenEKlxrhcYOsIkUmDdY0CqvSCGWRb8kdqTjMmw0SwJ69Y_ofMSNaa5fe_MwpDOLkyGV1IuvDp9jm-cj4r3ZBnzgqvW37BLZ6LyhY1LD5bgG9kVQa59GMNO60IzoyP_j9WLBreaKmhFqqg4tbQ6xHuMVBsaw_4-KNkafr0zbDWXSX6VAUcEcmYyFc86L9q7-26KIUtt2EtfG5oqmqvNEnTXmtPa8KKuL_r_yPAbLV4KObN5rimZGGog09Gge_JGtsGVGQ7Rx84UobWwYsgiyOMnvp2JBlcv052kdFW9DE83xLcFJ-EpGZkvlD7AK7j-PIApo87QwVxecIJzJI-ASx1aOZQ6go9nhrNfbHn_YY_X67-RY7OBZp9DbeH5rdf7mW42Td7_QYC5Q4mguBrTpaGS5a_qH_d6nbYyJOux1NnIlk6M3d5hp657ikt0hispWuoyZd40dKYZF9ZV2262qc53mQSQG3Y4a0oUwi9qdnzyVlg7XXXTVvJlCaWEmSC1pYBY19bw8oXzUsepvCXVgMfJhcEsEeRajaznq_qzfpBabaQNPxA15ddlV-LmZvMT0g0OsdQFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceId`, `ReportId`.**

---

## 🟠 DEFENSE EVASION — CERTUTIL, AUTOIT & LOLBin ABUSE

### Query 7: certutil.exe Decoding Payloads

**MITRE:** T1140 (Deobfuscate/Decode Files or Information)  
**Purpose:** PXA Stealer uses `certutil.exe` to decode obfuscated payloads. Hunt for certutil decode operations, especially those targeting non-certificate files.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "LOLBin: certutil decode/download on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Row-level events. Low FP in most environments. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: certutil.exe used to decode payloads (LOLBin abuse)
// Legitimate use is rare outside PKI administration
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-decode", "/decode", "-decodehex", "/decodehex", 
    "-urlcache", "/urlcache", "-f ", "/f ")
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FolderPath,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_aMBD-Kyc_gZRCqdgekDaJlVag0Q0JHiYtVeU6F3JTYme2Qxux7LfvDEkpq_YDxhO-u-_zfXefsxdaFigmQqH1lad8gM8IM1QmIb2FlaxzIxMnIvGzQltv8Nlz8XAI80r7CZyhKocJeANJQCOULRZ6y6_LT6RBPnJFP9aMXuKWPBXSH1BADqy0CKbyjhi6-rwAmRSkyXkrPRkd6xnuSOHKGoXO3exQexfrX_CUIQO5V3Sh7oFZsdeHjyC3pnc1zvqnolvK8QurhQ-_IT4THItTVXvDtSkKqZMlaYRMugepa-jF4uIoLhYRUwxfH9pMhs9nye6sgX9cVdlcSZV1DOfHixTaePhzaL205gcqf8RvWJzzsiij4_k4k6CpDUyVMryYV5G3ctrEQvMGeLZ625Z04_lX_i3FrckTtCvpszawnk-v3r1ns9gqxxk6ZakMW2HLrL5NYe1R5mjDyt25dU6uMY9p5RQbI3kx0OBgNkiNfQG9VJd49IeLAF2JimSe1-Azw67y0m4xCABt9EWAUkqBGlKW6gbcZ2jHb8jn4QkcbTr5-5JhYp50aASMhv3-NPOmgceaI6-G3jQd6f-gPrXIr1qreqHvSFcenZiMxuPLSJD2aHcyn5vKcvBqPLhsda1xh5Z8zaIKTKgqOsHXTL01NiRmmKJ2eLOTLsiPREHe4gZVpokvZMLvYjMajS_FfST4ITMdQygYjrVwdt9GN3UZFnPHL4RdJ7riRXJLmPNXabIXc-MOkz9c221GNCzBTZ1D_lp5W2Fz3_wBlzhHIeoEAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 8: Renamed AutoIt Binary Executing Scripts

**MITRE:** T1218 (Signed Binary Proxy Execution)  
**Purpose:** Eternidade Stealer campaign uses a renamed AutoIt interpreter to execute malicious `.log` scripts. Detect AutoIt binaries running with non-standard names.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "Renamed AutoIt Binary: {{FileName}} (original: AutoIt3.exe) on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Row-level events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Renamed AutoIt interpreter executing scripts
// Source: Microsoft Security Blog - Eternidade Stealer via WhatsApp
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessVersionInfoOriginalFileName == "AutoIt3.exe" 
    or InitiatingProcessVersionInfoOriginalFileName == "Autoit3.exe"
| where FileName !~ "AutoIt3.exe" or InitiatingProcessFileName !~ "AutoIt3.exe"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessVersionInfoOriginalFileName,
    InitiatingProcessFileName,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUU_bQAz-K949gVQKdN00VWJSgaJWGgOt1fawoul2cRNPiS-7uxSqLvvt89EE2KBI29vyECU--7M_-zuvFesC1UB9wPiRwLAKdhLgmFi7FYxu0FSBOIWpcVQGrzrqe4VuNcObIFH7-zCuOAzgj3DigK50KG_AOwy_wZizhE1t5QwO4JyMs94uAkzFzVFYwXFuU9iDkQQzJTpBmAbUuUAtScOnTAc_LMs5n-KSDF46a9D70RI5Qv-A6wwdSgUp-kCWvwQqcGcX3oJO7U6vn-3eOzWxH9F58Zzwwl44SoV6fkY5vhdGcHQEc7Vh9bIrVOYK5gzyWAcTpkA6UvsbIGqB7uu4c3rx81G2p_I84x9BS2e_oQmbOmdC3wddlJ3N_6ZrMboxDI2xMsMHlha-_bV5gu5Sh6wxNFWc2KLQnLwjxt8PnmlD47iV0bbzf4B8XN50POy9ei0SdlWOp7iRo6CKkJ8Qm5GeaUoZKo8eNLjtEg-2UTlCoXMyZCsP3SjjRvJdaXuQkbTBX-P1IoF1FXO8GtcUMmDLezIqTrRLICbzXSk2FhNmFPKt13QA63XbjbqGHdt0aAAPpLELlsXvfvx13YL_N61YOJTtw2Y14XNiyeHV4LDfP-io2xKWOh_LWhFjr989aMhNcYlxrQgzKZmqomV9ogOm1sWDU1wgexwtdRSZOBQUHM7QZEySUAA_q9lh7_CNuuoo2TMCJyEUFWc5nq4b62xVximda5OJ7FTrPEnOCPNEPNdqbP3tXbtN285C1ULBD71H2arBVVhf1b8Ab9BxdJsFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "Eternidade: AutoIt executing .log script on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Companion to Q8 main query. Targets specific .log script pattern. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: AutoIt executing malicious .log scripts (Eternidade pattern)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessVersionInfoOriginalFileName == "Autoit3.exe"
| where InitiatingProcessCommandLine has ".log"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW8SQRD-K5N9ggRpQTSGpCZYaCCx2sjFF2nMejdwY-5mcXeOliD_3Vm4s9Rq3-WBsLPzzXzfzLfsDNsSzdB8wvgjg1Elbibwjtj6LUzuMa2EeAXz1NNagumYHxX6bYL3oqizM5hWLMMGhr_zS1tQSq4K0C3cCsIRDq2JoGfKbIawthIP7QWPcUMp3niXYgiTDbKEBf-Euxw9glbDIOT4q1CJrTa8Bbtyrf4gbz8kzZiEbOxcV_mMPihmxkv30dNK5RRXVOAHFQkXF7AwkTHJy65SXphnCl26srScvSdGyG1QZBR0hKy9-46pLBj0kyi7ILZcd47no6jYsA6M0tTpsE4iDaPm6IoM_Y2VvA48pVBfPGH5R6XnVNQp8-mo_-q17tNXBY7xuCCdmG71ZEdzQVugh1R1WVoxVAEDWPCP7UKskLVH_QZxtQ3wHybo6mhEx9aAv0WvkZb1FXP0zh1JDuz4hY6TM-sziM1CV8lGMpKQFPiI518MeNIRHMNu97CP_b6p9N_oXnrUd8fpdsbXxNojmGFvMDjvmAOFjS2mrvIa7A-657W4OW7Qk2xVmVKmqmxUX1rBlfPxYoxL5ICTjY2vRRNKEo8JpjmTNtSCX0zS6_femNuO0Xep5RRC0V6O4-2ujibbdVzJtU1z9ZhpkmfZFWGRaebOTF04mP_QttmF2auEMAoB9f9EfIX72_0vy3kf1pUEAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 9: Obfuscated Python Script Execution

**MITRE:** T1059.006 (Command and Scripting Interpreter: Python)  
**Purpose:** Detect Python interpreters executing obfuscated code, a core PXA Stealer technique. Looks for Python processes with suspicious command-line patterns.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Execution"
title: "Suspicious Python Execution: {{FileName}} with obfuscation on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Remove `| take 200`. Broad query — may need environment-specific tuning of `has_any` keywords. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Python processes with suspicious execution patterns
// Covers both legitimate python.exe and renamed python binaries
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName has_any ("python.exe", "pythonw.exe", "python3.exe")
    or ProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe")
// Suspicious indicators: encoding flags, temp paths, obfuscation, or data harvesting imports
| where ProcessCommandLine has_any (
    "-c \"import", "-c 'import",          // Inline one-liner execution
    "base64", "exec(", "eval(",           // Common obfuscation patterns
    "\\AppData\\", "\\Temp\\",            // Execution from temp/user directories
    "\\Public\\",                          // PXA Stealer stages in C:\Users\Public
    "telegram", "requests.post",          // C2 / exfil indicators
    "keyring", "browser", "wallet",        // Credential harvesting
    "chrome", "firefox", "edge"            // Browser data targeting
    )
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVXY_aOBT9K5ZfSiXK0Fk60vJQiUKrQeoHEuxqpU1VmeSGeJvYqe3AIMp_3-M4IZmhVZ8bIWFf28fnnvvhE1eiID7ln7ZpZWPhKGGro8u0YuvYyNKxtw8UV05qxYf8W0XmuKEHhwM3N-y-Um7abi-NjslasuwgXcZsZUsZS11ZRi0CK4VzZJSNFE7P9Z6MZVuN3TntpJMFrmdlDTfCISZUwgx5gkljZluphJEEhAXtZUyrcOvbPSkH43d2yMgQk2pH1l_5Bag0eM5eM7HTg9tJ9rzb9E7m9BHgLBP2i1BHNoh4d3vEh6ydH54a_ggGgDF82rCGx9_wCLcuVao_GbkD2fznt1yhXkChzrrTT6pEIjLa2CkjFesE3rE0Fzs7ZI6K0suaYaybEILA0HNKhBO41ey9FDgii1KbvkoN6bkuCkj9Xqo-ydqziL-IWRRFPJwNZGF61s0vH0gvVe5BtKIXfmC60LdwW2HpbhJw_OKgGe5FPniExuoMKQrEvOdXL4MCHrhFs7JcwFU_DGh-sIEwreUx6iWhWWp0USt4U1mQTaShGDLX6dXBr6ptLuMfYD3-gLz6Z8bWjkQOMOsEUhCxY_NpFP0FfHuBasAdIe2NKAJpQ6gu6-yo1PZK2Pktu4GYqcx72dDifKWjQXwDzNboAy4Lk4PIc-qDeShDCYpFiryXGy1UnEGSJidTyJHqhyZAyQ7mJ_6-CXeFRHPC7KjDqusMPeE_SBosG1QiVCnKYZiHAval0RhmcazRUXqWtnbaqc4TMitke2O4TuBmYanQToRn02x5gnS1fg2xvp_dvrpD0zNVTguydTf0bXDKF-TgVdv4pEJGlgY2c-l1qDbdNVSULA2ZwL8vul6SACZTEnEfsfdaf7Us9a3kV_00DlzrErsUxAhMPabbSJf7ht5rIA3iJfGn7HRqBTmfA36_yPA7nbrwnM8t9u8hQ1qXkoqPS_VBqsqR5dOXk8l4yGuOaDX3ujIw3k5G48azNeExku4It_DayKpoXZ6D-k4bv9B_CQvpDG1a3sD6l29ejl_9ORqP7_jnIfcV5o4LSqXPNK38jlNj3RxLH6APIs5Anbebl8k7SXmCnSd-jx7wMTzMXRz4GR7YGcTA--tMRefP5_8BSxViy8AHAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🟠 PERSISTENCE MECHANISMS

### Query 10: Registry Run Key Persistence

**MITRE:** T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys)  
**Purpose:** PXA Stealer establishes persistence via registry Run keys. Detect suspicious entries, especially those pointing to Python scripts, renamed binaries, or user-writable paths.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Suspicious Registry Run Key: {{RegistryValueName}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Row-level events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Suspicious registry Run key creation for persistence
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any (
    "\\CurrentVersion\\Run",
    "\\CurrentVersion\\RunOnce",
    "\\CurrentVersion\\RunServices"
)
// Focus on suspicious values
| where RegistryValueData has_any (
    "python", "pythonw", "svchost",
    "\\AppData\\", "\\Temp\\", "\\Public\\",
    ".py", ".pyw", ".bat", ".vbs", ".cmd",
    "autoit", "mshta", "wscript", "cscript",
    "powershell", "certutil"
)
| project
    Timestamp,
    DeviceName,
    ActionType,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVbWvbMBD-K0KfWsjStGQMAh2EZqFlaxcWUwZLKYpyjW-zJU8vyYzr_75TrMRuw9i-zp_O5-dOz3O6O1dciRz4iH-BNVpnSvbFK_YRSjYDY8kDSgLv8Z8eTJnAL0fQszN27ZUbsbm3BUrU3jLTDf9B4dKAcKgVe9KGFW2uhZrABiXsz_uwAeXsQj2zbQoGGKo12BD46DCHk1P2nom1PrkYpqctaCwDIikLYJeXbHEgfy8yD3NwC95i99-CplTYR6FKdrJQjB6C0XPljSEO94GjVsFDGha891fM5yDnH3BzMEGxDaxIBJVvqiXVjIpj2wpuAnd7zHunaSKcOGZflC7VgerB3jYvdiNTbd0rcuOiCHmC2cCCkUBevPTM_DJDGX37-H5RNggy4iH9pXDR2ixttGS-6kQJ7zRGUG5TOntnbq00WES_PLwcZOkt1S-FLIsIMM47zGL9nllh9HeQrsEn1CbWibyI8U173VFXR0fbLNHR6YhXnl2tO6FHdxD9NwodUnur9cxoulk7xawbd_T9Sue5UKtPqP4ImepsBWYmXErjZnwGE2gqQ-Rp6GZfx2zuQGRgWNBLd0Qlst3RYhsUR4No-1QRR9Xq9hq1qEGwPcpUgESRZSWj9rHACo0qkGJOs9mupVjDgsDU2SRxxZaoRBNOo-0tmDdbg4ERhRN92ycBgadL0GVht3T2xOs1M2JVdVT9ug6zUVXtVdb1Pud_XZUnA7RIlSxv1C0q78Dy0flwOOhxyk9bQmTX2htyXgz7gyh4DhugRCWppWPQ5_tKXAkHa23Ch5e7OkdnIAGZKqTTKNs3npy_Hb7rDwbn_KHHSSflm8AThh7UKiCq6A1jQglvhUypV_kefLOaImQrQlb8mjbLXfPTaC-I16TBjq0F-kM446F-qH8DIQxccVwGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 11: Scheduled Task Persistence (CrystalPDF & PXA Stealer Pattern)

**MITRE:** T1053.005 (Scheduled Task/Job: Scheduled Task)  
**Purpose:** CrystalPDF and PXA Stealer create scheduled tasks for persistence. Detect suspicious task creation, especially by processes with mismatched version info.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Suspicious Scheduled Task created by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Row-level events. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Scheduled task creation by suspicious processes
// Source: CrystalPDF and PXA Stealer persistence
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScheduledTaskCreated"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessVersionInfoProductName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath,
    AdditionalFields
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVU74saMRD9V4Z8KB6I5129L8IVRCsKvVZwKYV6lDQZ3Wl3k22S9bps93_vxB9dtfRoP9ZvTt6-efPyJrUwMkcxFEuVoi4z1JBI_xUW6Dz5gEYhdMau8kFmi8kUXsDiwwiWAWWGDhYyBHTmSnTFtxJdleD3wFzX1zArTRhCSxoiqXIoA1kDnyvwpS9IkS09FM4q9B79yvCXS1s6hUM4aSqNPmtbtOJWZoJbUvh6iyYwwQ94StEhkNmgj70-BcqxcwWvQG5s53aQXrWgkYqIpCoQ7u9h1XoQLRhHsahXIuJZ4hdUYWWAfwkzsrS86O7_7xW8ZR8PhZFSluc_qUwpOwVMbabRsXvpobDYWzC2ec7DviFzRM4NBWLTzOYAuWD67fx99MaauVnbd442ZGT2D59wRZcqPIf-G42X4420pmh11IKZ9pwXxz5P0CtHRTzh1Dxz4bvgIPizOHlY27Ms9PgmAt_SabbOctcF9AUqkllWxQz-Ch48UUghJ5_LEHvAdm8Jx2hte6w2qggJhWy3Ki39xdbsderIXdd_vLqmAaau6zY3TXPs8f9YsnbIO29UNTcPZMqAXgxvBoN-V5DhR2ErsxlvMhdvB73-YbolMguFikfLUVOZH8ce8ywb6-LBycvDpzkFhwmq1BB3Y7aPIrnp373s9ft34rEreOuZb4JrMruERUR9qMbFZsIHqVIOqziC5_oQwmEtZtbvws6w9jZEwzP4EbvAj1lwJTaPzU-iXxfqKAUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceId`, `ReportId`.**

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "CrystalPDF Scheduled Task persistence on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "CrystalPDF-specific variant. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: CrystalPDF-specific scheduled task persistence
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScheduledTaskCreated"
| where InitiatingProcessVersionInfoProductName == "CrystalPDF"
    or InitiatingProcessFileName has "CrystalPDF"
    or ProcessCommandLine has "CrystalPDF"
| project
    Timestamp,
    DeviceName,
    ActionType,
    InitiatingProcessFileName,
    InitiatingProcessVersionInfoProductName,
    InitiatingProcessCommandLine,
    AdditionalFields
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVU224aMRD9lZEfKpAoISl5QUolBEUgNRUSq6pSiSrXO7DT7tpbe5Z0Rfj3jrl0SRo-oPu2czlzzvjYW2V1gWqgFibDtMoxhUSHnzBHHygwWoPQGvk6sM7n4wm8gfmXISwYdY4e5poZvW2rjvpVoa8T_M2CdXUF08ryAJrGt6FEQysyEP4O4jiobAYt7Rg3ZPDDBi2HpX2Cxww9Atk1BiZnvzEV2GrDe9Br17rpZ-2maGhiRVKXCHd3sGz0RDkjj5oxXaqmfmaJSbNgz70zGMLnSMTZmV05iaSV4U-ymQNYoyNCgHzO_4swoRz3PZkOl5qOpSNXFNqmH8m-Xv0EpXc_0PChMRHdki3KzuH_sKc46xho1B8DF8ldyr8u_1L1Gf8TgzSlyEHnE8I8DWIJL-sfYzCeypgRY5wZSbqfWcnsj-iFOwKsZGdnFumKdJa1QKhCSYZcFQ422rfLkA7g3mk6z2v4Xsc1Rr4Y4JE4g4JCoTnOgM1BsLhr5brCNrLghDjH50RfXIwzMiDd221zFrvdCeb_Ub3yKDfXmnpm78lWjEENrvv9XkeRlau90fnUVV6CN_1u76hugYJCXIu0AlOqipPskWhZOx8TZ--HZAtijwmazJJME7SvKrnu3b7r9nq36qGj5L4L3hhXZPcmihXbYzSaWgDvtcnEbepUPEuPPhts1dSFvVulrDkNtRMNYShbkCeJfYW7h90fWigB7-4EAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceId`, `ReportId`.**

---

## 🟠 INITIAL ACCESS & DELIVERY

### Query 12: Encoded PowerShell Downloading Payloads

**MITRE:** T1059.001 (PowerShell), T1204.002 (User Execution: Malicious File)  
**Purpose:** PXA Stealer and Eternidade Stealer use PowerShell to download and execute payloads. Detect encoded or download-related PowerShell activity.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Execution"
title: "Encoded/Download PowerShell on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Remove `| take 200`. Broad keyword set may need tuning. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: PowerShell with encoded commands or download activity
// Common across PXA Stealer, Eternidade, and other infostealer campaigns
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "powershell_ise.exe")
| where ProcessCommandLine has_any (
    "-encodedcommand", "-enc ", "-e ",
    "DownloadFile", "DownloadString", "DownloadData",
    "WebClient", "WebRequest", "Invoke-WebRequest",
    "IEX", "Invoke-Expression",
    "Start-BitsTransfer",
    "curl ", "wget ",
    "hidden", "-w hidden", "-windowstyle hidden"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FolderPath,
    SHA256
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U32_aMBD-Vyw_tRJQQHTSeJjEgAqkdUIj0iqNqnKdg3hLbGZfoBFjf_vOjQNm06Q9Lk_2d3dffD--O3AtCuBDPtXSpJCyhdmDXWaQ52xi9jo3IlV6wxai8kfHW_x7CbZK4AUp6uaGzUqNwzhsrzBjEOikKQqhU8eMZWngY0Ki2imsVprix-RhNGHWOMcWDyO2RBA52BabIlitUpFCixEJM5iBZUqvjatdmBTFVqiNdis9gZ2SsLBGgnPTHWgk8AfbUwhQzAYcKqOfUBVwdc3eMbExV_1Bdn12ulM5fKRqkPdPdrXiW5-T8zl14AVWvMUI27ssup08npSDGo8Iw2PGdQ0-KA0sE-5J6IroNaNvxduhUqFQNa8HWXP0h8a7aYl_am1vkCVaSvISmwgUUfBneB7nigpTe9H1E1AzXbjP9c58g_YF3ITOpw8XTtOXraXMqKCR0xKFxfZ7hS6xQrs12MgoS5uHlPYbwDipTKUp6JDunl1elaaxcVjlcDKs9GuNt9Z8BYk1S0JtdUjTEFjrafDdDMBISkOTGiF_dicY5lqhEkjlDC7NYPzN_g8UC2Gp8L8R3Zk8BbsQmAVgORv1b9-QxmyZwwSctGrrp5aUFgnjVQtnbZzg0kGsQzSR4iiCplOWCGwbpNyhIiEV8KTVSKJtC7nAy3XQqLZD7_P_w0RhHq2Om2bs4iBS9uFwbsbxyJ4rQqJuHI8N3_-c8Np6TWhZzfW90sTq-LA3GHRbXGl62E7kM1NaAvuDTjfks4QdWIqnZApIVVk0iY7pTxtjvWH6-kafcYsXCi0kIDOtvP748AtPet3bt51ut0fmpNfvEnm3zx9bnIaJmCewVn7SjPbeh4Am1da35V7IjCaSN85z2hqQ0wofHviMNujHevGfm8OPlI0bOQe02tGWcHw8_gLeOlxYIAYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 13: VBS/Batch Dropper Chain (Eternidade Stealer Pattern)

**MITRE:** T1059.005 (Visual Basic), T1059.003 (Windows Command Shell)  
**Purpose:** Eternidade Stealer starts with an obfuscated VBS that drops a batch file, which launches PowerShell downloaders. Detect this multi-stage dropper chain.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Execution"
title: "VBS Dropper: File dropped to Temp from Downloads on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: VBS files from Downloads folder dropping batch and archive files
// Source: Microsoft Security Blog - Eternidade Stealer via WhatsApp
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessCommandLine has_all ("Downloads", ".vbs")
| where FileName has_any (".zip", ".lnk", ".bat") 
| where FolderPath has "\\Temp\\"
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVU30_bQAz-V6x7KlIohZVJ68MkoKAiDYSUantYEDoSt_F2ucvunHRd1_99vjYBxNDel5fcD_uz_fnzbZTVFaqJ-nyeHp1rzkuYelfX6OGi1GRhcMnoLRW6QEgZtZGbO83x8EAl6keDfj3HnywQR0cwayxPQLBgQQYDLLyrYOpW1jhdyNaZQvyLGIHsEh53AbUtQPu8pBb3bpkVqNQ1PscJ3FDuXXALhhTzxhOv4dy4JRzCG5m1pOFLqTmc1XVmp9hSjlcCedmiZcH9DasSPYIEx8Dk7ANThYMD-Ah66QYn4_Lg2ejaEpNmsb3zLscQLlxVSbKfyCKUOjxoY2CQqaf6MpVApobto6xe4MQEboXlvY9dR5_hL6o7c2O_dyuhQxzhheeOL6G7jL5iksk3x6qOf9mJYe3dN8w5syDfXIoJrKs62e_3BMTY3UGfSr99wu8O_ir5lcO_KOlM0tnZyel7kYZvDE4x5J7qyLQI5I2GSbaeA6yIow7APS6akGvGYicillbu1BJAd2KJAkmEHpK10Y3NS5HZnVuhT0uUfhRdM9CHodTPwo3AUICqMUyHEm-JewFK9DxKfCi5xlx4Tmy6UeiHYLJjrLMvgB1E9l_L2lnYbJ653m57xP-l_IVHGWSbr6_tDdmGMajJ8Xg8ShRZSbrVZibTKIcn4-Goqy3FFuM0SmEVFtRUfdEXkv_S-Xhx-VNGdld9oipij3PMS0sSS7C-qvnx6PTDcDQ6let-_U7dJ0qGVZCnuKCoN2ej9aY7na_r2KQbLQ-GRdUbXxdXhKYQy42aucC3-2ftuStqK9WEsxBQ3ir2DW7vt38AGByOgf4EAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Execution"
title: "Eternidade: wscript launching batch installer on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Companion to Q13 main query. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: wscript.exe launching batch installers (Eternidade dropper chain)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessParentFileName == "wscript.exe"
| where InitiatingProcessCommandLine has_any ("instalar.bat", "python_install.bat", "install.bat", "setup.bat")
| where ProcessCommandLine !has "conhost.exe"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_aMBD-Kzc_gZRR2tGHIXVSW1qBtFZIoL0sVeU6B_GUnDP7AkWM_74LCYOWtu_Lk30-f999d5-zVqRzVH3142pycqXZpDDwrijQw3WqLUHrhtGTTXSCMGHUmZyMNVfBtorU7xL9aorPLBAnJzAsifuwDMbbgjv4jJDpkkxqaQ5PW3RLgXUmKOEFdNKQmoq0HdMAF9bg2DuDIdwskDjE9AeWKXoUjDkGto4e2ebYasM30HPXOuul7X3SiCxbzZLboIy1F5hbm-G9SIaLC4jVQaWx-uDutctzTcl3SwipDo-aVtCKVS1G-45oi1UkgMWKU6mrUbmPHwUCclnU24Oi36D7JHySbxylLhxUWnj3Cw3HBPJNpQ9CkBdRva_bV-lsApfGOJnNQWTXiGZ7zNwcHPXi1cWPevVeystRiI18meEA62HIXMVMb9hOBHoOsLScgiZwT7MyGM2YgJgXONW8tVEA3XhtJgSRdNbKuvYhBhi7JfpJilkGiVtS5oTCh460jKWdAmMD5GXG9rPwzV85syO1VrXw1HKGL8r8Z_v3LQ-OYL3ez2az2cH9L9pnHuXFk1mN6M5SyRhU_7TX60ZicCl6obOhK70Ez3qdbqNtggv0llciLMfElvlO9LXUP3e-Orh5RlNu1Ucqt-xxiiYlK1yC9VNNT7vnXzvd7rkc79Zf1EOkxEWCPMCZrSzmqMpeN9HpqqgmdKerWVQmq8Oj5NZilkjmWg3lRd3X_7_9VNRG1ITLIC9U9dmXuHnY_AVd_EjyJwUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 14: Malicious PDF File Extraction (PXA Stealer Campaign 2)

**MITRE:** T1204.002  
**Purpose:** PXA Stealer Campaign 2 extracts payloads embedded in seemingly legitimate PDF files with image extensions. Detect decompression targeting PDF-like paths with image file extraction.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "InitialAccess"
title: "PXA Stealer: Suspicious PDF/image archive extraction on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Very specific detection with narrow scope. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Suspicious archive extraction to Public folder with PDF/image content
// Source: Microsoft Security Blog - PXA Stealer Campaign 2
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_all ("-y", "x", @"C:", "Users", "Public", ".pdf")
| where ProcessCommandLine has_any (".jpg", ".png")
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FolderPath,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UUW_aMBD-Kyc_UYlSitgeeJjGoAikdUKCSZOWqnKdI7nOsTPboY0o_31nEkQ7-rDnRZES23fffXf3nXfCyALFSNxKTYps5WE5ncGMNMLNc3BSBbIGOssfY1gFlBodTGRRSsoMDC5EV_yu0NVrfA4McnUF88qEEawqX7Zw0qmctgh4QgsWltUDx4ON1SkjPlHIY9wrKmSGoKwJaEJiGG9lK6dwBLeknPV2E2CFqnIUaviibQaX8D61xExxSwqXzir0_mbLgD4xL_CUo0Mgk6GPZO4DFdi5gE8gM9sZDPOLk1HrO7FFIU36lQxCLv291Bo6ibisE9GFRDzHz-dETEbN-rtH55vfJsvmv1emm0T8A7qpI3rvscyOjiZrHUtnH1FxYYCfNRP3gRPuNusm32_cznZjrJTlbrzaiW19tTxn0B4sDAWSgYvUmvzleHZ-DjE7dHYpQ95urObjwYePLBhXaZyiV47K2ACWzfsdPCrGQylrbWXqAYsHTFNMuX3gEQsmoGvQmDGdQgY8aHfDXH0jqUZOjIPGcyjf4yIFLiCkqGxROmZ-0KN0GcZsov-lpl_IIUP-BiSivtJwjxOJfMOagsa3ObyR_0nV7wwCv7vdqW_7_RH1v6jPxiFfDkbVC3NLpgroxeh6OOx3BfF8u63Ucx5u3hwMe_028RVuMQ43Z11gSlVxrMiE6WfWxYNGfZrlzfz4vKDgcI0qN8TxGO-nWF8P-gzaH4i7ruDJZ8Qpbig6cppssWt313XZ3H7cG4PiaLxIZ4Q6ZcudmFt_mCE2O7VK7DkLP_Ye-d4LrsL93f4Pi7R81kwFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🟠 COLLECTION & EXFILTRATION

### Query 15: Sensitive Data Staging and ZIP Archiving

**MITRE:** T1560.001 (Archive Collected Data: Archive via Utility), T1005  
**Purpose:** Infostealers collect browser credentials, cookies, and wallet data into ZIP archives before exfiltration. Detect suspicious archive creation from temp/staging directories.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Collection"
title: "Data Staging: ZIP archive created in temp by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Remove `| take 200`. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: ZIP archive creation in temp/staging directories
// Common exfiltration preparation across all infostealer campaigns
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName endswith ".zip"
| where FolderPath has_any ("\\Temp\\", "\\tmp\\", "\\AppData\\Local\\", "\\Public\\")
// Focus on suspicious initiating processes
| where InitiatingProcessFileName has_any (
    "python", "pythonw", "svchost",
    "powershell", "cmd", "wscript", "cscript",
    "autoit", "7z", "rar"
)
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    FileSize,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath,
    SHA256
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 15 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_aMBD-K5afWimiUNFO6sMkVFaB1FZI5GmjqoxzkNscO7MdaMry33fGCbBu_IDlJfZ9d2ffd_d5x7UogN_xOWiHHjfAxsILNvdijXrNhM7Y1-mMjazMcUMWnvCfFdg6hTdPYVdXbFJpf7d3EnsnYNKC8Gg0Q808FOWVa7NlaEF6YxHcQlPovSkKcoO3FSpvY0xpoRTtWkhrnGNCKUq1Ms6DUGCZFEUpcK0pyRg2KOEBFXzZgPZk-cW2OViggDW4kOXVYwEXl-wzE2tzcT3ML49OIfCZCGCgM7dFn7MF771jueAnPkZlYGeCwFy4V6FrdkE4fSnVFv4LnrBo8R8No7IMfIblo5FC_YnOqqVCGW2Xe0YejKwco9Jd5UqUaGiHmhpDhBCBpTUSnIOTOqcHdBbBQ03H22pG34KXtc-NjsfH9TZu3EbmxC5tDq5mC9bloFT0kEUWF1snLZa-tR42XZyovMEW_fQe_1bYwOeedirgO41AdE-pMTQaRdmGx2aGu7eGrpRue-jECT7H9w4_S8U5PMwfTfgj6vMpPp45n4yub25JBrZSMIbIAI0ZiWF6nFHHpFGKKmVLa7YuDK2FjCYUhXIJgeYHiSDZ62tL8w2eZUF3qL051ZJjS1gZavOpRnrElA-5T4bkL-2trCnOqq9H9w_X9Cl6FeR_Kvp_iBmyTstsWbPd7izTTROGd7c7trJpurP-Z7JWFujZ07Ke6ifUlQfH7wbDYT_hdAmwG6EmprJkvB72-m29c9iARV9TsQVkWBUdEfdE6NrYANzHwgMlCS_QW0hB5hrpMEr2jaeDm9t-r98fEJwO-v0b_pLwwIyvx7DavwxGB89da03rMvTzSVCFGnjnPM0eEFRGnjs-Id6f46t_bBNvqBQ3oreFnnVvK2hemt_ktJ5hHQYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 16: Browser Credential Store Access

**MITRE:** T1555.003 (Credentials from Password Stores: Credentials from Web Browsers)  
**Purpose:** All infostealer campaigns in this blog target browser credential stores (Chrome, Firefox, Edge). Detect suspicious process access to these sensitive files.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "CredentialAccess"
title: "Browser Credential Access: {{FileName}} accessed by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Remove `| take 200`. May need additional browser/security tool exclusions per environment. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Suspicious access to browser credential and cookie stores
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has "AppData"
| where FolderPath has_any ("\\Google\\Chrome\\", "\\Mozilla\\Firefox\\", "\\Microsoft\\Edge\\")
| where FileName has_any ("Login Data", "Cookies", "Web Data", "Local State",
    "logins.json", "cookies.sqlite", "key3.db", "key4.db", "cert9.db")
// Exclude browser processes themselves and known legitimate tools
| where not(InitiatingProcessFileName has_any ("chrome.exe", "firefox.exe", "msedge.exe",
    "MsMpEng.exe", "MpCopyAccelerator.exe", "SearchProtocolHost.exe", "OUTLOOK.EXE"))
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    ActionType,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 16 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVV224aMRD9FctPREIbkkCl8lCJcmmiQhIJqlYqUWS8w64Tr72xvYQN5d873guL0vAB5cmeOczlnBnvjiqWAO3Tr0a_WjBkaCAE5QSTZO60ATLgHKylbfqSgckXsHWIPj8n15lyfTLPbCq40JklrAASp8mqisWbWEyFhGv9LIBYH9Yu1Qg2gsNESBhvEIWWP-Q1BkwpVATWCa0enUigdUa-EBbp1mU3PmtAEy1DMPfMxSRmlizpIE1HzLElPYV5ZConLfTj75vWkQR_GsZGJ8VpSduk9M70m5CS-eNEGFjr7Tu_4EZbvXb-Mg6j6u_H1WFbt8jscd6pjoQiZY0-0rDgw5aXn7A6ck01LwRgDtCwVAR_Syp9ABs8Wa1KWMmoDeyLFAUSbc-QXwXh6nDpHi4cjPtc3LBQVHC85TIL4SBXarRXEFDDGBILcoNHL9yz0q-KSIgE6oElocZaHumltGvdKHQyh9Ldl2E-YoAXXAewrWpdl-Q2BsyKbFb3uu2ZnaVjFTWoWTrUae4HU4JhOE6Naw7M8BhLcJprea2ta3x3PxbTu7vvwfjXGCkoxMKWn4C7MtMCh806lqRV5nJAfQ-VoW6pvh6mqzIMuB_aRZ7WiJOknPS_D_kPYqiTBDWZClUHmV8PLnufcEFNJmEElhuR-jpwTQdS4jKtkQVg0i8kNsdEpCxaUWRhyQpnijhmInAfrW25q6RVLkmbVNvQJn7ozwKkyCF9xDavQDVER68BDpPFrQdlsZUNkDVyYAOs15fkFsLJE-9P-fL0yW5X07bfV3EhJKscHScJRqRWCGg03O_rlP8TR2sD-O4qnt-omVCZA0v7F91up02FcmA2DGc8M2i87Aadqr85bMAIl2NzCYQiS-rGh7i7kTbe0dB8eN8T4QwsgMdKYEoM-ZsuLnq9XtDpXNGHNvVwl49gLTzpWnnErrL6mceoM8ZjHExag2_CiQAZInJH_S7elt-aRhS6x0bsAAXFr4ozGewf9n8Ba0zCFpMGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 17: CrystalPDF C2 Network Connections

**MITRE:** T1071.001 (Application Layer Protocol: Web Protocols)  
**Purpose:** Detect network connections initiated by the CrystalPDF malware to its C2 infrastructure.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "CommandAndControl"
title: "CrystalPDF C2 Connection from {{DeviceName}} to {{RemoteIP}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Network connections from CrystalPDF malware
// Source: Microsoft Security Blog - CrystalPDF campaign
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessVersionInfoOriginalFileName == "CrystalPDF.exe"
    or InitiatingProcessFileName has "CrystalPDF"
| project
    Timestamp,
    DeviceName,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol,
    InitiatingProcessFileName,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 17 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UXW8aMRD8K5afEokSQEiVkFIphSKQCkWF9iVEletbOLe-NV3vQdDl_nv2yhESJfSx97brmf2YG7vQaDLQPd2nfWTjZ4Oh6nfUFHgX6LfqB0Sw7AJG3dB_cqD9Au5Z8FdXapQj956g9gRVKwqZelYxM35nCJYorHnIyUJPTZylEMOK1RxsTo736qMPa_XuOdGabGPcGpc4gK2zUDf7tAXkuMQHtUuBQDlcQ6xa_2CXwcWl-qDMOlx0uunlCTRGx86wYGcULMT4HSgKZ4yr8IXc2qHxQ-dhKoKo62u1fKZJE-5hqZeo5Av0utQTLzXxBbEiPagNhV-izYG_kBHlNNs0DnG9mbDrxFfIAsN49iKcBeIXiW_k61hm4GDDMTw73Lnzf-hwjtIPWWYw-ezwLGQYfAI0M5yKcyj3MIBoyW2q3yT-GQCLIgrfcI87lIJE_dwrTuENJykOynGsrOpwRSYy5ZZzgqY0Mx6IF479a1-f_HzwaFGc1C_LqmpRHOUvy2Ot_zb5ikDuGNr9GCcOc4aoe-1ut9XQDhloa_xIbo8kO91mqx5uDluobo9MlkHi8uw4dV8GWQeqDurfdYOJCMAUvGAyxwQLsCk66Sk1b_Wi3XrfbrZabX3X0HLDpOoAVn-Xqh6A3m1RZxf7TaXtxNhUHKCP4HEydOATQRZ6FCJPD0_LSWJdyibxJkaQJ0QWh_KufATux0A1ggQAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🟡 DISCOVERY & SYSTEM RECONNAISSANCE

### Query 18: System Discovery via WMI or Python

**MITRE:** T1082 (System Information Discovery)  
**Purpose:** Infostealers perform system discovery using WMI queries and Python system calls to fingerprint the victim machine before data collection.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Discovery"
title: "System Discovery: {{FileName}} from suspicious parent {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake. The dual filter on InitiatingProcessFileName + InitiatingProcessVersionInfoOriginalFileName narrows scope well."
-->
```kql
// Hunt: System discovery commands from suspicious parent processes
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName has_any ("wmic.exe", "systeminfo.exe", "hostname.exe")
    or (ProcessCommandLine has "wmic" and ProcessCommandLine has_any ("os get", "computersystem", "bios"))
// Focus on suspicious parents (Python, scripts, renamed processes)
| where InitiatingProcessFileName has_any ("python", "pythonw", "svchost", "cmd.exe", "powershell.exe", "wscript.exe")
| where InitiatingProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe")
    or InitiatingProcessFolderPath has_any ("\\AppData\\", "\\Temp\\", "\\Public\\", "\\Downloads\\")
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessVersionInfoOriginalFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 18 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1VTW_bMAz9K4ROKRB0bZHDkMOAolnRAGsXoMF2WIpClZlYgyx5kpw08PLf92w5H_3IsON8sh9F8vFRpGthZcFiKO7XIXJBIx2UW7Jf01JL-n47Judpso65s6IvflWwTPk5wuHDB7qpbBxS55ntPJUrCmmzQHPvCgpVKLXSrgpUSs82Uumd4hA4zOyIl1rxJAGfl7AC_E2rnD2TtgsOUTv7GHXBvRP6RHLheheD_GR_6FobvkMJlMvwKO2aejOxKrQ65WeeiT7NRGj5aTt3eyx3ITaFJwThCA8q7XVUrlIJX7RtA1OKORMEkN4_s03uAi04pjRQoqwi-0QhYU_aBaRETih47RR0cfatSgFcWtn7FJTXZQx9Ag7O2V7AAx3GVkctIzTr6L0nTNlGTDzS-6rTaKkaSTrWRbZXqnQr8M_ZmD22Sox24h3l8A2u6N8Y2n_1eqGtNMdprQ6StsDr5rwt0ZmM_UTG_DDaDM9lWY5klM1riti8TLkoXyKT6smgrS-wkVtZ42QWEtyWB8F_soqJyRSXMURZlP30ne5wU1MHXCrlMBkHyLbo7vPtBeoMR5t4zP4XgY-5_EvWna6YeV8ZHnHqOFJh8ptsuM_SIDmV7OfOY8xfb4EqIGC7QZqtoTmk2Wk7uz2tpDGBoqN5M-u-9BrrIeaM5aMw81RIlTfj9cTIwZShpdguxqAXoHIKdg2JONXRvLfDhlTXWzk2m2PrqK6Pyg4nkK3rfYs3m23S_1eTuWeEt2o9trfaYv8EMTwfDM76AqHYL6W5cZUHeDE4PeuquWcQ1HGNUrBhdFVsy7ySkRfON4adrrAVOnqessqtRi7E-iGm52cfL8RDX0BURBoxCtANp8Zad-h0XTaduk1FiO3hcXat2WQ4WYsbCHmXfkp73cUG7MMllh7-PdFXvHnY_AGCquv9vAYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🟡 ANTI-FORENSICS

### Query 19: Suspicious Path/Directory Deletion (Evidence Cleanup)

**MITRE:** T1070.004 (Indicator Removal: File Deletion)  
**Purpose:** Infostealers delete their staging directories after exfiltration. Detect suspicious deletion of temp directories from script or renamed processes.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregates with `summarize count()` and threshold `DeletedFileCount > 5`. Returns per-device/process aggregations, not individual events. Would need restructuring to per-event detection for CD."
-->
```kql
// Hunt: Deletion of staging/temp directories by suspicious processes
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType has "Deleted" or ActionType has "FileDeleted"
| where FolderPath has_any ("\\Temp\\", "\\tmp\\", "\\Public\\", "\\AppData\\Local\\Temp\\")
// Focus on bulk deletion patterns (more than just single file)
| where InitiatingProcessFileName has_any ("python", "pythonw", "svchost", "cmd.exe", 
    "powershell.exe", "wscript.exe", "autoit")
| summarize
    DeletedFileCount = count(),
    DeletedFileTypes = make_set(tostring(split(FileName, ".")[-1]), 20),
    SampleFiles = make_set(FileName, 10),
    FirstDeletion = min(Timestamp),
    LastDeletion = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
| where DeletedFileCount > 5
| order by DeletedFileCount desc
```

---

## 🔵 IOC-BASED QUERIES

### Query 20: Known C2 Infrastructure (IP Addresses)

**Purpose:** Detect connections to known C2 IP addresses from the blog's IOC list.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Known Infostealer C2: {{DeviceName}} connected to {{RemoteIP}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "IOC-based detection — high priority, low FP. Schedule 1H for rapid response. IOC list should be updated as new indicators are published. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Connections to known infostealer C2 IPs
// Source: Microsoft Security Blog IOC list (Feb 2026)
let MaliciousIPs = dynamic([
    "217.119.139.117",   // AMOS C2 server
    "157.66.27.11",      // PureRAT C2 (PXA Campaign 1)
    "195.24.236.116"     // C2 server (PXA Campaign 2)
]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs)
| project
    Timestamp,
    DeviceName,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath,
    InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 20 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUYW_TMBD9K6d8IZWqbMmg04pACi3VIugWrUVCWibkOdfWLLGLfdmoQv47l7ZZN2AfiZQPPr-7e3737NrTokRv6H3S5kHDKIJEL6xwZCtJlUXwkxTiPLfoHLqe1_d-VGg3c_xJnHR0BOeVpiGMjNYoSRntgAzcbYspvTCOUBRot4VTl2nOmJnKShzCVElrnFkQzFBWVtEGPhRmCcnlCArlCPwJ3kJ0HA16mS6QYCoKJZWpHFeCd5BvmLqS_nWmgb_Mi8LTIAzPgvCE__A08_oc5obx9HLWEnBo79F26PDNaTAYBFGbs4Pu0Cmf-iqetwl--jWGkSjXQi01hL3H1LM3QfQ6iE4GnDvIvC71sccfmRFn3vTeZnqM90riBdKDsXcf71ETS_ILHlbISiu9RNdK-I1UiX4P3oNYGj9c9Q6YKywNIY9EafCf6rHFrK35zlPY0ZxzEUdMob9b73vztPeBrtazZWosPQt8scV-nVpDRppumWhFShCz5g3J9pio4mn5v_ZHpiyFzj8r_SJkYoocbSpo9RIiltKw49o-7EVbFThGJ61at8KxI8dIrADIf_lx60EQnZlhYU0JtEK4Zdu9co_GC7hya1qaKyoOdyN5Zuch1PVB0qbpWmLeNqzrTt2m6ar9H6ILi3wjtdwkeqp0Rei84eC47ylNbEVRnPNt41AYHO9pzJANypeNOZSYq6rs-I0E4dLYdmM_qljnfLHJmoIxpSKLc5Qrrbghl7y-6XvsYC41xoVqB8WH4HC9j84361a8qZArHrnXgZN8orDIGVl75yzoxe79OWjpNczexXxyfmL4HcLmpvkN5ytdtacEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 21: Known C2 Domains

**Purpose:** Detect DNS resolution or connections to known C2 domains from the blog's IOC list.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Known Infostealer C2 Domain: {{DeviceName}} connected to {{RemoteUrl}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "IOC-based detection — high priority, low FP. Schedule 1H for rapid response. IOC list should be updated as new indicators are published. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Connections to known infostealer C2 domains
// Source: Microsoft Security Blog IOC list (Feb 2026)
let MaliciousDomains = dynamic([
    "dynamiclake.org",
    "booksmagazinetx.com", "goldenticketsshop.com",
    "barbermoo.coupons", "barbermoo.fun", "barbermoo.shop",
    "barbermoo.space", "barbermoo.today", "barbermoo.top",
    "barbermoo.world", "barbermoo.xyz",
    "alli-ai.pro",
    "ai.foqguzz.com", "day.foqguzz.com",
    "bagumedios.cloud",
    "negmari.com", "ramiort.com", "strongdwn.com"
]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (MaliciousDomains)
| project
    Timestamp,
    DeviceName,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    Protocol,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessFolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 21 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTXMaMQz9K569FGYo-TjkQKedSaGZMC0pU-gpZDLGK3ZdbIvaMmSh_Pdqw8ISkl67t32Snp5kSZvESQtJJ_nqcOVE91L00ErtQtJKfkfwxRieiM1nZ-I2OuqILjoHijS6IAjF_DlMuxkGAmnAlxTpjmLiOGqE0SvoiIFWHgPOSIxARa-pEJ8NZqL_vSuMDiQaNzAVl-eXV82JM0BiII1WGmOoBImPIi1YrFaN-4kT_E2SCjByDm302SRp7S1TxHmwMpNr7YCe2gotW9mQoUnBkVZzoBByXFSmQ6D0U_AWkfG44Cp3YTU8i-4UKmnepAgLqeDUmzCVxWvwbYYVepOeOj8V6yNnaYx-L3V74fEY1e0Z_s7iel3XznlPwDphFi2kGkNbGYzpkclBZqXXNYvnlqOnGgjk0WXpyu2giXtofpi4Hiy1gjsgLmH-Zck954H4I1Y5eOCBySCUQ_RI2kKjKT4JmWHjIm_WPj_AIsFPb0Quw6N0hWiczsSzN9f9iydyp3fMdIGkXVT6KxU84xVwYH3x3x---B1yfRUw9EiocO_ed5q0JNbPBgUh3GhzTP_K3kVrpUu_8Rj-k6IcST-UlPPS-WigB0F5vSj7w6vXA-LyRO9uJDwENLHEBXqh3lrFev3EzKMVlIOY8qK9C4dVa3OaclVprMnUu99_ucS7FnfEZlP3cLvdJ4W0TLnZHNq53e5Z_4P6mQc-Tk4VfTfQLhKEpHN13kq0I_BLaW756DB00T6vNI1gCeXNYUHlmEe7F9uVBBn60lC91LVL-cbxSBv2sZo8jEHlTnNCprx_aCXl-aCiBzNdviTrZ3hToeNiUXZ0IFXOL57snfvpjQaTsucmueUu3-2Obt3ZZMvqw3UIwNeWfITtw_YvsHZ3w5wFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 22: Known Malicious File Hashes

**Purpose:** Detect known infostealer payload hashes across process creation and file events.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Known Infostealer Hash: {{FileName}} ({{SHA256}}) on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "IOC-based detection — high priority, low FP. Schedule 1H for rapid response. Hash list should be updated as new indicators are published. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Known infostealer payload hashes in process events
// Source: Microsoft Security Blog IOC list (Feb 2026)
let MaliciousHashes = dynamic([
    // DigitStealer
    "3e20ddb90291ac17cef9913edd5ba91cd95437da86e396757c9d871a82b1282a",
    "da99f7570b37ddb3d4ed650bc33fa9fbfb883753b2c212704c10f2df12c19f63",
    // AMOS
    "42d51feea16eac568989ab73906bbfdd41641ee3752596393a875f85ecf06417",
    // CrystalPDF
    "598da788600747cf3fa1f25cb4fa1e029eca1442316709c137690e645a0872bb",
    "3bc62aca7b4f778dabb9ff7a90fdb43a4fdd4e0deec7917df58a18eb036fac6e",
    "c72f8207ce7aebf78c5b672b65aebc6e1b09d00a85100738aabb03d95d0e6a95"
]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where SHA256 in (MaliciousHashes)
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 22 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUTY_bNhD9K4RONmAkJCWRoosW2K6z2EXrZAH7Fi8KfgxttjLlSvQmhuP_3tHKjo300FN1Eoczb94MZ94xi3oL2TT7LTZfIpnrOtjQ7DvyEGogj7rbQJdNsr_30B6W8DWh5_v35HEf05QMISH6pkuga2jJTh_qRjuyeYvDK7JrGwtdR-AVYupWEYMXzb61MCXzYNuma3wiC7D7NqQD-bVu1uTp0z2pQ5fI6AEM4ZSL8SrWkK7kBlrkZ-IOyD7Y0edVJPgh-CysQ1oMdAbjKsuBU-eMolwxbZm04JViOThXGq2Ydaoscul0JSBXQpbSKldJpituGK-4XmWTC5TTSnn0oAYDnMldAU6U1Ng891p5401V5bLMDbeccUkLy6jnzjNumfIi_w6FVO_mnxYX3IK7knkAzQRoW4pKVUobmSsqjPHOFUwUDAChealErnJdydJXJVhP8Ube4t63hy7p-nn2cEEvVeW0rCpBqSyk9ciVeV5aU-APYFvAalYUPGdCUmVZLoWiIIpS00pyY24akBsruLZaYqyUCGuM8l5qRb0zRa6LnixQB2ClYtL5stKsAkNz4bUVcANlJfcVp_gcUoPxsrKlEZhOlHhEV2aocpTqqmTIO6805qI5PpZDblqVq2wVX8Y_reIMXoOF52HSPpwH7Rv5soEWcAbX0KXQxD9S2MJoTH4het2M2GZ89Vk83vFS9OM6-mHG3pxwhv8EmwbeS0TB9m535zqG5B9xic6GO2sbXI8bS79Kt8emdtA-67Q5G87M75vtVkf3e4gXz4HX-fAUQwo6YT1n_x9g_3V_g4cb3O5rmEFn27Dru4F7PIOEVZG__muLdb-m3fdNti3oHoEgNvG9Sgy7_Q6T9OFpGVJ9VZSnG-C-p1NyPF6Yn05kdDwOVZ5OY4Kgx-O1oafTBfJ_J-5bQImL9vAU5yHuE4reVNBJFmKC9lXXj6hZaGLv6JnRAmN7yUI6W3Bhv71QvdcJ1k3bX3z4irr2xnmSbUNqYQl2EwMmQqjPL5MMsyPEDHzo366Jvfl4ti4Pu76Jc203wwMO5if3EKB26HnMHrHwj4N6X5uWnZB1d9d1gFqd2j2cXk7_AIy1a5rlBQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Known Infostealer Hash in File Event: {{FileName}} ({{SHA256}}) on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Companion to Q22 process hash query — covers file creation/modification events. Same IOC list maintenance notes apply. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Known infostealer payload hashes in file events
let MaliciousHashes = dynamic([
    "3e20ddb90291ac17cef9913edd5ba91cd95437da86e396757c9d871a82b1282a",
    "da99f7570b37ddb3d4ed650bc33fa9fbfb883753b2c212704c10f2df12c19f63",
    "42d51feea16eac568989ab73906bbfdd41641ee3752596393a875f85ecf06417",
    "598da788600747cf3fa1f25cb4fa1e029eca1442316709c137690e645a0872bb",
    "3bc62aca7b4f778dabb9ff7a90fdb43a4fdd4e0deec7917df58a18eb036fac6e",
    "c72f8207ce7aebf78c5b672b65aebc6e1b09d00a85100738aabb03d95d0e6a95"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (MaliciousHashes)
| project
    Timestamp,
    DeviceName,
    FileName,
    FolderPath,
    ActionType,
    SHA256,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 22 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVU247bNhD9FUJPXsBISFHiZYsWWGQbeNFuECB-ixfFkByu2dqUK9GbGq7_vSNfYCN96FP1JA5nzjlz477KsMbqvvold98ye4ZV8qnbDuxjWiGbwbDEoZpWf26x383xr0Ke79-z2TaXe3YKSTl2Q0FYYc82sFt1ENjyGEdXLI4w-Ia5DIu8wnJlOGGzH1nYkYTkJ18XmdG3qCTWPARneW0FeKE9RmuFxBBaB1b4YNtG6gBGobRKt9rbYLQAUztRmxoW1fQCFcDaSB7cUUBwMjQYVMudlzKCjS46Y6Rupat9LWrNGy94rEMUtRc2KnkD1dShFRERhELwrTLWWHBaWq6ciyE0QjUCkdDq1ippJRjdRtOij5xu9A1Ua00AbYziXDfaR9IiYt1619APUtroQTRNLYXS3HohtbIcVdMCN7p27gZKOq9q8KApVmuCdc7GqMHyGFwjoRmVIQ-IXluhQ2wNCIOOSxXBK7yB8rqOpuZUbg3ooja-dYroVEtHchWO28A5mFaQbmmAuLikZgTSBrZdVIv8cvfDIj_iW_I4DtDP58b_zb4tsUcaiFccSurybyWtcXLHfmLw2k3E8u7q82X2ULdqnJ3Jd7NydNr03e_oy0n0nFCGAuvNOYkT8yea6LNhFHF77FYB-89QlmfDgx_VzHebi8eJ_Xx4yqkkKKT6c995HIbv4P51_6FbryGHX1NGWpp-u8JHHHyfNiMLrc4jFtLO_vivxQHfd8Mw5jqiMt8jjAiMsG836h2RjOFlnsrqusRPN8Bj5cZaHtf52I57tt9f8jgc2GS_P-V8ONwxotjvr0U8HC4E_3sasUd6Y7LfPeXnlLeFXp17xadVygX7N1jNum1PJvGOnxV9odg-lR3JWWNI2_VF6gco-Nr1u6POiHmgKYRhFD6t1qn0OEe_zInYCO_ry7QiCYRDvmlsZ5dH8_5sHSeDgJ7BL089PZmfwseEq0Ce-2pG2X86vaHXylUHkj48DAPSi1n6LR5eDv8ALEn0AmsFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 🔵 EMAIL-BASED INITIAL ACCESS

### Query 23: Phishing Emails with Infostealer Payloads

**MITRE:** T1566.001 (Phishing: Spearphishing Attachment)  
**Purpose:** Detect phishing emails delivering ZIPs, MSIs, or VBS files typically used by PXA Stealer and Eternidade campaigns.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "InitialAccess"
title: "Infostealer Phishing: {{FileType}} attachment from {{SenderFromDomain}} to {{RecipientEmailAddress}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
adaptation_notes: "Remove `| take 200`. The join on EmailEvents may need ThreatTypes filter adjusted for environment. Change `Timestamp` to `TimeGenerated` for Sentinel Data Lake."
-->
```kql
// Hunt: Phishing emails with suspicious attachment types
// PXA Stealer and Eternidade use ZIP, MSI, and VBS attachments
EmailAttachmentInfo
| where Timestamp > ago(30d)
| where FileType has_any ("zip", "msi", "vbs", "bat", "py", "lnk", "iso", "img")
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(30d)
    | where EmailDirection == "Inbound"
    | where ThreatTypes has_any ("Malware", "Phish") or DeliveryAction == "Delivered"
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderFromDomain,
    Subject,
    FileName,
    FileType,
    SHA256,
    ThreatTypes,
    DeliveryAction,
    DeliveryLocation
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 23 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U30_bMBD-V05-KlIEBRUeKjGpW0FUWlG1RtO0BSE3uTYHiZ3ZTkvW5X_fOUlZQGza4_qQ2p_vx_fdnb0XSuYoxmKRkk1JbeAql5RZ2JFLYabW2jqUGRpYyCrTMrEiEN9LNFWIT479Tk7gplRuDM8BsBfAlragmHRpQTon4zRH5cBVBdpIseviywSWXQKpErhyaBQlMkEoLcLX2SKA-XIWNIef3y97UThAQ3XyjHi2kfoJuxQNAlNB60ire0c5Do7gHciNHpyN0qPfRteUYchsIJX2XqoKBpH4QUUkAohEbqldbFe2XaykaxdF1f5n6rFdkNXdIt9EosnwoEnBI6nkkpRifYNIAf8a0lfbVoEH_olw37CJMCWDsbeGy0tOO1MrXaokEi9Nw9SgdF6h7Uucy2wnDbaMm8YxZ9AGppjRlps76YXuMGyCs5WCW3Q7bR7naK3c4CzxagujH5hQmz5kAdbJvAja_SeMqSCW3HYsSQy7dmdLVAmaa6PzP-FTzV7qAJcrn6fb-f7d8gD3tl7swfZmcnZ-0W16peiQl2JfgR91LD3M427KDKdoY0NFg4y5JI45QPFq5JPW1yM8ubYZXf5yXf3orpmc9bNPscyyyg94Aqvqb3cg5hJK2ih7zDS8gQvJZf66vriZHY0x7PeHCtR1_8KtuYp8-LqkbOQ042-2p64POf8D7WuD_OiouJqpOanSoRXj09FoGAhS7LKV2Y0uDYNno-NhR3uJno-rmHOOCZX5Qc8H6XCjTdWUkRzJbBLHrJjPc3IGQ4xTRZyP430T4en5xcXxcHgq7gLBNeKIU1yTd9TKW-w71JedQ865HCv9JA7Gs-SaMON3c7w_nC0M5ZLnri00-7zZAFGzOjuxFvmddabE-q7-BcUaaQCvBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

---

## 🔵 COMPOSITE MULTI-SIGNAL QUERY

### Query 24: Multi-TTP Infostealer Scoring — Devices with Multiple Warning Signs

**Purpose:** Generate a composite risk score per device by counting how many infostealer TTPs were observed. Devices with 3+ signals should be investigated immediately.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-let composite scoring query with 6 union subqueries. Exceeds CD character limits and uses complex aggregation logic. Not suitable for CD — use as periodic hunting query or analytics rule in Sentinel."
-->
```kql
// Hunt: Multi-signal infostealer detection — risk scoring per device
// Each signal adds 1 point; devices with 3+ should be triaged
let timeWindow = ago(30d);
// Signal 1: Process masquerading
let masquerading = DeviceProcessEvents
| where Timestamp > timeWindow
| where FileName =~ "svchost.exe" and not(FolderPath has "\\Windows\\System32\\")
| distinct DeviceName
| extend Signal = "Masquerading_svchost_outside_System32";
// Signal 2: Renamed python binary
let renamedPython = DeviceProcessEvents
| where Timestamp > timeWindow
| where ProcessVersionInfoOriginalFileName has_any ("pythonw.exe", "python.exe")
| where not(FileName has_any ("python", "pythonw"))
| distinct DeviceName
| extend Signal = "Renamed_Python_binary";
// Signal 3: certutil decode activity
let certutilDecode = DeviceProcessEvents
| where Timestamp > timeWindow
| where FileName =~ "certutil.exe"
| where ProcessCommandLine has_any ("-decode", "/decode", "-urlcache", "/urlcache")
| distinct DeviceName
| extend Signal = "Certutil_decode_activity";
// Signal 4: Registry Run key persistence from unusual paths
let runKeyPersistence = DeviceRegistryEvents
| where Timestamp > timeWindow
| where ActionType == "RegistryValueSet"
| where RegistryKey has "\\CurrentVersion\\Run"
| where RegistryValueData has_any ("python", "svchost", "\\AppData\\", "\\Temp\\", "\\Public\\", ".py", ".bat", ".vbs", "autoit")
| distinct DeviceName
| extend Signal = "Suspicious_RunKey_persistence";
// Signal 5: Scheduled task by non-standard process
// Tuning: Exclude empty InitiatingProcessFileName (system-created Office/Intune tasks during provisioning)
let scheduledTaskAbuse = DeviceEvents
| where Timestamp > timeWindow
| where ActionType == "ScheduledTaskCreated"
| where isnotempty(InitiatingProcessFileName)
| where not(InitiatingProcessFolderPath has "\\Windows\\System32\\")
| where not(InitiatingProcessFileName in~ ("schtasks.exe", "taskhostw.exe", "mmc.exe"))
| distinct DeviceName
| extend Signal = "Suspicious_ScheduledTask_creation";
// Signal 6: Browser credential access from non-browser process
let browserCredAccess = DeviceFileEvents
| where Timestamp > timeWindow
| where FolderPath has_any ("\\Google\\Chrome\\", "\\Mozilla\\Firefox\\", "\\Microsoft\\Edge\\")
| where FileName has_any ("Login Data", "Cookies", "logins.json")
| where not(InitiatingProcessFileName has_any ("chrome.exe", "firefox.exe", "msedge.exe", "MsMpEng.exe"))
| distinct DeviceName
| extend Signal = "Browser_credential_access";
// Combine all signals
union masquerading, renamedPython, certutilDecode, runKeyPersistence, scheduledTaskAbuse, browserCredAccess
| summarize 
    Signals = make_set(Signal),
    SignalCount = dcount(Signal)
    by DeviceName
| where SignalCount >= 2
| order by SignalCount desc
```

**Risk Interpretation:**

| Signal Count | Risk Level | Recommended Action |
|-------------|------------|-------------------|
| 5-6 | 🔴 **Critical** | Isolate device immediately, initiate full incident response |
| 3-4 | 🟠 **High** | Priority triage — likely active infostealer infection |
| 2 | 🟡 **Medium** | Investigate — may be early-stage compromise or false positive overlap |
| 1 | 🔵 **Low** | Review individual signal in context |

---

## Hunting Workflow

### Recommended Execution Order

1. **Start with IOC-based queries** (Queries 20-22) — fastest path to known-bad indicators
2. **Run high-priority masquerading queries** (Queries 1-4) — catches the svchost/Python abuse pattern you're most concerned about
3. **Run the composite multi-signal query** (Query 24) — holistic view of which devices have the most overlap
4. **Deep-dive into flagged devices** with the remaining queries for specific TTPs
5. **Check email delivery** (Query 23) — understand if phishing emails were the initial vector

### Tuning Guidance

- **Time window:** Default is 30 days. Expand to 90 days for baseline establishment or narrow to 7 days for active incident response
- **False positives:** Query 3 (broad masquerading) will need environment-specific tuning. Expect legitimate software updaters and installers to rename binaries
- **SOC integration:** Queries 1, 2, 4, and 5 are suitable for Sentinel Analytics Rules with low false-positive rates
- **Platform note:** All queries use `Timestamp` (Defender XDR Advanced Hunting syntax). For Sentinel Data Lake, change `Timestamp` to `TimeGenerated`
- **KQL compatibility:** Negation operators `!has_any` and `!in~` are not reliably supported in the Advanced Hunting API (cause "Unexpected: !" parser errors). Use `not(... has_any ...)` and `not(... in~ ...)` wrappers instead. Simple `!has` and `!contains` work in standalone queries but may fail inside `let` statement blocks.

### Related Workspace Queries

- [rare_process_chains.md](rare_process_chains.md) — Complementary parent-child process analysis for detecting unusual execution chains
- [endpoint_failed_connections.md](endpoint_failed_connections.md) — Network anomaly detection for C2 communication patterns

> **Note:** Both related queries are in the same `queries/endpoint/` folder.

### References

- [Microsoft Security Blog: Infostealers without borders (Feb 2, 2026)](https://www.microsoft.com/en-us/security/blog/2026/02/02/infostealers-without-borders-macos-python-stealers-and-platform-abuse/)
- [MITRE ATT&CK T1036.005 — Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [MITRE ATT&CK T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/)
- [MITRE ATT&CK T1574.002 — DLL Side-Loading](https://attack.mitre.org/techniques/T1574/002/)
