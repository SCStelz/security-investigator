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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1U32_aQAz-V6w8gcQoULoHHibRXyrS2FBB06Slqm4XQzwld-zOSRsx_vf5IBTaDaS9D0Uo8X3-bH9nexUZlWM0iO4xvCQwqTi1Bi7JKFfBWPmfBTqVkFmA8uBLnVrPbXxGaEyc1eg9DDVTSVw1o1YU0NUMn1koz87grjA82HGSYXRLh_IP-QniuOh1un3QKWUJLOsgqg4SG6Gd2sJpHMCYtLPezhmmqAsnx3CZ2QW8g8nXIUwZVSaxrlS-VLQw0I3NNZaksc78pkTDPja_4ClFh5LgAj2TNY9MOTaa8AHUwjZ6_bS5B40MMSkWbM1ySxl-Eu0ATeKfiFOIo4Ny4uiE7xd0XuKNzNx-drQQ0bMXulT5R2UqaMTRciPg05auBTvD2-_zrWGTrOj2AzXHBuQ3k3I8iwyt7fdWhRClNgy1tnJVB5ajZR49t1mCbqI4PYY4Uewxlyub58okH8nsIG88_oh61HF6N-xdvG_BPS6t41HSqlUYJdK2rsjwGr12tAz3L817LW2qGdTfmrdxcB9gHexvowmuniO2r3o6U4WRhpZmf9XW6NswS8mDPJyimCkPc3fYvmQS0oolTj0YAagck84Qkk3S33Hr_o-DJjliqZLAEoqVwtuiRQjKM-IsrIWDRF7m-BSlHK9W-_Zar3eE_9Xdqjt3KB5GVyMzJlMw-mjQ7fc7rWjDW6rsTpabGHv9dqfWboolhuUmwknxVOQ7Ua8U48K6aqPoHI3Hm1KFGRNATuxwhjo1JAGF8Fs063bO37c7nYvooRXJ6hNKcaMwdNYExKq2zqpluPyxCqJitAOPklvCLBHkKnoZnsH-dS1F-KHoLtufXYHrh_VvJdxlq2AGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    Protocol, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_aMBD-Kyc_UYlSaNkm8TCphVVFGh0qbJo0qspLjuQ2x2b2BYgY_30XSEqZRt-Xh8i--3zf3efzbZTVGaqeesByEcO44NRZuCGrfQEjHX7l6HVMNgEdICyj1AVu4RqhcY-8cv4n9J21GDE5G85UU5UHiimuWaJeXMBdbrkHNTY6YGHuXVbzZaeJZlaiTFzuI-zBiCLvgpszTDDKPXEBN8YlcA7jr9cwYdQGPfR1ttCUWOjM7ACXFGHF_2GJlsPM_oZVih5B2DCU2TwxZdg4g_egE9e47KZnB9DQEpNmwY69izCEWzJ4L2oB2jisiFOYqZcJq1fOfkEfhG9o5-6Tp0RkNs_hUh2etC2gMVOLnSyrfbgm1Ia_91d7wy7ZhXc_RNqZBfmmUk5gkaG531cqCEtlOFnUSb8zMfqx5vQU4pXSTh3puyzTNv5ItoY8YOYYh-Oj7dh5PjJ89qbaSyB2kTNN8SwENoybVbHDWJrR5wYHGCJPi_KapSUHyKIS2H80JO3Tk1fwvQBdtyZZRr_wcsxDTCHJKQjiuEdbR-2XBwzAKcnPCUGW5ZYiiQu7XulfgpQMuJ6TYV-aAzuDFmLNGpakYYoGE6-zlhRQBuQpsSkf6QuSXhnnkPzLx3Suw3mVG4hnszlc_nZbh_yvRZl7lGlho2JoR2RzxqB6nW633VS7vJba3Mm8EONlt9WuCp7gEst5IdXKnKM8q5XoC1vifOmo2vHaxjLT2DsjmIzY4xSj1JJwSsxvatppX71ttdtvxC3rdx1Zd9RjU8lwEYYBzneiiXqC3lTWabEor3Cko1S6XdXgYXxLaGJBbtRz3_YOy63UFK5DQBmn7HPcPm7_AG-4lNO0BQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1U224aMRD9lek-gbQlhJA8ILUSykVBIhcF2qjqRpVjD6wrr731hbCi9Ns7TnYDgZf0tUhIMD4-Mz5zZlaJZgUmg8QteG6c7-AS4S5oLfUcboJ3UiBMKuexOOpBa2w489JoGGpTMFW1kzT5FdBWU1x6Yjk4gMug_QC26ejLg4-EM2sK0EZ_dJ5pwawAVRO6TNPdMc6llwXz2BDAzfX4G9ig3cvl00GW3UstzJPLsqauLMv0GS4kx1trODp3vkDtifI3POVoESg3upjmB7Fjqw2fgc1Nq9fP2xvQhVR4TWLApz-QbeuRJVsgowTaW-Zz-JAzR0BKvqnoTU3Zv168v7k_6TcXSY7zJVeB9CfUZDkBh5beGHUsicZBS23kEsHGg5oPvpSCou13pCfiTamlNT-R-0wDfaYkFfWpKNOX_y8KR4XqwJBzQ83eijQSNn9fk9aBuj2npiio_2Op8e3BV7SOujTSM3Nj5VxqpnYo94EUEYFvVzHSpAqLhqvROxz757t17iH2K55cDnvHJyncYWmsH4m01mckaCRsUHiGjltZRtfRYOw7-3k03ufuDo1bRSaOU8MRTD2WPmf-2QogHeRynqsKXHAlecQEanHodQ_7QD1SAh4RLMZRF3Bb-dzoFGh-n5jFFIwFpo0nn1DMxXFmIprpkfS3VYfewxRaP5Ve7W4KW28Ks7spaEWsVhvHrNcNy_8ky8wihTWvRvpK6uDRJYPDfr-bJlJ7GlamLk2wFOz1O936_RNcoJW-osdTVhmKRphTEmFubDw4wxlqh-cLFk1OgEJ6i1PkuZaUkAi_J9PD7tFJp9s9Th7ShLYdUdI1GY1L25QQqzo6rcrYtSvGc3Jv0oBH4kKiEoRcJa_OHWx-rukRbugc0lr3NuD6Yf0Xpvl6CywGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1U227aQBD9lamfQKKEUNIHpFSiJCiWmhAFt6pUR9VmPeBp7V26u3aCKP_e2WBjK5eqz-UJz87lnDNndxsokWMwDq6NlmgthOoHSkdaQVwMB8cjkKUzaPv4gLBYi3uFCdxtYCZ-IthSpto6fxb0gl8Fmk2ED467HR3BRaHcuF1tm-pWIejCWUq4-cY6zN8NobOuoFANpRsrbrjQhZE4hkuSRlu9dLBAWRhyG_iY6RW8heuvE1g4FBkamIp8LWilYBirMyxJYsXwvETlbKx-w32KBnnKCq2f8t1Rjp0ufACx0p3hKO02STPK8IqFgtNTiIOGVBw0OaEiR8Jxv2rSoSgVlqtapP9eprMEzbVwKbyRWjlB6rG80mdfyxp5cWIF_IsYuHVMuLf_3vP1o6vARErN62hFamz152FmFaiwTHWeC5V8IlVnvsry1fOnrZ9l_MOQL2gsryhUSz03tCIlsidzFxeT4cn7HtzgWhsXJr1KhTBha5oiwzO00tDab9rb_UWrQGHRtj3bacx2g_bRgI_SQaRhOp_NYH7n1wBTrco9RPjsKGNPdtt-F7B8cl_ApcIBWbiaR2zBg_v7EKXkrZ-QFI7BPLsMoA2kOsv0PcvTZ3Keg4vIZS9e49euYBsQcNfttnHNble3_W9FWxrk90rJTaguSRVcFIyPR6NBLyDl0JQiu2DgHByO-oNKjAUyXEbJSuSYUJHXKk156Eobf3CGS1QWz0vheXFCTqxLhDJVxAO54bcgOh6cnAS3vYAfIm7HJeT9rpU_3VbRaLP2-7wUMuV7EdTJYTIjzBLO3AYHg4-bvzsmYCfWIr_CzhS4u939ASfNFQDjBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UYWvbMBD9Kzd9SsG0aZZuEOggNC01pFtZsjGYS1HtS6zNljzpnMR4_u87JXbT0nWj-7R8ik7v3r17p3MttMxRjMRkOoWZSjAzMlF6CVE56B8P4ZPGTYExYQIeMeVbB3cVfESfl8C1NTE6h04E4keJtprjhpju6AguS02jbZZ7yls-5s063qLjg7WiFHLlcklxyjBfz0V6gisV4_kKNfHpJ6xTtAjMjI6U0bekcuwdwDuQS9MbDNODPWgce8S8KhBOTyESYS6X6DvCJBJg7ENAKh0jJlnm7yOxJwm1IiWJC7atf0brOCvUC_PBqqXSMrtQGb5nufDq9Cm-u3wg3mlDmBdU9V7Czp2xyxcmLh0YDd-1WWvIpfNj2HldSCK02v2jevbgVuoKepEoKkqNXh_iBiMRQBfYn8clGUWvd4Gt5zzJbzzgSAP_5jwVRzIvgt15N0VfpQ3srW8DnYruaLIE7bWktA086-uz939l-IMXz6WcmTyXOpkq3UFml-PByZuAF6QwlsIkaHsNE94QW2Y4QRdbVfh2_dohsUkPn_12ThJsu2B3LMNW7YI83hoXMI7TU6145lA6D6_g-ssYZoQyQwsLftUJLlA7BFxJ394h6_B3NFeU_WbzR_e7XdcvsahpoNtxr80_ybrez7lpurr_gwELi5yh4yrUV0qXxN-v0fFw2A-E0rwyK5ldmtJycDA87Le6Z7hCq6hi0axLlXnX0JkkXBpbbbvZljrfVWJArsjivJPIhF_F_PjkLbP2B-ImEPwZY0pOU95qoz2ibqN-G5jzSsYpvy_RgcPkQmGWMLIW929rtP_bcBNuzF7yd5hsic1N8wtLvcWl5gUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUwW7bMAz9FUKnFHCTtsh2CLABWdOiwdItWHIYMBeFKtExB1vyJDmtkXrfPqpxkmbFPmA-WSTfE5_4pI0wskQxEgpdqAMVfXxCmKCymswK5rIprNReJOJXja5Z4lPg4sEAbmoTRnCEqj1qCBZ0RCNUHRZ6s6-zT2RAPnDFSWoYPcMVBSpleEEBeXDSIdg6eGLo_PMUpC7JkA9OBrImNRNck8K5swq9v1qjCT41z_CYIwO5V_Sx7p5ZsXcCH0GubO9imJ8ciq6pwC-sFj78hvRIcCoOVd0Ol7YspdEzMgi59PfSNNBLxelWXCoSphi8XnSZHJ-Okru1Af64qnaFkirfMRwvTzPo4vHnpfXK2Z-owha_ZHE-yLJKtuvtmURNXWCslOXBvIq8ldMlpoYnwGdrVl3J7nj-lX9LcW0LjW4uQ94FFjfji3fvE_iGlXVhqpOuw6lmA7m6wAl65aiKk2Ibzb-PYRFQFuiiDfyxnQ5Osg9Z7RWbRe9N1X8xIGTW7UH76gq3nvEJoK9QkSyKBkJu2WlBuhVGUWCsOY1QyihSQ8byfZ_7jO2EJYUiXoutdUd_bzLQ9tHERsAa2GwOc2hbeGg48moQbbsj_R_UZw75phvVTM0tmTqgF6Pz4fAsEWQCurUsbmztOHgx7J91uha4RkehYVElaqrLneBLpl5ZFxMTzNB4vFpLH-UnoqTgcIkqN8QbMuEPsTw_H56Ju0Tw5WY6hlA0IWvh7KaLLpsqDuaWbw07UeyKp_qasOCXarQRe9ONDr8tC_Bj75Hfr-BqbO_aPxKF7Vn8BAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_TMBD-K4efNqnrtlIQijSkbuu0SAwmWsEDnZBJrsmh5Bxsp1tVwm_nTJN2sHUSvJGHKLG_--6-8-dbKdYlqki9x_CRwqj2JvZwSqztEsZ3mNSeOINJYqnyTvXUtxrtcop3XqIOD-GyZh_BH-HEHm1lUd6AGw635pixhE1MbROM4IoSa5yZe5gIzJJfwmlhMjiAsQQzpTpFmHjUhVAtSMPHXHs3qqoZn-OCEry2JkHnxgvkQP0dbnO0KBVk6DwZ_uypxL19eA06M3uDYb6_BbWxH9A6QcY8N-8sZSK9uKAC34oiODmBmVqret4XKTMFMwZ5jIWYyZMO0v6GiDqibR0b0LMfD7I9lucJfCCtrPmKiV_XORX5zuuy6q3_110L0e3CKEmMnOG9lY6--zVFivZa-7xdaKs4M2WpOX1DjL9vPNGGFrhT0a79f6B8WN7kcjR48bInZq2M9XHaa5sRp2JrWxd4jmuLSiYx9yMGTKSPmjKG2qEDDXa37b1pnY9Q6oISMrWDfrB2ew36kt3LMXXBX8KVI6G1NXO4Lrfkc2DDB3J8nGqbQkjm-lJsKMZPyRc7r24Eq1XXoaaBPdN2LYJ7dtkHw4LbWqJpOvL_phVzizKROFnGfEUsOZyKjofDo576VcJCF5cyamRxMOwfteImuMAwakSZlEx12ak-0x4zY8PGOc6RHY4XOhhPACV5i1NMciZJKISf1PR4cPxK3fSUzB6hkxAKLjQcdlft6nRZhVO60kkuVlQdOE4vCItUkCu1sWG0_WxEgBs5hzJnva2xuWl-AojSxjytBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUW_TQAz-K9Y9bVLp1lIQqjSksnZqJAbTWvFCJ3QkbmOU-MKd063q-t_x0WTdGOydPEQ5nz_7-87fZWvYlmiG5hrjRwajWlwi8IHY-g1M7jCthXgFs9RTJcF0zM8a_WaOd6KokxOY1izDFoYP-aUtKCVXB-gWbgVhD4ejiaBnymyGUFmJi-MFj3FNKV55l2IIkzWyhAXfw22OHkGrYRBy_E2oxKNjeA925Y76g_z4kJQwCdnYuanyBX1QTMJL99nTSuUUF1TgJxUJZ2ewMJExyeuuUl6YFwqdu7K0nH0kRshtUGQUtIdU3v3AVBYM-syVXRBbVp39ei8qNmwCozR1eliPIi2jdumKDP2VlbwJPKfQbDxj-Uell1Q0KbPpqP_mbQeusXJekqzTEE4ynbGvCxzjfmh6ijrpR3ObCdoCPaSq1dKKoQ4YwIJ_aiFihVQe9Q3iGmvgP4zR1e6iR9mCv0f_kZb1NXP00y1JDuz4lR4xZ9ZnEJuFrpKNZGROUuATnn8x5aOO4Bi228OMdru20n-je-lR7yKnm4QvibVHMMPeYHDaMb8prG0xdbXXYH_QPW3EzXCNnmSjypQy1WWr-twKrpyPG2NcIgecrG28QZpQknicY5ozaUMt-NXMe_3eO3PTMXpXtZxCKFrOcdzdNtH5poojubRprr4zbXKSXRAWmWZuzYPnhofPnQoIoxBQ_zDia9zd7H4BrtZh5qcEAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVV74_aRhD9V0b-UiI5HLmSk8qHShQSHVLSoECrSnUULfYYb2PvurtrOET53_vWP7DvaNXPtZDYHe--eTPzZnwOlCg4mAWfdmllY-E4ofXJZVrRJjaydPTuiePKSa2CMPizYnPa8pPDhbs7eqyUm3XHS6NjtpYtHaXLyFa2lLHUlSXuEKgUzrFRNlK4vdAHNpZ2Gqdz3ksnC7insoYb4xIJlZBhTzBpzbSTShjJQFjyQca8bry-O7ByMP5Fx4wNk1R7tt7lV6Dy6BX9SGKvR_fT7FV_6L3M-WeAUybsV6FONIqC3nsUhNTtjy8N3zcGgBEebajl8SsigteVSvUnI_cgm_-7lxvUKyiys-nzJ1UiURlt7IxYxTpBdJTmYm9DclyUPq0Z1rotIQiEnlMinIBXc_CpwBVZlNoMs9SSXuiiQKo_SDUkWUcWBa9jiqIoaO42ZGH6rt9fH5BeqdyDaMWv_cL0pe_gdsLyw7TB8S9H7fIg8tEzNKoVUhSo-SCugYIaPHCL5mW5RKh-2aD5xRaJ6SzPUa-CptToos7gXWVBNpGGY6S5llcPv652uYz_Aev5A-T1b3PaOBY5wKwTkCBqR4tZFP0CfHuFasEdQ_ZGFA1pw-gu6-y41PYmsYt7ukMyU5kP1NDhfOOTQX0bmJ3RRzhrNkeR5zwE81CGEzSLFPlAGx1UnCElrSZTpCPVT22Bkj3ML-L9qfHVCM0Js-ceq-4zzIQ_kNLGskUnIitFGTb7poF9a7SGeRxrTJSBpeudbqvzhM0aam8NtwJuX6wUxonwbNojL5Bu3t9CbB7n928fQvrMXumrJGwJrxIMQlPlvGRbT0g_GmfBkh0i7YahVFBpaWAz1_mHDtT9kEUbc0gC_74RB8IBTKYktDCmD1p_s5T68fJfMzZu-Ndtd22SMZh6TLeVLvdDfjBUWsRrM8zofO6SdLk0-MPGw-987kt2uXTY_480pHV7qfi0Uh-lqhzbYPZmOp2EQc0R4-dRVwbG--l40ka2YXygpDshLHyBZFV0IS9Afa-NfzH8OhbSGd52vIH1e7B9M3n7w3gyeQi-hIHvOndaciq9-rTyJ86tdXsqfYE-ijgD9aA7vEreS84TnDwHV_nN-uUF_O0cqcAX2ZmKL18ufwM6iu130gcAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessFolderPath, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVbWvbMBD-K8KfWvDStGQMAh2EZqFh6xYaUwZLKYp8jbXZkqYXZ8b1f98pVmI3YWxf50_n83One07PnetI0AKicXQPG26srsi9E-QjVGQB2qAHBIMojn460FUCvyxCLy7IrRN2TJbOKM64dIbofvgPDGcaqOVSkGepiepyrcQUSs5gf96HEoQ1K_FCthloIFxswPjAJ8sLODsn7wndyLOrUXbegSbMI5JKAbm-JqtD8Q80d7AEu4o67P6b55RR80RFRc5WguCDMHxunNZYw4OvUQrvQQ6rKP4r5oun8w-4JWjP2PiqkAS2byYZ9gybY7oOlr52c1r3jtOUWnpavapsJn2pB3vbvpiSZdLYo-ImSvk83mxh3kigUK89C7fOOQu-ffxAVS0CjXDIYE1tsMq1CRYr0l4UdVbyACpMhmfvzK1hmqvgZ4eXAy25xf5lkOcBAdo6y_PQvxeitPwOzLb4BGViLC1UiG_l9RlVHRydWIKjp4gjz67XvdCTOwj-ueCWo7zFZqEl3qyZ8bwfd_L9RhYFFeknLv4Imck8Bb2gNovxXCW1nadxYDNPcQS1y2EKbbeQEA7i4uuELC3QHDTxPcB7w7aZ_riRktOT4TQDzGuxg339oWw1BxNjJgWM0zyvCErKAFGSC18osZIsdjIjbRUIRrUj7ZSsuaBtOI67M6DfbDX3FWE4UjIDJODrtAm3ud83vd1xvHrGpK5PbqRp_LzUdXe9TbPP-V935VkDLlfBqrm448JZMNH4cjQaxhHmx81B81vpNDqvRoNhILyEEjBRhWzxGO6KfSduqIWN1P7D6_1dcKshAZYJjqdhtm9Rcvl29G4wHF5Gj3GEPDHfFJ6516UUHlEHrx8dTHhHWYb6jfbgeTrjkKeIrKODTMed2SADMzEG8J9htYPmsfkNfXn6N24GAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    AdditionalFields, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUYW_TMBD9Kyd_QK0Udd3ovlQaUtUyrRKDikYIiU7I2NfmILGD7XREIf-d89ou7RATfKSf0vPLu3cvz9cIIwsUY7FUGeoqRw2p9N9ggc6TD2gUQm_qah9kvphdwwtYfJzAMqDM0cFChoDO9EUivlfo6hR_BOY6O4ObyoQxdKQhkiqHMpA18KUGX_mSFNnKQ-msQu_Rrwy_ubSVUziGo6bS6JO2ZSduZWa4JYWvt2gCE_yE-wwdApkN-tjrc6ACe314BXJjexejrN-BJioi0rpEuLqCVedBtGAaxaJeiYhniV9RhZUB_qXMyNKKMtn93yl4yz7uCxOlLM9_VLmm_BhwbXONjt3L9oXFzoKpLQoe9g2ZA3JuKBCbZjZ7yBOm384_RG-smZu1fedoQ0bm__AKV3SlwnPov9H4dLyJ1hStjlow1z6B91haF-Y62bs315whx97P0CtHZURzkp4JwUOYEPxJxDys7Uk-Bswf-Msd5-0kiwmgL1GRzPM65vIxjHBPIYOCfCFD7AHbnU0crbUdsNqoIqQU8ofr09E_uUk7nTpyN80fP2fbAlM3TZeltj30-H8sWTvkPWBUPTe3ZKqAXozPR6NhIsjwotjK_IZvNxcvRoPhfrolMguFmkcrUFNVHMae8iwb6-LB0Tbi04KCwxRVZoi7MdsnkZ4PL18OhsNLcZcI3gTMN8M1mYfURUSzr8bLzoS3UmUcYHEAz_UumGLciMdAjrvHlifwE_aA11twFbZ37S_QsJvqOgUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    AdditionalFields, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVU227aQBD9ldE-VEFyCUnJC1IqRVAUpKZCjVVVKlG1XQ_xtPauuzsmtQj_3lkMMUnDB5QnM5cz58ye3bWyukQ1Urcmx6wuMINUh18wRx8oMFqDcDL2TWBdzCdTeAPzr1dwy6gL9DDXzOhtTyXqd42-SfEPC9bpKVzXlkfQNb4NFRpakoHwNIjjoKobtLATXJHBDyu0HBb2ER5y9Ahk7zEwOfudqcSTHrwHfe9Ozod5ryu6MrEibSqEy0tYdHqinLFHzZgtVFc_s8SkWbDn3hkM4Usk4uzMLp1EstrwJ9lMC9bpiBAgP-f_RZhSgdueXIdjTbvSsStLbbOPZF-vfoTKu59ouG1MRbdkyypp_7d7irN2gU79LnCU3LH86_KPVR_w3zPIMoocdDElLLKQwGesnOdZluzozjKxiZcjmWAwnqpYLWY5MJcgPrOX2R7bC8cEWMoeD2zTF3yWVUGoQ0WGXB1aa23bZUgCuHWfLooGfjRxtVEDBnggzqGkUGqOM2DVLkEct3R9YRtZcEpc4HOiLy7LARmQ7vW6O5_NZg_z_6heepTbbE0zszdka8agRmfD4SBRZOW6r3Rx7WovwfNhf7BTd4uCQtyItBIzqsu97LFouXc-Jg7eFMmWxB5TNLklmSZo31R6Nrh41x8MLtRdouQNELwJLslujRUr1rtoNLoA3miTiwPVvniWtd5To7V68tyo-9yIgnAlO5BHin2Nm7vNXzIg1zEABQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UUW_aMBD-K5afWilQQHTSeJjEgKpI64RKpFUaVeUmB_GW2Jl9gUaU_fadGwfMpkl7XJ7sz3df_N3d5z1XogA-4jOV6BRSttA7MMsM8pxN9U7lWqRSbdhC1G5pecR_VGDqGF6Qsq6u2G2lcBSm7SRmDDxdootCqNQybVjq-ZhIUG4l1itF-ROK0Iowo61li4cxWyKIHEzEZghGyVSkEDEiYRozMEyqtbZNCEtEUQq5UXalprCVCSyMTsDa2RYUEvjKdpQClLMBi1KrJ5QFXFyyD0xs9MVgmF2egm5kDp-pGhT9k12seOk0WaepCy-w4hEjbGezYHeMeJIWGjwg9JeZNDX4JBWwTNgnoWqiV4y-Fe_4SvlCNbwOZO3SLdrotiXuqs15iyzRkMhzbCpQBMlf4HmSSypME0Xbe6BmWr-fq63-Dp0zuE2dzx7OgmYvpSFlVNAgaInCYOejRBsboewaTHCYVCb3knYbwFBUJtMUlJe7Y-dbqWhsLNY5HA9W6q3GpdHfIMGGJaa2WqRp8KzNNLhuemCcJJomNUD-7I4_mCuJUiCV04e0g_G383-gWAhDhf-N6EbnKZiFwMwDy9vx4PpdxO6h1AbnaeR1zFPynalymIJNjCzdJJP7ArO8-ePklyNcWQi9iTpwIWXQxCYVAiu9vbv0Q6SiHv0b2LZjIBd4_kS0Tu7S_dz_MJaYB8_JVTuKYRK5fb8_NehwYM81IUGHDoeW738WvDbOJyqp5-pOKmK1fNQfDnsRl4outhX5ra4MgYNht-f1LGELhvJJTAGprIpW6IT-tNHGHcze7ugUR7yQaCCGJFPSeZKPvvK437t-3-31-nQc9wc9Iu8N-GPEacCIeQpr6aZPKxe992hcl64tdyLJaEp5GzynlwRyetZHe34ctdFpeSAtdmwt0GOPpoLD4-EXhv22SDIGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUTW_bMAz9K4ROKeCmaZcOWA4D2qZFA6xDMRvbYS4KVWJibbLkSXSyLMt_H5XYbdEVu88X64N8JB8ftRFO1igm4vN5fnQuSVUwDb5pMMBFJY2DwSVhcEZLjZATSss3t5LS4YHIxI8Ww7rAn8QQR0dw3TqaAGPB3FiMMA--hqlfOeul5q23mv11imDcAh52AaXTIIOqzBL3bqVjqNy3QeEEbowKPvo5QY6qDYbWcG79Ag7hlcyWRsKXSlI8a5rSTXFpFF4x5OUSHTHub1hVGBA4OEYy3t2TqXFwAO9BLvzgZFwdPBnNnCEjiW1vg1cY44Wva072g3EIlYz30loYlOKxvlJkUIrh8oFXz3BSAh-Z5b2PWyef4S_TdObWfe9WTAc7wjPPHV9Md5V82aTkr8C6SX_esWET_DdUVDrgr-BiIsm6yfb7PQEpdnfQp9JvH_G7g79KfuHwL0o6k_z67OT0bQafsPGBZjrrsphplktoLU4xqmCaxD6L5pUmcgWBIqwMJW2Af5i3UUlCvRMWcXt3CoogOwEl0WRMmeG1la1TFUvv1q8w5BVyj3TXIAxxyNkQ88UwJkLdWjKHHG-Be1FydJVkP-RcUy5UGLLdePSDMdmx2NlrIA-pIy-l7h1sNk_8b7c94v9S_jwgD7dT65m7Ma4ljGJyPB6PMmEcJ72U9ponlA9PxsNRV1uOS0wTyoXVqE1b90VfcP4LH9LF5U8e4131magNBSxQVc5wLMb6Korj0em74Wh0ytf9-o24ywQPMCNPcW6SBr1L1pvutFg3qUk3kh8Rh6I3nukrg1az5UY8inDytNxyLfEsRuTXi0KL27vtH6iLWQQQBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessParentFileName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUUU_bMBD-Kzc_tVLWFlYeVolJQEFUGlO1VntZEDLOtfGUnDP70hKV_vddaEoLBd6XJ_t8_u777j5npUjnqAbq1_mke67ZpDD0rijQw0WqLUHrktGTTXSCMGHUmZyMNdfBtorU3xJ9NcUHFohuF65L4gEsg_G24A4-IGS6JJNamsP9E7qlwDoTlPACOmmKmrpoO6YhLqzBsXcGQ7hcIHGI6RGWKXoUjDkGto7u2ObYasM30HPXOu6n7V3SiCxbzZLboIy1F5grm-EPkQynpxCrPaax-uDuhctzTcl3SwipDneaKmjFaiNG-45oi1UkgEXFqfBqVO7iB4GAXBab7R7pN8p9knqSbxylLuwxLbz7g4ZjAvmm0gcpkBfRZr9pX62zCZwZ42Q2e5FtI5rtYeXm4KAXry5-1Kv3Ul6OIoKfWDjPoyRqiI8SsZYvMxziZkAyazHYG1YU0Z4DLC2noAnc_awMRjMmIIYGTjU_WSuAbvw3k6KRdNvKeuNNDDB2S_STFLMMErekzEkJHzrChqXFAmMD5GXG9rPUm79ya0e41lx4ajnDFzSfn8L7zwAcwWq1m9d6vYX7X7TPPMpfgEw1ohtLJWNQg6N-vxeJ6YX0QmfXrvQSPO53eo22CS7QW65EWI6JLfOt6AvhP3e-Prh8QFM-qY9UbtnjFE1KVmoJ1m81PeqdfO30eidyvF1_UbeREmcJ8hBntradozp71USnVVFP6EbXs0C1TR4lVxazRDJX6tmBg91yLVrCWZA3qwbsS1zfrv8BdtciLzkFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UTW8aMRD9KyOfiLQhBNEeOFSlEBSkpkKFSpW6UeTYw65Tf2xtL8mK8N87zi4laXLouWgl7LHn-T3PG--Y5QbZmF1xrYRydYDlbA5zpREuHqLnIipnobf8PoFVRK7Rw5SbiqvCwvCEZexXjb5Z40MkkLMzuKxtHMOqDlUHx70o1RYBj2jRwbK-pfNg47QkxHsVy3TumTK8QBDORrQxt4S3crUXOIYrJbwLbhNhhaL2KjbwSbsCTuFtarmd4VYJXHonMISLLQGG3D7CfYkeQdkCQyJzE5XB3gl8AF643nBUnhw3dblTZwy38rOyCCUPN1xr6OXstMlZBjl7SH8fczYdt_NvAX1oh63Kdtyv5CZn_4Bum4Tev6uKQ6ItusTKuzsUdDFAvzURD5EEZ-281fuFytkFJkI4qsazSCrrs-lrBt3CwqqoeKRL6rb8lfhq_TXE_KmySx7LLrC6nAzfvc_gK1bOx4XMOsILSSbytcYZBuFVlYpCVnq7qgcXBah4ox2XAdDcopQoqaQQEA2R0g1oLIii4RGf_Lwh_qG1WWsxwkEb6KjQJx6RLhUkCmcqT2qePMp9gUlhyj_V6ifSkbF8AZJQn_m6T0IS37hWUeNLDS9a4uj0N5qDvt3uWMv9_oD6X9zPxiM9GFY0C3ulbB0xsPH5aDTImKKe91uuL6nhKTgc9Qed8BVuMTU8qTYoVW0ONzIl-oXzaaF1pCbLEz9aNyp6XKMoraLzCO8HW58PBwQ6GLLrjNFrQIgz3KiUSDJpx66LrpuqfRGpNhbZYfNCzhVqSTt37I91x8fhnjSESQhIL2H0Ne6v978Bz18i_14FAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 15 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUX2_aMBD_KpafWimiUNFO4mESKqsaqZ3QyNNGVRnnILc5dmY70DTLd9-ZJMC68QGWl9j3z3e_-93VXIsc-IQvQDv0uAU2E16whRcb1BsmdMq-xnM2tTLDLUl4xH-WYKsEXj25XV2xh1L7yd5I7I2ASQvCo9EMNfOQF1eui5aiBemNRXBLTa53Js_JDF7XqLxtfQoLhejOQlrjHBNKUai1cR6EAsukyAuBG01BZrBFCfeo4NMWtCfJL7bLwAI5bMCFKC8ec7i4ZB-Z2JiL63F2eTQKjp8JAAY6dTv0GVvywRsWS35iY1QKdi5ImQn3InTFLkhPX0K1hf-SR6yV-PeCaVEEPMPx0Uih_tTOy5VC2cou94jcG1k6RqW70hUo0dANNTWGACEAC2skOAcndcYH7bxVHmo6ZqsZfUteVD4zun2-Pe_ai9vKjNCly8HU7MC6DJRqLWSetoedkxYL30kPl95PlN5gp_3w1v6tsAHPPexUwHeiQGueUGOIGnnRubfNDLl3gr6U_nroxIl-gW-9_iwU5_SBf8TwR9TnQ7x_c_Ewvb65jdgXKIz1cRp1accpjYYtFcygRYWoRwMSH3nrmDRKUfVsZc3OBSJbSIm1KJSLSGl-0GBE-5nbEefBszTMImpvTufLsRWsDbX-dG4GlIYPsU-I89c8rq3Jz07kgPIPafoEvQor4XQR_GPAIe3nm60qVtdn0W-aQOi6Pra3afq3_mew1hZoFWpZxfoJdenB8cloPB5GnJIAuxXqwZSWhNfjwbCrdwFbsOgrKjaHFMu8B-KOAN0YGxR3beEBkojn6C0kIDON9BgF-8aT0c3tcDAcjkidjIbDG_4c8YCMr2aw3m8Lo4Nl3UmTqgj9fBJUoQbeG8fpPYJKybLmBw5PjseGCnFT2ja06L0toXlufgN726i2LwYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    SHA256, ReportId, DeviceId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 16 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVbW_aMBD-K5Y_USnKaAuTxodJjJcVDdZqMG3SqCrjHIlbx05th5Ix_vvOJCGoKz9g-WTfPdzL89yZHVUsBdqjn4x-sWDIwEAEygkmydxpA6TPOVhLA_qcgykWsHWIfveO3OTK9cg8t5ngQueWsAOQOE1WVSzexGIqIlzrJwHE-rB2qYawERzGQsJogyi0_CEvCWBKoWKwTmj14EQKrQvykbBYt646yUUDGmsZgbljLiEJs2RJ-1k2ZI4t6TnMA1MFaaEfv89axxL8aZAYnR5OSxqQ0jvTv4WUzB_HwsBab1_5BTfa6rXzl1EUVz8_rQ7b-orMnuad6lgoUtboIw0OfNjy8gNWJ66p5gcBmAM0LBXBb0mlD2DDR6tVCSsZtaF9luKARNsTFNdhtDpeOscLB-M-HG5YKCo42nKZR3CUKzPaKwioYQKpBbnBoxfuSekXRSTEAvXAklBjLU_0Utq1JgqdzKF0d2WYtxjgB65D2Fa1rktyGwNmRTare932zM6ykYob1Cwb6KzwgynBMBynxjUHZniCJTjNtbzR1jW-2--L6e3tl3D0c4QUHMTClh-BuzLTAofNOpZmVeZyQH0PlaFuqb4ep6sy9Lkf2kWR1YizpJz1vw75D2Kg0xQ1mQpVB5nf9K-67wPyDTJt3CQKqsInES6tySUMwXIjMl8brm5fSlywNTIDTPolxYaZiJVFKwovLFnhnBHHTAzurVUu95e0ysUJSLUhAfGLcBFidoeUEtu8DNVgnbwQOGAWXwJQFtvbAFkjLzbEen1JbiGcPPMmla9Rj-x2NZX7fRUXIrIq0HGWdERqhYBG1_2-Tvk_cbQ2gG-x4sVEzYTKHVjau-x02gEVyoHZMJz73KDxqhO2q_7msAEjXIHNpRCJPK0bH-A-x9p4R0Pz8c1PhTOwAJ4ogSkx5C-6uOx2u2G7fU3vA-rhrhjCWnjStfKIXWX1e4BRZ4wnOKy0Bk-isQAZIXJHj4Paa457bMP2UU78n3Emh_39_i-cmIGHpQYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessFolderPath, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 17 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UUW_aMBD-K5afWolRqJAmIXVSB0ONtHZoZXsp1eQ5B_HmnNn5Qhul-e-9jFBALXtcnuLz952_u_vsSqPJQQ_1iMrIxk_HEzU6VzfAD4F-q1FABMsuYNQd_acAKmfwyII_O1NXBfLwBWp3ULWgkKu9jLnxD4ZgjsK6DQVZGKprZynEsGB1C7Ygx6X66MNSvdsnWpOvjFviHMewdhbawz6tATnO8Uk9ZECgHC4hNkf_YJfDyan6oMwynJwPstMdKEHHzrBgpxQsxPgdKAonwUX4Qm7p0PiJ83AjDVEXF2q-15MuPMJcz1HJF-h1qhdeZuIBsSE9qRWFX9KbDX8mEmU3X3U267YyYbeBr5AHhmR6sJwG4oPAN_LtWjRwsGG7PCru2P4_-nCMMgp5bjD97PAoZBJ8CjQ1nHVE8UrkJ2mnLTZJxU1UeBhDtORWzejEU2Ng6ZLCNxzlNukhVT9LxRm84S7FQTmOjX0dLshEpsJyQdCVw4wH4plj_9rrO49vfFtVu4nUdZO1qrYjqettrv-mfEEg9w5tmeC1w4Ih6mF_MOh1tEMGWht_JTdKgueDbq8VdwtraG6UKMshdUW-VT0SIctAzUY7wktMpQFMwQsmd0wwA5uhkzMl552e9Xvv-91er6_vO1punWQdw-JvUc2jMLyr2uisXDW9vTY2E1foLThJJw58KshKvwx_uPutpY54GSPIoyJlQ31fPwPb226blAQAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessFolderPath, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 18 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1Vy27bMBD8lQVPDiCkSeBD4UOBIG4QA01rNEZ7qIOAodYWC4pUScqOofrfOzLlRx4ueqxO9Cy5OztLjhthZcliIO5WIXJJQx2UW7Bf0UJL-n47IudpvIqFsyITv2pEJvwUceDdO7qpbRxQdzLfnVSuLKXNA828KynUodJKuzpQJT3bSJV3ikPgMLVDXmjF4wR8XCAK8DctC_ZM2s45RO3sQ9Ql907oA8m56130i5P9pmtt-DNaoEKGB2lX1JuKZanVKT_xVGQ0FWHDT9uZ22OFC7FtPCFIR_jQaa-jcpVa-KTtJjGlnFNBAOntPdviLtCcYyoDJao6sk8UEvaoXUBJ1ISC105BF2dfqxTAZSN7RkF5XcWQEXBwzvcCHugwsjpqGaFZR-8tYapNxsQjrZedRgvVStKxLvO9UpVbgn_BxuyxZWK0E-8oh284ivmNoP0Xr-faSnOc1vKg6AZ4OZzXLTqTsx_LWBxmm-K7rKqhjLJdpoztYsJl9RwZ148GY32GDd3SGifzkOBNexD8J6uYmExwGUOUZZWl3-kOtz11wKVSDi_jANk23f18fYG6wNEhHov_ReBjR_6l6k7XjL5y5Xwc5VnX5yiHD_ja8JDTLUB5uEHLAHdcGhCiiv3MeTz9l85QBxTZuErrJJpDek-baW93K2lMoOho1r5_X3kNy4gFw5AUfIBKqYr2yT0yajDlGDMcxxjMB1ROwa4lESc6mrd8bUBNs5VovT5mUU1zdBQ4BLJNsx_7er0t-v9qMvOM9FatRvZWW3hSEIPzfv8sE0jFfiHNjas9wIv-6VnXzR2DoI4rtALX0XW5bfNKRp473wZ2uiJW6uh5wqqwGrWQ64eYnJ-9vxD3mYCoyDRkNKBbTm206dDJqmondZuaENvNo_xas8mxsxG7uzfYL9fgHi5hg_g3ir7m9f36D2GKChHOBgAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessAccountName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 20 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUYW-bMBD9Kye-jEgRLXRN1UybxJJFRVtW1GTSpFJN1FwSr2Bn9pEuYvz3HQkk7bZ-HBISPr9793z3TOWotEBn6HxU-lHBKIBILUxqyZSCSoPgRjGEWWbQWrQ9p-_8KNFs5_iTOOnkBK5KRUMYaaVQkNTKAml42JFJtdCWMM3R7IhjmyjOmOnSCBzCVAqjrV4QzFCURtIW3ud6CdH1CHJpCdwJ3kNwGgx6icqRYJrmUkhdWmaCt5BtWboU7m2igJ_ECfwLz_cvPf-MX_8icfoc5oLh9HrWCLBoNmg6tH9-4Q0GXtDk7KF7dMynvgnnTYIbfw1hlBbrVC4V-L1D6uW5F7z2grMB5w4Sp0s91PgjM-DMu96bRI1xIwV-RnrU5uHDBhVxS37B4wq501It0TYt_EayQLcH7yBdatdf9Y6YGyw0IY9EKnCf9mOHWRv9naewlzlnEkssob9ft7V52m2g43q2jLWhZ4EvJm_XsdGkhe6WkZIkU2LVvCHYHhOZP6X_a3-kiyJV2SepXoRMdJ6hiVNavYQIhdDsuF0dVrhmuVHWbw8XZexPU-Y4RiuMXDfNZJeOkbgrIP7l0Z0vIe0MDgujC6AVwj1b8ZU9mNFj5sbINJeUH-9L9MziQ6iqY5vruiuJWVOwqrqO13XH9n-ELgzyLVViG6mpVCWhdYaD074jFbE90_yKbyCHfO-0lTFDNi1fQNZQYCbLotM3SgmX2jQb7fhClfFlJ6NzxhSSDM5RrJTkgkx5e9d32NVMNcaFbIbHh-Bw1Ubn23XTvGkqVmwDpwNH2URinjGycg6jHB4_a9ZuQz43_3T4z4T1Xf0bptXKQbkEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessFolderPath, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 21 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTXPaMBD9KxpfCjOUfBxyoNPOpNBMPC0tU-gpZDJCXmwVSetIa4ih_Peug8GEpNdywm9Xb59Wb3cTOWkh6kVfHa6c6F-KAVqpXYg60WMBvpzAE3H47EzcFo56oo_OgSKNLghCsXg-pt0cA4E04CuKZEcxdXxqjIVX0BNDrTwGnJMYgyq8plJ8NpiK-EdfGB1ItG5gJi7PL6_aU2eAxFAarTQWoRYkPoqkZLFate6mTvBvGtWAkQvook-nUWcfmSEugpWpXGsH9NRVaDnKgRRNAo60WgCFkGFehw4HpZ-Bt4iMFznfcnesgeeFO4UqmjcpQi4VnGYTJrJ8Db7NsEJvktPkp3J9lCyN0e-l7uYej1HdneNjWqzXzd257gnYFEwLC4nG0FUGi-Qo5CC10uuGxXPL0VMDBPLo0mTldtDU3bc_TN0AllrBdyC-wuLLknvOhvgjVhl4YMOkECoTPZC20GqLT0Km2LrI2k3OT7BI8MsbkcnwIF0pWqeeeM7me_9mR-70TpgukLR5rb9WwR6vgQPri-949OJzxPergZFHQoX79Nhp0pJYPwcUhHCjzTH9q3gfrZUu-cY2_CdFZUk_kpR1uH7OteOkUyuPEx5EXxgYQFBe51XPeBwHQHxlMfg-Fh4CmqLCBXqh3hrPZiTF3KMVlIGY8fC9C4fx63KZanxposk0-yB-Odi7tvfEZtP0dbvdF4WkKrnZHFq83e5Z_4P6uQdeWE6VsRtqVxCEqHd13om0I_BLaW55ETF00T2vNY1hCdUeYkGV9Qu7F9uXBCn6KlC_3rVLeO-xzQ3nWE0eJqAyp7kgU97dd6JqpVA5gLmuXpf1M7yp0UmZVx0dSpWxC6J9cpzcaDAJZ26iw2P3mr9b1h6uQwDev-QL2N5v_wI1T_wCrgUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 22 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUW4_iNhT-K1aeQEK7tpPYMdVWmg47GtSyOyq8LaPKl2NwGxyamNlFlP_ekwEGtH3Yp-YpPpfvfOd6yKLeQDbOfo3N10hmug42NLuOPIQayKPu1tBlo-zvHbT7BXxLaPn-PXncxTQmJ5cQfdMl0DW0ZKv3daMdWb_6oYps28ZC1xF4gZi6ZUTnebNrLYzJLNi26RqfyBzsrg1pT36pmxWZfr4ndegSGTyAIZxyMVzGGtKV3IkW-UDcHtkHO_iyjAQ_BJ-EVUjzE52TcJnlwKlzRlGumLZMWvBKsRycK41WzDpVFrl0uhKQKyFLaZWrJNMVN4xXXC-z0QXKaaU8WlCDDs7krgAnSmpsnnutvPGmqnJZ5oZbzrikhWXUc-cZt0x5kb9BIdW72ef5BbfgrmQeQDMB2paiUpXSRuaKCmO8cwUTBQNAaF4qkatcV7L0VQnWU9TIW9z7dt8lXT9NHi7opaqcllUlKJWFtB65Ms9Lawr8ASwLWM2KgudMSKosy6VQFERRalpJbsxNAXJjBddWS_SVEmGNUd5Lrah3psh10ZMF6gCsVEw6X1aaVWBoLry2Am6grOS-4hTbITUYLytbGoHhRIlPNGWGKkeprkqGvPNKYyyaY7McctOqXGbL-Dz8aRkn8BIsPJ0m7eN50P4hX9fQAs7gCroUmvhHChsYDMnPRK-aAVsPrzbzxztein5cB9_N2KsRzvCfYNOJ9wJRsLyb7TmPU_BPuERnwZ21Da7HjaRfpdtnUzton3RanwVn5vfNZqOj-y3Ei-WJ1_kxjSEFnTCfs_13sP_R3-KR32HbtGnqRmfCU4db3e5qmEBn27DtK4S7PYGEmZK_frTZul_d7m27bQu6RyAYj_j-cpz2_R0G6d3TIqT6emWmN8B9ncfkcLhkczySweFwyvx4HBIEPRyuRT4eL5D_O3HfAp69aPfTOAtxl_AQjgUdZSEmaF90_Yh3DEXsHT0zmqNvf8aQzgZc2G0uVO91glXT9oqP3_DWvXIeZZuQWliAXceAgRDqy_Mow-gIMQEf-n42sRcfztLFftsXcabtGpuaXYyn7iFA7dDykL11d3z9PSLn7q7rAK93andwfD7-C3fa6qz3BQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 22 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUTY_bNhD9K4ROXsBISFEiRQctsMg2WKPdImh8ixfFkByu2cqUK9GbGK7_e0f-iI300FN1Eocz77354r5IsMZiVvycui-JPUEbXey2A_sQW2SPMKxwKKbFX1vsdwv8msnz7Vv2uE15xk4hMYVuyAgt9mwDu7YDz1bHOLpiYYTBV0x5WKYW85XhhM1-YH5HEqKbfF4mRt-ykFhy763hpRHghHYYjBESva8tGOG8qSupPTQKpVG61s74RgtoSivKpoRlMb1AeTAmkAe3FOCt9BV6VXPrpAxggg22aaSupS1dKUrNKyd4KH0QpRMmKHkDVZW-FgERhEJwtWpMY8BqabiyNnhfCVUJREIra6OkkdDoOjQ1usDpRt9A1abxoJtGca4r7QJpEaGsna3oByltdCCqqpRCaW6ckFoZjqqqgTe6tPYGSlqnSnCgKVZrgrXWhKDB8OBtJaEalSH3iE4boX2oGxANWi5VAKfwBsrpMjQlp3JrQBt042qriE7VdCRXYbnxnENTC9ItGyAuLqkZnrSBqZfFMj3fvVumB3yNDscB-unc-L_ZlxX2SAPxgkOOXfo9xzVO7tiPDF66iVjdXX0-Pd6XtRpnZ_LdrBydNn33B7p8Er0glCHDenNO4sT8K0302TCKuD12rcf-I-TV2XDvRjWL3ebicWI_H-Yp5giZVH_sO4fD8B3cv-7fd-s1JP9LTDhlv-Gm6_PcT8-y5p4Wqd-2-ICD6-NmZKZ1esBM-bA__2uZwPXdMIz5j0zM9QgjAiO-2y17QyRjeF7E3F4Xe34DPFZzrO9xxY8tmrH9_pLb4cAm-_2pDofDHSOK_f5a2MPhQvC_pxF6pHcnud08PcW0zfQSzRSfFjFl7F-hfey2PZnEG35W9Ili-5h3JGeNPm7XF6nvIeNL1--OOgOmgSYThlH4tFjH3OMC3SpFYiO8z8_TgiQQDvnGscVdGs37s3WcFgJ6AreiPhcX57n_ELH15LkvvjV8dv09kPDhfhiQ3tDcb_HwfPgHXsn6S30FAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    DeliveryLocation, ReportId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 23 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U30_bMBD-Vyw_FamCggoPlZjUrSAirahaq2nagpAbX5uD5JzZTkvW9X_fOUlZQGza4_qQ2p_vx_fdnb2TpHKQIzlL0aVIa3GVK8yc2KJPRUQr4zyoDKyYqSozSjvZl99LsNUCnjz7nZyIm5L8SDwHgE4AV7oCEzSlE8p7laQ5kBe-KsDFxK6zL2MxbxMo0uLKgyXUSoMoHYiv0awvpvOoXx9-fj_vROEANdXxMxLYxvRTbFOwIJgKOI-G7j3m0DsS74Ram97ZMD36bXSNGSyYjUiVu1dUiV4sf2ARy76IZe6wWWyWrlkslW8WRdX8Z_TYLNCZdpGvY1lneDBI4hFJXyIR6-vFJPhXk77aNAoC8E-Eu4Z1hAlaSIK1uLzktBEtTUk6li9NF6kF5YNC15U4VdlWWWgY141jzsJYMYEMN9zccSd0i0EdnK1I3ILfGvs4BefUGiId1BbWPDChJv2CBTiv8qLf7D9BggWy5KZjWlt2bc_mQBrstTX5n_CJYS86wOUy5Gl3oX-3PMCdbRB7sL0Zn51ftJtOKVrkpdhX4EeTqBpm8oWxPtI8-LbMYAIusViEMx7_CXhmI4pXw6-bKAHhGXb1EPOXKxyGeMU0XbgFmKgsq8Koa7Gs_nYbEi6mwjW5Y6YRDPwCfRYu7os72tIYid3uUIv9vnv1VlxPPnxdXDbyhvE3G7XfH3L-B9pXFvj5oaSKaIpUenBydDocDvoSiV02KrsxpWXwbHg8aGnPIfDxFXPOQWOZH_R8UB7WxlZ1GdGjysZJwor5PEdvYQFJSsj5ON43uTg9v7g4HgxO5V1fco044gRWGBwNBYtdi4ayc8gpl2NpnuTBONLXCBm_oKPd4WxmMVc8gU2h2efNBsg9q3Nj54BfXG9L2N_tfwFqs2LRuQUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
