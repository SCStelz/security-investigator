# Storm-2195 (Interlock) — Ransomware Intrusion Hunts

**Created:** 2026-12-17  
**Source date:** 2026-11-04  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceEvents, DeviceRegistryEvents, DeviceFileEvents, DeviceNetworkEvents  
**Keywords:** Storm-2195, Hive0163, Interlock ransomware, Interlock RAT, NodeSnake, JunkFiction, Supper backdoor, SystemBC, SocGholish, KongTuke, ClickFix, fake CAPTCHA, encoded PowerShell, PsExec, ScreenConnect, reg.exe save SAM, ntdsutil ifm, NTDS.dit, DisableAntiSpyware, AzCopy, Azure Blob exfiltration, TaskSystem scheduled task, vssadmin delete shadows, shadow copy deletion, mass file rename, double extortion
**MITRE:** T1204.004, T1059.001, T1027.010, T1569.002, T1219.002, T1003.002, T1003.003, T1112, T1685, T1567.002, T1053.005, T1490, T1486  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-2195* (Defender TI actor profile; catalog entry created 2026-11-04, which is the source date used here; also known as Hive0163). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-2195** (overlapping with **Interlock** and **Hive0163** reporting) is a financially motivated, closed ransomware group active since September 2024. It develops and operates the **Interlock** ransomware (Windows, Linux, ESXi and a Java Windows variant), runs its own leak site and Tor negotiation portal, and the profile reports a threefold increase in targeting in 2026 versus 2025 across education, healthcare, NGOs, agriculture and manufacturing in the United States, United Kingdom and Canada. Initial access combines phishing, compromised websites (SocGholish), malvertising and **KongTuke ClickFix** fake-CAPTCHA lures; third-party reporting cited by the profile also attributes exploitation of a Cisco Secure Firewall Management Center flaw.

Post-compromise tradecraft is hands-on: PowerShell inventory and browser-artifact collection, Advanced IP Scanner / Advanced Port Scanner, **PsExec** remote execution, credential dumping (SAM hive saved with `reg.exe`, `ntdsutil` NTDS.dit media export, Mimikatz), **ScreenConnect** and **SystemBC** persistence, the **Supper** backdoor, security-product and firewall tampering, **AzCopy** exfiltration to Azure Blob Storage, then the Interlock encryptor re-run as a scheduled task named `TaskSystem` after shadow-copy deletion and event-log clearing.

The profile publishes 22 structured indicators (12 SHA-256 hashes, 10 domains including one Tor address) but no hunting queries, so coverage is an **indicator sweep plus behavioral hunts** for the surfaces Microsoft Defender XDR device telemetry can see.

### TTP Summary

| Capability | TTP |
|---|---|
| Indicators | Published Storm-2195 / Interlock hashes and infrastructure domains — Query 1 |
| Initial access / execution | User-shell PowerShell that downloads and executes content (ClickFix-style copy-and-paste, T1204.004, T1059.001) — Query 2 |
| Execution / defense evasion | Encoded PowerShell launched from risky parents or decoding to a download cradle (T1027.010, T1059.001) — Query 3 |
| Lateral movement / execution | Script interpreters launched by a service control manager or PsExec service (T1569.002) — Query 4 |
| Command and control | Credential-theft, recovery-destruction, Defender-tampering or firewall-disable commands run through ScreenConnect (T1219.002) — Query 5 |
| Credential access | SAM hive saved with `reg.exe` and `ntdsutil` NTDS.dit install-from-media export (T1003.002, T1003.003) — Query 6 |
| Defense impairment | Microsoft Defender disable registry values set (T1112, T1685) — Query 7 |
| Exfiltration | AzCopy upload from a local path with same-process Azure Blob contact (T1567.002) — Query 8 |
| Persistence / impact | Scheduled tasks named `TaskSystem`, or tasks whose action is a script host or a user-writable path (T1053.005) — Query 9 |
| Impact | Shadow-copy / backup deletion followed by dispersed file-extension renames by the same account (T1490, T1486) — Query 10 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Scheduled-task content is JSON, not XML** | The Perception rule parsed `TaskContent` as XML (`<Exec>`, `<Command>`). Advanced Hunting emits it as JSON (`Actions.Exec.Command` / `Arguments`, and `Exec` can be an object or an array), so the XML form can never match. Query 9 parses the JSON and handles both shapes. |
| **Service-launched management agents look like PsExec** | Any process whose parent is `services.exe` matches a naive service-execution rule, and management or provisioning agents legitimately run encoded PowerShell this way. Query 4 matches only processes launched **directly** by `services.exe` or `psexesvc.exe` (or a child of `psexesvc.exe`). |
| **Nested base64 is common in legitimate automation** | `FromBase64String` alone is not a download cradle. Query 3 requires a download or `Invoke-Expression` token in the decoded command, or a risky parent. |
| **Legitimate admin tooling uses the same binaries** | `reg.exe save`, `ntdsutil`, `vssadmin delete shadows`, `wevtutil` and AzCopy are normal administrator and backup tools. Queries are scoped by command-line shape and context; review account, parent and change records before escalating. |
| **Tor and ScreenConnect are not separately observable** | The profile's Tor negotiation site is outside endpoint telemetry unless a device contacts it, and ScreenConnect only appears if the agent process name contains `ScreenConnect`; an empty Query 5 does not rule out ScreenConnect abuse that runs under a renamed binary. |
| **Domain matching is term-based** | Query 1 uses `has_any` on `RemoteUrl`; it matches the indicator as whole host terms, including when it is embedded inside a longer attacker-controlled hostname. Review matches rather than auto-blocking. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published Storm-2195 / Interlock hash and domain sweep](#query-1-published-storm-2195--interlock-hash-and-domain-sweep) | Investigation | `DeviceFileEvents` + multi |
| 2 | [User-shell PowerShell that downloads and executes content (ClickFix...](#query-2-user-shell-powershell-that-downloads-and-executes-content-clickfix-style) | Investigation | `DeviceProcessEvents` |
| 3 | [Encoded PowerShell from a risky parent or decoding to a download cr...](#query-3-encoded-powershell-from-a-risky-parent-or-decoding-to-a-download-cradle) | Investigation | `DeviceProcessEvents` |
| 4 | [Script interpreters launched by the service control manager or PsExec](#query-4-script-interpreters-launched-by-the-service-control-manager-or-psexec) | Investigation | `DeviceProcessEvents` |
| 5 | [Sensitive commands run through ScreenConnect](#query-5-sensitive-commands-run-through-screenconnect) | Investigation | `DeviceProcessEvents` |
| 6 | [SAM hive saved with reg.exe and NTDS.dit media export](#query-6-sam-hive-saved-with-regexe-and-ntdsdit-media-export) | Investigation | `DeviceProcessEvents` |
| 7 | [Microsoft Defender disable registry values set](#query-7-microsoft-defender-disable-registry-values-set) | Investigation | `DeviceRegistryEvents` |
| 8 | [AzCopy upload from a local path with same-process Azure Blob contact](#query-8-azcopy-upload-from-a-local-path-with-same-process-azure-blob-contact) | Investigation | `DeviceNetworkEvents` + `DeviceProcessEvents` |
| 9 | [TaskSystem scheduled task or scheduled task with a script-host or u...](#query-9-tasksystem-scheduled-task-or-scheduled-task-with-a-script-host-or-user-writable-action) | Detection | `DeviceEvents` |
| 10 | [Backup and shadow-copy deletion followed by dispersed file-extensio...](#query-10-backup-and-shadow-copy-deletion-followed-by-dispersed-file-extension-renames) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Storm-2195*, transcribed from the Perception Threat Intelligence report for the catalog record (Indicators section); the original public source was not supplied, so values were not re-checked against a public page. The source states the indicator list is partial (it counts more indicators than it returns). Indicators rotate: refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table before relying on a clean result.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `2E37FA095C57A17AFADEB440AAE4F8F79FEA499EAA686135DBD28396424F78DF` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `10EBD0901B0C70078598822306CACC7B75B26BCDD1A7ABCFBC4D7862DDC5AF8A` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `BDB7206EBFF3049C7512F5D3E3BC50BE3DF96886F091E084104EC26D0A646913` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `0D67440514FBB244CF374CD3AFA99215EF16EA47DC5B3926AFD811270E956F2F` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `D2BC81957524568EF625E57A9B51FA7A4E549A09CBB0F72E7C0EE03859089A3D` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `BC2F1AE027F0AC45318267E3F3F8843F57E65A01BBB1115F977D9DBC8EAD9B09` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `A45546B6C7F3A839D0E8F3C5984871398DF228559FC78019270F12FF04CC35B9` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `40440735B436B8DCEE291C131D80638AF265794E1CEA068FDC7098511ACD631B` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `5C954E25393BF6BBD9FE5C92B3F6A50056D50912E9A823A562236058D2EE5460` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `CE89E2F9DBD97B8856C5583A800AE95E19FC7B04A9E36D3CAF8BB966D365719B` | Structured Storm-2195 indicator; component unspecified |
| SHA-256 | `11a00160a82b94f20167938654789a2dc8784397eb9124cae8a0df6a90399120` | Interlock ransomware Windows variant (profile prose table) |
| SHA-256 | `53efa51fccd9dc1af51945ae02fec47536ca22dd139f92f27840588285156118` | Interlock ransomware Java variant (profile prose table) |
| Domain | `mail[.]load-edge-service[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain | `secureanywnere[.]com` | Structured Storm-2195 indicator; source spelling retained |
| Domain | `os-update-server[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain | `afshapiro[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain | `www[.]woersi-service[.]org` | Structured Storm-2195 indicator; role unspecified |
| Domain | `www[.]lore-auth[.]org` | Structured Storm-2195 indicator; role unspecified |
| Domain | `secured[.]yolome-update[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain | `browser-updater[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain | `www[.]howoe-icos[.]com` | Structured Storm-2195 indicator; role unspecified |
| Domain (Tor) | `ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid[.]onion` | Structured Storm-2195 Tor domain; the profile separately attributes a Tor negotiation site without explicitly linking this value to it. Not sweepable in endpoint telemetry unless a device contacts it |
| Scheduled task name | `TaskSystem` | Observed Interlock encryptor task; suspicious only with task action, creator and process context (Query 9) |

Behavioral pivots that are **not** indicators: `HKLM\sam`, `NTDS.dit` and `vssadmin.exe` (legitimate names, covered as behaviors in Queries 6 and 10), and the Microsoft Defender detection names the profile lists for Interlock, Interlock RAT, Supper and SystemBC (for example `Ransom:Win32/Interlock`, `Backdoor:Win64/Supper`, `Behavior:Win32/SystemBC`), which are useful alert pivots but are not repeated here as standalone hunts.

---

## Query 1: Published Storm-2195 / Interlock hash and domain sweep

**Purpose:** Direct match of the published SHA-256 hashes against file and process telemetry, and of the published domains against device network events, over the 30-day Advanced Hunting window. A clean result is the expected outcome; indicators rotate and the Tor address cannot be swept here.  
**Severity:** Medium  
**MITRE:** T1486, T1583  

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Indicator sweep (Investigation use): IOC lists rot quickly and the three-table union is not a durable detection. Executed in Advanced Hunting; the zero-row result was proven with a synthetic datatable (hash match is case-insensitive, term match on domains). Refresh the lists from current Microsoft Threat Intelligence before reuse, and extend retrospectively in the Sentinel Data Lake for lookbacks beyond 30 days."
-->

```kql
let IocHashes = dynamic(["2e37fa095c57a17afadeb440aae4f8f79fea499eaa686135dbd28396424f78df", "10ebd0901b0c70078598822306cacc7b75b26bcdd1a7abcfbc4d7862ddc5af8a", "bdb7206ebff3049c7512f5d3e3bc50be3df96886f091e084104ec26d0a646913", "0d67440514fbb244cf374cd3afa99215ef16ea47dc5b3926afd811270e956f2f", "d2bc81957524568ef625e57a9b51fa7a4e549a09cbb0f72e7c0ee03859089a3d", "bc2f1ae027f0ac45318267e3f3f8843f57e65a01bbb1115f977d9dbc8ead9b09", "a45546b6c7f3a839d0e8f3c5984871398df228559fc78019270f12ff04cc35b9", "40440735b436b8dcee291c131d80638af265794e1cea068fdc7098511acd631b", "5c954e25393bf6bbd9fe5c92b3f6a50056d50912e9a823a562236058d2ee5460", "ce89e2f9dbd97b8856c5583a800ae95e19fc7b04a9e36d3caf8bb966d365719b", "11a00160a82b94f20167938654789a2dc8784397eb9124cae8a0df6a90399120", "53efa51fccd9dc1af51945ae02fec47536ca22dd139f92f27840588285156118"]);
let IocDomains = dynamic(["mail.load-edge-service.com", "secureanywnere.com", "os-update-server.com", "afshapiro.com", "www.woersi-service.org", "www.lore-auth.org", "secured.yolome-update.com", "browser-updater.com", "www.howoe-icos.com"]);
union
(DeviceFileEvents | where Timestamp > ago(30d) | where SHA256 in~ (IocHashes) | project Timestamp, ReportId, DeviceId, DeviceName, IocType = "file_hash", Indicator = SHA256, Detail = strcat(FolderPath, "\\", FileName)),
(DeviceProcessEvents | where Timestamp > ago(30d) | where SHA256 in~ (IocHashes) | project Timestamp, ReportId, DeviceId, DeviceName, IocType = "process_hash", Indicator = SHA256, Detail = ProcessCommandLine),
(DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteUrl has_any (IocDomains) | project Timestamp, ReportId, DeviceId, DeviceName, IocType = "domain", Indicator = RemoteUrl, Detail = InitiatingProcessFileName)
| order by Timestamp desc
```

**Expected results:** 0 rows. Any row is a published Storm-2195 indicator on a device; isolate the device, preserve the file, and pivot to Queries 2 to 10 for the surrounding intrusion chain.

---

## Query 2: User-shell PowerShell that downloads and executes content (ClickFix-style)

**Purpose:** Detects PowerShell launched by an interactive shell (`explorer.exe`, `cmd.exe`, `WindowsTerminal.exe`) whose command line both downloads content and executes it (`Invoke-Expression`/`iex`, `Start-Process`, or a call to a `.ps1`/`.exe`). This is the endpoint footprint of KongTuke-style copy-and-paste lures; the exact pasted commands are not published, so the match is behavioral. A clean result is expected.  
**Severity:** Medium  
**MITRE:** T1204.004, T1059.001  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Execution"
title: "PowerShell download-and-execute from {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review the full command line and the user's recent browser or email activity for a fake CAPTCHA or copy-and-paste lure. Isolate the device if the downloaded content is unknown, collect the downloaded file, and hunt for follow-on discovery, ScreenConnect or scheduled-task persistence."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (download plus iex from an interactive shell matches; plain PowerShell from an interactive shell and a service-launched cradle do not). The source publishes no pasted command text, so token lists are Perception's behavioral approximation. False-positive rate against real activity was not measured. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe") or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName in~ ("explorer.exe", "cmd.exe", "WindowsTerminal.exe")
| where ProcessCommandLine has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "iwr")
| where ProcessCommandLine has_any ("Invoke-Expression", "iex", "Start-Process") or ProcessCommandLine matches regex @"(?i)&\s*[""']?[^;\r\n]*\.(ps1|exe)\b"
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTXPbNhD9Kzs8NFKGUuxOeqgzmdQjOxNNm9RjM83BdDsQuRJRgQALgPoYR_3teQCpSI6TQ2499MAZEFjux3tvF7xPtKg5OUveO7YjV7FSdGXWbG_i0lfCU2nWWhlROhK6JN5w0Xp2VBjtWXsaTJQslq_lZuT8VvEwSZN_WrbbjDceji94JQu-sqZg5y5X-MLl-iOtK7ZM54WXRmfbhunlS8qT3mxiWXgu8-Rg-VoqfodUSep_aZAnTUgy5jtGRnmS4utm7arubUjGUu_sD9ghyFTPze9WLqQW6judHbKYauml8FIveudfeuJNo4xle_BT1OXh5YPUQNNlbOuQxyP_-_pNXQPr36RmqoT7S-htcH7RE3HjLTLoPO73QiLdzlSvzJJHH3h2zSDC-W5bru13hOqdXG4aCyPA1zvhTbe48cL6Ue_jId7HHmvhiwpasbzgDf2SJ4NXcvhDnruntyA3eXL36vbPF3lu81zfPc3z8aBxpx8ByjDPZ8fsS6eN57rx20Gnp2kZS2ms-ZsLT5msUaiom5SuuTHWT8uU9pb7VeApheQK02p_I7H_OOP02xRD17ZVfMGusLIJuo3q9ojvjntGiVaj6JJmWzQMhOHZCuh8xdT11-BYJCn1AknpK-IYon7jGL0WMyQVQJ0ZXx015b4PHzSnRF8-4vAZ6EvpAXVpIE5QIUKzG6zGYOBZDD2mrJLw5DAFmFiXjUEtNDfGNzaszJx-NXqRtQgSWx-pNNsR8hg1wnkm1SLwi-7zDSCguF3uq8E8AbUglpp2piTAASXORPsonBB7xpVYSWOBB51ToRiQwmurfDgFkoCfyzHIEYqtz6RXYZwd8bFHKibWA0Rza2q6v_8m2bsdGQ2Dg3J2u32M_xXwH1XA3IaBp4vtVL-VOqCQnJ2kScR_JdQb09puJ9J4wyu20m_BYc2lbOs9vxPcPQtjw8FlRDMQnSa19JYzLiotw1hNzm6T7PTHk-fjk5PnOM5OT376GevT5A6DgkOFQIzL7oqDeXINLfE6FjdvgfYDSsMinLS4h5-EgVkERmcWcmAbKOJaSEVRRkgaJATW5mLJNDm_yiZvzoPRV-Af09QZhZKi-zLqmeS8e-slFBnpNARIW73UOIAujVJhun5hOkePpDHhqo1ysHiUMusRWqaUrjAAdguZFZZZT4zWwQmsXGgKjNBy5IVbUhMuZqSpCw7sIToKu-C5DE0ZIbu973fDHwIQfCuKCmB9Np7i2mNVwvI-2U_7z78cWO5Avjt3jvEj4m3Lu7vdJ5plvonxCAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an interactive-shell PowerShell that downloads and runs content; inspect the URL, the user session and what the downloaded payload did next.

---

## Query 3: Encoded PowerShell from a risky parent or decoding to a download cradle

**Purpose:** Detects PowerShell run with `-EncodedCommand` (or `-enc`/`-e`) where the process was launched by an Office application, script host or browser, or where the decoded command contains a download or `Invoke-Expression` token. Interlock deployment uses obfuscated and encoded PowerShell.  
**Severity:** Medium  
**MITRE:** T1027.010, T1059.001  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Encoded PowerShell with risky context on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Decode the command (the Decoded column) and identify the launching process. If it downloads or executes remote content, isolate the device, collect the payload and hunt for credential access and remote-access tooling on the same device."
adaptation_notes: "Executed in Advanced Hunting over 30 days after tuning; the zero-row result was proven with a synthetic datatable (risky parent matches, decoded download cradle matches, benign decoded command from a non-risky parent does not). Tuned versus the source rule: FromBase64String alone was removed as a decoded trigger because nested base64 is common in legitimate automation and produced repeat hits, and `iex ` was added. Scheduled 1H because the decode logic is not NRT-compatible. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe") or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.exe")
| where isnotempty(DeviceId)
| extend Encoded = extract(@"(?i)-(?:e|enc|encodedcommand)\s+[""']?([A-Za-z0-9+/=]{8,})", 1, ProcessCommandLine)
| where isnotempty(Encoded)
| extend Decoded = replace_regex(base64_decode_tostring(Encoded), @"\x00", "")
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe", "mshta.exe", "wscript.exe", "cscript.exe", "chrome.exe", "msedge.exe")
    or Decoded has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "Invoke-Expression", "iex ")
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine, InitiatingProcessFileName, Decoded
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbY_iNhD-K6N8adAFDqr22ltpu10tWxWp1zvdolbqskLGGYiLY6e2Q0g5-ts7kxfguneq-r1ICGc8npnnecYTDpEROUZX0b2RNsUU3tkK3UOGWsPa2RwEOOW3NRTCoQlgHaRInspsIFjaTW1ltBUpSCdSjVES_VGiq-e4DxR1ijsl8Z2zEr2_31EEvzAfoMrQIVAM9EFZswwqx3gA34HY2HiSDc4-t5Id5nWBcH0Ni6gLdedQBEwX0dnzB6XxZ8JCYf-CeBEVDMQzkBHucREldLqofNY-DRhJF-wX8qMkM7O2b53aKCP0fwx2gckbGzAvQh232Gdps0t0oEmhZ_maDU7IEH-_iOIbNRjGN1f4AY3kL7tIm-fC0OGFf_FIOKMvnm7ix9vhb2L453j4-sXL66fDt8lxwLVMkh7KXXvqJ2Xw00V1BVzWNMW-JoeFFhKXDje4j1fC46uvlo3cuAzWB0eKnSIkQKUvFvvxuKXjIxpmRgUlAvl3hf2T0EqZyrr0zCbuJV6Qa8ugrd2eDbnPgjg_Vl46VYSzQT4zZNS-eBkA0w2eBAP6UAv04DPhl8LUXNq06-iHBm97uLcxjNYyMzu7xeGvuHqP1PE-fGS-3xeOUFNXtWaFe-gIKpz9HWWAOfW8DyIvEniPhXVhlibQ90y_YsoSugTSliY8KLL3RH5K8uTzvCc9UrqgrtQ4xZYvqrC5poFK8peX35UGKhUyGHaCd3kgJtaG1KQvhzjo1A4ZMizOB5XwoEVpZEasrmoQBt6u1wQFRFFoJQWnTKDNDhl1Fcuwcrby6BJen2OmnTjdXaBfE4Qy_nLs0IFnnNNk2qIZ0UZAp63cUqRC2zrnCVZ69GBX69JLHiHAgfHZ8BsRT0KjC3MV9GfmY0NPOx25MrpOQLkPh7N0x2Mf5n--_53vteObZGQ9M2-UKQP66OrVOIkUh90J_aMtHZkmo3FH6gPu0KlQE6M5pqrMe7bvKNPGOt6436MsG9qTKFfB4RxlZhRf2ejqMZpPxl9-MxpPxrRN669fj8bjSfRElwSZBZqPmLbvIN_oxnU3XPUcxfwwPRGny9wMGowqJfRqXTferUL80ux0I7LWoMKJV8_EYlMr0eUwp4HddpUJCQ1wqwlSJxJ3V8K5NM-RphlE3YjDeTOaFLCmaNJhU4LQIGTTK7zdhh52lmCt5qpYQ4rjeUK3CVgQPh3qKa4Vj5WGgsdDZ-VXMjHyRjAsPDnPaESiTsnzEPXD7PQ_gJZHktPfeo_07yC4Eo9Px78BfH1JbIMIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is encoded PowerShell with a download cradle or a risky parent; review the Decoded column and the launching process.

---

## Query 4: Script interpreters launched by the service control manager or PsExec

**Purpose:** Detects `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe` or `cscript.exe` started directly by `services.exe` or `psexesvc.exe` (or as a child of `psexesvc.exe`) with an encoded, download or base64 token on the command line. This is the footprint of PsExec-style remote script execution the profile attributes to Storm-2195.  
**Severity:** Medium  
**MITRE:** T1569.002  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "LateralMovement"
title: "Risky script execution by a remote service on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Identify the source host that created the remote service (service installation events 7045/4697 and network logons around the same time). Confirm whether an administrator used PsExec; if not, isolate both hosts and review credentials used."
adaptation_notes: "Executed in Advanced Hunting over 30 days after tuning; the zero-row result was proven with a synthetic datatable (service-launched and PsExec-launched script interpreters match; a service-hosted management agent whose parent is services.exe does not). Tuned versus the source rule: the source also matched any process whose PARENT was services.exe, which produced thousands of repeat hits from service-hosted management agents; that branch was narrowed to a parent of psexesvc.exe. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe")
| where InitiatingProcessFileName in~ ("services.exe", "psexesvc.exe") or InitiatingProcessParentFileName =~ "psexesvc.exe"
| where ProcessCommandLine has_any ("EncodedCommand", "DownloadString", "DownloadFile", "Invoke-WebRequest", "FromBase64String")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VS08bMRD-K6M9gbSkUPEQVBwoUDUSVIhE6oFUleOdsC5eezueTVil4bd3vA8SSqteeuxl5R2P5_F948_LxKkCk5NkpMmUDMYxUkko3wBWVU7nmMG0Bs4RAtLcaATtHZO3UCin7pHAE9yEy0fUSZp8r5DqMT6yxLzA6H5DXmMIl3N0HCbuByxyJIQzzca7cV0inJ7CJOnczgkVYzZJ1p4fjMVPUqUU9wRbk6T0C6kuR2sH-IiTJJXT5SLk6z9dZOufRWha29jdNGyv8wydYaPYuPuull8Td_2HjbRBlmGuu1gRiVdRbhRJ58-xTp9enVuX0IPgC8E2uzIOIVfhq3J1zH_ptM8w63bbCi78wlmvshGTpHxpizlby9DN_QPufMbpLQpDgVvzB_LFexXwcL8_vgGHCc4zFiXXWy2Rw6zZLcl_Q80wNoUEUkWZwi2WnniYpdB79qvYcipca185Hhmx90Ckv2k2_TMH6d-AldmjyuIFtuzKbDUTyFJqgJcjk0I_Lil0o5LCxphEGjeGBKRLkpmEzJBEs3W8D5uzEP03GYUtMagACnRubAZ-9mJ7GxaGc1AOsCU0haxjLEaaNoQAC2EOvGtunm4xAisgDWCcmyD0NDsz77kU7jhmaW_hTuDaIhAWwh-0fYDk1VVEpTklHM4EN1AsvE8rRgnmYcSeip23e8cHA0FTWSQeG7ZRHm5NeKhfxxIg1HOiTh3EvFyu2V-t-lj_qflX1Mwo3mKn66G7Ni76JCe7adKI91zZj76i1tLgPsI5kuFaQC8wM1XRE3IuSnvvKW5cyZKUvfZzLORSiUdhmHCMOncmKkZycpeM9w4Ojwe7u2-TL3LZMHaOTkBqpVxckmEmh82sey6kDJmH3AeWf8WgW21vNn8Zmq1-YZxQaq1q8MDmzYCj3f2DN_uHx0cQgXbIC08PYP29JAVFIi1tzBD1lUWWtgdw7t3MUBG1TLYoUqqywjgTmJSACVWQSlpW3oGZgYhdKsx5SY0w9TIFsfDQpCSZZlzE-pv-lA3N8UhF_Of6AmcmylODwt2ys8bHTUC5VjJrDp-dhyLMaDPxXCa9Xj6_lrJcCZPhLASUN5SpwtWX1U980pQZpwcAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a remote-service-launched script interpreter; pair it with remote service installation and network-logon evidence to find the source host.

---

## Query 5: Sensitive commands run through ScreenConnect

**Purpose:** Detects processes whose initiating process name contains `ScreenConnect` and that run credential-hive saves (`reg.exe save` of SAM, SECURITY or SYSTEM), `ntdsutil` install-from-media export, shadow-copy deletion, Microsoft Defender real-time-protection disablement, or firewall disablement. The profile reports ScreenConnect used for persistent access and for staging NTDS.dit.  
**Severity:** Medium  
**MITRE:** T1219.002, T1003, T1490, T1685  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "CommandAndControl"
title: "Sensitive command run through ScreenConnect on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm whether the ScreenConnect instance is an approved IT tool and who opened the session. If it is not approved, isolate the device, review the ScreenConnect session history, and rotate credentials that may have been dumped."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (each sensitive command through a ScreenConnect-named parent matches; the same commands through cmd.exe and a benign reg query through ScreenConnect do not). Only fires where the ScreenConnect process name appears as the initiating process; a renamed agent is not covered. False-positive rate against real activity was not measured. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName has "ScreenConnect"
| where (FileName =~ "reg.exe" and ProcessCommandLine has "save" and ProcessCommandLine has_any ("SAM", "SECURITY", "SYSTEM"))
    or (FileName =~ "ntdsutil.exe" and ProcessCommandLine has_all ("ifm", "create", "full"))
    or (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_all ("Set-MpPreference", "DisableRealtimeMonitoring", "true"))
    or (FileName =~ "netsh.exe" and ProcessCommandLine has_all ("advfirewall", "set", "state", "off"))
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_bOBD9KwOdEkA2nO4HtgVyCJIUa2BdFLH2UNRFwYojiwuK1JKUHCN1f_s-UpLTBkk2t72sL5bE-Xzz3kh3mRENZ2-yNRuvguqZSts0wkhPrjMUame7bU3r0jGbS2sMlyHLs787dvuCbwNcr7hXJb93tmTvr3s2wW_MV9rV7JguyqCsKfYt0_k5bbLR7NKxCCw32b3l0iC_CMpsR5u3SvM7VEe18PD8oYTvHU-OhuffYOd4O-db3mSELmjKNzT1hzJTOC_6520-C7OnE-S9WG2yPBZwffnnzbL4MN59WBfXODk93RjCz7qHhZggfReU_tdqPgutYyZVNUPsMqEzXFed1s9l6b0XslHmxVkka56C-1pIu_NPxFfmW3Ro7Y6dr1mPnUTHdufr4e70BSnXHGar9r3jCvMy5RjjSnnxRfMNCx1UwysLAliH-Q_HwXX8LLwcphpeUIKQfaUc70REM7XOYbwIR6xtVQ0ZJ2opb2zgpg37k4HlS5lOW2f_AgupQN3wb9qcbri1LixlTpPldBVLziGE0nYmrBWeT43kjxSdPy0E6M51mq_Yl061UVdJfQGV-FhStGWP0q2Pw5uiTEcUpQ55myCU8T9KOiEYahGS6nEiIWMl9KyOKyFqxdPJqKx0S7YiKCOnSRVxQoMmTnOaqI8qAI_Ws8rZZtawVIL4NgKV08C9WWnbPSVOop-cVqp01tsqALyKjWRHEIOeRYbM0EhsFoYkB_I0KDOPqafhfn8wp6Lm2H0FABEm5n3Yd-dZUoUALTiufIAbiTLBFSGJJ-hgG2F8V1yt51KFOeYgNLtQqKAf3Z1Pr05C6Xd397w4HKZg_0_1v59q5RgvNlPul2alTBfYZ28WeaZMYNcL_bvt3PAkTWzNPTsV9hhXxKBrplFeYqFsrYsHo7AvjERpwVkNm0YFxwWXtVHIhoAfs-Ls1dnr-WLxCsfF2WLxU_r_-fUi_f_62y_ZJ2ifI70ienJ4q_qUwACkJu6rgJWFafMDLNKwsHSxzNA8iRbQ9YBnWVCwVidAQC6yLRuWKQD45hF_TsuKVIiOWINHzxwPrEaPyVYmLucYRK9490j-MRjVmANAyVNCjDwGuKekH3jaiD22Noj4BRFIdk3LMk4mGoU9yJMEkFr_eDc-jR8XQGIlyhr782i8lG8VawnLu2xaycevFVweMFh_AW3hGya-aw6fDv8Aa8Ctzw4JAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any row is a credential-theft, recovery-destruction or defense-impairment command launched from ScreenConnect.

---

## Query 6: SAM hive saved with reg.exe and NTDS.dit media export

**Purpose:** Detects `reg.exe save` of `HKLM\SAM` and `ntdsutil` install-from-media creation (`ifm` + `create full` or `create sysvol full`). The profile reports the SAM hive staged with `reg.exe` after SYSTEM privileges were obtained, and `ntdsutil` used to copy NTDS.dit.  
**Severity:** Medium  
**MITRE:** T1003.002, T1003.003  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "CredentialAccess"
title: "Credential store export ({{FileName}}) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Treat a hit as credential theft until a backup or change record proves otherwise: find the output file, who ran it and how they got SYSTEM, isolate the device, and rotate domain and local credentials exposed by the hive."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (reg save of SAM and ntdsutil ifm create full match; reg save of SOFTWARE and an ntdsutil instance activation do not). Merges two Perception single-command detections (SAM hive export and NTDS media export) because both are process command-line matches on one table; the staged NTDS.dit file-creation detection is deferred. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where ((FileName =~ "reg.exe" or ProcessVersionInfoOriginalFileName =~ "reg.exe") and ProcessCommandLine matches regex @"(?i)\bsave\s+[""']?(hklm|hkey_local_machine)\\sam([""']|\s|$)")
    or ((FileName =~ "ntdsutil.exe" or ProcessVersionInfoOriginalFileName =~ "ntdsutil.exe") and ProcessCommandLine has "ifm" and ProcessCommandLine matches regex @"(?i)\bcreate\s+(full|sysvol\s+full)\s+\S+")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V227bRhD9lQFRoBSsCGrzZsBIjThBhEZpUREFCtMI1uRQ3Hq5q-4uKROS-u09Q4p23TYPea8ehL3M7ZwzszwkVjWcXCab6zXVumMKquOS9jrW5Hm74EcmZUv6lN1sFqWO1HCpFfHjzvmYzJM_WvZ9xo8RMW640wX_7F3BIbzr2MaQ2yPta_ZM10XUzmb9junqivLkbPbWs4pc5smzZZq-14Y_oS66-hOW5zLyhJyns9uv7APCrWzlfvJ6q60yX3CaDeVP2VzTYPtRW6ZGxaLmICj5kX7Ik_SNnuX5vRCQ5-HiFjUl3969SesH0xzrB-4_G1co87lRRY0AsIWZatKz4RG74zczZMwt4Ydi_4nExjK0UZuvh_PS84uYahVgrKsG0b8SdjEIIcDTqjXmGPrQOSN72c5kkeebiwHepJQO1kVudrFPR-1X5XC78-53LiJluuEQVbOb0y8sDbMq5zRZTisBOUd7FK61caNxPkGf_0f9aDnfGr7hUHi9k5YaGi8iXXhqWJGQXEUffvy4RtFobSFj4pC0RVHGvKq8a16N_TygRzBKQR5djHsmgS4ynbcjJ8PpbEFZzYK0QrXILPACRZw9j1JU23_NUhXZ0-a3TfZuDW_dwXsLOfbCp7uPChhBwYt624Ao0VHhdv3TIC7AhDLsY6ajkQnGJJUYOa0MEjtEG2eU0sNhIvR0mhEwHg7PzJ9OU5z_KRVKK8940mzRr-xa2zZySC6X80Rb5OiU-eBaP54MnG24Y69jD8IEdNtMZL4Ftq3z_Qtd0ONoZpg0OnrOuKitRjLEu02y75bL14vl8ntcT-vXyR26nQt0P9uSy_EJhXmSCXmkwAn-g3A5SQ-2qkiYJIBUdK-Kh3Y30F0ruxVSC-dL4bgDQw7Wfq8DX1KlQY9Q7dq4ayOJBHOMuSOvLEka3NduLzY9bV08Ez7HI-CMKCnO5dBXI9feRTkuXQMBhpPh-fxbsWFoUVHivh_cRWIRQa5jf8MoSp8h3x7Op_IFAQPr8RF-Ml6V7zWbEpaHZHphnj5JWJ6gYbgOgfGhir7l093pL68NkLL8BgAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved backup or domain-controller maintenance. Any other hit warrants immediate credential-theft triage.

---

## Query 7: Microsoft Defender disable registry values set

**Purpose:** Detects `DisableAntiVirus` or `DisableAntiSpyware` set to 1 under a `Microsoft\Windows Defender` key. The profile reports registry changes to stop or uninstall security software and add Defender exclusions before encryption.  
**Severity:** Medium  
**MITRE:** T1112, T1685  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "DefenseEvasion"
title: "Microsoft Defender disable policy set by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Identify the initiating process and account, confirm whether a management or hardening tool changed the setting intentionally, restore Defender protection and review activity on the device after the change."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (value 1 and 0x00000001 under Windows Defender keys match; value 0, a sibling key named Windows Defender Antivirus, and other value names do not). The profile does not give exact registry paths or values, so this covers the two classic disable values only; Defender exclusion changes and Group Policy modification are deferred. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where RegistryValueName in~ ("DisableAntiVirus", "DisableAntiSpyware")
| where RegistryKey matches regex @"(?i)\\Microsoft\\Windows Defender(?:\\|$)"
| where RegistryValueData in~ ("1", "0x00000001")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessAccountSid, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVUwW7bMAz9FULYIQWMohmwYQgwdMHSYsHQYViC7tD0oMpMws2WPIlOYqTZt4-S66RtVuwD5pNNPb9HPlLcKqtLVAN1Rca74OYMI5yjzdFDTkHfFQgeFxTYN7DSRY0BArLK1K8afTPFDcvPI1yRwW8PuIsVWg4zew_rJXqEoWFydtpUCO_fw0x1uOtIN0GeqQP2ydkXSQ3I_obeTI3aZIaW6Zp8HWYqgyfRSdWstceZOjlm-4wNlJrNUrKXanADH2aqd04nM3n2lceP72Rztw57E3rngxi-f3XyYpYjzbrLst-mdbY5a5_-k3QoWMdYVtz0WsfGeTqtvPuBhmFKJQbWZZWJQuU8j_MMOmT3Fk3JHleWHZuWHWeYwdgSk2ayi6_eGQxhaIyrLU8o_8vhJRWJSjrt6wJHGIynKjYy9ZslX3HpWVPAeThuSRwYYAd9qNNcaXhk-XPD4Sc2pzBdYnRlTmn8ohXhMIZmqe1COimUgV0VRWtLVpwrCtEytSduINIndW1z0Hl-UMCNKeoglQS4w7kTCFrjm1TcqdSrC_Q8JS7-cS8qV5BpUnV3DWy3L3q424GzAjg0cLfrdP4nY-ceZWtY04ztFdmaMajBWabIMnrZLZ9c7dtIcmaCK4yCYkuJOdVlZ9lHzbhwvkl-iXTAi5WOsgIoiT1O0SwtiZSw3ahpv99_LUfT_tt3b9StzDMaV5Yx5bxdTQJT41yWFs0b4GXcOV0no1mxlW2x7YXJwDg7J1_Gay3waHyprV6gkHJ0bam90MXf2bniwdc8UUvLEm8s2kZx8VausJeLHw3beym6cRQEkKS9jA6uJQOmVWyChCNbniYK9FwcTIFWKpod2bkRvlRMKvJm-xCNuzjOtjZLsrgHj_NLwiIX5FZ1a2e_3eV1J70KwxD3_4B9jbvb3R8ebtCUQAYAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit means a process disabled Defender through policy; identify who and why.

---

## Query 8: AzCopy upload from a local path with same-process Azure Blob contact

**Purpose:** Correlates an `azcopy.exe copy` command whose source is a local or UNC path and whose destination is an Azure Blob endpoint with a network connection to the same blob host from the same process within 10 minutes. The profile reports AzCopy used with actor-controlled Azure Storage for data collection and exfiltration before encryption.  
**Severity:** Low  
**MITRE:** T1567.002  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "AzCopy upload to {{BlobHost}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm whether the destination storage account belongs to your organization or an approved partner. If not, isolate the device, preserve the command line and SAS token, report the account to Microsoft, and assess what data was in the source path."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (local-path upload with contact from the same process matches; a blob-to-blob copy, an upload with no contact and an upload whose contact occurred 30 minutes later do not). Correlation needs the process unique ID on both tables. Correlated query, so scheduled 1H. Add approved storage accounts to an exclusion list before promoting. Restore the detection-style time predicate when promoting."
-->

```kql
let ContactWindow = 10m;
let Uploads = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName =~ "azcopy.exe" or ProcessVersionInfoOriginalFileName =~ "azcopy.exe"
| where ProcessCommandLine has "copy"
| extend Source = trim(@"""", extract(@"(?i)\bcopy\s+(""[^""]+""|\S+)\s+(""[^""]+""|\S+)", 1, ProcessCommandLine)),
         Destination = trim(@"""", extract(@"(?i)\bcopy\s+(""[^""]+""|\S+)\s+(""[^""]+""|\S+)", 2, ProcessCommandLine))
| where Source matches regex @"(?i)^(?:[a-z]:[\\/]|\\\\)"
| extend BlobHost = tolower(tostring(parse_url(Destination).Host)),
         UploaderKey = iff(isnotempty(ProcessUniqueId), strcat("u:", ProcessUniqueId), iff(isnotnull(ProcessId) and isnotnull(ProcessCreationTime), strcat("p:", tostring(ProcessId), ":", tostring(ProcessCreationTime)), ""))
| where BlobHost matches regex @"^[a-z0-9-]+\.blob\.core\.windows\.net$"
| where isnotempty(DeviceId) and isnotempty(UploaderKey)
| project DeviceId, UploaderKey, BlobHost, Source, UploadTime = Timestamp, AccountSid;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType in ("ConnectionSuccess", "ConnectionRequest")
| extend BlobHost = tolower(extract(@"(?i)^(?:https?://)?([^/:]+)", 1, RemoteUrl)),
         UploaderKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("u:", InitiatingProcessUniqueId), iff(isnotnull(InitiatingProcessId) and isnotnull(InitiatingProcessCreationTime), strcat("p:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)), ""))
| where BlobHost matches regex @"^[a-z0-9-]+\.blob\.core\.windows\.net$"
| where isnotempty(DeviceId) and isnotempty(UploaderKey)
| join kind=inner Uploads on DeviceId, UploaderKey, BlobHost
| where Timestamp >= UploadTime and Timestamp <= UploadTime + ContactWindow
| summarize arg_max(Timestamp, ReportId, DeviceName, RemoteIP, UploadTime, AccountSid, Source) by DeviceId, UploaderKey, BlobHost
| project Timestamp, ReportId, DeviceId, DeviceName, UploaderKey, BlobHost, RemoteIP, UploadTime, AccountSid, Source
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-K4SwDzKiOE6BdZi3NMvSFjW2dkWdbB-ipGCks81WIjWSiuO43m_fc3qx5TpNOwwb9mEKICm80_HuueeO52WgZU7BMDi5OzXFQpRFZmQqJtbkQorMJDIThfQzMVe4OejuF9Yk5Jw4uSstiR8zcy0So71MfBAFv5dkF2d062EyIy9Oa8lvSqdmLo7E4SD_LtYsOa92clh7Sjcqode12Wc3pL2L9QcxnxHsKz0l55XRb73KKeyJJ0JOTXg46210ThJWOFsUJI6ORBw0pk4tSU9pHGw0n6uMXiEIcfQH9ORdgpj7dEtxIIwVzXe_knWwN9IT84tVU6Vl9unvNrbbXU2eS53-rDSJmXRQZ-VaEbiQTsXYlDaBLeGtysMfIKv-IpZboMVL4bHqxfF19W3s9kJWuLji--Ue3z_E8Xiv95AI9g6je7zq9aJYi_Z6yuhqyQD-Cw49ut-hDYgNNLn0yYycsDSlW9HsfhUeDy_k_t3l8CLGdXD5IW6u3ha8TMkXxnmOx2RmTjb0-NeCSmEhraO3pc3CTuC9Pqtv41LTk-xPtIAdNZmEymnjKS_8ImxiONcKfB-lvUjAfCI9Ii-HHOeuwtqCLrOsNQCJAAhiR1BRlzkNznetF5X1dTQbMxF4dq9sy1KlFgddwNdg7UB-xVgP9r_dRxLj_jX08EiMJTzmVT07vGnyX3WroINSXddbMdaCDraVJ-go7yjxov0g6qIfrV2MGna0Yg4JueGH8zIvIjSCxJTaj1WKJlNbe0V-buz7v9lWlBZAH81MU7U4LhMGlwHvLr8hpNt5IPwwHT8qKyb2zPvCHQ8PDnrH4cXVwfByXcFvKAdw5zb7CwQdaeUV8q6nn6XqQ6rbpN3R3KXvjsoXEvk-07uUftj6f5Tc7wzI8x4mjxRoYtfnHvrtZ_i-2XdNcfHkqEt-3noj-35Ltrd99rIxV6LnWnWHD-30bS5vw07tvKHCWM_ONIWD464l3-h1t-a6ddbWZE9cL74knrbUH9j4Yxc-0Qu-1DMMJbbMCO0-sapgtmA0OTXWUobpwAFDsTnPBb_gVp1NAN84Eq4-kpRbD0QYFc5fndZz0UYv7ZykqrLbmZDQCAoQwddzlBS6bks8OTW9AzQXfkbVjCWYkGLGzK0msfV6O3uxFdDqcCBypUuE0Rdns0o8waQCmjOkPKLVQ52jtNk48cbu87hmTZZhtXZxjFU5JTFBZKn0Em5BWrvFAdItzKJlVQvXBDVCRIldVHj2AbHMyPoz5bPdWRJxLZdt3larOqLlcpPi1ao18H-S_tEkTSyfTzpZjPTL2qNg-HgQBQiZ7I3MXgBELB32B00-xnRDVvkFD_Nm3mbpFCmZGsurzzp7Qpwrb-mMkll1hMDURXB2-PXjb_qDwaPgEoVInDXATGl9uLoqzXqibM6tDhDaCsdumlwTt6xLG6FlRk8dp2IBh5HoqdTqrlYGNsyVAiDfADmMex5Nty9GE4EOjRPNGWZUswkzMEJCyCH-erGlVcbzO7-MT8bY6j3pqMlYpdY6AydeqsQaZyawzvrSuSr5M-nrNM3xIwA0qOhRs5Q5yfnASAJwn9JE8cFWoXGxbFZ57AA4L2UCDtFaeZQ-V5Sl0FwGbbuE2vp1hWy6E7iAH2DelrS6XP0J6TTsguMNAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved backup or data-movement jobs. A hit is a local-to-blob upload; verify the destination account's owner.

---

## Query 9: TaskSystem scheduled task or scheduled task with a script-host or user-writable action

**Purpose:** Detects scheduled-task creation or update where the task name is `TaskSystem` (Interlock reruns its encryptor under that name), or where the task action is a script host with download, encoded or script-file arguments, or a command in a user-writable path (`\Users\`, `\AppData\`, `\Temp\`, `\Downloads\`, `\Public\`). The task content is parsed as **JSON** (see Hunt Pitfalls).  
**Severity:** Medium  
**MITRE:** T1053.005  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Suspicious scheduled task {{TaskName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review the task name, command, arguments and creating process. A task named TaskSystem, or one that runs a script host or user-profile binary, should be validated against change records; if unexplained, disable the task, collect the referenced file and hunt for the Interlock encryptor and preceding exfiltration."
adaptation_notes: "Rewritten against the JSON task content because the Perception rule parsed XML and could never match here. Executed in Advanced Hunting over 30 days; the zero-row logic was proven with a synthetic datatable (TaskSystem name, encoded script-host arguments, a user-profile command and an Exec array with a malicious second action match; Defender maintenance, the OneDrive launcher, a benign system binary and a non-task event do not). Tuned versus the source rule: the broad `Temp/Public/AppData` path test is restricted to user-writable folders and excludes the OneDrive launcher and Defender platform tasks, which otherwise dominate. Script-file arguments such as `.ps1` are broad and will match approved automation tasks; add approved task names or paths to an exclusion list before promoting. Scheduled 1H because it parses a dynamic field. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated")
| where isnotempty(DeviceId)
| extend AF = parse_json(AdditionalFields)
| extend TaskName = tostring(AF.TaskName), Content = parse_json(tostring(AF.TaskContent))
| extend Execs = Content.Actions.Exec
| extend Execs = iff(gettype(Execs) == "array", Execs, pack_array(Execs))
| mv-expand Exec = Execs
| extend Command = tostring(Exec.Command), Arguments = tostring(Exec.Arguments)
| where isnotempty(Command)
| extend NameMatch = TaskName matches regex @"(?i)(^|\\)TaskSystem$",
         ScriptHost = Command has_any ("powershell", "pwsh", "cmd", "wscript", "cscript", "mshta") and Arguments has_any ("EncodedCommand", "DownloadString", "DownloadFile", "Invoke-WebRequest", "Invoke-Expression", "http", "https", ".js", ".vbs", ".ps1"),
         UserPath = Command matches regex @"(?i)\\users\\|\\appdata\\|\\temp\\|\\downloads\\|\\public\\" and Command !has @"\Microsoft\OneDrive\"
| where NameMatch or ScriptHost or UserPath
| project Timestamp, ReportId, DeviceId, DeviceName, TaskName, Command, Arguments, NameMatch, ScriptHost, UserPath, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9K6zQgwzIRoJie0iRtkacIC6QXSN20MNqG9Dk2GIikSpJ-QNe__fOUJIlu_kBPVQnajgczrx5fOQh0ryA6CZacPc-3zsPBXMiA1nlIJlHIzP20rJVPmMcrVaVfpgZ58mpcmCHW6s8X-bAuPDK6CiJ_q7A7hew87jJBDZKwP0GtHep_s62GVhgSq_BkferVwXEA_Yr42sTX2eDzmccwi32JbmzOI3mbUqU-J0F7kGmUcIuZl5KWc_0YimnDdZZ-n1cJzSVYRZzBC3Z-IHdspJbB69vzuh4LKWizXn-oCCXru9LW3xGAHGFRxgslhKPH0ateZCwO6PR05-HvPRtnAb90Pc7EA6XNXOjGgE3IvsHbmq1itfgPSIUB9uA3d4iGtxavidggjHBLMT7azA2bmHPYjOEXcmbeBguzPW2uTNFQdO9Osll1Nix0LFdVwU19l8-p5mPe9CG6O1G2D1xLzKMdYK4IAM4ZmENO_Z7GsW_qUH81_cUv0FH3x-x2FSz9psHkj4SR29PVWTcvXK9Jx6VZgvWZZDnNXvKrcvqkSgaQm1rojfW_k_hMs-RW4yCdgD0wt9rYSTIZuN61cRsdW64nAeMzm0PKofaMtUb8w7DP2H5DHiGnD8z3-9KC84hI2pz5n3ZjVw9HL21g82yHZXuGhPuI_SC53bGfdbD50OoCWc6444GAXVe0unip39q6OlHNhV17mW1zJWgURoFxNrtfkDAaJc0fVLCGmdWPk2_aJhYtQHy7njTMQMVp9db_GvrIOfSmjcQni1QUJznRZmwZyiN9VOZsPbQtyOKmZx4lrRp9SiddPsmvV2T054Jm2oUCe6xoTNrBLaGOkmrUAItqtEEauKQKJIQekzPdcI6DMIqSMfQI8hpUK6mbJ9BLb2k1nh4WE-u4ykKhM2NeMd-2Uo7pjAyaGH3padAWoLFCNyH1XhU0XgRtlZrCtzKOguyHpS-7WRCQYnN9ZUQxH-lSOs7nHCGM9H0FZWaX1wLJREtTtOXmkhIyXRclpPAIvpZBArRaNLxh35nDXkGI7ZosxaNtmLaQVwlQx79Mf_ymcUOgD1WODdTfsXz3A1G2Aieg_UL5XO68eaVK5VQpnKX99vh0JLheGQIy-HQEeV4bOP839H_QEdXlsRRi_1UPyldeXDRzc9XSaQIwQ3PH01l0XQ9umq6NocNYOp7bFkBUlVF28477M3aWJqYYSUKO6EFnd5CeQsLEJlWpMPRzddocX316afR1dWn6BuebiB08NoC2dzRGOIZCQPb8y4nLYxJh2_QwZokek2yRdIxYuNulewxI3TDaKh7H5hx3t32GYaBQh-XSnO7T5jLTJVLtgSGmKjwJMI3Flca14iM4wOMURlWul_wJYEEw9dAjtOAuUrlQqPbWqiMPCd1JYuFFfIOkZKsZg5dr9SmlbHBoeNyR2BywvsLF1HVsMOV3oZzQj1FXLBBE1gprRo8vx4aK70AEd4nLjLM7uQ8lfXbLLo5RK28n96bODwiI9zYOcBXqLcVHL8d_wGuaGFI-goAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** Few rows: approved automation tasks that run scripts. A task named `TaskSystem`, or an unexplained task running from a user-writable path, is a priority finding.

---

## Query 10: Backup and shadow-copy deletion followed by dispersed file-extension renames

**Purpose:** Correlates `vssadmin delete shadows`, `wmic shadowcopy delete` or `wbadmin delete catalog/systemstatebackup` with a burst (at least 50 files, 3 folders, 3 original file types within 5 minutes) of file renames into new extensions under `Documents`, `Desktop`, `Pictures` or `Downloads`, by the same device and account within 30 minutes. This is the Interlock pre-encryption and encryption footprint (shadow-copy deletion, then extension changes).  
**Severity:** Low  
**MITRE:** T1490, T1486  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Recovery deletion followed by mass file renames on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Treat as probable ransomware. Isolate the device immediately, identify the process in WriterKey, check for exfiltration (Query 8) and scheduled-task persistence (Query 9), and start recovery from offline backups."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (deletion followed by a 60-file, 4-folder, 3-type rename burst by the same account matches; a burst with no deletion, a deletion that occurs after the burst, and a deletion by a different account do not). Thresholds (50 files, 3 folders, 3 types, 5 minute burst, 30 minute sequence) are engineering starting points, not published actor counts. Correlated query, so scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let MinFiles = 50;
let MinDirectories = 3;
let MinOriginalTypes = 3;
let BurstWindow = 5m;
let SequenceWindow = 30m;
let Impact = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileRenamed"
| where FolderPath has_any ("Documents", "Desktop", "Pictures", "Downloads")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessAccountSid)
| extend OldExt = tolower(extract(@"\.([^.]+)$", 1, PreviousFileName)), NewExt = tolower(extract(@"\.([^.]+)$", 1, FileName))
| where isnotempty(OldExt) and isnotempty(NewExt) and OldExt != NewExt
| extend WriterKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("u:", InitiatingProcessUniqueId), iff(InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime), strcat("p:", InitiatingProcessId, ":", InitiatingProcessCreationTime), ""))
| where isnotempty(WriterKey)
| summarize FileCount=dcount(strcat(FolderPath, "\\", FileName)), DirectoryCount=dcount(FolderPath), OriginalTypes=dcount(OldExt), ImpactStart=min(Timestamp), ImpactEnd=max(Timestamp), arg_max(Timestamp, ReportId, DeviceName) by DeviceId, ActorSid=InitiatingProcessAccountSid, WriterKey, BinTime=bin(Timestamp, BurstWindow)
| where FileCount >= MinFiles and DirectoryCount >= MinDirectories and OriginalTypes >= MinOriginalTypes
| project-away BinTime;
let Destruction = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("vssadmin.exe", "wmic.exe", "wbadmin.exe")
| where ProcessCommandLine has "delete"
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "shadows") or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy") or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("catalog", "systemstatebackup"))
| where isnotempty(DeviceId) and isnotempty(AccountSid)
| project DeviceId, ActorSid=AccountSid, DestructionTime=Timestamp, DestructionCommand=ProcessCommandLine;
Impact
| join kind=inner Destruction on DeviceId, ActorSid
| where DestructionTime <= ImpactStart and ImpactEnd <= DestructionTime + SequenceWindow
| summarize arg_max(Timestamp, ReportId, DeviceName, ActorSid, WriterKey, FileCount, DirectoryCount, OriginalTypes, ImpactStart, ImpactEnd, DestructionTime, DestructionCommand) by DeviceId
| project Timestamp, ReportId, DeviceId, DeviceName, ActorSid, WriterKey, FileCount, DirectoryCount, OriginalTypes, DestructionTime, DestructionCommand
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-K5ywDzKqeA6yFG02FctbMWNLmyUe-iHJAlo8x2wkUiOpOFqW_vbdUZIl2U6QAf0yYEWAWrzTvT738PQQKJ5BsBcc8OS2yBlXgtk5F3qxlei8ZAJScFIrNtNpqhcg2BQPpc3BWHyYyRS24N6BsqRkgKzZIAr-LMCUE5SgabTATqR6j7qWxWx39MOlqs-OpIHEaSO9ZKcVfDTyRiqeTsq8JzoojHWfpMIAyVRWH58DOlQJLCU7o0Y0znKeODw6gjuZAEVxfAfK2Uv1N1vMwQCT6gYsZXntZAbhgL1j_EaH2_NBq7OfkAKFw-KYXQZk58ynKy6DVu29TgWYU-7mbM7tNVclCy-DI50UmfcZRPjuEdhbp_Pq4VQmrjDQiPRCpZoLfOw4l1ZpB1nuyrDKYiwGvlUdwVhJJ7nDXE6NTsDa_STRhXLnUnhLvkuCfUzF8T2Vw2nqpwnx3GCBwp8wjcthePHH8OrV4FuKZjtipwbd6cJSth8w18EgYh9g8S8stG9uTKcKZy2Zykd1XEf8TVx77iTzyUgH5hcoMRo5m4XPleN3JREjWLiIWWcS7rAvxR5F-ZwqWV2TjwUiZNTGrIo0Xdc6NMA9ZhBTXaf5ZqdjQf3fLFsxhXUOnqjnsiJebIss40b-Bb4NhwSHWHhUhHU4LV69WfoXdJsWsWZEy97r7Xuo0hvWRqPubFQP4LnjxsWZVCElYR3P8qXsWIk44_c9CTc3172ziJ1Bro2jOlVD4CMkPmpmIqIp1QYRHz8zDVELm4gdSF_UeNoNLOrSTKfOyyKyd3HLaASDfpFqcZfcPJB7nFbp9M7IU270Z3xriy942URXMxnShjOF56ElndXZfQ1G62JthdRqOKDZL0Rnd9Zyga0cwj1UtLXIZNJ5mnbEHY-NB42oVOJXqYBIEl_wtwx0XYZLn_EXturRV_NJY9X1RQTKtFk11Ab6EiN0BT5hZ_qyeJobAGeNp_qmqo8tLY4rQs3B1F-7T47zk2y_Qu41ajZNQhf4HQR51HcQ3xHVKcTrGSEQq4kln5-1VOwWZySWSoHpwRP_1kNpM1yJg_0Yd1nC57pkBhKu6r9aufD7XPdC6mgD6zHCcshXqW-F53rE1mGytSpvqm2PtroNfCbmrxz9C6LEPc4UKaAgMTInAW5zh9oYSBG6ljVTWW2JUC-OaJumjLUj1MhxjOq5aU7qsfhubSLYQuIKxdmUiJiF3LEUOP7aHfmdE33s0EqKd5D_qevcvJA5T7BkAT3tMvRXYLg4xrNKXq-pSGdOMwULttxgLSuUICw3C5svCy1ruAvVixqlsVzTImqkm2PuRA3Ct8fjl1dj10SxM2rCGLLJXKJv618bK-xcqpNbRABu0ioxpS-0t9F5nGntcoMBs3DTeh6RMdXmwZI5pytgMMQe8hSMm0iX0p5_Bom-w91882afcWv7NUKFh4cWdo-PjcH_UfHfRsXMVBRajtVJFUOw93oUBZJ83_H0Z41FDva2h6O64eeAuJGupC86vWhgcIjNuUGSwdOKAlGQSWdgAsnc79Fo5CKYbH__doQi_P_N6-AKiQVxmGExBYhqEUG1YEK7B8MLGOlwyqfUFK6szhbcwJCNrSaE-QrVNZVoQuCeBylynxTYGzmrKp9Xlxd2s0uPyRywqDPsFdxj0_G7xdcx_I0-V9mb6pq1qCWQ98SW4xZbgGiSCES8bRrFt7Sgkqa_rkwzUjOjM4TTLKXLv0KspVJTWK48gpmkrdSnevFQnxIbY-YnPEFAwFJ5LN5LSAVqPgQN_aPa8ucjNsruWwv4gY2sDY9Xj_8AhWHMTssPAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is shadow-copy deletion followed by a mass extension-change burst by the same account; respond as ransomware.

---

## General Tuning Notes

1. **IOC refresh.** The profile publishes 22 indicators and states the list is partial. Query 1 is retrospective over 30 days; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for older lookbacks.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links already convert each `cd_ready` query to custom-detection form (NRT without a time filter, scheduled with an `ingestion_time()` predicate, no `order by`).
3. **Approved-account and approved-path lists.** Perception's rules carried empty `Approved…Accounts` placeholders, which were dropped here. Where an environment has approved administrators, backup accounts, management agents or approved storage accounts, add explicit exclusions after review rather than broad ones.
4. **Thresholds are suggestions.** The mass-rename burst (50 files, 3 folders, 3 types, 5 minutes) and the 30-minute deletion-to-encryption sequence in Query 10, and the 10-minute AzCopy contact window in Query 8, are engineering starting points, not figures from the profile.
5. **Tuning versus the Perception source rules.** Query 3 drops `FromBase64String` as a standalone decoded trigger; Query 4 no longer matches processes whose parent (rather than initiator) is `services.exe`; Query 9 was rewritten for JSON task content and restricts the user-path test; Query 5, 6 and 7 are unchanged apart from time predicate and placeholder removal.
6. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; each that returned no rows was additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. False-positive rate against real activity was not measured for any query.
7. **CD-readiness summary.** Nine of ten queries are `cd_ready: true` (Queries 2, 4, 5, 6 and 7 are NRT; Queries 3, 8, 9 and 10 are scheduled at `1H` because of decode logic, a join or dynamic parsing). Query 1 is an indicator sweep (`cd_ready: false`).
8. **Deferred behaviors (candidates for a later extension).** Multi-category PowerShell local discovery; LSASS read followed by a same-process dump file; staged NTDS.dit file creation and the NTDS-extraction-plus-staging correlation (partly covered by Query 6); explicit firewall-profile disablement; explicit event-log clearing commands and the Security log-cleared event; and the dispersed changed-extension file burst without the deletion correlation. The profile's other behaviors (Advanced IP/Port Scanner, SystemBC and Supper network behavior, browser-artifact copying, PuTTY/WinSCP installs, GPO exclusions, Cisco FMC exploitation, Tor negotiation) have no usable command-line or file indicators in the source or no endpoint telemetry.
9. **Overlap with existing campaigns.** KongTuke ClickFix initial access, ntdsutil credential dumping, AzCopy exfiltration and Defender tampering also appear in [`storm_2838_clickfix_modelorat_ransomware_affiliate.md`](../2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md); the Storm-2195-specific indicators, ScreenConnect and service-launched script, TaskSystem task and shadow-copy-to-rename correlation here are distinct.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-2195* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/), [T1003.002 Security Account Manager](https://attack.mitre.org/techniques/T1003/002/), [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/), [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/), [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/), [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- Companion files: [`queries/threat-intelligence/2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md`](../2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md), [`queries/threat-intelligence/2026-12/storm_1229_akira_ransomware_hunts.md`](../2026-12/storm_1229_akira_ransomware_hunts.md)
