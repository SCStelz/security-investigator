# NIK C2 — AI-Enabled Windows Command-and-Control Framework Threat Hunts

**Created:** 2026-12-18  
**Source date:** 2026-10-29  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceRegistryEvents, DeviceEvents, DeviceNetworkEvents  
**Keywords:** NIK C2, nik_panel, AI-enabled C2, command and control, Go implant, WebSocket C2, HTTP fallback, OpenAI Chat Completions API, ai_generate, OPENAI_API_KEY, resource hijacking, screen-locking ransomware, ransom page, masquerading, svchost.exe, lsass.exe, winlogon.exe, services.exe, csrss.exe, smss.exe, screenshot, clipboard, keylogging, RDP hijacking, tscon, process hollowing, AMSI patching, UAC bypass, Run key persistence, ASR abused system tool  
**MITRE:** T1036.005, T1547.001, T1113, T1115, T1563.002, T1496.004, T1071.001, T1573, T1008  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence catalog — OSINT Profile *NIK C2: The new AI-enabled command-and-control framework*, which reproduces the Cisco Talos article of the same title ([blog.talosintelligence.com](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/), page title matched exactly; published 2026-10-29, basis `article_published`). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the Threat Intelligence report's TTP table, re-tested in Microsoft Defender Advanced Hunting. The catalog record itself carries no indicators and no hunting queries.

---

## Threat Overview

**NIK C2** is a Go-based, 64-bit Windows remote access implant that pairs an encrypted WebSocket command channel with an HTTP fallback loop and a large command set (more than 50 commands in the source): credential and browser-secret theft, keylogging, screen, audio and clipboard capture, RDP session hijacking, SOCKS proxying, process hollowing, debugger detection, UAC bypass, AMSI patching, an anti-termination behavior intended to crash the host, and a screen-locking "ransomware" module that persists through a Registry Run key and relaunches a lock screen without encrypting files. Its most unusual feature is an embedded OpenAI Chat Completions client: operators send prompts through the implant, and when no operator key is supplied it tries the victim's `OPENAI_API_KEY` environment variable, shifting cost and attribution to the compromised account. The implant masquerades as legitimate Windows processes (the impersonated names are not specified by the source). No operator or actor is named, and the catalog record supplies **no hashes, domains, IPs or file paths**.

Because no static indicators are published, durable coverage is **behavioral**: a core Windows process name running from a user-writable path, Run-key persistence to such an image, screen and clipboard capture by a masquerading process, RDP session takeover with `tscon.exe`, and AI-API traffic from a process that is not a browser. Many of the source's behaviors (keylogging, browser-store access, AMSI patching, process hollowing, environment-variable reads, debugger checks) are not represented in standard Defender event tables and are listed as deferred below.

### TTP Summary

| Capability | TTP |
|---|---|
| Defense evasion | Masquerades as legitimate Windows processes (T1036.005) — Queries 1, 2 |
| Persistence | Screen-lock module persists through a Registry Run key (T1547.001) — Query 2 |
| Collection | Screen capture and clipboard monitoring (T1113, T1115) — Queries 3, 4 |
| Lateral movement | RDP session hijacking (T1563.002) — Query 5 (analyst-added pivot) |
| Resource hijacking / C2 | OpenAI API client driven through the implant (T1496.004, T1071.001) — Query 6 (analyst-added pivot) |
| Defense evasion (control signal) | ASR classification of copied or impersonated system tools — Query 7 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Per-user Run keys carry a SID segment** | Advanced Hunting records per-user Run keys as `HKEY_CURRENT_USER\<SID>\Software\...\Run` (sometimes a `{GUID}` instead of a SID). The Perception proposal anchored `HKEY_CURRENT_USER` directly to `\Software`, which can never match; Query 2 allows an optional hive sub-key and was checked against live Run-key telemetry. |
| **Paths are stored lower-case** | Folder paths arrive as `c:\windows\...`. All path regexes use `(?i)`. |
| **`ScreenshotTaken` and `GetClipboardData` are common benign events** | They are emitted constantly by `explorer.exe`, `rdpclip.exe`, Office and browsers. The hunts only fire when a **core Windows process name** (`svchost.exe`, `lsass.exe`, ...) runs **outside** the system directories; do not widen to "any non-Microsoft process" without an allow-list. |
| **ASR system-tool events need the rule** | `AsrAbusedSystemToolAudited` / `AsrAbusedSystemToolBlocked` only appear when the matching ASR rule runs in audit or block mode; A zero from Query 7 can mean the rule is not deployed, not that nothing happened. |
| **AI API traffic from developer tooling** | Python, Node.js, IDEs and agent frameworks legitimately call `api.openai.com`. Query 6 is a lead generator and needs an inventory of sanctioned AI clients before it can be promoted. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Core Windows process name running from a user-writable path](#query-1-core-windows-process-name-running-from-a-user-writable-path) | Investigation | `DeviceProcessEvents` |
| 2 | [Run key persistence to a core Windows-named payload in a writable path](#query-2-run-key-persistence-to-a-core-windows-named-payload-in-a-writable-path) | Investigation | `DeviceRegistryEvents` |
| 3 | [Screenshot captured by a masquerading Windows process](#query-3-screenshot-captured-by-a-masquerading-windows-process) | Investigation | `DeviceEvents` |
| 4 | [Clipboard read by a masquerading Windows process](#query-4-clipboard-read-by-a-masquerading-windows-process) | Investigation | `DeviceEvents` |
| 5 | [tscon.exe RDP session takeover](#query-5-tsconexe-rdp-session-takeover) | Investigation | `DeviceProcessEvents` |
| 6 | [OpenAI API access from a non-browser process](#query-6-openai-api-access-from-a-non-browser-process) | Investigation | `DeviceNetworkEvents` |
| 7 | [ASR abused system tool audited or blocked](#query-7-asr-abused-system-tool-audited-or-blocked) | Investigation | `DeviceEvents` |


## IOC Reference

> **No indicators.** The Microsoft Threat Intelligence catalog record for NIK C2 supplies no hashes, domains, IPs, URLs, file paths, registry values or certificates (the Perception Threat Intelligence report states this explicitly and also notes that `OPENAI_API_KEY` is a generic environment-variable name, not an indicator). No IOC sweep is therefore included. If you add infrastructure from the public article, verify each value against the source and add a separate sweep query; do not infer indicators from this file.

---

## Query 1: Core Windows process name running from a user-writable path

**Purpose:** Finds a process created with the name of a core Windows binary (`svchost.exe`, `lsass.exe`, `winlogon.exe`, `services.exe`, `csrss.exe`, `smss.exe`) whose image sits in a user profile, `Temp` or `ProgramData` and not in `System32`, `SysWOW64` or `WinSxS`, the structural signature of the implant's masquerading. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "DefenseEvasion"
title: "Core Windows process name running from a writable path on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review the image path, hash, signer and the initiating process on the device timeline. A genuine svchost.exe, lsass.exe, winlogon.exe, services.exe, csrss.exe or smss.exe never runs from a user profile, Temp or ProgramData. Isolate the device if the binary is unsigned or unknown and look for Run-key persistence (Query 2) and capture activity (Queries 3 and 4)."
adaptation_notes: "Single table, NRT; the Perception ApprovedImagePaths let-placeholder was dropped because NRT rules cannot use let (add an exclusion for approved paths inline if needed). The query was executed in Advanced Hunting (FolderPath is populated on ProcessCreated rows, so the predicate can match); synthetic datatable proof: two writable-path rows matched, System32, SysWOW64 and a non-core name did not. Perception did not flag the candidate for re-test. False-positive rate against real activity was not measured; the path class is deliberately narrow (user profile, Temp, ProgramData) so a masquerade staged elsewhere (for example a root-level or public folder) is not covered."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("svchost.exe", "lsass.exe", "winlogon.exe", "services.exe", "csrss.exe", "smss.exe")
| where isnotempty(DeviceId) and isnotempty(FolderPath)
| where FolderPath matches regex @"(?i)^[a-z]:\\(?:users\\[^\\]+(?:\\|$)|(?:windows\\)?temp(?:\\|$)|programdata(?:\\|$))"
| where not (FolderPath matches regex @"(?i)^[a-z]:\\windows\\(?:system32|syswow64|winsxs)(?:\\|$)")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, FileName, FolderPath, ProcessId, ProcessCommandLine, AccountUpn, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessUniqueId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bNhT9KxfCgNqYYqRNlocARRYkDWpgXbvYRR7iFGCla5uLRGq8lGXV9n77DiXZVlGgQLE9zg8GzXt5P845l_QmMirn6DK6sY7pQZvUVkKFswmLULCRK43RZkFzZ3NSVAq7k8pprz5nTIXyyyiO_irZ1VNee0S65ZVO-EMb4s2KjZeZ2VK1ZGS4Try2ZloXTK9f0yzq3G4cK8_pLDp63umMfw_5tfmbBrNIVsnSih_xmmdRjKOZKJHjz0qbzC6sOe6g0FBJzycR1z8i-f7X8JhXi7Ge88LXg7aTcTokZdK-4c5mKbsP6L138LhJufLJkoUcL3hNv86iwZUefnpUJ1-eLmf4DK4uA4wS1o-fwvfTz9gLi-1Pwy2WVctE2Blehaw9M9hZOJWnyqvj7rCPHQqlwQ_U08uGiFILMp692mJR2erifAu7rGV4zNYhhkr-5MTTVOcsXuVFTPdcWOfHaUx79ParQGbcE0B8oDjuYRdTJ4lwcK8Om-dg4DdtmgCJLY3_WJiYJm-vX8Y0Ntpr5aHRzv8Y9xvTV6G-sX40Gkoep1C0KzO-ZUmcLkLB0PUdQBIMwH44klazVGkg7JfcToudwyXpD9NnbZSradATcEwH8cbUF25MfdHGdBAsDJ1Yh-DYCnSaqwWTaC-YkG4uQ21zNB_TFJIh6wKCQSu30Eoj4qAMuE86iuOwenj_cHEenFHxZD2Jm2bEuzLxpVMZciyMwrJpLth0XmTK-BcCYUkYfZUCwxFdU5KxMpCZlBnyCH1hZ8kBhREgVRk7P9U--6H75qurhqyhzeaop91uH_d_rv5TruaO4WySemzeaVN6lujyNI608ehZZW9t6dqdBvwJrxg01UA-51SX-Z6VG6C-sK5unoU5G-E3KyWBozjKtXc85WTZDB2iPUbTl6dnF6PT01-iJ0wgJxhWNimn7aUBl-ge1HPVdRZALZo7Y6kE36F5ABuwaxwO433QAeQTLGkjIPK4tjLcBAGNBZsSS_pXzAdi9tyTCaAENUv_6fwu7SMai82AWb9K3RLZSRNEIWJoNA2HS_NsbGWanjNrn2mOzfvSnDxzTQWeGA3xGEQZ_BGeaHrVvmWJKhqRKAC7AnGtWeOJOGvs58MgAjzdsIG4BsmGgMdNtxtucPDxTiVLwHZwHqd3mrMUnpto_wAc_hNguYOG5FqE8U8BquXd0-4fWaht-IMIAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit shows a core-named image in a writable path: check its hash and signer first.

---

## Query 2: Run key persistence to a core Windows-named payload in a writable path

**Purpose:** Finds Registry Run or RunOnce values (HKLM, per-user HKCU with its SID or GUID sub-key, or HKU) whose payload executable has a core Windows basename and sits in a user-writable location, how the NIK C2 screen-lock module persists. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Persistence"
title: "Run key persistence to {{PersistedFileName}} in a writable path on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Inspect the Run value and the referenced file, then the process that wrote the key. Remove the value only after preserving the file and its hash; check Queries 1, 3 and 4 and any repeated lock-screen launches on the device."
adaptation_notes: "RE-TEST: tuned (field-shape defect). The Perception proposal matched the hive with `HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS\\<sid>` followed directly by `\\Software`, but per-user keys are recorded as `HKEY_CURRENT_USER\\<SID or {GUID}>\\Software\\...\\Run`, so every HKCU Run write was excluded (confirmed against live Run-key telemetry: only the HKLM form matched the original expression). The hive prefix now accepts an optional sub-key. wizard_link.py lint did not flag the original form. Single table, NRT; the ApprovedPayloadPaths let-placeholder was dropped. Synthetic datatable proof: an HKCU-SID value with a quoted Temp path and an HKLM RunOnce value with an %APPDATA% path matched, a Teams updater path, a System32 svchost and a RunServices key did not. Perception did not flag the candidate for re-test. False-positive rate against real activity was not measured; only a core-name basename in a writable path is flagged, so Run keys that use another masquerade name are not covered."
-->

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where RegistryKey has "CurrentVersion"
| where isnotempty(DeviceId)
| where RegistryKey matches regex @"(?i)^HKEY_(?:LOCAL_MACHINE|CURRENT_USER|USERS)(?:\\[^\\]+)?\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?$"
| extend PersistedExecutable = coalesce(extract(@"(?i)^\s*""([^""]+\.exe)""", 1, RegistryValueData), extract(@"(?i)^\s*([^""]+?\.exe)(?:\s|$)", 1, RegistryValueData))
| extend PersistedFileName = extract(@"([^\\]+)$", 1, PersistedExecutable)
| where PersistedFileName in~ ("svchost.exe", "lsass.exe", "winlogon.exe", "services.exe", "csrss.exe", "smss.exe")
| where PersistedExecutable matches regex @"(?i)^(?:[a-z]:\\(?:users\\[^\\]+\\|(?:windows\\)?temp\\|programdata\\)|%(?:userprofile|appdata|localappdata|temp|tmp|programdata)%\\)"
| where not (PersistedExecutable matches regex @"(?i)^[a-z]:\\windows\\(?:system32|syswow64|winsxs)\\")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PersistedExecutable, PersistedFileName, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountUpn
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WC2_bNhD-K4TQAtYqB3m1AzIEnuGki5FHs8TuMMRpwEhnm4tEaiRlx429377vJD_UxSv2A2bA4uOOx7vvjh_5EmiZUXAU3BRaPNFM5GSdcp50TMIbIUVsLInflE7M1DVZORG5nKVGJkJpyKdWefmYEmb9OIiCPwuysx49exg9oYmK6YZGsGhnpxPS3g30XEzHBKPt2Cuje7OcxPGxGAQrvc8yLeiW_CDY6K5k53BxLB20O4W1sPeZ_TW6rqucNp6y3M8alQPdJNxuKZM-HpMTlkb0LH4eBI2WCr-cnZ_-_tBoHV186rQvHi7bnbPu1em807-5Ob3qPfRvT2_m_LkNoTPA7-4Lf-_fhS1unRn6qbTEfShMzfTD4cG-Nkk5E7YyFVvDSjycVrhyN67imSzjwc8WGgYMMhG23lQBAlbSibheJik5faa4qOA_RqZkSi6mBrSsjH1jFRCc-gHrgwY8RXP_bjDYoWcKeTAIIrEXiW-wP5FehpHYZmZtorW0UWLg5m_CfzUUbnP8o0rpCsUEt-vbrKF8szS3JdJaLl-bU_ov0RgEbhKPjfPsIRsaBKmTzm2GwD01I6M3M44sl0pNJ3a2vsRlq9E2B2qJ2F5UwOlONr_eHy3rosCGrl49_J1zwWxKImxxGZeC3JqRlVkCQEvJ_O3SBgRDBD-Xec7CeWpima4GvHzu8a8tD9-WBuoHBsdFNP57KJs4ar7CHTfD8uxgf45OWfZzyN2zC1m-hA2O_EGxFz2VkfMyy7licmN9N4nE6rSuepzRqEYTUf3w_qPUKt1X1be1gqLXhROJrlZeSa_06NoaFIL7nsikCdlrEN4WYcdkmdTJhdLblrbj2BTa93MNrrRFSic4slblHCMY8yMQdeswBLOysdx8YkKecFhONM7OLy4jpuoml4A4O-_0xVT5sVDeidvuCa_5pY_WFY_NJ8bKsFY_RMKNozWB0ybVTKrfkr14lI6Y8AWiEY5Nl4TPWzbXrM_1xr5HYmymwo9JXHXPRWdfICoi3YT8SWQmKfiGqFB3O6It4pSkRmG5IvVgbPGVrBEW2-4AF_CY9T3l0-_cTC8vr5K4WGy5koTR0N0U1GKx2uB_5F8jP7SEC1zHs66-VLrw5IKj3ShQ2oMfZXpmClvNlAjeEq4r5WeAD-8CVWQraDvS08hYFlxv0gZpprylHsVjrbAPTN0Fvb33hz_u7O7uQdzb2z34gP774B6ng2IcJVwblFQcAPWgq13OBMLxco7KxJQ48YylIQgNWyWCWTHiSV1K8ur4oS89CgQPhHIaKdpB0jMzqcaVOaPTmZBDxIx1VF4NelTK2Wq5GycFmRv_JMCQAPpXPHsUKgR31kGpcFh-pZ7BqZyAR8IZe2pW2RGpLHTJrabyLykLlFOARwAgPaGhYu4oo757Wc4yCwKESxmPQS9r5S6OAKUJNF-CFYmun1_oLpBB13aO8CjztqDF_eJv7Pb5YvkJAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit gives the key, the value data and the process that wrote it.

---

## Query 3: Screenshot captured by a masquerading Windows process

**Purpose:** Finds `ScreenshotTaken` events whose initiating process has a core Windows name but runs from a user-writable path, how a masquerading implant's screen capture would appear. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1113, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Collection"
title: "Screenshot captured by masquerading {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Open the device timeline around the event, check the image path, hash and signer of the initiating process, and look for network sessions from the same process (Query 6 and the device's other connections). Treat a confirmed hit as a compromised host."
adaptation_notes: "Single table, NRT; the Perception ApprovedActorPaths let-placeholder was dropped because NRT rules cannot use let. ScreenshotTaken events are emitted routinely by system and well-known images (explorer.exe, shell brokers, browsers), which is why the predicate is restricted to core Windows names outside system directories. Synthetic datatable proof: a winlogon.exe in a Downloads folder matched, winlogon.exe in System32 and a non-core name in a user path did not. Perception did not flag the candidate for re-test. The sensor only records captures through the monitored API; a capture through other means is not seen. False-positive rate against real activity was not measured."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScreenshotTaken"
| where InitiatingProcessFileName in~ ("svchost.exe", "lsass.exe", "winlogon.exe", "services.exe", "csrss.exe", "smss.exe")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessFolderPath)
| where InitiatingProcessFolderPath matches regex @"(?i)^[a-z]:\\(?:users\\[^\\]+(?:\\|$)|(?:windows\\)?temp(?:\\|$)|programdata(?:\\|$))"
| where not (InitiatingProcessFolderPath matches regex @"(?i)^[a-z]:\\windows\\(?:system32|syswow64|winsxs)(?:\\|$)")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessUniqueId, InitiatingProcessAccountUpn, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VW2_TShD-KyMLiViYqKWcPlRCpWqpiAQcLkY8NEXarifx0r2YnXXdkITfzuwaN4GWvvBGHqL1zOxcvplvdplZYTA7yD5Ij2ipdgGkaELrsYKLBQgwgr626EWl7Bw-KVu5jqDxTiJRVmRRtyjxOrCPE7xSEl9coQ00tSvoavQIRzIoZ8tFg_DsGUy3IpXiEu0025hOrApKBI70tg9wqjS-4QRB2e8wmmZ0JWtHYYzXOM0KdqZJEG0-O2W1mzu7kRD6mNSWjSS_fYXM8JVvElFkXUDThMWoL2pS5SBsta24nazTFfq3ItT5fSXdWDG0QdZI4HGO1_B8mo0OVf75TDz-dn4w5d_o8KDl_Cmezz7H__NHLIuH1YN8xceu70eU5Icxry0192juhalEEBtpvg03lwKjv0lwKzyHoAVxCntPVnzoXLf_dMV6uqZ8E_4nyJzaF5QBSmWQgjBNAe-xcT5MqgIGwIdT7H-xNUXFn8ekuA_uO5QxyC3hsUeRYqk7HX60imf-zptHUrrWho-NvcutM4Yn6JWyyLTxrcYTJOlVE2MxeU4ZS4LfyAGYyMT9chRJMPgcCAi1IOaodNzNgZuR0HDRBvCtJZh5Z9giztHjzqsgLjRCk-CoXfc7v5VptLDhIQGlRIZdAJ1rdQWiaVD4MRyB1CgszwW1OjAp4Bt6B57Dj7k4odGHUgV9z2L5Jexy-ceWrtfgLBtsZmG9HkL8swDOPLJLKxcT-1rZNiBlBztFpmzgbSb0S9f6XpJg-MA1cmILxsBgpVoz4HMsAs6dj4pjpzUmCrHSqOCxRFmnUWZPZ1m5u7u7x6pyd2dvf7yz8192zkOKkocWbYVVTz82zf5vuKpQI1SpIxCYJpqHGoTn4a-SKoFeAO8OeZkEyoj5DWqC6rRLSc0tenCz3uRWb4pkpZ27hJnzYDF0zl8CsSrm0ncmXqXYsKGho3fxRYL9dHmTJ3fE8ZfnVlvbI0H5GMpI9jQAdqY8wwe14u9-Jgz7NIqiMD46DA-XxUCf4CxlmwA5W_6Uxt3E-LwWsu453osn1alCXbHlMhtW281bycc195WOiJBf0OBbXJ-vfwAfOjN3lQcAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment.

---

## Query 4: Clipboard read by a masquerading Windows process

**Purpose:** Finds `GetClipboardData` events whose initiating process has a core Windows name but runs from a user-writable path, the clipboard-monitoring counterpart of Query 3. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1115, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Collection"
title: "Clipboard read by masquerading {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Open the device timeline around the event, check the image path, hash and signer of the initiating process, and review its network activity. A masquerading clipboard reader is consistent with credential or data theft; treat a confirmed hit as a compromised host."
adaptation_notes: "Single table, NRT; the Perception ApprovedActorPaths let-placeholder was dropped because NRT rules cannot use let. GetClipboardData events are emitted routinely by explorer.exe, rdpclip.exe, svchost.exe in System32 and Office, IDE and editor processes; the path predicate excludes the system-directory core names. Synthetic datatable proof: services.exe in a Windows Temp folder matched, explorer.exe and svchost.exe in system directories did not. Perception did not flag the candidate for re-test. False-positive rate against real activity was not measured."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "GetClipboardData"
| where InitiatingProcessFileName in~ ("svchost.exe", "lsass.exe", "winlogon.exe", "services.exe", "csrss.exe", "smss.exe")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessFolderPath)
| where InitiatingProcessFolderPath matches regex @"(?i)^[a-z]:\\(?:users\\[^\\]+(?:\\|$)|(?:windows\\)?temp(?:\\|$)|programdata(?:\\|$))"
| where not (InitiatingProcessFolderPath matches regex @"(?i)^[a-z]:\\windows\\(?:system32|syswow64|winsxs)(?:\\|$)")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessUniqueId, InitiatingProcessAccountUpn, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VTW8bNxD9K4NFDhKyNuy68cFF4Bp23QjIZ6ugB8sBaHKkZbMktyRXa0VSf3sfqawl10ouvVUHgZwZzsebebPLwgrDxVlxWevmzgmvyLNQdLcgQUaEv1r2Qmk7oz-0Va4L1HgnOYSiLJJuMeb7iOdXPNeSf5mzjWFiV9RV7JkuZNTOjhcN08uXNCl-5fgQ50pEMSm2tiOroxYRod5vIlzrmt8iOdL2bxpMijCXlQvxkO95UpTwVgcRwvbaaVu7mbNbSWCfstqxkcHvPgmmvw23iehgXWTTxMVgU9VIDUlYtat4mqyrFfv3IlbD75X0YAVso6w4AO0Z39PPk2JwroefbsTBl9uzCX6D87MW-Yd0vvmU_m-fQ5YOq2fDFY7dpiFJMjxPee2o0aSZF0YB4610uAs3SqHBf0lwJzxChEVACic_rHDoXHf64wr6cB-G2_BfQUZqf7KMNNaGQxSmKek3bpyPI1VSD3h_Sv0vd8ao_PaYlN-De48yBXkivMTw51h6r8OPVmPo9768kNK1Nn5s7D63zhhM0GttGbzxbc1XHKTXTYoF9lwDy0D_ZgdxphMa5kJiQe-0pyBVIoCl0qGdPTsTm-mujeRbG2jqnYFFGqSDzuso7mqmJuMRKybZRzswDt6dT85zGewb4SO5KX1IJKeTQ7qAOQuLeQhtHUEG-sLekUfUQxQlavZxrGO9f5k8WiXL5Te7uF6TszDYtn-97r3_7zCbegYoVi5G9o22beRQnB2VhU6-5qJ-5Vq_keTyf0dpyGeB2g0r3Zoel0sReeZ8Uly6uubMFiiNjp7HLKs8tfB0U4yPj49fQDU-Pjo5PTw6elHcYh5ZYj7ZKlYbpsG0eNewzQWr3AmKYESN-SXhUazKqox1SVgT8nMWaCNmPVgAusprM-iZZZ9wySZPWlJmK48w3JFG7yzHzvnPJJDMHAUnHB_Nj3w0XvANYCXS1thBNlKnsb6kZ4WLFjU5T2kRpvDT-BPFxPE8A3aqPaCkSuO-GQuDpIwOSZi-NYAqOYmLK57mzDM4N8uv0rSSgNUbIasNtTfikbrWXCtYLot-oz18I3Fco8fhIgTGlzP6lte3638AYn--f4gHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment.

---

## Query 5: tscon.exe RDP session takeover

**Purpose:** Finds `tscon.exe` runs that target a session with `/dest` or that run as the SYSTEM account, the usual way an existing RDP session is taken over without credentials (the source says NIK C2 "supports hijacking an existing RDP session" and gives no mechanism). A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1563.002

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "LateralMovement"
title: "tscon.exe session takeover on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Identify who ran tscon.exe and which session was taken over, and review the parent process (a service created to run tscon as SYSTEM is typical). Check the device for the other behaviors in this file and for new remote sessions; confirm with the user whose session was reconnected."
adaptation_notes: "ANALYST-ADDED pivot: Perception did not propose an RDP-hijack detection and the source describes no mechanism, so this is the well-known tscon technique and not source-confirmed NIK C2 behavior. Single table, NRT. Verified only with synthetic data (confirm tscon.exe process telemetry in your environment); synthetic datatable proof: tscon with /dest and tscon as SYSTEM matched, tscon as a normal user without /dest and a non-tscon command line containing /dest did not. Administrators who legitimately use tscon (session shadowing, remote support) will trigger it; add an exclusion for approved admin accounts or jump hosts. False-positive rate against real activity was not measured."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "tscon.exe"
| where ProcessCommandLine has "/dest" or AccountName =~ "system"
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UTW8TMRD9K6M9FWkVShEcijhESSsimqpq94KaHox3Ek-7ay9jb9IlhN_O2PnYFhUk7lwSx3nzZua98awzq2rMTrPgtbMDfES4Hl-BR-_JWQjqAd0SOcuzby1yV-BjEPAYl6Txip0W3NkSbfAz-wNWBhnhnCq8FFL4-BNmPe8s6yG7yJGra2XLC7IIRnlBvy7Rh1kGjmGotWtt6Jl85wPWW5qG3T3qAAXVEqDqJodrbByHSZnDtrr-FCnyp3z5CwXkMLEUSAWyi92_-0Ze-OvvgU9SiXDcVjhGr5maIJqKfOdkSw-94txa-WlUEL15gQHUwYAVBQNJlahJwggaVMQj3Hy5Kc6moLb58nTX-lZVsFIdKAv4SD4W9sxU8slXC9HZlMG1ATRjKUaSqjwcRSLvWtbypToPl5PPMDqJJrRNlNmDoXulHyL1H9KIi6IQLGiJHqyDGrVRlnz9agBD0BVKHKNvqxAL-o7sgN3KD0QxVSGHgkL1fDB_H0qQ83rde7zZ7GP_y_0vcs8Z5XFb3U3slGwb0Genx3lGNiAvVfVJCtveJG1vUNqg0ImwhhZmL_lIBVw4jtcXcmRVTaXfWloURE2BsZCKLEkmIbvNijfv3r8dHB-fZHfyRFDLg0JbYjnU0TWBZJOkz7yTnSG1Svm9g7HTlSFteuPUU5XzhGCZDFwllxrFQhbXRnyfcBQd5zg30Qcpt4TgktMpR_R753U0r2tIq0p0HBnUD4mvTEMH8zQkCE4-GL6iUUty7IGEyEjoXDZIKiUCrdTCWLtwmGT_ASTbnLjeDt52nuKQGOfxWW9RIWtl5WEZLYvKhG6Mc4q7J-l1u97dFl0T381UaSPr6QCelOeEVSnIdbbfkIdVLseNOO6H3qMs-MAtbu42vwCvsBk6HQYAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit shows the command line, the account and the parent process.

---

## Query 6: OpenAI API access from a non-browser process

**Purpose:** Summarizes outbound connections to `api.openai.com` made by processes that are not a browser, the network footprint of NIK C2's `ai_generate` command (and of any other abuse of a victim's OpenAI key). It is a lead generator: sanctioned AI clients will appear and must be excluded by inventory. A clean result is zero rows or only known AI tools.  
**Severity:** Medium  
**MITRE:** T1496.004, T1071.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "ANALYST-ADDED pivot from the TI report's TTP rows (cloud service hijacking, web protocols); Perception did not author it. Not cd_ready: developer tools, agent frameworks and IDEs legitimately call the API, so it needs a per-environment allow-list before it can run as a rule. RemoteUrl is populated on only a minority of DeviceNetworkEvents rows, so a clean result is weak evidence. Synthetic datatable proof: connections to the API host from svchost.exe and from an unknown updater matched, a browser connection and an unrelated URL did not. The source gives no endpoint URL, so this match is analyst-derived from the documented Chat Completions API host. Connections through a proxy or CDN that hides the URL are not seen."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "api.openai.com"
| where InitiatingProcessFileName !in~ ("msedge.exe", "chrome.exe", "firefox.exe")
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Devices = dcount(DeviceId) by InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256
| order by Connections desc
```

**Expected results:** 0 rows in an environment with no non-browser AI clients; otherwise review each process and hash for a sanctioned tool. An unknown process, especially one named like a Windows component, is a priority lead.

---

## Query 7: ASR abused system tool audited or blocked

**Purpose:** Fires on the attack surface reduction outcomes for copied or impersonated system tools (`AsrAbusedSystemToolAudited`, `AsrAbusedSystemToolBlocked`), a Microsoft-side classification of the masquerading the source describes. A clean result is zero rows, or the rule is not deployed (see pitfalls).  
**Severity:** Medium  
**MITRE:** T1036.005

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Conditional on the matching ASR rule running in audit or block mode. Synthetic datatable proof: both action types matched and an unrelated ASR action type did not. Marked not cd_ready until the rule is confirmed deployed and an event has been observed in your environment. Perception labelled the candidate ready to deploy and did not flag it for re-test."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("AsrAbusedSystemToolAudited", "AsrAbusedSystemToolBlocked")
| where isnotempty(DeviceId)
| extend ControlOutcome = iff(ActionType == "AsrAbusedSystemToolBlocked", "Blocked", "Audited")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, ControlOutcome, ObservedImageName = FileName, ObservedImagePath = FolderPath, ActorImageName = InitiatingProcessFileName, ActorImagePath = InitiatingProcessFolderPath, ActorProcessId = InitiatingProcessId, ActorCreationTime = InitiatingProcessCreationTime, ActorUpn = InitiatingProcessAccountUpn, ActorCommandLine = InitiatingProcessCommandLine
| order by Timestamp desc
```

**Expected results:** 0 rows unless the ASR rule is deployed. A hit names the observed image and the actor process; confirm whether the copied tool is sanctioned.

---

## General Tuning Notes

1. **No IOC refresh available.** The source record has no indicators. If Cisco Talos or Microsoft Threat Intelligence later publish samples or infrastructure, add a sweep (hashes against `DeviceFileEvents`/`DeviceProcessEvents`, domains and IPs against `DeviceNetworkEvents`) and verify every value against the source.
2. **Perception's detections.** Perception authored five detections (screenshot, clipboard, Run-key, masquerading process path, ASR system-tool abuse); all five are kept (Queries 1 to 4 and 7). None was flagged for re-test; each was nevertheless baselined and proven with a synthetic positive/negative test. Query 2 was corrected for the per-user hive shape (see its notes). Perception's measurements are not repeated here as tested claims. Queries 5 and 6 are analyst-added pivots from the TI report's TTP table.
3. **Deferred behaviors.** The following source behaviors are not covered because standard Defender event tables do not expose them: browser credential-store access, keylogging, audio capture, environment-variable reads (`OPENAI_API_KEY`), process hollowing, AMSI patching, debugger detection, UAC-bypass mechanics (no mechanism supplied), SOCKS proxy listeners and the WebSocket/HTTP fallback pattern (needs proxy or TLS metadata), screen-lock relaunch loops (no artifact supplied) and the anti-termination crash. Use EDR alerts, Sysmon (event 25 for tampering), proxy logs and OpenAI account usage records where available.
4. **Masquerading is only partly covered.** Queries 1 to 4 assume the implant uses a core Windows name from a user-writable path; the source does not name the impersonated processes or the drop location. A masquerade elsewhere (for example a root-level or public folder) or under a different Windows binary name is not caught.
5. **Sensor coverage.** Queries 5, 6 and 7 were proven only with synthetic data; confirm `tscon.exe` process telemetry, ASR rule deployment and URL visibility for `api.openai.com` connections in your environment before relying on them.
6. **Custom detection readiness.** Queries 1 to 5 are `cd_ready: true`. Restore the detection-form time predicate (NRT rules take no time filter; scheduled rules use `ingestion_time() > ago(<frequency>)`) when promoting, and run each for 14 to 30 days against real data before saving; false-positive rates were not measured. Queries 6 and 7 are `cd_ready: false`.

---

## References

- Cisco Talos — [NIK C2: The new AI-enabled command-and-control framework](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
- Microsoft Threat Intelligence catalog — OSINT Profile: *NIK C2: The new AI-enabled command-and-control framework*
- MITRE ATT&CK — [Masquerading: Match Legitimate Resource Name or Location (T1036.005)](https://attack.mitre.org/techniques/T1036/005/)
- MITRE ATT&CK — [Registry Run Keys / Startup Folder (T1547.001)](https://attack.mitre.org/techniques/T1547/001/)
- MITRE ATT&CK — [Screen Capture (T1113)](https://attack.mitre.org/techniques/T1113/)
- MITRE ATT&CK — [Clipboard Data (T1115)](https://attack.mitre.org/techniques/T1115/)
- MITRE ATT&CK — [RDP Hijacking (T1563.002)](https://attack.mitre.org/techniques/T1563/002/)
- MITRE ATT&CK — [Cloud Service Hijacking (T1496.004)](https://attack.mitre.org/techniques/T1496/004/)
