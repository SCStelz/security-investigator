# Storm-2838 — ClickFix, ModeloRAT and Ransomware Affiliate Tradecraft Hunts

**Created:** 2026-12-09  
**Source date:** 2026-12-03  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceRegistryEvents, DeviceEvents, DeviceNetworkEvents, DeviceFileEvents  
**Keywords:** Storm-2838, Storm-0426, KongTuke, LandUpdate808, CrashFix, ClickFix, fake CAPTCHA, ModeloRAT, extensions.py, modes.py, finger.exe, ct.exe, encoded PowerShell, Python RAT, Run key, scheduled task, AnyDesk, ntdsutil, esentutl, NTDS.dit, FTK Imager, AzCopy, Qilin, Dark Project, ransomware affiliate, vulnerable driver, Defender tampering  
**MITRE:** T1059.001, T1059.003, T1059.006, T1027.010, T1204.004, T1547.001, T1053.005, T1105, T1219.002, T1003.003, T1005, T1074, T1567.002, T1486  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-2838* (Defender TI actor profile; catalog entry created 2026-12-03, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the profile's own hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-2838** is a financially motivated ransomware affiliate active since at least November 2025, primarily affecting US organizations with victims also in France and Canada. Microsoft links its likely initial access to the initial-access-broker ecosystem (Storm-0426 and KongTuke ClickFix / CrashFix chains), and observed operations combine copy-and-paste PowerShell execution, the Python-based **ModeloRAT** (Run-key persistence, periodic HTTP beacons and an `extensions.py` payload), vulnerable-driver abuse, AnyDesk persistence, scheduled tasks, Active Directory credential dumping (`ntdsutil`, `esentutl`), Defender and Group Policy tampering, **FTK Imager** collection, **AzCopy** exfiltration to actor-controlled Azure Blob Storage, and deployment of **Qilin** and **Dark Project** ransomware.

The profile publishes only two file hashes, one filename and one registry key, so durable coverage here is **behavioral**: cmd-launched encoded PowerShell, `finger.exe` abuse, Python Run-key persistence and downloaded-script execution, scheduled tasks pointing at user-profile scripts, user-profile AnyDesk, NTDS dumping tools, large FTK Imager outputs, plus a retrospective indicator sweep.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access / execution | ClickFix-style copy-and-paste: `cmd.exe` launching encoded PowerShell (T1204.004, T1059.001, T1059.003, T1027.010) — Query 1 |
| Initial access / execution | `finger.exe` abuse chained into `cmd` / `ct.exe` (Microsoft source hunting query; T1105, T1059.003) — Query 2 |
| Persistence | ModeloRAT Run-key value launching `python.exe` / `pythonw.exe` with a script (T1547.001) — Query 3 |
| Execution / ingress tool transfer | Python executing a script recently downloaded by PowerShell or `cmd` (`extensions.py`; T1105, T1059.006) — Query 4 |
| Persistence | Scheduled task whose action is a script host running a user-profile script (T1053.005) — Query 5 |
| Command and control | AnyDesk running from a user-profile path and connecting out (T1219.002) — Query 6 |
| Credential access | `ntdsutil` / `esentutl` dumping `NTDS.dit` (T1003.003) — Query 7 |
| Collection / staging | Large file created by FTK Imager (T1005, T1074) — Query 8 |
| Indicators | Published SHA-256 hashes and `extensions.py` executed by Python — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Perception's Run-key rule would never match real data** | The Perception rule anchors `HKEY_CURRENT_USER` directly to `\Software\Microsoft\Windows\CurrentVersion\Run`, but Defender records HKCU keys as `HKEY_CURRENT_USER\<SID>\Software\...` (or `HKEY_USERS\<SID>\...`). In testing the original regex matched 0 of 115 real Run-key writes; Query 3 allows an optional SID segment. |
| **Scheduled task content is JSON, not XML** | `ScheduledTaskCreated.AdditionalFields.TaskContent` is a JSON document (`Actions.Exec.Command` / `Arguments`). Query 5 parses it as JSON; do not reuse XML-based task rules. |
| **`FileOriginUrl` is sparse** | Query 4 needs `FileOriginUrl` on the script written by PowerShell / `cmd`. In testing `FileOriginUrl` was populated on a tiny share of file events and on none of the `.py` file creations, so the write side could not be proven against live telemetry (`cd_ready: false`). |
| **Dual-use tools** | AnyDesk, FTK Imager, `ntdsutil` and `esentutl` are legitimate; Queries 6 to 8 key on unusual context (user-profile path, size, command-line flags). Confirm approved use before escalating. |
| **Low-specificity indicators** | `extensions.py` and the Run key are contextual artifacts per the source, not standalone proof; Query 9 requires Python execution of the script name. The two hashes have no family assignment. |
| **Name-based assumptions** | Query 1 matches on process names and the parent `cmd.exe`; attackers can rename binaries. Query 1 also checks `ProcessVersionInfoOriginalFileName`. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [cmd.exe launches encoded PowerShell](#query-1-cmdexe-launches-encoded-powershell) | Investigation | `DeviceProcessEvents` |
| 2 | [finger.exe abuse and the Microsoft source command chain](#query-2-fingerexe-abuse-and-the-microsoft-source-command-chain) | Investigation | `DeviceProcessEvents` |
| 3 | [Python Run-key persistence (ModeloRAT)](#query-3-python-run-key-persistence-modelorat) | Investigation | `DeviceRegistryEvents` |
| 4 | [Python executes a script recently downloaded by PowerShell or cmd](#query-4-python-executes-a-script-recently-downloaded-by-powershell-or-cmd) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 5 | [Scheduled task runs a user-profile script through a script host](#query-5-scheduled-task-runs-a-user-profile-script-through-a-script-host) | Detection | `DeviceEvents` |
| 6 | [AnyDesk running from a user-profile path and connecting out](#query-6-anydesk-running-from-a-user-profile-path-and-connecting-out) | Investigation | `DeviceNetworkEvents` |
| 7 | [ntdsutil or esentutl dumping NTDS.dit](#query-7-ntdsutil-or-esentutl-dumping-ntdsdit) | Investigation | `DeviceProcessEvents` |
| 8 | [Large forensic image created by FTK Imager](#query-8-large-forensic-image-created-by-ftk-imager) | Investigation | `DeviceFileEvents` |
| 9 | [Published indicator sweep — Storm-2838 hashes and extensions.py](#query-9-published-indicator-sweep--storm-2838-hashes-and-extensionspy) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Storm-2838*, transcribed from the Perception Threat Intelligence report for the catalog record; the original public source was not supplied, so values were not re-checked against a public page. The profile lists no domains, IP addresses or URLs (the ModeloRAT beacon URL is a parameterized template). Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `C15F44D6ABB3A2A882FFDC9B90F7BB5D1A233C0AA183EB765AA8BFBA5832C8C6` | Structured Storm-2838 indicator; no malware family assigned |
| SHA-256 | `1F14C3BC5CE73F4F59E7306E3BD472AE48918AC5AE42DB9D2BBFC349B4D37F0C` | Structured Storm-2838 indicator; no malware family assigned |
| File name | `extensions.py` | Additional Python payload delivered by ModeloRAT from a Dropbox URL and executed with Python (low specificity) |
| Registry key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | ModeloRAT persistence location (common legitimate autostart key; not standalone proof) |

Behavioral pivots that are **not** indicators: the ModeloRAT beacon template `hxxp://{C2_IPaddress}:80/beacon/{client_id}`, the `modes.py` / `finger.exe` / `ct.exe` strings from Microsoft's source hunting queries, and the tool names AnyDesk, AzCopy, FTK Imager, Advanced IP Scanner, `ntdsutil` and `esentutl`.

---

## Query 1: cmd.exe launches encoded PowerShell

**Purpose:** Detects the ClickFix-style copy-and-paste execution chain where the Windows command shell launches PowerShell with a Base64-encoded command (`-enc` / `-EncodedCommand` followed by at least 16 Base64 characters). Also matches renamed PowerShell through the original file name. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1059.001, T1059.003, T1027.010, T1204.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "cmd.exe launched encoded PowerShell on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "cmd.exe started PowerShell with an encoded command. Decode the Base64 payload, review the parent chain for a browser or Run-dialog paste, and check for Python downloads, Run-key changes (Queries 3 and 4) and AnyDesk (Query 6) on the same device. Isolate the device if the payload is malicious."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's empty ApprovedDeviceIds placeholder was dropped. Telemetry baseline: PowerShell launched by cmd.exe exists on many devices but none used an encoded-command flag. Live result was zero; a synthetic datatable positive/negative proved the predicate (cmd parent with -enc and -EncodedCommand, including a renamed binary via original file name, match; non-cmd parent, no encoded flag and a too-short Base64 string do not). False-positive rate was not measured; some management scripts legitimately use encoded commands under cmd."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe") or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName =~ "cmd.exe"
| where ProcessCommandLine matches regex @"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[a-z0-9+/]{16,}={0,2}(?:\s|$)"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_TMBT9K1cRD41ISjpG0SYNKPsQlRiMUcHDOpBxbhszxw62sy505bdz7aRrQeMB8cpTnPvl43OPr5eRYiVG-xEv8z7eIEhWK16gBVRc55jDmV6geV-glFESfavRNBO8cZRxhNeC45nRHK09vkbl7FTdwqJAgyDUHK0TWn12osReDM-AzXVvUMSbmBH3AZOmQjg4gGnUlTo0yBzm02gTeSIkviGcVPYH9KZR5TFZj8ljnkYJZVcLW7R_MWgDXbEPFEebjNVMvzViLhSTf1lsg2KshBPM0dG64neVDn5QTsfgNu71iXRZMpW_FgqhZC7Qa3CON_BiGvWei7j3fP_T7XRq45RWRPxtRz5vE2NyPbxg6fcs3Xv46HI5GCarg2WW7KwonHy3D-J218ror8gdTIhz61hZJXCOlTZunCfQ9muz8siTO2pppWWO5oy5IrkH-J3NF9julG-h8PkjznWtXFvsj1zd49rahSRmaolHaLkRla8dhOboUBZcgXAoBb86ETepdY1E4LpqUspNK2YdAtHPa58FvGBCdV3weR-FyvXCQscohH5vxL4ROSyEK4DBS2ZxuJuub8E6r-ct8AjS49bRYYeZlpJq5PClAeZAIuGBwbAr4-EYxh3pLO7DSFq9pQN_AbevGeE1up4XAbfuRAsz4g98KOUDp_qKUm0tHQgL39FoMHS-PhHIJBo3EU7ec63ze641EF3L5UYTq9W6yP82_EMbZgZpWirejNWpULVDG-0PsyQSiva_ZvKVrg2ZBv2sY_s9XqMRriGqCYmoy3UbDmkczrXxjuM1s-QrhTM4QV4oQRtRqYtoMsie7PWzbEDu9fpxu9552s8GWVjvZLtk340u6bKhZxQVUdhOY7ulGZogxv3KSdsVBb_1o08jxRsCVx3XFWukZjQsDCkLF8FVMeLZdaqY0ZRm8MXzhcaP7PNapblgUs8h6CgB31JqD78KwWeNK0hTJCDlK9skZFxh4wv69wZ67-h9ErR4HFJ34_AZqYaUfNV6GxjGXvEejvWzOw_C78PYaklEB0drAzHrUIeT-A6XjIQvdB06TEehdh3hTPiJFri7WHZW_6oRlaeMF-1Ya83j_ESgzClyGb3SNgzLu6c0_KxIIXZkLdIT60yNq8vVT2mQRfqkBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit is PowerShell started by `cmd.exe` with an encoded command; decode `ProcessCommandLine` and review the parent chain.

---

## Query 2: finger.exe abuse and the Microsoft source command chain

**Purpose:** Detects `finger.exe` execution (rare on modern endpoints and abused in ClickFix chains to retrieve payloads), a `finger` command piped into `cmd` / `start`, and Microsoft's source hunting pattern (a `cmd.exe` command line containing `start`, `finger.exe` and `ct.exe`). A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1105, T1059.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "finger.exe command chain on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "finger.exe or a finger-to-cmd chain was observed. Review the full command line and parent process, identify the remote host contacted, and check for follow-on PowerShell or Python execution (Queries 1 and 4). Isolate the device if the activity is unexpected."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d). Built from the profile's own hunting query (has_all of cmd.exe, start, finger.exe, ct.exe on the process or its initiating command line) widened to any finger.exe execution and finger-to-cmd pipes; Perception did not author a rule for this. The tenant had no finger.exe execution at all, so the live zero cannot be distinguished from absent telemetry for this binary; a synthetic datatable positive/negative proved the predicate (finger.exe, finger piped to cmd and the source pattern match; unrelated cmd and a similarly named binary do not). False-positive rate was not measured."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName =~ "finger.exe" or (ProcessCommandLine has "finger" and ProcessCommandLine has_any ("| cmd","|cmd","| start")) or InitiatingProcessCommandLine has_all ("cmd.exe","start","finger.exe","ct.exe") or ProcessCommandLine has_all ("cmd.exe","start","finger.exe","ct.exe")
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW8TMRD9K6O9kEjbkIgPCaQiVS0VkSgqkBtByHgnXYPXXuzZpEsIv53n3Xy0UBAHjhyaetfjN8_vzcyuM6cqzp5mC-OuOIz4mkl9bCJ-XUFSMl0YHXz0C6Hom6CZtK-qtKlLZVyWZ18aDu2MrwUoZ7w0mi-D1xzj8yU7iXP3jVYlB6aUIYrx7oOYigdDekbqyg8m5fAQc6JTwKytmY6PaZ5toU4DK-Finh0iz43lV-BOx98Rd6A_z8gHGuwO9mRfGsdUqriPRFS6w91RH5RraTDPvpGukDPHar-gKCrIPBsOU5qpM2KUAPJ3SNYmJBzvuQFiC5DfJo1HLf2yQ_6XeEm0OvhPrIVmkB4nqjqnN1z7INMip962wyrpmsML7Rsn_cNObqy8LThcKinzO1jmv2pyOPonue7YvVQBFbQ7jlILjeUzjjqYOpVJV3CCW0W6Ub74003apkEAAGFReTB2xK6ovUFNdt53ZV6gKunUGv353Fz3JR1JPAWWYHjJVKvWelXEYU5qm2XfAbWpOwDEwxC639dG3qHv2-Ze3DVOCTEBAEiRRGegaOvjHtEmn7V3Ah4pdAt4szlT53XGDkd0QtqycmAbGytkIn3lAPJ-FUeQS1kOMjNif2rwWx2c9FmvD75vNruT_5X-a6UXgTEGnW6n7sK4RjhmTx-P8wyMOSyVfQFeeDUZjbfavsWNg5EWwpbmqtxJfoopd-VDev18Jy72KiOBZ6xLZ5AGQO-y2WQyfoStGf49GY3HD7L36A9O14P4XPSDNN42HnNlJ-2R-KMkZV8DK4xG_zGCKxcjDIal4VU3_RcNBs4tzTo7usZMMyW1aU6mwKNZtN2RwJUXeOCj9AJrTO7eKl2y_kwL0Fh4a_3qCBVz6Vcc3paMPGnstVLi5Y3Keo3Pi-FIkw7hIbyYRm-hU5es6OqWzKJ7QiqzhKrJn8bxdc0pdzIo8ZP2jHF5sxXm3Xr7Nn1toNOF0iUuuA-eFueGbYHIdfYCl3nVfygPnZJtYHA8iZHx6ZPQ8Ob95gcwWEltUAcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is `finger.exe` or a finger-to-shell chain, which is rare in a managed estate; review the command line and remote host.

---

## Query 3: Python Run-key persistence (ModeloRAT)

**Purpose:** Detects ModeloRAT-style persistence: a value written under `...\CurrentVersion\Run` or `RunOnce` (HKCU or HKU) whose data launches `python.exe` / `pythonw.exe` with a `.py` / `.pyw` script, plus Microsoft's source pattern of a process command line containing both `python.exe` and `modes.py` on a registry event. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Python script set as Run-key autostart on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Run-key value now launches Python with a script. Review RegistryValueData, locate and hash the referenced script, check how it was written (Query 4), and remove the value and isolate the device if it is not an approved developer tool."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d). Changed versus Perception: its key regex anchored HKEY_CURRENT_USER directly to \\Software\\...\\Run, which matched 0 of 115 real Run-key writes because Defender records HKCU keys as HKEY_CURRENT_USER\\<SID>\\Software\\...; an optional SID segment and RunOnce were added, and the profile's modes.py pivot was folded in. Telemetry baseline: the corrected key regex matched all 115 real Run-key writes and none carried a Python launch value. Live result was zero; a synthetic datatable positive/negative proved the predicate (quoted, unquoted and HKU values and the modes.py pivot match; non-Python value, non-Run key and python -m without a script do not). False-positive rate was not measured; developer tools that autostart Python scripts will match."
-->

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where (RegistryKey matches regex @"(?i)^(?:hkey_current_user|hkey_users)\\(?:[^\\]+\\)?software\\microsoft\\windows\\currentversion\\run(?:once)?\\?$" and RegistryValueData matches regex @"(?i)^(?:""(?:[^""]*\\)?pythonw?(?:\.exe)?""|(?:[^\s""]*\\)?pythonw?(?:\.exe)?)\s+(?:""[^""]+\.pyw?""|[^\s""]+\.pyw?)(?:\s|$)")
    or InitiatingProcessCommandLine has_all ("python.exe", "modes.py")
| project Timestamp, ReportId, DeviceId, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-Vw5EgVqrqiVAtwEGWs9IViTI0mWp25coDTjpbHGVSJWkrHi2__d9lGQ7wbL2aW_zg03eHe_X9x3ptdCyYjEWVytfGE3XjX75mVdUs3XKedYZ0-jS5Fya6-ksErH40rBdzfje49ApL1XG17yAqV39smTtXao31BZsmZResPPK6DuvKh5F9IbkwoyOi-hgM82CwWxVM71-TanY-fooy4bfs0_FwXa0U14gwUr6rGBHlhd8Tz-nYjRR0afRZFwg_bussRbJ3DWO7aaThJWLUnxgc_MpLG5fhO9o4szct9Jy2FUqsyYIwqZVOjetC8vB4TK0xeggsY2GJ4MGRZOwnzxLBUmd06MSTqWX_54rqhN9OljcftenU3dItJOgTxO-D_6h3gx5u2_Yokb3YvA9OEadSb1qezcHHztx1J12m2dRKgAN4WMsnWvllfQA8cqajJ07MVWF-n5VmqmQ7k6WJY1S0acQYqciBoIVyOLgt_O1odqaPznzNAMFnJdVHaNBtbH-PI-p589h9Q5cjOkBzPHjbj7W7xsc05XFedO4J1T_qOOtKgdHXyvxCe00y0yjfTiLObBNyafsMqvqQOFuGjwqdbQfl5fOr0p-OEtjkrQMuVFrlYeIGp2zpSRJ0vSk59jHHccwiwEI_PzWjeHZxcmHIDi7-BBhJIxjygO9Stnojl8HKOj7YdN2u1b5ApGBChQBc-rzjqkuGyS8I_1zR840FsFqiews4s9xru7rp6xvD5WBApnRXiqN9tAfBu4fBA82OxoQLhUZmN_hQhzuiISmlJUsNeSuKT0pR3-xNWQxbQl6K0u2fqZ8-eBm6jMmx56k299TsvEGtLI-xFmvDzTabnd-_gfpvwFpbhlvgc5W5_pS6cazE-Mfj2KhNJJC_86QJETHydEAxHv4RUNXQKHiXDXVDqET6XlhbFBcHWCAtlLe8oyzQiuEgrMbMTv-4dVPydHRsbjFDHKoloFO3j8kMBHTPTl6ELVpD90fyDT0um9wghtlqbh96mIpTYbkumbhzivIF4x-zPEcIcN8jxB8Z5-pQCTlqQU_d8wZ_R6eS3oVxZ0Py5VZcuelTy4IlTNlCBKkeUdgUvPgCB3XBnQHODXgXSIg9KAtyEremDLAAKjQ01Oeq3BfdS24WQ_S8K6iI5cyK8CGvfF5_lZxmcNyLc4wPu_6vwCH4RFbwOimDsMmxt42vL3d_g3wzKCWKggAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where Python is not used for autostart. A hit is a Run value that launches a Python script; review the value data and the writer.

---

## Query 4: Python executes a script recently downloaded by PowerShell or cmd

**Purpose:** Detects ModeloRAT-style payload delivery: PowerShell, `pwsh` or `cmd` writes a `.py` / `.pyw` file with an HTTP(S) origin URL into a user-profile folder (AppData, Downloads, Desktop, Documents), and `python.exe` / `pythonw.exe` executes that exact file within 30 minutes. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1105, T1059.006

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Not promoted to a custom detection. The write side depends on FileOriginUrl being populated on .py files created by PowerShell or cmd; in testing FileOriginUrl was empty on all 7,474 .py file creations in 30 days and none were written by PowerShell or cmd, so the write side could not be proven against live telemetry. The query shape (file-create join to Python process on DeviceId and normalized path within 30 minutes) was proven with a synthetic datatable positive/negative (a PowerShell-written script executed by pythonw within 5 minutes matches; a browser writer, a missing origin URL, an execution two hours later and a non-profile folder do not). Perception rated it low severity; keep as a hunt until the sensor is confirmed to emit FileOriginUrl for script writes."
-->

```kql
let ScriptCreations =
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType == "FileCreated"
    | where FileName endswith ".py" or FileName endswith ".pyw"
    | where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
    | where FileOriginUrl matches regex @"(?i)^https?://[^/\s]+"
    | extend NormalizedFolder = trim_end(@"\\+", replace_string(FolderPath, "/", @"\"))
    | where NormalizedFolder matches regex @"(?i)^[a-z]:\\users\\[^\\]+\\(?:appdata|downloads|desktop|documents)(?:\\|$)"
    | extend Artifact = tolower(strcat(NormalizedFolder, @"\", FileName))
    | project DeviceId, Artifact, CreatedTime = Timestamp, FileOriginUrl, WriterFileName = InitiatingProcessFileName, WriterCommandLine = InitiatingProcessCommandLine;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("python.exe", "pythonw.exe") or ProcessVersionInfoOriginalFileName in~ ("python.exe", "pythonw.exe")
| extend ScriptOperand = extract(@"(?i)^(?:""[^""]+""|[^\s""]+)\s+(?:""([a-z]:[\\/][^""]+\.pyw?)""|([a-z]:[\\/][^\s""]+\.pyw?))(?:\s|$)", 1, ProcessCommandLine)
| extend ScriptOperand = iff(isempty(ScriptOperand), extract(@"(?i)^(?:""[^""]+""|[^\s""]+)\s+([a-z]:[\\/][^\s""]+\.pyw?)(?:\s|$)", 1, ProcessCommandLine), ScriptOperand)
| where isnotempty(ScriptOperand)
| extend Artifact = tolower(replace_string(ScriptOperand, "/", @"\"))
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessId, ProcessCreationTime, ProcessCommandLine, Artifact
| join kind=inner ScriptCreations on DeviceId, Artifact
| where Timestamp >= CreatedTime and Timestamp - CreatedTime <= 30m
| summarize arg_max(CreatedTime, *) by DeviceId, Timestamp, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessId, ProcessCreationTime, ProcessCommandLine, Artifact, CreatedTime, FileOriginUrl, WriterFileName, WriterCommandLine
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is a Python script executed shortly after PowerShell or cmd downloaded it; review `FileOriginUrl` and the script content.

---

## Query 5: Scheduled task runs a user-profile script through a script host

**Purpose:** Detects persistence via a scheduled task whose action is `powershell`, `pwsh`, `python`, `pythonw`, `cscript` or `wscript` running a `.ps1` / `.py` / `.vbs` / `.js` script under a user-profile folder (AppData, Downloads, Desktop, Documents). A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1053.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Scheduled task {{TaskName}} runs a user-profile script on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A scheduled task was created that runs a script from a user-profile folder through a script host. Review the task name, command and script path, hash and inspect the script, and remove the task and isolate the device if unapproved."
adaptation_notes: "Row-level single table; scheduled 1H (NRT cannot use tostring on dynamic columns). Hunting form uses Timestamp > ago(30d). Perception's rule parses TaskContent as JSON, which matches the telemetry (baseline: all 10,066 tasks with TaskContent were JSON, none XML, and Actions.Exec.Command was populated on 9,654). Live result was zero (no script-host task commands at all in 30 days); a synthetic datatable positive/negative proved the predicate (PowerShell and quoted pythonw user-profile scripts match; Office update task, a ProgramData script, a Windows Temp script and a COM-handler action do not). False-positive rate was not measured."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScheduledTaskCreated"
| extend af = parse_json(AdditionalFields)
| extend task = parse_json(tostring(af.TaskContent)), TaskName = tostring(af.TaskName)
| extend TaskCommand = tostring(task.Actions.Exec.Command), TaskArguments = tostring(task.Actions.Exec.Arguments)
| where TaskCommand matches regex @"(?i)(?:^|\\)(?:powershell|pwsh|python|pythonw|cscript|wscript)(?:\.exe)?$"
| extend ScriptPath = extract(@"(?i)(?:^|\s)(?:""([a-z]:\\users\\[^""]+\.(?:ps1|py|vbs|js))""|([a-z]:\\users\\[^\s""]+\.(?:ps1|py|vbs|js)))(?:\s|$)", 1, TaskArguments)
| extend ScriptPath = iff(isempty(ScriptPath), extract(@"(?i)(?:^|\s)([a-z]:\\users\\[^\s""]+\.(?:ps1|py|vbs|js))(?:\s|$)", 1, TaskArguments), ScriptPath)
| where ScriptPath matches regex @"(?i)^[a-z]:\\users\\[^\\]+\\(?:appdata|downloads|desktop|documents)\\"
| project Timestamp, ReportId, DeviceId, DeviceName, TaskName, TaskCommand, TaskArguments, ScriptPath, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_bOBD9K4TQg4RVtTYW3YOBbGo0LZpDi2DjW5QULDWymEokl0NZcS3_9x3qI1LSOIc9rwGb8sxw-PgeZ6hDoHgFwSq4FgVkdQkZcxx_MFsrZJzVCPatsTqXJTAUVhrHXGF1vS3IOxgKjS6Ig39qsPsNPDjKdgE7KeDjDpTDVLWsKcACk2oL6KRW35ysIIzYX4xvdbgsoilmLXzAZm-AnZ2xdMK1IVgfLHAHWRr4eFoJVMZ4zs6Y4Rbh2z1qFa6zTPoUvPwkocwwmsV2W3sS7Qi7JVwhz5NuBa0o0kVRzPzfr0QOTXge5c3zvP3MquL0PIv2yyX9hjD5-AAiGYKG7Gu7rStP0euTHsNmNM1XrLgjkpBZ2MIDe58G4bmMwvPVXZvSxz8Z3YDFAsqyNQ0Wrdm7QqthaFrRC9k2_ehnpGkCDxCdv3nC9XXnv-KuIMRks1y48OmC2M0OyHbD3_68XXkI_hShf7i5857b3yi7R4VLgtDuvmN7j1HkXe2JWSm-MrHHi-0bShGz5TNuo1P4ZZ6HEqEybh9ODpLm5Mb-A7bXocUzRDNxZzBf1PbuBJA09SjSlBblxmTc8TbTjSo1z7DNAH84bcgiRmL8p5OXKvwehGMbKkt0vDIx-xuMtu4yi1lfy9OTP_xTdcTzo_hsf_PtxexSUV1yR2f8ymoBiJ-oqfQpfnGthdC1ct5LncVS_V9AfzipLLr-4ggvMkO7l0jaCmA7ybue9KSPNdScgPGunJikCY-VEDNfCvTbFcE4NjEbqoFpy4aC8N1QEThKn5C-7Hca9v6XVPbDPY6tsFYZ2Od9M9elt4ZrYy5IE-JxFMVT2qnibaMsCVszUQJXJDrWpfOwf4LVzOoGE6KDl2DdRrryhb59OIzCHI-vNXFi43CY9Dwex7z_8_zIc26B7jQl9pfqi1S1AwxWfy7iQNIVYXe8_KxrS6Zlshi4u4YdWOn2RFwFmayrkdQPdGtttfWOq4lJ8lbSWdiAKJSkpSjZTbBZLt79kSwW74JbOvkgqLKodUE2XAmUYv0L-RyZ6K9Gup25G4UfyMqtrk5w9eJdnlDx7yQ05IV-AdVVqRjuG_8dwk1X2QXHorNKhcb3ET-xj4g7u4VK72DK18WiLglxZ8y6g0gdmYSlzmUpOPMKkE5E5wXkUslh9zeHwepfEYiML1wUUsFj8GXWX_vB6hB8ps187V9vpqMeHElBXCMCvag4W8Px9vgvPRMMRAYJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a scheduled task running a user-profile script through a script host; review `TaskArguments` and `ScriptPath`.

---

## Query 6: AnyDesk running from a user-profile path and connecting out

**Purpose:** Detects unapproved remote-access persistence: an AnyDesk process (matched by product name or file name) launched from a user-profile folder (AppData, Downloads, Desktop, Documents) making a successful connection to a public IP address. A clean result is zero rows where AnyDesk is not used or is installed under Program Files.  
**Severity:** Medium  
**MITRE:** T1219.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "AnyDesk running from a user-profile path on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "AnyDesk made an outbound connection from a user-profile folder, which is typical of portable or attacker-staged installations. Confirm whether the user and device are approved, review who installed it and when, and isolate the device and reset installation credentials if unapproved."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d). Perception matched only the product-name string; the file name was added so a version-info gap does not hide a portable binary. Telemetry baseline: the product-name and RemoteIPType fields are populated (RemoteIPType Public on 278,768 events) but no AnyDesk process existed in the tested estate, so the live zero cannot be distinguished from absence; a synthetic datatable positive/negative proved the predicate (Downloads and AppData launches match; Program Files, private destinations and other processes do not). False-positive rate was not measured; approved portable AnyDesk use will match."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| where InitiatingProcessVersionInfoProductName has "AnyDesk" or InitiatingProcessFileName =~ "anydesk.exe"
| where InitiatingProcessFolderPath matches regex @"(?i)^[a-z]:\\users\\[^\\]+\\(?:appdata|downloads|desktop|documents)(?:\\|$)"
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessVersionInfoProductName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessAccountDomain, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW8bNxD9K4NFDxK6FuwcClSAkwp2jAhoAqFRcrGcgiZnJdZccksOJSuy-ts7s9JaKmIHzSG36CDwY7743pvZTeFVjcWwGPn1JaY7iNl76-dQxVCDgpwwnjQxVNYhNIoWoLwBHbxHTWIXMhVl8XfGuJ7iPXGkS1xaje-QViHevV6ipzTzD7BaYERgF0xkg_-TbI29PrwENQ-9s0X_YDPSYjBdNwjn5zArLvbZgn-ftcaUZkVbxR9YB8Lx5GA5ybfO6llxiDX2lqySSicxiO9HjIkjjX0V-MRkTe8YAFioxP57EDh-iF-6XjEGrfH5P2yr_Nqw7QDv8asJr4IzGCcCXa1ILzBBxDnew2-zovfK9j9dq5PPN8MZ_wTsJIvrT_J_87P8914NVdMYRerBhJV3QZn0IJkpNHyicy0I99lMrB9-6u-qYc7-YtBgyjAnUnVTMl5NiDQ2JewoOqzkVeUR7uUjtt1qwp7d-kN05fPolF-DoPy_hDxheBHqmmn_3fqnbkdah-yf893fXoZaWf_EvUDxZcKIqkWEIWSNx-yQ1aGjbeS0VToxxAmyZ4ZiWKJhagWhE9XqFBp5WyL0GocsWeiarNklgN5OEQZu13ImjwfpR5Ff23Gy6YNT2bdmTzVl1YILvVHTXLJImNJOJcJuKxM563TCIryTvlWQds1UZffYz8EDBb5q2j6C8QSUMZGNBjAC7ZCfwLvsCGyCzxgDxLBKXdvuH8dXPpAUaeQdvLWeFegc77OXWhnfeVQ1iGTSgKFVDiNNLblvmkRc7WZzEPB220X6wdJ3YamKyHPe6_XYv7U-E6Zi-MtpWVhPGJfKvQk58tHZ4HTPw3tcYrS0ZhJqNDbXHUEXinAeolzsu3rkDY95isGxTW0p4hT1wltOyCGvi-nZi7NfB6enL4ob7kTU7IVcpdnNrHQkm1oZFBb5w3TLPW-OYXuemZLhsXohONC6sVo5CBXIvFS3rmVaESl9x46M0pxB2sPVTghGnquvbKwFZWKggf_aPO2XyrQiBcX4dxosmaOlxRU7hCPoLbUOHIXHlKxsCpwD23hdGC8KTkj_qQF0RMPiscoxl9WR3IU7uSAGqLIy5VrErjf7U5n4DOBbpRc8Wx-Nx-bKojNsuSnehNSO1sPnXTZb5j6NEldSDClm3N5s_wWtX7-sUAgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where AnyDesk is not used. A hit is AnyDesk running from a user-profile folder with outbound traffic; confirm approval.

---

## Query 7: ntdsutil or esentutl dumping NTDS.dit

**Purpose:** Detects Active Directory credential database dumping: `ntdsutil` creating an IFM / snapshot copy of the NTDS database, or `esentutl` copying `ntds.dit` (including VSS mode). Storm-2838 used `ntdsutil` for NTDS dumping and `esentutl` in a separate observation. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1003.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "{{FileName}} used to copy NTDS.dit on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "ntdsutil or esentutl was run against the NTDS database. Treat as credential theft: identify the account and source device, isolate the domain controller if the activity is unapproved, review for copied files and subsequent use of domain credentials, and begin credential reset planning."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d). Not authored by Perception (the profile names the tools but supplies no command lines); built from the TI report's credential-access TTPs. Neither tool executed in the tested estate, so the live zero cannot be distinguished from missing domain-controller telemetry; a synthetic datatable positive/negative proved the predicate (ntdsutil IFM and esentutl /y /vss against ntds.dit match; other ntdsutil or esentutl usage and a non-tool process do not). Legitimate AD backup and IFM-media creation by approved administrators will match."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where (FileName =~ "ntdsutil.exe" and ProcessCommandLine has "ntds" and ProcessCommandLine has_any ("ifm","create full","snapshot","activate instance")) or (FileName =~ "esentutl.exe" and ProcessCommandLine has_any ("ntds.dit","ntds") and ProcessCommandLine has_any (" /y","/vss"," /d"))
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V22obMRD9lUFPNmxtp4FSDCmEuCGGppTa9CUORVnNelW00laatbt13W_vSOu1m94_oA-GlTTXc86Md8LKCsVUWFKhIW3AecCAlhoyoJqq1nYNr5ezxUhpEpn42KBvl_iJ2GeGG53jG-9yDOHlhp3Cyn6BbYkegf0wkHb2PekKB0N4AXLtBmfl8GRzmUeDZVsjXFzAShxCXXmUhGolTpaDa23wNZcKF1_ZsK92hJ9wJUBaBb2vqyo-vtIWoZThYPtHm_fStjBYCV1UK5GtRJ7SQ9EYk87ByjqUjtJBcsmb-KxtIGlzTj8cRtB-qLDH8K8V9tljmRHjlKWrefgPbjBuk8d4E0L6gLGKJUXoau8-YE6wZAK42KrO4C3WztNcZdCRd_qKpWfMSO4aS48OM1dJbTPoG-QvZxT6N5LK7BflZTC3mrQklsDh9eT609N3jiwv3xicYci9rqM0ksiIewhJKxuEmfZ8dL4FpkkxxlqyTiXJBxmwF-wUjnJOZEYNSwvz61sYQ08n5K5uwRVAJSaFH8Nkj4YgmsUAPUEw0DY3jYp37xYLqJzC4QgWXFT15Onz8-fQBFSnCgoO1oU_TFMk9RhdW5AQsJY-iso9BPQsL259BJeQG-SyPYbGEOgAn9E78G4bRgyVNOhpqcnE8d3teoj3-y4_ua7BfnbBWdjtTlzv932M_3j_E96FR15-Nm_n9lbbhjCI6bNJJrSlGMPcuMbz1dlocsB1gRv0mloGtdTrsof7ihOvGVC-vjpCyqPGs8AmlSaPS8xLqzkbx7sTy7PJ5HzEP3HPA4I5DwxaharbnuF3y3vL28833O5axl31M-wjWEaygO2-45bNCpqCTueiTW6yWwQJycBt5sx8ElLGKDkTkYxmKi0KJtCSd4Z7BV0c_FlLjETEtGE58GLaIG8ez0Fwmxhj1jWzWLCKQ5enYW4i4BT5jbrpwx9rDVmyfMD1o-tIIBLURlrL_Efu4gO1Myx0XD8JtLvd4Tb-_TCGtzIvux3UXc_VtUaj2HInblxIK_H4n5cOe-Y-XAbOJabkG9zf778B7t_VMU8HAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved AD maintenance. A hit is NTDS database copying; treat as credential theft until proven otherwise.

---

## Query 8: Large forensic image created by FTK Imager

**Purpose:** Detects collection staging with FTK Imager: a file of 100 MB or more created by a process whose product name contains "FTK" and "Imager" (forensic disk or memory image creation). Storm-2838 used FTK Imager to stage data before AzCopy exfiltration. A clean result is zero rows where FTK Imager is not used.  
**Severity:** Medium  
**MITRE:** T1005, T1074

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "FTK Imager created a large image file on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "FTK Imager created a large image file. Confirm whether the user is part of an approved forensics or IR team, identify the output path and any later AzCopy or cloud-upload activity from the same device, and isolate the device if unapproved."
adaptation_notes: "Row-level single table; scheduled 1H. Hunting form uses Timestamp > ago(30d). Perception's rule retained unchanged apart from the placeholder removal. Telemetry baseline: FileSize is populated on most file events and the initiating product name on about 725,000 file events, but no FTK Imager process existed in the tested estate, so the live zero cannot be distinguished from absence; a synthetic datatable positive/negative proved the predicate (large FileCreated by an FTK Imager product matches; small file, other product and deletion do not). Approved digital-forensics work will match."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileSize >= 104857600
| where InitiatingProcessVersionInfoProductName has_all ("FTK", "Imager")
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, FileSize, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessVersionInfoProductName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUU_bMBD-K6c8FSlUZQOGkEDqyhAVMCGI9kIRMs6l8ZbYmX0phK7_fWenaSrBAw973FNi3913d993tpeRFiVGx9GVsHOEzFjUTklQpeCltCgIU3hq4Dy5hKnftFEc_a7RNgm-EAee4UJJPFcFflugJjfTf-A5R4ug9BwdKaMfSZU42IFTEHMz2Mt3ep-x9A5JUyGcnMAs8jiTNuss6t389p16RTg9gb3R_tHBl8PRqDdPtSIliBPeWCPRuR9oHeNOdWZ4J60lfec2IRfuURQFDDhRcjmLYs7YNjWLQlGVNT9REiRcsCNRVjHcYmUsTdMY2k77Pw8Zh9LWf6ZI0d4IyuNNwfHb2vqAt6YthA_29I7jxJSl0OmV0u9Zff1vQzzlXgj1LuJYSlPrkI_Vt3WBZ-ikVZWPCTNAzJoDaYoCg6LA7M0ZAJ4V5VvDcwwCMiYATMZCjuD6KxgLJY_d9rAJL4RPzPoah37l-wU_q5xEk1DawVpE4F63dITBZohT5X4FeOQEzfZMc4U7Q7gjY8vdT0efj6B2nLkvE8iEDhBSQQKe0GPC-HViqgbwhTsgG1CGMAZZoNBg0dUFgXLwitaANc-uG94elq3aUMg2ZCZFgZYSRYU_gVtuHRUCinAs28pb3jQsl_38rVYdzH9F_oUimUW-3LRspvpa6ZrQRceHozhSmtAuRHFhastbe8PRmvY7XKBV1DDnJaaqLjs9JkzdnJtkw2QjAhtLRRYTlLlWnImx7qOEeT9gE3-_7EcPfMJQ8hlGnWLaXpDuo_MxhInRmbKl75Ryz1uOvrvQaSUseZ2ZHFGxhAvG6LRxXpfpLRCKMgaV8l2usiaEm5qqmjiaB8dLK3TDiZmQjn-OlIWp0926KoxgBy56waRAZk0ZIJyfkzSMbRwwlDMeIhjbfVAZ1Lqry4vhS6DmDDPlL6TAwv1yveufDCblWsic77mN8zQ9V1ik7LmMLoxrr6zukQqLFYvpxs4hP15ka1w9rP4CONw_TgUHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where FTK Imager is not used. A hit is a 100 MB or larger image written by FTK Imager; review the output path and any follow-on upload.

---

## Query 9: Published indicator sweep — Storm-2838 hashes and extensions.py

**Purpose:** Retrospective sweep for the two published Storm-2838 SHA-256 hashes (file, process and parent-process events) and for `python.exe` / `pythonw.exe` executing `extensions.py`, the ModeloRAT additional payload. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1105, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Published Storm-2838 indicator {{Indicator}} observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file or process matched a published Storm-2838 hash, or Python executed extensions.py. Isolate the device, retrieve the file and script, review the Run key and scheduled tasks (Queries 3 and 5), and scope other devices for the same hash."
adaptation_notes: "Union across two Device tables; scheduled 1H. Indicators were transcribed from the Perception Threat Intelligence report; the profile assigns no malware family to the hashes and calls the file name low-specificity, so the extensions.py branch requires Python execution of the name. Hashes are matched case-insensitively. Live result was zero in a 30-day window; a synthetic datatable positive/negative proved the predicate (upper-case hash, parent-process hash and Python executing extensions.py match; other hashes, other scripts and a non-Python process do not). Extend to more than 30 days in the Sentinel Data Lake for retrospective coverage."
-->

```kql
let IocSha256 = dynamic(["c15f44d6abb3a2a882ffdc9b90f7bb5d1a233c0aa183eb765aa8bfba5832c8c6", "1f14c3bc5ce73f4f59e7306e3bd472ae48918ac5ae42db9d2bbfc349b4d37f0c"]);
union
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceFileEvents", Indicator=SHA256, FileName, FolderPath, ProcessCommandLine=InitiatingProcessCommandLine),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or InitiatingProcessSHA256 in~ (IocSha256) or (FileName in~ ("python.exe", "pythonw.exe") and ProcessCommandLine has "extensions.py")
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceProcessEvents", Indicator=coalesce(iff(SHA256 in~ (IocSha256), SHA256, ""), iff(InitiatingProcessSHA256 in~ (IocSha256), InitiatingProcessSHA256, ""), "extensions.py"), FileName, FolderPath, ProcessCommandLine)
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W3W_bNhD_Vw56sgHFtSR_yB0ywGgWxMBSZLHfomCgyFPEVSY1korred7f3qPlj7hugT70cU-27068-33w5E2g2BKD98FDk1fSlihAKiE5c9qAXSHWkDVxPxrAnCLLqzhNUigZFVpgSgB-dqis1Mr26nUQBn83aNYLitKRFTqYaT4vWTwcwTWINfWSvPOUBTwaFoOBGLE8T1jM0jQuCsEn-aRfjPN8KCIWJwnvMxalCebj0ZCxNC9yNkyTmKd8lAUhZEFURAOe5HzIcZwUg2I4oc_-CJNcDMYxw0E6iVLGh_QtFvlExHle8GQwyQciGRd9ngXP3V8y1SiaP1OdG3yVHG9lhb-9onI2U_AvrEo0SJy8oHVU9qeTS-x04VdgL7oTld03RfO7qQcq1X_QOeJuC2qj_0LuYEFPW8eWdQiPWGvjZiKEtu_p20dSJIS5bgzHBcsrvM6Ci9mIgNlBqOu2cwg-3z59qyuB5oG5MoQHozla-0EvlyTZ71Lh9UxJJ5kjWJfJbnjkYp_8mXQA-eqi-_dLOwdIbTIL6rUrterhZ2w90P5etYHuzpOXkLxjqfbMrFT9M6U5p-pMHa5ZhZZjRxZF59tQQzhImAU0WAi-9AdpCr_H5_GwS-Q_bpUuXWrTVHhDCIysveh0tR_RGW1r4k2-4n5PFCSXKxHcSkN93CZv1gZNdeXn36-PTkEjhJ5_33KnXM0M0Xd1COGOzFZUf_pJe3gHb4SnLYS88fjP91G4m-deC6z043QBTAjpAbCKOq0rzUQPpsArZAoM2qZyIC38g0aD0St72Hz-EIFWGoKjG8f1EnvEColq3EK66nx9vgF82qSbzdEO2y3o3KJ59acpypyctd0ejv2f7a_ZLgzSu0Xx9UzdS9U4tMH7UT8MpHLEJavu6E5SKOr19xTOCY-Rbk38lfKlPDD7gTl80caH71m1Igoos5TO4AJ5qSQ1oWOegkUU9YeUWtDHpNfvj4JnughI4yxRCRRT7rFRaTAFT61fVgcml8xxrwb7tjJekdDXP-xI3fOJX71MezCzuqJp94x4k4REnDOSkO2Cu75ertYsPvsqcbXLPTYKPuF6n6YJ6A4LcMx-Ii_8QW9pSaZIdukhrYO2TNeEg542-372aDPrV7Af3GtBPiFib7CQSu5ZeNrso4t1jTtueUnb41g8E7cSK0GVm-BOW_ex_ddx8n6wJS3t1Fqkvw7ONLh93n4BM0h8cp0IAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is possession or execution of a published Storm-2838 hash, or Python running `extensions.py`; isolate the device and scope the indicator fleet-wide.

---

## General Tuning Notes

1. **IOC refresh.** The profile publishes only two hashes and one low-specificity file name. Query 9 is retrospective; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for more than 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and the required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Field-shape findings versus Perception's assumptions.** HKCU Run keys are recorded as `HKEY_CURRENT_USER\<SID>\Software\...` (the original regex matched none); `ScheduledTaskCreated.TaskContent` is JSON; `FileOriginUrl` is not populated for script writes in the tested estate. Confirm each on your devices before trusting a zero.
4. **Tools absent from the tested estate.** Queries 2, 6, 7 and 8 key on tools (finger.exe, AnyDesk, ntdsutil / esentutl, FTK Imager) that never executed in 30 days of telemetry, so their live zeros prove nothing about detection coverage; predicate logic was proven with synthetic datatables only.
5. **CD-readiness summary.** Eight of nine queries are `cd_ready: true`, all scheduled at `1H` (Query 4 is `cd_ready: false`). False-positive rates against real activity were not measured.
6. **Companion coverage.** For ransomware-affiliate tradecraft shared with this actor (AnyDesk, `ntdsutil`, Defender tampering) see the companion files below.
7. **Deferred behaviors (candidates for a later extension).** Perception's ransomware-specific ASR verdict (`AsrRansomwareAudited` / `AsrRansomwareBlocked`) and its periodic Python port-80 beacon detection (coefficient-of-variation interval logic; heavy and low severity), AzCopy exfiltration to Azure Blob Storage (see the Azure Blob Storage defense file), Advanced IP Scanner execution, ModeloRAT reconnaissance bursts (`nltest`, `whoami`, `net use`), vulnerable-driver loading (no driver identity published), Defender / GPO exclusion changes, shadow-copy deletion, and Qilin / Dark Project ransom-note artifacts.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-2838* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/), [T1059.006 Python](https://attack.mitre.org/techniques/T1059/006/), [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/), [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/), [T1219.002 Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/), [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/), [T1074 Data Staged](https://attack.mitre.org/techniques/T1074/)
- Companion files: [`queries/threat-intelligence/2026-09/storm_2570_ransomware_affiliate_tradecraft.md`](../2026-09/storm_2570_ransomware_affiliate_tradecraft.md), [`queries/cloud/azure_blob_storage_defense_program.md`](../../cloud/azure_blob_storage_defense_program.md)
