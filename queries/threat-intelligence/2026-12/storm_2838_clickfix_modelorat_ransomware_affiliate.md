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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V32_TMBD-V04RD41ISjpG0SYNKPshKjEYo4KHdSDjXBszxw62sy505W_n7KRrQeMB8cpTr_fjy_m7z-dlpFiJ0X7Ey7yPNwiS1YoXaAEV1znmcKYXaN4XKGWURN9qNM0EbxxVHOG14HhmNEdrj69ROTtVt7Ao0CAINUfrhFafnSixF8MzYHPdGxTxJmfEfcKkqRAODmAadVCHBpnDfBptMk-ExDfUJ8H-gN40qnxP1vfke55GCVVXC1u0_2LQBjqwD5RHHxmrmX5rxFwoJv8SbNPFWAknmKOjdeB3SAc_qKZjcLvv9Yl0WTKVvxYKoWQu0GtwjjfwYhr1nou493z_0-10auOULCL-tiOft4UxhR5esPR7lu49fHS5HAyT1cEyS3ZWlE6x2wdx-9XK6K_IHUyIc-tYWSVwjpU2bpwn0M5rY_nOkztqydIyR3PGXJHc0_idzwNsT8qPUPj6Eee6Vq4F-yNX94S2vkISM7XEI7TciMpjB6E5OpQFVyAcSsGvTsRNal0jEbiumpRq04pZh0D089pXAS-YUN0UfN1HoXK9sNAxCmHeG7FvRA4L4Qpg8JJZHO6m61uwrut5DzyC9LgNdL3DTEtJGDl8aYA5kEj9wGDYwfh2DOOOdBb3YSSt3tKBv4Db14z6NbqeF6Fv3YkWZsQf-FSqB074ikptLR0IC9_RaDB0vj4RyCQaNxFO3nOt83uuNRBdy-VGE6vVGuT_GP5hDDODtC0Vb8bqVKjaoY32h1kSCUXfv2byla4NuQb9rGP7PV6jEa4hqqkTUZfrMRzSOpxr4wPHa2YpVgpncIK8UII-RFAX0WSQPdnrZ9mAwmv7cWvvPO1ngyzYO9ku-XejS7ps6BlFRRS229huaYY2iHG_ctJORcFv8-jTSvGOwFXHdcUaqRktC0PKwkUIVYx4dp0qZrSlGXzxfKHxK_u8VmkumNRzCDpKwI-UxsOvQvJZ4wrSFAlIeWSbhIorbDygf2-g947eJ0HG41C6G4efkWpIyVdttIFh7BXv27F-d-dB-H0YWy2J6BBofSBmXdfhJH7CJSPhC12HCdNRaFxHOBN-owXuLpad179qROUp40W71lr3OD8RKHPKXEbrfXz3lJK5In3YkbVID6wzNa4uVz8Ba1QRq6IHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_TSBD-KyO_kEhuLhF3SCD1pKqlIhI99SBvBKFlPakX1rtmd5zUhNxvv2_tOGmhIB545KHp2jv7zbffNzPeZk5VnD3LVsbdcJjwLZN630T8uoKkZLoyOvjoV0LRN0EzaV9VaVOXyrgszz41HNoF3wpQLnhtNF8HrznG52t2EpfuC21KDkwpQxTj3TsxFY_G9DepGz-aleNjzJlOAYu2Zjo9pWW2hzoPrISLZXaMvDSW_wF3Ov0PcUf6y4x8oNFwsCf70jimUsVDJKLSHR6OeqdcS6Nl9oV0hZw5VocFRVFBltl4nNLMnRGjBJDfQ7I2IeF4zw0Qe4D8Pmk8aumXHfKvxEui1cF_YC20gPQ4UdU5veLaB5kXOfW2HVdJ1xxeaN846R8GubHytuBwraTMH2CZf6vJ8eiP5Hpg91oFVNBwHKUWGssXHHUwdSqTruAEt4p0p3zxp5u0TaMAAMKi8mDsiF1Re4Oa7LzvyrxAVdK5NfrjpbntSzqSeAoswfCaqVat9aqI45zUPsuhA2pTdwCIhyH0R18beYd-aJtHcWicEmICAJAiic5I0d7HA6JNPmvvBDxS6B7wbnOmzuuMHU_ojLRl5cA2NlbIRPrMAeT9Jk4gl7IcZGHEftXg9zo46bPdHn3f7YaTv5X-aaVXgTEGnW7n7sq4Rjhmz55M8wyMOayVfQFeeDWbTPfavsaNg5EWwpbmphwkP8eUu_EhvX4-iIu9ykjgBevSGaQB0JtsMZtN_8LWAv-eTqbTx9lb9Aen60F8LvpBGu8bj7kySHsi_iRJ2dfABqPRv4_gysUEg2FteNNN_1WDgXNPs86OrjHTTEltmpMp8GhWbXckcOUFHvgovcAak7u3SpesP9IKNFbeWr85QcVc-w2H1yUjTxp7rZR4eaey_sXnxXCkWYfwJ7yYR2-hU5es6OqWzKp7QiqzhqrJn8bxbc0pdzIo8ZP2gnF5sxfmzXb_Nn1toNOV0iUueAieF5eGbYHIbTYMyMMnDssd7I1nMTI-fBIa3r3d_Q-Gml4BTgcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_bNhT9KxdEgVmrqiVAtwEBOs9IViTIsqWp25coDTjp2uIqkRpJWXFt__cd6sNOsGx72tv0YJP3Xt6vcy65EVpWLE7E9doXRtNNo1995jXVbJ1ynnXGNLkyOZfmZjaPRCz-aNiu5_zgceiMVyrjG17C1K5_WrH2LtVbagu2TEov2Xll9L1XFU8i-oHk0kyOi-hgM8uCwXxdM715Q6kYfX2UZcPv2afiYDsZlZdIsJI-K9iR5SU_0I-pmExV9GkyPSmQ_n3WWItk7hvHdttJwspFKT7Y3H4Ki7uX4TeaOrPwrbQcdpXKrAmCsGmVzk3rwnJwuAptMTpIbKPhyaBB0TTspy9SQVLn9KSEM-nl3-eK6kSfDhZ3X_fp1B0S7TTo04Qfgn-ot0Pe7l9sUaN7OfgeHKPOpF63vZuDj1Ecdafd9kWUCkBD-IylC628kh4gXluTsXOnpqpQ389KMxXS3cuypEkq-hRC7FTEQLACWRz8dr62VFvzO2ee5qCA87KqYzSoNtZf5DH1_DmsfgEXY3oEc_y0m0_1-wbHdG1x3jTuGdVf6nirysHRP5X4jHaWZabRPpzFHNim5DN2mVV1oHA3DR6VOtqPyyvn1yU_nqUTkrQKuVFrlYeIGp2zpSRJ0vS059jHkWOYxQAE_n7txvD88vRDEJxffogwEsYx5YFepWx0x68DFPTNsGm7Xat8gchABYqAOfV5x1SXDRIeSf-VI2cai2C1RHYW8Rc4V_f1U9a3h8pAgcxoL5VGe-g3A_ePggebkQaES0UG5ne4EIc7IqEZZSVLDblrSk_K0Re2hiymLUFvZcnWz5UvH91Mfcbk2JN0-3tKNt6AVtaHOJvNgUa73ejnf5D-G5AWlvEW6Gx9oa-Ubjw7cfLdUSyURlLo3zmShOg4ORqAeA-_aOgaKFScq6YaETqVnpfGBsX1AQZoK-UtzzkrtEIoOLsV8-NvX3-fHB0dizvMIIdqGejk_UMCEzHbk6MHUZv20P2BTEOv-wYnuFFWitvnLpbSZEiuaxbuvIJ8wejHAs8RMsz3CMF39pkKRFKeWvBzZM7kXXgu6XUUdz4sV2bFnZc-uSBUzpQhSJDmHYFJLYIjdFwb0B3g1IB3hYDQg7YgK3ljygADoEJPz3ihwn3VteB2M0jDu4qOXMmsABv2xhf5W8VlDsuNGK_g_WuO5Q4gupnDqIkTbxve3e3-BOMSbgEoCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9K4SwBwnVqjaK7cFAmhqbXTSHLYLGtyhZsOTYYlYiWQ5lxWv5v3eoD1vJxjn0XAM25Znh8PE9zlD7SPMKokV0KwqQdQmSeY7fmKs1Ms5qBPfeOrNWJTAUTlnPfOFMvSnIOxgKgz5Ko39qcLsVPHnKdgVbJeDTFrTHXLesKcABU3oD6JXRX72qIE7Yb4xvTDwvklPMUoSA1c4Cu7hg-QnXimB9dMA9yDwK8bQSaMn4ml0wyx3C10c0Ol5KqUIKXn5WUEpMJrHd1p5Fe8LuCFfM11m3gtEU6ZMkZeHvn0QOTXgZFczTvP3MquL0PIkOy2X9hjD79AQiG4KG7Eu3qatA0duTjmETmqYrVtwTScgcbOCJ_Z5H8aVK4svFQ5vTJzxZ04DDAsqytQ0Wrd35wuhhaFrRC9k2_Rhm5HkGT5BcvnvG9W3nv-G-IMRkc1z4-PmC2M2OyHbH33-_XwQI4RRheLh7CJ77nyh7QIVzgtBu_8b2EZMkuNozs3J8Y2KPF9t3lCJl8xfcJufwq_U6VgiV9bv45CBpzm7sP2B7G1o6QTQRdwLzVW0fzgDJ84Aiz2lRbq3knrfSNLo0XGIrAb95Y8kiRmLCp5OXKvwRhGcrKkv0vLIp-wuscf5apqyv5dNTOPyn6kinR_HF_qbbS9m1prrkns74jTMCED9TU-lT_OBaCmFq7YOXOouj-r-C_nBSWXT9xRNeZJZ2r5C0FcC2inc96Vkfa6g5AeNdOTFFE46VkLJQCvTbFcE4NikbqoEZx4aCCN1QEzhKn5G-7GcaduGXVA7DI46tsNYS3Mu-uTZlsMZLa69IE-JxFCVQ2qkSbKMsGVsyUQLXJDrWpQ-wv4MzzJkGM6KDl-D8Svnylb6934_CHA5vNXFiY78_6Xk4jHn_5_nI89oB3Wla7K71F6VrDxgtfp2lkaIrwm15-YepHZnm2Wzg7ha24JTfEXEVSFVXI6kf6dbaGBccNycmyVsp72AFotCKlqJkd9FqPvvwSzabfYju6eSDoMqi1gVyuBIoxfIH8jky0V-NdDtzPwo_kLV2pjrD1at3eUbFv1XQkBf6BXRXpWK4b8J3CLddZRcci86qNNrQR8LEPiLt7A4qs4VTvi4WTUmIO6PsDiJ1ZBKWOpejYBkUIJ2IzitYK62G3d_tB2t4RSAyvnBRKA3H4GvZX_vRYh-Nnev4QkKPB9IPl4hAryne1XC4P_wLQkrNigQJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW8bNxD9K4NFDxK6FuwcClSAmwp2jQpoAqFRe7GcgiZHEmsuuSW5khVZ_e19s9JaKmIH7aG37mHBj5nh8L03w23hVcXFsBj5zTWnB4qN99YvaB5DRYqaxPGsjmFuHVOt8pKUN6SD96yz2IUmF2XxR8NxM-XHjEjXvLKa33Neh_jww4p9TjP_ROslRya4cMo2-N-yrbjXp-9ILULvYtk_2oy0GEw3NdPlJc2Kq8NpwX9otOaUZkWbxc9chczjydFy0tw7q2fFMdbY22yVZDqJQXx_5ZgQaeznASum0fk9AKClSvA_gID4IX7uegMMWuPLP2Gr_MbAdsCP_MUDb4IzHCcCXaWyXnKiyAt-pO9nRe-t7X-8VWef7oYzfAJ2ksHtR_nffS3_3tuhqmujsnoyYe1dUCY9yck51FjRTSUI92Em1k9f9ffZgLPfARpNAXPKqqpL4FWHmMempD1Fx5HcqjzBvXzGthtN4NmNf4mufB2d8ksQlP-UkBcMr0JVgfafrH9pd6R1aPxrvofd61Ap61_YFyg-PzCyahEBhNB4bBxDHTraWlZbpWdAnKjxYCiGFRtQKwidqVanVMvdUmaveQjJUldk9f4A6u0VYeh-I2tyeZJ6FPm1FSeTPjnV-NbspaKct-BSb1TX1xAJKO1UIuy2MpG1TicQ4YPUraK0L6Z5457rOXjKAVt1W0c0npAyJsJoQCPSjnEFzBqXySb6xDFQDOvUle3hctjyIUuSRu6BqfVQoHOYN15yBb6LqCoSyaQBoFWOY57a7P5VJ0K22-1RwLtdF-l_lv4TluaR0ee93oz9O-ubzKkYfnNeFtZnjivlfgxNxNLF4PzAwwdecbR5AxIqNrapOoKuVOZFiLJxqOqRN2jzOQYHm8rmyFPWS29xIELeFtOLNxffDs7P3xR3qETW8GJkafY9K53IplKGhUU8TPeoeXMK2-vMlIDH6qXgkDe11cpRmJP0S3XvWqZVzko_wBEoLQDSAa62QwB5ZD-3sRKUM4Am_Npz2pfKtCIlBfw7DZbgaGV5DYdwAr3NrQOioE3JyKaAM7iN14XxouDE-W85kI5sIB6rHLicn8hduJONDIDmVrpci9jt9rAqHR8AvlN6id76bDw2N5adgeW26B6M5-cdwx2YT6OEPIphjg3v7nZ_AY0ssclOCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V22obMRD9lUFPNmydpIFSDCmEuKGGJoTa9CUOQVnNelW00laadbJ13W_vSOu1k6aXfEAfFnSZm845M7sWVlYoxsKSCg1pA84DBrTUkAHVVLW2S7icT2YjpUlk4muDvp3jA7HPBFc6xyvvcgzh_YqdwsJ-h_sSPQL7YSDt7C3pCgdDeAdy6QZH5XBvc5pHg3lbI5ycwEJsQ515lIRqIfaWg3Nt8JJLhZMfbNhXO8IHXAiQVkHv66qKtx-1RShl2Nr-1eZW2hYGC6GLaiGyhchTeigaY9I-WFmH0lHaSC55Fa-1DSRtzumHwwjaLxX2GP6zwj57LDNinLJ0NQ9f4AYHbfI4WIWQFnCgYkkRutq7L5gTzJkALraqM_iEtfM0VRl05O1XsfSMGcldY-nJZuIqqW0G_QN55YxCfyWpzH5TXgZTq0lLYglsb_euz64eObK8fGNwgiH3uo7SSCIjfkNIWlkhTLTnrfMtME2KMdaSdSpJ3smAvWDHsJNzIjNqWFqYnl_AAfR0Qu7qFlwBVGJS-C5M9qQJolkM0BMEA21z06h49nk2g8opHI5gxkVVr16_PX4LTUC1r6DgYF34bTdFUnfRtQUJAWvpo6jcXUDP8uKnj-AUcoNctsfQGAId4Bt6B97dhxFDJQ16mmsysX3X6x7izabLT657YN-74Cys13uuN5s-xn-8X4R34ZGHn83bqb3QtiEMYvzmMBPaUoxhPrjG89HR6HCL6wxX6DW1DGqpl2UP9xknXjKgfHy2g5RbjXuBTSpNHueYl1ZzNo53LeZHh4fHI_7EDTcI5twwaBWqbnqGPw3ve55-vuHnLmWcVc9hH8E8kgVs94hbNitoDDrtiza5yW4QJCQDPzNn5pOQMkbJmYhkNFNpUDCBlrwz_FbQxdaftcRIREwblgMPphXy5PEcBO8TY8y6ZhYLVnHo8jTMTQScIr9RN334Xa0hS5Z3uHxyHAlEgtpIa5n_yF28oHaChY7jJ4F2vd6ext8PY3gh87KbQd3xVJ1rNIot16Kflbt_Hi83zHw4DZxJjMk3uLnZ_AS6pviDTQcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTU_cMBD9K6OcFimslpYvIYG0XYq6AioEUS8sQsaZbNw6dmpPFsJ2_3vH3o-sBAcOPfYUxzPzZua9sT1PjKgwOUmuhJsiFNah8UqCqgT_SoeCMIenFi6ySxiHTZekye8GXZvhC3HgOc6UxAul8esMDfmJ-QPPJToEZaboSVnzSKrC3g6cgZja3l650_kMZXDI2hrh9BQmScAZLbNOks4tbN-pV4SzU9gb7B8fHB0OBp15bBQpQZzwxlmJ3v9A5xl3bArLO3kj6Tu3CaXwj0Jr6HGi7HKSpJxx2dQkiUXVzv5ESZBxwZ5EVadwi7V1NM5TWHbarQJkGktbrazO0d0IKtNNwenb2rqAt6YthA_29I7jyFaVMPmVMu9ZQ_1vQwLlQQj1LuJQStuYmI_Vd43Gc_TSqTrExBkgZs2DtFpjVBSYvSkDwLOicmt4TkBAwQSALVjIAVx_Aeug4rHbHjYRhAiJWV_rMfyFfiHMKicxJJTxsBIRuNctHaG3GeJc-V8RHjlBuz3TXOFOH-7Iumr30_HnY2g8Z-7KBLKxA4RckIAnDJgwfB3ZugV84Q7IRZQ-DEFqFAYc-kYTKA-v6Cw4--zXw9vBstVYitn6zKTQ6ChTpMMJ3HJbUyFAx2O5rHzJm4H5vJu_xWIN81-Rf6FI4ZAvNyPbsblWpiH0ycnhIE2UIXQzob_ZxvHWXn-wov0OZ-gUtcx5hblqqrUeI6Zuyk2yYbQRgY2VIocZytIozsRY90nGvB-wib9H-8kDnzCUfIbR5JgvL0j_0fnow8iaQrkqdEpl4K3E0F3stBaOgs5MjqhZwhljrLXxQZfxLRCKKgWV812uijaG24bqhjiaBydIK0zLiZmQNf8cKbVt8t2m1lawAxc9Y1KgcLaKED7MSR7HNo0YytsAEY3LfVAFNGZdVxAjlEDtORYqXEiRhfv5ajc8GUzKtZAl33Mb53F-oVDn7DlP1vf15pHi5YKl9EPvkZ8ucg0uHhZ_AS8h8ugDBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwOdbEBxLckf8hYpYGwarIFmkca-RUFBkaOIXZlUSSpe13V_e4eW7MTrXWAPe-xJ8sxoZt57w6F3gWJrDN4F901eSVuiAKmE5MxpA3aDWEPWxMNoBEuyrK_iNEmhZBRogSkB-NmhslIrO6i3QRj81aDZrshKKSt0sNB8WbJ4PIFrEFuqJXnvMQt4NC5GIzFheZ6wmKVpXBSCz_LZsJjm-VhELE4SPmQsShPMp5MxY2le5GycJjFP-SQLQsiCqIhGPMn5mOM0KUbFeEbP4QSTXIymMcNROotSxsf0Fot8JuI8L3gymuUjkUyLIc-Cp_7PmWoU9Z-p3g2-SI63ssJfX1A5myn4BzYlGiROntE6CvvDyTX2-vALsGfdi8r-m6Dlh7kHKtW_0DvhbgNqo_9E7mBFX1vH1nUID1hr4xYihLbu69tHUiSEpW4MxxXLK7zOgoveiIDFUajrtnII3t9-fasrgeaeuTKEe6M5Wvter9ck2W9S4fVCSSeZI1iXzn544qJz_kg6gObqovq3Q3tHSK0zC-qtK7Ua4GdsZ6D9vWkN_cNMXkLyE0uxZ8NK0T9SmnOqztThmlVoOfZkUfS-DjWEo4RZQI2F4EO_k6bwW3yekl0i__5R6dOhNk2FN4TAyNqLTkf7AZ3Rtibe5At2e6IguVyJ4DYa6tM2ebM2qKsr33-3PnoFtRB6_n3Jg3I1M0Tf1dGEBzJbUX32V-3hJ3gjPG0h5I3Hf76PwkM_d1pgpR_mK2BCSA-AVVRpW2kmBjAHXiFTYNA2lQNp4W80Goze2OPm80kEWmkIjm4c12scECskqnEr6arz9fkG8Osm3e1O47Dfg84tmhefTZHndbL2-2Pa_9n-ku3CIN0tim8X6k6qxqEN3k2GYSCVIy5Z9YHOJJmiwbCjcEl4jHRb4q-Uz-WR2ffM4bM23nzHqg1RQJ61dAZXyEslqQileQxWUTQck2tFj9lgOJwET3QQkNpZoxIo5txjo9BgDp5av6yOTK6Z414N9nVlvCKhj78_kNrxiV9cpgNYWF1Rtx0jfkhCIs4ZScgOxkNdL1c7LN77InFz8D00Cj7htnNTB3SGBThmP9Es_E63tKShSA7uMa2DNkzXhIO-Nl09exoz61ewb9xrQXNCxN5gIZXsWHjcddbVtsYDt7yk7XEKXohbiZWgyF1wXKoUdnrdk5J2bi3SHwdnGtw_7f8DxWMjR5sIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
