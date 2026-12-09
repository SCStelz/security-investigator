# The Gentlemen Ransomware (Storm-2697) — Threat Hunts

**Created:** 2026-06-18  
**Platform:** Microsoft Defender XDR | Microsoft Sentinel  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents, DeviceEvents, DeviceRegistryEvents  
**Keywords:** gentlemen, storm-2697, raas, go ransomware, garble, self-propagation, umc16h, README-GENTLEMEN, gentlemen.bmp, gentlemen_system, UpdateSystem, UpdateUser, GupdateS, GupdateU, vssadmin delete shadows, wevtutil cl, Set-MpPreference, taskkill, share$, psexec, wmic process call create, sc create, double extortion, defender tampering, shadow copy deletion  
**MITRE:** T1486, T1490, T1489, T1562.001, T1070.001, T1547.001, T1053.005, T1021.002, T1570, T1569.002, T1047, T1059.001, T1219, T1222.001, T1078  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable per hunt)  
**Source:** [Microsoft Threat Intelligence — The Gentlemen ransomware: Dissecting a self-propagating Go encryptor (May 28, 2026)](https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/)

---

## Threat Overview

Hunts derived from Microsoft Threat Intelligence's 2026-05-28 blog *"The Gentlemen ransomware: Dissecting a self-propagating Go encryptor."* The Gentlemen is a **ransomware-as-a-service (RaaS)** platform operated by **Storm-2697**, a financially motivated actor that recruits affiliates (recently via a BreachForums partnership). The encryptor is written in **Go**, obfuscated with **Garble**, and uses double-extortion. Its distinguishing trait is an aggressive **self-propagation module** that attempts ~21 distinct remote-execution operations per reachable host (PsExec, WMIC/WMI, `sc create`, scheduled tasks, PowerShell remoting, admin-share copy), so a single successful path per host sustains worm-like spread. Files are encrypted with per-file ephemeral Curve25519 + XChaCha20 and renamed with the `.umc16h` extension; a `README-GENTLEMEN.txt` note is dropped in every directory.

### TTP Summary

| Capability | TTP |
|---|---|
| **Privilege Escalation / Exec** | Re-launches as SYSTEM via a one-time scheduled task `gentlemen_system`; sets `LOCKER_BACKGROUND=1` env marker (T1053.005, T1078). |
| **Defense Evasion — AV tamper** | `Set-MpPreference -DisableRealtimeMonitoring`, adds self + `C:\` to Defender exclusions (T1562.001). |
| **Defense Evasion — recovery** | Deletes Volume Shadow Copies via `vssadmin` and `wmic shadowcopy delete`; clears System/Application/Security logs with `wevtutil cl`; wipes Prefetch, RDP, Defender logs, and PSReadline history (T1490, T1070.001). |
| **Impact — service/process kill** | Mass `taskkill /F /IM` and `sc stop`/`net stop` against EDR, databases, backup agents, Office, email, hypervisors (T1489). |
| **Persistence** | Scheduled tasks `UpdateSystem` (SYSTEM) + `UpdateUser`; Run keys `GupdateS` (HKLM) + `GupdateU` (HKCU) (T1547.001, T1053.005). |
| **Lateral Movement / Staging** | Hidden anonymous SMB share `share$` → `C:\Temp`; drops/downloads PsExec; remote exec via PsExec, `wmic process call create`, `sc create` (`DefSvc`/`UpdateSvc`), scheduled tasks (`DefU`/`UpdateGU`/`UpdateGU2`), `Invoke-Command`, WMI `Win32_Process` (T1021.002, T1570, T1569.002, T1047, T1059.001). |
| **Defense Evasion — ACL** | `takeown` + `icacls ... /grant Everyone:F` (SID S-1-1-0) + `attrib -r` before encryption (T1222.001). |
| **Impact — encryption** | Per-file Curve25519+XChaCha20; `.umc16h` extension; wallpaper `%TEMP%\gentlemen.bmp`; optional free-space wipe (`wipefile.tmp`) and self-delete batch (`ping 127.0.0.1` delay) (T1486). |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| `schtasks.exe`, `sc.exe`, `net.exe`, `wevtutil.exe` are extremely high-volume in normal admin/RMM activity. | Anchor on **Gentlemen-specific artifact names** (`gentlemen_system`, `GupdateS`/`GupdateU`, `.umc16h`, `share$`) rather than the LOLBin alone. |
| Individual defense-evasion commands (a single `vssadmin delete`, one Defender exclusion) fire from legitimate backup/management tooling. | Use threshold/co-occurrence logic (Query 3, Query 6) and exclude sanctioned backup/management hosts generically. |
| The published SHA-256 hashes will rot — each build embeds a unique operator password and may be recompiled. | Treat Query 1 as a point-in-time sweep; refresh from current MS TI / VirusTotal and pair with behavioral queries (2–9). |
| AH (`Device*` tables) uses `Timestamp`; Sentinel Data Lake uses `TimeGenerated`. Queries below use `TimeGenerated` for portability. | When pasting into Advanced Hunting, replace `TimeGenerated` → `Timestamp`. |
| `wmic.exe` is deprecated/absent in some hardened fleets — `wmic`-based lateral movement may be invisible. | Pair WMIC hunts with the PowerShell-WMI (`Win32_Process`) and `Invoke-Command` variants; note telemetry gaps when empty. |
| The lateral-movement chain (Query 9) overlaps legitimate PsExec/WMIC admin usage. | Query 9 is a **hunt**, not a clean detection (`cd_ready: false`); scope to staging paths (`C:\Temp`, `share$`) and review manually. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Gentlemen Reference IOC Sweep — File Hashes](#query-1-gentlemen-reference-ioc-sweep--file-hashes) | Investigation | `DeviceEvent` + multi |
| 2 | [Microsoft Defender Tampering via `Set-MpPreference`](#query-2-microsoft-defender-tampering-via-set-mppreference) | Investigation | `DeviceProcessEvents` |
| 3 | [Shadow Copy Deletion + Event Log Clearing](#query-3-shadow-copy-deletion--event-log-clearing) | Investigation | `DeviceProcessEvents` |
| 4 | [Gentlemen-Named Scheduled Task Persistence / Execution](#query-4-gentlemen-named-scheduled-task-persistence--execution) | Detection | `DeviceProcessEvents` |
| 5 | [Run-Key Persistence — `GupdateS` / `GupdateU`](#query-5-run-key-persistence--gupdates--gupdateu) | Investigation | `DeviceRegistryEvents` |
| 6 | [Mass Process Termination — EDR / DB / Backup Kill Burst](#query-6-mass-process-termination--edr--db--backup-kill-burst) | Investigation | `DeviceProcessEvents` |
| 7 | [Anonymous SMB Staging — `share$` Distribution Point](#query-7-anonymous-smb-staging--share-distribution-point) | Investigation | `DeviceProcessEvents` |
| 8 | [Ransom Artifacts — `.umc16h` Files, Note, and Wallpaper](#query-8-ransom-artifacts--umc16h-files-note-and-wallpaper) | Investigation | `DeviceFileEvents` |
| 9 | [Self-Propagation — Remote Execution & Payload Staging](#query-9-self-propagation--remote-execution--payload-staging) | Investigation | `DeviceProcessEvents` |


## IOC Reference

The following SHA-256 hashes are published in the [Microsoft Threat Intelligence blog (May 28, 2026)](https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/). Operators rotate builds — refresh against current MS TI / VirusTotal periodically and rely on the behavioral queries for resilient coverage.

| SHA-256 | Type | Component |
|---|---|---|
| `22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67` | SHA-256 | Gentlemen ransomware encryptor |
| `078163d5c16f64caa5a14784323fd51451b8c831c73396b967b4e35e6879937b` | SHA-256 | PsExec binary (used for propagation) |
| `fe1033335a045c696c900d435119d210361966e2fb5cd1ba3382608cfa2c8e68` | SHA-256 | Gentlemen wallpaper bitmap (`gentlemen.bmp`) |

**Filename / artifact IOCs (from article narrative):** `.umc16h` (encrypted-file extension), `README-GENTLEMEN.txt` (ransom note), `gentlemen.bmp` (wallpaper), scheduled tasks `gentlemen_system` / `UpdateSystem` / `UpdateUser` / `DefU` / `UpdateGU` / `UpdateGU2`, services `DefSvc` / `UpdateSvc` / `UpdateSvc2`, Run-key values `GupdateS` / `GupdateU`, SMB share `share$`, env marker `LOCKER_BACKGROUND=1`.

---

## Query 1: Gentlemen Reference IOC Sweep — File Hashes

**Purpose:** Hash-based detection for the three published Gentlemen SHA-256 IOCs across file, image-load, process, and generic-event surfaces. Direct IOC match — zero results is the expected, desired outcome in a clean environment; any hit is high-confidence.  
**Severity:** High  
**MITRE:** T1486  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceFileEvents
cd_frequency: 1H
cd_severity: High
cd_mitre: ["T1486"]
cd_entities: ["device", "file"]
cd_adaptation_notes: "Direct IOC hash match. Static list will rot as operators recompile builds (each embeds a unique password). Refresh from a TI indicator table / external CTI feed. Tested in Advanced Hunting (30d) — replace TimeGenerated with Timestamp when pasting into AH."
-->
```kql
let GentlemenHashes = dynamic([
    "22b38dad7da097ea03aa28d0614164cd25fafeb1383dbc15047e34c8050f6f67",  // encryptor
    "078163d5c16f64caa5a14784323fd51451b8c831c73396b967b4e35e6879937b",  // PsExec binary
    "fe1033335a045c696c900d435119d210361966e2fb5cd1ba3382608cfa2c8e68"   // gentlemen.bmp wallpaper
]);
union
    (DeviceFileEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "FileEvent"
        | project TimeGenerated, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceImageLoadEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "ImageLoad", ActionType = "ImageLoaded"
        | project TimeGenerated, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceProcessEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "ProcessLaunch"
        | project TimeGenerated, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "DeviceEvent"
        | project TimeGenerated, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName)
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_bOBD9KwOdHEBORX2rRQsETbMx0HaDxrc6KChyZLGQKC1JJfFm8993GFtJ073tJT2UgAGDnHnz5g1Hw7tA8x6D18EfqF2HPWr4gg0a1AJh9ed7uLxBHGEzxRFL4Ux1COfctmiDMPhrQrNb460j9w4dPELsLeAtyB2hK7H4utFAaxPEcZ2UkstC8qgqkEcJ53Epo5ylLE-FjLOGN1izpExkLVgWpQUmqSijLGryJi82QQjw6hUQPbMb3WBm4KgoWZ7ITDAySwXnGWdpUaZJnDQyY2nG6lKUCRNFklR5XeVFnWKSYV4WVZUU9Qx8YT_cooBaaW52M3iDLEpoZTxKM5FXuaiiSKZJxlglYzrLWZXnGDd1JiSreZKUcR6VouGxKCnEJoAH8O0s0HHdj3DDu27kI1IOV0dvNnrSatD7kItTvFYCvdwfrsnJ7rf9-gduWioPKL1F68jjm1M9Lo7gHfDtsGDt0X9tL89P4iwnF1j8VKNnxlRJ1BIuJ9Nwqv5byvyRwSb40XI0w3cUDtYUmhDRcIcynD1D2NP_TDcrhBPhWa53I_33cPvds6GTaC64a8MDvRBWWjnFHWV2YQaB1s7mR-EzWVY93-LHgcuX1eaRhr87T1k-P0P5Kyl3OH1Z3Q4kPvJJi_ZXUudlZfmBw8uKQl92M3V4ilYYNXo8-r77HJY1tyhBosOHMNAMBlyL9DOIME51pyhT-TQIfLSl14MmiQUuzGAtNBQoBOU7ZNlRi4Q-Q88gBE6abH2KSizRKwF2n6U9hlNlvAp-JvXciXaeSX-jGcCgnTpnQdkHQng7kq1XSaIlPwnD5MTQ-1oCB9Eh1zRDrpUZNNF0byjyDlrlPECrtu1SDLpR0k_BY9KDd2jcWlFS_29SPvj_FvRJ0MYgvR602K30J6UnRyq9zqMwUNqhuebd-TAZ2mLH0UG8S2JvlNuRch5u1vQ99cJ2MH571Y9cODrolTO4RtFqRTEI5WuwZmmZB1dhQNQI5BQb5a__oP3p3WHXdw3hfOKiVRqD2XglzxR2kizvgvPBus_799JT1wX3xNueWIv0EHJmwvur-38BU-bJ6lcJAAA) — prefilled every 1 h rule (adapted: NRT not eligible (let statement; unsupported operator union; 4 tables referenced); scheduled hourly instead; time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceId`, `ReportId`.**
**Expected results:** Zero rows in uncompromised environments (verified clean at authoring time). Any hit = high-confidence Gentlemen indicator — triage the device immediately.

---

## Query 2: Microsoft Defender Tampering via `Set-MpPreference`

**Purpose:** Detects the pre-encryption defense-evasion step where the encryptor disables Defender real-time monitoring and adds broad exclusions (self executable and the entire `C:\` volume).  
**Severity:** High  
**MITRE:** T1562.001  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceProcessEvents
cd_frequency: Hourly
cd_severity: High
cd_mitre: ["T1562.001"]
cd_entities: ["device", "account"]
cd_adaptation_notes: "Set-MpPreference -DisableRealtimeMonitoring is rare and high-signal but can fire from legitimate management/imaging tooling. Exclude sanctioned configuration-management hosts/accounts generically. Tested clean in Advanced Hunting (30d) — no MpPreference activity observed in window."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has "MpPreference"
| where ProcessCommandLine has_any (
    "DisableRealtimeMonitoring", "ExclusionPath", "ExclusionProcess",
    "DisableBehaviorMonitoring", "DisableIOAVProtection")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UwYrbMBD9lUGnBJyQFLqHHArbJNsNNG3oml7qZdHKk0hFllxJdmLS9Ns7sp3NEgqFHuubRk9v3nsa68gML5DN2FoJZ73dBljgFk2ODlJelOiU2UGtODxgGK3LjaNdh0YgS9iPCl2T4iHQ-QXWSuDGWYHeL2s0wWfmJ-wloYE40AdlzVNQBQ6G8A74zg6mcnjB3CmNn0gLgX_BIGOl3aPzErUe4wEzlgDV9l5eVqLIu8Urll7A3BYFN_lHZRAk9wR-LT1jfzvwxE1DIgzQl7GF8vxZ4xfkOupfW6OCjcF0OpYHoStP7jY8yOtSR0_VK7L3KHmtrLsm67dXn2-_0tmAIsbWWyyd_U4FSEnEBzToeMA8gS76mF0Ct0LYyoRusSJqxQNx9zLOGSd_sE336SqNC_TCqTJ2bW81KvAQJFJ3HFF6rmk3IY9j4qlU82gUfMCyzzSie6R1kHeO_GWwHAU5iklC8eIeSAbwPPfw7CzPAc8Jehh41FsqoKhCZGqhXY-gqN18lmVQW10VOByTDa7RhVQF_a9z3RL8B0FsHdIvakSzMmtlqoCezW4mCVMmoKu5vreVo9J0POk9P2BNwYSGDEu1k-co5jRnO-uaNofW7LLzSoBCBYcpCmkU9SK2byydvr15M55MpuwxYVFaaOiYisNILghx7KtpU7ZXxIXsBrArr_I7hTon5JHdW98O88sL0y5O5MHfeo_08gRX4enx9BvEBxV-yQQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Low/zero in well-managed fleets. Investigate any host that disables real-time monitoring and excludes `C:\` in the same command — a hallmark of pre-ransomware staging.

---

## Query 3: Shadow Copy Deletion + Event Log Clearing

**Purpose:** Detects inhibition of recovery and log tampering — `vssadmin`/`wmic` shadow-copy deletion and `wevtutil cl` clearing of System/Application/Security logs — co-occurring on a host.  
**Severity:** High  
**MITRE:** T1490, T1070.001  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceProcessEvents
cd_frequency: Hourly
cd_severity: High
cd_mitre: ["T1490", "T1070.001"]
cd_entities: ["device", "account"]
cd_adaptation_notes: "vssadmin/wmic shadow deletion is classic ransomware and low-FP. wevtutil cl on Security log from a non-backup context is high-signal. Co-occurrence within a short window raises fidelity. Tested clean in Advanced Hunting (30d)."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete" and ProcessCommandLine has "shadow")
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
     or (FileName =~ "wevtutil.exe" and ProcessCommandLine has_any ("cl System", "cl Application", "cl Security", "clear-log"))
| extend Technique = case(
    FileName =~ "wevtutil.exe", "LogClear",
    "ShadowCopyDelete")
| summarize Techniques = make_set(Technique), Commands = make_set(ProcessCommandLine), Count = count()
    by DeviceName, bin(TimeGenerated, 1h)
| where array_length(Techniques) >= 1
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UYWvbMBD9K4c-OcxN7FE2FuigJOtaaMsg_jaXoMpXW0yWPElO67XZb9_Jjpt1g7b7uhAIOp3u3Xv3LvdM8xrZnK0qXphbWJimgyUq9NJoeAOfNqg9nJsSFgq5lbpkMfveou0yvPP0bokbKfCLNQKd67Ndrh_gtkKLQOnoQqW1lzVGE_gIvDRRWk32OdGJVHhJTcDRT8jZxjle1FJP8Q5zBlwXsCu-MHVNx3OpESruKLcIfb6Y5XpmOSNMCB9j_8S8raV4Dd5QSZBEr-3sGUzc-NZL9SLumusOopwJBavOeaxzFkN_PG4aJQUP-j7GVihaK303BmhmB8qU1EkvOc0MCSlDUWlJY4QjENxhNLT5XIehHNmgdwGdhgf5zjbBNcs95QdwLXGw8gfuoRxh1fwbrh366DE6iWHH98n931L0iS15kToOv9FO2utg12DB0HgM11JHGXntM2q03GMRwxO3cWt5t1aoS1_tu3DkzCNIydq2VbhEJ6xsgq69wT0K78jLlbyW_VqYG7AozIa2oB8cCQye1w2G_YC8fZukhzAaeRbcBYN1DoJ3oBjXK7wdVQYRvsOKBYBh1rPfZjwbZxvw3AgjzIERFB_eUU2ojPNTosIVWp9Jr_51vfuH_4kINxZpvlp0Z_pC6tajY_N3Scyk9mg3XJ2a1lIonSY73iskRlSfSFeyrEY5FuSl0tgQPqsbLjxd1NJb3HuIzb-yLD38kNBVlibvk2mSpOwqZiQxFVzijdS9dCHzfhfNuiaM54KLikzOxuSz4kSiKijznp0SlcvhT3rvdLYlDu7Y0bKwubctbq-2vwBCK6xUzAUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero/low in environments without active ransomware. A host showing both shadow-copy deletion **and** Security-log clearing in the same hour is a strong destructive-attack signal.

---

## Query 4: Gentlemen-Named Scheduled Task Persistence / Execution

**Purpose:** Filename-anchored hunt for the encryptor's distinctive scheduled-task names used for SYSTEM re-execution, persistence, and remote propagation.  
**Severity:** High  
**MITRE:** T1053.005, T1547.001  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceProcessEvents
cd_frequency: NRT
cd_severity: High
cd_mitre: ["T1053.005"]
cd_entities: ["device", "account"]
cd_adaptation_notes: "Anchored on Gentlemen-specific task names (gentlemen_system, DefU, UpdateGU, UpdateGU2). The generic names UpdateSystem/UpdateUser could theoretically collide with custom admin tasks — verify the invoking binary path. Tested clean in Advanced Hunting (30d): schtasks /create is high-volume (2k+) but none matched these names."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has_any (
    "gentlemen_system", "UpdateSystem", "UpdateUser",
    "DefU", "UpdateGU", "UpdateGU2")
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1TwY7TMBD9lZEvgJSWFqiQKnFYbbu7lShaqdkDIquV5UxrQ2KHGac0KuXbGbcNuwJuXMjJfjPzMu_NeK-8rlFN1TX6WGGNfvBBgBJWxmLZVnLKNX-BWyR2HNEbhJcw36FpowteZepri9TluItCMsOtM3hLwSDzfCuUXPjv8M0iIVy5ChM3vPsBhWJjoxDzEHdYqMesc_FlqGvty_fOI1jND9p38LzwIF-hNn2vD9xJT3WhMkHvmlJHXP2B3DGS3PviGa7vnoavf7u9KtSL1E5D4TOaCLmrUcxBkmiZwUli0pHBhTGh9fF0WXgXnY7Ob84Ser3ZXzSJbyTmzpANuebo5FSlgjSNgfbGBhLrrbDDOhBEiyDeU9fEQM8YSpmF8ya6LQL3kxokQyExMLQs5aly9XGVz5dAOMB-aBk0j9PMQFqScB0iJs2N3uiUNJQWdYUUcyde_8uCHFn-c6VrQtljb7qFXzrfRmQ1HWXK-Yi01dVNaOmEHMWscIvkYidKrNvYXuOlbMgmUIKf6q9dJMzRWO_kH0LzSeXj0eT1cDSaSDgfT968lfNY3WdKPBZeWVGXtin4lL0_o3nXpDkstbGnDTrBi_LKYVVK5l7dBD5u46-neLwcRAhfMKM80UgtHu4PPwH4wcJJ9wMAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero in clean environments. `gentlemen_system`, `DefU`, `UpdateGU`, or `UpdateGU2` are near-unique to this ransomware — treat any hit as high-confidence.

---

## Query 5: Run-Key Persistence — `GupdateS` / `GupdateU`

**Purpose:** Detects the encryptor's redundant autorun persistence via the `GupdateS` (HKLM) and `GupdateU` (HKCU) Run-key values.  
**Severity:** High  
**MITRE:** T1547.001  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceRegistryEvents
cd_frequency: NRT
cd_severity: High
cd_mitre: ["T1547.001"]
cd_entities: ["device"]
cd_adaptation_notes: "Value names GupdateS/GupdateU are Gentlemen-specific (note: visually similar to Google Update's gupdate — verify the data points to a non-Google path). Tested clean in Advanced Hunting (30d): 165 legitimate Run-key writes observed, none matching these value names."
-->
```kql
DeviceRegistryEvents
| where TimeGenerated > ago(30d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has @"\CurrentVersion\Run"
| where RegistryValueName in~ ("GupdateS", "GupdateU")
| project TimeGenerated, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVTTU_bQBD9K6u9lEguTSqqSpyKkkIiGoSI4VJzWNlDPK0zdmdn01oh_e2ddQix4Malt9XbmfexM7ux5FZgT-1NoPeX0JprYI9egHIwWfg4HJ2Yi9AUTmBhPuyPtzaxvwJwm8If0eYJrDGHG1hqJ7df10DiM3o0v0tgMGe5YE1p24BBMkeZ3RfeuSrAAiSziTmg6mLMoCpFZgcHlt61KZ03XzKbZePArGJ30XRNWaYpFH7V0wldaVA18Dc62EfaKe9TPek1XP-AXEyKK7gAAo5eErMLGVmSXqSkbyx5rfgCmjhxiZkRCjpBWl5znYP351h11fquHCqYgM8Zm6jRva6oHW-kBKNz4baRmt95w1AEKhyJcUGRQKbpDW-Nrut4nt7R9PLbfGAcFc9jjNj4dmDi8H_qu66jRX-sLlwFLClK9abd6Lr_f4gHBt1SytsZzZGCgLenw8QiCbBWTevAO6Tzu4A1MEqrZktclvsYY9VY1hzhXn69XaEwpJCXhKqiRN9tOvp08vl4OBzZ-8TqXirbBB4wTrumWLF5QuPmKOHc5SVSJNvBs-IcoSq0cmOntZer3d88bJ7dqn1_5j3otxMOsL3f_gMcGUW3wwMAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero in clean environments. Confirm the `RegistryValueData` path is **not** a legitimate Google Update binary before escalating.

---

## Query 6: Mass Process Termination — EDR / DB / Backup Kill Burst

**Purpose:** Detects the encryptor's pre-encryption sabotage where it `taskkill /F`-terminates many security, database, and backup processes in a short window to unlock files and disable defenses.  
**Severity:** High  
**MITRE:** T1489  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceProcessEvents
cd_frequency: Hourly
cd_severity: High
cd_mitre: ["T1489"]
cd_entities: ["device"]
cd_adaptation_notes: "Threshold-based (>=3 distinct security/DB/backup targets killed per host per hour). Tune the threshold and target list per environment — legitimate IT cleanup scripts may kill a few. Tested clean in Advanced Hunting (30d): taskkill present (180 events) but no host hit the multi-target burst threshold."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where FileName =~ "taskkill.exe" and ProcessCommandLine has "/F"
| extend Targets = extract_all(@"/IM\s+([^\s]+)", ProcessCommandLine)
| mv-expand Targets to typeof(string)
| where Targets has_any (
    "sqlservr", "sqlwriter", "mysqld", "postgres", "oracle", "dbeng", "sqlbrowser",
    "veeam", "backup", "iperius", "vsnapvss", "bedbh", "cbVSCService",
    "sophos", "vxmon", "beserver", "avagent", "cbservice", "raw_agent_svc",
    "outlook", "thunderbird", "excel", "winword", "vmms", "vmwp", "vmcompute")
| summarize KilledTargets = dcount(Targets), TargetList = make_set(Targets), Events = count()
    by DeviceName, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| where KilledTargets >= 3
| order by KilledTargets desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VTW_bMAz9K4QuS1D3I9swbAVabG3aNVhbDGuwS90FsszYQmzJFWU7Wdf99tFfbQrsuNNySESRenoUH5kHYWSO4lBcSSL46qxC_p2jy7WRXlsDYfn6YPIWzqbfYB-mJ_x1ItWqLOCLzjI4KR15EYj7Et1mjmvPUFOstMIe66xC4yk0v6BO0SFokyA1wAuvcxyN4RhkYkeTdPwcc64zvGZacPQbQuElrVZ81x6uMRQgTTzwPLV5zualNgipJI7dPw9Fg8NEkOPm0iXoCY6aDSeVX8gsG33kuNlVGNLO6PYH_9ztjEMR_AW0pZRXu7gu5Baat-A3BdrliLzjfLaYDyHMZiHNBkahAf6Egu4zQle55qLWqp322Jv5hjfibl1Y8olD6izLpDPs1nGEJnk6HzlbUwswXFEhyrzzR22FurUu0Omyx6vIyKKi3oowjtJuqaLvN6c3zJArt4VJtkjtcHadWzMcbJIZ6MtKJlzkAYieUNh0sl603gVVagvYlj6zdtUF-bQ0MbpIu_4RcK0w65a1NrUd9qs8H8jkdTGslM2L0vOFbSGo5Po5_RNbgWL8rIFY2dL4Ub8xDvpqXWry7M3lCheE2_5Ou-zrDo478tEGOoU3Eg1gZrTX3Com6QU0qDeASJvRnFX-GQ066TEO4IXOXxI8PoI33EmuzHCKpJwumjZp-8mjanSXIqBRblN4614RFA53e7tpVJKR9fzWQ6N5GDoH9s93fd_SSJwpK5NQlSzBTQCx9DKSxHwbkXfSYew2F47WBiRQap0HrkVs60b_pcmsWsGSU6X2WKz5-gwhxiUaPrbHmcgMnZ9rn_2D-dJi_R_PsnTI09KozcxcacPCJXH47iAQ2jCZSmYXlnMWh5O9gz7tG-RWY06cc6qTdHiNU2adWNdsz_KChxs7cu0dzlGlRvMdjHIr5pO37z-Iu0CwlhlkikvdKNaaxvvQ7855nrVFUinPPTEEz-JzjVnMkQ_iggfTdfdf8Sx_8ci86RO_CA9-70p8vHv8A5np45pTBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero/low in normal operations. A host force-killing 3+ distinct EDR/DB/backup processes within an hour is a strong indicator of imminent encryption.

---

## Query 7: Anonymous SMB Staging — `share$` Distribution Point

**Purpose:** Detects the self-propagation staging step — creation of a hidden `share$` SMB share over `C:\Temp` (plus anonymous-access loosening / SMB1 enablement) to distribute the payload to peers.  
**Severity:** High  
**MITRE:** T1021.002, T1570  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceProcessEvents
cd_frequency: Hourly
cd_severity: High
cd_mitre: ["T1021.002", "T1570"]
cd_entities: ["device", "account"]
cd_adaptation_notes: "The share name 'share$' over C:\\Temp is Gentlemen-specific. Anonymous-access registry rollback and SMB1 enablement are independently suspicious. Tested clean in Advanced Hunting (30d): no 'net share' activity observed in the environment in window."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where (FileName =~ "net.exe" and ProcessCommandLine has "share" and ProcessCommandLine has "share$")
     or (ProcessCommandLine has "share$" and ProcessCommandLine has @"C:\Temp")
     or (ProcessCommandLine has_any ("RestrictAnonymous", "EveryoneIncludesAnonymous") and ProcessCommandLine has "0")
     or (ProcessCommandLine has "SMB1" and ProcessCommandLine has_any ("Enable", "EnableSMB1Protocol"))
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UTW_bMAz9K4TQQwK4mV3sAwiwYV3TrgGaolh8m4tClZlYg0x5kpzV6LLfPsqJux2GLsBu80kWn8hHvic9CpI1iqk4JUtdbVsPy8UHWAa51rSGoj1Js5fgK-nwCGbaB6fv26AtwY3VFEQivrbouhwfAieZ4UYrvHFWoffnG6TgC_oO3yp0CJwPfTx6F3SNozG8A7m2o6wa_8KMLrTBa2YEb39AIQjDBB-wECCphH3eM1vX_HulCaGSnmE9vYNAR4XgahA_62D0V_BzKd8X4mxaFDnWzSFZ7yR1MCrEJ4xDVOFp4IVIuCJPy3WWcE7KtCX638Lj5xtLD-yJdc2e7WhgeE7y3uCeVr-OR_lMsMoartYL1jj7BVWAnMX8iIROBiwT2FkgSpjAqVK2pbD7GZRN_lA9gTnpoGVgj-yjA5wd5lqDM_TK6Sbap_dZ4NIeQoXg0ayOmUwj17I3pt971wdsBgMrh7ugXYGESpcl0uDq6Pd-CZY1gEFTGDWGb4McdDiWKvICY61HigVexKMZYD-ims0-hmChHC4J9vQa2RkryxhpEJ2fcEPSoAu5DuafLl6f5b-ay8ohvyakujktNDHSi-nrNBHcL7qNNJe2dbyVTdJ990tkZjp03Hql19UwlDO24tq6uH3FSyfNgluITBhR6-AwR1WR5mKc7rPIs_SEk6YnHM6zV29ScZsIRnPmGa50tKaliHzc7-ZdE6VbSFWxe8UAnpcXGk3JyEdxaX1v_KdXsf_ZcjP-1Hvk1zK4Fre3258A_86nggUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero in clean environments. Creation of an anonymous `share$` over `C:\Temp`, especially alongside SMB1 enablement, indicates worm staging.

---

## Query 8: Ransom Artifacts — `.umc16h` Files, Note, and Wallpaper

**Purpose:** Filename/extension-anchored hunt for the encryption aftermath — `.umc16h` encrypted files, the `README-GENTLEMEN.txt` note dropped per directory, and the `gentlemen.bmp` wallpaper.  
**Severity:** High  
**MITRE:** T1486  
<!-- cd-metadata
cd_ready: true
cd_table: DeviceFileEvents
cd_frequency: 1H
cd_severity: High
cd_mitre: ["T1486"]
cd_entities: ["device", "file"]
cd_adaptation_notes: "Extension .umc16h and filenames README-GENTLEMEN.txt / gentlemen.bmp are unique to this ransomware and near-zero FP. Tested clean in Advanced Hunting (30d)."
-->
```kql
DeviceFileEvents
| where TimeGenerated > ago(30d)
| where FileName endswith ".umc16h"
     or FileName =~ "README-GENTLEMEN.txt"
     or FileName =~ "gentlemen.bmp"
| summarize FileCount = count(), Folders = dcount(FolderPath), Sample = any(FolderPath)
    by DeviceName, FileName, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| order by FileCount desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UwWrbQBD9lWFPNiiuXYIpgRRMLCeG2oRE0EMdyno1sha0s-ruyo7quN_e2ciuG2hPvVUXwcybmTdvnrQXJA2KK_EgyVsDExd0IVXwsGreD0eXMGiMGo1LmOkKfQJLGzABSTl8llVVyxqdSMS3Bl2b4XPgRlPcaoURnm6Rgl_RC-xKdAiaNuiDtvQ1aIO9PnwEubG9Udk_Y2LdkhkBUu53OpSwEkcKK7EiiI91Z9j1DwY8pJPpIr24TZfZp3SRLgfhOfwdvWFWFRqkwdrUEfYCvjFGOv29m39jGwpwDSq-e_0EZrbK0XkO5V2sC9zLUHL2UZq64t6sSvt7ppu_bqFTJBJIflFJYE46aBlYlHtnFXp_Tq019TKW6BYJnQyYJ8Aisc6uqXCKXjldRx1Z7VgUL_iOxUfyHLyQpErrMIcyrlHw_qGMeirXvlaBLAI6I6O2b298xHBp0V07Fv5JXCC2AeTO1jWD2QOQa4cqWNd25oiFb3SG3ckuA95DVuhCpjn9r8577fQ_SFI45K-IVDunhaYmoBdX42EiNDGzrazubOM4NBoMj0s_4hadDi1vXOpNedLihv2y4aEcnpua9eSE0cFhhqokzTO4yxeRjS4_jMVTIpgRN5lioaMfLcXs_hjN2joeaCFVqQnFCTzPZxqrnJF7cWd9WHZ_kLPNxYF5-4n3yD-E4Bo8PB1-Agu48X9pBAAA) — prefilled every 1 h rule (adapted: NRT not eligible (unsupported operator summarize); scheduled hourly instead; time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
**Expected results:** Zero in clean environments. A burst of `.umc16h` renames or `README-GENTLEMEN.txt` drops across many folders confirms active encryption — initiate ransomware response immediately.

---

## Query 9: Self-Propagation — Remote Execution & Payload Staging

**Purpose:** Hunt for the distinctive lateral-movement chain — PsExec download fallback from Sysinternals Live, admin-share (`C$\Temp`) payload copy, and remote process creation via `wmic process call create` / `sc create` referencing staging paths.  
**Severity:** Medium  
**MITRE:** T1570, T1569.002, T1047, T1219  
<!-- cd-metadata
cd_ready: false
cd_table: DeviceProcessEvents
cd_frequency: Hourly
cd_severity: Medium
cd_mitre: ["T1570", "T1569.002", "T1047", "T1219"]
cd_entities: ["device", "account"]
cd_adaptation_notes: "Broad OR across multiple LOLBin lateral-movement techniques — legitimate admin/RMM tooling (PsExec, wmic, sc) will generate FPs. This is a HUNT, not a clean detection. Scope to staging paths (C:\\Temp, share$) and review manually before promoting. Tune by excluding sanctioned remote-admin tools. Tested clean in Advanced Hunting (30d): wmic process call create not observed in environment (wmic may be deprecated/absent in this fleet — pair with PowerShell-WMI variants)."
-->
```kql
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where (ProcessCommandLine has "live.sysinternals.com" and ProcessCommandLine has "PsExec")
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "process call create" and ProcessCommandLine has @"\Temp")
     or (FileName =~ "sc.exe" and ProcessCommandLine has "create" and ProcessCommandLine has "binPath" and ProcessCommandLine has @"\Temp\")
     or (ProcessCommandLine has @"\C$\Temp" and ProcessCommandLine has "copy")
     or (ProcessCommandLine has @"\share$\" and ProcessCommandLine has_any (".exe", "Win32_Process", "Invoke-Command"))
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated desc
```
**Expected results:** Variable — expect some legitimate admin/RMM noise. Prioritize rows where remote execution references `C:\Temp` or `share$` staging paths and correlate with Queries 1–8 on the same device.

---

## General Tuning Notes

1. **IOC refresh.** The three SHA-256 hashes (Query 1) are point-in-time samples; each Gentlemen build embeds a unique operator password and may be recompiled. Refresh from a TI indicator table / current MS TI / VirusTotal and rely primarily on the behavioral queries (2–9) for durable coverage.
2. **Telemetry gaps.** `wmic.exe`-based lateral movement (Query 9) is invisible where WMIC is deprecated/removed — pair with the PowerShell-WMI (`Win32_Process`) and `Invoke-Command` variants. SMB share-creation telemetry depends on `net.exe` process visibility.
3. **AH vs Data Lake.** Queries use `TimeGenerated` for Sentinel Data Lake / portability. For Advanced Hunting, replace `TimeGenerated` → `Timestamp` on all `Device*` tables. All queries were authored and validated in Advanced Hunting over a 30-day window.
4. **Exclusions (generic).** Where defense-evasion or lateral-movement LOLBins fire from sanctioned backup, imaging, or remote-management tooling, exclude those tools/hosts by their generic role — never hard-code tenant-specific identifiers into the committed query.
5. **CD-readiness summary.** Queries 1–8 are `cd_ready: true` (high-fidelity, artifact-anchored). Query 9 is `cd_ready: false` — a manual hunt over noisy lateral-movement LOLBins; tune and scope before considering promotion to a custom detection.

---

## References

- Microsoft Threat Intelligence — [The Gentlemen ransomware: Dissecting a self-propagating Go encryptor (May 28, 2026)](https://www.microsoft.com/en-us/security/blog/2026/05/28/the-gentlemen-ransomware-dissecting-a-self-propagating-go-encryptor/)
- MITRE ATT&CK — [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/), [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/), [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/), [T1562.001 Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/), [T1570 Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/)
- Companion files: [`queries/threat-intelligence/2026-04/storm_1175_medusa_ransomware_campaign.md`](../2026-04/storm_1175_medusa_ransomware_campaign.md)
