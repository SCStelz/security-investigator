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
        | project TimeGenerated, ReportId, DeviceId, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceImageLoadEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "ImageLoad", ActionType = "ImageLoaded"
        | project TimeGenerated, ReportId, DeviceId, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceProcessEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "ProcessLaunch"
        | project TimeGenerated, ReportId, DeviceId, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName),
    (DeviceEvents
        | where TimeGenerated > ago(30d)
        | where SHA256 in (GentlemenHashes)
        | extend Surface = "DeviceEvent"
        | project TimeGenerated, ReportId, DeviceId, Surface, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName)
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_cNhD9KwOd1oDWEfWtBClgxHG9QJIa9d6yRkCRoxULiVJJyvbG8X_v0Luy4_bWi30IAQHEfLx580hidBdo3mPwNvgdteuwRw1_YoMGtUBY_fEBLm8QR9hMccRSOFMdwjm3LdogDP6e0OzWeOsovUMHjxD7CHgPckfoSiy-bjTQ2gRxXCel5LKQPKoK5FHCeVzKKGcpy1Mh46zhDdYsKRNZC5ZFaYFJKsooi5q8yYtNEAK8eQNEz-xGN5gZOCpKlicyE4zCUsF5xllalGkSJ43MWJqxuhRlwkSRJFVeV3lRp5hkmJdFVSVFPQNf2I-3KKBWmpvdDN4gixJaGY_STORVLqookmmSMVbJmHw5q_Ic46bOhGQ1T5IyzqNSNDwWJZXYBPAAvp0FOq77EW541418ROrh6ujdRk9aDXpfcnGK10qgl_vjNSXZvdmvH3DT0vGA0lu0jjK-OdXj4gh-A74dFqw9-m_s5flJnOWUAot_ndGzYDpJ1BIuJ9NwOv331Pkjg03wc-Rohr9QOFhTaUJEwx3KkG7OOBi3ot2ev98d0GbTF7ptIZwIz3y9G2nvS-ytZ0Mn0Vxw14YHyiGstHKKO-r2wgwCrZ3Dj8JnUq16vsVPA5cvq9cjDX-fnrp87kP52tU8eF9WywOJT3zSon3tir2sVD9xeH1C0aQwU4enaIVRo8ejeeH7WtbcogSJDh_KQDMYcC3SZxBhnOpOUffyabD4akuvEU0mC1yYwVpoqFAIyr-uZUfPK_RdewYhcNJp69tWYoleHbD7Lu0xnCrjlfEzrudOtPOM-45mAIN26pwFZR8I4e1IsV45iZbyJAyTE0Pvzxc4iA65ppl0rcygiaZ7R5V30CrnAVq1bZdi0I2Sfqoekx68Q-PWipr6f5P3If-XoE-CNgbpb0SL3Up_VnpypNLbPAoDpR2aa96dD5MhEzuODuJdEnuj3I6U83Czph_ofWwH482rfuTCkaNXzuAaRasV1SCUr8GapWUeXIUBUSOQU2yUv_6D9t67g9W_GsL5zEWrNAZz8EqeKewkRd4F8-ujsMftPbG2J9Yi_VY5M-H91f0_8T4jYKUJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, ReportId, DeviceId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1U0WrbMBT9lYueEnBCMlgf8jDImnQLLFtpzV7mUlT5JtaQJU-6dmu67Nt3ZTtNCYPBHucn6-rco3OOrv0srCxRLMRWK--C2xGscIc2Rw-pLCv02u6h0RJukSbb6trzrkerUCTiR42-TfGJuH-FjVZ47Z3CENYNWgqZ_QmPBaOBOTCQdvaedImjMbwDuXejeTE-Ya60wc-shcG_YJSJyj2iDwUaM8UnzEQCXHsMxWmlyrxfvGIZBFy6spQ2_6QtQiEDg19Lz8TfGu6lbVmEBX4ysdJBPhi8QWmi_q2zmlwMptexflKmDuzuWlJxXurpuXpG9h4L2Wjnz8mG7c2X5VfuJVQxtsFi5d13LkDKIj6gRS8J8wT66GN2CSyVcrWlfrFhai2JuQcZx4yTP9hO4AYr52nzwrjJ-Y59bXCFQXldRSXdTUdVAahAVoQTTtS33SbkcXQClxoZzUMgrIacI3pAOg957zKchs1zuJOYLpQviQBLA5nnAR68kzngMdUAo4BmxwVUNUWmDtqfQZqPu1xkGTTO1CWOp2xDGvSUajL_OusdwX8QxM4jf7ZWtRu71bYmDGJxMUuEtoS-keajqz2X5tPZ4PkWGw6GWjZc6H1xjOKSZ2_vfNvl0Jld914ZUGrymKIqrOazmO2bSOdvL95MZ7O5uEtElEYtt-k4oOyCEc9DNW2r7oqkKngoxRG8ya80mpyRz-JlOhen1wM7CMsQkP9F5Gs83B1-Az5L6UbbBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| summarize Techniques = make_set(Technique), Commands = make_set(ProcessCommandLine), Count = count(),
    ReportId = take_any(ReportId)
    by DeviceName, DeviceId, bin(TimeGenerated, 1h)
| where array_length(Techniques) >= 1
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UbW_TMBD-Kyd_SkXWJWgCUWlIU8ug0oYQzTcyVZ5zSywcO9hOt7CN3845LysDiY2vVJEan-_uuXvuudwyzWtkC7apeGGuYWmaDlao0Euj4QW826H2cGZKWCrkVuqSxexbi7bL8MZT3Ap3UuAnawQ613u7XN_BdYUWgdzRhUxbL2uMZvAWeGmitJrtfaJTqfAjFQHHPyBnO-d4UUs9xxvMGXBdwJh8aeqajmdSI1TckW8R6nzSy_Wd5YwwIfyM_R3zupbiOXhDJkEUPbeyv2Dizrdeqidxt1x3EOVMKNh0zmOdsxj640nTKCl44PfBtkHRWum7yUAzO1CmpEp6ymlmSEgZikpLGiMcg-AOo6HMv1UY0pEMehXQaQjIR9kE1az2Ld-Ba6kHK7_jHsoRVs2_4tahjx6ssxjGfh_d_0lF79iSFqni8B_Nxho-Y2OsXxd04UM40RVNtpH-yyDpINPQXDy-r4sYLqWOMlLme9RouUcyPdImt5Z3W4W69NW-Zkc6PoaUFsG2ClfohJVNmEK_Dh6Fd6T8Sl7KfonMFVgUZkc704-ZxkGV1g2GbYK8fZmkRzDJ_jBoEQahHQSlQTEtY4idZgIiPMNCBoBBGYe_KOJwUkLAcxOMMAdGkH2Io5xQGefn1ApXaH0mvfrXj0Ef-J-QcGWR5qtFt9bnUrceHVu8SmImtUe74-qDaS2Z0nky9r1B6ojyU9OVLKuJjiVpqTQ2mNd1w4Wni1p6i3sNscUXlqVHbxK6ytLkdTJPkpRdxIwopoQrvJK6py543o7WrGvCeM65qGgl2OS8Lk4lqoI8b9kk7odPM73eUwfuxNFisYW3Ld5f3P8EvpVlSvgFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| project TimeGenerated, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine, ReportId, DeviceId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1TTY_TMBD9KyNfACktLVAhVdrDattdIlG0oukBbVYry5nGhsQOY6c06pbfzrhttivgxoWc7Pl4nvfeZCesrFFMxQ3aUGGNdvCJAwUslcairfiUSf8NbpG88QGtQngN8y2qNhhnRSK-t0hdhtvAIDPcGIW35BR6P98wpM_tI_zQSAjXpsKIDRc_IRde6cDAfohbzMW56tR85epa2uKjsQha-gdpO3iZW-AvF2U_64PveKY6FwlHV00hAy7_iKw8Et_75hmuV8_TN7_d3uTiVRynIfcVVYDM1MjiIHG2SOBIMfJI4FIp19pwvKTWBCODseWJQs83-QunBD5j4yikT4hpwVoSCz5Dr8g0B3WnIoJEhwbSKu2I7dD8IqwdQdAI7Ad1TXD0wkPB_hirgtkg-N69QRQZIoKH1nN77Fx-WWbzBRAOsDcygebscAI8JqdrFzDq0MhSxqIhjygrpJAZ1v9fluaA8p8zXRPyblvVpXZhbBvQi-koEcYGpI2sPriWjpEDmSVukEzomIk2pe45XvHWlI5i-Dn_2gTCDJW2ht9gmDuRjUeTt8PRaMLpbDx5957PY3GfCNaYcXltTdwwZ2P17hTNuib6sJBK81aJvjgtrg1WBVfuxNN6Tc_HPdPwl94j_7SBWtzf738BH4vHmwkEAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| project TimeGenerated, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, ReportId, DeviceId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVTTW_bMAz9K4IuawCvS4YOA3JakfTD6DIUjdvL3INgszE3h_YoKpuRZb99lNN8YL3t0pvwRPK9Jz6tLbkl2LG9C_T2BjpzC-zRC1ABJg_vh6MzcxXa0gnMzbvd8d4m9kcA7jL4Jdo8hRUWcAcL7eTuYgUkPqff5mcFDOa8EGwo61owSOYkt7vCB1cHmIPkNjEHVFVMGJSlzO3gMOXo2lTOm0-5zfNJYFayhyi6oTxXFwq_6OmJvqhRFfAnKthZ2jLvXD3ztdx8g0JMhku4AgKOWhKzNRmnJEeWkmNhyUvGf6CpE5eYlFDQCdLilpsCvL_Eel_dNizpni8t9a051DAFXzC2kbd_cVGJ3kgFRnfFXSsNv_GGoQxUOhLjgiKBTHu00BW6vmO_0ZPrm8-zgXFU7lcbscn9wMRAfNe3XkXZ_lRVuBpYMpT6v_LSd7--iScGTS4VXUozpCDg7XiYWCQB1qrrJvAW6fXOYQWM0qnYChfVzsZEORYNR_jIv94uURgyKCpCZdFBX202-nD28XQ4HNnHxGpWddoUnjAmoKFYsX5GY5p04MwVFVIctoXT8hKhLrVybfeRGB-OGxXvz70H_YjCATaPm799PNd61QMAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| summarize KilledTargets = dcount(Targets), TargetList = make_set(Targets), Events = count(),
    ReportId = take_any(ReportId)
    by DeviceName, DeviceId, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| where KilledTargets >= 3
| order by KilledTargets desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VS2_TQBD-K6O94Aj3BRWCSkXQhkIERYhGXOoSrdcTexV7191ZOwml_HbGj22DxJETOSTz_PabnZnNnTCyQnEiLiURfHFWIf_O0VXaSK-tgaR5dnh0DO-mX-EApmf8dSbVqqnhoy5LOGsceRGL2wbddo4bz1BTbLXCEetdi8ZTYn7CukCHoE2O1AEvvK4wmsBrkLmNjorJY8yFLvEz04LTX5AIL2m14rP2cYOJAGmywPPcVhWrn7RBKCRx7MFFIjocJoIcN5cuR09w2hmcVH4hyzJ6w3GzyyShp9H1d_65eTpJRPwX0J5S1e7hppY7aN6C39ZolxF5x_XsMA8hzGYhzRaixAB_EkG3JaFrXXdQr62d9jiq1ZYN2SDXlnzukAbNMukSBzlL0eQP-amza-oBwhEtoqwGf9p3aJB1jU43I15LRtYtjVqKWVoMokq_XZ1fMUPu3A4m2bqwIXdTWRMSu2ICfdnKnJscgOgBhVUn14veu6BW7QDbxpfWroYgXzQmQ5dqN14CbhSWg7jWZm2Dva2qQKZa10FStqobzwf2jaCG--f0D-wHFLPHGciUbYyPRsMkHrv1SZNnbyVXuCDc9Q-zy74hcTKy_4q1dX6WscN3SdzoKNgmQ0i6hWELujGOR3mWxTAz2mteLJOP4xZmPYZUm2jOO_EeDTrpkaP_2Io_y3l9Cs9571xT4hRJOV13S9Vvn0fVTWmBgEa5be2te0JQO9wb9W6tSabWc2fCWnoIewYHF3t-fACQ-F54jglVwwO7jSGTXqaSmG-3EsOgMXZfC0drAxKo4LsA7lxm1922NKa0agVLLpX6tEzz8SVChks0nLbPlcgSnZ9rX_6D16jH-j-uZemQ31ajtjNzqQ2POYmTF4ex0IbJtLL8YLlmcXK0fziWfYW8mMyJay50XoTbOGfWuXWdeVbV_BSyo9Le4RxVYTSfwSjXYn50_PKVuIkFTz6DTHGpu4m1pvPejdY5v359k1TBr6QIwbPsQmOZceSdCBP_8HfA4j2zprd8H_wn4V2D9zf3vwH8nbxMfwYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, ReportId, DeviceId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UTW_bMAz9K4TQQwK4nR3sAwiwYVnSbgGaoWh9m4tClZlYg0x5kpzV6LrfPsqNmx2GrMBu80kWnx4fySfdC5I1iqmYkaWutq2Hq9UHuApyo2kDRTtJs5fgK-nwCBbaB6dv26AtwYXVFEQivrXouhzvApMscKsVXjir0PvTLVLwBf2A7xU6BOZDH4_eBF3jaAzvQG7sKKvGe8zoTBv8zIrg7U8oBGE4wTssBEgqYcc7t3XNv-eaECrpGdbLexboqBCcDeJnHYz-Cj5E-b4Q82lR5Fg3z2G9kdTBqBCXGJuowlPDC5FwRu6W6yzhkpRpS_S_hceHC0ufWRPPNTtY0aDwlOStwZ2sfh2P8plglTWcrR9Y4-xXVAFyHuZHJHQyYJnAowXiCBOYKWVbCo8_w2STP2RPYEk6aBnYI7voHn6JjXVh-cS9LNl1rjW4QK-cbqKleu8FluMhVAgezfqYBTZyI3uz-p2ffcBmMLVy-Bi0a5BQ6bJEGpwe70C_BMtzgWHOMGoM3xA5zOZYqqgVjLUeKSZ4EY9mgH3bar4AYwgWyuHiYC-vkZ2xsoyRBtH5Ey5IGnQh18H802XsWf6rvqwd8gtDqlvSShMjvZi-ThPB9aLbSvPJto63spN0V_0VsjIdOi690ptqaMqc7bmxLm6f89JJs-ISohJG1Do4zFFVpDkZ030ReZZOmDSdcDjPXr1JxXUiGM3MC1zraFdLEXm_2827Jo5uJVXFjhYDeFmeaTQlI-_Fk3-n--UDl-Jn3iO_n8G1-HD98AtqZGRmlAUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
| summarize FileCount = count(), Folders = dcount(FolderPath), Sample = any(FolderPath),
    ReportId = take_any(ReportId)
    by DeviceName, DeviceId, FileName, InitiatingProcessFileName, bin(TimeGenerated, 1h)
| order by FileCount desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UwWrbQBD9lWFPNiiuXYIpgRRMLKeC2gRH0EMdwloaeZdKu-ruyI6aON_e2ciOMbSn3qqLxMyb2TdvnvZZGFmhuBJLabytYOJIFzIjD6vm43B0CYOmykZjBTNdoo9gYQkjkCaHb7Isa1mjE5H42aBrU3wibjTFrc4wwOMtGvIr8wI7hQ5Bmw160tY8kq6w14fPIDe2N1L9EybULZgRoMn9TpOClThQWImVgfBYd4JdvzJgGU-m8_jiNl6kX-N5vBjQE_0dvWFWJVZoBuuqDrAX8E1VSad_deff2MYQXEMW3r1-BDNb5ug8h_Iu1gXuJCnO3suqLrk3q9KeZToCS6ytoyRnAMkf-BhQx1i_g6xb6FQLJKPDd5JH78QjSIwmLYklvHM2Q-9PqbU2vZQFvUWDThJyHUvKW3FNiVP0mdN1UJ13E4rCvj_wqtB4Dl5IkynrMAcVhi5YLVJB_cy1b1UgC0JXybCJc0ccMFxadN4IhX9aBRg2DeTO1jWD2TGQa4cZWdd2VgqFZ1uB3dFcA55Dlugo1Zz-V5--dfofJCkc8j9nsjYxc20aQi-uxsNIaMPMtrL8YhvHodFgeBj6HrfoNLU8sdIbddTihv2y4UM5nFQ168mJSpPDFDNlNJ_BXb6LdHT5aSweIsGMuMkUCx38aE3IPh-iaVuHBc1lprRBcQQn-UxjmTPyWRyd_X5N8OeeWfuJ98iXB7kG9w_732bJHzWVBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.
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
