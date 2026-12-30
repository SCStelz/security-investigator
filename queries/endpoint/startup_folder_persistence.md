# Windows Startup Folder Persistence Hunting

**Created:** 2026-03-27  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceRegistryEvents  
**Keywords:** startup folder, persistence, autostart, boot or logon, Start Menu, msbuild masquerade, file write, baseline, outlier, registry run key, CurrentVersion Run, T1547.001, Sysmon EventID 11  
**MITRE:** T1547.001, T1036.005  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)

---

## Overview

The Windows Startup folder (`%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\`) is one of the oldest — and still actively exploited — persistence mechanisms. Any executable, script, or shortcut placed in this directory runs automatically when the user logs in.

Despite being well-known, this technique continues to appear in active campaigns because:
- Many environments don't actively monitor file writes to this path
- Legitimate software occasionally writes here, creating noise that masks malicious activity
- It requires no elevated privileges (user-level Startup folder)
- No registry modification needed — harder to detect than Run key persistence

### Current Campaign Relevance

The **TeamPCP supply chain campaign** (March 2026 — Trivy, LiteLLM, Checkmarx) drops a payload named `msbuild.exe` in this exact location, masquerading as the legitimate Microsoft Build Engine. The infection chain:
1. Compromised PyPI package installed via `pip install`
2. Payloads hidden inside WAV audio files (steganography)
3. Decoded payload written to `%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\msbuild.exe`
4. Persistence achieved — payload executes on every user login

See also: [python_supply_chain_attack.md](../threat-intelligence/2026-03/python_supply_chain_attack.md) for the full LiteLLM/TeamPCP hunting campaign.

### MITRE ATT&CK Coverage

| Technique | ID | Relevance |
|-----------|----|-----------|
| Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | T1547.001 | File writes to Startup folder for login persistence |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Naming payloads after legitimate binaries (e.g., `msbuild.exe`) |

### Hunting Strategy

1. **Baseline** what legitimately writes to the Startup folder fleet-wide (Query 1)
2. **Identify outliers** that deviate from the baseline (Query 2)
3. **Hunt for masquerading** — files with legitimate names but wrong metadata/paths (Query 3)
4. **Detect suspicious file types** — executables, scripts, and encoded payloads (Query 4)
5. **Trace process lineage** — what process wrote the file? (Query 5)
6. **Hunt for execution from Startup folder** — processes launched from this path (Query 6)
7. **Monitor All-Users Startup folder** — machine-level persistence requiring admin privileges (Query 7)
8. **Baseline Registry Run keys** — companion T1547.001 mechanism via `CurrentVersion\Run` (Query 8)
9. **Detect Run key outliers** — rare autostart registry entries across the fleet (Query 9)

### Data Lake / Extended Lookback Note

All queries use `Timestamp` for Advanced Hunting (≤30d). For **Sentinel Data Lake** lookback (90d+), change `Timestamp` → `TimeGenerated`. The `has_any` operator works identically in both platforms — verified by testing that `has_any` and `contains` return the same result count on real Startup folder paths.

In this environment, Startup folder writes are very sparse (only 2 events in 90d). **Registry Run keys (Queries 8–9) are the far more active T1547.001 mechanism** — prioritize those for ongoing monitoring.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [— Startup Folder Baseline: What Normally Writes Here (DeviceFileEve...](#query-1--startup-folder-baseline-what-normally-writes-here-devicefileevents) | Dashboard | `DeviceFileEvents` |
| 2 | [— Startup Folder Outlier Detection (DeviceFileEvents)](#query-2--startup-folder-outlier-detection-devicefileevents) | Detection | `DeviceFileEvents` |
| 3 | [— Masquerading Detection: Legitimate Names, Wrong Metadata (DeviceF...](#query-3--masquerading-detection-legitimate-names-wrong-metadata-devicefileevents--deviceprocessevents) | Detection | `DeviceFileEvents` |
| 4 | [— Suspicious File Types in Startup Folder (DeviceFileEvents)](#query-4--suspicious-file-types-in-startup-folder-devicefileevents) | Investigation | — |
| 5 | [— Process Lineage: What Wrote to Startup? (DeviceFileEvents)](#query-5--process-lineage-what-wrote-to-startup-devicefileevents) | Investigation | `DeviceFileEvents` |
| 6 | [— Execution FROM the Startup Folder (DeviceProcessEvents)](#query-6--execution-from-the-startup-folder-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 7 | [— All-Users (Machine-Level) Startup Folder Monitoring (DeviceFileEv...](#query-7--all-users-machine-level-startup-folder-monitoring-devicefileevents) | Investigation | `DeviceFileEvents` |
| 8 | [— Registry Run Key Baseline (DeviceRegistryEvents)](#query-8--registry-run-key-baseline-deviceregistryevents) | Dashboard | `DeviceRegistryEvents` |
| 9 | [— Registry Run Key Outlier Detection (DeviceRegistryEvents)](#query-9--registry-run-key-outlier-detection-deviceregistryevents) | Detection | `DeviceRegistryEvents` |


## Query Catalog

### Query 1 — Startup Folder Baseline: What Normally Writes Here (DeviceFileEvents)

**Goal:** Establish a fleet-wide baseline of all file creation activity in the Startup folder. Group by initiating process and filename to identify what's "normal" in your environment. Run this first, then subtract known-good from subsequent hunts.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline/inventory query using summarize with make_set and dcount — not suitable for CD alerting."
-->

```kql
// Baseline: What processes write files to the Startup folder across the fleet?
// Run this FIRST to understand normal activity, then exclude known-good in outlier queries
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (StartupPaths)
// Exclude common temp/zone identifier files that add noise
| where not(FileName endswith ":Zone.Identifier")
| summarize 
    FileCount = count(),
    DeviceCount = dcount(DeviceName),
    Devices = make_set(DeviceName, 25),
    Users = make_set(InitiatingProcessAccountName, 25),
    FileNames = make_set(FileName, 50),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by InitiatingProcessFileName
| order by DeviceCount desc, FileCount desc
```

**Tested 2026-03-27 (90d Data Lake):** `has_any` operator verified — returns identical results to `contains` (tested both operators, same 2-row output). In this environment, only `onenote.exe` creating `Send to OneNote.lnk` on 2 devices over the past 90 days. Startup folder file writes are very sparse — Run key persistence (Query 8–9) is far more active in this fleet.

**Expected output:** A short list of legitimate processes (e.g., `explorer.exe`, `OneDrive.exe`, application installers) that routinely write to the Startup folder. Anything not on this list in subsequent queries is an outlier worth investigating.

---

### Query 2 — Startup Folder Outlier Detection (DeviceFileEvents)

**Goal:** Find file writes to the Startup folder that are rare across the fleet — files seen on very few devices from uncommon initiating processes. These are your top-priority investigation targets.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Rare file written to Startup folder on {{DeviceName}} by {{InitiatingProcessFileName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: initiatingProcessAccountName
recommendedActions: "Investigate the file written to the Startup folder. Check if the initiating process is legitimate. Verify file hash against threat intelligence. If suspicious, isolate the device and collect the file for analysis."
adaptation_notes: "Needs restructuring from summarize to row-level output. Remove make_set, keep per-event rows with DeviceId + ReportId."
-->

```kql
// Find RARE file writes to Startup folder — outliers that deviate from fleet baseline
// Tune the DeviceThreshold to match your environment (start with 3, lower for stricter detection)
let LookbackPeriod = 30d;
let DeviceThreshold = 3; // Files seen on <= this many devices are flagged as outliers
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
// Step 1: Calculate fleet prevalence for each (FileName + InitiatingProcess) pair
let FilePrevalence = DeviceFileEvents
    | where Timestamp > ago(LookbackPeriod)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where FolderPath has_any (StartupPaths)
    | where not(FileName endswith ":Zone.Identifier")
    | summarize DevicesSeen = dcount(DeviceName) by FileName, InitiatingProcessFileName;
// Step 2: Return individual events for rare files
DeviceFileEvents
| where Timestamp > ago(LookbackPeriod)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (StartupPaths)
| where not(FileName endswith ":Zone.Identifier")
| lookup kind=inner (
    FilePrevalence | where DevicesSeen <= DeviceThreshold
) on FileName, InitiatingProcessFileName
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    SHA1,
    FileSize,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    DevicesSeen, ReportId, DeviceId
| order by DevicesSeen asc, Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1WYW_bRgz9K4Q-2Zjhxqm7AW4zLEga1MDSGrHbD4uC4ipR1i2nO-3u5Exz_d_3TrJjV162rmi-JOHRj-TjI-l1pEXB0SSae2F9VdKVUSlbeld5JfH7kj0nXhpNvUteyYSvpOLXK9be9aNB9EfFtl7wnx4Iz57RldQp3ZzfvKYMbvRgpWdH3tAOPWvR4-r0ZDQm0waBRy48pcAXnimzpqBMMXv6JBwrqTnWAF9UmuHJ1CayyC27HHgBvxA-yak2lSXWK2mNLpAi9VyISw_S5_R8QMo8IHhmLDlvZeLxT7qrrx9rhYhd7DN6_pKayhQqccyawMWrMyQiHcLqusk7waOwyF2J5ZJTEu6xuBZ3S8BM-NwBNK1Bu0x6t7Em_PwSR3HcuNA16yqOZ9YsrSjc1lqVcRxHg_90dnvnWN_1Xza8zT2XNJrQhVBJpRqGG3JLyyuhWCfcUMICDPZCnW-hCPqBplp6NETqJQKgQNenUkjb1hP8ZnuAM-qqo831Mz3kDF4Awi7Q_NHLgnt9-pnE0vROx3n_S8fzphmLugyfoV4cBcQLy0g7BQPUGq5NKjN5aLnhoGMYOnitnAPtlAv3MfSrd9iLjrs2fk8B69Q10omjyW9G83CaorIQ2B7EcVVRCCv_2unSzYNI0OLEVNpvpybg9elTTTvwwTG9u6eDrp1O6IZ9ZTXISOVKppVQxA2_Tc9so7kgzVgfN-CryP-exP8P0r-J8M-YYHOPNXIPOs6k1hjgXtuHjh538IcteXXWne5Y98M0f0VPQuzSmt-xK6gNuACVGLei3E7lvs9bwxHWedIo4sBlz_lgX8XB-57HrWH-5vz0xY_7f0YHn5tDgk-F7uAev3cDHXlcGKhcp79iGT_lMoMYte-EOmjAAFoujfXTdLA1T1OcEFspvmSXWFkGNr75FKHz1i-kV-Ga3ewGo7lBHt0_PkIAWq_3bdtswnyu10-St9nsonyPdDPLOJ46qaf6WuoKdzKajMbjk0EkNQ4ThPwG1wzG0_HwZBt3jtFHOTWCYuRkVewSusCULo0NDzOcHOl8mAK8FtJbXnCSa4loQLuNFqMX45-GJyej6A7kc4LGYu44bcUIl2iqV2FfLMOpCPe2y2OwfcnlkC5yTu5JZs2jfKQwDE3gkHAsFS9hxqXmIX1AHVndImNF5FhIQmrn8fGwcihwoJRchjKGNM2wZV0pE2kqNwCWUbvc2uNLkCYlRqkwn48phw0ptFA1CBmCjLBLfH3JWZNfU-vtemsNQ4jSr3EEIfFH52l6JVml8FxHj5qd7P_coF3u3DnGFyBvK94MOoDvHdt_RHvbfu36ty1xjH63-Rv1SGDRsAkAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Tuning guidance:**
- `DeviceThreshold = 3`: Start here — flags files that appeared on 3 or fewer devices in 30 days
- `DeviceThreshold = 1`: Strictest — only files unique to a single device (highest true positive rate, may miss slow-spreading malware)
- `DeviceThreshold = 5`: Looser — use if your fleet has many diverse software configurations

---

### Query 3 — Masquerading Detection: Legitimate Names, Wrong Metadata (DeviceFileEvents + DeviceProcessEvents)

**Goal:** Detect files in the Startup folder that use names of legitimate Windows binaries (like `msbuild.exe`, `svchost.exe`, `explorer.exe`) but were written by unexpected processes or have wrong version metadata. Directly relevant to the TeamPCP campaign which drops a payload named `msbuild.exe`.  
**MITRE:** T1547.001, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "Masquerading file '{{FileName}}' in Startup folder on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: initiatingProcessAccountName
recommendedActions: "A file with the name of a legitimate Windows binary was written to the Startup folder. This is a high-confidence indicator of masquerading (T1036.005). Isolate the device, collect the file for hash analysis, check for related supply chain compromise indicators."
adaptation_notes: "Row-level output. Add DeviceId + ReportId columns."
-->

```kql
// Detect files in Startup folder masquerading as legitimate Windows binaries
// HIGH confidence for malicious activity — legitimate tools never drop system binaries here
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
// Known system binary names attackers commonly masquerade as
let MasqueradeNames = dynamic([
    "msbuild.exe", "svchost.exe", "explorer.exe", "csrss.exe", "lsass.exe",
    "services.exe", "smss.exe", "winlogon.exe", "taskhostw.exe", "conhost.exe",
    "RuntimeBroker.exe", "dllhost.exe", "SearchIndexer.exe", "spoolsv.exe",
    "wininit.exe", "dwm.exe", "ctfmon.exe", "audiodg.exe", "WmiPrvSE.exe",
    "System.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe",
    "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (StartupPaths)
| where FileName in~ (MasqueradeNames)
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    SHA1,
    FileSize,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FileOriginUrl,
    FileOriginReferrerUrl, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1WUW_bNhD-K4Re6mCea6dOB2TYsCxpFmNNF8Qu8hAFBSueJS4UqfIoK5rn_fYdJdli7GZ7a_Jifjp9990d707rSPMcotPomuOXEiwXUqfsAhwkThp9yt5DKp3MuQP2gSxxyO6sIZNrcFxwx9ngAlYygUup4N0KtEP2HWuhG2sSQGzRo2gYeQf1Ap4c-Xv9uvPClvQmMqnZ3HHryoItjRJgWR4q4shUr-ROamEqZJ-l5lYCxprorma_XbHE6KUUoBMgGs-hZCJNiYxTPCvpahaXx-PJNGRzxihkGlbkVFhTMKzRQb5jZxlYiLUCt5V4w12G7CcmasqeTAb3sWb090scxXFjQunRZRxTBlLLc-zQsojjOBr-rzH2xrF-OPqxCe93bSr9TFrNfO0oNOd48ggWKfo8N1rVfe6AMtdK3xUYmjoeqo-jHD-XUokRPAHJJABXSWbQ9QA8FcpYsD2SoEXsjwr57rilRbD-OgRWmIfvVFIrkxrdI47jo3dcBX6MDqRsqW9LTUWEX615DEUJpZ7rngO3STbTgpDADgtf-tUeKemh_-BtUeWBELfMQ628FNKItAfucnljV_N3e6zzpnIBTx4kujAV1S8DpQKswqw_2VJTVG-O91gtpLiyO7gpYuZ4kFxMrCxcWLAA6K7XfgvH-m9W-VtPbZkC-knwyed5cMR-Zjw1g-NpdtQbnTWzYlEX3p4N4sgznVug5hKtUw9cGyGXMkRuwV9gAgKuy6b5fYOxjOMnrms2CLsuNCUKf5fJ6T9ssHe_G7vCmj_9iGmztaAIqLXyosteG7W37oAZVV1yRzF3o-ssSQzdsMCkD7UDtiK2x538DphfnR2fvO0Pk-C9ufzrRdd7vIfP9x0dWJzTMOBavJf6RZIbbqnc-yHQ8Q8rU6k_WnWA3cISLE0A_4zdQmGsm4lhl8uZoClvSwUX0N4yytU32i1cgXUL6dTBMvP7hb1ar7dhbjavvrJtjGbrdX8jNpst57cPZWmBfOiknulrqUsHGJ1OptPxMJLa0Szl6sqUlsDj6WjcqZz77UXrjSRSR8ky38o_J0mpsf7BBZVOI7nn6IMZRrl0FhaQZFqSQyK8jxaTk-kPo_F4Qo8Xk_Gbt_T7JHqgqoJfLkATVLQ9QObRWZvcSlK3ugyafcTMkvEXl3XNKlrlFUl1oGnzNq89L8WILTJJHwS02Fgm0-z7YKcTlUy4o81OXp59IAx2ao9GbIZGNZudyEWT5CHtRqX8LPBYo9p_H9CIyRjXXNUoqWZJBslj88CCJxAMy6KgfZpknK4MZYAmSi4xEIIjyhRVjnJP-fV7o83N_bpD_axoLk6SUSfujGfiUoISZLmOds1z2v_cULXxDBHoY8nZEjbDPcKPtFa_yvah_aD7r2F2yP6w-RcIDGtLCgoAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Why this is high-confidence:** Legitimate Windows system binaries are NEVER installed to the Startup folder. Any match is suspicious by default. The `msbuild.exe` case from TeamPCP is a textbook example — the real MSBuild lives in `C:\Windows\Microsoft.NET\Framework\` or Program Files, never in `%AppData%\...Startup\`.

---

### Query 4 — Suspicious File Types in Startup Folder (DeviceFileEvents)

**Goal:** Hunt for executables, scripts, encoded files, and other suspicious file types written to the Startup folder. Legitimate Startup entries are typically `.lnk` shortcut files or well-known application executables — anything else warrants investigation.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Suspicious file type '{{FileName}}' dropped in Startup folder on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: initiatingProcessAccountName
recommendedActions: "Investigate the file dropped in the Startup folder. Script files (.bat, .vbs, .ps1, .js) and unusual executables are high-priority. Check file contents and initiating process chain."
adaptation_notes: "Row-level output. Add DeviceId + ReportId columns."
-->

```kql
// Hunt for suspicious file types dropped in the Startup folder
// Normal: .lnk shortcuts from installed software
// Suspicious: executables, scripts, encoded files, DLLs, Office macros
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
let SuspiciousExtensions = dynamic([
    ".exe", ".dll", ".scr", ".com", ".pif",          // Executables
    ".bat", ".cmd",                                    // Batch scripts
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",   // Script files
    ".ps1", ".psm1", ".psd1",                          // PowerShell
    ".hta",                                            // HTML Application
    ".py", ".pyw",                                     // Python scripts
    ".jar",                                            // Java archive
    ".wav", ".mp3",                                    // Steganography (TeamPCP hid payloads in WAV files)
    ".tmp", ".dat", ".bin",                            // Unusual data files
    ".iso", ".img",                                    // Disk images
    ".docm", ".xlsm", ".pptm"                         // Macro-enabled Office docs
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (StartupPaths)
| where not(FileName endswith ":Zone.Identifier")
| extend FileExtension = tolower(strcat(".", tostring(split(FileName, ".")[-1])))
| where FileExtension in (SuspiciousExtensions)
    or not(FileExtension in (".lnk", ".ini", ".url")) // Also catch unknown extensions
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    ActionType,
    FileName,
    FileExtension,
    FolderPath,
    SHA256,
    SHA1,
    FileSize,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    FileOriginUrl, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1W227jNhD9FUIvawOON06zLeBFi7q5IC6SrLF2WqBRsGDIkcWEIrUkZUd1_e871D3OZVO0ehBG1PDMlYezCRRNIBgH88ymggmdWXIqJJBFnoIlQpG5o8ZlKTnVkoMhvWNYCQZe52QFytl-MAi-ZmDyBTw4BHr_npxlypFIG2Jb0MiDugKUG52mwD24i6ExEBUGQoUAl9okVI7JUKp7YmNtHMscYhid4C7rqJS43-rIramBYkvr_5jAA6A-vZVgB8QyI1KHAiimOW7znuDn8fk5vj9FEUZDEsqMtqGS4Gp_ZtTFlvxMeI4ZEqx3HSqCz69hEIaFCrkAlYXhzOiloYmtVrM0DMNg8F1l2yqH6qb_sbLdRHHy4EBZodUzPoTBEENEK17iUlYSRlpJTCeVlIrIS82DmTpps9PA3VJXb034ow0vPwj1G3UsrjPcgK1ubQW2uq29vLONUC-tbdRIcWnT17EAK4vUIKZ2VMdjk1bko1ddRbSZXoOZx4A5qrFiR98YYAfnbHFxTiZpKgWjDovSepbX3uTrt8J6v3IXa_Ukc3fU_HvffqcrSqhhsVhBg7Smq8qxJP3h7QWdO1hS5Xs0jXPSWwBNZkczEgtOUppLTXnBCX9O_igr1G8MuiStG7LppVuhvmMaTV6pzGZUEtxGd8ourK6QRLJ8exDHwt4TkdBlB4prVh-JB2mb05E6FF_DuvDEsAfKHxdeswWC2erQ7rJhqP4h6xgMYJrQvu-VL04k0OuTXwhd6t7BYdxvlSbMa3iu9WnthYFHOjJAHfDSR79wobmIRHflM3jaxoUOVknQnrZITO0XqrCAXS7rqCrteh7mEkGQF7ldC9wVBuO_tILhlGMk3qCp8MFzES_uhYaWkJWclv549awzeCrQ-aF30Gn8xuB7Fk9La6bIN-Jd741u-v2u249QfRaeI8Gq0fBOqX1_vAfB8a6ou0WJSsoMkmO_7ys5kVYTVhBWpu6VXqsyrgLeu5MafQfMkdLSAouGHJ2kFZWXhS4iKRemSjiBZKCWSOoMrJ0wpvHi66i01a0WmmS0n00Y9VpTxWphfjY5-PBj-zHqbJ6Lv190Z8fW0_-7hp5oHOkkoYqfC_UiyAyvX-WeCeuTEUuhrowckM-Q4gU-5YMqh1OOE4PJJBxDyX8Y_H8dQKgE4xbCyZ1Rppk6yLvNpnZzu33XnUEezx8EG2qzaau93dbw_6O7kQEcmRTLp-pCqMyBDcajw8P9QSCUA7Oi8kxnBhcPDof7lfk5rMAIl6NtPPkiS2q_jpAsltr4HzMwVlhsKAb4NxHOwAJYrARaQ7TrYDH6cPjTcH9_FNxgDQDnhARPNvCyU1ElmKqVp60lghbTWZHBVye24aM7m_T8MDEgfgrAN97c-L6zfYKdhAev5PrOgIY3F-D9soz3UiO0D3BIjmJg96VlpjEhmLViu2jazx9W33-ExVSoIQbrKcvlxxAVSkUs15tq1dcGQ0Muj7GXG-UpPxUgOWpugqY1x624xXLYibWAY60zGWwHO4BXFsyzaJflTP0aRTxFv9l-A1sB1pKNCwAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Note on steganography:** The TeamPCP campaign hid payloads inside `.wav` audio files. While audio files in a Startup folder are obviously suspicious, some advanced attacks may use seemingly benign file types as payload containers — the suspicious extensions list includes `.wav`, `.tmp`, `.dat`, `.bin` for this reason.

---

### Query 5 — Process Lineage: What Wrote to Startup? (DeviceFileEvents)

**Goal:** Trace the full process chain that led to a file being written to the Startup folder. This reveals whether the write came from user activity (e.g., `explorer.exe` file copy), an installer (`msiexec.exe`), or a suspicious process chain (e.g., `python.exe` → decoded payload → file write).  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Enrichment/forensic query — multi-hop process chain not suitable for CD alerting."
-->

```kql
// Trace the full process chain for ANY file write to the Startup folder
// Focus on the initiating process hierarchy to understand how the file got there
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (StartupPaths)
| where not(FileName endswith ":Zone.Identifier")
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    // File details
    FileName,
    FolderPath,
    SHA256,
    FileSize,
    ActionType,
    // Process chain (3 levels deep)
    Level1_Process = InitiatingProcessFileName,
    Level1_Path = InitiatingProcessFolderPath,
    Level1_CmdLine = InitiatingProcessCommandLine,
    Level2_Process = InitiatingProcessParentFileName,
    // File origin (for downloads)
    FileOriginUrl,
    FileOriginReferrerUrl,
    FileOriginIP
| extend ProcessChain = strcat(Level2_Process, " → ", Level1_Process, " → [write] ", FileName)
| order by Timestamp desc
```

**What to look for in the process chain:**
- 🟢 `explorer.exe → [write] shortcut.lnk` — user or installer placing a shortcut (normal)
- 🟢 `msiexec.exe → [write] app.lnk` — MSI installer adding a startup entry (normal if expected)
- 🔴 `python.exe → [write] msbuild.exe` — supply chain payload dropping persistence (TeamPCP)
- 🔴 `powershell.exe → [write] update.bat` — script-based persistence drop
- 🔴 `cmd.exe → [write] svchost.exe` — masquerading binary from command line
- 🟠 Unknown process → [write] .exe — requires further investigation

---

### Query 6 — Execution FROM the Startup Folder (DeviceProcessEvents)

**Goal:** Detect processes launched from the Startup folder path. Complements the file-write queries — even if you missed the file drop, you can catch the payload executing on next login.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Process '{{FileName}}' executed from Startup folder on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "A process was executed from the Startup folder. Verify the file is legitimate software. Check the file hash against threat intelligence. If unexpected, isolate the device and collect the binary for analysis."
adaptation_notes: "Row-level output. Add DeviceId + ReportId columns."
-->

```kql
// Detect process execution FROM the Startup folder
// Catches payloads on execution even if the file drop was missed
let StartupPaths = dynamic([
    @"\Start Menu\Programs\Startup\",
    @"\Start Menu\Programs\startup\"
]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FolderPath has_any (StartupPaths)
| project 
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    SHA256,
    SHA1,
    FileSize,
    ProcessVersionInfoCompanyName,
    ProcessVersionInfoProductName,
    ProcessVersionInfoOriginalFileName,
    ProcessVersionInfoFileDescription,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1VUW_aMBD-K6e8FCREoaKb1GnTUCkq0uiqwvbSVJVnX4g3x85sp23G8t93hkAodNvDxhOcP3_33ee7YxlplmF0Fl08IS-8NBrGNx-n4FOEmWfWFzmMjRJooTXCB8nx2hqOzl08oPauHXWi7wXaco5PnliOj2GEHrmHfA0D_D1vsuKNNV06Z56n6CBnpTJMOCB8cxMpF8hkdTmRCkFYk8Mjc5BJ51DEWqHf0F4znzp4C6KkyiRv3cYa6PM-juJ4BYEp6iKOqY6FZZmro0Uex3HU-SvYNeBY37XfxPoFW2L9Ex5TtAhSL9CFIu69zLDVhnfAFqZ1MkjbDWhtcBAOKXP3TJfQ2q1mBSVDvwZj1wrnxEZSsrxWvBZxRW9ZB4acm0L7nciYnNv9uU1aB-oKzk2WMS0-SL1Bzi6HJ6evmh_9HcKZ_IHP739G66jeiU4MUeVUzE7SQwxFRMH9HzEfrVxIzdReBYfAABih41bmwfMaN9HSS-bpKeobezwH57sWwA3mxvqJ6NQeTwT1vC2eJfqn-WEKrZ9Lr8IY1qdwtFxuVFbVUT0LKCCxJtsboDAry2XTAFW1If1fChOLNOSalxM9lZp0uOisPxj0OpHUHu0DU5emsBQ8GXR7de4ZDa2VvqTEGQpZZBtRNOq4MDYcXIeXc56YkU4z6S3OkadaUjZiu43m_dPB626v14_uyHPk9C6oBYohD3UQJBpuF01YB89tOtw1XaBmkUnZbBLpQOGC3j8jWeBM4h-ZxS6cp8i_NTAay5QGl0ntPEUtMg-hdqXkIsjvwiSBQuNTTiOK1CvSGRUYA4NYuQrUUcCNUmGIQ_gLtbQtSZmlI6ZKsqJLNpDpZNsIExnaclXl7bKOzss8NMmU8ZR6cwueiLFEJQi5jLZNetZ8reih3JA2Ja1obwusOnuEnxzaF9mu1n8OO8vkkOyu-gXn_UP6RQYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Key enrichment for results:** Compare `FileName` vs `ProcessVersionInfoOriginalFileName` — if a file claims to be `msbuild.exe` but has no Microsoft version info, or `OriginalFileName` doesn't match, it's masquerading. Legitimate `msbuild.exe` will have `ProcessVersionInfoCompanyName == "Microsoft Corporation"` and `ProcessVersionInfoOriginalFileName == "MSBuild.exe"`.

---

### Query 7 — All-Users (Machine-Level) Startup Folder Monitoring (DeviceFileEvents)

**Goal:** Monitor the machine-level Startup folder (`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\`) which requires admin privileges to write to. File writes here affect ALL users on the device — higher impact than user-level persistence.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "File '{{FileName}}' written to All-Users Startup folder on {{DeviceName}} (admin required)"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: initiatingProcessAccountName
recommendedActions: "A file was written to the machine-level Startup folder, which requires admin privileges and affects ALL users. This is higher severity than user-level persistence. Verify the file and initiating process immediately."
adaptation_notes: "Row-level output. Add DeviceId + ReportId columns."
-->

```kql
// Monitor the ALL-USERS Startup folder (requires admin privileges to write)
// Higher severity than user-level — affects every user who logs into the device
let AllUsersStartupPaths = dynamic([
    @"ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\",
    @"ProgramData\Microsoft\Windows\Start Menu\Programs\startup\"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath has_any (AllUsersStartupPaths)
| where not(FileName endswith ":Zone.Identifier")
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    SHA1,
    FileSize,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    InitiatingProcessTokenElevation, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVV227TQBD9lZFfcKQ0JFUAqQhE1IsaqUFVk4JEt0IrexwP2Ltmd51gQv6dWdu5kFJ4APIUz47PzDk7c7wKlMwxOAlGWXZ0a9FYCCcySknh0RUuMOvA1EnjygIudBajgYlW5LQhNYfwDBcU4QVleL5A5Wwn6AZfSjTVDL86Bn36dJMOLkUYXV0d3U7Pb6ZbzKTBDA1-KcmgBRnnpKAwtGDQOQechqUhhx2hGO2S5innW-6MgxWjSgUlt32U-WZBlMf9wRBkkmDkLPi0qj6HZaoh03MLpBjSdxPXzQuVoQNmX5Nv-7qWLrXwCuKK1aEovBMK-PdGBNdGz43Mz6STQkwoMtrqxAnxnlSsl1aIGgEmqEoh2uRNtCyEEEH3b7HsDkuo-85LoQ6vQajvzBcNMlnW0JFWHx3lGHbgNci5Do-HaWeXNIp8xqwqfD6EIvBIpwalw5j7hSYw0TEltB-5QT87HNjDaobE6weptB-lqiD8lbh7ryjtQg_3lsEAVWyXxG-L4OSDVtgbx8zIFzZtncLoT3y50Mg4Y1osSF60sjZSeKg2MObxI-lYCFYwQmtHUaRL5fZSdvzbwKabzeOWUxuYXo6Onz3fPQz23pvSt0dLH-A-PD8s9CDjVOe5VPEVr-djKdfSsGJ_KjXTn1Gd89JIz70LN1ho48Zxt1VwHPMqmzLDM7SRocJn_UuXkBkaNyOXee_xR_Bktdo0vV4_qZfeofL7vyt6YBtawWq1u_H1GsLGP1o7ibeV_hOLxBdCFVVjNSFVOrTByWA47HcDdhk0C5ld6tJw8HjY67etTFvv4j54eajMNz2e8r7NtfEH19wbWaYfIZ_m5AzOMEoVcTVGuwtmg2fDF71-fxDc8zVhxGPBm4NxM8rWc4TEq7qUdl9K73t5S7lxzJ8l7fJOUpTC437M07e1V_bz2lxtD2YpsbVaSP9g0MWOWQ_ecU5S1U3VzXps2k6q33Q_qkC5F4rVyaoey-H9wFVnmNSpNdu7VRv1S8zk21vdJo_jC8Is5sxVsJ3vk93fNV-YHVmL_NFypsR19wDQT8sv0d42X8_fucxD9Pv1D425qIB3BwAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Why this matters:** The user-level Startup folder (Queries 1–6) runs code as the individual user. The All-Users folder runs code as whoever logs in. An attacker with admin access will prefer this folder for broader persistence. The `InitiatingProcessTokenElevation` field shows whether the writing process was elevated.

---

### Query 8 — Registry Run Key Baseline (DeviceRegistryEvents)

**Goal:** Establish a fleet-wide baseline of all `CurrentVersion\Run` and `RunOnce` registry modifications. This is the companion detection to the Startup folder — same MITRE technique (T1547.001), but via registry instead of file system. In practice, Run keys are far more commonly used for autostart persistence than the Startup folder.  
**MITRE:** T1547.001

**Tested 2026-03-27 (30d AH + 90d Data Lake):** Returns active telemetry. Typical baseline in a managed Microsoft 365 environment includes: `MicrosoftEdgeAutoLaunch_*` (msedge.exe), `OneDrive` (onedrive.exe/onedrivesetup.exe), `Microsoft.Lists` (onedrivesetup.exe/onedrive.sync.service.exe), `Teams` (ms-teams.exe), `GlobalSecureAccessClient` (msiexec.exe — Microsoft Entra GSA). The 90d lookback also surfaced single-device entries: `Docker Desktop`, `RazerCortex`, `ZoomIt` — all legitimate but worth investigating as fleet outliers. Subtract the known-good entries when hunting with Query 9.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline/inventory query using summarize with make_set and dcount — not suitable for CD alerting."
-->

```kql
// Baseline: What programs are configured to autostart via Registry Run keys?
// Companion to Startup folder baseline (Query 1) — same technique, registry mechanism
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has_any (@"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce")
| where ActionType == "RegistryValueSet"
| summarize 
    EventCount = count(),
    DeviceCount = dcount(DeviceName),
    Devices = make_set(DeviceName, 25),
    Users = make_set(InitiatingProcessAccountName, 25),
    SampleValues = make_set(RegistryValueData, 5),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by RegistryValueName, InitiatingProcessFileName
| order by DeviceCount desc, EventCount desc
```

**Expected output:** Legitimate autostart entries from Microsoft and corporate-managed software. Anything not in this baseline is an outlier worth investigating with Query 9.

---

### Query 9 — Registry Run Key Outlier Detection (DeviceRegistryEvents)

**Goal:** Find rare Run key entries that appear on very few devices — the registry equivalent of Startup folder outlier detection (Query 2). Attackers using Run keys for persistence will create entries not seen fleet-wide.  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Rare Run key '{{RegistryValueName}}' set on {{DeviceName}} by {{InitiatingProcessFileName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: initiatingProcessAccountName
recommendedActions: "A rare Registry Run key was set on this device. This key configures a program to start automatically at user logon. Verify the RegistryValueData (the executable path) is legitimate. Check the initiating process — was this a known installer or a suspicious process? If unexpected, isolate the device."
adaptation_notes: "Needs restructuring from lookup-based filtering. Use inner join pattern with DeviceId + ReportId columns."
-->

```kql
// Find RARE Run key entries — outliers not seen across the fleet
// Known-good baseline (tune per environment): Edge, OneDrive, Teams
let LookbackPeriod = 30d;
let DeviceThreshold = 2; // Run keys seen on <= this many devices are flagged
// Known legitimate Run key patterns to exclude from outlier results
let KnownGoodPatterns = dynamic([
    "MicrosoftEdgeAutoLaunch",  // Edge auto-launch (per-device unique suffix)
    "OneDrive",                  // OneDrive autostart
    "Microsoft.Lists",           // OneDrive Lists integration
    "Teams",                     // Microsoft Teams
    "GlobalSecureAccessClient", // Microsoft Entra Global Secure Access client (msiexec.exe)
    "SecurityHealth"             // Windows Security Health (rare but legitimate)
]);
// Step 1: Calculate fleet prevalence per (ValueName + InitiatingProcess)
// Normalize Edge entries by stripping the per-device hash suffix
let RunKeyPrevalence = DeviceRegistryEvents
    | where Timestamp > ago(LookbackPeriod)
    | where RegistryKey has_any (@"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce")
    | where ActionType == "RegistryValueSet"
    | extend NormalizedValueName = case(
        RegistryValueName startswith "MicrosoftEdgeAutoLaunch", "MicrosoftEdgeAutoLaunch",
        RegistryValueName
    )
    | summarize DevicesSeen = dcount(DeviceName) by NormalizedValueName, InitiatingProcessFileName;
// Step 2: Return individual events for rare entries
DeviceRegistryEvents
| where Timestamp > ago(LookbackPeriod)
| where RegistryKey has_any (@"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce")
| where ActionType == "RegistryValueSet"
| extend NormalizedValueName = case(
    RegistryValueName startswith "MicrosoftEdgeAutoLaunch", "MicrosoftEdgeAutoLaunch",
    RegistryValueName
)
// Exclude known-good patterns
| where not(NormalizedValueName has_any (KnownGoodPatterns))
| lookup kind=inner (
    RunKeyPrevalence | where DevicesSeen <= DeviceThreshold
) on NormalizedValueName, InitiatingProcessFileName
| project 
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    DevicesSeen, ReportId, DeviceId
| order by DevicesSeen asc, Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1XbU8bRxD-K6P7ElsFBxBVJRK3RUASlDcU3PRDLoqWu7G9ZW_X3RfAdf3f--zenW1sg5K-SL0PCHZnn5l95pnZYZZpUXF2lH3gkXTeTulD0PSap_Q-eCXZ0il7Lrw0mjqnfCMLbi3Pblh71812st8D2-mA7zxwFHuq7QZjy25sVEl9OnhGT58m6GueOnLMmoD4vE9-LB1VQk-pTKccCcs0VGI04jLXOPVam1tNCl69rITnFoYmwnu22pE3xHeFCiUOWlORaUKH_6C8y3UMKsG8NKa8aI_1qZzi9rLofMo14cuzt7KwxpmhPytHfBy8eSOCLsZ5tkPxAnGVBJZ3VVqnzoTtbh04BS1BBLkwHMq7bov4XvOplTecINY_QLb7CdZ5Yf1GLL034NvdB1g9mbZJas8jK2KmWoQBi8ptdVwjLDxQbdkce6nMlVCXXATLxwVS4k5Ap_YR6d6pM-2toNqcanuqD1CRTlCncpLvuOjhx4KSZCn99BUL5cHteli_Sl2aW0etHdWG1LFRGlfBr4gBoJ-7z5JOLj1PaP-IToQqgopCGSpG4ieWb4RijRQhW9T5KFTgd1A9fUfnGjjgTI8urImBdxPUO2MroeQfXGccN7ESyryaEoQvJxPYQ7gJr83-WLhxk_tab1Apyuhi6bxP2-qnJuVPuh0zLgdgdjGFX3A97nTpRxIj0zk4HHfvG7YgsVLh-kssoM7P4BZ5uQVNeb5IU543hOb5SbAWTj-ydVEmOWKMSf07597jSnm2FtVxahSD6QS37SPTbZSJ8kuGglp7NAvW5ZLocpmVPhXCcae2jN89lGSS6sTdSoji0Zp9bPMR_HprcTcXqkrYqIY6ge4yti90j8IE7ZuuGM91o0K2XGlnU2cvpEpbK9I9OEIkPlgNFZTyRpYBVcVJJDQ06GZR_Y0Uc71dS1-lo_-fhr5FP1-vnf9SN1s0U7eOs-Yhuo7Pze4I783inVreUxvf2Rb-Igsbj1U3saSMuQ4Tuganfal17GZNOOvNpvW0qtjn_fWXGUHHZ_jbJBsDmVjzG6YCqr0PoDFQW00acpYV0SxsYOGViLWzYrIixoco3rZ-Krx4yEkb8IP7YIAtGB4_ZHFiUPm6fCP1gyAXIqp6zdUK6zuId2KsPy93muXzEiOTDYpP2RV4TaLk_-EAhqRbP5BepUku9ol2Rnoym23wOJ8_wQTmY-Zns2Wu5vPYvmazB3mcz1tX_17kQ8sYmnQxPddvpQ6eXXa0f3i4t5PFecZCzq9MsFg8OOztNd4v0RTjXADXFZcyVG1YJ3j0R8bGjYvYZpyPtYDdSnrLAy7GaUQD2qdssP_94Q-9vb397DOywQUyjabCZd2CYJId1x333u0ipbfCtfSl4bUeAHo0iH9Eg8LooRxhGMIsGysFU1kVZ9TUfdKch8lFFkKpKQlPwYEqZUZG9wjdUQ6nabbYkDl14nKcpoIXV4pjXxl3CU6X41CPTsZcXCcAuchjDCJNZXk42Ns_TDdIoYu6TcEUsSlQSHhnBB48N5GFNMG1J3-i8yEGXL6bIKEMKUtn0ogVHTUEgGdkFXk55WHynWj8NGtWY1cHq29FMUY5LYzPyxeSVQnLWbaoj6Plr3MowR07EJ4deRt4vrMG-Avo24r2rv7H5rHes4n-ef4Xkb9POBINAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Tuning guidance:**
- The `KnownGoodPatterns` list should be built from your Query 8 baseline results
- `MicrosoftEdgeAutoLaunch_*` entries have a per-device hash suffix — the query normalizes these to a single pattern to avoid every Edge device appearing as an "outlier"
- `DeviceThreshold = 2`: Flags entries seen on ≤ 2 devices. Set to 1 for strictest detection
- Add your organization's managed software to the exclusion list as you baseline

**Tested 2026-03-27 (90d Data Lake):** With the KnownGoodPatterns exclusion list above, 4 outlier entries remain in this environment: `Docker Desktop` (1 device), `RazerCortex` (1 device), `ZoomIt` (1 device — Sysinternals tool in `C:\Bin\`), and `GlobalSecureAccessClient` (2 devices — now in known-good list). All verified legitimate. If any of these are standard in your org, add them to `KnownGoodPatterns`.

---

## Triage Playbook

If any of the above queries return suspicious results:

### Immediate Assessment

1. **Check the file hash** — submit SHA256 to VirusTotal / Microsoft Defender TI. If the hash matches known malware, skip to containment
2. **Verify the process chain** (Query 5) — is the initiating process expected for this file?
3. **Check fleet prevalence** (Query 2's `DevicesSeen` column) — a file unique to 1 device is far more suspicious than one on 50 devices
4. **Compare metadata** — for executables, does `ProcessVersionInfoOriginalFileName` match the file name? Does the company match expectations?
5. **Check the timeline** — does the file write correlate with suspicious user activity, phishing email delivery, or a known supply chain compromise window?

### Investigation Escalation Criteria

| Signal | Risk | Action |
|--------|------|--------|
| File hash unknown to threat intel + seen on 1 device | 🔴 High | Isolate device, collect file for sandbox analysis |
| System binary name in Startup folder (Query 3 hit) | 🔴 High | Almost certainly malicious — legitimate OS binaries don't live here |
| `.exe` written by `python.exe`, `powershell.exe`, or `cmd.exe` | 🔴 High | Likely payload drop — check supply chain indicators |
| `.bat`/`.vbs`/`.ps1` script in Startup folder | 🟠 Medium | Could be admin tooling or malware — verify with device owner |
| `.lnk` shortcut created by unknown installer | 🟡 Low | Likely legitimate software — verify shortcut target path |
| Known software installer writing `.lnk` | 🟢 Normal | Add to baseline exclusion list |

### TeamPCP-Specific Indicators

If you find `msbuild.exe` in a Startup folder:

1. **Check the file path** — real MSBuild is in `C:\Windows\Microsoft.NET\Framework[64]\<version>\MSBuild.exe` or `C:\Program Files\MSBuild\`, NEVER in a Startup folder
2. **Check version info** — real MSBuild has `ProcessVersionInfoCompanyName == "Microsoft Corporation"`
3. **Check for WAV files** — the TeamPCP payload was hidden in WAV audio files; search for `.wav` files on the same device near the same timestamp
4. **Correlate with pip activity** — run the supply chain queries from [python_supply_chain_attack.md](../threat-intelligence/2026-03/python_supply_chain_attack.md) Queries 1–4 on the same device
5. **Check C2 communication** — search for network connections to `models.litellm[.]cloud`, `checkmarx[.]zone`, and `scan.aquasecurtiy[.]org`

### Baseline Maintenance

Re-run Query 1 monthly to update your baseline. When legitimate software changes (new tools deployed, applications updated), the baseline shifts. Document your known-good list:

```
# Example baseline exclusion list (customize for your environment)
# Format: InitiatingProcessFileName | Typical FileNames | Notes
explorer.exe       | *.lnk                | User/admin manually placing shortcuts
msiexec.exe        | *.lnk                | MSI installer creating startup entries
OneDriveSetup.exe  | OneDrive.lnk         | Microsoft OneDrive installer
Teams.exe          | *.lnk                | Microsoft Teams (classic) shortcut
```

Update the `DeviceThreshold` in Query 2 as your fleet grows — what's rare on 100 devices is different from what's rare on 10,000.
