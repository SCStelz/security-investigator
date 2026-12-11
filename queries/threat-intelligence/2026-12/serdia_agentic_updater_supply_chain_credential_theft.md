# SerDia Updater Supply Chain Compromise — Agentic Credential-Theft Hunts

**Created:** 2026-12-11  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents, DeviceNetworkEvents, EmailUrlInfo, UrlClickEvents  
**Keywords:** SerDia, DEUTZ, DeutzUpdateTool, deutz-diagnose.de, update channel compromise, trusted updater, software supply chain, agentic offensive framework, ARTEX, zz9911, zz9911probe, zzd64.dll, zzd32.dll, zz9911_beacon.vbs, zz9911.exe, zz9911.lnk, zz9911gpo.vbs, Startup folder, VBScript, wscript, cscript, hidden PowerShell, rundll32, DPAPI, browser key recovery, Login Data, Cookies, cmdkey, Credential Manager, PuTTY, WinSCP, SSH private key, local staging, ProgramData, HTTPS POST, c.php, Base64 upload, credential theft  
**MITRE:** T1195.002, T1547.001, T1059.005, T1059.001, T1059.003, T1564.003, T1218.011, T1555.003, T1555.004, T1552.002, T1539, T1552.001, T1552.004, T1552.003, T1074.001, T1005, T1119, T1071.001, T1105, T1048.002, T1030  
**Domains:** endpoint, email  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Activity Profile: Agentic offensive framework used in supply chain attack to deliver credential-stealing malware to hundreds of organizations* (Defender TI catalog record, version 1, activated 2026-12-11, updated 2026-12-11). Public article URL and publication date not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

An unidentified operator compromised the **update-hosting infrastructure of DEUTZ SerDia engine-diagnostic software** and, between **2026-12-02 19:00 UTC** (first beacon installs) and **2026-12-03** (widespread distribution from 01:00 UTC), used the trusted updater (`DeutzUpdateTool.exe`) to write credential-stealing components to more than a thousand devices at hundreds of enterprises. Seven VBScript collector revisions (`zz9911v8` to `zz9911v14`) were redelivered in under two hours, which Microsoft cites as evidence of **likely agentic tooling**, with lower confidence in a specific derivative of the ARTEX framework. The activity is **unattributed**: ARTEX is used by multiple unrelated actors, and naming patterns and rapid revision alone do not identify an operator.

The chain is endpoint-centric. The updater drops `zz9911*` scripts, a launcher and a shortcut into the **all-users Startup folder**; at sign-in Explorer opens the VBScript with `wscript.exe`, which runs hidden, non-interactive PowerShell (`ExecutionPolicy Bypass`) and `rundll32.exe C:\ProgramData\zz9911probe\zzd64.dll,Run` to recover browser encryption keys through DPAPI in the signed-in user's context. Scripts target browser logins and session cookies, Windows Credential Manager, DPAPI files, AWS / Git / netrc / vault tokens, Kubernetes / Docker / npm configuration, SSH private keys, PowerShell history, VPN and remote-access settings, and SerDia configuration files, stage them under `C:\ProgramData\zz9911probe\`, and send command output and Base64 file contents in chunked HTTPS POSTs (up to 100,000 characters) to a collector path on the compromised vendor domain. Collection targets and configured uploads **do not establish successful theft**, and the source does not confirm upload success.

There is **no CVE**. Published indicators are concrete (SHA256 hashes, file names, URLs, a domain, a historical IP), but the domain also serves legitimate updates, so durable coverage combines a **targeted IOC sweep** with **behavioral hunts** on updater-to-Startup writes, sign-in-triggered script execution, native-helper proxy execution and local credential staging. Operator-controlled attributes (script names, version numbers, folder names) change quickly, which is why the behavioral hunts below deliberately avoid campaign names.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Compromised vendor update channel writes scripts, launcher, shortcut and DLLs to customer devices (T1195.002) — Queries 1, 3 |
| Persistence | Payloads in the all-users Startup folder, written by an updater or by an interpreter; Explorer launches them at sign-in (T1547.001) — Queries 3, 4, 10 |
| Execution | VBScript via `wscript.exe`, hidden or bypass-mode PowerShell, `cmd.exe` helpers (T1059.005, T1059.001, T1059.003) — Queries 5, 11 |
| Defense evasion | Hidden window (T1564.003); `rundll32` invoking an exported function of a DLL in `ProgramData` (T1218.011) — Queries 5, 6 |
| Credential access | Browser key recovery through DPAPI, browser logins and cookies, Credential Manager, `cmdkey /list`, PuTTY / WinSCP registry queries (T1555.003, T1555.004, T1539) — Queries 7, 8 |
| Credential access / collection | Secret files, SSH keys, PowerShell history copied into local staging (T1552.001, T1552.004, T1552.003, T1074.001, T1005, T1119) — Queries 9, 13 |
| Command and control | Downloader fetches `p.ps1` / `g.php`, saves it to `%TEMP%` and executes it; reporting to `b.php` (T1071.001, T1105) — Queries 2, 12 |
| Exfiltration | HTTPS POST of staged output to the collector path, in numbered chunks of up to 100,000 characters (T1048.002, T1030) — Queries 2, 14, 15 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **The collector domain is mixed-use** | `deutz-diagnose[.]de` also serves legitimate SerDia updates and the historical IP is hosting context only. Query 2 reports every contact but flags the collector paths (`/zz9911b/`, `/zz9977b/`) and script-host initiators separately; a bare domain match is not proof of compromise and the domain should not be blanket-blocked on this evidence. |
| **`RemoteUrl` often has no path** | `DeviceNetworkEvents.RemoteUrl` is frequently only the host name, so the `CollectorPath` flag in Query 2 can stay false for real collector traffic. Prove or exclude exact paths with proxy or firewall logs. |
| **A hash match proves delivery, not execution** | Query 1 file-event hits establish that a payload existed on disk. Confirm execution with Query 4 / 5 / 6 and the same device timeline; presence of `keys.txt`, `sys.txt` or `done10.txt` does not prove recovery or upload. |
| **Operator-chosen names rot** | `zz9911*`, `zzd64.dll` and `zz9911probe` are version-specific names. Queries 3 to 15 intentionally avoid them and key on process ancestry and behavior. Query 1 is the only name-dependent hunt; refresh it from current threat intelligence. |
| **Startup-folder telemetry may be absent** | Some environments record no `FileCreated` events under `\Start Menu\Programs\Startup` at all. A zero from Queries 3, 4 and 10 can then reflect no activity **or** no sensor path; baseline the event type before relying on a clean result. |
| **`cmdkey.exe` may never run** | Query 7's `cmdkey /list` branch only fires if the binary runs; in some fleets it never does. The `reg.exe query` branch (PuTTY / WinSCP keys) is the live path there. |
| **Network inspection of script hosts is sparse** | HTTP-inspection events (`HttpConnectionInspected`) are not emitted for most script-host traffic, and in the test tenant `wscript.exe` / `cscript.exe` produced no network events at all in 30 days. Query 15 (numbered POST parts) therefore ships as a hunt only (`cd_ready: false`), and Queries 12 and 14 can only see PowerShell-originated network contact there until script-host network telemetry is confirmed. Baseline `DeviceNetworkEvents` by initiator before relying on a clean result. |
| **Script hosts have legitimate users** | Monitoring agents, logon scripts, management tooling and GPO scripts launch `wscript.exe` / `cscript.exe`. Queries 4 to 9 require ancestry (Explorer-launched, Startup path, script-host child) in addition to the command, not a script host alone. |
| **Command-line references are not proof of a read** | Queries 7 to 9 match commands and file creations that reference secret stores; they do not prove a successful read or a valid credential. Confirm with file-access auditing where available. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Payload and artifact sweep (hashes, file names, staging paths)](#query-1-payload-and-artifact-sweep-hashes-file-names-staging-paths) | Investigation | `DeviceFileEvents` |
| 2 | [Collector domain and IP contact (network, email URL, URL click)](#query-2-collector-domain-and-ip-contact-network-email-url-url-click) | Investigation | `DeviceNetworkEvents` + multi |
| 3 | [Updater-origin script placement in the all-users Startup folder](#query-3-updater-origin-script-placement-in-the-all-users-startup-folder) | Investigation | `DeviceFileEvents` |
| 4 | [Explorer launches a Startup-resident script](#query-4-explorer-launches-a-startup-resident-script) | Investigation | `DeviceProcessEvents` |
| 5 | [Script host launches hidden, non-interactive PowerShell](#query-5-script-host-launches-hidden-non-interactive-powershell) | Investigation | `DeviceProcessEvents` |
| 6 | [Script host invokes a DLL export through `rundll32` from a writable...](#query-6-script-host-invokes-a-dll-export-through-rundll32-from-a-writable-path) | Investigation | `DeviceProcessEvents` |
| 7 | [Script-host saved-credential enumeration](#query-7-script-host-saved-credential-enumeration) | Investigation | `DeviceProcessEvents` |
| 8 | [Script-related search or copy of browser credential stores](#query-8-script-related-search-or-copy-of-browser-credential-stores) | Investigation | `DeviceProcessEvents` |
| 9 | [Interpreter stages several credential-store categories into one dir...](#query-9-interpreter-stages-several-credential-store-categories-into-one-directory) | Investigation | `DeviceFileEvents` |
| 10 | [Interpreter writes a script or shortcut into a Startup folder](#query-10-interpreter-writes-a-script-or-shortcut-into-a-startup-folder) | Investigation | `DeviceFileEvents` |
| 11 | [Script host runs bypass-mode PowerShell from a writable path](#query-11-script-host-runs-bypass-mode-powershell-from-a-writable-path) | Investigation | `DeviceProcessEvents` |
| 12 | [Same process contacts a host, writes a script, then runs it](#query-12-same-process-contacts-a-host-writes-a-script-then-runs-it) | Investigation | `DeviceFileEvents` + multi |
| 13 | [Script-related copy of secret files into `ProgramData` or `Temp`](#query-13-script-related-copy-of-secret-files-into-programdata-or-temp) | Investigation | `DeviceProcessEvents` |
| 14 | [Credential staging followed by HTTPS egress from the same process](#query-14-credential-staging-followed-by-https-egress-from-the-same-process) | Investigation | `DeviceFileEvents` + `DeviceNetworkEvents` |
| 15 | [Numbered, ordered POST parts from a script host to one host (hunt o...](#query-15-numbered-ordered-post-parts-from-a-script-host-to-one-host-hunt-only) | Investigation | `DeviceNetworkEvents` |


## IOC Reference

> Indicators were transcribed from the Perception Threat Intelligence report for the catalog record; the original public article URL was not supplied, so they were **not re-checked against a public page**. Filenames, output markers, targeted configuration files, templates and comparison artifacts are contextual and are **not** standalone block rules. URLs and the domain are defanged below; Query 1 and Query 2 use the plain forms. Operators rotate indicators; refresh from current Microsoft Defender Threat Intelligence before relying on them.

### File hashes (SHA256)

| SHA256 | File / role |
|---|---|
| `b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb` | `zzd32.dll` — x86 browser-key recovery DLL |
| `0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470` | `zzd64.dll` — x64 browser-key recovery DLL |
| `07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505` | `zz9911_beacon.vbs` — local collector / existing-PS1 launcher |
| `83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436` | `zz9911_beacon.vbs` — downloader for the `g.php` PowerShell download location |
| `1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478` | Earlier `zz9911_beacon.vbs` variant |
| `b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd` | `zz9911v8.vbs` — text collector / uploader |
| `030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51` | `zz9911v9.vbs` — reconnaissance / file uploader |
| `ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b` | Earlier `zz9911v9.vbs` variant |
| `2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606` | `zz9911v10.vbs` — credential-file collector / uploader |
| `fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf` | `zz9911v11.vbs` — credential / diagnostic-config collector |
| `9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b` | `zz9911v12.vbs` — developer / cloud / remote-access collector |
| `7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905` | `zz9911v13.vbs` — browser / DPAPI-file collector |
| `c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389` | `zz9911v14.vbs` — VPN / network-config collector |
| `9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38` | `zz9911.ps1` — local DPAPI collector |
| `32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3` | Earlier `zz9911.ps1` variant |
| `65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715` | `zz9911.exe` — Startup launcher for the sibling PowerShell script |
| `228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47` | `zz9911.lnk` — Startup shortcut to the launcher |
| `682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea` | `zz9911gpo.vbs` — hive / credential-store collector |
| `847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf` | `zz9911gpo.vbs` — Group Policy Startup-directory payload |

### Network indicators

| Type | Value | Context |
|---|---|---|
| URL | `hxxps://deutz-diagnose[.]de/zz9911b/c.php` | Configured text / file collector and download-error reporting; successful exfiltration unconfirmed |
| URL | `hxxps://deutz-diagnose[.]de/zz9911b/b.php` | Host-identity and downloader-status reporting (early beacon variants) |
| URL | `hxxps://deutz-diagnose[.]de/zz9911b/p.ps1` | Early PowerShell download location |
| URL | `hxxps://deutz-diagnose[.]de/zz9911b/g.php` | Later PowerShell download location |
| URL | `hxxps://deutz-diagnose[.]de/Update-Server/Deutz/scripts/GetContentListWildcard.php` | Abused update route; compromise of this exact script is not confirmed |
| URL | `hxxps://deutz-diagnose[.]de/zz9977b/c.php` | Later related collector pattern; the source gives a direct-confirmation caveat |
| Domain | `deutz-diagnose[.]de` | Compromised hosting that also serves legitimate updates; domain-only matches need context |
| IPv4 | `85[.]209[.]49[.]57` | Historical serving IP; hosting context, not standalone malicious evidence |

### File names, paths and markers (contextual)

| Type | Value | Context |
|---|---|---|
| File name | `zzd32.dll`, `zzd64.dll` | Browser-key recovery components |
| File name | `zz9911_beacon.vbs`, `zz9911v8.vbs` to `zz9911v14.vbs` | Beacon and collection-script revisions (`zz9911v9.vbs` has two hashes) |
| File name | `zz9911.ps1`, `zz9911.exe`, `zz9911.lnk`, `zz9911gpo.vbs` | PowerShell payload, Startup launcher, shortcut, Group Policy-directory script |
| Directory | `C:\ProgramData\zz9911probe\` | Campaign staging and component directory |
| Path pattern | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\zz9911*` | Campaign payload pattern; the parent Startup directory is legitimate |
| Directory | `C:\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup\` | Observed payload placement; the directory alone is benign, inspect contents and registration |
| Directory name | `zz_$COMPUTERNAME_$USERNAME` | Literal staging folder name produced by a coding defect |
| File path | `%TEMP%\zz9911.ps1`, `C:\ProgramData\zz9911probe\zzd64.dll` | Downloader save location; `rundll32` helper location |
| Output markers | `sys.txt`, `keys.txt`, `done10.txt`, `zzd_ran.txt`, `bk_<USERNAME>.txt` | Common or template names; presence does not prove recovery or upload |
| Targeted configuration | `global.config.xmc`, `local.config.xmc` | SerDia configuration files the scripts collect; benign files |
| Comparison artifacts | `zz11965_cfg`, `zz11965_perm`, `zz11965_probe`, `zz11694probe` | Seen in other ARTEX-confirmed breaches; **not** observed in this campaign |

---

## Query 1: Payload and artifact sweep (hashes, file names, staging paths)

**Purpose:** Direct-match sweep for the published SHA256 values, campaign file names and the `zz9911probe` / literal-variable staging directories across file, process and image-load telemetry. Establishes **delivery**; use Queries 3 to 6 to establish execution. The `zz9911` names are operator-chosen and rotate. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1195.002, T1547.001, T1059.005, T1218.011

<!-- cd-metadata
cd_ready: false
adaptation_notes: "IOC sweep across three tables with a union and long hash/name lists; indicators are version-specific and rot. Use as a hunt, refresh from current threat intelligence, and rely on the behavioral Queries 3-9 for durable detection."
-->

```kql
let PayloadHashes = dynamic([
    "b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb",
    "0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470",
    "07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505",
    "83523ecf05d88e5c61ddd9851e70a0a01c81dfd7f4094adc6dbfa53d7ccdb436",
    "1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478",
    "b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd",
    "030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51",
    "ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b",
    "2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606",
    "fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf",
    "9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b",
    "7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905",
    "c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389",
    "9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38",
    "32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3",
    "65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715",
    "228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47",
    "682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea",
    "847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf"
]);
let PayloadNames = dynamic([
    "zzd32.dll","zzd64.dll","zz9911_beacon.vbs","zz9911v8.vbs","zz9911v9.vbs","zz9911v10.vbs",
    "zz9911v11.vbs","zz9911v12.vbs","zz9911v13.vbs","zz9911v14.vbs","zz9911.ps1","zz9911.exe",
    "zz9911.lnk","zz9911gpo.vbs","zzd_ran.txt"
]);
union
(DeviceFileEvents
    | where Timestamp > ago(30d)
    | where SHA256 in (PayloadHashes) or FileName in~ (PayloadNames)
        or FolderPath has @"\ProgramData\zz9911probe" or FolderPath has "zz_$COMPUTERNAME_$USERNAME"
    | project Timestamp, ReportId, DeviceId, DeviceName, Surface = "File", ActionType, FileName, FolderPath, SHA256,
        CommandLine = InitiatingProcessCommandLine),
(DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where SHA256 in (PayloadHashes) or InitiatingProcessSHA256 in (PayloadHashes) or FileName in~ (PayloadNames)
        or ProcessCommandLine has_any ("zz9911", "zzd32.dll", "zzd64.dll")
    | project Timestamp, ReportId, DeviceId, DeviceName, Surface = "Process", ActionType, FileName, FolderPath, SHA256,
        CommandLine = ProcessCommandLine),
(DeviceImageLoadEvents
    | where Timestamp > ago(30d)
    | where SHA256 in (PayloadHashes) or FileName in~ ("zzd32.dll", "zzd64.dll")
    | project Timestamp, ReportId, DeviceId, DeviceName, Surface = "ImageLoad", ActionType, FileName, FolderPath, SHA256,
        CommandLine = InitiatingProcessCommandLine)
| order by Timestamp desc
```

**Expected results:** 0 rows in an environment that never ran the compromised updater. Any row needs triage: a `File` hit is delivery, a `Process` or `ImageLoad` hit is execution. Pivot to Queries 4 to 9 on the same `DeviceId`.

---

## Query 2: Collector domain and IP contact (network, email URL, URL click)

**Purpose:** Finds any endpoint, email or click contact with the compromised vendor domain `deutz-diagnose.de` or the historical IP, and separates **script-host-initiated** contact and **collector-path** contact (`/zz9911b/`, `/zz9977b/`) from ordinary updater traffic. The domain is mixed-use, so a bare hit is a lead, not a verdict. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1071.001, T1105, T1048.002, T1030

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Union across network, email URL and URL-click tables for a mixed-use domain and a historical IP; intended as a hunt. For detection, promote only the ScriptInitiated or CollectorPath subset from DeviceNetworkEvents after reviewing legitimate updater traffic, and confirm exact paths in proxy logs because RemoteUrl often has no path."
-->

```kql
let CollectorDomain = "deutz-diagnose.de";
let HistoricalIp = "85.209.49.57";
union
(DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where RemoteUrl has CollectorDomain or RemoteIP == HistoricalIp
    | extend CollectorPath = RemoteUrl has_any ("/zz9911b/", "/zz9977b/"),
        ScriptInitiated = InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "rundll32.exe", "powershell.exe", "pwsh.exe")
    | project Timestamp, ReportId = tostring(ReportId), DeviceId, DeviceName, Surface = "Network", Indicator = RemoteUrl, RemoteIP, CollectorPath, ScriptInitiated,
        InitiatingProcessFileName, InitiatingProcessCommandLine),
(EmailUrlInfo
    | where Timestamp > ago(30d)
    | where Url has CollectorDomain
    | project Timestamp, ReportId = tostring(ReportId), DeviceId = "", DeviceName = "", Surface = "EmailUrl", Indicator = Url, RemoteIP = "",
        CollectorPath = Url has_any ("/zz9911b/", "/zz9977b/"), ScriptInitiated = false,
        InitiatingProcessFileName = "", InitiatingProcessCommandLine = ""),
(UrlClickEvents
    | where Timestamp > ago(30d)
    | where Url has CollectorDomain
    | project Timestamp, ReportId = tostring(ReportId), DeviceId = "", DeviceName = "", Surface = "UrlClick", Indicator = Url, RemoteIP = "",
        CollectorPath = Url has_any ("/zz9911b/", "/zz9977b/"), ScriptInitiated = false,
        InitiatingProcessFileName = "", InitiatingProcessCommandLine = "")
| order by ScriptInitiated desc, CollectorPath desc, Timestamp desc
```

**Expected results:** 0 rows if the SerDia vendor domain was never contacted. If SerDia is deployed, expect ordinary updater traffic (`ScriptInitiated == false`, `CollectorPath == false`); any row with `ScriptInitiated` or `CollectorPath` true is high priority.

---

## Query 3: Updater-origin script placement in the all-users Startup folder

**Purpose:** Detects a **software updater** writing an executable script (`.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.ps1`, `.bat`, `.cmd`) into `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`. This is the delivery-plus-persistence step of the compromised-updater chain and does not depend on any campaign file name. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1195.002, T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Updater wrote Startup script {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the updater is owned and authorized to install Startup scripts, then inspect the delivered script and which devices received it. Do not infer upstream compromise from one write; check the script content, the updater's origin and whether the same file appeared on other devices. Then review Queries 4-9 on the same device."
adaptation_notes: "Single-table, row-level; scheduled (1H) with ingestion_time() in the detection form. Tested live (0 rows) and proven with a synthetic positive/negative. Initiator VersionInfo fields were populated on about 92% of FileCreated rows in the test tenant. Add an allowlist of approved updater image hashes (InitiatingProcessSHA1) after owner review; no allowlist is included."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FolderPath endswith @"\Microsoft\Windows\Start Menu\Programs\Startup"
| where FolderPath has "ProgramData"
| where FileName matches regex @"(?i)\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd)$"
| where InitiatingProcessVersionInfoFileDescription has_any ("update", "updater") or InitiatingProcessVersionInfoProductName has_any ("update", "updater")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessVersionInfoFileDescription, InitiatingProcessSHA1
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WYW_bNhD9KwdhwBxANuKh3dAM3WbYC2pgGbrF3T5URcGQJ4uZRHIkZce1_d_7KFuOu7Yb9mHfBgQMwzvdHd97d8w2M6Lh7Cp75ZSI7IfW66U2FKTXLpKrheSGTSScxYpJ1PWwDewD3UbhY-uotLVin-XZny37zYIfIqLNeKUlX-uaf1zh61CYHa0r9ow4Sw5RW_M26oYHF_QdiaUdjKuLR5-JTA6LjWN6_pyKLMWZekZ9qsge3a67zC9FrIiNCmuNzQ9wKG609DbYMhbF79oouw5F0ZVLN2zaonjp7dKLpj9t3WeiViIg-9F7JqL4wA9F_QzsqBFRVhzI85IfUgGD7_VFUYwGq7uwW93x7j7gh3frUO5cGO_uRNzJRl18cR5tbnTUIgIdpJMcwm_AGCDMTWlTphkfGMFRKuutMBsaFFnbsVZkOfV7X2QXZP3fBsSJamXsqv_HYGfUBWMjNy5uBgd-56qzOm_vWUZagNAQReNy-pWd9XGucuo9-11Kmp_Ay8_gzj-u-dHtI9PUNo0w6idtPmX9PHqfcL59MRlDv779wLFTccS9AglKYloLYHDEhdZepwgkDPEDyzaKu5r7rhmMQH1OWFHb6D50S9pCAlghAqyQAdYkBPREtDS9Ogmzk9q_V_GIFpUOoKnrVMW1XqEjh65uw9AlQEJkI1FlZEe27LykbUBfowOrYX83WQl0O8AlZaFrkI5gDi1GNh1vSIJjoZeGSmBLaYCMaEKyZqDhObR1TEW8Y2_Jo-wRwBU1-7jQsT6bNQARejoNkiN4223P-n6fEm63j8LZ7_tQ_xP1HxFVesYgN3IzNzfatJFDdvX1ZZ7h6uxXon5hW4-j8ejyyMQto3gdN6ChYaXbpqdoihqX1ifDoeXqiUztBnujo-cFy8poJEO419liPH72dHR5-RXMi_HTJ99gP87eoC0ZV8cTpFgd3gW4Z1NrSu2bDpkeDdzErg2rDhDRxgpP2Tv8Ccq0wVyq679IDXTje5OsLs2vMzLw2VEiKdi60rKCKckwzXnJ8FGk44hmtoNdmxIVtC7gXqI5I4tK_AYd3AmRvwVnLP_oUh0TSAtkTczP7_IlrnJ4hw_pGTZ_-CjN7I5N4RyLVCi4tp39WGBSFyd-V5rX9AteZY2qnwyfJc9TjINzYhzJQd-MS51Y6vB9vT2epjcYcN8IWWHQnpzn6lpzreC5zfoBf3r1sd1DL2ESAuN_gehb3r_Zvwee3fRvaQgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A legitimate application updater that intentionally installs a logon script is the only expected cause; treat anything else as suspicious.

---

## Query 4: Explorer launches a Startup-resident script

**Purpose:** Detects **sign-in-triggered execution**: `wscript.exe` or `cscript.exe` started by `explorer.exe` with a script path inside a `Start Menu\Programs\Startup` directory. This is how the compromised updater's payloads ran at the next logon, and it also catches delivery that waited for a sign-in. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001, T1059.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Startup script {{ScriptPath}} launched at sign-in on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the Startup script owner and that it is authorized logon automation. Inspect the script content and which users signed in, and determine whether it was delivered by an updater (Query 3). Do not assume malicious intent from the Startup location alone."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live and proven with a synthetic positive/negative. In the test tenant no script host was launched by Explorer at all, so the predicate is live but quiet. Allowlist approved Startup script paths after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("wscript.exe", "cscript.exe")
| where InitiatingProcessFileName =~ "explorer.exe"
| extend ScriptPath = extract(@"(?i)""?([a-z]:\\[^""\r\n]*\\Start Menu\\Programs\\Startup\\[^""\r\n]*\.(?:vbs|vbe|js|jse|wsf))", 1, ProcessCommandLine)
| where isnotempty(ScriptPath)
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, ScriptPath, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW7jNhD9lYEutQvHsLGbFjWQpkGyixpoFmnjW5QWDDW2ZiGRKklZcRzvt_dRlmxvkd563CAHmZx5M_PezHCbGFVyMks-PFeFdeyoULXROXtSdB-UC3V15thLxiaQ106qkIySv2t2mwU_B3je8Fo03zmr2fsPa9j51LxSk7NjErNiH8Sav4KUPBjSz6RWdjDNh0ebKx0NFpuK6eKC0qSDunasAmdpcrT8KAV_Qr6A_UKDNGn2CY35mdNkBFd9enASYm4kiArIpgM_IF18gRt3xe_9ohtKY5PRfQt3p0JOF_HMKR0Gv6TJ4FKGMEwuBw_q7OVxluLv4c94kqYuTc3j9_Gk5Y9u2dTxFyKvnCr94aau3nIbDy5n6yf_un7i188e__za-OVwGAucjqgnx5alMtlvYvikTPHGBi6rsBkcM3_7fq_aPGtvK2c_sw60gEY-qLIa0R9cWRfm2Yh6y_4r0jY6YeatnEb_zTi6x9UF3_BeKijf9lBAfE9eVuZMzFlwsloh4wyks66j1YxO1Cbr6ERr8pFPWD9t6FRLagTKqa5vqYo6ionN3Hd3p85Rm04ZysQhI-s2Y1rk4kEd5bahkDNpW4KwUjwC1lWGJnXfeYBvCqsyT04ZUqG1NGgZKuzKmhGBGZJAqvCWtArtiGVcyBqTBGN4NEpiDUvUpnomxnRFumBAYgjrIsQ8XthZcrbxY3CpCnZhIaGIQ9wn39W73R5V2u36yc5idh08WQOro667XQ_5TZ__R5-lYyxLozdzcyumDuyT2Q-TUSIGaa1V8autHY6m40lH_D0jooQNWC85k7rsFblGISsUjIs7dl48NpSO41RKcLxgnRtBKIA9JIvp-fsfx5PJFNeL6eT8J3yfJ48YPQY7JVYbZ_u1C_Pk2pqluLKl5F8tZBuDNyFy01IgbYGqDrl18gIyWvLigS1VhBtj8H0Vd0kE60C0RbF4PiJMk4vOqfaooOUQGNKxn6HJXIntEbcV3F0M16iDDPv-AdWdqDT4PT5D9G44phtLWG2kvK-x1EtViBZboy32kZfoh6_KK6xu84Xe1nAUCmZg_YaXEjdXS8zDtjuNbxN4ulU6R3oH43n2UbjIYLlN-i15eBDxuYPM_sp7xjMZXM27x90_S6nWq3AHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows unless logon scripts are deliberately placed in Startup folders. Review each distinct `ScriptPath` once and allowlist approved ones.

---

## Query 5: Script host launches hidden, non-interactive PowerShell

**Purpose:** Detects `powershell.exe` / `pwsh.exe` launched by `wscript.exe` / `cscript.exe` with a **hidden window** and either `NonInteractive` or `ExecutionPolicy Bypass`, which is how the launcher and beacon concealed their PowerShell stage. Concealment intent is not proof of compromise: management scripts can do the same. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1564.003, T1059.001, T1059.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Script host launched hidden PowerShell on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the launcher script and its account owner authorized hidden execution, then inspect the executed commands and resulting endpoint changes. Distinguish approved administration from concealment; check whether the script originated from a Startup folder (Queries 3-4)."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live and proven with a synthetic positive/negative. In the test tenant script hosts were launched only by a monitoring agent and never spawned PowerShell. Full-token flag matching misses abbreviated flags (-w hidden, -nop). Add an allowlist of approved launcher hashes (InitiatingProcessSHA1) after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe")
| where ProcessCommandLine has_all ("WindowStyle", "Hidden")
| where ProcessCommandLine has "NonInteractive" or ProcessCommandLine has_all ("ExecutionPolicy", "Bypass")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, AccountSid
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-Kwc9OYDq2WhTYBk6IEtSxMBaZLOBPdRFwVJn6zaJ1EjKiup5v30fJSuWuxbby94G2DDNu_t4_L674z4xquTkKllqJ1Wg3PpAhaqNztlTLlnGJiVjzTMxgZ3SQXZMD7Zht8y5KJI0-b1m1674MQDllnei-cFZzd7f7dgEvzZ_UJOzYxKzZR_Emg9BSp5c0PektnYyzy9OPtc6OqzaiunVK1onR6gbxypwtk5Onq-l4LfIHbB_0mSdVDEnH3Oa8iOvkxTRVePz_t_oiIWRICogmyP450iN77g4wejxxghpSM6WpTLZj2KYcuU_qKKIML-IyWyzDG1xhLnv2PwXCPB9a83iRPg6Iev-4bi7R9Z1JO_BFqLb_sgf2kp5f3akeGMDl1VoJ71ai6yzVs7-yjrQCtr4oMoqpZ-5si4sspQGz2EV6UqfJEi_kNrTXgwaqxjllRjzVR2-YDoD_pt1eX89T1E62tYmLCVDUbq64FvudcOJXWkGXM_TeZ3QNzQUyVD2GX1saVQDcBkVADUSclLH1sC_KDIhN2IY2NG5clG3z5ShXpQUeojOoQeariHEDgm4Du4jK20N4atZFcgKHuJGrUdQactTuuk9SjQbxSaNPx4tG6KkdkP4aFtiXYrnKwKPCOu8-1t50spQZrsUPPif0jXpgrHp2NdFB_eJnSVnGz8FuUjHhZWE4iuDIxvYGSWLq-z3p-I5HAac_1X6j1TaOMZoNrpdmDdi6sA-uXo5S5NukO9UcW9rh635dHZUYsk7dhJayFByJnU5SHSD2bu1ru302bDxfLdTPgqWJqUExyvWuRGcBrx3yWp--fLFdDZ7DvNqPrv8Fuv5aH2ZvEeDMq6L-2Wc9TMfoQlI2ogrz2nu79-xLaBB9W1OtjFRgzrk1smnU83xoGMaYQzI9lWcaxGzt8FX9_PEd6g9fxgnhHQqC35I5yo-VlO6FR8ttXiUUwV5dohWWSkGBtdNM9pAtKEComLfIZz1b3HedrXWKdZfAqluxcSnrI9StAzKhbqijS0y-E5-wmsqeHqfP3txEVUEHiQB7RKnXkfTu_1xNz6TYO2N0jkG45PzInstXGTw3CfD4H56m7E8oAb8tfeMFzu4mg_vD38B3SVpOwcIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Management and deployment scripts are the usual benign source.

---

## Query 6: Script host invokes a DLL export through `rundll32` from a writable path

**Purpose:** Detects `rundll32.exe` launched by a script host (directly or through `cmd.exe`) that calls an **exported function of a DLL under `ProgramData`, `AppData` or `Temp`**, matching `rundll32.exe C:\ProgramData\zz9911probe\zzd64.dll,Run` (browser-key recovery helper) without depending on the DLL name. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1218.011, T1555.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Script host ran rundll32 export from {{DllPath}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the DLL and the launching script are authorized, then examine the DLL, the called export and the files and accounts affected. An export invocation does not prove credential recovery; look for staged output (Query 9) and browser-store activity (Queries 7-8)."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live and proven with a synthetic positive/negative. rundll32 with a DLL,Export command line was common in the test tenant (about 3,000 starts), but none came from a script host. Add an allowlist of approved DLL paths after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName =~ "rundll32.exe"
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe") or (InitiatingProcessFileName =~ "cmd.exe" and InitiatingProcessParentFileName in~ ("wscript.exe", "cscript.exe"))
| extend DllPath = extract(@"(?i)([a-z]:\\[^,\r\n]*?\.dll)", 1, ProcessCommandLine)
| where DllPath has_any ("ProgramData", "AppData", "Temp")
| where ProcessCommandLine matches regex @"(?i)\.dll["" ]*,\s*[^\s,""]+"
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, DllPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bRhD8Kws-US4tSEmdxi7c1LATVIBTuIneRCU4k0vxavKOvTtKplTlt3eOH7LSJAUK9LF6EMjT3uzezOyedoESJQcXwfvEyMpRrq0jqdb6gS0Jurm9JX6stHHkcqPrVU6mVmlRPH9GmdElQjZGOnFfMFXC5UEU_FGzaeb86AB6w2uZ8J3RCVv7es3K2Vj9SZucDSPLiq2TWn10suRwRD-RWOlwmo-eYq4SHzBvKqbLS4qDHurasHCcxsFT5BtZ8K84Cl1-QtxQ5Jgf-ThqpqSTwiF1j3TYJtUnCuNgY1seun0RkJLjhRFpQ-G3QdrcSZl20SRU-mXGO2HAw7_M21ICThmIN0VxB6rp0i8Ykbjw5zgIX8lRuBCn2-VFjM_iQxTHJo7V8uRVHI_BxcjDTiMaGNRlifJupeIjugfoXNiPQjW-MMSvjChvhBNdYVdV9fQy57JCeU8IX8JTKVySw02GV_xIfa1dUQtoE9DyBMXak8UHfEd-ZfndsWbSKu2QxzVh56dZ2iasjP6dE0dzuMc6UVYRvWNv1Vka0RA5PHmuo-F8X2Mh-rY3vvLTP2_8XGL0hKkLvuFOUfi57QyH2i0dG5UKUStQldJ9g8ayRx0ZptIgvmi8AYdO7I02woJwlIiiQMuqvl-BkgHNpyOd9a2MZGzoSNKIejk9rhcz6uTCWT4v7Rq2OrZCvN2en0-n0OCe_Uv64nsvaPSuVhTeG72xbE4fuIHqiV5jIlDORcVmRBvpcl07SrmCm30iVOhybgv0w2hMV5QUjJMYtnWBcWRpy0aTRx2DTVGwcXPpir_PLeP3DOOpH1vtlNrteuX3e58NrwdT7PcD4v8C_VcCZYZxC6ikmam3UtWObXDxYhIFUjk2a1H8omuDpel40lP_nlGBdA14LzmVdTloco0xv9KmaQXJWFl-vRbWKxQFpXSG55zkSiIb8BbBfPps-nI8mU7x83x6dnY2nkyeB0s0IA5ZljgOp92VgvDgWqtMmvJwNj-u_XOnsj94rzDamUQNVozcMkYKgryKovTjrd_drrYaQ9jeewNghklg2zeRJLrGLUgiy2AXTsHlYIj22k1Ea4hUYwPGnh9ya8AaTjFRpCgOcv1IhdYPlMEWGH4rJIVmFWQLf_MXMJ2P2oSD0tZpfwicfQ2euyCJHD-cvhx5yTy6a8Cx9MOs5Wex61f99Qu63gpPCh-CZ-kbyUWKyF0wjNvDnY_HPQS3V9Yy_gk4U_N-uf8LMSahOW4IAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Software deployment scripts that register or call a staged DLL are the main benign source.

---

## Query 7: Script-host saved-credential enumeration

**Purpose:** Detects `cmdkey.exe /list` (Windows Credential Manager) or `reg.exe query` against PuTTY / WinSCP keys, launched by a script host directly or through `cmd.exe`. The collection scripts enumerate stored credentials and saved remote-access sessions this way. Enumeration is not proof of recovered passwords. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1555.004, T1552.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Script host enumerated saved credentials ({{FileName}}) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the script owner and that the credential query is authorized (support or inventory scripts can overlap). Inspect which settings were queried and whether secrets were used afterwards. Enumeration alone does not show that passwords were recovered."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live and proven with a synthetic positive/negative. The cmdkey.exe branch could not be shown live: cmdkey.exe never ran in the test tenant, so only the reg.exe query branch has proven telemetry. Add an allowlist of approved accounts (AccountSid) after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("cmdkey.exe", "reg.exe")
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe") or (InitiatingProcessFileName =~ "cmd.exe" and InitiatingProcessParentFileName in~ ("wscript.exe", "cscript.exe"))
| where (FileName =~ "cmdkey.exe" and ProcessCommandLine matches regex @"(?i)(?:^|\s)/list(?:[:\s]|$)") or (FileName =~ "reg.exe" and ProcessCommandLine has "query" and ProcessCommandLine has_any ("PuTTY", "WinSCP"))
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountSid, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WYW_bNhD9KwdhH2RAcZNi2QcDWRckLWZgGYJFwFDEWcFKZ4ubRGokZUV13N_eR8qS3HVZsQ_7NiAIJPH47t57vKN3kRIVR4voLjOydieFto6s2HJ-khnOWTkpSmLVVGyEk1pFSfRnw6ZL-dFh2zVvZca3Rmds7est4u1KPVFbsGGSasPWb3rnZMXxjL4nsdHxWTGbYi4zH5B2NdPFBa2iA9SVYeE4X0VT5BtZ8s8oFrAfKV5FWZX_wd2cH3kVJdhpeNO_HKEvlQQBh0IOuH8FaW3gPaFkxx9mpA3Fz4NcfKRQRx9NQuVfZrwVBqr8y7xHFOIvso2sQ8JBMF1VeP1JKqZKuKxgS1CEH-mHVRS_krP41eK3p9XKzl6U0jq83S_w9vD0zWzg-XmiUc7nshTCIiwchn8MeidU5ynfNmn6tif7q1R3V7ef85RWacdV7bq4P1TLPKzWRv_OmaMUR8g6UdUJ_cK1Nm6ZJzREDk--_GQ8KcnfVJTgxGW6Ue5OYtez1iZfMxJ9YJqSr7n3zXeG7waHUi1NJlFQm2IwznVr6WpqqhuhxIZN0P4gNgU10SRCKuwKitEL6uUiQNqEStEouJvTewRSn51C2-bSIHvZeUBXGN1sCjoczjmlBVOmy5JDvx322bGzmazTqI2mrrfB0zALUF8Fc05E5oUgi38AscgiLbWim9PraULASYKV3ji9JvyhKr1lD14La1ttcjunS8pKFgqLtimd3_OBjSYDkebQVpRsXCpdOc2mnuRY8FDaccHxbjf4s99DWEW73XQw9vsB-H_X_hvX1oahhcq6pbqRqnFso8V3p0kklWOzFeWPujH4dDY_PRhxx0ghXQcXKs5lUw0OXYHcRhu_MIl_GYggpJLOcMpZoSTyAfE-Ss_Oz8_np6ffYtk_v8Tzy-gBXQoeVcUq57y_a6zH1GotTQUpeDBDt4pNEM8VwoWVoxuwtxh8ReMKbeQH6BLbpvaDyDsnlb_7UPDoUQaZvIClqGdzTBNb-ynWFjIrYIXzgwUu-MnnsSXwfG7MQmQ2iEBydwhorF9dQ8NWBBuOfROlxpzNNff-2UK3PYPRth5k9NMb5Vm57prX0k-5oMn97vDV38WQ6EZkBeblGLzM30guc0TuomHsjj8A8LiHzfbSglq0cKbh_cP-E0XHnoZdCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Rare support scripts are the only expected cause.

---

## Query 8: Script-related search or copy of browser credential stores

**Purpose:** Detects `findstr.exe`, a `cmd.exe copy`, or PowerShell `Copy-Item` whose command line names a **Chromium-family browser profile** (`User Data`) together with `Login Data`, `Web Data` or `Cookies`, launched by a script host or PowerShell (or `cmd.exe` under a script host). This is the collection step for browser logins and session cookies. A command line is intent, not proof of a successful read or decryption. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1555.003, T1539

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Script-related browser credential store access ({{FileName}}) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm whether a browser migration, backup or authorized collection explains the command, then inspect the copied material and the affected browser users. Command intent does not prove cookie theft or decryption; check for staging (Query 9) and key-recovery helpers (Query 6)."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live and proven with a synthetic positive/negative. About 350 command lines mention a browser User Data directory in the test tenant, so the field is populated, but none matched the script-origin copy/search pattern. Allowlist approved backup accounts (AccountSid) after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("findstr.exe", "cmd.exe", "powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe") or (InitiatingProcessFileName =~ "cmd.exe" and InitiatingProcessParentFileName in~ ("wscript.exe", "cscript.exe"))
| where FileName =~ "findstr.exe" or (FileName =~ "cmd.exe" and ProcessCommandLine has "copy") or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Copy-Item")
| where ProcessCommandLine has_any ("Chrome", "Edge", "Chromium", "Brave") and ProcessCommandLine has "User Data"
| where ProcessCommandLine matches regex @"(?i)(?:Login Data|Web Data|\\Cookies)(?:[""\s]|$)"
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountSid, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bRhD8KwuiDxRACzYCB0gKN3XlBBWQFG6tog-WEZzJlXg1ecfeHSUzsvLbO8sPWXbtGH0sUEMweMfl7uzM3JKbyKiSo7fRRep0FQ4cFypwRp6VS3OyjlJbNWQXdO3s2jPWjjM2QauCfLCOfZREf9XsmhnfBiQ645VO-dzZlL1_v0Kon5s7WufsmLRZsg_ams9BlxyP6AdSSxsf5aP7mNNUAmZNxXRyQvOoTzVxLMjm0X3kB13wL4CPtF8pnkcLbTIf3JhveR4leDQts_tFZdfsfM5Fsbe39nm32gMwNRrtBWDtSz-us_YtWXt1Hm-8UEt4jZ8vc_J1Hzspk_0T07lyoPbfIRuNnuCuLfaAuRbdt8AMitiyxPKjNky58hIGrwztPYb2EiXfTDxB4oNp4PKBUE-Hf1amkYKT3NmyL_Q-W_ZX7a6uy271k1Orl6v_Lr4_U0Htm--J6FKFNGdPjpd8Sz_Oo_idHsXv3n60S23aBHd_8HV3McffxNobzV5CLpE6ms_91d13o_0q2huLtqvQxN3BmmYtAZWzf3IaaIZj5IMqq4R-48q6MM0SGiKHK5Eh2SmePAE9walLbW3ChcZTzzoTR93VBZ9x5yoc0_bAByDxtOehhBT1lmnnRyKOOBcDXIgBaCcnurReYlokVAiLMpA8EgxKHSxUqYtmN4DQ-gJ4KN7JMqJglxxAGK11yOme74QGwgVBz3dChaoNlMroukGhrhkCkvAIZyzzr--jNhnyP4gejWmWaw-RCMXRRVFwO7wwGbmiBZ4eQBcCybc28yBUYtIOzZhOH_YvCU3A4U4I2ku7mL74oXSdihqLuoDFVCZgM05d0yrR5ilYGdzzdREkzxd2lgTBGMqpgl2Y6VA8Me6fG-6k2ooUbzaDB7ZbnG9Dm829t7bbIf3_zvgvOmPhGG9wkzZT80mbOuCd_vb1YRJJMbdSxc-2dtg6Gh_2Ml_wip0ODTQuOYMSg_4TuGlpndyY7Kx02mJDSKmD4xmnudGoh4yX0ezo-Ph4fHj4Crdx_epNdIUZw9I2g9as-xjwks-ahXbii05PtWOw1EunJCyha5Xe1JW0r-qQW6e_QMo99vm2KpTQ3anScpvIwoBZX8lE7e5UGg9inqNNnAVRQPbVYoGQvfNS4x906idprw5lFjbtFVpxL6ckWISHynxP8Fp60_oBUxxGWFL8q3xM0ZvunXTDzYHQsZI9OK9CvSHk9UjEE45Dc8Y4ZLrn6nLT78pHFKj7pNIc_tkFT7MPmosMkZtoeFfsvtxwuYX0_tR7xvdccDVvr7Z_Ay4rVTkoCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Browser profile backup or migration tooling is the main benign source.

---

## Query 9: Interpreter stages several credential-store categories into one directory

**Purpose:** Detects a script host or PowerShell process that creates files from **at least three distinct credential-store categories** (browser stores, SSH private keys, cloud token caches, PowerShell history) under `ProgramData` or a `Temp` path within ten minutes. This is the local staging step (`C:\ProgramData\zz9911probe\...`) and holds when the campaign's folder and script names change. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1074.001, T1005, T1119, T1552.004, T1552.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Interpreter staged {{CategoryCount}} credential categories on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the collector and destination are authorized (backup tooling can overlap), then inspect the staged contents and source users. File names alone do not prove that secrets were collected; check for the upload step (Query 2) and for credential reads (Queries 7-8)."
adaptation_notes: "Aggregation in a 10-minute window; scheduled (1H). Tested live and proven with a synthetic positive/negative. Script-host file creations in ProgramData/Temp were common in the test tenant (thousands), credential-store file names were present (dozens), but no process staged three categories together. Allowlist approved staging directories after owner review; none is included."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe")
| where FolderPath has_any ("ProgramData", "Temp")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| extend Directory = tolower(FolderPath)
| extend Category = case(
    FileName in~ ("Login Data", "Cookies", "Web Data"), "browser",
    FileName in~ ("id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"), "private_key",
    FileName in~ ("accessTokens.json", "msal_token_cache.json"), "cloud_tokens",
    FileName =~ "ConsoleHost_history.txt", "history",
    "")
| where isnotempty(Category)
| summarize CategoryCount = dcount(Category), Categories = make_set(Category), Files = make_set(FileName, 20), arg_max(Timestamp, ReportId, DeviceName) by DeviceId, InitiatingProcessUniqueId, Directory, Window = bin(Timestamp, 10m)
| where CategoryCount >= 3
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, Directory, Window, CategoryCount, Categories, Files
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bNhD-Kwe9zAZcw86adcngAoGzoAHWIls89KEuDIa6WGwkUiMpO07m_vZ9J8mx3DYF9jhgeYgl3unu-N13H_mYWFVwcppc2si-9Iz_FKJacqDAK_YqJ-05ZRuNyl-E6DyTVpGXzhv4GBsdOcuUGs8a1k0ySP6q2G9mfB8R95xXRvOFyfnXFYKEuf2b1hkjirFIEo2zi2gK7vXpNaml642z_t7nTIvDbFMyTSY0TyTO1DPyp_Nk73ZpDcqLiHjlneYQxO8dNoYkn6k3T9ZBe1PGId_zPBkgkP5yoXRr9iHjPO-srUPWvHVKunB5yv5KxYwyFRbKbiQB8i69Ks5VVM23My7Kg-9MsC5iMW56DSaXaZ-UTbuGr_bxpzUAE54SB4Ay_M93SNOEosul7t6-qK7ntOmTOGoVuDe3hL8vsfnNLY2lfeVT5-7Q2ublPd-0pr683ni3Duxh-3Ysky58aOPgmXXafUuPjo_HJ0_vta0OW3qzQq2LO948G1ppAWTm7tiG4afgbBOnCCpfRFldaKUzbk11WJ27Km2M4eu4k8_1Zm1wOb9xIS4yI_TeDON9bGK3C0-fgnLPdHSHdG0NVVEobx74qQFTV9mILqRaHvbeg52HjNKECnXHi8AHDlLugW1X_4CORrArv1wU6r43wwxhbotyQH9w6Xy8TAfUEE28-3SzoR3vBvQs0QZ7eg3ovbGpWyP5jbHdBONR0YHhcJOvJ_Sj2ErvPiEOfaeuwwr_XVGDw7RdIFvMoEO-yvmcm0mHjNRqFBEnkKJmlTI0npynKxmjaxl_qVySU8xUFO1D4EC3dRtuvSsIqzkrfBYzzyJ8EDGr43dlstcODtUWlHh9_YZa1hNYj5WarFSTlWomY61TVcvFPlUWk04dvZHyFYneUCmqtDYxw0BDAagwtkL1Q5rhc_AVJTPlTkPUReOBNH65pN70dD7vStj84eHkZDwGFDc8nw-Hw0aqMshMkLbbOpJGW5VZ2h-ATC1AtVOLrJwrgXSmIPNDOsP-WFnC5qs8SikP7B0JKkN0SuXs48zE_JtHUUqPjwft3m47aHdxdhaue05tt7vY_9Pgv0CDW88YeKs3l_ZtU3Ny-tNokBhhxErlb1zlsTQejtq2XssVxcQNelpwaqpi1-8dXWCYujzn-h4BY2Gi5xnrrJYWxPqQzMajVy-Ho9EYZjyPjuvf8fik_j0-PoLtZed5nHyEtLB2RYFDltPmjhLqTPbW-KIBpcnqGjBSuelYJY5QbCZVxczJEZGCE0rfVSVa7nLphAY8DrvKVQl5jwKysaEULZW47UBoB0isUFigBiyaqQKz0GRRvxZ2lddXM0c4qITQK27oHBgsxcdr0e-2Uk5_QZtY36GJvk5VlblTaUuN3-VOR0cNAcSjM4AYDvChdhGWv3rxc1-6Kda4OedbI8JeQ_ThsV2VKx0QewuGG8tPzpfphWGQKzl9THaHxNMlEo9bcCGcBZyDyWn0FW8_bv8BtKGJvcIKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Backup or profile-migration tooling that copies several credential stores together is the main benign source.

---

## Query 10: Interpreter writes a script or shortcut into a Startup folder

**Purpose:** Detects `wscript.exe`, `cscript.exe`, `powershell.exe` or `pwsh.exe` **creating** a script or `.lnk` shortcut in a `Start Menu\Programs\Startup` directory (all-users or per-user). Query 3 covers an *updater* as the writer; this covers the follow-on cases where a beacon or launcher drops or refreshes Startup persistence itself (`zz9911.lnk`, `zz9911gpo.vbs`). A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Interpreter created Startup item {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the Startup deployment is authorized by the device owner, then inspect the payload or the shortcut target and whether it ran at the next sign-in (Query 4). Managed logon automation can overlap; check which process and command line wrote the file."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live (0 rows) and proven with a synthetic positive/negative. The test tenant recorded no FileCreated events under any Startup folder in 30 days, so the sensor path could not be shown live; a zero is only meaningful once Startup-folder writes are confirmed to be recorded. Allowlist approved writer hashes (InitiatingProcessSHA1) after owner review; none is included."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe")
| where FolderPath matches regex @"(?i)\\Start Menu\\Programs\\Startup(?:\\|$)"
| where FileName matches regex @"(?i)\.(?:vbs|vbe|js|jse|wsf|ps1|bat|cmd|lnk)$"
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_bNhT9KxdCH2xAMWK029AUXRskC2pgKdLFb3Ux0NS1xJYiNZKyoljub9-hFNlu0T7vZYERkLyX9-Ocw6tdYkTJyUWyMIFd5Rj_qXEqsCdBXjpVBbKOfGFdkHUgZYKF5T4IF-qKNlZn7JI0-adm1y75ISDWNW-V5Bul-Y8tm-BXpqOmYMe4nbMPypq_gyp5MqXfSeR2Mi-mR59LGR2WbcX0-jWtkhjnyrEInK2So9vCqKBEQMQ7ZyV7H_3eoxkk-UqTVdIM1c_4gVdJikDy-4PKNux8wVqfnDW-GHYnJd30Xd6JUFApgiwAjuOcH-jtKpm8UdMV_npE6JZNHXeoKXei9AdLXU3eXMRd92x62sah6p8EnuHadu277Zq7zx4_7hq_6So_79YidLLMOm2-TJ-dxlTe2MBlFdrJQMUi65upnP3MMtAS2Psgyiqlv7gCsYsspdFzXMWi0kN56QkG6c-x_4HpypalMNmfyvzIev_ucg71uFrzNQ_8gPxeQwGlejphMSV5uvmWvSjSkTuSUS5I8o2EZ8DpVMejip84OzI2ajtTDiVY19JEaH1We6Tr07DrN9MZfYiqp-ck7TYahaG6ykR8Q8JTKHh4Su4V1sqPXvEc70bb5swaksKD9YE4QWsWEofIokVtIAhHmbNVn9fxxrGPGhkrRCVe-cBGgvTgWW9o8vj48uV8HptNaVjnlZ1BQij3kqRmFIkwtQYGnh7ZWXK28TOwIDS7sFRBfz8Q5PD8DnnRU0m73cj6fk-oebc7Cme_H8P9z-p_zSrCYzgb2S7MrTI1Jnty8et5mqhI8Fbod7Z2OJrPzp8ou2c0pEILvkrOVF2OXF4BgxzIwXB3rBHWUgXHS5aFUUiFYB-T5fyXF7_Nzs_nySc8b5aYAmwyzobpDpfkypqNcmUP3IEcrrRt4dm3IeoAYtUjlLdue7-sVxjZxrBL44kB5b6KQy2aK9FqK7IIa9weZIHoOQcQmUVKQsRfBXLATAwXDT5c5FVuzqCgycD_C0B7K4zIkV7bHPyhHosxrXp-QSdg0qJ6RSBUfkFkJYs4Y-Nc63PJYfSRxuyDZjCTB5Xg2URi0CVQvuaNilOxB-Xj7uk0fv6A0a2QBS4fnBfZjWKdwXOXjAP78MHFcg9a_aX3jM9wcDXvP-3_BZPS6DLiBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Software that registers a logon helper through a script is the usual benign source.

---

## Query 11: Script host runs bypass-mode PowerShell from a writable path

**Purpose:** Detects `powershell.exe` / `pwsh.exe` launched by a script host with `NonInteractive` **and** `ExecutionPolicy Bypass`, executing a `.ps1` from `ProgramData` or a `Temp` path. This is the sibling-PowerShell stage (`zz9911.ps1`) and, unlike Query 5, **does not require a hidden window**. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1059.001, T1059.005, T1059.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Script host ran bypass-mode PowerShell script {{ScriptPath}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the script and the launching account are authorized, then inspect the script content and resulting endpoint changes. Establish scope without assuming malicious intent; check how the script reached ProgramData/Temp (Queries 3 and 12)."
adaptation_notes: "Single-table, row-level; scheduled (1H). Tested live (0 rows) and proven with a synthetic positive/negative. Overlaps Query 5 when the window is hidden; this query adds the non-hidden variant. Requires all three flags in full-token form, so abbreviated flags (-nop, -ep) are missed. Allowlist approved script paths after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe")
| where ProcessCommandLine has_all ("NonInteractive", "ExecutionPolicy", "Bypass")
| extend ScriptPath = extract(@"(?i)([a-z]:\\[^""\r\n]*?\.ps1)\b", 1, ProcessCommandLine)
| where ScriptPath has_any ("ProgramData", "Temp")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, ScriptPath, ProcessCommandLine, InitiatingProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-Kwc9yYPiWisyIBmyLktSzMBaZI3foqxgqIvFVSJVkrJie-5v30fJipW2G9D3-kk-3n28-7674zbSouLoNLqRVtWeCuM82UY7ul_XwrmjyuRM16Zle1NwWdKDNRUJaq3y4r5kqoUvoiT62LBdL_jRA-qSV0rytTWSnbtasfYu0_9QW7BlUnrJziuj33tVcTyhX0gsTZwWk4PPuQwOi3XNdHZGWbSHurAsPOdZdPB8rUp-iwIA-4niLKpDoi4kOuVHzqIE0XXriv7f6Iq5Vl4Jj2z24J8jta4j5AAjx4YR0pCcqSqh8z-UZiqEey_AFWDeGj3Xnq1ASas90tUjyyZUeG1KJde98beO7j0yeGSdU6_JNRims2ALKPGvWRS_UpP4Vhxt7k4z_G7_AiVRltks03c_vMqyae3SSZbdB-Q0-UqGo_RHd3Rp63VIGyFLK6pL4UWf3oKr-lnZymnjYfTruNd7nnentTV_s_S0gLrOi6pO6B3Xxvp5ntDgOXwFwpNRCl_LNflSq_8_HZREV9qm5EvuhQPfXW96ZOfoeaPQCxq6hErRaFlwjgFAn7vRWLQKJD0XlJAGfaYn9VImUKyz6yVwgiT97IyoJWNxFKjtxmhKi0I5MEu-YHLqvkTs0Wj2wOeSKd5sTk7StBM53J9Qo0v1genPMIN0nFBu2BHkIcsfGwWxBBUqz1mjBJ2bdkrnJEsWGg6uKX24csPWkDWtm4I3UbL1C-XLLzYDYv5jMeyZ2m4Pcu52ZDQsB7F3uwH9uyzfLstDCGQt13P9RunGs4tOf5olkQqVr0T5u2ksTOl0tif5hleMRb0GwxXnqqkG9i-wSJfGhoMnmnBWKW95wbLQChcB6jZapLPjk-lsluJ4-D4efb-M7jBnLDGSWFmc97sbodGF0Q_KVj1rvV5BlvC3F7OTQErTaJwEOhpfGKs2DO7gpbGKXR12yQhBGtSqe6SepYCCm2sDFkgWIrwvU7py4XlSrkCgwTsSmsQ0iHOuqUJIJdAUyjQQtkP8GbEsP6Cl2vF9eHK6rhu1x4uuM-Igq4KgL7tc0h8nQSEAge5LflBhK3U83G731vCegZY3IlTOT87z_LXiMofnNhr249Mjis8d9HXnzjGeVm8b3t3t_gUJgiYXtQcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Deployment and management scripts that run staged PowerShell are the usual benign source.

---

## Query 12: Same process contacts a host, writes a script, then runs it

**Purpose:** Detects the **downloader pattern**: one interpreter process (`powershell`, `pwsh`, `wscript`, `cscript`) makes a successful network connection, creates a script file, and then a process from the same writer executes that exact path, all within five minutes of each step. It matches the beacon downloaders that fetch `p.ps1` / `g.php`, save it as `%TEMP%\zz9911.ps1` and execute it, without relying on the host or file name. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1105, T1071.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Interpreter fetched, wrote and ran {{ScriptPath}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the deployment owner and that the destination is authorized, then inspect the executed script and the downstream processes. Approved bootstrapping can look identical; a network contact does not prove the bytes written came from that connection."
adaptation_notes: "Two joins across process, file and network tables with a 5-minute step gap; scheduled (1H), not NRT. Tested live (0 rows) and proven with a synthetic positive/negative covering a stale write, a missing contact and a write after execution. Each step reads a 1-hour ingestion window in the detection form, so a chain that straddles an hour boundary can be missed. In the test tenant script hosts produced no network events at all, so only PowerShell-originated chains are observable there. Allowlist approved retrieval hosts after owner review; none is included."
-->

```kql
let MaxStageGap = 5m;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| extend ScriptPath = tolower(extract(@"(?i)""?([a-z]:\\[^""\r\n]*?\.(?:ps1|vbs|vbe|js|jse|wsf))""?(?:\s|$)", 1, ProcessCommandLine))
| where isnotempty(ScriptPath)
| project Timestamp, ReportId, DeviceId, DeviceName, Writer=InitiatingProcessUniqueId, ScriptPath, ProcessCommandLine
| join kind=inner (
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType == "FileCreated"
    | where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe")
    | where isnotempty(InitiatingProcessUniqueId)
    | extend ScriptPath=tolower(strcat(trim_end(@"\\", FolderPath), @"\", FileName))
    | project DeviceId, Writer=InitiatingProcessUniqueId, ScriptPath, WriteTime=Timestamp
) on DeviceId, Writer, ScriptPath
| where WriteTime <= Timestamp and Timestamp - WriteTime <= MaxStageGap
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where ActionType == "ConnectionSuccess"
    | where isnotempty(InitiatingProcessUniqueId) and isnotempty(RemoteIP)
    | project DeviceId, Writer=InitiatingProcessUniqueId, ContactTime=Timestamp, RemoteIP, RemoteUrl
) on DeviceId, Writer
| where ContactTime <= WriteTime and WriteTime - ContactTime <= MaxStageGap
| summarize arg_max(Timestamp, ReportId, DeviceName, ProcessCommandLine, WriteTime, ContactTime, RemoteIP, RemoteUrl) by DeviceId, Writer, ScriptPath
| project Timestamp, ReportId, DeviceId, DeviceName, Writer, ScriptPath, ProcessCommandLine, WriteTime, ContactTime, RemoteIP, RemoteUrl
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbU_jRhD-KyOrJzmVScmHa3VcU4rgaCMdJ3Tk1A-YosWe4AV7191dJ4SQ_vbOrO3YvFzh-vKhUiNQ7N3Z2Zl5nn1mswqUKDDYCU7oC0qjE7QWEq2cSJwFAZm2LoKFkQ751SZGljTgMlRgKmVBuiAKfqvQLKd448hTjg6OxM2JE5f4kyhhDK-Lt7E6wLlM8Lje4d0clbOxuoNFhgZBqku0Tmp17mSB4QB-AHGpw1E26Gz2EjaYLkuE8RjioHG1b1A4TOOgszyUOX7gfKT6HcI4KPUCjc0wz4d4g3EQ0epyYbPubVHn1Q0k_YFeENIq7bAo3TKsE5qkAxAq7U9MlHRSOMqpCfGTklQgsmQ_VCQk-xPv_1i4jArkdM4hhjRnqO7hj3EQ7soB5RTshqdi6_ZsJ6bP6a88EscmjtXZ17txPAx3d0o7uptfWPrHuytLf3i3sLNBs3iXFtq7rwac1SiCtma6KCjo91Lh4OnkuvD8PBHjChMHU0LHOlGUEXzEUhs3SSNoC9E-cekj-IUpY8afLUbUK8FTgfG2V1oquJYqHUul0BCWCuhTb8Motzzi0ZdwqW_3kE_sr0emvumjJP4Fht1L4WVkqpc8ItS4pZN1JhEudEYW52TCtGIa8f6HOk_ReHwjqMd5tElrsHHeAt9h_GW4emtmzXhDnVgNQKtHHvvrOkpu1sP34459_sR1b1v3zXri8yyJPqBbaHP9T_JoX9M2fuykSrgyD9n0InQfispHLOhxcvy3kNmvdf0-HnyUa9_t0yeTfwakDpieK655BwDH3b1tPTR8AI6t6MAbeUvrzOV5IW7CP5GYWlgeS0WPZvdyfDKzAVwsnyXfX9a751Tti0KlxmqqHA-wlgpiFLXXA3TIrZk6MKR6oXIt6CRDKRxtr3YINaYuPZeGLM2mp4edRkXA2kRdve3mjRYNoBDXdZuvmTurclD1CeE7QUNrsvcy2d0HYEbCEXno_cVAbHadGV34UC2rpb9GGFIsTCpe7zLh6I1qwPFTRCLPYSFdRid2JucIhVTeUM8ARZKBdVgOYeIoUJdkWFfhgqaIq10xGsczJBsoh9Qh4Ru4HJYZwWgFuZUOhIVX03dHx6_i-Pb2zZvRyJtxBk10ZBT5WHTlwGC-pAPFR4J35EsRaOPTBr5ADWEPkhwF3YnQVrmjkwu3aDQYvbBDwlHkaAhol_Nda9KDxweJKV-xCHQfgCE3q1XHo_Wa912tOrat163L_7nx3-fGzCDps0qWE3VU5xTsfLsdBR6puch_1pWhodFwuwH9BOdI1VryZVsvWirsU9kvteHRRnD2VMoSYzQrSSGdwSkmme8G5O80mI5G269pajra_o68b4-CM1IcTGg1XRcwrTub9Q7VTJoarRTLXC_JgtJccEOtoaWi1rPUM5XghZyoqKhIrO9p85tBKluysrJtU820ZUrDEY8W3V1QFC1X0FIVS3qZk_WF1o6mRVly2RMqbK71NciUQpKJyN8Sx3rMZIkll0QIaqbgfdTUWDJ7mHZ0fyI3xMGGkZRKx2hGiB275QHOJPdWX5LTVTPKjZ8qdEQUJH3fGE_SQ4l5SparoG0Y_oQ2j2vC1-5RZvSTyZkK12frPwCp3hKLjA0AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Package-manager and bootstrap scripts that download, write and run a helper are the benign source; review each distinct `RemoteUrl` once and allowlist approved hosts.

---

## Query 13: Script-related copy of secret files into `ProgramData` or `Temp`

**Purpose:** Detects `cmd.exe copy`, `xcopy` or PowerShell `Copy-Item` launched by a script host or PowerShell (directly, or through `cmd.exe`) that copies a **cloud credential file** (`.aws\credentials`, `.azure\...tokens`), an **SSH private key** (`.ssh\id_*`) or **PowerShell history** (`ConsoleHost_history.txt`) into `ProgramData` or a `Temp` path. This is the staging of developer and cloud secrets described for the collector revisions. A command line is intent, not proof of a successful copy. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1552.001, T1552.004, T1552.003, T1074.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Script-related secret file copy {{SourcePath}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the account and any backup job are authorized to copy the file, then inspect the destination contents and whether the credential was used afterwards. Confirm the copy succeeded before assuming exposure; check for egress (Query 14) and other staging (Query 9)."
adaptation_notes: "Single-table, row-level with regex path extraction; scheduled (1H). Tested live (0 rows) and proven with a synthetic positive/negative covering cmd copy, Copy-Item and the cmd-under-script-host chain. Only unquoted source and destination tokens are parsed, so quoted paths with spaces are missed. Allowlist approved backup accounts (AccountSid) after owner review; none is included."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "xcopy.exe")
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe") or (InitiatingProcessFileName =~ "cmd.exe" and InitiatingProcessParentFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe"))
| extend SourcePath = coalesce(extract(@"(?i)\b(?:copy|xcopy)(?:\.exe)?\s+""?([^""\s]+)""?\s+""?[^""\s]+", 1, ProcessCommandLine), extract(@"(?i)\bCopy-Item\s+(?:-Path\s+)?""?([^""\s]+)""?\s+-Destination\s+", 1, ProcessCommandLine))
| extend DestinationPath = coalesce(extract(@"(?i)\b(?:copy|xcopy)(?:\.exe)?\s+""?[^""\s]+""?\s+""?([^""\s]+)", 1, ProcessCommandLine), extract(@"(?i)\bCopy-Item\s+(?:-Path\s+)?""?[^""\s]+""?\s+-Destination\s+""?([^""\s]+)", 1, ProcessCommandLine))
| where SourcePath matches regex @"(?i)\\\.(aws|azure)\\.*(credentials|config|tokens|accessTokens\.json)$" or SourcePath matches regex @"(?i)\\\.ssh\\id_(rsa|dsa|ecdsa|ed25519)$" or SourcePath endswith @"\ConsoleHost_history.txt"
| where DestinationPath has_any ("ProgramData", "Temp")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, SourcePath, DestinationPath, ProcessCommandLine, AccountSid, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XXVPjNhT9K3c8fbC7xkO2SztLh7IMdAdmdju0yRumjLBvYoFtuZJMEiD723sk58MboN0H3loGiD7vuTr36F7lIahFxcF-MMy0bOyO5lJYzilTzZzUmAxnmi2NZcmGZG0VnWs10aI6EVaQ0jTiqgni4K-W9XzEMwtTJ3wnM8a6jI359Y5ra9L6kaYFa4aNCRsrVX1lZcVhRL-QmKhwUESbNUeZWzCaN0wHB5QGS1PHmp1vabBZ-RF-_YYDwOwXCtMgq_KEZ5wGMbY1asraFFyWvbGpKTa9mTtm1-3Bn9XSSmHh6RJ4G2VqPFkbO9n2wD9DR4648GWYgy_UOwqJOn_q07nQIPbVPfM0IIwMzKFqNeIobEEHEISABDIOMalFZsMPaRAeyihNr8PDfcfjo2czQi9NnbXoME3NG0QrOAwv_nSf6F--ifzIeqo345wZxLSKtqoqnPyTrDmK6SnqMcB2zixXzhRAd5yjrg3clzF3Tpz6auEE1vnwEmafid6m16DjqzP3ydjy-TXpeA7zKRnf7kPvvvR0UgmbFcgUmic8o7V37icJxdQ8ivtWsx9Jvg-RWnKIWIrSPGaqHsvJo1W3XGNZ5vBGvoOlN0bV0Xe4Crg334hmTOE-ZX4VaiMec_xx5v_nb_f2Bu-fMYdIm6lE44M7_rGqjSr5VBl7VUhjlZ4ndmb72WdbFoUwV6Keu4vYy5LdHXN58qssI02tEK7GzsMuYZ7lfrbR6oYzSyOkR2NF1cT0BzdK27M8ptXKVcvd_bh3hnjbp-diFyPBZqqt7VDC0ItpKP63pIO0r9uSgehzDBB98rfw3tAyfflCEtOsqyeazl36Gbr0Q2vFUinaGoHM6XpOgjprVID4rR1hLjWMlzCICVto1U6KFVKEAWEdnoQkBGWlalHH1hLzNYzCBCpM057yYkq8KKGZJOnkhwsmahoOTxEMeYeaQ7eMqHaagqKiLb-W8qDwBc1Ez1ZO4WsnNYhSQiMshyRwBiZEfQLOXfnN-Y5L1bD2RaA7UleSDeYcU9egbezZcFyXJfhBT0MdBgExCR1h2IeeSsTeYcAZnD0m6M-pDTD4Be-tv3TjtvRB8ztLBhGaTVtat_OetSKtpiZB7JEAtR1JWz7zfOg9G7qnxMPDRqSLBakaIxsJLxYre_-L6b8pprFmPCHrbH5Wf5Z1a9kE-z_uxoEzr-9EeQr1YGiQ7C6FMsRhtLRzqKTiXLbVSkHHoHgCrjBxvA7MkfcGSyppNY84K2oJPFi8CEaDvb23ye7uANOr9rte-wff3v3pnV9ziaTHjgRUC867l6pxWK5-6cpTJ7r06ml29eBaZLdtQzfqmpBASbS2UFreg2wE0ovZ7XKSil2rBqmmcTXADeebhI61nm3jLaOMYH4ZrI0yp8JQa2BbjEHdVOgccet75wF9fLAH14QRcThlTFs5ofCsUQYS_plwi7JbrweeIGyGwt_dK58G7yLvgPLwK4EtJ99HLpzOFzs_4bF0JcQzdPGwHHXvehD2WWQFNLRefJZ_lFzmWPkQrMrc-ssEmguIwRwZw_iKYXXLi8vF303CtOy9DAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A backup or profile-migration job copying developer configuration is the usual benign source.

---

## Query 14: Credential staging followed by HTTPS egress from the same process

**Purpose:** Correlates the staging in Query 9 (three or more credential-store categories created by one interpreter process in one directory) with a **successful port-443 connection by the same process within ten minutes**. It ties local collection to a likely upload without relying on the collector's name or URL. A temporal match does not prove the staged files were sent. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1048.002, T1030, T1074.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "Credential staging then HTTPS egress to {{RemoteUrl}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Confirm the collector, the staging directory and the remote recipient are authorized, then inspect the staged contents and any traffic evidence. Temporal contact alone does not prove file upload; check the destination against Query 2 and proxy logs."
adaptation_notes: "Join across network and file tables with a 10-minute window; scheduled (1H), not NRT. Tested live (0 rows) and proven with a synthetic positive/negative covering a late connection, a non-443 connection, two categories only and a different process. A process that stages and then connects is required to be the same process (InitiatingProcessUniqueId), so an upload from a child process is missed. Severity is Low because the staging half (Query 9) is the higher-fidelity signal. Allowlist approved staging directories and egress hosts after owner review; none is included."
-->

```kql
let StagingWindow = 10m;
let MinimumStagingCategories = 3;
let MaximumEgressDelay = 10m;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess" and RemotePort == 443
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| join kind=inner (
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType == "FileCreated"
    | where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe")
    | where FolderPath has_any ("ProgramData", "Temp")
    | where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
    | extend Directory=tolower(FolderPath)
    | extend Category=case(FileName in~ ("Login Data", "Cookies", "Web Data"), "browser", FileName in~ ("id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"), "private_key", FileName in~ ("accessTokens.json", "msal_token_cache.json"), "cloud_tokens", FileName =~ "ConsoleHost_history.txt", "history", "")
    | where isnotempty(Category)
    | summarize Categories=make_set(Category), Files=make_set(FileName,20), LastStagingTime=max(Timestamp) by DeviceId, InitiatingProcessUniqueId, Directory, Window=bin(Timestamp,StagingWindow)
    | where array_length(Categories) >= MinimumStagingCategories
) on DeviceId, InitiatingProcessUniqueId
| where Timestamp >= LastStagingTime and Timestamp <= LastStagingTime + MaximumEgressDelay
| summarize arg_max(Timestamp, ReportId, DeviceName, LastStagingTime, Categories, Files) by DeviceId, InitiatingProcessUniqueId, Directory, RemoteUrl, RemoteIP, RemotePort
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, Directory, RemoteUrl, RemoteIP, RemotePort, LastStagingTime, Categories, Files
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-Vw56mY2phpOm25rOA4qkRQO0RdY46ENdGAx1tlhTpEdSsVXP_dt3R0mW7f5Ase1hD8tDLJLHj3ffHT_eJjGiwOQ8uXCYoQlKaPBBzJWZw8xqbVeYwV0FL8bj6xvAuUPvYeZsASFH8LQXls5Kmk3S5I8SXTXGdSA8jQFuaqC3ymR2BSM4GRZPJoZXXimjirJoDC5EwLl1Cj0ZPWxNxJpNnsUjL1GLaodwifdK4msMK-sWz-7JbT8xf8IqR4dAeOiDsmYaVIG9PvwGYm57J3m_s3kq2WBcLRFGI5gkF9YYjHM3peRgJgkIk8EbLGzAa-sC252dPdw7xhtaKpah6tXuXGX9uGdv4cooIjSQR9c1R7dGEUdkyTgfrDKwIG5Gik530JsYoL8a7bnS2EbGs98T3b7dcYSMRykmorNJcmj6mZds-5ozq8wn8ipZeenUMgxwjZMkJTB5PLGkMnE-R6335lY-r0dHrj23OkN3LUIOufBTYSo-hM6eO1FciiDq_WPi8LO9_5T1GosqFGnPpXKUdOuqUbBc6K7XuXZs25RoNZLCY--YoZeWyhg63y-sXVA114O3eNcs9Xl45-zKo-O1YxiVTZ1vIOgbZbY_yk4fPTp5vBvHtYi4dOqe3JsusPoSqogVPbYLNH7wwVtTQxRe6Gng2akUMsdmKSJKbcusXvQHkKNP9W3xVuML68M0V54ZHIR1qGGbiXrwrfy1jO4sfFkUwqmPCJ0ejAqxwKnH0JnX3uyttM6lp0NafCl8aGRlTDeEzNY9_iBRK5Z9lrK2cFL4aqWkXW2kUMvX6E6ZDig9kLajIIVzoppqNPOQ97pY6K6Ovip8E9MHa77Ht06Cdt4w8FHc8VJ0Br9-bvDjFxSWsbs0CDefHtCXkiAuSQwjQbUGM-_H0OleApts_S3ia_W9dbr9vLpO9ySZnaW35wOZwzdcPHb2Xzn7e2KmB9GVGi-xVkuSY35mrXPEdKCnLj6gzVNL6vE7P57wGHohd4hgHRSWkix37_IDvlg00T2WshZ05tYavu8B3dIh_W8fZQbmpayNrA8rRcIrKM1RFmalBubrAT1uIHfPIEMeP_BxJ-GRHkKhTEkxDOAqQGBXtJXUOUjqGBqAYOkQrRaoKyiX2oos7rdlACKg4qDZis5oNln3gwduRjj02zcvB_AUWCqsI-BCBJlDZukkEhD26B53BBIDMyYcVnwrPLHFe6VGYegsX-pAugMf0Vlg7R1QYoRGF8Yq6K-0PgRtDnseimez2VXFdls3QZtNV1rbbQv8f8r_gymfOaRrbmR1ZV7VoSTnPw3TJFJ4L_QLWzqaOhkMmyze4D06FSpuZu2qzW37DtHsszX5EJyIeU6TQgWHY5R51BOCepeMT4ZnvwyGw1Napu-Hw_r35zOaO0nek0CgtEVBDQZmdcfmY8GYmXLFIVPpQfHskht1nldcLE36kWqpiA9Sb1LwkuhnLc_SuqSV8UvWyz0eqQIC95kRiZsximg2UxKosKkMJQ5g3OaEbQVtFzpW2GFuOCFN3p8ANRRyEY_JuF81kSRqVQV5EJrCP41H0uZ1RcU0j1niug_VJc4Uy3Tk492mmeVuluh5Rd2KMrgzvsqeK9QZWW6SVvLJbPe5pRz7p55aheQ8uBK377d_AZhj-6r2DAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Backup tooling that collects several credential stores and then syncs to a cloud service is the main benign source.

---

## Query 15: Numbered, ordered POST parts from a script host to one host (hunt only)

**Purpose:** Detects the collector's **chunked upload shape**: three or more HTTP POSTs with a non-empty body from one script-host or PowerShell process to the same host and path template, differing only by an incrementing part number (`?h=<host>_p<n>`, `?h=<host>_B64_<label>_p<n>`, or `part=<n>`), in strictly increasing time order within ten minutes. Chunking is a distinctive trait of this campaign's uploader. It needs HTTP-inspection events, which most script-host traffic does not generate, so this ships as a hunt. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1030, T1048.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Depends on DeviceNetworkEvents HttpConnectionInspected rows from script hosts. In the test tenant HttpConnectionInspected exists tenant-wide (thousands of rows) but none came from wscript, cscript or powershell, so the sensor path could not be shown live and the rule would never see its input. The predicate itself was proven with a synthetic positive/negative (three ordered parts matched; two parts, GET requests and out-of-order parts did not). Uses serialize/prev, which custom detections do not support in this form. Promote only after confirming script-host HTTP inspection in your environment."
-->

```kql
let PartWindow = 10m;
let MinimumParts = 3;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "HttpConnectionInspected"
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe")
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| extend Request=parse_json(AdditionalFields)
| where tostring(Request.method) =~ "POST" and tolong(Request.request_body_len) > 0
| extend Uri=tostring(Request.uri), Host=tolower(tostring(Request.host))
| extend Part=tolong(extract(@"(?i)(?:_p|[?&]part=)(\d+)", 1, Uri))
| where isnotnull(Part) and isnotempty(Host) and isnotempty(RemoteIP)
| extend UriTemplate=replace_regex(Uri, @"(?i)(_p|[?&]part=)\d+", @"\1{part}"), Window=bin(Timestamp, PartWindow)
| summarize FirstTime=min(Timestamp), arg_max(Timestamp, ReportId, DeviceName, Uri) by DeviceId, InitiatingProcessUniqueId, Host, RemoteIP, UriTemplate, Window, Part
| sort by DeviceId asc, InitiatingProcessUniqueId asc, Host asc, RemoteIP asc, UriTemplate asc, Window asc, Part asc
| serialize
| extend SameGroup=DeviceId == prev(DeviceId) and InitiatingProcessUniqueId == prev(InitiatingProcessUniqueId) and Host == prev(Host) and RemoteIP == prev(RemoteIP) and UriTemplate == prev(UriTemplate) and Window == prev(Window)
| extend BadOrder=SameGroup and FirstTime <= prev(FirstTime)
| summarize PartCount=count(), BadOrders=countif(BadOrder), arg_max(Timestamp, ReportId, DeviceName, Uri) by DeviceId, InitiatingProcessUniqueId, Host, RemoteIP, UriTemplate, Window
| where PartCount >= MinimumParts and BadOrders == 0
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, Host, RemoteIP, UriTemplate, Window, PartCount, Uri
| order by Timestamp desc
```

**Expected results:** 0 rows. Multipart backup or telemetry clients are the benign source; the numbered-part pattern from a script host is rare.

---

## General Tuning Notes

1. **IOC freshness.** Queries 1 and 2 use version-specific names, hashes and a mixed-use domain. Operators rotate them, and the agentic revision cadence (seven script versions in under two hours) suggests the next wave will not reuse `zz9911`. Refresh from current Microsoft Defender Threat Intelligence or a TI indicator table before relying on a clean result, and keep the behavioral Queries 3 to 15 as the durable layer.
2. **Telemetry baselines.** Before trusting a zero, baseline the event types each hunt depends on in your environment: `FileCreated` under the Startup folder (Queries 3, 4), script-host parent/child process events (Queries 4 to 8), initiator `VersionInfo` fields (Query 3), `cmdkey.exe` starts (Query 7), browser-profile command lines (Query 8) and script-host file creations in `ProgramData` / `Temp` (Query 9). Each hunt was also proven with a synthetic positive and negative `datatable` so a zero means the predicate can match.
3. **Promoting to custom detections.** Queries 3 to 14 are `cd_ready: true` on a 1-hour schedule (Query 15 is hunt-only); the detection form replaces `Timestamp > ago(30d)` with `ingestion_time() > ago(1h)` and removes `order by`. The Detection Wizard links under each query are generated from these hunts. Review entities and alert text, then save; nothing is deployed by the links. **False-positive rates against real activity were not measured**; add allowlists (approved updater hashes, Startup script paths, launcher hashes, DLL paths, accounts, staging directories) only after owner review.
4. **Reviewed and deliberately not included.** All 17 Perception detections were evaluated. Thirteen are covered by Queries 3 to 15 (the Startup, script-host, DLL, credential, staging and exfiltration behaviors). Four were excluded: (a) **PowerShell remote retrieval with inline execution** (download cradle) is generic and not how this campaign ran its downloader (VBScript saves a file, then it is executed; Query 12 covers that); (b) **multi-category reconnaissance from a script root** (`whoami`, `ipconfig`, `systeminfo`, `reg query`) is low-fidelity and common in administration tooling; (c) **PowerShell local-file HTTPS upload intent** targets a PowerShell uploader, while the source describes VBScript uploading; (d) **script-interpreter browser-store reads from `DeviceEvents` `SensitiveFileRead`**: that action type records reads of sensitivity-labeled content, and in the test tenant no row involved a browser credential store, so the predicate could not match its subject. Re-add (a) to (c) only if a variant is observed.
5. **Source alert pivots.** The source lists these Microsoft Defender alert titles as investigation pivots, not family attribution: "Suspicious DPAPI Activity", "An uncommon file was created and added to startup folder", "Suspicious process executed PowerShell command", "An active 'Wacatac' malware was blocked", "Possible initial access from an emerging threat", "Suspected script execution related to SocGholish/FakeUpdates malware", "Command and Control behavior was blocked", "Network Protection blocked a potential C2 connection", "Potential human-operated malicious activity", "Compromised device (attack disruption)" and "Compromised account conducting hands-on-keyboard attack". Review them alongside the hunts.
6. **If a hit is confirmed.** Isolate the device after preserving evidence, scope every account and credential reachable from the device (browser sessions, Windows credentials, cloud/developer secrets, SSH keys, VPN and remote-access settings), rotate and revoke from a clean device, remove Startup, `ProgramData` and Group Policy Startup-directory persistence only after evidence preservation, and suspend the updater until verified vendor recovery guidance exists. Reinstalling SerDia alone does not remove persistence.
7. **Source analysis limits.** The source describes collection targets and configured uploads, not confirmed theft, and does not confirm compromise of the exact update PHP route or attribution to a named actor.

---

## References

- Microsoft Threat Intelligence — Activity Profile: *Agentic offensive framework used in supply chain attack to deliver credential-stealing malware to hundreds of organizations* (Defender TI catalog; public URL not supplied)
- MITRE ATT&CK — [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/), [T1547.001 Startup Folder](https://attack.mitre.org/techniques/T1547/001/), [T1218.011 Rundll32](https://attack.mitre.org/techniques/T1218/011/), [T1555.003 Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/), [T1074.001 Local Data Staging](https://attack.mitre.org/techniques/T1074/001/)
- Companion files: [`queries/threat-intelligence/2026-12/artex_ai_agent_pentest_framework.md`](./artex_ai_agent_pentest_framework.md) (the ARTEX framework this activity is compared with), [`queries/threat-intelligence/2026-03/npm_supply_chain_attack.md`](../2026-03/npm_supply_chain_attack.md) (software supply chain hunting pattern)
