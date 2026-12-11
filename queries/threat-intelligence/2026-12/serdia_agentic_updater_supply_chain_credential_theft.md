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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WYY8bNRD9K6MVEjlpE11QC-qhAlHC6SJxqHABPnSrymfPZn3s2ovtTS5N8t95drK5lLYgPvANKXIcz3hm_N4bO9vMiIazq-yXVonAbmidXmpDXjrdBmprIblhEwhroWISdT3sPDtPd0G40LVU2lqxy_Lsj47dZsGPAdFmvNKSr3XN36-w2xdmR-uKHSPOkn3Q1rwNuuHBBX1DYmkH4-riyWcio8Ni0zK9fElFFuNMHaM-VWRPbtcp8ysRKmKj_Fpj8h0cilstnfW2DEXxmzbKrn1RpHLplk1XFK-cXTrR9Ktd-4molfDIfvSeiSDe80NRPwI7akSQFXtyvOTHWMDgW31RFKPB6t7vVve8e_D48G7ty13rx7t7EXayURefnUebGx20CEAH6SR7_yswBghzU9qYacYHRrAUy3orzIYGRdYl1oosp37uiuyCrPvbgFhRnQyp-n8MdkadNzZw04bN4MDvXCVr6-wDy0ALEOqDaNqcfubWujBXOfWe_SwmzU_g5Wdw5x_W_OT2gWlqm0YY9YM2H7N-Gr2PON_dTMbQr-vec0wqDjiXJ0FRTGsBDI640NrpGIGEIX5k2QVxX3PfNYMRqM8JI2obPfg0xCkkgBEiwAgZYIxCQE8ES9OrkzCT1P69ike0qLQHTalTFdd6hY4ctnXnh20ExAc2ElUGbsmWyUvaBvQ12rMa9meTlUC3A1xSFroG6QjWosXIxuUNSXAs9NJQCWwpXiAjmpCsGWg49l0dYhHv2FlyKHsEcEXNLix0qM_uGoAIPZ0ukiN4223P-n4fE263T8LZ7_tQ_xP1HxFVOsZFbuRmbm616QL77OrLyzzD0dmtRH1jO4el8ejyyMQdo3gdNqChYaW7pqdoihqX1kXDoeXqiYztBnujg-MFy8poJEO419liPH7xfHR5-QXMi_HzZ19hPs7eoC0ZR8cTpFgd3gW4Z1NrSu2ahEyPBk5i14ZVAkR0ocJT9g4_QZk2uJfq-i9SA93Yb6K1jffXGRnYdpRIDLautKxgijKM97xk-CjSYUQzm2DXpkQFXetxLtGckUUlvkEHJyHy1-CM5e8p1TGBtEDWhPz8LJ_jKId3-JCeYXOHTfHOTmyKtmURCwXXNtmPBUZ1ceR3pXlNP-FV1qj62fBF9DzFODhHxpEc9M241JGlhO_r7XE1vsGA-1bIChftyXmurjXXCp7b7Mb69JKcXv30Yw_F-In3jH8DwXW8f7P_E_B66gdrCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW7bRhD9lQEvpQpZkNC6QQW4rmEniIA6cGvdTCdYL0fiBOQuu7sULcvKt_ctRVlK4N5yjKCDtDvzZua9mdlNYlTFyTR5-1iX1rGjUjVGF-xJ0W1QLjT1iWMvOZtAXjupQzJM_m3Yref8GOB5xSvRfOOsZu_frmDnM_NMbcGOScySfRBrPgWpOB3QH6SWNp0Ug4PNhY4G83XNdHZGWdJDXTpWgfMsOVi-k5I_IF_AfqE0S9pdQiN-5CwZwlUfHxyFmBkJogKy6cFfkM6-wI374nd-0Q2lscnptoO7UaGgs3jmlA7pn1mSnssAhsl5eqdOnu6nGT53H-NJlrksM_c_x5OOP7pm08R_iLx0qvIvN039mtsoPZ-uHvzz6oGfP3t8-bn1i8EgFjgZ0p4cW1XK5H-J4aMyxRsbuKrDOj1k_vr9TrVZ3t3Wzn5mHWgOjXxQVT2kf7i2LszyIe0t978ibcMjZl7Lafj_jKN7XFPyFe-kgvJdDwXE9-RlaU7EnAQnyyUyzkE66yZaTelIbbKOjrQmH_mE9cOajrWkVqCc6vuW6qijmNjM--7u1Tlo0ytDuThkZN16RPNCPKijwrYUCiZtKxBWiUfAps7RpO4nD_B1aVXuySlDKnSWBi1DpV1aMyQwQxJIld6SVqEbsZxLWWGSYAyPVkmsYYHa1J6JEV2QLhmQGMKmDDGPJ3aWnG39CFyqkl2YSyjjEO-T7-vdbA4qbbf7yc5jdj08WQOrg67b7R7yhz7fR5-FYyxLo9czcy2mCeyT6W_jYSIGaa1U-d42DkeT0bgn_pYRUcIarFecS1PtFblEIUsUjIsbdl48NpSO41RJcDxnXRhBKIDdJfPJ6a9vRuPxBNfzyfj0d_w-Te4xegx2Kqw2zndrF-bJpTULcVVHyTctZFuDNyFy01EgXYGqCYV18gQyOvLiga1UhBth8H0dd0kE60G0RbF4PiJMW4guqPGooOMQGNKzn6PJXIXtEbcV3F0M16oXGXb9A6p7USn9Oz5D9MtgRFeWsNpIed9gqVeqFC22QVvsIi_QD1-VV1rd5Qu9reEoFMzA-hUvJG6ujpi7TX8a3ybwdK10gfRejGf5O-Eyh-UmeW99-LB7Sg_jlGwhtL_wnvFQBtfw9n77H606zaxyBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-Kwc9OYDq2mhTYCk6IEtSxMAaZLOBPtRFwVJn6zaJ1EjKiuq6v70fJSu2uxbby94G2DDNu_t4_L674zYxquTkIplrJ1Wg3PpAhaqNztlTLlnGJiVjzRMxgZ3SQTZM97ZhN8-5KJI0-atm1y74IQDlmjei-d5Zzd7fbNgEvzSfqcnZMYlZsw9izYcgJY_O6GdSazua5mcHn0sdHRZtxfTqFS2TPdSVYxU4WyYHz9dS8B1yB-wXGi2TKubkY05jfuBlkiK6anze_zs6YmYkiArIZg_-LVLjOy4OMPp44whpSM6WpTLZr2KYcuU_qKKIMG_FZLaZh7bYw9x2bP4LBPjeWTM7EL5MyLp_OO7mgXUdybu3hei2P_KXtlLenxwp3tjAZRXaUa_WLOuslbN_sA60gDY-qLJK6XeurAuzLKXBc1hFutJHCdLvpPa4F4OOVYzySoz5oQ7fMZ0A_806v72cpigdbWsT5pKhKF1d8DX3uuHErjQDrufptE7oKQ1FMpR9Rh9bOqoBuBwVADUSclL71sC_KDIhN2IY2NGpclG3b5ShXpQUeojOoQeariHEDgm4Du4jK20N4atZFcgKHuKOWo-g0prHdNV7lGg2ik0afzxaNkRJ7Yrw0bbEuhTPFwQeEdZ597fypJWhzHYpePA_pkvSBWPTsa-LDu4TO0vONn4McpGOCwsJxQ8GRzawc5QsrrLdHopntxtw_lfpP1Jp5Rij2eh2Zt6IqQP75OLFJE26Qb5Rxa2tHbam48leiTlv2EloIUPJmdTlINEVZu_aurbTZ8XG881G-ShYmpQSHC9Y50ZwGvDeJYvp-Yvn48nkGcyL6eT8J6ynR-vz5D0alHFd3C_jrJ_5CE1A0kpceUpzf_-ObQENqm9zso2JGtQht04-HWqOBx3TCGNAtq_iXIuYvQ2-up8nvkPt-cM4IaRTWfBDOlfxsRrTtfhoqcWjnCrIs0G0ykoxMLhumtEKog0VEBV7iXDWf8Z529Vap1h_CaS6FhOfsj5K0TwoF-qKVrbI4Dv6Da-p4Ol99uT5WVQReJAEtEuceh1N77b73fhMgrU3SucYjI_Os-y1cJHBc5vcoi3v-hf-0HzJDlXgL71nvNnB1bx7v_sKhUjYbwkIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227bRhD9lQGfKJcWrKROYxdualgJIsAJ3ERvohKsyZG4NbnL7i4lU6ry7T3Li6Q0FyBAH6sHgbucPTNzzswst4ESBQeXwfvEyNJRpq0jqVb6gS0JGt_eEj-W2jhymdHVMiNTqTTPnz6hhdEFTNZGOnGfM5XCZUEU_FWxqaf86AA65pVM-M7ohK19uWLlbKz-pnXGhuFlydZJrT46WXA4oN9ILHU4ygYHm-vEG0zrkunqiuKgg7oxLByncXCwfCVzfotU6OoT7Pogh_zIx1YTJZ0UDq47pP0xqT5RGAdr2_DQnouAlBxvDEgbCr8N0vhOirS1JqHSLz3eCQMeftBvQwk4ZSCO8_wOVNOV3zAiceHvcRC-kINwJk4388sYv9mHKI5NHKv5yYs4HoKLgYcdRdQzqIsC4d1KxUd099CZsB-Fqn1gsF8aUYyFE21g12V5WEy5KBHeAeFLeCqESzJUk-ElP1IXaxvUDNoEND9BsPZk9gH_kd-Z_3SsmbRKO_hxddjW0yRtHJZG_8mJoymqxzpRlBG9Y1-qkzSi3rJ_8lxHfX5fYyH6dm185dX3D34uMXrCVDmPuVUU9dx0hkPslo4LlXJRKVCV0n2NxrJHHRmm0sA-r30B9p3YFdoAG8JRIvIcLau6fgXKAmjeHelF18pwxoaOJI2ok9PjejGjVi7k8nloNyir41KIN5uLi9EIGtyzX6TPfvaCRu8qReG90WvL5vSBa6ie6BUmAmWcl2wGtJYu05WjlEtUs3eECF3GTYB-GA3pmpKckYlhW-UYR5Y2bDR51CHYFDkbN5Uu__fcMv5MP566sdVMqe22U363896w3BfFbtcj_i_QfyXQwjBuAZXUE_VGqsqxDS6fnUWBVI7NSuSvdWWwNRqeddS_Z0QgXQ3eC05lVfSa3GDML7WpG0EWrCy_XAnrFYqCQjrDU04yJeENeLNgOnoyej48G43wejo6Pz8fnp09DeZoQCRZFEiH0_ZKgXlwo9VCmmKfmx_X_rlV2SfeKYx2JlGBFSM3jJECI6-iKPx46043u43GELarvR5wgUlgm5VIEl3hFiSxWKBcOAWXfUE0124imoJINQ5g7PkhtwKs4RQTRYp8L9evlGv9QAuUBYbfEk6hWQnZwj_8BUwXg8Zhr7R12ieB3FfguTWS8PHL6fOBl8yjuxocSz_MGn5m227XX7-g643wpPDeeJK-kpynsNwGr9EDb9sPiUNrBTtIbq-tZXwLOFPxbr77BxenGgRwCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WYW_bNhD9KwdhH2RAcZNi2QcDaRckLWpgKYJFwDDEacFRZ4ubRGokZUV13N--R8mS3HXZsA_7NiAIJPH47t57vKN3kRYlR4voTlpV-ZPcOE9ObDk7kZYz1l6JgljXJVvhldFREv1es21TfvTYds1bJfnWGsnOvdki3q30EzU5WyalN-zCpo9elRzP6BWJjYnP8tkUcylDQNpWTBcXtIoOUFeWhedsFU2Rb1XB71EsYD9TvIpkmf3G7ZwfeRUl2Gl5078coS-1AgGPQg64fwZpXMd7QpHHH2ZkLMXPg1x8pq6OPpqEzr7OeCssVPmXeY8oxF9lG1l3CQfBTFni9QelmUrhZc6OoAg_0verKH6tZvHrxYen1crNXhTKebzdL_D28PTNbOD5ZaJRzuey5MIhrDsMfxv0Ueg2UL6t0_TnnuxPSt9d3X7JUzltPJeVb-P-UC2zbrWy5leWnlIcIedFWSX0I1fG-mWW0BA5PIXyk_GkJH9RUYITJ02t_Z3CrmetTf7JSPSBrQu-5t630BmhGzxKdTSZRJ3aFINxZhpHV1NT3QgtNmw77Q9iU6cmmkQojV2dYvSCerkIkC6hQtQa7mb0CwKpz05d22bKInvRBkCfW1NvcjoczjmlOZM0RcFdvx32ubGzmZw3qI2mrnedp90sQH0lzDkRMghBDv8A4pBFOWpEO6c304SAkwQrg3FmTfhDVWbLAbwSzjXGZm5OlyQLFhqLri582POJrSELkebQVhRsfap8Mc2mnuRY8FDaccHxbjf4s99DWE273XQw9vsB-H_X_hvX1pahhZbtUt8oXXt20eK70yRS2rPdiuKdqS0-nc1PD0bcMVIo38KFkjNVl4NDVyC3MTYsTOJfdkQQUipvOWWZa4V8QLyP0rPz8_P56em3WA7PL_H8MnpAl4JHWbLOOOvvGhcwjV4rW0IKHswwjWbbiedz4buVoxuwtxh8Re1zY9Un6BK7ugqDKDindLj7UPDokYRMQcBCVLM5pomrwhRrciVzWOHDYIELYfIFbAW8kBuzEJktIpDcHwJqF1bX0LARnQ3HvonCYM5mhnv_XG6ansFoWw8y-hmMCqx8e81rFaZcp8n97vA13MWQ6EbIHPNyDF5mbxUXGSJ30Tsc3Pf974apvaI9jHaXDuSihbc17x_2fwA0dkSYXwgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bRhD8KwuiDxJACzYCB4gLN3XlBBGQBG6tog-WEZzJlXg1ecfeHSUzsvLbO8sPSXbtGH0sUEMweMfl7uzM3JLryKiCo5PoMnG6DAeOcxU4Jc_KJRlZR4kta7JzunF25RlrxymboFVOPljHPoqjvyp29ZTvAhKd81InfOFswt6_WyLUz8w9rTJ2TNos2AdtzZegCx4M6SdSCzs4yoa7mLNEAqZ1yXR6SrOoSzV2LMhm0S7yvc75M-Aj7TcazKK5NqkPbsR3PItiPJoU6W5R2hU7n3Ge7-2tfNau9gBMjEZ7AVi70o_rrHxD1l6dxxsv1BJeB8-XOf22j52USf-J6UI5UPvvkA2HT3DXFHvAXIPue2B6RWxRYPlRG6ZMeQmDV_r2HkN7iZLvJh4j8cEkcPFAqKfDvyhTS8Fx5mzRFXqXLrqrZldXRbv6xanly9V_F9-fq6D2zfdEdKFCkrEnxwu-o59n0eCtHg7enny0C22aBPd_8E17McPf2NpbzV5CrpA6ms389f0Pw_0q2huLtstQD9qDNUkbAkpn_-Qk0BTHyAdVlDH9xqV1YZLG1Ef2VyJDvFU8fgJ6jFOX2MqES42nnnUmjrqrcj7n1lU4ps2BD0Diac9DMSnqLNPMj1gccSEGuBQD0FZOdGm9xDRIKBcWZSB5JOiVOpirQuf1dgCh9Tnw0GAry5CCXXAAYbTSIaMd3zH1hAuCju-YclUZKJXSTY1CbTMEJOERzoHMv66PyqTI_yB6OKJppj1EIhRHF3nOzfDCZOSS5ni6B50LJN_YzINQiUlaNCM6e9i_JDQBhzsmaC_tYvrih9JVImrMqxwWU6mATTlxdaNEkydnZXDPV3mQPF_ZWRIEIyincnZhqkP-xLh_briTairSYL3uPbDZ4HwbWq933tps-vT_O-O_6Iy5Y7zBTVJPzCdtqoB3-snrwziSYm6p8g-2ctg6Gh12Ml_ykp0ONTQuOIUSvf5juGlhndwYb6101mBDSKGD4yknmdGoh4xX0fTo-Ph4dHj4Crdx_epNdI0Zw9I2g9a0_Rjwks-auXbii1ZPtWWw0AunJCymG5XcVqW0r6qQWae_Qso99vmuzJXQ3arScBvLwoBZX8pEbe-UGg9inqNNnAVRQPbVfI6QvfNS4R906iZppw6lFjbtFFpyJ6ckmIeHyvxI8Fpy2_gBUxxGWNDgV_mYojftO-mW6wOhYyl7cF6Jen3I66GIJxyH-pxxyHTH1dW625WPKFD3SSUZ_LMNnqTvNecpItfRB7j1c_sJuDvQ0Qbi-zPvGV90wVW8ud78DcDV8bcqCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bNhD-Kwe9zAZcw86adcngAoGzoAHWIls89KEuDIa6WGwkUiMpO07m_vZ9J8mx3DYF9jhgeYgl3unu-N13H_mYWFVwcppc2si-9Iz_FKJacqDAK_YqJ-05ZRuNyl-E6DyTVpGXzhv4GBsdOcuUGs8a1k0ySP6q2G9mfB8R95xXRvOFyfnXFYKEuf2b1hkjirFIEo2zi2gK7vXpNaml642z_t7nTIvDbFMyTSY0TyTO1DPyp_Nk73ZpDcqLiHjlneYQxO8dNoYkn6k3T9ZBe1PGId_zPBkgkP5yoXRr9iHjPO-srUPWvHVKunB5yv5KxYwyFRbKbiQB8i69Ks5VVM23My7Kg-9MsC5iMW56DSaXaZ-UTbuGr_bxpzUAE54SB4Ay_M93SNOEosul7t6-qK7ntOmTOGoVuDe3hL8vsfnNLY2lfeVT5-7Q2ublPd-0pr683ni3Duxh-3Ysky58aOPgmXXafUuPjo_HJ0_vta0OW3qzQq2LO948G1ppAWTm7tiG4afgbBOnCCpfRFldaKUzbk11WJ27Km2M4eu4k8_1Zm1wOb9xIS4yI_TeDON9bGK3C0-fgnLPdHSHdG0NVVEobx74qQFTV9mILqRaHvbeg52HjNKECnXHi8AHDlLugW1X_4CORrArv1wU6r43wwxhbotyQH9w6Xy8TAfUEE28-3SzoR3vBvQs0QZ7eg3ovbGpWyP5jbHdBONR0YHhcJOvJ_Sj2ErvPiEOfaeuwwr_XVGDw7RdIFvMoEO-yvmcm0mHjNRqFBEnkKJmlTI0npynKxmjaxl_qVySU8xUFO1D4EC3dRtuvSsIqzkrfBYzzyJ8EDGr43dlstcODtUWlHh9_YZa1hNYj5WarFSTlWomY61TVcvFPlUWk04dvZHyFYneUCmqtDYxw0BDAagwtkL1Q5rhc_AVJTPlTkPUReOBNH65pN70dD7vStj84eHkZDwGFDc8nw-Hw0aqMshMkLbbOpJGW5VZ2h-ATC1AtVOLrJwrgXSmIPNDOsP-WFnC5qs8SikP7B0JKkN0SuXs48zE_JtHUUqPjwft3m47aHdxdhaue05tt7vY_9Pgv0CDW88YeKs3l_ZtU3Ny-tNokBhhxErlb1zlsTQejtq2XssVxcQNelpwaqpi1-8dXWCYujzn-h4BY2Gi5xnrrJYWxPqQzMajVy-Ho9EYZjyPjuvf8fik_j0-PoLtZed5nHyEtLB2RYFDltPmjhLqTPbW-KIBpcnqGjBSuelYJY5QbCZVxczJEZGCE0rfVSVa7nLphAY8DrvKVQl5jwKysaEULZW47UBoB0isUFigBiyaqQKz0GRRvxZ2lddXM0c4qITQK27oHBgsxcdr0e-2Uk5_QZtY36GJvk5VlblTaUuN3-VOR0cNAcSjM4AYDvChdhGWv3rxc1-6Kda4OedbI8JeQ_ThsV2VKx0QewuGG8tPzpfphWGQKzl9TORMftdcTvcTnWzBhnAWcBImp9FXvP24_QeyWTIxxAoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_bNhT9KxdCH2RAMWKs29AUbRckC2JgKbLFb3VR0NS1xJYiNZKyo1jeb9-hFNlu0T7vZYERiLyX9-Ocw8tdYkTFyUUyN4Fd7Rj_aetUYE-CvHSqDmQd-dK6IJtAygQLy0MQLjQ1ra3O2SVZ8nfDrl3wY0Csa94oyTdK8-8bNsEvTUfbkh3jdME-KGs-BVVxOqG3JAqbzsrJ0edSRodFWzO9eUPLJMa5ciwC58vk6DY3KigREPHeWcneR7_3aAZJ_qF0mWyH6qf8yMskQyD57UZtt-x8yVqf7G19OaxOSrrpu7wXoaRKBFkCHMcFP9JvyyR9pyZL_PWI0B2bJq5QU-FE5Q-Wpk7fXcRV92Jy2sah6h8EnuLYZuW7zYq7zx4_7rZ-3dV-1q1E6GSVd9p8mbw4jam8sYGrOrTpQMU875upnf3MMtAC2Psgqjqjv7gGsfM8o9Fz_IpFZYfyshMMsh9j_x3Tla0qYfI_lPme9eH2cgb1uEbzNQ_8gPxeQwGlejphMSN5uviavSjSkTuSUS5I8pWEp8DpVMejip85OzI2ajtXDiVY11IqtD5rPNL1adj1i8mU_oyqp59I2k00CkNNnYt4h4SnUPJwldxrfCs_esV93Bttt2fWkBQerA_ECVqxkNhEFi0aA0E4yp2t-7yO14591MhYISrxygc2EqQHz3pN6dPTq1ezWWw2o-G7qO0UEkK5lyQ1o0iEaTQw8PTEzpKzWz8FC0KzCwsV9LcDQQ7X75AXPVW0242s7_eEmne7o3D2-zHc_6z-16wiPIazke3c3CnTYLInF7-cZ4mKBG-EvrWNw9Zsev5M2QOjIRVa8FVxrppq5PIKGBRADob7Y42wVio4XrAsjUIqBPuQLGY_v_x1en4-Sz7ierPEFGCTcz5Md7gkV9aslat64A7kcK1tC8--DdEEEKueoLxV2_vlvcLIbg27LO4YUO7rONSiuRattiKPsMblQRaIXnAAkXmkJET8VSAHzMRw0ODhIq8KcwYFpQP_LwHtnTCiQHptC_CHeizGtOr5BZ2ASYv6NYFQ-QWRlSzjjI1zrc8lh9FHGrMPmsFMHlSCaxOJQZdA-ZrXKk7FHpQPu-fd-PwBozshSxw-OM_zG8U6h-cuubU-vB8e7-PFS_Yg1l96z3iIg2t4_3H_LzBE-yLkBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-Kwc-yYPi2isyIBmyLktS1MAaZI3foqxgqIvFVSJVkrJiu95v70fJrpW2G7D3-Uk-3n28-76740YYWbE4FbfK6TpQYX0g1xhPD6taen9U2ZzpxrbsbgsuS3p0tiJJrdNBPpRMtQyFSMXHht1qzk8BUJe81IpvnFXs_dWSTfCZ-URtwY5JmwX7oK15H3TFyYh-IbmwybQYHXzOVXSYr2qmszPKxA7qwrEMnGfi4Plal3yNAgD7NyWZqGOiPiY65ifORIrouvVF_29wxczooGVANjvwr5Fa3xFygFFDwwBpn5ytKmny37VhKqR_L8EVYK6tmZnATqKk5Q7p6olVEyu8saVWq974W0f3Dhk8ssmp1-QGDNNZtEWU5NdMJK_0KLmTR-v70wy_uz9Bicgyl2Xm_odXWTau_XSUZQ8ReZp-J8NB-oM7urTNKqaNkIWT1aUMsk9vzlX9rGztjQ0whlXS6z3Lu9Pa2b9YBZpDXR9kVaf0jmvrwixPae-5_4qEp4MUvpdr-q1W_366VxJd6ZqSL7kXDnx3vRmQnafnjUIvaN8lVMrGqIJzDAD63A_GotUg6bmghDToKz2plzKFYp3dLIATJelnZ0AtWYejSG03RmOaF9qDWQoFk9cPJWKPBrMHPhdMyXp9cjKddiLH-1NqTKk_MP0RZ5COU8ote4I85PhjoyGWpELnORuUYHLbjumcVMnSwME3ZYhXrtlZcrb1Y_AmS3ZhrkP5zWZAzD8shh1Tm81Bzu2WrIHlIPZ2u0f_X5b_LstjDGSjVjPzVpsmsBenP01SoWPlS1m-sY2DaTqe7Ei-5SVjUa_AcMW5bqo9-xdYpAvr4sEXmnBW6eB4zqowGhcB6k7Mp5Pjk_FkMsXx_vt48P1S3GPOWGEksbI473c3QsWFNY_aVT1rvV5Rlvi3F7OTQCnbGJxEOppQWKfXDO7gZbCKfR13yQBBWdRqeqSepYiCm2sLFkgVMr4vY7ry8XnSvkCgxTsSm8Q2iPO-qWJIJdEU2jYQtkP8GbGsPqCl2uF9eHK6rhu0x4uuM5Ioq4agL7tcpj-OokIAAt2X_KjjVup4uNvsrPE9Ay1vZaycvzjP8teayxyeG_EG_Xzdv8eHmRFbKOzPvWc8rsE1vL3ffgaaUj7CtwcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X72_bNhD9Vw7CCtiD6sUfuqHpvCxI2tXAEgSNi32IsoKRzjEbidRI2o7jeH_73klypCTt2u7HhwEzElgij8e7e4_v6HVkVMHRbnSKLyqdTdl7Sq0JKg2eFM2sDzEtnQ4srz51usRAmLEhNzeedIji6Lc5u9WErwM85RzoSF2fBnXJP6mSRvSseJGYQ17olE_qHV4u2ASfmFtaztgxaXPJPmhr3gVdcK9PP5C6tL3hrN_a7KdiMFmVTKMRJVHj6sCxCpwlUWv5Sud8LPlo8zv1kqi0S3Z-xnk-4GtOohiry6WftW_LOq92IO0OdILQ3tjARRlWvTqhcdYnZbLuxNjooFVATk2Ib41GgWApflAkhv1p5f9EhRkKFGwuIfYw51D33o9J1NvTfeQU7fXO1NOb890En7NfZSRJXJKY86_3kmTQ29st_fB2ceHxz7fvPf74dumn_WbxHhb626_6ktUwpm3NbFEg6J-14f6Hk2vDq-ZBjPecBpoAHR9UUcb0hkvrwjiLaVuI7ZOUPqZfhDJu9NFixJ0SfCgw2fa91YautMlG2hh2wNIQPvU2gvKWRzL6OVzq2j3kk_jrkKlr-iiJf4Fh91L4PDLVSx4RarSlkw8uVaEXnC7ewURoJTSS_V_ZPGNX4RtTPS6jTVr9O-db4FuMvwzXylpYM7qjTmL6ZM0jj911LSXv1tP3o5Z91Ylr357eN-uIzydJdMxhad3VP8mjA4ttqrHTeSqVecimz0L3oai84QKP45O_hcxBrev38ZCjXPvePr11-UdAaoHpuJKatwBI3O3b04eGD8Dxcxx4p2-wzl2-K9R1708kphaWx1LRodm9HD-YWZ8uVp8k31_Wu0-p2heFisbq5jkfci0VYBTa6yEHltaMDkyZXZrcKpxkKlXA9mYXqAl18Vw6WLq7nt5rNSom0SZ09W03b7SoT4W6qtt8zdzpPCdTnxC5EzS0hn0lk-19gKYQjriCvroYqLtdp84WVahe1LK6RjgoFqdzWR9mKuANNZD4EZHKc1rqMMOJneoFU6FNZWinxCqdkQ9cDmgcEGhIZ1xX4QJT4GpbjMbxlGFD5QAdkr6hy0E5A4xewa0OpDw9mbw8OnmSJDc3z58Ph5WZZNBEB6O4isXOAznOVzhQciRkR7kUkXVV2iQXqAHtU5qzwp2I_TwPOLl0w86Ss0s_AI4qZwegQy53rXEHnipIzuSKBdCrABzcrNctjzYb2Xe9btm22Wxd_s-N_z43po6hzyZdjc1RnVO0--1OHFVILVT-2s4dhoaDnQb0U14wqrWSy7ZdbqlwgLJfWiejjeDsm0wkxllRkkIHxxNOZ1U3gL-zaDIc7jzD1GS48x287wyjcygOp1iN6wJndWfzlUMz1a5GK-MytytYIM2lNNQaWhS1nkXPNEoWSqJqjiKJvmfNbwZtfCnKKrZNNbMtUxqOVGjh7sKq2HKFPapY4mUB6wtrA6ZVWUrZUxQ2t_aKdIaQdKryF-BYh5kisXAJQqCZUuWjpsZK2CO0w_0JbsDBhpFIpWW0ICSOw-qQp1p6a1WSs3UzKo0fFToCBaHvd8bj7JXmPIPlOnoNShzXP7PaMxxtgLDfR2740RTcnDfnmz8AmG_kDo4NAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XXVPjNhT9K3c8fbC7xkO2SztLh7IMdIfMdHdokzdMGWHfxALbciWZJED2t_dITog3QLsPvLUMEH3ee3XO0b3KfVCLioP9YJRp2dgdzaWwnFOmmgWpCRnONFuayJINydoqOtNqqkV1IqwgpWnMVRPEwV8t68WY5xamTvhWZox1GRvz6y3X1qT1A80K1gwbUzZWqvrSyorDiH4hMVXhoIg2a44yt2C8aJgODigNVqaONbvY0mCz8iPi-owDwOwXCtMgq_KE55wGMbY1asbaFFyWvbGZKTa9uTtm1-25H9bSSmER6crxtpeZ8WBt7GTbA__sOnLAhS-7OfhCvaOQqPOnMZ0JDWBfPTIPA2hk-BypVoNHYQs6gCAEJJBxiEktMht-SIPwUEZpehUe7jscHzyaEXpp6qxFh2lq3oCt4DA8_9N9on_xJvIjj1O9GRfMIKY126qqcPLfZM1RTE-9HsPZztBy5UzB6Y4L1LXh92WfOydOfbVwAutieMlnH4nepteA46sz98HYivk14XjO51Mwvj2G3n3p6aQSNiuQKTRPeU6P0bmfJBQz8yDuWs1-JPk-RGrJIWIpSvOQqXoipw9W3XCNZZnzN_YdLL02qo6-w1XAvflGb8YU7lPml6E24iHHH2f-f_52b2_w_hlzYNrMJBof3PGPVW1UyafK2MtCGqv0IrFz288-27IohLkU9cJdxF6W7O6Yy5NfZRlpagW6GrsIu4Q5zP1so9U1Z5bGSI_GiqqJ6Q9ulLbDPKb1ynXL3f24d4Z4O6bnuIuRYDPV1nYkYejFNBT_W9JB2tdtyfDocww8-uRvEb2hVfryhSSmeVdPNJ259DNy6YceFUulaGsQmdPVggR11qgA8Fs7wlxqGC9hEBO20KqdFmtPEQaEdf4kJCEoK1WLOvYoMV_DKEygwjTtKS-mxIsSmkmSTn64YKKm0egUZMhb1By6YbDaaQqKirbiWsmDwhc0Ez1bOYWvndSApYTGWA5J4AxMYH0KzF35zfmWS9Ww9kWgO1JXkg3mHFJXgG3i0XBYlyXwQU9DHQaEmISOMOyppxLcOx8IBmePCfpzaoMb_AL31l-6SVt60vzOkgGEZtOW1u28Y61Iq5lJwD0SoLZjactnng-9Z0P3lLi_34h0uSRVY2Qj4eVybe9_Mf03xTTRjCdknS2G9SdZt5ZNsP_jbhw48_pWlKdQD4YGye5KKCMcRku7gEoqzmVbrRV0DIinwAoTx4_EHPlosKSSVvOYs6KW8AeL58F4sLf3NtndHWB63X7Xa__g27s_vfNrLpD02IGAasF591I1zperX7ry0IkuvXqYXT24EtlN29C1uiIkUBKtLZSWdwAbRHoxu11OUrFr1QDVNK4GuOF8k9Cx1qNtvGWUEcyvyNoocyYMtQa2xQTQzYTOwVs_Ou_Q84M9uCYMxhGUMW3lhMLzRhlI-GfCLcpuvB54CtoMhb-7Vz4N3kU-AOXdrwW2mnwfOTpdLHZxwhPpSohH6Px-Nere9QDsk8gKaOhx8TD_KLnMsfI-cJr_3H0v2SSJYAk5mCNjGF8yrG55ebH8G5li9yC_DAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    identifier: deviceName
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

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XUW_bNhD-Kwe9zMZUw0nTbU3nAUHSogGSImtc9KEuDEY6W4wp0iOp2Krn_vbdkbJlO21RbHvYw_KQiOTx4913x4-XVaJFiclpcm4xR-2lUOC8mEo9hYlRyiwwh7saXg-HN7eAU4vOwcSaEnyB4GgvzK3JaDZJkz8qtPUQl57wFHq4jUDvpc7NAgZw1C9fjDSvXEsty6psDM6Fx6mxEh0ZPd2YiCWbvAxHXqAS9RbhAh9khm_QL4ydvXwgt91I_wmLAi0C4aHz0uixlyV2uvAbiKnpHBXd1uYsY4NhPUcYDGCUnButMczdVhkHM0pA6BzeYmk83hjr2e7k5OnOMU7TUjn3dSe6c5l3w56dhUstiVBPHt1Ejt5pSRyRJePcG6lhRtwMJJ1uoTPSQD8R7ZVUuImMZ78nul27wwgZj1JMROejZN_0kZds-4YzK_Vn8ipZuMzKue_hEkdJSmDZ4cScysS6ApXamVu4Io4OXHtlVI72RvgCCuHGQtd8CJ09taK8EF7E_UPi8NHef8p6xKIKRdpzIS0l3dh64A0Xuu20rh3aNiVaDzLhsHPI0JWhMobW93NjZlTNcfAe75qlLg_vrFk4tLx2CCPzsXUNBH1jlu-O8uNnz46eb8dhLSDOrXwg98YzrL-EKkJFD80MtevdO6MjROmEGnueHWciK7BZCoiZMlUeF90e5OBzvC3OKHxtnB8X0jGDPb_0EbaZiINv5W_D6NbCVWUprPyE0OrBoBQzHDv0rXn0Zmdl41x63KfFK-F8IytDuiFktuzwB4laOe-ylG0KJ4WvVkra1kYKUb4Gd1K3QOmetB0EKawV9Vihnvqi08ZCd3XwVeEb6S4Y_T2-tRK09YaBD-IOl6I1-PWxwY9fUFjGbtMg7HS8R19KgjgnMQwERQ1m3g-h050ENtn6W8RH9X1n1ebz8ibdkWR2lt6eezKHb7h46Oy_cvb3xEwPoq0UXmBUS5JjfmaNtcS0p6cuPKDNU0vq8Ts_nvAcOr6wiGAslIaSnG3f5Sd8sWiifSyzKOjMrdF83z3auUX6vXmUGZiX8k1kXVhIEl5BaQ6yMKkUMF9P6HGDbPsMMuThAx92Eh7pIZRSVxRDDy49eHZFmYw6h4w6hgbAGzpEyRmqGqq5MiIP-03lgQioOWi2ojOaTcb-4ICbEQ793durHpwBS4WxBFwKnxWQGzqJBIQ9esAtgcTAhAmHBd8KR2zx3kyh0HSWq5Qn3YFPaA2w9vYoMUKh9UPp1VdaH4LW-z0PxbNabativY5N0GrVltZ6vQH-P-X_wZRPLNI111l9qa9jKMnpT_00CRQ-CPXaVJamjnr9Jou3-IBW-pqbWbPY5HbzDtHsyyX54K0IeU6TUnqLQ8yKoCcE9SEZHvVPfun1-8e0TN9P-_Hvzyc0d5R8JIHAzJQlNRiYx47NhYLRE2nLfabSveLZJjfoPK_YUJr0J5NzSXyQepOCV0Q_a3mexpKW2s1ZL3d4pArw3GcGJG7GKKLJRGZAhU1lmGEPhpucsK2g7UKFCtvPDSekyfsLoIYim4Vjcu5XdSCJWlVBHvim8I_DkbR5WVMxTUOWuO59fYETyTId-Piwama5myV6rqlbkRq3xpf5K4kqJ8tVwj3Jm_gPTXsxkzVl2Z05ahaSU28rXH9c_wXyhml9-AwAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
