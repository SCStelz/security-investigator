# AI-Assisted Web-Shell Intrusions at Machine Speed — Threat Hunts

**Created:** 2026-12-17  
**Source date:** 2026-12-15  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceFileEvents, DeviceEvents  
**Keywords:** AI-assisted attacks, machine speed, web shell, IIS web shell, w3wp.exe, nginx, apache2, httpd, web-server child process, command burst, PowerShell command diversity, ScriptContent, long scripts, DNS exfiltration, payload-shaped DNS query, csc.exe, compile after delivery, C# privilege escalation, locally compiled executable, WallStreet, EGRESS-OK, DL_FAIL, poc_2fa_bypass, CyberStrikeAI, ARTEX, Spectral, Aoki, GodPotato  
**MITRE:** T1505.003, T1059, T1059.001, T1027.004, T1048, T1020  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Symantec Threat Hunter Team — Machine Speed: AI-Assisted Attacks in the Wild (published 2026-12-15)](https://www.security.com/threat-intelligence/ai-assisted-attacks-machine-speed). The article publication date (2026-12-15) is the source date used here. Detection logic was derived from Microsoft Perception Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

Symantec's Threat Hunter Team describes a 2026 wave of intrusions in which attackers used AI assistance to apply familiar techniques faster and more accurately: web shells, privilege-escalation tools, registry-hive dumps and tunneling. Examples include an operator who ran about 480 commands through a web shell in around nine minutes (with evidence of the open-source CyberStrikeAI framework), attackers who submitted more than 100 distinct long scripts to a U.S. web-services provider's IIS server over about 7.5 hours before deploying **WallStreet** ransomware 10 days later, a stock-exchange intrusion in which a 41-module PowerShell toolkit ran in just over three minutes and exfiltrated results over DNS, a second U.S. retailer where attackers wrote C# source on the victim, compiled it locally and ran it about 30 seconds later, and a betting-platform intrusion using `poc_2fa_bypass` and GodPotato variants. The article also covers ARTEX, the Spectral model-driven malware and the Aoki AI-client credential stealer. The operators are largely unidentified and the source attributes no case to a named actor.

The source publishes **no hashes, domains or IPs**, only three non-unique script artifacts (`EGRESS-OK`, `DL_FAIL`, `poc_2fa_bypass`). Coverage is therefore an artifact sweep plus **behavioral hunts for web-server-origin execution and machine-speed script bursts**.

### TTP Summary

| Capability | TTP |
|---|---|
| Indicators | Script status strings `EGRESS-OK` / `DL_FAIL` and script name `poc_2fa_bypass` — Query 1 |
| Persistence / execution | Web-server worker launches an execution-mode interpreter (T1505.003) — Query 2 |
| Execution | Dense burst of diverse non-interpreter processes launched by one web-server worker (T1505.003) — Query 3 |
| Execution | Dense burst of distinct PowerShell commands from a PowerShell process whose parent is a web-server worker (T1059.001) — Query 4 |
| Execution | Many long distinct scripts from a non-PowerShell interpreter launched by a web-server worker (T1059) — Query 5 |
| Stealth | Compiler-produced executable in a temporary location that runs within five minutes (T1027.004) — Query 6 |
| Stealth / execution | Web-server worker → interpreter → compiler → exact output executes (T1505.003, T1027.004) — Query 7 |
| Exfiltration | Payload-shaped DNS query burst to one destination namespace (T1048, T1020) — Query 8 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Web-server ancestry needs process telemetry on the web server** | Queries 2 to 5 and 7 key on `w3wp.exe`, `httpd.exe`, `apache2` or `nginx` as the initiating process or parent; servers without the endpoint sensor, or reverse proxies in front of a separate application host, will not produce them. A clean result is not evidence that no web shell exists. |
| **ScriptContent and PowerShellCommand are sensor-dependent** | Queries 4 and 5 depend on `DeviceEvents` `PowerShellCommand` and `ScriptContent` action types being collected (AMSI-based); coverage varies by OS and sensor version. |
| **Legitimate admin and CI tooling launches compilers and shells** | `csc.exe` runs constantly (for example PowerShell `Add-Type`); Query 6 requires an **executable** output in a temp-like path that then runs within five minutes. Build agents and developer machines can match; scope or exclude them. |
| **DNS bursts can be telemetry, CDN or tracking domains** | Query 8 uses label length, volume and distinct-label counts; the destination namespace is the last two labels and is not public-suffix aware. Review the namespace before escalating. |
| **Non-unique artifact strings** | `EGRESS-OK` and `DL_FAIL` are short script status strings and can occur in benign scripts; Query 1 is an investigation pivot only and is not a detection. |
| **Thresholds are not from the source** | 30 executions / 20 commands / 3 images, 20 PowerShell commands in five minutes, 10 long scripts in one hour and the DNS thresholds are engineering starting points loosely based on the article's burst descriptions. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published script artifact sweep — EGRESS-OK, DL_FAIL, poc_2fa_bypass](#query-1-published-script-artifact-sweep--egress-ok-dlfail-poc2fabypass) | Investigation | `DeviceEvents` + multi |
| 2 | [Web-server worker launches an execution-mode interpreter](#query-2-web-server-worker-launches-an-execution-mode-interpreter) | Investigation | `DeviceProcessEvents` |
| 3 | [Dense burst of diverse non-interpreter processes from one web-serve...](#query-3-dense-burst-of-diverse-non-interpreter-processes-from-one-web-server-worker) | Investigation | `DeviceProcessEvents` |
| 4 | [Burst of distinct PowerShell commands under a web-server worker](#query-4-burst-of-distinct-powershell-commands-under-a-web-server-worker) | Investigation | `DeviceEvents` |
| 5 | [Many long distinct scripts from a non-PowerShell interpreter under ...](#query-5-many-long-distinct-scripts-from-a-non-powershell-interpreter-under-a-web-server-worker) | Investigation | `DeviceEvents` |
| 6 | [Compiler-produced executable in a temporary location that runs shor...](#query-6-compiler-produced-executable-in-a-temporary-location-that-runs-shortly-after) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 7 | [Web-server worker → interpreter → compiler → exact output executes](#query-7-web-server-worker--interpreter--compiler--exact-output-executes) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 8 | [Payload-shaped DNS query burst to one destination namespace](#query-8-payload-shaped-dns-query-burst-to-one-destination-namespace) | Investigation | `DeviceEvents` |


## IOC Reference

> Published artifacts from the Symantec Threat Hunter Team article *Machine Speed: AI-Assisted Attacks in the Wild*, transcribed from the Perception Threat Intelligence report (Indicators section) and re-checked against the public article page. The source supplies no IP address, domain, URL, hash, registry key, mutex or certificate; the artifacts below are **non-unique** correlation strings, not network indicators.

| Type | Value | Context |
|---|---|---|
| Script output / status string | `EGRESS-OK` | Appears in long scripts submitted by attackers before WallStreet deployment at a U.S. web-services provider; non-unique correlation artifact |
| Script output / status string | `DL_FAIL` | Appears in the same provider script activity; non-unique correlation artifact |
| Script name | `poc_2fa_bypass` | Exact name of a script targeting a betting platform's two-factor authentication system; extension and path not supplied |

Not indicators: CyberStrikeAI, ARTEX, Spectral, Aoki, GodPotato, WallStreet and the Groq API are tool or service names (no concrete artifacts), and the unspecified Cloudflare Workers receiver cannot be enumerated.

---

## Query 1: Published script artifact sweep — EGRESS-OK, DL_FAIL, poc_2fa_bypass

**Purpose:** Searches script content, PowerShell commands, process command lines and file names for the three artifact strings published in the article. A clean result is the expected outcome; the strings are short and non-unique, so treat a hit as a lead for review, not proof.  
**Severity:** Low  
**MITRE:** T1059  

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation pivot over three tables (Investigation use): the artifacts are short, non-unique strings and the union with `contains` matching is not a durable detection. Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (each artifact in script content, a PowerShell command, a process command line and a file name matches, case-insensitively; benign text and a DNS event containing the string do not). Extend retrospectively in the Sentinel Data Lake for lookbacks beyond 30 days."
-->

```kql
union
(DeviceEvents
 | where Timestamp > ago(30d)
 | where ActionType in ("ScriptContent", "PowerShellCommand")
 | extend Text = tostring(AdditionalFields)
 | where Text contains "EGRESS-OK" or Text contains "DL_FAIL" or Text contains "poc_2fa_bypass"
 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceEvents", Detail = substring(Text, 0, 300)),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where ProcessCommandLine contains "EGRESS-OK" or ProcessCommandLine contains "DL_FAIL" or ProcessCommandLine contains "poc_2fa_bypass"
 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceProcessEvents", Detail = substring(ProcessCommandLine, 0, 300)),
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where FileName contains "poc_2fa_bypass"
 | project Timestamp, ReportId, DeviceId, DeviceName, Source = "DeviceFileEvents", Detail = strcat(FolderPath, "\\", FileName))
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is a script or file carrying a published artifact; read the script context and parent process before concluding anything.

---

## Query 2: Web-server worker launches an execution-mode interpreter

**Purpose:** Detects `cmd.exe /c|/k`, `powershell`/`pwsh` with `-c`, `-enc` or `-f`, `sh`/`bash -c`, or `python`/`perl`/`php` with an inline or script argument, launched directly by `w3wp.exe`, `httpd.exe`, `apache2` or `nginx`. This is the classic web-shell command execution footprint described in the Taiwan, web-services and stock-exchange cases.  
**Severity:** Medium  
**MITRE:** T1505.003  

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Persistence"
title: "Web-server worker {{InitiatingProcessFileName}} launched {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Treat as probable web-shell execution until explained. Review the command line, the web-server access logs around the same time and recently written web-root files, isolate the server if the activity is unexpected, and hunt for credential access and script bursts (Queries 3 to 5)."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (execution-mode cmd, sh and a compile command from a web worker match; a bare cmd without a switch, an interpreter from explorer.exe and a bare bash invocation do not). Legitimate applications that shell out from a web worker (for example some CMS or deployment hooks) will match; add reviewed approved command patterns before promoting. Restore the detection-style time predicate when promoting."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and isnotempty(DeviceId)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "apache2", "nginx") and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "python.exe", "python3", "perl.exe", "php.exe")
| where (FileName =~ "cmd.exe" and ProcessCommandLine matches regex @"(?i)\s/[ck]\s") or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine matches regex @"(?i)\s-(c(ommand)?|enc(odedcommand)?|f(ile)?)\s") or (FileName in~ ("sh", "bash") and ProcessCommandLine matches regex @"\s-c\s") or (FileName in~ ("python.exe", "python3", "perl.exe", "php.exe") and ProcessCommandLine matches regex @"(?i)(\s-[cefr]\s|\.(py|pl|php)(\s|$))")
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTY_bNhD9KwOhBwmQ7U0Xewmw2AbZBjXQFGkjIIfVHmhqbDFLkSpJWRZs57dnSEmWWmwWTXvtxfJQ5Hy8N_OoY6RYhdHr6BNuFhbNHg202jzRQ7JG8RItMAV4QN44odWi0gWCUA5NbZB-ozT6s0HTZXhw5OYe94LjB6M5WvvzHpWzuTpBW6JBeMO9i6yrEW5vIY-GbW8NModFHlGkAoRV2mFVuy7una2LZHKxVsIJ5oTaDYffCYm_UQmU0xeI86i9buslpZtHKUUonauLyWQ1o4p-7A21E-qQR0mI-nc3vJodq3WLxpYo5WytteVk2bJ_btj4r-5cqdVsf7CvBwPN3FU5ZDyrM74kdPsFZumEZEfcdFWR-atQCBVzgSuDOzzAT3kU34kkz-3qgT890tPXqc3M7VDny6Ul3xtuEfO435bcnVCRUWDBLyvbmMInd8kLCf0VyX-egA_OXyr03_DxXeXHPoUHjlvjAT_l-TKuu1MtT-QvvDz9kCQDybXRn5E7yESF1rGqTuEPrLVx6yKFse3Hf76M9NKh6TMJpd-ei2dezQ7S9JpG4j1abkTtpzPMsKPcLAxNByt-Wj2lMLXKyncItMKVsOApLIhoj_lim4ItV565sE5LPcorj--KYOjPkJ4IJT2OtKMPDMzsmorUIh1lp4BCGEpDdrDpYJzqFC4TncIwzd5LmOUlZKWwJCDgSgQumbWCQ-uFzWcNQx9OYgZbrV1tSM2gCAhsKKxQ4XjGRMtU2h8nXSQebGgH6zR_WuCBl0ztKAyzaJeEI5NoXCacfF5Nj8dvUnQ-T0Ufj7NVyvB4nHrgfB7D_M_Xf-dra5AuLsW7tXovVOPQRq-v0ihcbXsmf9GN6VcC4h-RuBSuI7grLERTjVS8patrp41_8YHgFtaRTz9XlXAGM-SlEhSHXD1E2aubq5vl1dV19Ehzh74-VCSQ_b1IW6LMX4XArBeIDdtInMExwdAoJ7xdS0asFEvSjr3AtodxAE0GWfAr7dSLjPu-A6l3hI3RDe3zO6zXSUdSFACjxIhY4rGlgqma4MAQ8rCl1rQpEaYlVd0f7R2LbbAYFbInlDynjaIEqSGQdMy7LSlrItAAN1hQAMHkmE-gqe-rDaFOrRz_Tt8Ughi8BqfhJvGE-TOuu8et8IMU8Ho4Dqv-m4Lge08N1qtav7wu3gmUBe08RqOqXj5S6O-Z-LZvrEX6dHGmwfPj-SvycRr_EQkAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows on hardened servers. A hit is an interpreter executing a command from a web worker; confirm against the application's expected behavior.

---

## Query 3: Dense burst of diverse non-interpreter processes from one web-server worker

**Purpose:** Detects one web-server worker process that launches at least 30 child processes with at least 20 distinct command lines across at least 3 distinct images within 10 minutes, excluding the interpreters covered in Query 2. This matches the machine-speed reconnaissance and tool-running cadence (for example about 480 commands in nine minutes, or 19 commands in 20 seconds).  
**Severity:** Low  
**MITRE:** T1505.003  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Command burst from web-server worker {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review the BurstBucket window on the device: list the child processes of the worker and the web requests at the same time. Isolate the server if the commands are reconnaissance or tool execution and not an application feature."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (35 executions across 4 images in 10 minutes match; 35 executions of one image and 10 executions do not). Thresholds are engineering starting points, and applications that fork many helpers (for example PHP workers) may match. Scheduled 1H because it aggregates over time buckets. Restore the detection-style time predicate when promoting."
-->

```kql
let WebWorkers = dynamic(["w3wp.exe", "httpd.exe", "apache2", "nginx"]);
let Interpreters = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "python.exe", "python3", "perl.exe", "php.exe"]);
let BurstWindow = 10m;
let MinExecutions = 30;
let MinCommands = 20;
let MinImages = 3;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and isnotempty(DeviceId)
| where InitiatingProcessFileName in~ (WebWorkers) and FileName !in~ (Interpreters)
| where isnotempty(ProcessCommandLine) and isnotempty(FileName)
| extend WorkerKey = case(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime), strcat("pid:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)), "")
| where isnotempty(WorkerKey)
| summarize Executions=count(), Commands=dcount(ProcessCommandLine), Images=dcount(FileName), arg_max(Timestamp, ReportId, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName) by DeviceId, WorkerKey, BurstBucket=bin(Timestamp, BurstWindow)
| where Executions >= MinExecutions and Commands >= MinCommands and Images >= MinImages
| project Timestamp, ReportId, DeviceId, DeviceName, WorkerKey, BurstBucket, Executions, Commands, Images, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-Vzg9yYBiKPE6bBlcoE1azNgybJ2HPMRBQVNni6tEaiQV2cu8v30fKclSnbQD9rKXvSTm3el-fN_xjo-R4iVFl9E1KUtsXRvrmN6wTD6QgUBpdSaVI1MZwl9WGS3IWrJsY3TJtCLW0PrMkoE9a7T5QCZKot9rMvsl7Rw8F-TYLa1vg86yOcv2iClFfLeKmllTTWlHqyhhqyh3rsqGI6-4yOmiPaitVLtVdD_5dqW8x8WQ1IlPUY58VLqBQU5FMZI1Nh9ONm__r3n_q9q7XKuRfTjPugOZsau8S_-Y12uP4K1UmW6Q1nladvIbqd7sSNROauUTnqWD4kqXJVeZF1-MxIuSbynYQnZND1LQTy38bx5IObtSf7ImJ0NMKhh6z--dLCmesJeMb3V8nk8Gm1fCGyz3FbH5HKl3rq4McUfZKmLIgEmrtKOycvu4DbjIRi4WSjrJHaJ1H7-VBf2I_kECf7F4IHkSnB21XwT1mLGR01HIPqUWjh-koslpVr3P4AD9RVC3Qb-nPaAS3FI8sn-S8q9KojlRVsKsM4K7eBXVMrv0fH7O-IlukQHldMhP1UXxNFyA1-MOXsYhqy6k0xDBPH7G_8R32D9YfeQ_fLCKngf3iFJQ2xoYG_kHsaEr50LXysXw0jfkPGtFzxADREJ79iZHYhLGzfZ9yXexz8k6XlYJe0eVNm6RJaxtK2-ZHBskYU8DJJ_utglb71nfnslAf9Jevte1-EBuvpZqnMHoXo7wGV3Jl_OTO-qZPd7MVns8el13PVtNe_COMSF_I-HYZ6o_xeH5CpJRdgMlPe7_Gj1MZ1MXdE1WGFl572H6O-Rsn5_n_dBnLueOFbxWGMvAAL-JY13MUiZyWWSj5dBIlw8GFyn2CeaTAiyiTZIVyBI-hNF27GowlC283pNUGKSslKp2vnDaiaLOUBkS8qNntAiERtqEG6nYz34FsYspW-bSspK7kLT_osRaQfQzWxFMDQmtFJfWciUoMOu0Ls5MrZSPIXhGXhFvtEFoEFrAaq1rx778Ou3rsT4k7GlIE-bn33ykBw7WR8vsZAoaeEHGLaUr_P7tyOs2cFiuT4l4fPwkrYcDyIPB0FeHQx_jf67_c643hrBJlNgv1E37UXT5VZpEoaIHXnynwXt0eT5NO85-IVQn3d4_oHTTM3mFXb3VxkuPwwG6UjpDSxJ52Ffwcxctz1-kL6ZpOovuceHJp4ZdSVn7DIBJ9A6dQk1AaTR1QEJ4u6CZvCYL7XQJCsGYF5yyj7eiF3fdExDNQ1-xULF1gXEvs_4p4N8nU7awukAlrbhtP9n6OULIMZ1P6ALIni0Q01UewmHB4T_jVVVIEXYh22An1oY87ngnAcRr2kh_cULhd4-d1L-FgMNN2yJH40X2VlKRwfIx6ud1uDbdzwNYs69QPB63ztR0uD_8DfW9WOFGCwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a web worker running many different commands in minutes; correlate with web access logs for the shell request pattern.

---

## Query 4: Burst of distinct PowerShell commands under a web-server worker

**Purpose:** Detects one PowerShell interpreter whose parent is a web-server worker and that runs at least 20 distinct commands within 5 minutes (`PowerShellCommand` events). The stock-exchange case ran a 41-module toolkit in just over three minutes under a web shell.  
**Severity:** Low  
**MITRE:** T1059.001  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "PowerShell command burst under a web-server worker on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Review CommandText and the other commands in the BurstBucket window for credential and secret searches, infrastructure mapping or DNS output loops (Query 8). Isolate the server if the interpreter was started by a web shell."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (25 distinct commands in 5 minutes under a web worker match; the same count under explorer.exe and 10 commands do not). Requires PowerShellCommand telemetry. Scheduled 1H because it aggregates over time buckets and parses a dynamic field. Restore the detection-style time predicate when promoting."
-->

```kql
let WebWorkers = dynamic(["w3wp.exe", "httpd.exe", "apache2", "nginx"]);
let BurstWindow = 5m;
let MinCommands = 20;
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "PowerShellCommand" and isnotempty(DeviceId)
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe") and InitiatingProcessParentFileName in~ (WebWorkers)
| extend CommandText = tostring(parse_json(AdditionalFields).Command)
| where isnotempty(CommandText)
| extend InterpreterKey = case(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime), strcat("pid:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)), "")
| where isnotempty(InterpreterKey)
| summarize Commands=dcount(CommandText), Events=count(), arg_max(Timestamp, ReportId, DeviceName, CommandText, InitiatingProcessFileName, InitiatingProcessParentFileName) by DeviceId, InterpreterKey, BurstBucket=bin(Timestamp, BurstWindow)
| where Commands >= MinCommands
| project Timestamp, ReportId, DeviceId, DeviceName, InterpreterKey, BurstBucket, Commands, Events, CommandText, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2WX2_bNhDAv8qBTzKgBHa2DJsHF0jjFjOGFGnjIg9xENDi2WIikRpJRfY877P3SMmWHKfpyx73IpvU8f787ninDVM8RzZk70tjHegFCGmdVImDa12huUkxyyDRec6VsFAqgQY4VDg_sWieaVFp84SGxeyvEs16iitH2jJ0cIvz2_DOwgjEmuzIJLqbseqnqjjFFc5YDDOWOleIdskLnqR4Vi_UUqrVjN33fp8przH4eCuV0BWpPM-b7SupLncOjuCsT9tjfJYJfnhG5exM_QNVigZBqiVScFo9OJlj1IN3wJc6GqS9VuYi8QLTdYEwGpEPLYXGxowBPUFapR3mhVtHtbGJ6GiZKOkkJ47La6MTtPajzPATkSYf_oVoxgqv1nq1bexFZdN61QsmjpRcc0MBHapqKQfzhB_paOOrzwYhcdo6Q2qighuLD49Wq-hCCOkj5dlHiZmwvdPmTCeKTowdhV07E-XQFAbp-SeuyVTCLUadc0cxfFWSCoVgxUBOJdwRjFKKoUfwlvDRu4mg9PXbXKgyy47NXRrkIaGU8K7JojG5R_OK_p5Pyg-kDvSHA5S9VwkeogoytiSoRv6Nu3zZkUh0qdwB7hjqOh7Vr2jNzfIh56vIG7WO50UMX7DQxk1EDHU1-gKJu2UQf78m4x9VWg_ma9hVefwi6XF9Ld-XyRO60VyqrludG9uhsr-t70bdy-sFCqMfkZrPG6G9DPINd_YE7A7if8aEGp4pMxyjTYwsfAlQ2xuTE4mzoBV226dsPSQC2iIUQReVx2u9NNS0S7kDUyqScJAhp-Z81m-b874jV9KlUsE55FKVDi1ERx0LMITeO4VpinQFdPJ0gqsk5dQOw4UFwxU58vPgJNeCgqJ619mTJP8UPJZ-LHjnXGoQ92Y6kwDqPkZEeIbGTaXL_EQ5nh8wD0Pmu0OEuMFm0-Z2u93p_B9zF_PCILVFlawn6qqWY8Nf-jELAJ559ocmzmw4OO03-G7INSPd2k9mXe2gXnKHS2387ocVJmWgG7NcOoNTTNLQfEnPHZsO-ue_nfb7A3ZPZY-eCnV_FPWwJBH2hZKG1cHcqfEiaHqYliQF63c7t5TghpG-0CRmUBBFybNw3iJtOPrhhj4L6PZKtTCUJFMmrqROkvOioBsKdHL86QZ06YqS8qh1QRn67D9I4FdKyMTqjIINhpsakIuwOqgZbilt3DgUvuG9gO69cusxLqSSTdR3m2bXfy4QhCv6dpEK98ITUc9WNtywXe8K5dv83VLK7IW1SJ9MFBJu77ffAB9sD2-QCQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a script-driven PowerShell session under a web worker issuing many commands quickly.

---

## Query 5: Many long distinct scripts from a non-PowerShell interpreter under a web-server worker

**Purpose:** Detects one interpreter (`cmd.exe`, `sh`, `bash`, `python`, `perl`, `php`, `wscript`, `cscript`) whose parent is a web-server worker and that executes at least 10 distinct scripts of at least 500 characters within an hour (`ScriptContent` events). The web-services case submitted more than 100 distinct long scripts of at least 500 characters over about 7.5 hours.  
**Severity:** Low  
**MITRE:** T1059  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Long script burst under a web-server worker on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Read ScriptText and the neighbouring scripts for banner-labeled sections, status strings (see Query 1), downloads and credential access. Isolate the server if the scripts were pushed through a web shell."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (12 distinct 600-character scripts from bash under nginx match; the same count of short scripts and the same scripts under sshd do not). The source does not identify the interpreter, so PowerShell is covered separately by Query 4. Requires ScriptContent telemetry. Scheduled 1H because it aggregates over time buckets and parses a dynamic field. Restore the detection-style time predicate when promoting."
-->

```kql
let WebWorkers = dynamic(["w3wp.exe", "httpd.exe", "apache2", "nginx"]);
let Interpreters = dynamic(["cmd.exe", "sh", "bash", "python.exe", "python3", "perl.exe", "php.exe", "wscript.exe", "cscript.exe"]);
let BurstWindow = 1h;
let MinScriptLength = 500;
let MinScripts = 10;
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScriptContent" and isnotempty(DeviceId)
| where InitiatingProcessFileName in~ (Interpreters) and InitiatingProcessFileName !in~ ("powershell.exe", "pwsh.exe")
| where InitiatingProcessParentFileName in~ (WebWorkers)
| extend ScriptText = tostring(parse_json(AdditionalFields).ScriptContent)
| where strlen(ScriptText) >= MinScriptLength
| extend InterpreterKey = case(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime), strcat("pid:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)), "")
| where isnotempty(InterpreterKey)
| summarize Scripts=dcount(ScriptText), Events=count(), arg_max(Timestamp, ReportId, DeviceName, ScriptText, InitiatingProcessFileName, InitiatingProcessParentFileName) by DeviceId, InterpreterKey, BurstBucket=bin(Timestamp, BurstWindow)
| where Scripts >= MinScripts
| project Timestamp, ReportId, DeviceId, DeviceName, InterpreterKey, BurstBucket, Scripts, Events, ScriptText, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-V256kgHFsFdkwzJ4QJq0mLG2yBoPeYiDgKbOFluK1EgqipZ5f_uOpBzJTpPuYdjTXmTz1913332840OiWInJSfKeqRakVhvIhXVCcQeWG1E5C2ujS2CgtDq60A2aywKlBKEcmsogfaFWOX0ZNLg6smjuaNBo8xlNkiW_12jaBd47ciLRwRWursKahRnkLbkXPL1eJs2rphrjPS6TDJZJ4VyV90NWMV7gt3GgNkLdL5Ob0Y9L5S3OeyQHNnk5sGGL-Ltiu39V6wqt-h1x_KoboJGDpWIAronM9BN8OPGI63VtrLsSKtcNwZoW3fR7oS7D9neoNq6gpePJ5HDNBzL1s-d4Jzi-uUPl7FL9CU2BBon8DVKWtLp1osR0BD8B2-h0Woz6Pafcb1i0FcJsRiCj4TNNbCm3TICpHIRV2mFZuTaNjub5wMJcCScYiWFzYTRHa98KiR9IL-T_L0iHvI-CuecPfBNOEI9eQNYLaMBtY4s4esn3BTOEex9Br6VwkkSGhCIG6iVHJDptnSEracWMxdtPVqv0NM-F54bJtwJlbkfjPW4GKOisRJX2Fonp2WEGB64HlPyCLbnnzGI6YPlJWL8pQTeEaM-8M84ckVSL_MRT89LmJ2vznEQw6bOqaimfujszyIIsSDZDl1Xn8pGuL9gf-WR9Zdee_XBgL6t7TAypCntsXZbMiD-wS6Gd5VzXyg35zyDehVlcoTEzm9uS3afepXWsrDL4iJU2bp5nEFXtFZMNdJE9r9Tsa8obwaqF3WXJDjKexUv_uuaf0c1WQg1RDerBgJLdfR_qKtz0yuhPSGX4hbgOI3wBzC58uyPw3-KDSrypJZ5jrIGUeyr05wSBU1Ba4V6jSLuKTMorMvCVOINYdemXCi59C4qzK7AZdIV1RFxpi1AFz6SiL_WaIH1XMEeXEXntkHY5kMiso1L6tK3pdb9OFRh4wQzjoYk0whVCkUEodE2o98oDYOBvNIZFgY8wKAc23HZS8aoUzmEOpab8EiJF_gcAQpf9Byi0j42tdO3g-_FxgGLHRDeTaNxCOOn79rveGKx8up9vxpQNeHjo9bLd7oz9n7z_LHlrg1TCFW_niq67DzQ5-W6SJYHoOyZ_9huTk-l40uXmkhAb4Vr_fNLNLmNnzOFGGz_7JhDmU5clhN3gAnkRGgXZuU4W08nxD8kN3VLkuiypS2Eenwa0nHxEttcwYxoQFIpNQeh9le8fgtpQ2pVCcyTZCiWxZDGa8q2EudpCbAwWUosIv_q3H0ypSFPNU1Kz3AYP3GBOaRBMAuO-pIxhbrWkmILzThliHUed98ZXy6qmx4OHaHS9KaKSIL4nKHxv07XnuBZKdBFeP3Sz_iEU3rmc1IGPm-d5fAMkJw_JrqiGO9D93VJq7Km1SO9XZ2rc3mz_BnYxuyM0CwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a long-script session driven from a web worker.

---

## Query 6: Compiler-produced executable in a temporary location that runs shortly after

**Purpose:** Detects an `.exe` created by `csc.exe` under a `temp`, `tmp` or `appdata` path that starts as a process within five minutes (same device and path, and matching SHA-1 where both are known). The second U.S. retailer's attackers wrote C# source on the victim, compiled it locally and ran it about 30 seconds later.  
**Severity:** Low  
**MITRE:** T1027.004  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Locally compiled executable run from {{OutputPath}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Identify who compiled the program and from what source (CompilerCommand) and what the executable did (privilege escalation, credential access, tunneling). Build and developer machines are expected to match; confirm the account and process lineage."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (a csc.exe-created exe that runs within five minutes matches; a run after 30 minutes and a SHA-1 mismatch do not). Build agents and developers legitimately compile and run programs; scope or exclude those devices before promoting. Correlated query, so scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let OutputToExecutionWindow = 5m;
let Outputs = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated" and InitiatingProcessFileName =~ "csc.exe"
| where FileName endswith ".exe" and FolderPath has_any ("temp", "tmp", "appdata")
| where isnotempty(DeviceId) and isnotempty(FolderPath) and isnotempty(FileName)
| extend OutputPath = tolower(strcat(trim_end(@"[\\/]+$", FolderPath), "\\", FileName))
| project DeviceId, OutputPath, OutputTime = Timestamp, OutputSHA1 = SHA1, CompilerCommand = InitiatingProcessCommandLine;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FileName endswith ".exe"
| where isnotempty(DeviceId) and isnotempty(FolderPath) and isnotempty(FileName)
| extend OutputPath = tolower(strcat(trim_end(@"[\\/]+$", FolderPath), "\\", FileName))
| join kind=inner Outputs on DeviceId, OutputPath
| where Timestamp >= OutputTime and Timestamp - OutputTime <= OutputToExecutionWindow
| where isempty(SHA1) or isempty(OutputSHA1) or SHA1 =~ OutputSHA1
| summarize arg_max(Timestamp, ReportId, DeviceName, SHA1, ProcessCommandLine, OutputTime, CompilerCommand) by DeviceId, OutputPath
| project Timestamp, ReportId, DeviceId, DeviceName, OutputPath, SHA1, ProcessCommandLine, OutputTime, CompilerCommand
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_jRBT9K1cGCUekIeVT2iUrSrvVRtqFFQ3ioamqqX2TzNaeMTPjpCZkfzvnjp3EUMoD8IJEFMnWzJ37cc65d7xNjCo5eZac27LSBbuTytm8zjgnfuCsDuquYNKGFAUuK-uUa6iwmQraGgorFcjVxpNfWReKhtQisEuGyc81u2bGDwGuCw70fR2qOszsy-gUZ3_SJrcbmtAX5fO5OZp4LF3wWmd8iXRertkEPze_0mbFThJZspfjt0GXnA7oBamlTU9Xg6PNWSYGs6Zimkxonoifc8cqcD5PSJmcpkYHjQrM8q2zGXsvJt8BB5q8x4HMZyMUP0-OPg8GbHK_0WEFs9YmOry0Rc7urcL6SvlbZRpK54kANk-GMA37F1VVuQpqnvTy1d5YMQ1N2hY-zQfRa2_jGODxVpda9AjAkWEHZcxnQsEWdsMu9cGBtjQ4Xd7CKP1mnlzP8fvk5uMPJbteDElVtuLy3n8MAHW84yzQPtNhL9b-faYFSZKHD6qs9utXr85OsS6PIe31hmcpFU0es9JtvdaGIZE2Yrf1b-hiH-V30nia6P8oYe8smvcezTbRxrA7dBm69884PFZ5oI9eTPrESjXHvZP-1teTp_q8D16LgqhgQNYdFo4aicutWN73pCM-fA1JOP0L0nDL21I9pD2V_cCYT0HqaSsTEIad3B5Lqq_WR3Ic0F3zJD77HviL0H9Mot8kfyshjFRXF3zBPnO6EmAxWC84IA8PSkg0SlkrZcm9m2FUG0ikG95DwhwSbLspRJXoLc5wlOHEEf5SnmRGon5oZ6HXTKU2dWBPqZfeyGNlUQlVLEneShUy2C-lvpPTju07iwgKL_fGbsxgRLMVk-fM4sCPo6sROQ5KyvwIkUNQ2T07RHboFTr_gLytHQLFm4YJQdHdQ8paaNBUIV5Fhdw7cOiAA5bUna0DfTbu4ngqAIobAUGFQIA3FHLhve5OHrz17jtcabRwtqTt9sjcbieJbLdHXne7vdP_efknvCwc43vBZM3UvGkLSp59OR4m2sBgrYpXCIel09G4g_uK1-x0aOTjwm72JJzD39K6JjKwYOPx-aC8UDJMSh0czzhbGY1QcHadzE7Hn341Go8_T27QXMipLDFlOW_vCZgk0xy3jF40AM0eq5OSwcXSqTKWF4WyiWy1sKSPhomYRQs529NZrnNKK6fXsF5ixwO0-GU1FM3E6KoglQnvUEmNCV6ASvD1ba2LPPoF6VzYCmoqlRANNQix_FBBg5KubSXwHBWYhXZlTAI-bW1Cq5VOWHDNasnCiEQODVDUcilHNK633arcoADnTRvtYDzNLzUXOSy3yX4IRia61x349GfeMz4Jg6t5d7P7DffFO419CgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside build and developer activity. A hit is a locally compiled executable run from a temporary path.

---

## Query 7: Web-server worker → interpreter → compiler → exact output executes

**Purpose:** The same locally-compiled-executable pattern as Query 6, but requiring the full chain: a web-server worker launches an execution-mode interpreter, the interpreter's child `csc.exe` creates a temp-path `.exe` within 10 minutes of the shell starting, and that exact output executes within five minutes. This is the high-fidelity web-shell-to-custom-tool path.  
**Severity:** Medium  
**MITRE:** T1505.003, T1027.004  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Web-shell-origin compiled executable on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Treat as probable web-shell compromise: isolate the server, preserve the compiled executable and source (CompilerCommand, ShellCommand), identify the web request that started the shell, and hunt for credential access and privilege escalation on the device."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (worker → cmd /c → csc output → exact execution matches; the same chain started by explorer.exe does not). Multi-stage correlation needing shell process ID and creation time on the compiler's parent, so scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let ShellToOutputWindow = 10m;
let OutputToExecutionWindow = 5m;
let WebWorkers = dynamic(["w3wp.exe", "httpd.exe", "apache2", "nginx"]);
let Interpreters = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "python.exe", "python3", "perl.exe", "php.exe"]);
let Outputs = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated" and InitiatingProcessFileName =~ "csc.exe"
| where FileName endswith ".exe" and FolderPath has_any ("temp", "tmp", "appdata")
| where isnotempty(DeviceId) and isnotempty(FolderPath) and isnotempty(FileName)
| where InitiatingProcessParentId > 0 and isnotnull(InitiatingProcessParentCreationTime)
| extend OutputPath = tolower(strcat(trim_end(@"[\\/]+$", FolderPath), "\\", FileName))
| project DeviceId, OutputPath, OutputTime = Timestamp, OutputSHA1 = SHA1, ShellId = InitiatingProcessParentId, ShellStart = InitiatingProcessParentCreationTime, CompilerCommand = InitiatingProcessCommandLine;
let Shells = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and InitiatingProcessFileName in~ (WebWorkers) and FileName in~ (Interpreters)
| where (FileName =~ "cmd.exe" and ProcessCommandLine matches regex @"(?i)\s/[ck]\s") or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine matches regex @"(?i)\s-(c(ommand)?|enc(odedcommand)?|f(ile)?)\s") or (FileName in~ ("sh", "bash") and ProcessCommandLine matches regex @"\s-c\s") or (FileName in~ ("python.exe", "python3", "perl.exe", "php.exe") and ProcessCommandLine matches regex @"(?i)(\s-[cefr]\s|\.(py|pl|php)(\s|$))")
| where isnotempty(DeviceId) and ProcessId > 0 and isnotnull(ProcessCreationTime)
| project DeviceId, ShellId = ProcessId, ShellStart = ProcessCreationTime, ShellTime = Timestamp, ShellCommand = ProcessCommandLine, WebWorker = InitiatingProcessFileName;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FileName endswith ".exe"
| where isnotempty(DeviceId) and isnotempty(FolderPath) and isnotempty(FileName)
| extend OutputPath = tolower(strcat(trim_end(@"[\\/]+$", FolderPath), "\\", FileName))
| join kind=inner (Outputs | join kind=inner Shells on DeviceId, ShellId, ShellStart | where OutputTime >= ShellTime and OutputTime - ShellTime <= ShellToOutputWindow) on DeviceId, OutputPath
| where Timestamp >= OutputTime and Timestamp - OutputTime <= OutputToExecutionWindow
| where isempty(SHA1) or isempty(OutputSHA1) or SHA1 =~ OutputSHA1
| summarize arg_max(Timestamp, ReportId, DeviceName, FileName, FolderPath, ProcessCommandLine, SHA1, OutputTime, ShellTime, ShellCommand, WebWorker, CompilerCommand) by DeviceId, OutputPath
| project Timestamp, ReportId, DeviceId, DeviceName, OutputPath, SHA1, ProcessCommandLine, OutputTime, ShellTime, ShellCommand, WebWorker, CompilerCommand
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XW2_bNhT-K4RQYDImp3Z6GZbV7Ype0ADrli0G8hAFAUMdW2wlUiWpOFqS_vadQ0kWEztdu619ml4kkkffuV94GSleQrQXHcHZ2II5B8NW2rzHV1rvTn_cZVI5MJUBN2wJXVayGNZwwYVjunZV7XABonZgoyT6UINp5nDhEL8Axw5zKIq5_s0THkmV6RWbsemk_ClVdN4ezPUrDyG1WtM86klQzCMvnsXdrEHhpYiP02j1YFXtIOs0Slga5c5V2bDkFRc57LYLtZTqIo1ORh3i_qDfLUxRBhiVXiEBKRDsrWw-rGzevs94_1U1LtcqoPfrB90CTAiVd-Kv5WqNQSK9hHMp4DVa_NU5KGdTdcVWORhA3yzBkqFOnSwhHrGnjC91PM1HA81zQQTzpgI2myEnwnlhgDvI0ohxlaEFpJPcIdiB0QKsJZJfMSzY7CP-IKxoRRsw1wSgMruSLkeylsYDvtZFBuaA437O7SlXDYvTyEFZtcq6_oNXVcYdT6NAXmmVJlLXxK3i-9nIowYHA4PNo060AHFDvwNu0I77GZprMvyv6qKI76D1BiMzyg4Zgxp175zkNZ0xpwsKktg6I7iLnZHlKRLFP6fRcYrP_ZPv75HegfRkBDry273knkFl9DvArOptkAS8-m-SBvnSyzpeVv3-4ZvnU9ynV9ImHeo6u9sOHdGh48bdTRfaIGEvuhqA75JMuOW37ugXqaCLac9mCOmO7r-I6p7lZwa2VB9ZPNSSNopunoZ1IWAc30qOvkZ4hE3FWckd1h7LDCzhgmEoxM_kKE3t_WPx_gTfGPtMmwDWM_-7ejP6UnbjWMQt2ejZFShcZJCJ9c4iRvajZ6NPCHSzvH2-AMRcfErRf1Akv0z9mEQ4FrAwZPCrNN2Jq-aqKq4Qzx9e3cOc-6wa1LHcWjrCEAxLxWYmDym5xruVgluwOorNnPfbQxpuWiUZuua2NO0dgjn6bdLy7u7xdbrAV6_V77RU7D3OKjOpFBo57nv35lFXAbXaDIcbIdDbISj0T2dBBPC1Qn45Do6ezLYNWqObPAdjDDZfxxSxCsCJ13A2Do-ezO4a2kJXtj6hduRLQL8xNCu_3Xatj0EPIwxbYxwb-SeKYZanJb-Ig9D_AyptfANrNSOXDM4JvZdszYu2Qw76BDl2M6-CFNpofSN21txp2T75PyH0bfHDPt8KuE30fyk0TuemLuAlWGFkRW7DGX2eA7OUmIUWvCiacTfoZ-N2qOdnBbCKO2yJinHLfqf5nj1O2BnO_QY-1NJgkWAOYRZYEZnIuVR7jLPVxuWi4LXylZqr7saAIoxL7ErhhSPxWMHGdxZBZZGxbihlwlcWhGGU-eOKstsfUF3B1JtOWCkV3UeYXng031OZpSxDYRMf3S7nbvstpsdZyHPokXbYPJcWw9jj5XKZjxcyg0K6ptWUOIydHovaOl3ily7IbPkOWp2jD9Btrlhfujy1NhLvJf3NKmOBwTFvLy-HALm-7lH-d963dt6C7ITTU7Ov3rZw0d7jSRJ5Jc958UbXBremO5PORYeAZkNo9E8JmazL3ncvUPGlNnTwEhagLN7tuCVPJlEpnYE5iFxJ5IZ4x9F8-mjyaGcyeYDH8-lk9wf8fhidYBIDDXHYuSBre6-lUCC7ko-x-px5v6818xFmdIk1eA-NoAuUo7Ws93CCv4D_9JvbwpFMblFPgbPwraJys_xgw0TDKicXjQdDGXycYR1sfebdCNng2Nafea0cW2BDwPDw__OCcUEF0B9XRp4jzyWODxYD3c9HlCOEkvksIU_Rf65B00oad7xZji-7XRpP0EpvOUajgjXxfvZaQpEh5WXUV2bvnu7zGv1sn1sLLtpzpobrk-u_ANARM8g-EQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a web-shell-launched compile-and-run chain.

---

## Query 8: Payload-shaped DNS query burst to one destination namespace

**Purpose:** Detects a device that sends at least 50 DNS queries within 10 minutes to one destination namespace (last two labels) with at least 30 distinct first labels of at least 40 characters each. This is the shape of data exfiltrated over DNS; the stock-exchange toolkit copied the same DNS output loop into all 41 modules.  
**Severity:** Medium  
**MITRE:** T1048, T1020  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "Payload-shaped DNS burst to {{DestinationNamespace}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Identify the process generating the queries and the destination namespace; check whether it is a legitimate telemetry, CDN or security product. If not, isolate the device, capture the queries and review PowerShell and script activity (Queries 4 and 5)."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (60 queries with distinct 45-character labels under one namespace match; 60 queries with short labels and 20 long-label queries do not). Requires DnsQueryResponse telemetry; the destination namespace is not public-suffix aware. Thresholds are engineering starting points. Scheduled 1H because it aggregates over time buckets and parses a dynamic field. Restore the detection-style time predicate when promoting."
-->

```kql
let MinLabelLength = 40;
let MinQueries = 50;
let MinDistinctLabels = 30;
let BurstWindow = 10m;
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "DnsQueryResponse" and isnotempty(DeviceId)
| extend QueryName = trim_end(@"\.$", tolower(tostring(parse_json(AdditionalFields).DnsQueryString)))
| where isnotempty(QueryName)
| extend Labels = split(QueryName, ".")
| where array_length(Labels) >= 3
| extend PayloadLabel = tostring(Labels[0]), DestinationNamespace = strcat(tostring(Labels[-2]), ".", tostring(Labels[-1]))
| where strlen(PayloadLabel) >= MinLabelLength
| summarize QueryCount = count(), DistinctLabels = dcount(PayloadLabel), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), arg_max(Timestamp, ReportId, DeviceName, QueryName) by DeviceId, DestinationNamespace, BurstBucket = bin(Timestamp, BurstWindow)
| where QueryCount >= MinQueries and DistinctLabels >= MinDistinctLabels
| project Timestamp, ReportId, DeviceId, DeviceName, DestinationNamespace, QueryCount, DistinctLabels, FirstSeen, LastSeen, QueryName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bRgz-K4SwBxlQDLtNhyFBhqVxixlIg64xsIc4CC4n2rrmdKfeUXG0zP99pGTFSpr1aY97sk3yyI8fv-P5MXGqxOQo-awa61V-EAtVYQ6zi0v4VmNo4LYOkYA8eIeQYyTjFBnvQA7GSmlMsqQNXeADcSaLBJ-MO1e3aM_RramAEzicHC_dzvMHBxuMbH03sM6MpNbUnhPn2975XhD8aVzuN2yeTkq2z_DeaPxwj47i0v0NmwIDgnFrAejdDZkS0xH8Cmrt02kx2secaglYNBXCyQksk5mLAqj5ws14F3GZgHI5mOg8YVlRk3a15nmbhHtEdrdHLpgBRkTBlDdsTH9bJsvl-KdlkjFf1m8wpOQju906rVSIePM1epee5rkRDMp-NGjzOBr3GC7b2NFoAHeA46nmEMgTXbGyhvYxGbc2XiaDTCoE1dzYdiJpd4wJYp4H2XYqaL3SWY--C7-aXI8ymO01cNFLQOpT0IrSl0cO3siZFkv2Xb6D6fWwV3YyvHQIokX4XE0SH-uyVMH8hd0gznztiDFo-UwF40sx5Z3rWeoMPhpW1iWi44jSuHTBqomkyop952rvUg_PXCqsb57ZMviClQ80z4UeUUs3gv3E4LaBXkevU5h1On9f6zuUXm6HeLLhJRgwNui-46m_WyLhFyR0Ac-NkqkK_itqgh9087Kv1_HvwbwcwIDpPbEDeniDhNoip9XBVJKW98gMiWFxK7x1pDRQoQgiy5RtBBY5D2-Qp1UlbW8MFcbxjpBx1sSWHy0uSK3koI0Hu7sPkmCf_e0E8l0jsJIOdnHgV_ugwwnoQgWlCUMEVLoYw6Iwka8uQ2ZVy0aVE7kixRdtZSwFRbxk_T0GgX_cxZHXdwf4wMl4jTFwb-8MsaYrw7FthOwbadfXVNVc3_uKdx63qKyFwymUPmca45j5VBYDLQzZf1nuT2v98fG1aW63sAq-bL393LfbPu__g_rvBrUKyKQ43czdp46K5OjnSZZwOIZ7ZX_3PKnkaDqe7Mi_REZjqGHmS8xNXfZTOWOsax_E8aEHLxPKktJQwAXqwhmuxdmuksV0cvgLu_jzzSS55guI2pclDw3z7onksGSe8wNrVk3bFS8KjTHCGh1Karduzd8GK0d-vzrBY6Ye9Z2sLY4JwHwZUYzFNb-FJSMHQoslUmgyOJtdgA8sIV1Lp1I5rzWNYb4Cfg4zPutte6atJ6LLQKuK6oDfYQrsxw18lvf4skAegFg7AQOLwdxLibTfnIet-91IZiPNUzPDlXFmR8nV484q_yCYoU8sI-PwKXied496cvSY9MuzvSO7r1uebDyNEfmvEoUat9fbfwC2Rq45hAkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a high-volume DNS burst with payload-like labels to one namespace; identify the process and namespace.

---

## General Tuning Notes

1. **Artifact refresh.** The article publishes only three non-unique artifact strings; Query 1 is retrospective over 30 days. Refresh from current Symantec / Microsoft Threat Intelligence and extend to the Sentinel Data Lake for older lookbacks.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links already convert each `cd_ready` query to custom-detection form (NRT without a time filter, scheduled with an `ingestion_time()` predicate, no `order by`).
3. **Web-worker names.** The lists cover `w3wp.exe`, `httpd.exe`, `apache2` and `nginx`; add Tomcat (`java`), PHP-FPM, Node.js or other application runtimes that host your applications if web shells there are in scope.
4. **Thresholds are suggestions.** The burst, long-script, DNS and compile thresholds are engineering starting points based on the article's burst descriptions (for example 480 commands in nine minutes, more than 100 scripts of at least 500 characters, 41 PowerShell modules in three minutes), not figures observed from any tenant.
5. **Sensor dependence.** Queries 4, 5 and 8 need `PowerShellCommand`, `ScriptContent` and `DnsQueryResponse` events; Queries 2, 3 and 7 need process-creation events with web-server initiating processes. Confirm those action types and process names are collected on web servers before reading a clean result as coverage.
6. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; each that returned no rows was additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. False-positive rate against real activity was not measured for any query.
7. **CD-readiness summary.** Seven of eight queries are `cd_ready: true` (Query 2 is NRT; Queries 3 to 8 are scheduled at `1H` because of time-bucket aggregation, joins or dynamic parsing). Query 1 is an artifact sweep (`cd_ready: false`).
8. **Deferred behaviors (candidates for a later extension).** Web-server-origin discovery and secret access on message brokers; registry-hive dump and tunneling procedures (no case-specific commands in the source); Magecart-style payment-page JavaScript changes and Cloudflare Workers receivers (web or proxy telemetry, not device telemetry); application-library password decryption and database reads; GodPotato-family privilege-escalation attempts and rebuilt loaders (prevention-event correlation); Spectral hosted-model calls; Aoki AI-client credential and session file theft; and stolen cloud API key resource hijacking (see [`artex_ai_agent_pentest_framework.md`](../2026-12/artex_ai_agent_pentest_framework.md) for ARTEX coverage).
9. **Overlap with existing campaigns.** Application-origin shell bursts on Linux application servers are also covered by [`cyberstrikeai_linux_application_server_intrusion.md`](../2026-12/cyberstrikeai_linux_application_server_intrusion.md); this campaign adds the Windows / IIS web-worker chain, PowerShell and long-script density, locally compiled executables and DNS exfiltration shape.

---

## References

- Symantec Threat Hunter Team — [Machine Speed: AI-Assisted Attacks in the Wild](https://www.security.com/threat-intelligence/ai-assisted-attacks-machine-speed) (2026-12-15)
- MITRE ATT&CK — [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027.004 Compile After Delivery](https://attack.mitre.org/techniques/T1027/004/), [T1048 Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/), [T1020 Automated Exfiltration](https://attack.mitre.org/techniques/T1020/)
- Companion files: [`queries/threat-intelligence/2026-12/cyberstrikeai_linux_application_server_intrusion.md`](../2026-12/cyberstrikeai_linux_application_server_intrusion.md), [`queries/threat-intelligence/2026-12/artex_ai_agent_pentest_framework.md`](../2026-12/artex_ai_agent_pentest_framework.md)
