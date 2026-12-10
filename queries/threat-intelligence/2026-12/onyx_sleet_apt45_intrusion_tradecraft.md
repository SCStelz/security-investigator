# Onyx Sleet (APT45 / Andariel) — Intrusion Tradecraft and Indicator Hunts

**Created:** 2026-12-09  
**Source date:** unknown  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceNetworkEvents, DeviceRegistryEvents, DeviceEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceFileCertificateInfo  
**Keywords:** Onyx Sleet, PLUTONIUM, StoneFly, Andariel, APT45, DarkSeoul, Black Chollima, SILENT CHOLLIMA, Tdrop2, North Korea, TigerRAT, SmallTiger, LightHand, ValidAlpha, BlackRAT, Dtrack, Dora RAT, JelusRAT, VinoSiren, HazyLoad, Sliver, Chaos C2, Ngrok, Maui, H0lyGh0st, Epsilon Red, Impacket atexec, Invoke-WebRequest, web shell, Log4Shell, TeamCity, fake Tableau code-signing certificate, password-protected archive, Defender tampering, mass file rename  
**MITRE:** T1190, T1059.001, T1059.003, T1547.001, T1562.001, T1553.002, T1560.001, T1486, T1105, T1090, T1041, T1204.002  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Onyx Sleet* (Defender TI actor profile). The catalog record carries no created or publication date and no public article URL was supplied, so the source date is **unknown** (it is not the date the profile was analyzed). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Onyx Sleet** is a North Korea-based nation-state actor that Microsoft has tracked since 2014 for global cyber espionage and, more recently, selective ransomware activity for financial gain. Targeting spans defense, engineering, energy, manufacturing, education, healthcare, financial services, IT and South Korean domestic software ecosystems, with prominent activity in India, South Korea and the United States.

The profile describes a stable but evolving attack chain: spear-phishing and exploitation of public-facing applications (zero-day and N-day, including Log4Shell, TeamCity, Ivanti Connect Secure, Fortinet products, Wing FTP Server, Apache ActiveMQ, Confluence and PaperCut), malicious PowerShell that downloads payloads, custom RATs, backdoors and proxy tooling, invalidly signed binaries impersonating Tableau Software, password-protected archive collection, and ransomware deployment. Because the profile is an actor-level summary with no source hunting queries, the durable coverage here is **behavioral** (web-service shell spawning, PowerShell download cradles, autostart persistence, Defender tampering, password-protected archives, mass renames) plus a retrospective **published-indicator sweep**.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Public-facing application exploitation leading to shells spawned by web/application server processes (T1190) — Query 1 |
| Execution | PowerShell / `cmd` download cradles and encoded commands that open a network connection, including `Invoke-WebRequest` spawned by Impacket `atexec` (T1059.001, T1059.003, T1105) — Query 2 |
| Persistence | Registry `Run` / `RunOnce` autostart values pointing at user-writable paths or script hosts (T1547.001) — Query 3 |
| Defense evasion | Microsoft Defender tamper events and Defender disable / exclusion commands (T1562.001) — Query 4 |
| Defense evasion | Payloads signed with an invalid certificate impersonating Tableau Software (T1553.002) — Query 5 |
| Collection | Password-protected archive creation with 7-Zip / RAR / WinRAR (T1560.001) — Query 6 |
| Impact | Bulk file renames with a new, consistent extension — ransomware encryption behavior (T1486) — Query 7 |
| Command and control | Published actor domains, IP addresses and payload URL (T1105, T1090, T1041) — Query 8 |
| Malware | Published SHA-256 / MD5 hashes for TigerRAT, LightHand, ValidAlpha and other Onyx Sleet payloads (T1204.002) — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Profile is actor-level, not a single incident** | Perception's detections are generic behavior rules (web-shell parents, PowerShell cradles, Run keys, tamper events, archives, bulk file change). They are not Onyx Sleet-unique; treat hits as leads that need correlation, and use Queries 8 and 9 for actor-specific signal. |
| **Application runtimes legitimately spawn shells** | Query 1 includes `java.exe`, `node.exe` and `python.exe` as parents (Perception's list). Build servers, developer tooling and CI agents routinely do this; confirm the host is a web-facing server before escalating. |
| **Developer and AI-coding-agent runtimes run PowerShell with `curl` / `Invoke-WebRequest`** | Query 2 matched IDE and coding-agent runtime parents during testing. Add those parents to the exclusion list for your estate. |
| **Name-based exclusions are evadable** | Queries 2, 3, 6 and 7 exclude known installer and management-agent process names. An attacker can reuse such a file name; Query 3 anchors installer names to their exact release file name, but all exclusions should be reviewed by path or signer before promotion. |
| **Registry value data and file renames depend on sensor coverage** | Query 3 relies on `RegistryValueData` and Query 7 on `PreviousFileName`. Confirm both are populated on your devices before trusting a zero. |
| **Perception's volume-only ransomware rule is far too noisy** | 75+ file events across 8+ folders in an hour is hit by every installer, updater and servicing process. Query 7 requires renames that change the extension to one consistent new extension instead. |
| **App Control "audited" events are not tampering** | Perception's tamper rule included `AppControl*Audited` events, which fire thousands of times per month in an App Control audit deployment. Query 4 keeps only `TamperingAttempt` plus Defender-disable commands. |
| **IOCs rot** | The published indicator list is explicitly partial and operators rotate infrastructure; Queries 8 and 9 are retrospective sweeps, not durable controls. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Web or application server process spawns a shell](#query-1-web-or-application-server-process-spawns-a-shell) | Investigation | `DeviceProcessEvents` |
| 2 | [PowerShell or cmd download or encoded command that connects out](#query-2-powershell-or-cmd-download-or-encoded-command-that-connects-out) | Investigation | `DeviceNetworkEvents` + `DeviceProcessEvents` |
| 3 | [Registry Run-key autostart pointing at a suspicious value](#query-3-registry-run-key-autostart-pointing-at-a-suspicious-value) | Investigation | `DeviceRegistryEvents` |
| 4 | [Defender tamper event or Defender disable / exclusion command](#query-4-defender-tamper-event-or-defender-disable--exclusion-command) | Investigation | `DeviceEvents` + `DeviceProcessEvents` |
| 5 | [Executable signed with the fake Tableau Software certificate](#query-5-executable-signed-with-the-fake-tableau-software-certificate) | Investigation | `DeviceFileCertificateInfo` |
| 6 | [Password-protected archive created with 7-Zip, RAR or WinRAR](#query-6-password-protected-archive-created-with-7-zip-rar-or-winrar) | Investigation | `DeviceProcessEvents` |
| 7 | [Bulk file renames to a new consistent extension](#query-7-bulk-file-renames-to-a-new-consistent-extension) | Investigation | `DeviceFileEvents` |
| 8 | [Published indicator sweep — Onyx Sleet network infrastructure](#query-8-published-indicator-sweep--onyx-sleet-network-infrastructure) | Investigation | `DeviceNetworkEvents` |
| 9 | [Published indicator sweep — Onyx Sleet file hashes](#query-9-published-indicator-sweep--onyx-sleet-file-hashes) | Investigation | `DeviceFileEvents` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Onyx Sleet*, transcribed from the Perception Threat Intelligence report for the catalog record. The profile notes the list is **partial**; the original public source was not supplied, so values were not re-checked against a public page. Values are defanged below; Queries 8 and 9 use plain forms. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| Domain | `efine-post[.]com` | Onyx Sleet-related domain |
| Domain | `files[.]surveillance-online[.]com` | Onyx Sleet-related domain |
| Domain | `surveillance-online[.]com` | Onyx Sleet-related domain |
| Domain | `americajobmail[.]site` | Actor-controlled domain |
| Domain | `privatemake[.]bounceme[.]net` | Actor-controlled domain |
| Domain | `ww3c[.]bounceme[.]net` | Actor-controlled domain |
| Domain | `advice[.]uphearth[.]com` | Actor-controlled domain |
| IP address | `45[.]61[.]148[.]153` | Profile indicator |
| IP address | `84[.]38[.]134[.]56` | Source-listed IP (also hosts the payload URL below) |
| IP address | `45[.]155[.]37[.]101` | Source-listed IP |
| IP address | `213[.]139[.]205[.]151` | Source-listed IP |
| IP address | `109[.]248[.]150[.]147` | Source-listed IP |
| IP address | `162[.]19[.]71[.]175` | Source-listed IP |
| IP address | `147[.]78[.]149[.]201` | Source-listed IP |
| URL | `hxxp://84[.]38[.]134[.]56/procdump.gif` | Source-listed URL |
| SHA-256 | `F6B55E84BE4B8E3F9BBABFB030E9161609E15AD53BE1F3FE02CC6791F7F6E974` | Profile indicator |
| SHA-256 | `CBF1C4A02A84EDE2A0BB2BF37F13BDB0F32144592B4AB3B85910733A0BFA9757` | Profile indicator |
| SHA-256 | `000752074544950AE9020A35CCD77DE277F1CD5026B4B9559279DC3B86965EEE` | Profile indicator |
| SHA-256 | `791C59A0D6456AC1D9976FE82DC6B13F3E5980C6CFA2FD9D58A3CC849755EA9F` | Profile indicator |
| SHA-256 | `06192B03345DDA669C9F143C9C1640E3D5BFE779DDBC5F91FF7AE9BEE458D394` | Profile indicator |
| SHA-256 | `AC6F6C77E0C9082F85324DCDE9AABBDD1C4DCD51B78E45D1D8ACE4D1648213DD` | Profile indicator |
| SHA-256 | `22B2E769FEBFA1626CB3B2F6F208F3F51EE842EB0C2608A4D3309BCA89D93555` | Profile indicator |
| SHA-256 | `D71F478B1D5B8E489F5DAAFDA99AD203DE356095278C216A421694517826B79A` | Profile indicator |
| SHA-256 | `AB491C95173CE7BC19B44A6C497A8C513FD48CFEB24F143562F2F2C68D518F7A` | Profile indicator |
| SHA-256 | `3CC06871FECC2CFE327A0A33C7D9B7F1C30B46D7EB6CA86B062D05A95D4B8D81` | Profile indicator |
| SHA-256 | `9A5504DCFB7E664259BFA58C46CFD33E554225DAF1CEDEA2EC2A9D83BBBFE238` | Profile indicator |
| SHA-256 | `02135F60F3EDFF0B9BAA4C20715EE6A80C94F282079BF879265F5E020D37CF88` | Profile indicator |
| SHA-256 | `9F90670D2197496F7D9D20152FE822238D9806716BAF55C0078EEF937DC8DFDB` | Profile indicator |
| SHA-256 | `9AC31CE26749874B8F9E080CBE10E6D9C4D0FA9C8EDB17685291E031D7F82949` | Profile indicator |
| SHA-256 | `f32f6b229913d68daad937cc72a57aa45291a9d623109ed48938815aa7b6005c` | TigerRAT |
| SHA-256 | `0837dd54268c373069fc5c1628c6e3d75eb99c3b3efc94c45b73e2cf9a6f3207` | TigerRAT |
| SHA-256 | `29c6044d65af0073424ccc01abcb8411cbdc52720cac957a3012773c4380bab3` | TigerRAT |
| SHA-256 | `fed94f461145681dc9347b382497a72542424c64b6ae6fcf945f4becd2d46c32` | TigerRAT |
| SHA-256 | `868a62feff8b46466e9d63b83135a7987bf6d332c13739aa11b747b3e2ad4bbf` | TigerRAT |
| SHA-256 | `f1662bee722a4e25614ed30933b0ced17b752d99fae868fbb326a46afa2282d5` | LightHand |
| SHA-256 | `1b88b939e5ec186b2d19aec8f17792d493d74dd6ab3d5a6ddc42bfe78b01aff1` | LightHand |
| SHA-256 | `3098e6e7ae23b3b8637677da7bfc0ba720e557e6df71fa54a8ef1579b6746061` | LightHand |
| SHA-256 | `8daa6b20caf4bf384cc7912a73f243ce6e2f07a5cb3b3e95303db931c3fe339f` | LightHand |
| SHA-256 | `7339cfa5a67f5a4261c18839ef971d7f96eaf60a46190cab590b439c71c4742b` | LightHand |
| SHA-256 | `c2500a6e12f22b16e221ba01952b69c92278cd05632283d8b84c55c916efe27c` | ValidAlpha |
| SHA-256 | `c1a09024504a5ec422cbea68e17dffc46472d3c2d73f83aa0741a89528a45cd1` | ValidAlpha |
| MD5 | `45EF2E621F4C530437E186914C7A9C62` | Profile indicator |
| MD5 | `6A58B52B184715583CDA792B56A0A1ED` | Profile indicator |
| Certificate signer | `INVALID:Tableau Software Inc.` | Fake Tableau certificate signer used with Onyx Sleet payloads (Sliver sample) |
| Certificate signer hash | `6624c7b8faac176d1c1cb10b03e7ee58a4853f91` | Fake Tableau certificate signer hash |
| Certificate serial number | `76cb5d1e6c2b6895428115705d9ac765` | Fake Tableau certificate serial number |
| File name | `SmallTiger.dll` | SmallTiger DLL delivered during lateral movement |
| PDB path | `I:/01___Tools/02__RAT/Black/Client_Go/Client.go` | Unique PDB string in ValidAlpha samples (not directly queryable in Advanced Hunting) |

Behavioral pivots that are **not** indicators: Impacket `atexec` spawning PowerShell `Invoke-WebRequest`, Themida- or VMProtect-packed executables, Ngrok tunnels, SOCKS proxy tools and RMM tools (see General Tuning Notes for deferred behaviors).

---

## Query 1: Web or application server process spawns a shell

**Purpose:** Detects post-exploitation command execution after public-facing application compromise: a web server or application runtime (`w3wp`, `httpd`, `nginx`, `php`, `tomcat`, `java`, `node`, `python`, `ruby`) starting a shell or script host, or any child whose command line carries a discovery or download term. A clean result is zero rows on hosts that do not run web-facing services.  
**Severity:** Medium  
**MITRE:** T1190, T1059

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Web or application server {{InitiatingProcessFileName}} spawned {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A web or application server process started a shell, script host or a command carrying discovery or download terms. Review the command line and parent process, confirm whether the host runs a legitimate application job, then check for web-script writes, PowerShell download cradles (Query 2) and outbound connections from the same device. If unexpected, isolate the device and review the web application for compromise."
adaptation_notes: "Row-level single table; scheduled 1H because the query uses let statements. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's parent and child lists were kept unchanged. Live result was zero in a 30-day window; telemetry baseline confirmed web-runtime parents exist but none spawned shells, and a synthetic datatable positive/negative proved the predicate (positives: web parent plus shell, web parent plus suspicious term in a non-shell child; negatives: non-web parent, web parent plus benign child, non-ProcessCreated action). False-positive rate against real web servers was not measured."
-->

```kql
let WebServiceParentProcesses = dynamic(["w3wp.exe","httpd.exe","nginx.exe","php-cgi.exe","php.exe","tomcat.exe","java.exe","node.exe","python.exe","ruby.exe"]);
let ShellOrScriptHosts = dynamic(["cmd.exe","powershell.exe","pwsh.exe","sh.exe","bash.exe","cscript.exe","wscript.exe","mshta.exe","rundll32.exe","regsvr32.exe"]);
let SuspiciousShellTerms = dynamic(["whoami","ipconfig","/c","-enc","encodedcommand","downloadstring","invoke-webrequest","curl","wget","certutil","bitsadmin"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType =~ "ProcessCreated"
| where InitiatingProcessFileName in~ (WebServiceParentProcesses)
| where FileName in~ (ShellOrScriptHosts) or ProcessCommandLine has_any (SuspiciousShellTerms)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-Vw56sgHFi1tsQDN0QNC0SIB1SxcDe4iDgqbOFlOK1EjKiue5f_s-UpblpMn2uJc9iT_uyO_uvvuobWZExdlZ9jsvyDoSda2VFEFZQ57dmh3Vzkr2nnwtWuNJkC9Z6yzP_mjYbWb8EOCuORCOuIGLknwtHJtw3Tmyp7dUbHCPkqPbeda-busJP_A8y-dZGUJdHGZmpczDYVaX9YlcqeP5YRxsBZSH6b1Yi-EUW_DgtAmlNYepaxabbnI3_nFuIuybGM6v7kY6VYdL68MTvLIaANa2ZZfiH5ZaXx4mR8OFOJpIn04_zNsn88qXQRyBNIXWr18NC7zya9cvDMgbXyupbONTDDN21dNclxbDdIaqpTVLtUqT72T6nLDpBvgiaYW0VSVMkZYK2xptReGDU6bzUmZtv_BJywvHKL4PXWyN011QK96vsAtNUN3qQgUvikqZPfALTgzpuPF-DZ74ufmL2pIdE27CsSDf56AqHo3pJxIrO5qW48HmXEaD2aZmevuV5tn-qHeORWBgHyyvjAoKXDarvc0HpfkX8B33fKXRi3w9uuyxx7dUGcem6RF02ftZGaZS-M_CbODyTI3S-Wire5aBZgjUB1HVOf3GtXXhqsipS9IwihByRC5tY8KjyYWthDL5AShGVhfsrkUo82eQ5XRzeT7NX87NM1uP3L_Z7ZLXu0MXXKP5gjuGo1JQhwsOCNVTjZSd8EOtrQqdxuwZRyC2bNKKWIYoOs0COnSyFBIXPVIleCB1lfJ8Bi0CF3udeqJeaKLIIRpFvckpCU1OSWFygpTk1GlITlE8sIMGwEaSi5yiTowJdXEhAehEL97RxUUlQsnTnaiyLJUuwBjr-RCRjjSQwjnFUTQL5aUFzE306XuLEGo1oXOSmgUgs290IOXpT3aWnG09IZIyaVIoRYAjcIYYW4y8T4_vWOwnSL7QaL6ZCvqfRX27fZEAu10n9VzA6mgRztvtQMfdrr_t_1r_R7VeJhk2cnNlPirTBPbZ2Q-nOXQad62FvrSNw9J0crqv1A0DlQoblKniQjVVX8J3kM6VdXHjfV8d7FUqOJ6xLI2Kep-d3Waz6fTNKbZm09Pv32R36HaOWWCD56NTZphl56lY__I_ERMOku3znR9nO7ke0hszu4nBv5xYP4F6rhW3yN2TusRBnTSqvzqn9BS6Koo87F1ySvci27GCmlfojgpZeRTBvV3k0RbMLFl-oSVgxNrskbfILeP06_iXkOR-ACmdKDTYMfoU_5ro1Tjhsk1YQMWLCMhwlz5agvIJkY8PT5E6bkJXS2oM-glWDHIrb3WEF-06k3SgG5IQK3AMPoIdGiryBykBGS54qaIWpMrdbver8X1FIT8K8N3wwfiq-KBYF7DcZv0jlZp-P9yBff4cjyh-CoNreHe3-xu6Gld0YwoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows on hosts without web-facing services. A hit is a web or application runtime starting a shell; review `ProcessCommandLine` for discovery (`whoami`, `ipconfig`) and download (`curl`, `certutil`, `Invoke-WebRequest`) activity.

---

## Query 2: PowerShell or cmd download or encoded command that connects out

**Purpose:** Detects the Onyx Sleet pattern of PowerShell `Invoke-WebRequest` / download cradles and encoded commands (including PowerShell spawned by Impacket `atexec`) followed by a network connection from the same process within 30 minutes. A clean result is zero rows outside of administration and developer tooling.  
**Severity:** Medium  
**MITRE:** T1059.001, T1059.003, T1105

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Download or encoded {{FileName}} command with outbound connection on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "PowerShell or cmd ran a download or encoded command and then connected to a remote host. Decode any encoded command, review RemoteHosts and the parent process, check whether the destination matches the published Onyx Sleet indicators (Query 8), and isolate the device if the activity is not an approved script."
adaptation_notes: "Join of DeviceProcessEvents and DeviceNetworkEvents; scheduled 1H. Hunting form uses Timestamp > ago(30d). Tuned versus Perception: the bare http and https terms (which matched almost every management script) were removed, and Azure guest configuration, Cloud Managed Desktop, Intune and Defender agents were excluded as parents. Remaining live hits were a developer or AI-coding-agent runtime running PowerShell with curl or Invoke-WebRequest; add such parents to the exclusion list for your estate. Hits are deduplicated per process. Live execution returned rows; no zero-result proof was needed. False-positive rate beyond the exclusions was not measured."
-->

```kql
let SuspiciousInterpreters = dynamic(["powershell.exe","pwsh.exe","cmd.exe"]);
let DownloadOrEncodedTerms = dynamic(["downloadstring","downloadfile","invoke-webrequest","iwr ","wget","curl","bitsadmin","certutil","frombase64string","-enc ","-encodedcommand","-ec "]);
let NetworkActionTypes = dynamic(["ConnectionSuccess","ConnectionRequest","ConnectionAttempt"]);
let KnownBenignParents = dynamic(["services.exe","sccmexec.exe","intune-management-extension.exe","gc_worker.exe","gc_service.exe","microsoft.management.services.cloudmanageddesktop.agent.exe","windowsazureguestagent.exe","collectguestlogs.exe","agentexecutor.exe","senseir.exe","sensecm.exe","compattelrunner.exe","msiexec.exe"]);
let CorrelationWindow = 30m;
let InterpreterProcesses =
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType =~ "ProcessCreated"
| where FileName in~ (SuspiciousInterpreters)
| where ProcessCommandLine has_any (DownloadOrEncodedTerms)
| where not(InitiatingProcessFileName in~ (KnownBenignParents))
| project ProcessTimestamp=Timestamp, DeviceId, DeviceName, ProcessReportId=ReportId, FileName, ProcessId, ProcessCommandLine, AccountName, AccountDomain, InitiatingProcessFileName, InitiatingProcessCommandLine;
let ProcessNetwork =
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType in~ (NetworkActionTypes)
| project NetworkTimestamp=Timestamp, DeviceId, InitiatingProcessId, RemoteIP, RemoteUrl, RemotePort;
InterpreterProcesses
| join kind=inner ProcessNetwork on DeviceId, $left.ProcessId == $right.InitiatingProcessId
| where NetworkTimestamp between (ProcessTimestamp .. ProcessTimestamp + CorrelationWindow)
| summarize NetworkEventCount=count(), RemoteHosts=make_set(coalesce(RemoteUrl, RemoteIP), 10), arg_max(ProcessTimestamp, ProcessReportId, DeviceName, FileName, ProcessCommandLine, AccountName, AccountDomain, InitiatingProcessFileName, InitiatingProcessCommandLine) by DeviceId, ProcessId
| project Timestamp=ProcessTimestamp, ReportId=ProcessReportId, DeviceId, DeviceName, AccountName, AccountDomain, FileName, ProcessId, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, NetworkEventCount, RemoteHosts
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbY8aNxD-KxbKB1A5yilt1Kai0vVIFNS8XHNU-ZCLTsY7gIPX3tpeOI6S397H3tcDklaN-q0SQt6Z2Xl5ZsYzu-tonlLnaefKbMheL0kpZiwTacISs9HK8CQ8kxYmoYQJk6ZcJ8wvuceD1iS8Yyb3nX7nj5zsdkp3HtoUeXadu0wKaXI30Z5sZgn_jo1YsoVNKbrvbzpZsOqC1QHd0U2nD9LGLesH-FGcP_R-utFB67j06o19Vvg0JZseaK08d95KvYiKKtJcqkKz1GuzorMNzSzBc-cL6sayeNgsqKCI3Kp4mEnveJJKXZDJ-tzLgjW3Jp1xR0--a1k8A2asPgVPS_BKWmDWUb0mvzF2dSG8NHq6zeggossCajCvcyHIuaikob5txdBQL7ynNPMtO79q4PALabnQV9yS9gd2HNm1hP46AU6IFGdRE6T2uaYzBMIXlELDGTJO2sFcLbMQtyEasm1KqbomwaI1zsz9oNE1qO0LZfKkYCQJuZU32QBniFTvb6RGUh2_zy0tQvAP2cIoBRQiR5lFE1EUCyHl3jQOOoRA8uBZpC11acYBp7I50G3kUicbeGqYL421pHjIwbvoJlB-PExLbqsdrqwJ2QzpvtFjCrGXpGfrkJ0b_SfbLMkSQ1khEii89TKlbo_9zPjCdM-XvUamKR82-oTyKlVdWuKeUHeN5HO0wWs0PtR-Yt3TndpSXCkqCvil1MSW3N1yvWXd0w3Zelkb351o6SXw0ItS1UMHjsuyFxVk1nxEEiv7U0SOPKfZqD71WYHaJKlOQWu_euMtZcb6STKqDv069FomEI8D7ANNYXLtC9nyYWxSLnWffTaeE6yW0rIASkbZ9E3qS8JXpj4ienyhPAC0ZP8NoEehBOJbSo2nyVV1-t2q6ngFiBHiqfoOxj8aqdkK_TCSoYcOYTC6ZfqRItwMtVk2GrFHVi6WfnDCqQaGw7jYDAQizbqHJcQGg6OyYt8cd26EzeVIoZX3tYGYostQEaNYF91ehcEL47wbpXxFuPF8VxiuyAnqHoE1ucI750P8cbu4TfndkYtHVfywxI8K-b-u3h6bbVspegB_VVhNRR1HUzfjZ8I6DPBLIfzjLv6XsfaPM_0gw9h3bK5ojNxamYVywdYzRsmHfcgvib3R2zt2rQjtHgeH1czMWWvLmhQLyDualcObfdusXMLyBHXDwq51sHs51pVaqDyB3219LuMbDTHkaIJZJVawzOOg67E5hiEkI5MzXTacqBcFFjaY6LYLd3JWwME20i_Rso-HDGtP7jGW2QUTirhmllyuPJOO3ZM1zGIShzXQyYRCnHFRktiGYifFMBJakzIZ-t4bo-D8ABiiOayfSq_CCjo-sXDudlW-9vt6-wx-BWszpCVph4HfbteU0H5fmfg_T1-Xp3lckrXYTvSrwkTn6ZNhP2yD2Ni4emFyC9L5YFgCfg0tVvot0E4pkXlaZeISsS6MDYxncQkLKeljG_SWpiSWWgaQO0_fd6bnw-9_HAyH52BX58fxjIfOBzQgBahJA_RizrmT3zEWMPAvfs0UXzSYEiXSYHmDd2zsd7ZEww9wM4WXWNh5Dt7vQ3AtadO-HyqdKKqwz1Sp6jOxJLEK0wpMGyWSMNx1kYCUewgUlZnlMyXxbZS0axQzSQqOzRXl9Vv44GI_hAkCY9IZzC0qVYYWYHIenzjAWSMXoQqwjLGARwaH1lBdtEVIMbyEzJjmMlyLEcz3u5IaFghg-4oL1BnVwpPkuSSVQHLXqa7w2F7lcY8CcRcY__gk9Dan_Yf9X1yonNJwDgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** Few rows in a managed estate; remaining hits are usually developer tooling. A hit is a PowerShell or cmd process with a download or encoded command that also connected out; decode the command and review `RemoteHosts`.

---

## Query 3: Registry Run-key autostart pointing at a suspicious value

**Purpose:** Detects `Run` / `RunOnce` / `RunServices` / `Policies\Explorer\Run` value writes whose data points at a user-writable path (AppData, Temp, ProgramData, Public, Downloads) or a script host / LOLBin, excluding known installers and updaters. Onyx Sleet uses registry autostart persistence for its custom RATs. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Suspicious autostart registry value {{RegistryValueName}} set by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Run or RunOnce value was set to a user-writable path or script host. Review RegistryValueData, the initiating process and its signer, locate the referenced file and hash it, and compare against the published indicators (Query 9). Remove the value and isolate the device if malicious."
adaptation_notes: "Row-level single table; scheduled 1H because the query uses let statements. Hunting form uses Timestamp > ago(30d). Tuned versus Perception: the key predicate (loose has_all/has_any on software, microsoft, windows, currentversion plus run, policies, explorer) matched Edge, OneDrive and runtime-installer writes; it is replaced by an exact key-suffix regex, a suspicious-value-term filter and exact-file-name installer exclusions. Live result was zero after tuning; telemetry baseline confirmed Run-key writes with RegistryValueData populated and a larger set of matches before the value filter and exclusions. A synthetic datatable positive/negative proved the predicate, including that a look-alike installer file name is not excluded. False-positive rate was not measured."
-->

```kql
let KnownInstallerProcesses = dynamic(["msiexec.exe","trustedinstaller.exe","tiworker.exe","setup.exe","officeclicktorun.exe","googleupdate.exe","update.exe","onedrivesetup.exe","onedrive.exe","msedge.exe","chrome.exe","ms-teams.exe","csrss.exe"]);
let SuspiciousValueTerms = dynamic(["\\appdata\\","\\temp\\","\\programdata\\","\\users\\public\\","\\downloads\\","powershell","pwsh","wscript","cscript","mshta","rundll32","regsvr32","cmd.exe /c","cmd /c",".ps1",".vbs",".hta",".js"]);
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType =~ "RegistryValueSet"
| where RegistryKey matches regex @"(?i)\\CurrentVersion\\(Run|RunOnce|RunServices|RunServicesOnce|Policies\\Explorer\\Run)$"
| where RegistryValueData has_any (SuspiciousValueTerms)
| where not(InitiatingProcessFileName in~ (KnownInstallerProcesses))
| where not(InitiatingProcessFileName matches regex @"(?i)^(vc_redist\.(x86|x64|arm64)|powershell-\d+\.\d+\.\d+-win-(x86|x64|arm64)|windowsdesktop-runtime-\d+\.\d+\.\d+-win-(x86|x64|arm64))\.exe$")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, RegistryValueType, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessAccountName, InitiatingProcessAccountDomain
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-VwhhDzZmu_HWZVuHbvOSFg2aLlls9CXOAoY6W2woUiUp_1ji_u37SEmWkzhAX_a2AqnJu-OR9913d7pLNM8peZVc0Fw6b9fsotT9W1ozXnrjPLeeFUZqL_Wccc84c6UrpJCmdGzBVUlJL_lckl1PaOXhR5Fn77VZ6hON00qRPbdGkHPk2GuWrnGdFJ3LaZI7SSsSA_w3TXrTxNvSeUplc6xVyKWxtzsCR74stjszm0lBQklx640t9VYxN2auqCxS7mkrfLQ1mlIrF_TIZS3dCnJH6bzdisyafFfb98Rz1-qddfXuqvvLVAdMxlvYPgbUJmTzR4BM8Y8X4X08LKOn8OspLx4ICmvmludPDEtH1kWD8gZwPNClyIgyPHVbaWGWMM9IqWq7dFlcLJ2wsvB1IO06dxnuCyuAnCr1_XfVhuZuYeuNyNMQNnshmm2zHBRuWC0WN65aNO4Gn1yN0zEtkMqGiW8WpL2b6nu2zMgSAwPJeWn0tZc5dbrsV8bnpjPMuq3NSASDybog9voLm25ZHTEfEyJpbRvde5A9515kYCiioRX7fZp0fpPdgNRRaS2e8RFQwXGQdFAg9_g704LC75hseLXbXUfduUESJEXE36wKZSzZsIZd95t9D4mPPEZWWcbdNddr1tnHmp1wtfGdEy295KE-60J7KxX9iaIGYF9Y55la7H61l73Q_N1ZiGuLanV-Oh10Vj8d3q8OX95zmx--7N631OqDed_CYuenv5S6__gEZGCoS8mhiIs-GBZy_JWnkajAOmAag0J5fCLh2QQeEHZe9IBwYaw_SXusoli7CiH2dmjT26VF72FqKtsn2Xokqrw8i-ce1ZHJc67TU6n3acfvRsM94pEQBig947LWHpucS40ObUtFx1RVMyJFnz4mD5BcaPfsBav5XK0aFmPXcrhlcDgROz9bWulhtsyMIxbaUTUqXDUoQjvqBxN-o4gV3GesMyqKCrIJhbycV52sEp3HroXENK2qy4wNAye-muESjxednp3-IXWP0UqoMg1T6TYwnG3nBm7XKav6vHUDdqbXKzZWhB5cuorH1aDbGXChujF8AgIz3CkRgsA0Mjm7GE3gY8SEIq5x1pXKM-nYP2QNs6DsAOhyXOsn0qswSNuS3blhe2kF3N3dE2JtNgxDiN2soXyWPDAyGgYtdzeb5v7_0_tfpXdmCV84WqxP9AepS2CSvDo86CXAAlBy9c6UFqLh4KBOxZgWBGDWyEOOHlnmTY6O8Oi5sUFx3j4K2lx6i-4uMi1xFZxdJpPhDy9_HBwcDJMr1C8JNAnSKaVVr4JJMorZRUBNeuu0cRep5M3-LOHADuYDdK-FpOW-vuazMEQaLobGGsgYExAwdHKuyfaYMgJxRWtLM0wUvCVlM3A2mmKYZbDvxQ3CKDhmDp_zkNJ4KH6uYFzAq04lfBlkufNX-KhkP3fDA3OzqPxXEcYHOKOaW9NYDkzOMKxUVXshb5jbSMIxzWIMEbPLu1oaujQg_MBFhra7NT5J30pSKSzvkmZUxGqqlxtk3Y0wQPGpiw9W2lxt_gU4xCjsQgsAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a managed estate. A hit is an autostart value that launches from a user-writable path or script host; review the value data and writer.

---

## Query 4: Defender tamper event or Defender disable / exclusion command

**Purpose:** Detects security-control tampering: Microsoft Defender `TamperingAttempt` events (excluding servicing processes) and PowerShell, `sc` / `net` or `MpCmdRun` commands that disable Defender protections, add exclusions, stop Defender services or remove definitions. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1562.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Defender tampering ({{Signal}}) by {{ProcessName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Defender tamper event or a command that disables Defender protections, adds an exclusion or stops a Defender service was observed. Identify the initiating process and account, confirm whether it was an approved change, and review what executed on the device shortly afterwards. If unapproved, isolate the device."
adaptation_notes: "Union of DeviceEvents and DeviceProcessEvents; scheduled 1H. Hunting form uses Timestamp > ago(30d). Changed versus Perception: its rule included AppControl audited and blocked action types, which fire thousands of times in an App Control audit deployment and are policy enforcement rather than tampering; only TamperingAttempt is kept and a Defender-disable command-line branch was added (not in Perception's package). Live: the TamperingAttempt branch returned rows and the command-line branch returned zero; the command-line branch was proven with a synthetic datatable positive/negative. False-positive rate was not measured; approved security tooling that edits exclusions will match."
-->

```kql
let KnownAdministrativeTamperProcesses = dynamic(["msiexec.exe","trustedinstaller.exe","tiworker.exe","setup.exe"]);
let DefenderDisableTerms = dynamic(["DisableRealtimeMonitoring","DisableBehaviorMonitoring","DisableIOAVProtection","DisableScriptScanning","DisableBlockAtFirstSeen","ExclusionPath","ExclusionProcess","ExclusionExtension","DisableAntiSpyware","SubmitSamplesConsent"]);
union
(DeviceEvents
 | where Timestamp > ago(30d)
 | where ActionType == "TamperingAttempt"
 | where not(InitiatingProcessFileName in~ (KnownAdministrativeTamperProcesses))
 | project Timestamp, ReportId, DeviceId, DeviceName, Signal="TamperingAttempt", ProcessName=InitiatingProcessFileName, ProcessCommandLine=InitiatingProcessCommandLine, Detail=tostring(AdditionalFields)),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where ActionType == "ProcessCreated"
 | where (FileName in~ ("powershell.exe","pwsh.exe") and ProcessCommandLine has_any (DefenderDisableTerms) and ProcessCommandLine has_any ("Set-MpPreference","Add-MpPreference"))
    or (FileName in~ ("sc.exe","net.exe","net1.exe") and ProcessCommandLine has_any ("stop","config","delete") and ProcessCommandLine has_any ("WinDefend","Sense","WdFilter","WdNisSvc","MsMpEng"))
    or (FileName =~ "MpCmdRun.exe" and ProcessCommandLine has "-RemoveDefinitions")
 | project Timestamp, ReportId, DeviceId, DeviceName, Signal="DefenderDisableCommand", ProcessName=FileName, ProcessCommandLine, Detail=InitiatingProcessFileName)
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WW2_bNhT-Kwd6sgHFSwasDxk8wMsFMzZ3QWysD3VQMOKxxVUiNZKyo3rub99HXWzHddoA2-Py4Ijk4bl837lwE2mRc3QZXfOCtWRLXuQF_vGKtSdjaXcglROPGdN3xE9JVjplNCUmz4WWURz9VbKtZvzkoStjT79qs9YjmSutnLfCqxXPas131iTsHDsakqxgXSW99_Mod4qfOBngZx7F88jb0nmWSjsvsozt_kCtjf14sOHYl0Wzeuj_ONfBeuf0dePzjG1-ZK89uWeReZXzxGjljVV6WetsT3_mVKyUsadPx7-P_kA0nhMPLA5PpolVhZ8mQutjjZlJPo78rbLOT5mbWzcdnnfCp0c7DVrPN2-ePGt3ZHOkvZoW1VrYBpZp-ZgrPwXmGbsrox34bBEqdbire9e8UgnfBKbdXNPftE7ZMsFldiGkDwGZXp9-IrE0vYu0fyA0qoOeVQXTcEjzqCEXV0fec17A1IGwNr43BoQKeaCXbUy3KuO3SD7Y-0y9b-dLvzFfWPMnEKcZfHMhWWO658JYP5YxNRHtv4L-mKZqqUU2POVkTK3-IDl80ced2FWT8L8pfUL64DA44IXKht4gHIj0RlKqAJnIbhVnEuHEOwra-_8NE50zlgUK6BkPveeYz6PCrNm6lLNsV07F2qXNok8I5kTglAr3QeiKeqfK7Nu3kJvszybFncV1yzppDAOgo82acfyhC33hudu3Cs3-8Pvitd5DiTdFfS0xeqGaQpWMBvLK---UbiBoKg5F2XjxTsJdz7ZdvFVuukrqxcRNipvQEk7GNvwM_ibFVS7vS92E8RUvIHt2z7lZMZxQus4udIp_XyZHtLZmj4vla7WxS_8XK6qPmWHLDK67ulnC93oKhW7qyHFSWuWrMxDjrcnaqQQ1lzRRiTXOLPZdno7ruplejnr1pMIQWUKjRaThq9g1lAbbUALTUAIxuQTTDSkUWOlo6GacI58Kv5uCO9vFbgK4mISU--mIdUiwvWjjAyYf1NuaOJJ75gY0oiRjoXHmysyTcvSJrSFr1m4AuATGoJ8pn52Y1yGw3mbTULjd9umxos3mgK7tljCvN5s94dttp_N_Dl7NwcIyXjo6qcZ6onTp2UWXb87jSGmU-0pkv5jSYuticN5iOwUMAUUAm6pl2kF-hd68NLbqmHQYwyI4DAGMbYtemqRawRa0vY9mFz-8-X5wfn4RPaBsOMARwpFN74dINKIXX3Cig-8Zeu5l-BxIOXjkQUXAELtfwEhrtCHzGFYsBzSWMKkWFQyFRt2Vfkd3zbVIElNqH1Pdc20eRhPELSlfa4NpUeACFFKSCkzAuL5nkbi8hjRCCC9FYC9DSgdTsk5qcin6W1aRWIAMPIQk-BwvqNSdwhh8mgzQH9wKrAavfXXQRYH5pt0NgxX4TkSSorHthMeyGePR5Sbq2mlNZvu5RU64EVIcD2K8ZXn7sP0HhfU-j2wLAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a managed estate. A hit is a tamper event or a command that weakens Defender; review `ProcessCommandLine` and `Detail`.

---

## Query 5: Executable signed with the fake Tableau Software certificate

**Purpose:** Detects files carrying the invalid code-signing certificate that Onyx Sleet used to impersonate Tableau Software (seen on a Sliver implant): the published signer hash or certificate serial, or any signer containing "Tableau Software" that is untrusted or flagged `INVALID`. A clean result is zero rows; a legitimately signed Tableau binary is trusted and not matched.  
**Severity:** High  
**MITRE:** T1553.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "File with fake Tableau Software signature on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file on the device carries a certificate matching the published fake Tableau Software signature. Use the SHA1 to locate the file and its executions (DeviceProcessEvents), isolate the device, and submit the file for analysis."
adaptation_notes: "Single table; scheduled 1H because the query uses let statements. Hunting form uses Timestamp > ago(30d). Not authored by Perception; built from the TI report's certificate indicators and its recommended action to hunt invalid Tableau-impersonating certificates. Baseline confirmed SignerHash and CertificateSerialNumber are populated on every row and IsTrusted is false on a small share of rows; the live result was zero and a synthetic datatable positive/negative proved the predicate (hash, serial, INVALID-prefixed signer and untrusted Tableau signer match; trusted Tableau signer and unrelated untrusted signer do not)."
-->

```kql
let FakeSignerTerms = dynamic(["Tableau Software"]);
let FakeSignerHash = dynamic(["6624c7b8faac176d1c1cb10b03e7ee58a4853f91"]);
let FakeSerial = dynamic(["76cb5d1e6c2b6895428115705d9ac765"]);
DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| where SignerHash in~ (FakeSignerHash) or CertificateSerialNumber in~ (FakeSerial) or (Signer has_any (FakeSignerTerms) and (Signer startswith "INVALID" or IsTrusted == false))
| project Timestamp, ReportId, DeviceId, DeviceName, SHA1, Signer, SignerHash, Issuer, CertificateSerialNumber, IsSigned, IsTrusted, SignatureType
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW_jNhD9KwOdbEA1rCSynSxSwNgkiIFuWtRuL3GwoKiRxZYiXZJyorrub--QkmJ7u0WPvfRGUG--3nsc7SPFKoxuovs35LVjmUSwYqMwh1fhSnAlQsF-RVj5T6yGpS7cKzMIHI0TheDMYRRHv9VomhW-OUol0cEDxSx9HrNCU1m4hbyhSoIPntfRl7nW0cvww1qdxz0yW56HTSYXV3yazQrGeDKd5AlPeJaMs_ElThHTGbuapZfFdfJlOjSCyfNU0wnP0jzBCb_IJrPr9OpiliTpdJzm14xPJ2mX4g53guODkPjxOO1CFXqt_oDXEokGoTZondDqsxMVDobwLbCNHiTl8Ig5GUioP2FwPuQQtIGT_G2_T3WVoTnBh9uAHbSxUDL7manmNF8gewhM5e8o65hxNoi5jhZPP8-_W9ytI59nYVemto6kvr0lkaXFYWh6a_QvyB2saCCKrrYx_Ihbbdwij6Gl5Hh6IvvEsHycJ3E3Z3wyb0xFbO3v_mFADwjwPD7202Zgrja4arbeXqaWeIeWG7H1XJPJ7tBRjxYKEscCZ8Y0JEXwq1A7JkUOXOf4jTez_3BiVwIxB9-r5g2WEskltSUOnAZRbdFYrTzmb34fWEQFWgGjKLHz2lRbyZQb3oSq2zqTwpaUyb7LU3qaTyvbMHrsr71yHZJr5ZgIbX7tcbT9Cgu1cp1gFF9IttnQsZN0BHPgFKjAoK1lwP-ORoPRr_YDNS1xI8ii1IVs-ife18qEYqbxIX0B7yClHRCe00wj0oBJGmQlnPTrwr-JdkN8fTvYXkDP2H5_9Mrh0Kf6X8__Vs_CIG1txZuF-iRU7dBGN5NxHAnl0BDjj7o2dJWMxp1gSySWhGtIrVJsyl7Hj9TCRpsmiFigsni_Y9arGkeVcPSGkZdKUC3K9hytkjS9HI3HF9ELvWvkuqpQ5ZjPuXcCQaJ5MIGXxuuQB-sERwhyBjvjP4zT--So2L94cgQ_WQwhfm95p0jdGQnb2p4uQW7E8Ff0fcGg9fAPRnO09n6HytlhTBxr2Ye2rcYh2tYZDX_MWASLMNlYYT37FE5UEmHkk27w5313G5beTfSJ-dnwHbzIHwTKnJD7qF_DgfTueCDt7NxapJ8w6Y6Hl8NfQ9orlN8HAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is a file bearing the published fake Tableau certificate or an untrusted Tableau-named signer; pivot on `SHA1`.

---

## Query 6: Password-protected archive created with 7-Zip, RAR or WinRAR

**Purpose:** Detects collection staging: an archive utility run in add or update mode with a password option (`-p`, `-hp`). Onyx Sleet creates password-protected ZIP archives of collected files before exfiltration. A clean result is zero rows; legitimate encrypted-archive creation by users will match.  
**Severity:** Medium  
**MITRE:** T1560.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Password-protected archive created by {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An archive utility created or updated a password-protected archive. Review the command line for the source folders and archive path, identify the user and parent process, and check for an outbound transfer from the same device shortly afterwards."
adaptation_notes: "Single table; scheduled 1H because the query uses let statements. Hunting form uses Timestamp > ago(30d). Changed versus Perception: its archive rules (CAND-010 and CAND-014) matched every process that writes a .gz or .zip file and then connects out, which produced thousands of hits from Office, servicing and agent processes in testing; this query is narrowed to password-protected archive creation by named archive utilities. Telemetry baseline showed archive utilities are rare in the tested estate (only tar). Live result was zero; a synthetic datatable positive/negative proved the predicate (add and update with -p and -hp match; no password, extract mode and a non-archive tool do not). False-positive rate was not measured."
-->

```kql
let ArchiveUtilities = dynamic(["7z.exe","7za.exe","7zg.exe","rar.exe","winrar.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType =~ "ProcessCreated"
| where FileName in~ (ArchiveUtilities)
| where ProcessCommandLine matches regex @"(?i)\s(a|u)\s" and ProcessCommandLine matches regex @"(?i)\s-(hp|p)[^\s]"
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwY7bNhD9lQFPNiAb3kMSYIOkNdYNaqBpF4mLAlltAy45sthSpDqkbCte59s7lCzbyfbQ3HPyiBwOZ957fN4LJysU1-JWhrD1pCc1-YgqogZJqjQbBEUo0_fWxBJeTD6YOoN383fgCf4wjiORiX8apHaFu8ilLEaY92d_j8aaaDDAK9AtX2XU6C4XLz5NcYe5yFIoL-L1KSZJp3hr3OnzfvwydwvcGIW35BWG8NMGXQy5e4RtiYRg3BpDNN59jKbC0Rheg1z70VU5PufMVUpYtTXCq8-Qi2Opm37SXJwz3xiLvzJEXPYzjL4e66LkUMJXlXT6F-MQKhlVybMTrnEHP-Zi9IMZ53kYyccm_eYCOPVbTk5GZf1Yj-_-5Pi-b5P5-ov5ghUPG6KsEjlYe4pLnUEP1DlKk2Q8vfKNi198LHwljctO83LkrUa6lbHM_qPFDJaOIZCR4T7uno8-2bo4yGKhxuICgyJTJxpYMgtMmgugvLXYcQM8y5oLXDNEJyU2He4tUOOYD5BaJxE2tWbWoPIae41KqI9qBt_dAKMJwzIp6_EUfnPtDt5bZJH2wg6n7Avtf1jeDrcG8MXQGO8UPGWAByw8k447_owk0yVTmIOyyO0ShsZGMAE-IXkgvw0vweKaQalSp-gUtTUXm3zxxFKjDy00ASnwINb2MpgyYtIixZWJ9n8-VS6z3w98HA7Alff7swQOh6Hmdxq-hYaCkI3OqXbp3hrXcNPi-vksE8ZFpI20P_uGeOlqOjvC-x43SAwVY1uhNk014H7DDaw9pY2bE9i8WZlIuEJVOsM3ca07sbp69nw2nc2uxD0_HVT8lNBp1L2HcYqYP6VmEMKJF31Bx1PhTNkzNga3EEtGoX-sYJMTMb7dYuDRVPpMphA63xrurDuLMJpt2BRtl53A63JqSbycTCrZQNatsbOpv7vCTJJv4gP7jwamz4WCjxXkq_7KZLu6Ey2Ekh3NtiALRnorSYfER7oxtgssTDKcDoy7_XE1mTtj81Zyk53r9MtL_cag1Zy5F4M7dso_hgdmM8xDQP4ni9Tg4f7wL4E7mXYkBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows where archive utilities are not used. A hit shows an archive utility creating an encrypted archive; review the source paths and what happens next on the device.

---

## Query 7: Bulk file renames to a new consistent extension

**Purpose:** Detects ransomware-style encryption behavior (Maui, H0lyGh0st and Epsilon Red are among the ransomware families the profile links to Onyx Sleet): one process renaming 50 or more files across 5 or more folders within 15 minutes, changing the extension to at most three distinct new extensions. A clean result is zero rows after excluding servicing processes.  
**Severity:** High  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Bulk file rename to new extension by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "One process renamed many files to a new extension across several folders, which is typical of ransomware encryption. Check for ransom notes, isolate the device immediately if confirmed, identify the initiating process and its SHA1, and review the device for earlier staging and defense-evasion activity (Queries 4 and 6)."
adaptation_notes: "Aggregation over a 15-minute bin; scheduled 1H. Hunting form uses Timestamp > ago(30d). Changed versus Perception: its rule alerted on 75 or more file events across 8 or more folders in an hour, which matched thousands of installer, updater and servicing bursts in testing (more than 200 bursts per process in 30 days); this query counts only renames that change the extension to at most three distinct new extensions. After excluding error-reporting, update-client and package-manager processes the live result was zero, and a synthetic datatable positive/negative proved the predicate (a 60-file rename burst with one new extension matches; many different extensions, same extension, an allow-listed process, too few files and a single folder do not). Ransomware that writes new encrypted copies rather than renaming is not covered; add FileCreated burst logic for that variant."
-->

```kql
let KnownBulkProcesses = dynamic(["backup.exe","robocopy.exe","onedrive.exe","onedriveupdater.exe","dropbox.exe","googledrivesync.exe","msiexec.exe","tiworker.exe","trustedinstaller.exe","setup.exe","officeclicktorun.exe","svchost.exe","wermgr.exe","wuauclt.exe","dpkg","apt","apt-get"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileRenamed" and isnotempty(PreviousFileName)
| extend NewExt = tolower(extract(@"(\.[^.\\/]+)$", 1, FileName)), OldExt = tolower(extract(@"(\.[^.\\/]+)$", 1, PreviousFileName))
| where NewExt != OldExt
| where not(InitiatingProcessFileName in~ (KnownBulkProcesses))
| summarize RenameCount=count(), DistinctFolders=dcount(FolderPath), DistinctNewExtensions=dcount(NewExt), NewExtensions=make_set(NewExt, 5), SampleFiles=make_set(FileName, 5), FirstRename=min(Timestamp), LastRename=max(Timestamp), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessAccountName, InitiatingProcessAccountDomain) by DeviceId, InitiatingProcessId, InitiatingProcessFileName, TimeBucket=bin(Timestamp, 15m)
| where RenameCount >= 50 and DistinctFolders >= 5 and DistinctNewExtensions <= 3
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessAccountName, InitiatingProcessAccountDomain, RenameCount, DistinctFolders, DistinctNewExtensions, NewExtensions, SampleFiles, FirstRename, LastRename
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTXPbNhD9K1tOD9RUUe1pnemkVaaOHTee5quxb5abgcGViAoEWACUzLjqb-8DSVFU7PTj0OmlPljk7uNy9-0jdu8SIwpOniTPKr2kudJMjqPJU7AkyPCapDVe-cAmEN_ixytrknHya8WuvoQFT2sO9KOxaxPDvHVWsvcIMaWsRjAl06tZciPksionfMuzZDxLnL2x0pZ1b7CGM6dWfM9QlZkI7Hp75mx5Y2_7-4W1C91CfW1kby-8wuXuPqi1dctBoOAqlJUp44PQeuDwHAaZ2vlcSZZayWWwrjI72Erm1of-fs2uWOyirCtRSb1zZ-Vy0VyIMmx_Hy0Y19ejb2fmlFd4zRla8HwFrv3M_EbrnB2TMgv2Aay_D6rgdERPSSxsepiPdphjGQGXdck0ndIsiXHeNZ3MZgkJk5HyxgYuylCnbx3eZSsfQa8BaeI0vc3oNa-f3wa0LlhtUVEKuxMypN_PknQ2m1z9PJnh78vrL0afowo6HFMfZjSmNzr7p4_fy2ZQVpfNZ9Mu8M6DYtJzo4ISAfx0mtuGAGW_U3pfkW1oXxWFcOoDU8vQia1MmMr4P0UJpxC7MjKcWZ2x89Os9bS3b0XIB5g2v_ab6JGtEah9byGW_B7S6vxjOgLkQhSlbro-AGzLaCFnyvnQZjotlEkvIQIotijheyl2LnG75xJu8X7PNka5pXXhPEP-jdjad9xj8cSCH5O9VOYh78WL48MHzMeyKf4TITvvqS2EMiO6qbsMYi73wA8ad5zEgp5VcslhejOkA2I6KgbaGTSXnk7p6KD5DD7qbuPZc-w1jb6b0lcxZOnsLywD_Qmbf8nrroS_V_K_3YfxkKJ7uv-EyD9S9Z6C97Q6FCfGhas0n7KXTpXxpMLQOOUARj05Ybwt1sLxIx9qTCA20tUNim44FzgcHKWvRKXG9OJA1z_kBz40LXteeqWBescZ5M4kCmsWFHIexKQ5BpBWcaDBjjY2Q04rs2xG3BtT39KFZg6jJ4SJExGRqHYMgrioG7y_sDFULJKEdBaAo525k9JahVwZqJDwYBUiHzIXZqG6pPrp2czWgIdRR8gdM2Ud1c3A7XF-QsckNQuDdHylAw5x-sDOkrNrJDLHWARa6iqL7_DsoL54VW4PvAmYFxht4VIF_dCcj6nsvTN-m3d3n9TuZgOWANgJfbPZvuP_9v4X7Z07xipmZH1uXrV5JU8eH4wTZfD4SugXtnIwHU4OujZd8IqdCjV6lKtFvu3eCZashXXRfF6UGNlwFCo4vmSZG4V3IMpVcnn49TePk2t80CxxPmFl4KxdPuBO3nxMMVqHM6zuuO13yh1XHd0-JiX0luwxznAl80hIqEsl4bHzYdt3IprQSc4Soka_WkDcDWJ3lLcaRTXNyRq9kkLGGYTNuiY1j6vtXDmYAM6wdKl53aBVL_--mmaFgpzbYzfexbUFpQyixxRYOMjREYZEo4yIzHiOavkRr0RXc1ArdIDSn7BER_F-3eAej2JDYx6hPuV5k0XD69VdZ40LHmh-JSSkyD34PDtTrDMg75LtMGo-we5yAzn4YygGyzq2Xt5cb_4AVH_yrPoLAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a healthy estate. A hit is a process mass-renaming files to a consistent new extension; review `SampleFiles` and `NewExtensions` and look for ransom notes.

---

## Query 8: Published indicator sweep — Onyx Sleet network infrastructure

**Purpose:** Retrospective sweep for the published Onyx Sleet domains, IP addresses and payload URL in device network events. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1105, T1090, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to published Onyx Sleet infrastructure from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device contacted infrastructure published as Onyx Sleet-related. Identify the process and user that made the connection, isolate the device, and review earlier execution, persistence and collection activity (Queries 1 to 7) on the same device."
adaptation_notes: "Single table; scheduled 1H because the query uses let statements. Indicators were transcribed from the Perception Threat Intelligence report; the profile marks the list as partial and operators rotate infrastructure, so refresh periodically. Live result was zero in a 30-day window; a synthetic datatable positive/negative proved the predicate (IP, subdomain match and payload URL match; unrelated IP, similar IP and an unrelated domain do not). Extend to more than 30 days in the Sentinel Data Lake for retrospective coverage."
-->

```kql
let IocIPs = dynamic(["45.61.148.153", "84.38.134.56", "45.155.37.101", "213.139.205.151", "109.248.150.147", "162.19.71.175", "147.78.149.201"]);
let IocDomains = dynamic(["efine-post.com", "files.surveillance-online.com", "surveillance-online.com", "americajobmail.site", "privatemake.bounceme.net", "ww3c.bounceme.net", "advice.uphearth.com"]);
let IocUrls = dynamic(["http://84.38.134.56/procdump.gif"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (IocIPs) or RemoteUrl has_any (IocDomains) or RemoteUrl has_any (IocUrls)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, RemoteIP, RemoteUrl, RemotePort, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVV224bNxD9FWKfZGBNay3JShy0gGA3qIBcVEd5soyAJkdaJlxyS3Ilb13_e89eJDmJkfc-iZo5cztz2cfEioKSy2RR3RsdclJMW6WliM6zsCMq2ao6H2Zj9tHWD-yTIYrMUtw5_w3ItRch-krGylOSJn9X5OslPUQ4NADOnZwvAvuNqRphtBzcrpLxhF9kPBu_4tlktEpStkpejfkIf0djPrnoJABlkwkfTXk2zDrReTYC5DU_Hza6XpgNIWhdDeFy2gsvznn2mk8RZTrpReMpnwI2buxhe3fyZmX7DK9dIbT9IUtaa0unpQuRS1d0TtbaUOCh8lvSxggr6dRZA9wR8ksliPZg9qu7R0DDg47UKUqvtyJSIb4Rv3cVbAviILnT7nYj-YJYqK2WxKsyJ-Fj3oV5Xtdnb34oKo-xvDw7e073WemdVFVR8o1e9_bX1Hj-0DX5jy3ZGFb2X7bLyRN6vqEQtbNfoi5ocMJ-Z2LjBll-csTcUOEizRcAs0E3AycM89TJkRfLRfgibN1qe_5_gWgqad0j2a8kI1sidIiiKFNYlM7HuUpZl_bx9QF8p2wmm2SXdUnpIa_0GGf_XMBJyhbeRScdpHOroxYR1UImKYS3aH7n8SfVlSsKYdU7NPsF7UxK9C42ttgQXxm6piC9Lpu8sCc3FL0LJcrSW-pXbg0qYk6sPCzls-1THV8ItWBCKY8YFBgSYKWojROKfb5511CvWhoO20ptJzmbMWlIWAbDykSmA_uHvGPe7cJ-15vYioL2iOyqiNEijuSFIR-XOprmYFw5a6kll0X3cqbf3we29q5gj4_H7jw97Z3-bylZe8LRs7Ke2_faVpFCcnkxTBNtI_mtMH-6ykOU8WFf6SfE9DrWKDPXm3xPwBX2f-N83RLbjtPMKlAMIgwwhY6eliRzqxEODm-TZZYNJ1AtcQOH3e84S-4wYoTkCrKKVDf8gCezfekSPoWM7Z3_rjtHYkV4xu2pJ4PcFGdzBbL0uu7a0A13y3EVqOmNiKwQilq1PAxHCjZd46FnsEkibc083rRjuF5GwwE9kKw6i5J80CGCVmqR2EjTj5poZgL0scFf-NZodDlrxm-K62HbCAFz1Ydp-tOkHOvr5pzrnovbx17aHAVQ817IHKt7AM_VW01GAfmY7G8KYIfnE7obZpgwfOXAHj3dPf0HJ7wrR0YHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is contact with published Onyx Sleet-related infrastructure; review the initiating process and the device's other activity.

---

## Query 9: Published indicator sweep — Onyx Sleet file hashes

**Purpose:** Retrospective sweep for the published Onyx Sleet SHA-256 and MD5 hashes (TigerRAT, LightHand, ValidAlpha and other payloads) across file, process (including parent-process hash) and image-load events. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1204.002, T1105

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Published Onyx Sleet file hash {{Indicator}} observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file, process or loaded module matched a published Onyx Sleet hash. Isolate the device, retrieve the file, review the process tree and persistence on the device (Queries 1 to 3), and scope other devices for the same hash."
adaptation_notes: "Union across three Device tables; scheduled 1H. Indicators were transcribed from the Perception Threat Intelligence report; hashes are matched case-insensitively. The profile marks the list as partial, so refresh periodically. Live result was zero in a 30-day window; a synthetic datatable positive/negative proved the predicate (upper-case SHA-256, MD5 and parent-process SHA-256 match; unrelated hashes do not). Extend to more than 30 days in the Sentinel Data Lake for retrospective coverage."
-->

```kql
let IocSha256 = dynamic(["f6b55e84be4b8e3f9bbabfb030e9161609e15ad53be1f3fe02cc6791f7f6e974", "cbf1c4a02a84ede2a0bb2bf37f13bdb0f32144592b4ab3b85910733a0bfa9757", "000752074544950ae9020a35ccd77de277f1cd5026b4b9559279dc3b86965eee", "791c59a0d6456ac1d9976fe82dc6b13f3e5980c6cfa2fd9d58a3cc849755ea9f", "06192b03345dda669c9f143c9c1640e3d5bfe779ddbc5f91ff7ae9bee458d394", "ac6f6c77e0c9082f85324dcde9aabbdd1c4dcd51b78e45d1d8ace4d1648213dd", "22b2e769febfa1626cb3b2f6f208f3f51ee842eb0c2608a4d3309bca89d93555", "d71f478b1d5b8e489f5daafda99ad203de356095278c216a421694517826b79a", "ab491c95173ce7bc19b44a6c497a8c513fd48cfeb24f143562f2f2c68d518f7a", "3cc06871fecc2cfe327a0a33c7d9b7f1c30b46d7eb6ca86b062d05a95d4b8d81", "9a5504dcfb7e664259bfa58c46cfd33e554225daf1cedea2ec2a9d83bbbfe238", "02135f60f3edff0b9baa4c20715ee6a80c94f282079bf879265f5e020d37cf88", "9f90670d2197496f7d9d20152fe822238d9806716baf55c0078eef937dc8dfdb", "9ac31ce26749874b8f9e080cbe10e6d9c4d0fa9c8edb17685291e031d7f82949", "f32f6b229913d68daad937cc72a57aa45291a9d623109ed48938815aa7b6005c", "0837dd54268c373069fc5c1628c6e3d75eb99c3b3efc94c45b73e2cf9a6f3207", "29c6044d65af0073424ccc01abcb8411cbdc52720cac957a3012773c4380bab3", "fed94f461145681dc9347b382497a72542424c64b6ae6fcf945f4becd2d46c32", "868a62feff8b46466e9d63b83135a7987bf6d332c13739aa11b747b3e2ad4bbf", "f1662bee722a4e25614ed30933b0ced17b752d99fae868fbb326a46afa2282d5", "1b88b939e5ec186b2d19aec8f17792d493d74dd6ab3d5a6ddc42bfe78b01aff1", "3098e6e7ae23b3b8637677da7bfc0ba720e557e6df71fa54a8ef1579b6746061", "8daa6b20caf4bf384cc7912a73f243ce6e2f07a5cb3b3e95303db931c3fe339f", "7339cfa5a67f5a4261c18839ef971d7f96eaf60a46190cab590b439c71c4742b", "c2500a6e12f22b16e221ba01952b69c92278cd05632283d8b84c55c916efe27c", "c1a09024504a5ec422cbea68e17dffc46472d3c2d73f83aa0741a89528a45cd1"]);
let IocMd5 = dynamic(["45ef2e621f4c530437e186914c7a9c62", "6a58b52b184715583cda792b56a0a1ed"]);
union
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or MD5 in~ (IocMd5)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceFileEvents", Indicator=coalesce(SHA256, MD5), FileName, FolderPath, ProcessCommandLine=InitiatingProcessCommandLine),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or MD5 in~ (IocMd5) or InitiatingProcessSHA256 in~ (IocSha256) or InitiatingProcessMD5 in~ (IocMd5)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceProcessEvents", Indicator=coalesce(iff(SHA256 in~ (IocSha256), SHA256, ""), iff(MD5 in~ (IocMd5), MD5, ""), InitiatingProcessSHA256, InitiatingProcessMD5), FileName, FolderPath, ProcessCommandLine),
(DeviceImageLoadEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or MD5 in~ (IocMd5)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceImageLoadEvents", Indicator=coalesce(SHA256, MD5), FileName, FolderPath, ProcessCommandLine=InitiatingProcessCommandLine)
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X22ocyxX9lWaeJBibul8cHBDHMRYcJ44t8mKZsGvXLk-H0cyku2UfxVG-Pas1Lfl6HvJwAoEgEFJX9b6svdaqrk-rHV3J6snq1XXZ9uNGatfvas807Ydu_Chy6C6vjdKu-9Pu5pfuzVZk6lq_lW5D2D2u1qu_X8twcyG_TIiyxer5nt9syPjQPe3qDcL3fPL2ctVC8V6SK-JKEttyKVRaUVZJ1kEHlUV7qt4W0c02UYY5xKxbbEFydJerdXe54tI0O1KGkpMqhlQppjQbm7alFtWs0c75bIqjYkvyWatoLbY1ytHHYxSlVPRGReedy16RZGUUWc9cY0TUiHBcvTKhuJI9wsVcGeFCDl5EjlFQHPtMqgbnA7GuOcfQJJnKoWjbrPicFAduZFrN1SeyzMmhDi-U21JL0KhWWet8rRRC5ty0s5xZB6fEVl-aROSvhX0DHi2i3iLifKo2L7gQhxY4RlGcVTIteWtc5SqZqJRaARr-87rEhBerrolYXEWKZLSt9RjFmGIkhtwEcOlgAgND00IzKmEmXgsGaKQoNkElctValQtTyjVb7_0xSo26uZiKRunIlnLzlahVypmqUbaK9Ri3NzGx0YEcfmXndUzAO2ZaOioO-GY8tiyxsM7FOQoM-CixB77VJUalxs14-WAafjgkdJmA0TEKAFchoSBhNthtTSRM2nKsucxTtqq4UKOUgDZCUcFU5Sn7CpbWpI9RMnmvAGArUUJwxmfg4xM7zBYYiPfOGDSJeCAlGWFDuSZbCmZnbFomDaR9C-Co1NZUyYXIMWiowalAoEp2zSQ8QPgUswm-eehAVRu5pSVKblmFqKrREEUODY0AVO3NzDyDZBWkC1GHQs17BtOTSMs2Vk611XLfEVsUawJipIheWxaFCiA-JaFm0EVBMZykFh1D8iZrUVbX2JLJLh-jQG2QtTE5g0NAngg8iMzRkI9obn4LQARjNeSNeWWbElROsQSlPC-4JBRXAWFIbKNV4B97sN8kDuB_9FJyhvqsNCDEzpdoBcPMFFCAWjRtMgflXA2eGpq2zjjG8DUVLslpzaUyKGcUE1gVySoNnVt2Nik4kV06koohuKA1NJ105WxdLDaZmXbRoMg5bnAlkISGGpxvsDSupoIM1hyjpJAIfJTWEtjlAgysBtiHBQEoAvDSAnhjWKNfKFRDl3Ma-Bl4VxZnaDoEA6FHY8gJDFXD8iA4ayFAqToWmBhMp5EgYSvFGogpEOwGLKqLGnVJqWSbxQtrMNxUnUk4NQ1TQdUZCLtaAyConkKt7MzsOKkAu9YWBSBtkiCwHmNnXw02BlglBtkY8AFWiADiqA1aI-8oSdMeRAbBAixuwQUMQQUYAUBrNmFCMFFD0TYDy0MC01QkP9uOlewtzAK1Q6VQrr13TPh5hqei2Ng83CNoNJbQYctxJmgOQpAZoNAZqYrP0DheiTDBiOaWk8R4pSiIhmuYopHa6EJKw5fKbMJmtid4QbBA09YEEjH0hLNKoOm4cJc1KRweDvZAABg2AAlRSKIjNA6DcNFUy6aixWSJcOZo2KU3cE_PFbi8O_3d5W45N19W__Wh6bw0I8HAUBloOBsFM8zacYQ4w0K3AC8qKFsnBy_xyTIGg0MFp5IiLXVJcr3r97vL3ckz-dCzPMch_ocPspvGy133z-7jRgbB2f9exgnb_jr1V3Jy2v2-o_f7E705_WLTmxdn8-ne7_7VnTwc9qcdPhhePvMPj9HL8aXDsP-b8NRdIOI40dVh3b2Ww36Yzuu6O9by-a8_4mtk3b3ZXw8sF1S28vRy9V29aPr8_iPlKe9pKyPLybGs9VzE6bqbtx-DPd9vqwyvaNqsu1fDnmUcf9pfXdGu_tzv5On5rp96mtD594un6we4lsXfGrH52XcV_frr3239LSfwNQQ_HkLf2smPy1139wO6XF2u8O-89dty76b3sONXgFj_sO3_YOZfjPX8it7Lz3uq_0tS-Lbo_54e8Lk_XG_lGRIM_WFGBx_9r2Ua9uMBjfUfZLk0NEAwbaQ7PFwrvrg_oLJHM2yIeofT8SrRnVz072V4fXax7n7u32-mF1hfd3-hbV_PtocN3e3fI-rQHehmi_7H044Yuce7K8l6xneuuDvpd7y9rugBOwdg9Oh-ZU51eheon0F8NEfp5A7Gx91Zx1uhXTfIeL2dun7s_iHDvhv2H8f7W9DcU5WxH9DR_nri_ZU8BiiAfJgu-mn79VXqR3em7tOnh2Hd3nb7MsrwYY62w8rnyd_e3of9P9jfgN0GwZ1zxzfnu5f97nrCLfRJUOtVv5sAJW1fQDJ4pB-rBcE3yDn00w3g26DXe2B_okne74f58UvafkTtWLnqp0EuhDe7HkkQ5u3qQhvlHitlsHyhtfKrd5CBoJwr2VWpZzzPBltXZ99Ag7nMPaP8q32FbrormnieD_14VjNgj7vzcb9FaUv7MyHWQGkaerRx9_CYZMCSfDwOfsmH0uUO74MMYz9OAElmYn2O1J38Gdf1HgTQ3bTvLJxh3j_y_iDLuI8bxwdWjWDjsTL0j9kByGfS-tkm7rp--2l5enFzkDsseQOveNh8Xp_3sq3Y-enevyq2Pfx5i8mNZ-Mo0-rJNFzL7bvbfwMepFnolhAAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is possession or execution of a published Onyx Sleet hash; isolate the device and scope the hash fleet-wide.

---

## General Tuning Notes

1. **IOC refresh.** The profile's indicator list is partial and mutable. Queries 8 and 9 are retrospective only; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to Sentinel Data Lake for lookbacks beyond 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored its source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and the required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Behavioral rules are generic.** Queries 1 to 4, 6 and 7 are not unique to Onyx Sleet. Use them as hunting leads and correlate across queries on the same device (web-server shell → PowerShell download → autostart → Defender tampering → archive staging → mass rename).
4. **Thresholds and logic changed versus Perception.** Query 2 drops the bare `http`/`https` terms and excludes management-agent parents; Query 3 replaces loose key keyword matching with an exact key-suffix regex plus value and installer filters; Query 4 drops `AppControl*Audited/Blocked` action types and adds a Defender-disable command-line branch; Query 6 narrows archive activity to password-protected archive creation by named utilities; Query 7 counts only extension-changing renames instead of raw file-event volume. Queries 1, 8 and 9 follow Perception's logic or the TI indicators directly.
5. **Name-based exclusions.** Process-name exclusions can be evaded by renaming a binary; review by path or signer before promoting any query to a detection.
6. **CD-readiness summary.** All nine queries are `cd_ready: true` and scheduled at `1H` (they use `let` statements, joins, unions or aggregation, so none is NRT). Predicate logic for every query was validated live or with a synthetic datatable positive/negative; false-positive rates against real activity were not measured.
7. **Deferred behaviors (candidates for a later extension).** Perception's C2-like outbound aggregation (many hosts or ports from script hosts) and untrusted-signature-plus-runtime-evasion join (both low-fidelity and heavy), Impacket `atexec` parent chains, Ngrok / SOCKS proxy / RMM tool execution, Sliver and Chaos C2 command-line artifacts, SmallTiger DLL load by file name, TeamCity / Log4j / Ivanti / Fortinet / Wing FTP / ActiveMQ / Confluence / PaperCut exploitation (best covered by vulnerability-specific hunts), Office template macro persistence (T1137.001), and the unique ValidAlpha PDB string (not queryable in Advanced Hunting).

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Onyx Sleet* (Defender TI catalog; public URL and publication date not supplied with the source record)
- MITRE ATT&CK — [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/), [T1562.001 Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/), [T1553.002 Code Signing](https://attack.mitre.org/techniques/T1553/002/), [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
