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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bNhD-Kwc92YDixS02oBk6IGhaJMDaZYuBPcRBQVNniylFaiRlxfPc376PlC05abI97mVP4pF35Hd3Hz9qmxlRcXaW_c4Lso5EXWslRVDWkGe3Zke1s5K9J1-L1ngS5EvWOsuzPxp2mxk_BIRrDoQtbhCiJF8LxyZcd4Hs6S0VG5yj5Oh2nrWv23rCDzzP8nlWhlAXvWVWyjz0Vl3WJ3Klju1-HGwFlL15L9Zi2MUWPARtQmlNb7pmsemMu_GPcxNh38R0fnE30qk6XFofnuCV1QCwti27lP8w1fqyN46GC3FkSJ927-32iV35MogjkKbQ-vWrYYJXfu0OEwPyxtdKKtv4lMOMXfW01qXFMO2hamnNUq2S8Z1MnxM23QBfFK2QtqqEKdJUYVujrSh8cMp0Ucqs7Rc-aXnhGM33ocutcbpLasX7GXahCaqbXajgRVEpswd-wYkhHTfer8ETPzd_UVuyY8JJ2Bbk-xxUxaMx_URiZUfTcjz4nMvoMNvUTG-_0jzbb_XOsQgM7IPnlVFBgctmtff5oDR_At9xzlcavcjXo8MeR3xLlXG8NAcEXfV-VoapFP6zMBuEPNOjtD-u1T3LQDMk6oOo6px-49q6cFXk1BVpGEUIOTKXtjHhkXFhK6FM3gPFyOqC3bUIZf4MspxuLs-n-cu1eWbpUfg3q13xDuHQBddovuCO4egU1OGCA1L1VKNkJ_xQa6tCpzF7xhGILZs0I5Yhik6zgA6dLIXEQY9UCREoXaU8n0GLwMWDTj1RL1yiyCEaRb3JKQlNTklhcoKU5NRpSE5RPLCCC4CFJBc5RZ0YE_riQgLQiV48o8uLSqSSpzPRZVkqXYAx1nOfkY40kMI5xVE0C-WlBcxNjDncLUKq1YTOSWoWgMy-0YGUpz_ZWXK29YRMyqRJoRQBgcAZYm4x80N5fMdiP0Hxhcblm6mg_1nUt9sXCbDbdVLPBbyOJhG83Q503O0Op_3f6_-o18skw0ZursxHZZrAPjv74TSHTuOstdCXtnGYmk5O9526YaBSYYM2VVyopjq08B2kc2VdXHh_6A7WKhUcz1iWRkW9z85us9l0-uYUS7Pp6fdvsjvcdo5VYIPno1NmuGXnqVn_8j8RCw6S7eudH1c7hfbljZXdxORfLqyfQD3XilvU7klf4qBOGnU4Oqf0FLoqijz8XQpK56LasYOaV7gdFaryKIN7u8ijL5hZsvxCS8CIvdkjb1Fbxu7X8S8hyf0AUjpRaLBj9Gv8a6JX44TLNmEBFS8iIMNd-WgJyidEPj48RbpxE7paUmNwn-DFILfyVkd40a9zSRu6oQixA8fgI9jhQkX-oCQgwwUvVdSC1Lnb7X42vq9o5EcBvhvuna-KD4p1Ac9tFh_AT93f4yAL2Q788-d4RvFbGFzDu7vd3-bXAvNlCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbY8aNxD-KyOUD6BylFPaqE1FpeuRKKjJ5ZqjyodcdDLeARx27a3thSOU_PY-3vcDklaN-q0SQvbMeF6embFndx0tEu487VybDdubJccxGUsyiSgyGx0bEYU9a2kijkiaJBE6Ir8UHhutWXpHJvOdfuePjO12yvce2mL2dJO5VEllMjfRnm1qGf-ORhRtYVPJ7rvbThqsumB1wPd82-mDtHHLegM_ivX73k-3Omgdl169ts8Kn6ZskwOtlefOW6UXuaKKNFdxoVnptVnx2YZnluG58wV1YylfbBZcUGRm43wxU96JKFG6ILP1mVcFa25NMhOOn3zXsngGzKheBU9L8EpaYNZRXbHfGLu6kF4ZPd2mfBDRZQE1mDeZlOxcrqShvmnF0FAvvOck9S07v2rg8AtrtdDXwrL2B3Yc27WC_joBTsoEa1kTlPaZ5jMEIhacQMMZMs7awVwts5B3IRq2bUqpuibBojXOzP2g0TWo7cvYZFHBiCJ2K2_SAdYQqc5vlEZSnfiYWV6E4B-ypYljoJBzYrNoIsrFQkiZN42DDiGwOtjLpKUuSQXgjG0GdBu5xKkGnhrmS2MtxyLk4G3uJlB-PExKbqsdrq0J2QzpvtVjDrGXpGfrkJ1b_SdtlmyZUFaIBArvvEq426OfSSxM93zZa2Sa8qHRJ5RXqerSsvCMumskn6MNrtD4UPuJuqc7taW4UlQU8EulmZbC3Qm9pe7phmwd1sZ3J1p5BTz0olT10IHjsuzlClJrPiCJlf0pIkeek3RUr_pUoDaJqlXQ2q9OvOHUWD-JRtWiX4deywTicYB9oClNpn0hW27GJhFK9-mz8ZxgtZSWBVAyyqZvUl8SvjL1OaLHF8oDQEv23wB6FEogvuHEeJ5cV6vfbVwtrwExQjxV38H4B6M0rdAPIxV66BAGo1umH8WMm6E2S6MRPbJqsfSDE041MBzGRTMQmDV1D0uIBoOjsqJvjjs3h81lSKFVH2sDeYouQ0WM8rro9ioMXhjn3SgRK8aN57vSiJid5O4RWJNrnDkf4k_YxV0i7o9cPKrihyV-VMj_dfX2aLZtpegB_FVhNRV1HE3djJ8J6zDAL4Xwj7v4X8baP870gwxj3rFZzGPk1qo0lAumnjFKPsxDfsn0Wm_v6SZmtHv-cFhNZk6tKWtSDCBveVY-3vRtM3JJKyLUDYVZ62D2ctRVWsZZBL_b-lwqNhpiyNEEb5VcwbLIH7oezfEYQjJnCtJlw8l6UKAwweRuu3AnpwUctFF-iZZ9PCSMPZnHs0wXJGMWmiy7LPakHH1ka8jiJQ5joFMRhzjzQUlhGso7KQ8j4jXHJkXfe2NiOD8AhmgO66fKx2EEHZ8YOHe7Kl_7fT19Br-CtRnSErXDwG-3a0pov69M_J-nr8vTPB-StdxO9KvCROfpk2E_TIOY2ET8wmQWpPPBsAT8Blqs8lugnXCksqTKxCViXRgbGM_yISykpI9p0FueslxqFUDuPH3XmZ4Pv_9xMByeg12tH-drbDrv0YAcoGYN0It3zp38jrGAQXzxa6b4osErUSINljc4Y_N-pyUafoCbKRyiMPMcnO9DcK14074fKp0oqjDPVKnqk1yyXIXXCkybS0ThcddFAhLhIVBUZprNYoVvo6hdo3iTlBSYXFFev4UPLvohvCAwppzBu8WlytACpOb5TgCcNXIRqgDDGAU8Uji0huqiLUKK4SVkxjxX4VrMwXy3K6lhgAC2r4REnXEtPImeK44jSO46Ieqr4lOyacDOHiXiLjAA4KPQ24z37_d_Aef3Sd5yDgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W224bNxD9FWLRhxUqKVbrum2KtFWtBDbixK4l5MVyDZo70jLmkluSq0tt5dt7uBetbMtAXvrWAI7ImeGQc-bMzN5HmmcUvY4uaS6dt2t2WejeHa0ZL7xxnlvPciO1l3rOuGecucLlUkhTOLbgqqCoG_1dkF1PaOXhR5Fn77VZ6lON00qRvbBGkHPk2BuWrHGdFPHVNMqcpBWJPv6bRt1p5G3hPCWyOdYq5NLYux2BI1_k252ZzaQgoaS488YWequYGzNXVOQJ97QVPtkaTYmVC3rispZuBZmjZN5uRWpNtqvteeKZa_XOunp33fllqgMm4y1snwJqE7LZE0Cm-Mfz8D4elqWn8Ospyx8JcmvmlmfPDAtH1pUGxS3geKRLkBFleOK20twsYZ6SUtV26dJysXTCytzXgbTrzKW4L6wAcqLU999VG5q7ha03IktC2OyVaLbNsp-7QbVY3Lpq0bjrf3Y1TiNaIJUNE98uSHs31Q9smZIlBgaS89LoGy8zijvsV8bnJh6kndZmKILBZJ0Te_OFTbesLjEfEyJpbRvde5A9416kYCiioRX7fRrFv8lOQOq4sBbP-ASo4DhIYhTIA_7OtaDwOyYbXu1216XuwiAJkkrE365yZSzZsIZd55t9DykfOUJWWcrdDddrFu9jzU642vj4VEsveajPutDeSUUfUdQA7AuLX6jFzld72QvNX_FC3FhUq_PTaT9e_XT0sDo6fOA2OzrsPLTU6oF538Ji56e3lLr39ARkYKhLyKGI8x4YFnL8laeRqMA6YFoGhfL4TMKzCTwg7CzvAuHcWH-adFlFsXYVQuzu0Ka7S4vu49RUts-y9URUeXkRzz2qY5NlXCdnUu_Tjk-Ggz3ioRAGKL3gstaOTMalRoe2haIRVdWMSNGnR-QBkgvtnr1iNZ-rVcNi7FoOtwwOJ8rOz5ZWepgtU-OIhXZUjQpXDYrQjnrBhN8qYjn3KYuHeV5BNqGQl4uqk1Wii7JrITFNq-owY8PAKV_NcInHi87Oz_6QustoJVSRhKl0FxjOtnMDt-uEVX3euj471-sVGytCDy5cxeNq0O0MuFDdGD4BgRnulAhBYBqZjF0OJ_AxZEIR1zjrCuWZdOwfsoZZULYPdDmu9RPpVRikbcnu3LC9tALu_v4ZsTYbhiHEbtdQvkgeGBkNg5a7m01z___p_a_SO7OELxwt1qf6g9QFMIleHx10I2ABKLk6MYWFaNA_qFMxpgUBmDXykKFHFlmTo2M8em5sUFy0j4I2k96iu4tUS1wFZ1fRZPDD4Y_9g4NBdI36JYEmQTqhpOpVMImGZXYRUJPeOm3clVTyZn-WcGAH8z6610LScl9f82kYIg0XQ2MNZCwTEDB0cq7JdpkyAnGV1pZmmCh4S8Jm4GxpimGWwr5bbhBGzjFz-JyHlJaHys8VjAt41YmEL4Msx3-Gj0r2cyc8MDOLyn8VYfkAZ1Rza1KWA5MzDCtV1V7IG-Y2kjCiWRlDidnVfS0NXRoQfuAiRdvdGp8m7ySpBJb30QnQ-Vh9HLf1Fm2QdzfECMXHLj5ZaXO9-ReDStybRAsAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WW2_bNhT-Kwd6kgHFSwasDxk8wMsFNTZnRWysD3VQMNKxxZUiNZKyo3nub99HybId12kDbI_LgyOSh-fyfefCdaRFwdFldM1z1hlb8qIo8Y-XrD0ZS7uDTDrxqJi-I35KVeWk0ZSaohA6i5Loz4ptPeUnD12KPf2izUoPs0Jq6bwVXi552mh-Z03KzrGjAWU1rMs0_jCLCif5idM-fmZRMou8rZznTGrnhVJs9wdyZeyngw3Hvirb1UPvx5kO1junr1ufp2yLI3vbk3sWysuCx0ZLb6zUi0bn9vRnzsVSGnv6dPTb8HdE4zn1wOLwZJJaWfpJKrQ-1qhM-mnob6V1fsLc3rrp8HwnfH6006L1fPPmybN2RzaH2stJWa-EbWGZVI-F9BNgrthdGe3A5xahSoe7Or7mpUz5JjDtZpr-plXOlgkuswshfQzIxD36icTCxBd570Bo2AQ9rUumwYBmUUsurg6956KEqQNhbXw8AoQSeaAX25hupeI7JB_sfab42_nSa82X1vwBxGkK31xI1oTuuTTWj7KE2oj2X0F_QhO50EINTjmZ0FZ_kBy86ONO7KpN-F-lPiF9cBgc8EKqgTcIByLxMMtkgEyoW8kqQzjJjoLt_f-Gic4ZywIF9IyH-Dnms6g0K7YuZ6V25VSuXN4ueoRgTgROuXAfha4pPlVm376F3GR_Ni7fWVy3rNPWMAA62mwYxx-60Beeu32r0OwPvy9e6z2UeFM211Kj57It1IzRQF55_73ULQRtxaEoWy_eZ3DXs90u7qSbLNNmMXbj8ia0hJOxDT6Dv3F5VWT3lW7D-IoXkD2758IsGU5I3WQXOsW_L5MjWrdmj4vla7WxS_8XK6qHmWErBddd0yzhezOFQjd15DitrPT1GYjx1qjtVIKaSxrL1Bpn5vsuT8d13U4vR3EzqTBEFtBoEWn4KncNpcU2lMAklEBCLsV0QwoFVjoauhnnyOfC76bgzna5mwAuIZFl--mIdUiwvWjrAyYf1NuGOMr2zPVpSKlioXHmKuVJOvqLrSFrVq4PuATGoJ9Kr07M6xBYvF63FG42PXqsab0-oGuzIczr9XpP-GbT6fyfg1dzMLeMl45O65EeS115dtHlm_MkkhrlvhTqraksti7651tsJ4AhoAhgc7nIO8iv0JsXxtYdkw5jWASHIYCxbdFL01xL2IK2D9H04oc33_fPzy-iB5QNBzhCOFnb-yESDenFF5zo4HuGnnsZPgdSDh55UBEwxO4XMNIKbcg8hhVnfRplMCnnNQyFRt2Vfkd3w7VIU1Npn1DTc20RRhPELUnfaINpUeICFFKaC0zApLlnkbi8gjRCCC9FYJ-FlA6msiapyeXob6omMQcZeAhl4HM0p0p3ChPwaRSgP7gVWA1e-_qgiwLz9XY3DFbgOxZpjsa2Ex5l7RiPLtfRW8z4u-4Z3ZVXtEFWuCGSHE9ivGZ587D5B1r5aZtuCwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VW28iNxT-K0fzBNIUMUm4JKtUQptEQeqmVaF9CdHK4znDuDU29fGQTCn97T32QIDtVn3sS9-Q-c7lu9izTYxYYXKT3L-hrL3INQKppcECXpWvwFcIpfgVYR7-EjXMbOlfhUOQ6LwqlRQekzT5rUbXzPHNcyuNHh64Zhb6uDm6FcEtFA1PUrLzvEi-7LVIXrofFua87lFQdV42HF5cyVE-LoWQ2WhYZDKTedbP-5c4QhyMxdV4cFleZ1-2Q6eEPm81Gsp8UGQ4lBf5cHw9uLoYZ9lg1B8U10KOhoN9izvcKIkPSuPHI9upKe3C_AGvFbIMyiyRvLLms1cr7HThWxBL28mq7hFzQkiZP6FzTrIL1sFJ_3bfp3qVozvBx9OI7bS1UAn6LExz2i-K3QVhincUeeE8RTMXyfTp58l307tFEvpMae5q8mz17S2brAm7cem1s7-g9DBnQly9WqfwI66t89MihVaS468njk8Ks8dJlu55pid8Ux5CdTj7B4IBEOFFetyn7SB87XDerEO8XK3xDkk6tQ5ac8ju0POOBCWbQyCFcw1bEfOqzEZoVYC0BX4Twhz-OIkrg4SH703zBjONnJKaWANvQa3W6MiagPlb3juEaMAaEFylNsGb1VoL47s3ceq6zrWiijvRuz1VkPl0MkXqaTgOzu2R0hovVFzza5ej3VcR1MbvDeP6Uovlkn_uLe3BBCQXGnBItY7439FZcPaVPvDSGpeKI8pb6OZwxQ-zcmWEa0LJYUBIkLEeGC-ZU489EJqJzJXX4bkId6J9Ib7-OtDBwKDYdnvMym53aPW_n_-tn6VDfrWNbKbmkzK1R0puhv00UcajY8Ufbe34KOv194bNkFVSvmG3KrWsDj5-5BWW1jXRxBIN4f1GUHA1TVbK8x1GWRnFs7jbczLPBoPLXr9_kbzwvUZpVys0BRYTGZLAkGQSQxCsCT4UMToxEYqTIc70j3QOOTk69i-Z7MFPhLEkvFshKdrug4Tt7CCX4jRi_CqGvaDTZvgHZyUS3W_QeOqmrLHVh9J21TRWU50z-WPHMkZE6IYUBfW5nKVkwTgne-LP2_1pfPRukk8icMN38LR4UKgLRm6TR0v-qf1yH-9WsmP3aEKE_Blm53H3svsL3q8YreEHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwY7bNhD9lQFPNiAb3kMSYIO0NdYNYqBpF4mLAlltCy45sphQpDqkbCte59s7lCzb6faQ3HvyiBwOZ957fN4LJysU1-JWhrD1pCc1-YgqogZJqjQbBEUo0_fWxBJeTD6YOoN383fgCf4wjiORib8bpHaFu8ilLEaY92d_j8aaaDDAK9AtX2XU6C4XLz5PcYe5yFIoL-L1KSZJp3hr3OnzfvwydwvcGIW35BWG8PMGXQy5e4RtiYRg3BpDNN79FU2FozH8AHLtR1fl-JwzVylh1dYIr75ALo6lbvpJc3HOfG0s_soQcdkvMPr3WBclhxK-qqTTvxiHUMmoSp6dcI07-CkXox_NOM_DSD426TcXwKnfc3IyKuvHenz3J8f3fZvM10fmC1Y8bIiySuRg7SkudQY9UOcoTZLx9Mo3Ln71sfCVNC47zcuRtxrpVsYy-48WM1g6hkBGhvu4ez76ZOviIIuFGosLDIpMnWhgySwwaS6A8tZixw3wLGsucM0QnZTYdLi3QI1jPkBqnUTY1JpZg8pr7DUqoT6qGXx3A4wmDMukrMdT-M21O3hvkUXaCzucsi-0_2F5O9wawBdDY7xT8JQBHrDwTDru-DOSTJdMYQ7KIrdLGBobwQT4jOSB_Da8BItrBqVKnaJT1NZcbPLVE0uNPrTQBKTAg1jby2DKiEmLFFcm2m98qlxmvx_4OByAK-_3ZwkcDkPN_2n4HhoKQjY6p9qle2tcw02L6-ezTBgXkTbSvvEN8dLVdHaE9z1ukBgqxrZCbZpqwP2GG1h7Shs3J7B5szKRcIWqdIZv4lp3YnX17PlsOptdiXt-Oqj4KaHTqHsP4xQxf0rNIIQTL_qCjqfCmbJnbAxuIZaMQv9YwSYnYny7xcCjqfSZTCF0vjXcWXcWYTTbsCnaLjuB1-XUkng5mVSygaxbY2dTn7rCTJJv4gP7jwamz4WCjxXkq_7KZLu6Ey2Ekh3NtiALRnorSYfER7oxtgssTDKcDoy7_XE1mTtj81Zyk53r9MtL_dqg1Zy5F2986EywU_7wNsSB-QzzEJD_yyI1eLg__ANOKtmDJgcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTXPbNhD9K1tOD9JUUe1pnOmkVaaOHdeeJnYa-2a5GRhciahAgAFAyYyr_vY-kJRIxU4_Dp1e6oNF7j4ud98-Yvc-MSLn5HnystQLminN5DiaPAVLggyvSFrjlQ9sAvEdfryyJhklH0p21RUseFpzoJ-MXZkY5q2zkr1HiAmlFYIpObieJrdCLspizHc8TUbTxNlbK21RbQ3WcOrUkh8YyiIVgd3Wnjpb3Nq77f3c2rluoL4ycmvPvcJldx_UyrpFL1BwJcpKlfFBaN1zeA69TO1spiRLreQiWFeaDraUmfVhe79il8-7KKtSlFJ37rRYzOsLUYTN75M54_pm-N3UHPMSrzlBC14twbWfmt9olbFjUmbOPoD190HlPBjSCxJzO9jPhh3mUEbAVVUwTSY0TWKcd3Un02lCwqSkvLGB8yJUg7cO77Klj6BzQOo4dW9TOufVq7uA1gWrLSoawO6EDIMfpslgOh1f_zKe4u_rm6-GX6IK2h_RNsxwRBc6_aePP8imV1abzReTNnDnQTGDM6OCEgH8tJrbhABlv9PgoSKb0L7Mc-HUR6aGoSNbmjCR8f8AJRxD7MrIcGJ1ys5P0sbT3L4VIethmvyab2KLbIxA7XpzseD3kFbrH9EBIJciL3Td9R5gU0YDOVHOhybTSa7M4AoigGLzAr7XonOJux2XcPP3O7YRyi2sC2cp8q_F1rzjAYtHFvyY9LUyj3kvTw_3HzEfyrr4z4Rsvcc2F8oM6bZqM4i5PAA_auw4iQW9LOWCw-S2TwfEdJD3tNNrLr2Y0MFe_Rl80t3as-PYaRp9P6FvYsjC2V9ZBvoTNv-S166Ev1fyv92HUZ-iB7r_jMg_UfWOgne02hcnxoUrNR-zl04V8aTC0DjmAEY9OWG8zVfC8RMfKkwgNtJVNYpuORM4HBwN3ohSjeh0T1c_Zns-1C17VXilgXrHKeTOJHJr5hQy7sWkGQaQVnGgwY421kNOK7OoR9yFqe7oUjOH4XPCxImISFQzBkFc1A3en9sYKhZJQjoLwEFnbqW0UiFTBiokPFiGyIfMhJmrNqnt9Kxna8DDqCNkjpnSlup64G5xfkyHJDULg3R8qQMOcfrIzpKzKyQyw1gEWuoyje_w7KC-eFVsDrwxmBcYbeFKBf3YnI-p7Lwzfpv395_V7noNlgDohL5eb97xf3v_i_bOHGMVM7I6M2-avJLnz_ZGiTJ4fCn0qS0dTPvjvbZNl7xkp0KFHmVqnm26d4Qla25dNJ_lBUY2HLkKjq9YZkbhHYhynVztP_32WXKDD5olziesDJw2ywfcycWnFKN1OMOqltvtTtlx1dLtY1JCb8ge4QxXMouEhKpQEh4767e9E9GYjjKWEDX61QDibhC7o7zVKKpuTlrrlRQyTiFs1hWpWVxtZ8rBBHCKpUvNqhqttvLfVlOvUJBzc-zGu7i2oJRe9JgCCwc5OsKQqJURkSnPUC0_4aVoaw5qiQ7Q4Gcs0VG8T2vcs2FsaMwjVMc8q7Ooeb2-b61xwQPNb4SEFHkLPktPFOsUyPvkFLI7b5b67iNN1hCEP4RmsK5j7-X1zfoP9kQnDvwLAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVV224bNxD9FWKfbGBNay3JSly0gGA3iIDEVR3lyTICmhxpmXDJLcmVvFX17z17keWkRt77pNXMmduZC3eJFQUlV8m8ejQ65KSYtkpLEZ1nYUtUsmV1MchG7A9bP7FPhigyS3Hr_DcgV16E6CsZK09JmvxVka8X9BTh0AA4c3I2D-xXpmqE0fLkfpmMxvwy49noDc_Gw2WSsmXyZsSH-Dsc8fFlJwEoG4_5cMKzQdaJLrIhIG_5xaDR9cJsAEHragCXk154ecGzt3yCKJNxLxpN-ASwUWMP24fTX5a2z_DGFULbH7KklbZ0VroQuXRF52SlDQUeKr8hbYywks6cNcAdIT9VgmgPZr-6RwQ0POhInaL0eiMiFeIb8UdXwbYgDpI77XY7lK-IhdpoSbwqcxI-5l2Yl3V99uaHovIYy6vz85d0n5feSVUVJV_rVW9_Q43n267Jv2_IxrC0_7BtTp7Q8zWFqJ39EnVBJ6fsNybW7iTLT4-YOypcpNkcYHbSzcApwzx1cuTFchG-CFu32p7_nyCaSlr3SPYrycgWCB2iKMoUFqXzcaZS1qV9_LoF3ymbyibZRV1S-pxXeoxz-JzDScrm3kUnHaQzq6MWEdVCJimEd2h-5_E_qmtXFMKqD2j2K9qplOhdbGyxIb4ydENBel02eWFP7ih6F0qUpTfUr9wKVMScWPm8lC-2T3V8IdScCaU8YlBgSICVojZOKPb57kNDvWppeN5WajvJ2ZRJQ8IyGFYmMh3Y3-Qd824bDrvexFYUtEdkV0WMFnEkLwz5uNDRNAfj2llLLbksutcz_f4-sJV3Bdvtjt3Z7w9O_7eUrDzh6FlZz-xHbatIIbm6HKSJtpH8Rpj3rvIQZXzQV_oJMb2ONcrM9To_EHCN_V87X7fEtuM0tQoUgwgDTKGjpwXJ3GqEg8P7ZJFlgzFUC9zAQfc7ypIHjBghuYKsItUNP-DJ9FC6hE8hY3vnv-vOkVgRXnB75skgN8XZTIEsvaq7NnTD3XJcBWp6IyIrhKJWLZ-HIwWbrvHQM9gkkbZmHt-0ZbheRsMBPZGsOouSfNAhglZqkdhI04-aaGYC9LGTP_HWaHQ5a8Zvguth2wgBc9WHafrTpBzrm-ac656L-10vbY4CqPkoZI7VfQbP1DtNRgG5S97jAbjtHsjj2CZ79DdMMWN458Af7R_2_wIQFlgISAcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1Y22ocyxX9lWKeJBibul8cHBDHMRbY5zi2yItlQtWuXZoOo-lJd499FEf59qzWtOTrecjDCQSCwEhd1fuy9lqruvxptcvXvHqyen0o227ccBXdrnaUp34Q40fmvbg8aKms-GV386t4u2WeROu2LDYZu8fVevX3Aw83F_zrhChbrJ739HaTtfPiqag3CN_RybvLVfPFOY62sC2RTUul5NKKNJKT8srLxMrl6kxh1UxjqYl8SKqF5jkFe7lai8sVlabIZqlztFxZZ1mKLs2EpkypRTajlbUu6WJzMSW6pGQwBttaTsGFYxQpZXBaBuusTU5mTlLLbBxRDQFRA8JRdVL7YktyCBdSJYTzyTtmPkZBceRSltVb5zOpmlLwjaOu5IsyzbBLUZKnlnWrqbqYDVG0qMNxTm2pxStUK42xrtbsfaLUlDWUSHkr2VRXGgfkr4VcAx4toN7CbF2sJi24ZPLNUwgsKcmoW3RG20qVU86l1ArQ8JdTJUS8WFWNmdhWpIhamVqPUbQumoNPjQGX8toTMNTNNy0jZuIUY4CaiyTtZcy2GiNToRxTTcY5d4xSg2o2xKJQOrLF1FzNudWcUq5amsrGYdxOh0ha-WzxT7JOhQi8Q8pLR8UC34THhjgUUqlYmz0BvhzJAd9qI6FSbWe8nNcNP-QjuozA6BgFgEsfURATaew2OmRM2lCoqcxTNrJYXwMXjzZ8kV5X6XJyFSytUR2jpOycBICtBPbeapeAj4tkMVtgwM5ZrdEk4oGUWTPpnGo0pWB22sRl0kDaNQ-Ocm1NllRytgQaKnDKZ1Al2aYjHiB8DEl71xx0IKsJ1OISJbUkfZBVK4gi-YZGAKpyemaeRrIK0vmgfMnNOQLTI3NLJlSKtdVy3xEZFKs9YsSAXltiiQogPsm-JtBFQjEUuRYVfHQ6KZZG1dCiTjYdo0BtkLXWKYFDQD5n8CAQBZ1dQHPzWwDCa6Mgb8wrmRih8hyKl9LRgktEcRUQ-kgmGAn-kQP7dSQP_gfHJSWoz3ADQmRdCYYxzJQ9CpCLpnUiL62t3uWGpo3VljB8lQuVaJWiUgmU05IyWBWykQo6N2RNlHAis3TEFUOwXiloOqpKydhQTNQz7YJGkXNcb4vP7BtqsK7B0qjqCjIYfYwSfczgI7cWwS7rYWDVwz4MCJADAC_NgzeaFPqFQhV0OaeBn4F3ZXGGprzXEHrQOluGoSpYHgRnDATIVYUCE4PptMxI2EoxGmLyGXYDFtVFjarEWJJJ7JgUGK6rSpkpNgVTQdUJCNtaPSCoLvtayerZcWIBdq0tCkDayJ5hPdrMvupN8LBKDLIR4AOsEAHEURu0lp3NkZtyIDII5mFxCy5gCCrACABaMxETgonqHEzTsDwk0E2G7GbbMZycgVmgdqgUyjX3jgk_T_BUFBuag3t4hcYiOmwpzARNnjNkBihUQqriEjSOVwJMMKC55STRTsrsWcE1dFFIrVXJUsGXymzCerYneIE3QNPUCBIR9ISziqHpsHCXVJY4PCzsIQNg2AAklH1kFaBxGIQNuhrSFS1GkzPOHAW7dBru6agCl_enf7jcLefmq-q-PjSt46bZaxgqAQ1rAmOGSVkKEKdf6ObhRQVlq2jhJS4awmBwqOBUkllxXZIcdl2_u9ydPOMPHfFzHOJ_-sC7abzciX-KjxseGGf_FY8Ttv116q755FT8UeSr_kRtTr_Y9PbF2Xy6d7t_iZOHw_5U4IPh1TP38Bi9HF_aD_3fmCZxgYjjlK_3a_GG9_0wnde1ONby-bef8TWyFm_7w0B8kcuWn16uvqsXTZ_ff6Q8pT5veSQ-OZa1nos4XYt5-zHY835beXidp81avB564nH8qb--zrv6stvx0_NdN3V5QuffL56uH-BaFn9vxOZn31X0269_t_X3nMDXEPx4CF1rJz8udy3uB3S5ulzhz3nrt-XeTe9hx28Asf5h2__BzL8Y6_l1vuKXfa7_S1L4tuj_nh7wuT8ctvwMCYZuP6ODj_43PA39uEdj3QdeLg0NEEwbFvuHa8UX9wdU9miGDVHvcDpeJcTJRXfFw5uzi7V42V1tphdYX4u_5G1Xz7b7Tb7b3yPqIPb5Zov-x1ORCbnHuyvJesZ3rlicdDvaHip6wM4BGD26X5lTnd4F6mYQH81RBN_B-FicCdpy3omBx8N2Et0o_sFDL4b-43h_C5p7qjx2AzrqDxP11_wYoADyYbropu3XV6kf3ZnEp08Pw7q9FX0ZefgwR9th5fPkb2_vw_4f7G_AbgPjzrmjm_Pdq253mHALfeLletXtJkCZty8gGTxSj-WC4FvkHLrpBvBt0Os9sD_lia_6YX78Km8_onasXHfTwBdMm12HJAjzbnWhtLSPpdRYvlBKutV7yIBRzjXvKtczmmeDrauzb6DBXOaeUf51X6EbcZ0nmueTfzyrGbDH4nzstyhtaX8mxBooTUOHNu4eHpMMWOKPx8Ev-VA63-G952Hsxgkg8Uysz5HEyZ9xXe9AACWmXhg4w7x_pH7Py7iPG8cHVo1g47Ey9I_ZAchn3LrZJu66fvdpeXpxs-c7LGkDr3jYfF6fd7yt2Plp9aIfp5-P_-HwmeqrW8xuPBtHnlZPpuHAt-9v_w2OrLAVmBAAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
