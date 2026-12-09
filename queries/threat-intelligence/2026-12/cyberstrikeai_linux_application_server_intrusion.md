# CyberStrikeAI-Linked Operation Against Linux Application Servers — Threat Hunts

**Created:** 2026-12-09  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceEvents  
**Keywords:** CyberStrikeAI, Hounded, AI-assisted intrusion, agentic offensive tooling, Linux application server, PHP-FPM, PHP-CGI, WebLogic, Talend, Next.js, application-origin shell, labelled command batch, PHP web shell, zz-prefixed PHP implant, JSP command endpoint, upload handler, lateral tool transfer, authorized_keys, crontab, wp-config.php, db.inc, credentials.php, SerializedSystemIni.dat, id_rsa, /etc/shadow, internal relay, socat, local listener, ntfy.sh, webhook exfiltration, --data-binary, ntlmrelayx, printerbug, certipy, PetitPotam, AD CS relay, certfnsh.asp, internet-money.xyz  
**MITRE:** T1190, T1059.004, T1505.003, T1098.004, T1053.003, T1021.004, T1552.001, T1552.004, T1003.008, T1570, T1105, T1090.001, T1187, T1557.001, T1649, T1567.004, T1041  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Tool Profile: Inside CyberStrikeAI-Linked Operation against Linux servers* (Defender TI Tool Profile; first active 2026-11-20, catalog report dated 2026-12-03). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

Microsoft investigated a high-tempo intrusion against an internet service provider in which command execution through a **custom PHP application** led within minutes to Linux host inspection, application-credential recovery, subscriber-database queries, **PHP web-shell uploads to peer servers**, native-executable staging, and an **internal relay** built after direct outbound connections failed. Microsoft linked infrastructure in the anchor case to a **CyberStrikeAI** instance (an AI-native offensive-security platform) and assessed with high confidence that AI capabilities assisted portions of the operation; it does not establish full autonomy or a single operator across the eight intrusions described. Seven comparison intrusions showed the same operating pattern (application-origin execution through PHP-FPM, PHP-CGI, Oracle WebLogic, Talend and Next.js; rapid use of recovered credentials; method changes after failed steps) and, in two government cases, **NTLM relay / AD CS abuse tooling** launched from a compromised Linux server.

Published indicators are sparse (one domain, two IP addresses and one web-shell hash), so the durable coverage here is **behavioral**: application runtimes spawning shells, application-origin reads of credential and key files, web-script writes followed by execution, `authorized_keys` and crontab changes, relay and listener tooling, public-webhook uploads, and relay/coercion tool names.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access / execution | Application runtime (PHP, Java, Node.js, web server) spawning shells in command bursts, including labelled `echo ===` batches (T1190, T1059.004) — Query 1 |
| Persistence | PHP/JSP web-script write followed by web-runtime-origin execution (T1505.003) — Query 2 |
| Persistence | Application-origin `authorized_keys` and crontab changes (T1098.004, T1053.003) — Query 3 |
| Credential access | Application-origin references to `.env`, `wp-config.php`, `db.inc`, `SerializedSystemIni.dat`, private keys, `/etc/shadow` (T1552.001, T1552.004, T1003.008) — Query 4 |
| Lateral tool transfer | Script or native binary written by a transfer tool or application process, then executed (T1570, T1105) — Query 5 |
| Command and control | Relay / listener / forwarding tooling on Linux servers (T1090.001) — Query 6 |
| Credential access | NTLM relay and authentication-coercion tooling (`ntlmrelayx`, `printerbug`, `certipy`, PetitPotam; T1187, T1557.001, T1649) — Query 7 |
| Exfiltration | `curl` / script uploads of files to public webhook and notification services such as `ntfy[.]sh` (T1567.004, T1041) — Query 8 |
| Indicators | Published C2 domain, relay/console IPs and web-shell SHA-256 — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Linux file telemetry has gaps** | Linux sensors may emit only `FileCreated` / `FileRenamed` / `FileDeleted` (no `FileModified`), and may emit no file events at all for some writers (for example `curl`, `wget`, `scp`, PHP). Queries 2, 3 and 5 therefore under-report file-side evidence; Query 3 also matches the `crontab` / `authorized_keys` **process** side, and Query 4 works from command lines. Baseline which `ActionType`s and writers your Linux devices actually report before relying on a zero. |
| **`ListeningConnectionCreated` may not be emitted on Linux** | Perception's listener-plus-process join (`DeviceNetworkEvents` listener events) can only match hosts whose sensor emits those events (Windows). Query 6 detects relay tooling from process creation instead. |
| **Perl is a package-manager parent, not an application runtime** | `dpkg` / `apt` maintenance scripts run as `perl` → `dash` bursts on Debian-family hosts. Query 1 deliberately omits `perl` from the application-runtime list. |
| **Monitoring agents spawn shells from `ruby` / Python parents** | Azure Monitor and Log Analytics agents (`omsagent`, `nxautomation`, `waagent`) can produce repeated `sh -c "systemctl status ..."` children that match a broad application-runtime-parent rule. Query 1 excludes these agent accounts and command-line terms. |
| **Command-line references are not proof of a read** | Query 4 matches commands that *reference* credential files from an application context; confirm a real read with `auditd` / file-access logs where available. |
| **`FileName` can be a wrapper name** | On Linux `FileName` may be `dash`, `busybox` or `python3.x` rather than `sh` / `python3`. Queries 1 and 4 include `dash`; if your estate uses `busybox`, add it to the lists. The ARTEX companion file derives the command from the first token of `ProcessCommandLine`. |
| **Generic keywords match legitimate administration** | Perception's relay-tool rule also matched `certsrv`, `adcs`, `esc8` and `rpcdump`, which appear in normal AD CS administration. Query 7 keeps only tool names (`ntlmrelayx`, `certipy`, `petitpotam`, `coercer`, `printerbug`, `dfscoerce`, `shadowcred`, `krbrelayx`, `certfnsh`) and the `--adcs` flag. |
| **Webhook services are legitimate** | `ntfy.sh`, Slack, Discord and Telegram endpoints are used for real alerting. Query 8 requires a command-line *file upload* argument (`--data-binary @`, `-F ...@`, `-T`, `--upload-file`), but still inspect the file path and initiating account. |
| **IOCs rot** | Operators rotate infrastructure; Query 9 is a retrospective sweep, not a durable control. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Application runtime spawns a burst of shell commands](#query-1-application-runtime-spawns-a-burst-of-shell-commands) | Investigation | `DeviceProcessEvents` |
| 2 | [Web-script write followed by web-runtime shell execution](#query-2-web-script-write-followed-by-web-runtime-shell-execution) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 3 | [Application-origin SSH authorized_keys or crontab change](#query-3-application-origin-ssh-authorizedkeys-or-crontab-change) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 4 | [Application-origin references to credential and key files](#query-4-application-origin-references-to-credential-and-key-files) | Investigation | `DeviceProcessEvents` |
| 5 | [Staged script or binary executed after transfer or application write](#query-5-staged-script-or-binary-executed-after-transfer-or-application-write) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 6 | [Relay, listener and port-forward tooling on Linux](#query-6-relay-listener-and-port-forward-tooling-on-linux) | Investigation | `DeviceProcessEvents` |
| 7 | [NTLM relay and authentication-coercion tooling](#query-7-ntlm-relay-and-authentication-coercion-tooling) | Investigation | `DeviceProcessEvents` |
| 8 | [File upload to a public webhook or notification service](#query-8-file-upload-to-a-public-webhook-or-notification-service) | Investigation | `DeviceNetworkEvents` |
| 9 | [Published indicator sweep — CyberStrikeAI infrastructure and web-sh...](#query-9-published-indicator-sweep--cyberstrikeai-infrastructure-and-web-shell-hash) | Investigation | `DeviceEvents` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence tool profile, transcribed from the Perception Threat Intelligence report for the catalog record; the original article URL was not supplied, so they were not re-checked against a public page. Values are defanged below; Query 9 uses the plain forms. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table before relying on them.

| Type | Value | Context |
|---|---|---|
| Domain | `internet-money[.]xyz` | Associated by Microsoft with the CyberStrikeAI console IP used in the anchor case |
| IP address | `2[.]26[.]80[.]51` | Console contact in the anchor incident; identified as active CyberStrikeAI infrastructure |
| IP address | `78[.]47[.]123[.]137` | Executable-download requests, connectivity tests and the configured relay destination |
| SHA-256 | `9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1` | PHP web shell uploaded to peer servers |

Behavioral pivots that are **not** indicators: `zz`-prefixed PHP implants in upload locations, JSP command endpoints, task-ID-labelled `echo` batches, `ntfy[.]sh` (abused legitimate service, named in Microsoft's source hunting query), and the tool names `ntlmrelayx`, `printerbug`, `certipy` and PetitPotam.

---

## Query 1: Application runtime spawns a burst of shell commands

**Purpose:** Detects application-origin command execution on Linux — an application runtime or web server (`php*`, `java`, `node`, `python`, `ruby`, `dotnet`, `nginx`, `apache2`, `httpd`, `tomcat`, WebLogic, WildFly, JBoss, Jetty, gunicorn, uWSGI) as the initiating process or its parent of shell commands. Flags a 15-minute window with five or more shell events, four or more distinct command lines, or three or more labelled batches (`echo "===..."`, `###`, `---`) from one account on one device. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1190, T1059.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Application runtime {{InitiatingProcessFileName}} spawned a shell command burst on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An application or web-server process started repeated or labelled shell commands. Review SampleCommands and the initiating process command line, confirm whether the host runs a legitimate deployment or maintenance job, then check for web-script writes (Query 2), credential-file references (Query 4) and outbound relay or upload activity (Queries 6 and 8) on the same device. If unexplained, isolate the host and rotate application credentials."
adaptation_notes: "Aggregation over a 15-minute bin; scheduled (1H) rather than NRT. Hunting form uses Timestamp > ago(30d); the generated detection form uses ingestion_time(). Perception's rule matched application names inside the initiating command line and included perl; both were dropped (package-manager and agent noise), and monitoring-agent accounts were excluded. Thresholds retained from Perception (5 events / 4 distinct) plus a labelled-batch trigger (3) derived from the Microsoft source hunting query (which uses 5). Predicate logic was validated with a synthetic positive/negative datatable; false-positive rate against real application activity was not measured. Allow-list known deployment hosts by DeviceName."
-->

```kql
let WebAppRuntimes = dynamic(["java","node","python","python3","php","ruby","dotnet","nginx","apache2","httpd","tomcat","jboss","wildfly","weblogic","jetty","gunicorn","uwsgi"]);
let ShellChildren = dynamic(["sh","bash","dash","zsh","ksh"]);
let BenignInitiatingProcessTerms = dynamic(["waagent","LinuxPatchExtension","AzureAutomation","OmsAgentForLinux"]);
let BenignAgentAccounts = dynamic(["omsagent","nxautomation","omi"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FolderPath startswith "/"
| where FileName in~ (ShellChildren)
| where InitiatingProcessFileName in~ (WebAppRuntimes) or InitiatingProcessFileName startswith "php" or InitiatingProcessParentFileName in~ (WebAppRuntimes) or InitiatingProcessParentFileName startswith "php"
| where AccountName !in~ (BenignAgentAccounts)
| where not (InitiatingProcessCommandLine has_any (BenignInitiatingProcessTerms) or InitiatingProcessFolderPath has_any (BenignInitiatingProcessTerms))
| extend LabelledBatch = ProcessCommandLine matches regex @"echo\s+['""]?(===|###|---)"
| summarize EventCount=count(), DistinctCommands=dcount(ProcessCommandLine), LabelledBatches=countif(LabelledBatch), FirstSeen=min(Timestamp), LastSeen=max(Timestamp), SampleCommands=make_set(substring(ProcessCommandLine, 0, 200), 5), arg_max(Timestamp, ReportId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountDomain, AccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine) by DeviceId, AccountName, TimeBucket=bin(Timestamp, 15m)
| where EventCount >= 5 or DistinctCommands >= 4 or LabelledBatches >= 3
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, EventCount, DistinctCommands, LabelledBatches, FirstSeen, LastSeen, SampleCommands, TimeBucket
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-Kzf1w2xM9uw0KdYM7uYk9Zqh7brGQz_EQUBLZ4uJRGokFdtJs9--O0q25ZcU3b5uQALRIu_tuYd3p4dAiQyD46Cf56mMhJNagSmUkxmCzcVMWRAwLox1oCdgE0xTiHSWCRXbIAz-LNAshjh3pCJFB59wTJo-lgos9CBekAEZNS5HwY24E6MgHAVKx-gX-cIlWtWWz8t1kvunKcYLv4i1U-hK2alUc78SuYgSPPDrxLk89iunM4rCL2_G2lq_msk0nqSlrhmOUz2VUXkEnStfTwslI21KZ4qZncpRcNX8caQ4qgsO-zQhLQbVZlA28RJjUS3i5eK-et7yc6XpBJWcqnMlnSSs1fSD0RFaO0STbaE1E2KKqozkrVTF_INwUfJ67lBZWYHWvy8M9guK2SfOv_sts30WHGjjxXaM-91-FGlK0pZNndm1UTUXm5p1tsTkDO9khJXvr-9Iwo7UZ5glaBAoKrQsdM0caDThFYipbnST5vpMP-IDw0WO0OvBKKhUnRoUDimRQPSCgU5jNBR2AtYJ4-xM0nIUfD8K1poGMsX3RGEy-xc0NhJVs7cD-KbYJmuboM0XJDZ88VTde_6DMJyFf2xnS27XWh1Fn0R_7htvYE-Gaygo7aCxY_C0vM1EFoRE2GuhFktF-3n6BD7rbH2dFu8YMp9jeCvGlDiMT5jjxMk9rmW8RSXF4BTn8PMowCjRo5H97vJbwiS4-qnR6_U-P3v27HOr1WqWMNmC5I28R_AkPWVAeh6WRjOEM0k0VZGrrNheXG7tGqfDGx6iLbXISWPjPZ0bSCqVF4iql0nVGHKenchyr2G5IeYbGxf0SHHlRSZu8dqia9hibJ0h2PZ4FEInhINOh8SP6F-Y6fWG2hA-Yq6NO48pTn9bmSXh6rqEtdsVwj79FX_OqAJItfr5R07rJ-_Gnq06ijBeVM6wWzX2hsCOnxTRLbreuI5bCN2jrEbhdR7hVQ-OmInbaeSNQ97YShm_f86acqNvMHLwBbC2Ydvw9QvIfD28_xLDsIbALoN3aFrj45qA24yro08t3RQpnqGNjMy5SFNjP0NHeNEgsJ4RWtpI6sTLUYDuMUaFHx7oz_cdGBUHne4hVfK63Gq2oPxQJwaL5g4NNKiyhcADQgg8HYRQzgMh8AwQQjkA0B53f6J72fpD8H0_hLLphzx9vOXeTitqAYOUJH89oSGAHtzoQ1h2-RCKTxe_nDdBWHAJV-cl5MwOxpwdlBRz7svx7uzThkEqpjwcdY9adNULhzCTKtYz8MV6Iu98kJkm1pai6BtlCBNdmNVWXKVwhWRKWaZDtO8Sg2sdaZVZGFd0bnABpKZAZa_dblOHBip-IXD1g4nRGWUCQZTkBJ8YsuY53YY-RClSZgzaInUgLdyj0WD0zLaJAiJF44bSpU9Nhg8PT_L38bGcG8lTsYnZcoxUJL6-XI-PS4P_k-4_TbqJQfqaUNHiXL3zodng-EUnDKRylC-RvqEI6FW33an4ckGxGekWRJYMY1lkSyKd0hA51YY3Xi8pQnuZdAaHFICSZIhUXQbDbvdlh7aG3c7Ry3ancxhcUQFEhoXGEozLOdXyLdhkVMmkVsWkZfr8sEZoGcz9IMvHVhBup_IjwYKzrVrsB98nyFFPVki_1ESajPsinTdeKNF0v4jszJAUp6SBpiZOQJ7qReYpRYkVjKgSKkK40eOQJelOJRjdEkuquPxFhBnBy0n_nb_y4IAGjchgTHqkSFsTuvAU6YTaMqlanTps-hh04cZEAsYiFQu2W5ATgooCQXpHWSvPSxJ84QV-aDJfOArL8-ySNOcTKBTO85S8Rrp10uqUY1qFy7JGO35XT9DaUU8uXrrFGU48rj6llw_VW_4MoQy_o-tNNlaHz-OBxJS-co8fgjdk6X35obyuXMEjkdP2Lc1qwbEzBT5ePf4Nnq_IN1APAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in an environment with no web-facing application servers or a clean one. A hit is an application runtime issuing repeated shell commands; review `SampleCommands` for labelled batches and discovery or credential commands.

---

## Query 2: Web-script write followed by web-runtime shell execution

**Purpose:** Detects web-shell placement and use (the anchor case uploaded PHP shells to three peer servers within 13 minutes; comparison cases used JSP endpoints and `zz`-prefixed PHP implants). Joins a `.php` / `.jsp` / `.jspx` / `.asp` / `.aspx` / `.ashx` / `.war` file written into a web or upload path to a shell or interpreter started by a web runtime on the same device within two hours. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1505.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Web script written then executed by a web runtime on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A web or upload path received a new script and a web runtime then started a shell or interpreter on the same host. Review ScriptFolderPath, the writer process and the executed command line, request the web-server access log for the script path, then check Queries 1, 3 and 4 on the same device. Preserve the script and rotate application and database credentials."
adaptation_notes: "Join over two tables; scheduled (1H) rather than NRT. Perception's rule treated /tmp/ as a web path and matched any shell on the host within two hours; this version requires the executing process (or its parent) to be a web runtime and restricts the script write to web or upload folders, which removes Windows servicing-stack noise (the servicing stack writes .aspx files on every Windows host). Linux sensors may not emit FileModified or any file event for the web runtime, so the file side can under-report. Predicate logic was validated with a synthetic positive/negative datatable; false-positive rate against real deployments was not measured. Exclude CMS and CI/CD deployment hosts after owner review."
-->

```kql
let ExecutionWindow = 2h;
let WebPathTerms = dynamic(["/var/www/","/www/","/htdocs/","/html/","/webapps/","/webroot/","/uploads/","/upload/","\\inetpub\\","\\wwwroot\\"]);
let WebRuntimes = dynamic(["tomcat","jetty","jboss","wildfly","weblogic","httpd","apache2","nginx","php","java","node","gunicorn","uwsgi","w3wp"]);
let ShellChildren = dynamic(["sh","bash","dash","zsh","ksh","python","python3","perl","php","ruby","nc","ncat","curl","wget","cmd.exe","powershell.exe","pwsh.exe"]);
let WebScript = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FileName endswith ".php" or FileName endswith ".jsp" or FileName endswith ".jspx" or FileName endswith ".asp" or FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".war"
| where FolderPath has_any (WebPathTerms)
| project ScriptTime=Timestamp, ScriptReportId=ReportId, DeviceId, DeviceName, ScriptFileName=FileName, ScriptFolderPath=FolderPath, ScriptWriter=InitiatingProcessFileName;
let Exec = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ (ShellChildren)
| where InitiatingProcessFileName has_any (WebRuntimes) or InitiatingProcessParentFileName has_any (WebRuntimes)
| project ExecTime=Timestamp, ExecReportId=ReportId, DeviceId, FileName, FolderPath, ProcessCommandLine, AccountName, AccountDomain, AccountUpn, InitiatingProcessFileName;
WebScript
| join kind=inner Exec on DeviceId
| where ExecTime between (ScriptTime .. ScriptTime + ExecutionWindow)
| project Timestamp=ExecTime, ReportId=ExecReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, ScriptTime, ScriptReportId, ScriptFileName, ScriptFolderPath, ScriptWriter
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X308cNxD-V0b7dKiXA0LTB6KrhEKiEDXRFajyEKLI5x3OJrv21vbeclD6t3fG3l9HgETqSx_KAzcej8fj75sZe28zI0rMDrOPuHzmpdNVgMbpgHBpi8I2mMNyAw1NutoEXSJ4hUUBeI2yDtqabJr9WaPbnON1IDcFBnjdzX3UJrcNzOG5enlheIp2WYigztGVnvT5hnbXcvLpIttdC7fbNM3uRTal0SCpkFvp-0FZdBa4FFXlh5GzNrSjuiqsyP3WKA0u6E8bDFW9ZLHX0X68Puk-7wzhnqZj34s22FKKEFdfYQibJC2t91FqdJFfFklLkRV2pWUcqBCqPEqiElLh8yiblTbXUapUlVyJtUhTNscorGqjpXUmDurGr3TyftBUo4DPmJxXirZ3aLZD9iouWIpWyDvhpv392v5Wm6CsGYkHSUZXbMXo6mU6oZHtT4uIrFvLZoWtpsxnlDFpOSWVi0k0qBqv0mCM_FnKxjkc41pLfKMLfL1GE_yF-QsahQ5BmxV6zrQvzNFkB34FsbKTfbUz2BxJNjjfVGwOk4uMHb1yKAIyE5AU722uL_VYc4pcGaQY-WL9B9ICmtw3OiiynUU8wLqHZ6_8d2avn5gWTy4W31usnppuhKPUH45mixwdFyco4b8Is4HJuFojCpWzVygpzSI154T5nP_5IMpq2mpPsbIunOTzTpi2BA4Sx9KZd7HNO6Gf6AOaD2I3-ZFblJufGB20CJQGC2clet85abOIO1GfQK3Jv8yh-ZzAa131WfRAhmjzN0y2ynHk79G4t7DvWs8Oc_jNkoUgn-HphWPOGIv7jLHuSb4GUsYcdMe3ZSlM_hv10ylBJC1tm4zbwbEthTb98I-K5Kco64ue476yVK5f6QaZa2PQJS6t6YMb0OxOBksMDVLfmwz5CbPZKFvhp_uX0xZEPTLzzuUUenjGWD2W0j8Kwo_D-ihc09Gx7pfe_dr6tqS264jucFcXeIzpAcC3-mF2jIEw8fHuT3d-VQiJJSUdUHhQe4RJUEgDqShBpSBFumrp0bB4u0gvBQ_BQlAOESokGj26NfV_4DZEBO8fQKlNHdC_BGnLSjjtiWR25nmLHN6dLbhvVZQOFA3vfHPzrHJ4qa_bfXRJkdHkzgzekRUZATdl2AXur-3PNf-KNBT9UMVfaoVwSVjFl0-gBKKtLHmho3PppUNBxb0x6hMcNEN26CiWwAcLwoX0XEoruwcTHYdh8lyleUyW7vChsaBs7fwMjkAWKAw49HURQHu4QWfB2cbPiB5RoCOqQ9E-1WD0VOOAaQPTvskeCeH2dkjUu7vO5f-U_2cpv3RID2sjNyfmfYIrO_xlb5rFANaieMtessP92V7L5RkSyjpsiEilV6qj-BVdUSvrWL0gFrSn00qk2VIHh-coldG0Ebn6lJ3vv9h7MdvbO8g-U0tAYoe4J27T_Ucm2dFDCJEl6jUBIcBg0-Um87YNS8zSDrRHMB1Dp6wPM-rAa01ev21hbBe_VRx3cG6OcU9W96UgUzOFInbTCKkPaSUnecxMEDIupmc6ffW4tH86Q9VtRPmpUH6F3-lbR1Oe7k_hIO728wNkz6iVY_Q99sXWzgaiA-jDpdD0XCZQozoXQSy5mKTDnKpNiyLmAIthc0yJz9dAZODTbavl1wgR8p4-I-hsvfFJ_kZjkZPlbfaW8PuQPu-G4s_uKIf8kfdI32vB1Xj3-e4flj-TkQYOAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit pairs a new web-folder script with a web-runtime child process; confirm against deployment records.

---

## Query 3: Application-origin SSH authorized_keys or crontab change

**Purpose:** Detects Linux persistence set up from application context — the anchor and comparison intrusions modified `authorized_keys` and crontab on integration and application servers. Matches (a) `authorized_keys`, `~/.ssh/` or cron-path file writes by an application runtime or web-service account, and (b) `crontab` / cron-path / `authorized_keys` command lines started by an application runtime, its child shell or a web-service account. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1098.004, T1053.003, T1021.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Application-origin SSH key or cron change on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An application runtime or web-service account touched authorized_keys or cron configuration. Review PersistenceTarget and PersistenceCommand, compare the key or cron entry with change records, and check for later SSH logons from unusual hosts. Remove unauthorized keys and cron entries, then rotate credentials used by the application."
adaptation_notes: "Union of a file branch and a process branch; scheduled (1H) rather than NRT. Linux sensors may not emit file events for authorized_keys or application-account cron edits, so the process branch (command lines such as echo ... >> authorized_keys, or crontab started by an application account) carries most of the coverage. Listing (crontab -l) by an application account also matches; tune by command if noisy. Both branches were validated with a synthetic positive/negative datatable; false-positive rate against real activity was not measured."
-->

```kql
let AppContexts = dynamic(["java","node","python","python3","php","ruby","dotnet","nginx","apache2","httpd","tomcat","jboss","wildfly","weblogic","jetty","gunicorn","uwsgi"]);
let ServiceAccounts = dynamic(["www-data","apache","nginx","tomcat","jboss","wildfly","weblogic","jetty"]);
let CronPathTerms = dynamic(["/etc/cron","/var/spool/cron","/var/cron","/crontab","cron.d","cron.daily","cron.hourly","cron.weekly","cron.monthly"]);
let FileBranch = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FileName =~ "authorized_keys" or FolderPath has "/.ssh/" or FolderPath has_any (CronPathTerms)
| where InitiatingProcessFileName in~ (AppContexts) or InitiatingProcessFileName startswith "php" or InitiatingProcessAccountName in~ (ServiceAccounts)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, AccountName=InitiatingProcessAccountName, AccountDomain=InitiatingProcessAccountDomain, AccountUpn=InitiatingProcessAccountUpn, PersistenceTarget=FolderPath, PersistenceCommand=InitiatingProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SourceTable="DeviceFileEvents";
let ProcessBranch = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FolderPath startswith "/"
| where FileName =~ "crontab" or ProcessCommandLine has "authorized_keys" or ProcessCommandLine has_any (CronPathTerms)
| where InitiatingProcessFileName in~ (AppContexts) or InitiatingProcessFileName startswith "php" or InitiatingProcessParentFileName in~ (AppContexts) or InitiatingProcessParentFileName startswith "php" or AccountName in~ (ServiceAccounts)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, AccountName, AccountDomain, AccountUpn, PersistenceTarget=FolderPath, PersistenceCommand=ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SourceTable="DeviceProcessEvents";
union FileBranch, ProcessBranch
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_jNgz-K4Q_JYCbpO1tuPWQA7p2RQush-KafWqKQpEZW60teZIc15elv32U7CTO2wF3w4Zh2CdTFEVS5PNI8jyQLMPgLDjP81RwZoWSR0qLWEi4v78GVtiEhl8wenrByoDSwLWSlk2AJ0zGGITB7wXqaoSvltykaIFcXZAJKQwMIaooguCdh3HwzGZsHITjQKoIvZBX5F62xNNaTnL_1cWk8kKkrERbr6XUXr3EcsYTPPFyYm0eecmqjLbhxeeJMsZLpUijaVr7KnGSqljw2gStrdVxIQVXuk6mKE0sxsFj98NYui3do54Jjuecq0Jub6ssy6OIWdZKaivT78ppFfyCCn7HbDJCnW2F7qPlfdcQv7A_Y7pvcqXSLd161DTPD5zci1oiE006fpioQrfHJeJLe5yRpyRtJ3olUvxZM8kTyvISXcWc6pcZUs3G8g8oE9QIgmBjHNCerMiw04WPwGLVOU66a5tz7gxGVe7MoTMOnKMLjcyiyxhqxa2KxFS0NZ_R4ZkULV9O_4m0MHwjqy1EjwOH6SuVRqhdkSFhhqz6PWOS_r7JJyYr6Gz0pBXrRgoriEUyvtOKozGr4EK-QadFja5zfdjcWKatKQUFbfiw175B5DrCFlJ9arlWz8gtjKjc5DfLQ_iMudL2JgqbPq0l5yps1d_JqxjDryWwsrxUGRPyoG09vbL-LT9sSnMh3KE2wliUHEdMx2iH645szF6oLGMy2vXWTPwqJCV5sOZ7pjYW3hMhXAqTFIfjYAffQcOCZukWERrtX-TCcEhoWOa2ZANQhm2QbkCHMHyICauzwCFrd8MNE_byZb_1v4sad0xTrb8xyNai_aH-YdJt8apNnO8gx99OiU2kO1bQzapk63YINzlCTwhdpHiJhmuRuxLQQ-ISLVXPAMUpXiFf7wMMcazIYapVBmz9agFeNxbGxcng-B3YBMF5p345fnCV5UwLQ4ZCWl0YWmIgay6QnXeOX9I8dOolGOs6jptqxzXUfEqvB7fM0tVvoMO62_5CeKtvlOUD6ih3TJ1SSaDUwtKqSUWeNxxr6jGBxy2h98GRqUEGrO5-6BPpTLqrPPstz_2dHfG6b5BS40wNbNr3waghCKo-T-iRAibBNHVpsH2J9OAceIrkRqMpUgvCwBfUCrQqTY-ay1LUdiRs-pV3JqW4LE3zsHRln8_X9FgsXLLzeYsYi8XS-__Y-Y9iZ6qRfi8kr27kLXWTNhuc_TgIA1dUPWPpNR1ApDruDRok3CMVVNiKYJCIOFkC5IKuylhpp26diTSbCatxhDyRggKRq4dgdDz46X1vMHhH0yT_cEryaS2fHHv9I51Y6IqCMsKoPraNA_e3NAGsKqjn0aF_LAfKqYiLGjo9uj1mAsvdA9_3cvegDxvYokdzm190LusK_KXWUM1tRkemhgXlxF9gStYpFU17etLPiYO8500hC1OwFBJlrHFpZWqGpF1vAzZo4OMJJO-UCBVFWXJLMxjRhGCpgcLUaPK0W9fP9d-Z2OoSp8LdQ77KD_NG6y5KKvot_XARLlfGN9GVwDQiy3lwTTl-qn9w1ydJsCD8mHNDh0FwRnTGxePiT4hBdLcIDwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. Any hit needs review against change records; an application account rarely has a legitimate reason to edit SSH keys or cron.

---

## Query 4: Application-origin references to credential and key files

**Purpose:** Detects credential collection from application context — the operators read application security configuration, database connection settings, `wp-config.php`, `.env`, `db.inc`, `credentials.php`, `SerializedSystemIni.dat`, shell histories, private keys and `/etc/shadow`. Flags `cat`, `grep`, `find`, `head`, `tail`, `tar`, `strings`, `base64`, `cp`, `zip`, `xxd` or a shell started by an application runtime (as initiator or parent) whose command line names one of these files. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1552.001, T1552.004, T1003.008

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Application-origin credential or key file reference on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An application runtime (or its child shell) ran a command naming a credential, key or password file. Review ProcessCommandLine and the initiating process, confirm whether a deployment or backup job explains it, and treat the referenced secrets as exposed if not. Rotate database, SSH, SSO and signing material and check Queries 1 and 2 on the same device."
adaptation_notes: "Process-based only (Linux file-read events are not available). Perception's rule matched generic words such as config, token, secret and password against any file or process event and was flagged by Perception as needing tuning; this version names specific credential files and requires an application-runtime initiator or parent, following the Microsoft source hunting query. Host-security and monitoring agents also reference /etc/shadow and similar files, but they are not application runtimes and are excluded. Predicate logic was validated with a synthetic positive/negative datatable; false-positive rate was not measured. Matches commands that reference a file, not a confirmed read."
-->

```kql
let AppContexts = dynamic(["java","node","python","python3","php","ruby","dotnet","nginx","apache2","httpd","tomcat","jboss","wildfly","weblogic","jetty","gunicorn","uwsgi"]);
let CredentialFiles = dynamic([".env","db.inc","credentials.php","wp-config.php","SerializedSystemIni.dat","authorized_keys","id_rsa","id_ecdsa","id_ed25519",".netrc","DB_PASSWORD","mysql.sql-auth.json","proftpdpasswd","/etc/shadow","/etc/passwd",".bash_history"]);
let ReadTools = dynamic(["cat","grep","find","head","tail","tar","strings","base64","cp","zip","xxd","sh","bash","dash"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FolderPath startswith "/"
| where FileName in~ (ReadTools)
| where InitiatingProcessFileName in~ (AppContexts) or InitiatingProcessFileName startswith "php" or InitiatingProcessParentFileName in~ (AppContexts) or InitiatingProcessParentFileName startswith "php"
| where ProcessCommandLine has_any (CredentialFiles)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessParentFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-Kwd9SgDVtdOm2Dp0QFYvaIB1zRoP-1AXAS2eLaYSqZKUHSXzfvsekpZfsmTDPm9AYp2o4x3v7rnneJ9pUXP2OjtrmkoVwiujnxmrFkqT5Tlb1gU78oYKy5K1V6IioSV94Y7mqmKX5dnXlm034VsPOxV7gq23RnssOHpDsoMLVRx9mmY3YimmWT7NtJEchabzpdF74oskl0182nbWRUEar9mnvTjbbZREI4qST6Jcet_IKHlTI44o3syMc1FaqUrOq2RrxbPKLFSRVNj7tLxotSqMTYdpV26hptnn4--mOoT0dhv9eQj6MKwB62U65WygdLK7S5cb9NGsmmeF0XO12K5csYWGumN51TnP9YVWA7k5vGiRDxu-XSPZKQwlr60TvciF3HuRJ6eno2_j6wC5sukc4x-uL8-urn778HEc3-vOfa0G-H8W7A9uXJ99a-bIYCOcW6U8PmdfPHelkGa1e9_7PpgJV16Xynlju71UfWQhJ8ZUD5LU12RhOcU-VzoZKrEhVU6oaiPY-HTeKr1IocMbv3qZcpsM3Kn0vL1N213ZKyZBRiGea8xLVfClNQCz-3GJwrip_p1WJQBOcMEuAP_aq5qPjul7EgtzNCqPdzpnRVCYdA3Tmzc0zTamAAvhGe5jT5ybSrK9FL4khxC8WymIyNw021kK-PkZPQe3f9DRNll7vgAC4MbjWBsvh1v2uuuYjP0b9YNDRMg9qn8p0OX-Xzp5sOmvrnbx9LkydY0s_aQ0UynctdAdHT3oq5gFQPGGC08TVAN26yYHphpj_YXMKVVyJwXvOcpTmFb7g5exqYXS29dfG8j9efO9WuWPHDB_Oqv5P-XiEYU9y6BL21Y8ZldY1QRQgTTH7BGw2-fYwlQVR9DR3JqaxI6f8S1WhqbtyXD0knzJZBq2Ao3owNpCHmg7LlqrfEeJe1obl3MCz4jQVGFdb1w5sGHouJwOuCqnQHHYEvktpwfkltMTPJaTK7mqKJGEYthtrFqiZcL8cLFp9mhmQOeVWCANYWfgiZwCSeQUGCKnQA_h18JsIoacEivgRNAFH-QEMgh4FRvPEZcsadbB2UFaLDABgNGRcIB8LBj24a-J1TwGeE1MTiwdVQG2YVY6MpDMPKQd3-MMHNAZFRWLMDNdW3lSju7YGrJm5QYouajY-ony1ROjdq_wOEE_W3cTGD7p_n6H-PU6RHR_v4f79br38z-2_lPYmlvGBUwX3YV-r3TrcSV7_WqYZwqFtEtRvTOtxdJoMNzg44qXHIoGcNQsVVv3wHmL5C0wzPFhx8uAGBgMKrXylidclFrBHyx-yiaj09OTwXA4wudefhnl4fAF5G-yz6A7DnGylizTFHWhB55IGHKkAlhL3NdSmo_JhuxukxUuFHoRFrZHzGPHxPTidmKsjJkbYGosFa8emz_BUIC22jJ1mDpBK09QtnUYXlAJ5ZbcVKZDCD44mYniS9vQjZkR3zYVZgyKDFBFm-E-EC1vW1eGJrGMoAAGbEDhJak5aeNxQuMDYPt2Adiv3oWfD9GaUwsdjlZDx_YXb9x4iy_0C67cwDyN4tpJ4Ifg1YVZLCNNBGiE9PhuzPMYZ8z8p_vNarjLoBDvcYVOYyktX8hzxZWE5n32zrhILZFFeurJ1oCWO3No5-y1ty2vP6__BO1YGEFGDAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit is a web or application process (or its shell) naming a secret file; confirm whether it is an expected configuration read.

---

## Query 5: Staged script or binary executed after transfer or application write

**Purpose:** Detects lateral tool transfer and ingress tool transfer — the operators staged native executables and PHP/shell scripts on peer servers and launched them shortly after related requests. Joins a script or binary (`.sh`, `.py`, `.pl`, `.php`, `.jsp`, `.war`, `.jar`, `.bin`, `.elf`, `.so`, or extensionless) written into a staging path (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `/var/www/`, `/opt/`, `/srv/`, `/home/`) by a transfer tool or application process (or carrying a file-origin URL/IP) to a process execution of the same file within two hours. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1570, T1105

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Not promoted to a custom detection: the write side could not be proven against live Linux file telemetry. Linux sensors may not emit FileCreated/FileRenamed events for writers such as curl, wget, scp, rsync, PHP or Java, and file-origin URL/IP values are often unpopulated, so the join may never fire. The predicate was verified with a synthetic positive/negative datatable only. Perception's rule matched any writer under /home/ and /opt/ and any interpreter named in the command line; this version restricts writers to transfer tools and application runtimes. Promote after confirming the sensor emits these file events."
-->

```kql
let ExecutionWindow = 2h;
let StagingPathTerms = dynamic(["/var/www/","/opt/","/srv/","/tmp/","/var/tmp/","/dev/shm/","/home/"]);
let TransferWriters = dynamic(["scp","sftp","sftp-server","rsync","curl","wget","nc","ncat","php","java","node","httpd","apache2","nginx","tomcat","weblogic","gunicorn","uwsgi"]);
let Transfer = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath startswith "/"
| where FileName endswith ".sh" or FileName endswith ".py" or FileName endswith ".pl" or FileName endswith ".php" or FileName endswith ".jsp" or FileName endswith ".jspx" or FileName endswith ".war" or FileName endswith ".jar" or FileName endswith ".bin" or FileName endswith ".elf" or FileName endswith ".so" or FileName !contains "."
| where FolderPath has_any (StagingPathTerms)
| where InitiatingProcessFileName in~ (TransferWriters) or InitiatingProcessFileName startswith "php" or isnotempty(FileOriginIP) or isnotempty(FileOriginUrl)
| project TransferTime=Timestamp, TransferReportId=ReportId, DeviceId, DeviceName, FileName, FileFolderPath=FolderPath, FileSHA256=SHA256, FileOriginIP, FileOriginUrl, WriterProcess=InitiatingProcessFileName, WriterCommandLine=InitiatingProcessCommandLine;
let Exec = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FolderPath startswith "/"
| project ExecTime=Timestamp, ExecReportId=ReportId, DeviceId, ExecFileName=FileName, ExecFolderPath=FolderPath, ExecSHA256=SHA256, ProcessCommandLine, AccountName, AccountDomain, AccountUpn;
Transfer
| join kind=inner Exec on DeviceId
| where ExecTime between (TransferTime .. TransferTime + ExecutionWindow)
| where (isnotempty(FileSHA256) and FileSHA256 == ExecSHA256) or (ExecFileName =~ FileName and ExecFolderPath =~ FileFolderPath)
| project Timestamp=ExecTime, ReportId=ExecReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName=ExecFileName, FolderPath=ExecFolderPath, ProcessCommandLine, TransferTime, TransferReportId, WriterProcess, WriterCommandLine, FileOriginIP, FileOriginUrl
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment (see the adaptation note on file-telemetry coverage). A hit is a freshly written file executed by the same path or hash within two hours of a transfer-tool or application write.

---

## Query 6: Relay, listener and port-forward tooling on Linux

**Purpose:** Detects internal relay construction — after direct outbound connections failed, the operators configured and tested relays and pointed native payloads at local listeners that forwarded traffic onward. Flags Linux process creation of proxy/tunnel tools with listener or forwarding arguments (`socat`, `chisel`, `frpc`, `frps`, `gost`, `ngrok`, `stunnel`, `redsocks`, `proxychains*`), `nc` / `ncat` / `netcat` in listen mode, and `ssh` with `-R`, `-L` or `-D`. `AppOrigin` marks starts from an application runtime or web-service account. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1090.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Relay or port-forward tooling started on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A relay, listener or port-forward tool was started on a Linux host. Review ProcessCommandLine and AppOrigin, identify the listening port and the forwarded destination, and check whether the host is an application server. Terminate unauthorized listeners, block the destination and look for earlier application-origin shell activity (Query 1)."
adaptation_notes: "Process-creation based. Perception's rule joined DeviceNetworkEvents ListeningConnectionCreated to a process; Linux sensors may not emit ListeningConnectionCreated events, in which case that rule can only match Windows hosts, so it was rewritten. Predicate logic was validated with a synthetic positive/negative datatable (including an ssh -o option and nc port-scan negatives); false-positive rate was not measured. Administrators legitimately use ssh -L/-R/-D and socat; filter on AppOrigin or allow-list jump hosts if noisy."
-->

```kql
let AppContexts = dynamic(["java","node","python","python3","php","ruby","dotnet","nginx","apache2","httpd","tomcat","jboss","wildfly","weblogic","jetty","gunicorn","uwsgi"]);
let ServiceAccounts = dynamic(["www-data","apache","nginx","tomcat","jboss","wildfly","weblogic","jetty"]);
let ProxyTools = dynamic(["socat","chisel","frpc","frps","gost","ngrok","stunnel","redsocks","proxychains","proxychains4"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FolderPath startswith "/"
| where (FileName in~ (ProxyTools) and ProcessCommandLine has_any ("LISTEN", "listen", "server", "client", "socks", "reverse", "fork", "R:"))
    or (FileName in~ ("nc", "ncat", "netcat") and ProcessCommandLine matches regex @"\s-[a-zA-Z]*l")
    or (FileName =~ "ssh" and ProcessCommandLine matches regex @"\s-[a-zA-Z]*[RLD]\s+\S")
| extend AppOrigin = InitiatingProcessFileName in~ (AppContexts) or InitiatingProcessFileName startswith "php" or InitiatingProcessParentFileName in~ (AppContexts) or InitiatingProcessParentFileName startswith "php" or AccountName in~ (ServiceAccounts)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, AppOrigin
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XTW_bRhD9KwOepJZy5DQo0BQuKkQxYsBxUlu91DSCNTkSNyZ32d2lZMZRfnvf7lIfdpRDeitQH-zhcjgfb97MrB8SJWpOXiaXXIkupUpax4oNCVVQo40bzbVZCVOQ07qSakFa0blU7X2SJn-3bLoZ3zt8X7GjSdO80srhwNIJFR1My3xwnSUfxVJkSZolShcchKZzpVZ74k9RLpvw17S3XRAK7RS7-O1CqvsgiUbkJT8PculcUwTJ6ToXUfXjrbY2SCtZFfMq2lrxbaUXMo8q7Fw8XrRK5trEYNqVXcgsuRn-mimf0hWbpcx5kue6VU_TWq1Wo0I4sRfUk0j_VUxb5--Nvu9mwP2JX6s3RvNSWq6CODdNvhGin4W2G-SMvguSda1S_QeGCxi6i7qNd5WXQqqvnl_0EU3ZI4GYcrb29ZIBR6Y-06pkwwRmsHVSqw9O1jwY0m8kFnpwXA53OpPcK8y6hunkhLKkN_XKsHCMGgbOneqqYPNeuJKsE8bZlYSYJc-yZGdpcCorvgBx4fcLDXY4DYONjWFd13gEW5lKYT8I1dEgS87PrmavL5AlrEa6R9mi1GyinFcS-fXnPUjkIYOG5fiAxriL0uXLLBkiUcKPNk-jA_551FOxbF5iF-RvxlsLBzZZMrzge_odyWd2dC1Gnyajv25-QAEPuTv54sO1ZQ_ld5u9vjyf3uDkxyy7Ch4-E3qZYQqd_c5I0BpEPFPSSeFQ8d7B43T3hsDQh_dt9Uf1DZ1_UP-9MKjFdzp58tFhV31X78w-6faAADrhI-eOZuA1zNRNSpfsJ-NZkVLsiZ3kTaX7drcPU12jmbaPfzaQN-Gle6xPD5Qt_TaIB149-nBbOIxr01Y8ZZsb2fhGxNCeskNqFsk7NkpU4AW2AOVaWWfa0K6Utc_Hxy9IzKFChTQeC926W2RReE3FQc_SXCAmIOFKJt2wEU4b6zXmctFi2AROOmAIMfix_ZLx3gtSyGHJ1Iiu0qLAO0cV5ly1XUkWlnHY7yN84YyYz2WOjeQPjui0Egsbl5OvmseCcj9cfBp6TmGmPYsTMKwzS4ER250HSvTW_aITZtHWfsrRIAzclOK0TcmP2vDbpuSHbEphwqbUj9eUNrM1pb1BOoReTs_IjwH_J8wAYN8HQDWWYxowQQ_H0EaXKY3OfWCj6RFKKCo2biZdtV3Z_t3BPR0oD5SQ-8PDjp3rNd12ONnj6Hq9sfw_O_7T7JgbxpVM5d2Zeos8gWby8udxmoQCLkX1RrcGR8dH477eV36fSdeh2DUXsq03RHiFjbzQxr_ox8lEFX7iGl1Bp5bO8IzzUkk4hMnrZHY8_mV8NB4fJzeYNJzjKywOLuLSh0oyiXVNHyH6FXVpJew-d0VfshJIHmHyLiWvDm02sb-lUpIFaiPnXeBbdOir5t1FpuF4x5XC311UoEKEGEsyv_OXDeiZoOz9k_SkJNE0lcwjceKl4YhmbGpvgalVosWF1shPMLxlZ0q458GkN7XnLTirtL7zwRALg3uH2Xcw0nHt2pKrigTAXKJeNPjDX73peOjL7jN13ZTn0q-CAPb1Q3_qb1vA_i3upkBpq3xWnEquCmg-JG-Q2UX8J2A3JpI1aGMn1jIu9-h2Xt-s_wGDbxYMLAwAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit is a listener or forward started on a Linux host; `AppOrigin = true` is the high-fidelity subset.

---

## Query 7: NTLM relay and authentication-coercion tooling

**Purpose:** Detects the relay path seen in two government intrusions, where WebLogic-origin command execution progressed to `ntlmrelayx` against AD CS (the `DomainController` template, `certfnsh.asp`) after `printerbug` coercion. Flags any process whose file name or command line names `ntlmrelayx`, `certipy`, `petitpotam`, `coercer`, `printerbug`, `dfscoerce`, `shadowcred`, `krbrelayx` or `certfnsh`, or uses the `--adcs` flag, on Windows or Linux. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1187, T1557.001, T1649

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "CredentialAccess"
title: "NTLM relay or coercion tooling executed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A process named an NTLM relay or authentication-coercion tool. Identify the user and parent process, then review domain-controller and certificate-authority logs for machine-account network logons and DomainController-template certificate requests from the same host. Isolate the host and review AD CS configuration (disable NTLM on web enrollment, enable EPA)."
adaptation_notes: "Single table, no let or join, so NRT (schedule 0). Perception's rule also matched the generic terms certsrv, adcs, esc8, rpcdump, smbrelay and httprelay, which appear in normal AD CS administration (certsrv.msc, Install-WindowsFeature ADCS-Cert-Authority); those were removed and a synthetic negative confirms they no longer match. Predicate logic was validated with a synthetic positive/negative datatable. Pen-test and red-team hosts will match by design; allow-list by DeviceName after owner review."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName has_any ("ntlmrelayx", "certipy", "petitpotam", "coercer", "printerbug", "dfscoerce", "shadowcred", "krbrelayx", "certfnsh") or ProcessCommandLine has_any ("ntlmrelayx", "certipy", "petitpotam", "coercer", "printerbug", "dfscoerce", "shadowcred", "krbrelayx", "certfnsh") or ProcessCommandLine has "--adcs"
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, AccountDomain, AccountUpn, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WwW7jNhD9lYFOCUAbCdDttgvswYg3WANJEHRd7GG9KGhqJLErkSpJ2VFd_3sfKdlK0qL3Fr2RwxnO03uPpA6ZkQ1n77KH9d09Oa5lT9LkJLtQsQlayaCtmSnLTmFAwdpamzIT2W8du37NTwHFS95pxY_OKvb-ww6FfmP-oH3Fjmmh4hbrvmV6_5422Zh241gGzjfZlHmra34AHKqk_0Wani42mQl1k2A9bTKBasUu6LYfJi0HHVobZDMuRpjsxkWnTWC37cphnhd-WB-mvpK53SsXIcT5N7d93acwvtpkl2QdnUDbpgE9d9r8e0AibzaTufID1a2zv7IKtNYNe4BqBf3ErXVhlQsahJxGUQ0BBZXtTHgxWdpGanOe_txifNIPI1vn7B5lqMTfoBK0MjpoWMuU4-pU-pelZ4WwnetqXrJXTrfRVsl8Ad_jCYYdDdyiL3lmQxqO3Vsq7Y6daeBLRILrPCq9GF33mbd3ttRqZp0uUaCGfsRPrLrYI1JWOiDhHP6nSWySJTjwgRZLuvlEFxHBwMuNRRtb1-wocNPWcLqgk1pz6dtLkgV0p0l_Op2xOd3WsvQUvdUOFACp9UwFSKJ4XqPYJ5h1lDkG_TNkQzNYUNBkP0Gj9cSztoLOlhM02U3Q2Wqp2QhdxEnneWB7sBUVgIsFQ5-1QbmPOVCre5rTglTN0kAX39Ug39Pv7Cw5ZM0hpgRBYa1D_eoGSp_38sYZ5YAEiB0Okz2Px9NG_9viP2KLwjFeF6P6lblHQWCfvbsSWcK2k_VH27khkmT_xFBRhx6aV7qsTm64AbmldTGMpyaPj5mscVuBN6Q0Ojhes6qMRivs9iVbX1__8BZL6-s3b97Or66u0_j7737MvuLa4Ugsm5zz4T1DSbY4CxGJxqNp6KWJ_-kVndMqgSr6RBrYc-nlbaWLhhx3FnExErXTvKc8uQj7nG0UK5KmRWzCs9jRRjaotjBLARCNVBXMMJPDTU2G4X33LSbgM9IOr905O7nz-d6UVPE4UoWzTQLt02NtfcDHeJsKYjhG0r4j7OEcAHWhy84lLugi115uYdzEGAJ73hKb2D8eSIFxWv7wuLiMnohUhX7JhY7vQ-L_y2GMxn8LyHE_fOg5eZXfaq5zZB6yj4D0MPzpTFdHdoSp_AInGD8xOP98_Hr8E6u_6nkRCQAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows outside authorized security testing. Any other hit warrants immediate triage because the tools have no routine administrative use.

---

## Query 8: File upload to a public webhook or notification service

**Purpose:** Detects exfiltration of command output and files through public webhook and notification services — the Microsoft source hunting query looks for Linux `curl` posting files to `ntfy[.]sh` with `--data-binary @`. This version covers `ntfy.sh`, Slack, Discord and Telegram webhook endpoints, `webhook.site` and `pipedream.net`, from `curl`, `wget` and common scripting runtimes on Linux, and requires a file-upload argument (`--data-binary @`, `--upload-file`, `-F ...@`, `-T ...@` or `multipart`). A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1567.004, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "Linux process {{InitiatingProcessFileName}} uploaded a file to a webhook service from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Linux process posted file content to a public webhook or notification service. Review InitiatingProcessCommandLine for the uploaded file path and the destination topic or webhook, determine whether the file holds credentials or application data, and block the destination if unauthorized. Check earlier application-origin shell activity (Query 1) and credential-file references (Query 4)."
adaptation_notes: "Uses DeviceNetworkEvents rows whose initiating process path is a Linux path; ConnectionRequest / ConnectionSuccess rows can carry RemoteUrl and the full command line. Perception's rule matched generic terms (teams, hooks, post, put, file) and any scripting host including PowerShell on Windows; this version names specific services, requires an upload argument and restricts to Linux. Predicate logic was validated with a synthetic positive/negative datatable (inline-data post, other destination and Windows negatives); false-positive rate was not measured. Legitimate alerting scripts that post files to Slack or ntfy will match; allow-list by DeviceName and destination."
-->

```kql
let WebhookServices = dynamic(["ntfy.sh","webhook.site","hooks.slack.com","discord.com/api/webhooks","discordapp.com/api/webhooks","api.telegram.org","pipedream.net","requestbin","webhook"]);
let HttpClients = dynamic(["curl","wget","python","python3","perl","php","ruby","node"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFolderPath startswith "/"
| where ActionType in ("ConnectionRequest", "ConnectionSuccess", "HttpConnectionInspected", "SslConnectionInspected")
| where InitiatingProcessFileName in~ (HttpClients) or InitiatingProcessFileName startswith "python" or InitiatingProcessFileName startswith "php"
| where RemoteUrl has_any (WebhookServices) or InitiatingProcessCommandLine has_any (WebhookServices)
| where InitiatingProcessCommandLine matches regex @"(--data-binary|--upload-file|--form|--data-raw|--data|-d|-F|-T)[=\s]+['""]?@" or InitiatingProcessCommandLine has_any ("multipart", "--data-binary", "--upload-file")
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, InitiatingProcessAccountName, InitiatingProcessAccountDomain, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP, RemotePort, Protocol
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X32_jNgz-Vwi_LMEcN9m6G9DhthbtFS2wFt01hz3EwUGVmVirLWmS3DSXZn_7KMn51UsK3Pu90SQlkh8_UfIikazG5CS5FBVCoyvFCnAKGOjmoRIcZvhQKvUIyoBUTkwEZ04oCRbNk-CYpMm_DZr5EJ8d7VKhg7_jivvoYOE9FHMKInhnlCfSTeaZLfMkzZN268wKh0Hhv2xmK8YfM67qoCuE5coU_vuIaXHULrLbRqb1fjspMocVTg2rM2WmQamFxsIgaSS6oDFINVj3IOR2Xnky7v6WS1_SlXP6vBIo3atyeGOquGba7qXnrlRyS_w5ytg66lLHmM3DPAhSFdiGukCP2C26mTKPH558uFy-wKxEgyDklHIk6D87UWOnC78Dm6rOoOxufK6lcIL6I6d3RhH29lJVBZo75kqwjhlnZ4LEPDnKk82qM-63Hc61DwKdPDlXUmJQfozIUKKwrb5vuN89qgM4a9O1tJokLKLx3lZ7bW8mTVS8JVZSNv9BZwv7rmfhYfedCld9-JYlvjWbvD5irRx-MhWUzH5mcg6dV9Ten8-5qmsmiz-FxMMr3yh_e33NHC_pDBmc4jOc5kmn1yuYYz3iKjPzl14vHtnehCqir4ky9UvrYtisFV96xUvv8qU37I7e57kd_zj6gQpNxn-cHsBnbwl5UjeVE5oQi73dSWWl2sqn7bI26h_qOgyJtoR3rVOCVivjrosUIuU3ku9KusXI9OvkzjhXjXTR85D1QtVMyMP2T3qfccWL9E1I0g01VuL13Uq6o8JSoEVOcVXReDRNhRdouRHaF0VD8gId4WEBnwklZ-I8VRPgMQSoxunGgRc9jBZcaVQzLV-PZO-wbyZbyJuf-oNjWodwI7hRVk0cWNUYTv2k6qksCGMbKj8rgWgDVFnzDH6ggVY2uLTRFfipPcrGtoRwVHYaD6cZDEth4QmN9Vlw5SVoJ30K936eU3_jrA5ZD9uZvC4FZaGVoCOewvatEJx35nUKE6PqkCa50tANLh45X38EmTI3vkiiG5A2FJYGPz_ohSE1C7W1ZAVmpk1NAwY6rypLYYfQ9HkJWZZ5_TAI_vSsT0U3gzPgFTJJgSxpgVD5gkaBUTObERdYhcYNhav8jRsB15FesFgcZONy2V7MWLSJxxt6BV7b9ojMYrE5SMvlKuZ3An4noCfgJDx1JJ9fyxvKyqFNTt7104Qqp9ax6opaRKpB1m-Jc4-EpXBzYk2NhWjqFaPOmcOpMt7wYYtGZK6FMzhEXkrhHw_JySgZDn5592vW7x-TeTjoHw-SMQ1G9KgR8FjEeU-uyRnsHgvPBIw0JJApSwLpG56nGU3lJ4Gzt684zz5P1fUpC-G0fzX5pnlT4d9eMu7tlKbItKYNnpKV4Kv9VnSnk3vcLuxS0gvMAjdYUOqCVdYvpAdrtcrU9zuS46FS_PGraGICjWQNvWaM-IJFBuclkhsyQ4-ina165DGlF5wtsaqAEaZP1Dno_BUO2qAbmbrOJDCKiDKhV4j0h7Z1PO56pngfN7_AifDIheaMFq3WX8zUqxvGS6p57XxdXAqkapOTRXJFfbuNfxabeZQsiWn2zFqkfwVnGlyOl_8D7WKv9oEMAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit is a Linux process uploading a file to a public webhook service; the command line shows the file and topic.

---

## Query 9: Published indicator sweep — CyberStrikeAI infrastructure and web-shell hash

**Purpose:** Retrospective sweep for the published indicators: C2 domain `internet-money[.]xyz`, console IP `2[.]26[.]80[.]51`, relay/download IP `78[.]47[.]123[.]137`, and the PHP web-shell SHA-256, across network, file, process (including parent-process hash) and general device events. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1090.001, T1105, T1505.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "CyberStrikeAI-linked indicator {{Indicator}} observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device contacted published CyberStrikeAI-linked infrastructure or held the published PHP web-shell hash. Identify the process and user, isolate the device, retrieve the web-shell file, and review Queries 1 to 4 and 6 for the same host. Rotate application and database credentials."
adaptation_notes: "Union across four Device tables; scheduled (1H). Indicators were transcribed from the Perception Threat Intelligence report and rotate; refresh periodically. Each branch was validated with a synthetic positive/negative datatable. Extend the sweep to >30d in the Sentinel Data Lake for retrospective coverage."
-->

```kql
let IocIPs = dynamic(["2.26.80.51", "78.47.123.137"]);
let IocDomains = dynamic(["internet-money.xyz"]);
let IocHashes = dynamic(["9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1"]);
union
(DeviceNetworkEvents
 | where Timestamp > ago(30d)
 | where RemoteIP in (IocIPs) or RemoteUrl has_any (IocDomains)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceNetworkEvents", Indicator=iff(RemoteIP in (IocIPs), RemoteIP, RemoteUrl), ProcessName=InitiatingProcessFileName, ProcessCommandLine=InitiatingProcessCommandLine),
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocHashes)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceFileEvents", Indicator=SHA256, ProcessName=FileName, ProcessCommandLine=InitiatingProcessCommandLine),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocHashes) or InitiatingProcessSHA256 in~ (IocHashes)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceProcessEvents", Indicator=iff(SHA256 in~ (IocHashes), SHA256, InitiatingProcessSHA256), ProcessName=FileName, ProcessCommandLine),
(DeviceEvents
 | where Timestamp > ago(30d)
 | where RemoteIP in (IocIPs) or RemoteUrl has_any (IocDomains) or SHA256 in~ (IocHashes)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceEvents", Indicator=coalesce(iff(RemoteIP in (IocIPs), RemoteIP, ""), iff(RemoteUrl has_any (IocDomains), RemoteUrl, ""), SHA256), ProcessName=InitiatingProcessFileName, ProcessCommandLine=InitiatingProcessCommandLine)
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227jNhD9lYGebEBRJd-dIgWMpIsY6AbexH2KgwVNjmI2MumSlL3a1P32DmX5ljjAokj61BfZGA5nhucccuY5UGyOwXkwyqeZtDMUIJWQnDltwK4QFzDJG3HSgstiiubOGfmEgyE5pYZZZ3LucoPAlIAVTs8oQJbBjNlZEAZ_5miKMX5zFD5DB0PNhyMLFyAKSip57X4SNKJGJ-rFUTuZBCFMgm4vanWjpNGMkmZ3EjzUf56oau-VnjOpXuyXyqFR6M7mWmERfSu-H2-6plLwxZ4-78bTTsJaPBasIURH9Hi_32PtBu9OOzHvi1Yct7GBzQ522j3st1jaT5NeOm2lSTNNqgy5klpNVO0Kl5LjDbqVNk-_LlE5O1HwF6xmSMhI9YjWkedXJ-dYq8MvwB51LZnVD5xuca4dDkfkDbUNTHUgAjb2300J6VeminK1AmITYGH0H8gdjCm6dWy-CGnXQhs3FCFsStv_uyGuQ7jTueE4ZtMMLybBqfKJiuFWBRcyTWunCgx3ZYf7Qsk6MpqjtT7XxVBJJ5kjECrrJ5lVVVSGSz2fk3p-k-qE98FiPdxB7WP8O5zvrgeNdod8_y5PsRHHu-J4UNsRiJvMx-C8BxbV4nvC4YX3KvvHI3d8klcKPF1ACFtg36i4_uOQH6D6X95i7_Hx6J6ClWuWoeVY-5EbPgkmARn2rm-d5-Ax2O06ycU7vg3UbEye4RWdxsiF54lazi06o-2CwJNLrHpZSmC7GcLidbez53DZAFGeAo7byn30QI0lBK6V1RkCodQgW6NDn15Mn3YSgsGMFT8JvVKZZsL7dHu01OrSh_qZ_za7YdkpfQWj69FBxySAzkoZM041W1Cb5ziElDAJvQj8kaEmFc9yQSDAghli9Gy74ltuvQz-iAoNy0CUvAOWxEcwAJ4hU1SmzTMH0sJ3NBqMXtlth_dlCbTSECw6d1zPMSJkSSTGjaXL_JhwNAWcZVI9HU0Mz887ea3XoKcWzdJHU7Syl-h6vQ37P2MfwVhqkGYvxYuh-ixV7tAG55043AxLS5Zd0wNBpiSKKxruKKeRriAOZvJxtmXnkjl81Mabq9s2UOJSK2IpI5-5dAbHyGdKUjoKeB-Mk7gfR3Gc0PI4SeJ2-duO22RrBg90TZGKnKMSKAbc007bgsH26ESXY9zRafZ0v6G4o_GTNEKkiBdCOSbM4x3BUBC4Mi02rhUVnoScpErPG6mFDl0B62vyMqHkBFBp3Mfb8Oy3GnLEFXyhcVfSrJmA09AqVzo7-VqSPcy0dRHcaudTsMUi8zomDEpfwRybMksgEJu-SJZZT6b_64orTKV_AUvA7p8r67hY-Ev5mfEZPYM756H4JAkO8nwOrinnzWbE31_AYE1isANrkWZzQhHXD-t_AAuasa4KDAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows. Any hit is high-confidence contact with, or possession of, published CyberStrikeAI-linked indicators.

---

## General Tuning Notes

1. **IOC refresh.** The domain, two IP addresses and one hash are mutable and were published for one case; Query 9 is retrospective only. Refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to Sentinel Data Lake for >30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and the required columns for each `cd_ready` query. Review entities and alert text before saving; nothing is deployed until you do.
3. **Telemetry gaps (Linux).** Linux sensors may emit no `FileModified`, no `ListeningConnectionCreated`, and no file events for some writers. Queries 2, 3 and 5 under-report on the file side; Query 6 was rewritten from a listener join to process creation. Confirm which events your Linux devices emit before relying on a zero.
4. **Field-shape assumptions.** The detections assume `InitiatingProcessFileName` and `InitiatingProcessParentFileName` identify the application runtime and that `ProcessCommandLine` carries full arguments. Wrapper or container runtimes (for example `docker-init`, `busybox`) may hide the real parent; extend the runtime lists to your estate.
5. **Thresholds changed versus Perception.** Query 1 drops `perl` and the in-command-line runtime match and excludes monitoring-agent accounts (package-manager and agent noise); Query 2 narrows the execution side to web-runtime children and removes `/tmp/` as a web path; Query 4 names specific credential files instead of generic words; Query 7 drops generic AD CS terms; Query 8 names specific services and restricts to Linux; Query 6 uses process creation instead of the listener join.
6. **Companion coverage.** For the AI-agent offensive-framework behavior shared with this operation (web-server shell bursts, secret-file reads, SSH-session credential reads) see the companion ARTEX file below.
7. **CD-readiness summary.** Eight of nine queries are `cd_ready: true` (Queries 1–4 and 6–9; Query 7 is NRT, the others are scheduled at 1H). Query 5 is `cd_ready: false` because its write side could not be proven against live telemetry. Predicate logic for every query was validated with a synthetic datatable positive/negative; the false-positive rate against real activity was not measured.
8. **Deferred behaviors (candidates for a later extension).** Application-origin discovery bursts (`uname`, `id`, `find`, `ls` families; high-volume, needs per-estate tuning), `sudo -n -l` / `pkexec` / SUID probing from application accounts, selective artifact and web-shell deletion (T1070.004), SSH lateral movement correlated with new `authorized_keys` entries, Oracle listener (TNS) probing and rapid internal connection fan-out from application servers (T1046), subscriber-database queries from application hosts (T1213.006; needs database audit logs), and web-access-log correlation for the upload-handler abuse and large sensitive HTTP responses (needs web-server or proxy logs).

---

## References

- Microsoft Threat Intelligence — *Tool Profile: Inside CyberStrikeAI-Linked Operation against Linux servers* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/), [T1098.004 SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/), [T1090.001 Internal Proxy](https://attack.mitre.org/techniques/T1090/001/), [T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/), [T1567.004 Exfiltration Over Webhook](https://attack.mitre.org/techniques/T1567/004/)
- Companion files: [`queries/threat-intelligence/2026-12/artex_ai_agent_pentest_framework.md`](artex_ai_agent_pentest_framework.md), [`queries/threat-intelligence/2026-12/persistence_by_design_teams_autohotkey_edge_native_messaging.md`](persistence_by_design_teams_autohotkey_edge_native_messaging.md)
