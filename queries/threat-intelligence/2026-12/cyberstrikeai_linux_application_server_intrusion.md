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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-Kzf1w2xM8ew0KdYM7ua8eMvQbl3joR_iIKCls8VEIjWSiu2k3m_fHSXb8kuKbl83IIFokff23MO701OgRIbBSdDL81RGwkmtwBTKyQzB5mKqLAgYFcY60GOwCaYpRDrLhIptEAZ_FmjmA5w5UpGig484Ik0fSgUWuhDPyYCMGtfD4E48iGEQDgOlY_SLfO4SrWrLl-U6yf3TFKO5X8TaKXSl7ESqmV-JXEQJHvp14lwe-5XTGUXhl3cjba1fTWUaj9NS1xRHqZ7IqDyCzpWvJ4WSkTalM8XUTuQwuGl-P1Qc1RWHfZaQFoNqMyibeImRqBbxcvFYPe_5udJ0ikpO1KWSThLWavLe6AitHaDJttCaCjFBVUbyVqpi9l64KLmYOVRWVqD1HguDvYJi9onz737LbI8F-9p4sR3jfrcXRZqStGVTZ3ZtVM3EpmadLTE5xwcZYeX7xQNJ2KH6BNMEDQJFhZaFbpkDjSa8ATHRjU7SXJ_pRXxgMM8Rul0YBpWqM4PCISUSiF7Q12mMhsJOwDphnJ1KWg6Db4fBWlNfpvgrUZjM_gWNjUTV7O0Avim2ydomaPMZiQ1fPFX3nn8vDGfhH9vZktu1VkfRJ9Gf-8ob2JPhGgpKO2jsGDwrbzORBSER9lao-VLRfp4-g886W1-mxTuGzOcY3ooRJQ7jU-Y4cXKPaxlvUUkxOMEZ_DgMMEr0cGi_uf6aMAlufmh0u91PL168-HRwcNAsYbIFyRv5iOBJesaAdD0sjWYI55JoqiJXWbHduNzaNU6HNzxEW2qR48bGezrXl1QqrxBVN5OqMeA8O5HlXsNyQ8w2Nq7okeLKi0zc461F17DFyDpDsO3xKIR2CIftNokf078wk9sNtSF8wFwbdxlTnP62MkvC1XUJa7crhH36K_6cUwWQavXzj5zWz96NPVt1FGE0r5xht2rsDYEdPy2ie3TdUR23EDrHWY3C6zzCmy4cMxO308gbR7yxlTJ-_5I15UbfYeTgM2Btw7bh62eQ-XJ4_yWGYQ2BXQbv0LTGxzUBtxlXR59auilSPEcbGZlzkabGfo6O8KJBYD0jHGgjqRMvRwG6xxgVfnigP993YFgctjtHVMnrcqvZgvJDnRgsmgc00KDKFgIPCCHwdBBCOQ-EwDNACOUAQHvc_YnuZesPwff9EMqmH_L08ZZ7O62oBfRTkvzllIYAenCjD2HZ5UMoPl79dNkEYcElXJ2XkDM7GHN2UFLMuS_Hu7NPC_qpmPBw1Dk-oKteOISpVLGegi_WY_ngg8w0sbYURd8oQxjrwqy24iqFKyRTyjIdon2XGFzrSKvMwqiic4MLIDUFKnutVos6NFDxC4GrH4yNzigTCKIkJ_jEkDXP6Rb0IEqRMmPQFqkDaeERjQajp7ZFFBApGjeQLn1uMnx6epa_i0U5N5KnYhOz5RipSHx9uRaLpcH_SfefJt3YIH1NqGh-qd750Gxw8qodBlI5ypdIf6YI6FWn1a74ckWxGenmRJYMY1lkSyKd0RA50YY3LpYUob1MOoMDCkBJMkSqroNBp_O6TVuDTvv4davdPgpuqAAiw0JjCcblnGr5FmwyqmTSQcWkZfr8sEZoGcz9IMvHVhBup_IDwYLTrVrsB99nyFFPVki_1FiajPsinTdeKNF0v4jszJAUJ6SBpiZOQJ7qeeYpRYkVjKgSKkK406OQJelOJRjdE0uquPxFhCnBy0n_nb_y4JAGjchgTHqkSA_GdOEp0jG1ZVK1OnXU9DHowo2IBIxFKuZstyAnBBUFgvSBslaelyT4ygt812S-cBSW59klaS7HUCic5Sl5jXTrpNUpx7QKl2WNdvyunqC1o55cvHTzcxx7XH1Kr5-qt_wZQhl-R9ebbKwOX8Z9iSl95Z48BcupwNelarkgatqepUktOHGmwMXN4m-VuqqXTg8AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XUU8cNxD-K6N9OtTLAaHpA9FVQpAoRE11Aao8hCjyeYezYdfe2t7bOyj97Z2xd_f2CJBIfelDeeDG4_F4PN83Y-9dZkSJ2WH2CecvvHS6CtA4HRCubFHYBnOYr6GhSVeboEsEr7AoAFco66CtycbZnzW69QWuArkpMMCbbu6TNrltYAov1etLw1O0y0wEdYGu9KTP17S7lqPPl9nuUrjdpml2L7MxjTaSCrmVvh-URWeBc1FVfjNy1oZ2VFeFFbnfGqXBJf1pg6Gq5yz2OtqP1yfdl51NuGfp2A-iDbaUIsTV1xjCOklz632UGl3kV0XSUmSFXWgZByqEKo-SqIRU-DLKZqHNKkqVqpIrsRRpyuYYhUVttLTOxEHd-IVO3g-aahDwOYNzrGh7h2Y7ZK_igrlohbwTbtvfm_a3WgdlzUA8SDK6YitGV8_TCY1sf9qMyLq1bBbYasp8QoxJy4lULpJoo2q8SoNh5s8TG6dwgkst8a0u8M0STfCX5i9oFDoEbRbomWlfGaPRDvwKYmFH-2pnY3Mk2eBiXbE5jC4zdnTsUARkJCApPthcX-mh5gy5Mkgx8MX630kLaHLf6KDIdhLzAdY9PnvtvzO7emZaPLtYfG-xem66EY6ovzmaLXJ0XJyghP8qzBpGw2qNWaicvUZJNIvQXFDOp_zPB1FW41Z7hpV14TSfdsK4BXAjcSydeRfbtBP6iT6g6UbsJj9xi3LTU6ODFoFoMHNWovedk5ZF3Il6ArUm_5JD0yklr3XVs-gRhmjzN4y2ynHg78m4t3LftZ4dxvCbJTNBPsPzC4eYcS4eIsa6Z_HagDLEoDu-LUth8t-on44pRdLStsm4HZzYUmjTD_-oSH4Osr7oOe5rS-V6QzfIVBuDLmFpTR_cJpvdyWCOoUHqe6MNP2EyGbAVfnp4OW2lqM_MtHM5hj49w1w9RekfTcKPp_XJdI0Hx3pYeg9r69uS2q4jusNdXeAJpgcA3-qH2QkGyomPd3-686tCSCyJdEDhQe0RRkEhDaQigkpBinTV0qNh9m6WXgoegoWgHCJUSDB6dEvq_8BtiADeP4BSmzqgfw3SlpVw2hPI7MzzFjm8P59x36qIDhQN73x7-6JyeKVX7T66pMhocmcC78mKjICbMuwC99f2Z8W_Ig1FP1Txl1ohXFGu4ssnEIFoK0te6OhceulQUHFvjPqUDpohO3QUS-CDBeFCei6lld2DiY7DafJcpXkkS3f40FhQtnZ-AkcgCxQGHPq6CKA93KKz4GzjJwSPKNAR1KFon2oweKpxwLSBad9kT4Rwd7ch6v195_J_yP-zkF85pIe1ketT8yGlKzv8ZW-cxQCWonjHXrLD_clei-U5UpZ1WBOQSi9UB_ExXVEL61g9IxS0p9NKpNlSB4cXKJXRtBG5-pxd7L_aezXZ2zvIvlBLQEKHsCds0_1HJtnRYxkiS9RLSoQAg03HTcZtOy2RpV3SnsjpMHXK-jChDrzU5PXbFsZ28VvFcQfn5hj3ZHVfCjI1UyhiN40p9SGtZJJHZoKQcTE90-mrx6X90xmqbiPip0J5Ax_pW0cTT_fHcBB3-_kRsCfUyjH6Hvpia2cDwQH04VJoei5TUqM6F0HMuZikw5yqTYsicoDFsD4h4vM1EBH4fNdq-TVCgHygzwg6W298mr_VWORkeZd1l1Qs7Va8Jwb5I--RvtaCq_H-y_0_mxjo6AQOAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_jNgz-K4Q_JUCapO1t2DpkQNfucAXWobhmn5qiUGTGVitLniTH9WXpbx8lO4nzdsDdsGEY9skURZEU-TySvIgUyzC6iC7zXArOnNDqRBuRCAX39x-AFS6l4SeMn16wsqANcKOVY1PgKVMJRr3o9wJNNcZXR24kOiBXV2RCCgsjiCuKIHjnYRI9szmbRL1JpHSMQcgrcq9a4nktp3n4mmJaBSHWTqGr11Jqr0FiOeMpngU5dS6Pg-R0RtsI4vNUWxukUsh4JmtfJU6lTgSvTdC5Wp0USnBt6mSK0iZiEj12f5gov6V7NHPB8ZJzXajdbZVleRIzx1pJ7WT6VTmtg19Rwe-YS8dosp3QA3R84BsSFg7mzAxsrrXc0W1GTfPCwMv9uCUy0aQThqkuTHtcIr60xxl5SmU70fdC4k-GKZ5SltfoK-ZVP8-RajZRf0CZokEQBBvrgfbkRIadLvwILNGd07S7sbnk3mBc5d4cOpPIO7oyyBz6jKFW3OpYzERb8xE9nknR8uX1v5IWRm9ktYPoSeQx_V7LGI0vMqTMktWgb206ODT5xFQFna2etGLdKOEEsUgld0ZztHYdXKg36LSo0fWuj5tbx4yzpaCgDR8O2jeI3ETYQWpILTf6GbmDMZWb_GZ5Dz5iro27iXtNnzaSd9Vr1d_L6xijzyWwtrzWGRPqqG09vbb-LT9uSnM9uENjhXWoOI6ZSdCNNh3Zmr3SWcZUvO-tmfhFKEryaM0PTG0tvCdC-BSmEkeTaA_fUcOCZukOERrtX-TCaERoWOW2YgNQhm2QbkGHMHyMCeuzwCNrf8MNEw7y5bD1v4sad8xQrb8wyM6iw6H-YdLt8KpNnK8gx99OiW2ke1bQzapV63bobXOEnhCmkHiNlhuR-xLQQ-IaHVXPAsUpXiHf7AMscazIYWZ0BmzzagFeNxYmxdnw9B24FMF7p355fnCd5cwIS4ZCOVNYWmIhay6QvXdOWNI8dOolmJg6jp9qx7XUfEqvD7fM0dVvocO6u_568FbfKKsH1EnumTqjkkBphKNV04o8bzk21GMCj19C74MTW4MMWN39XkikM-2u8xy0PA_2dsTrvoGkxtka2LTvo1F7IKj6PKVHCtgUpfRpsEOJ9OESuERyY9AW0oGw8AmNBqNL26fmMonGjYWTn3lnUoqr0jQPS1_2xWJDj-XSJ7tYtIixXK68_4-d_yh2Zgbp90Lx6kbdUjdps9HFt8Ne5Itq5kx-oAOIVKf9YYOEe6SCClcRDFKRpCuAXNFVmWjj1a0zkWYz4QyOkadKUCBy9RCNT4fff9cfDt_RNMnfnJN8Xstnp0H_SCcW-qKgijGuj23rwf0lTQCnC-p5fOwfy4NyJpKihk6fbo-5wHL_wA-93D_oew1sMaC5zS86l00F4VJrqOY3Y2Jbw4Jy4i8wI2tJRTOBnvRz4iEfeFOowhZMQqqtsz6tTM-RtJttwBYNQjyB5J0SoaJoR25pBmOaEExaKGyNpkC7Tf18_72Jq65xJvw9FKr8sGi0_qKkot_SDxfhcm18E78XKGOyXESrezYcCo24JPTYS0tHQXRBZMbl4_JPfPMtyAYPAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-Kwd9SgDVtdOm2Dp0QNYsaIB1zRoP-1AXAS2eLaYSqZKUHcXzfvsekpZfsmTDPm9AYp2o4x3vuefuuMq0qDl7nZ01TaUK4ZXRz4xVc6XJ8owt64IdeUOFZcnaK1GR0JK-cEczVbHL8uxry7Yb852HnYo9wdZboz0WHL0h2cGFKo4-TbJbsRCTLJ9k2kiOQtP50ug98UWSyyY-bTvtoiCN1-zTXpztLkqiEUXJJ1EuvW9klLypEUcUb6fGuSgtVSVnVbK15Gll5qpIKux9Wp63WhXGpsO0SzdXk-zz8XcTHUJ6u43-IgR9GNaA9SKdcjpQOtndweUGfTTL5llh9EzNtyvXbKGh7lled85zfanVQG4OL1rgYcO3G4CdwlDyxjrRi1zIvRd5cno6-ja-DoCVTec4_-Hm6uz6-rcPH8_je925r9UA_8-C_cGt69G3ZgYEG-HcMuH4nH3x3JVCmuXufe_7YCpceVMq543t9qD6yEKOjakegNTnZG45xT5TOhkqsSFlTqhqI9j4dN4qPU-hwxu_epmwTQbuVXre3aXtruwVkyCjEM91zgtV8JU1ILP7cYHEuIn-nZYlCE5wwS4Q_8armo-O6XsSc3M0Ko93OmdFUBh3DdObNzTJNqZAC-EZ7mNNXJhKsr0SviSHELxbKohAbpLtLAX-_Iyag9s_6GgL1p4vkAC88TjWxsvhlr3qOiZj_0b94BCRco_qXwlUuf-XTh5s-qurXTw9VqaugdJPSjOVwt0I3dHRg7qKKICKt1x4GiMbsFs3OTjVGOsvZU4pkzspeM-RnsK02h-8nJtaKL19_bWB3J8338tV_sgB86dRzf8Ji0cU9iyjXdq24nN2hVVNIBWa5jl7BOz2e2xhqooj6WhmTU1i15_xLWaGJu3JcPSSfMlkGrYChejQtYU80HZctFb5jlLvaW1czgl9RoSiCut648qhG4aKy-mgV-UUWhy2xP6W04PmltMTfSwnV3JVUWoSimG3sWqBkgnzw8Wi2WszA7qoxBwwhJ2hT-QUmkROoUPkFNpD-LUwmxpDTqkr4ETQRT_ICc0g8FVsPEdesqRpB2cHsFhwAgSjI-FA-Zgw7MNfE7N5DPKaCE5MHVWBtmFWOjKQzCzAju9xBg7ojIqKRZiZrq08KUf3bA1Zs3QDpFxUbP1Y-eqJUbuXeJygn627CQyftFrtGL9eh4hWqz3er9e9n_-59Z_i1swyLmC66C71e6VbjyvZ61fDPFNIpF2I6p1pLZZGg-GGH9e84JA0kKNmqdq6J85bgDfHMMeHXV8GxdDBoFIrb3nMRakV_MHip2w8Oj09GQyHI3zu5ZdRHg5fQP4m-4x2xyFO1pJlmqIu1MATgAEjFcha4r6WYD4mG9DdghUuFHoeFrZHzGPFRHhxOzFWRuQGmBoLxcvH5k8wFKittp06TJ2glScq2zoML6iEdEtuKtMhBB-cTEXxpW3o1kyJ75oKMwZJBqmizXAfiJa3pStDkVhGUCADNiDxktSMtPE4ofGBsH25gOzX78LPh2jNqbkOR6uhY_uLN268xRf6BVducJ5Gce0k9Ifg1YVZLGObCNQI8PjunGcxzoj8p9VmNdxlkIj3uEKnsZSWL-WF4kpCc5X1szZ2kY24BrHcmUMxZ6-9bXn9ef0nXsJSl0QMAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_bRhD9KwOepJay5TQo0BQuKkQxasBJU1u91DSCNTkSNyZ32d2lZMZRfnvf7lIfduRDeitQH6zhcjgfb97M7EOiRM3Jq-SSK9GlVEnrWLEhoQpqtHGjuTYrYQpyWldSLUgrupCqvU_S5O-WTTfje4fvK3Y0aZrXWjkcWDqlooNpmQ-us-SjWIosSbNE6YKD0HSu1GpP_CHKZRN-TXvbBaHQTrGL3y6kug-SaERe8osgl841RZCcrnMRVT_eamuDtJJVMa-irRXfVnoh86jCzsXjRatkrk0Mpl3ZhcySm-HPmfIpXbFZypwnea5b9TSt1Wo1KoQTe0E9ifRfxbR1_t7o-24G3J_4tXpjNC-l5SqIc9PkGyH6WWi7Qc7ouyBZ1yrVf2C4gKG7qNt4V3kppPrq-WUf0ZQ9EogpZ2vfLBlwZOozrUo2TGAGWye1-uBkzYMh_UJioQcn5XCnM8m9wqxrmE5PKUt6U68NC8eoYeDcma4KNu-FK8k6YZxdSYhZcpwlO0uDM1nxOxAXfr_QYIfTMNjYGNZ1jUewlakU9oNQHQ2y5OL8avbmHbKE1Uj3KFuUmk2U80oiv_68B4k8ZNCwHB_QGHdRunyVJUMkSvjT5ml0wD-PeiqWzUvsgvxsvLVwYJMlwwu-p1-RfGZH12L0aTL66-Y7FPCQu9MvPlxb9lB-s9nry4vpDU6-z7Kr4OEzoZcZptDZvxsJWoOI50o6KRwq3jt4nO7eEBj68J5Xf1Tf0PkH9d8Lg1p8o5MnHx121Xf1zuyTbg8IoBM-cu5oBl7DTN2kdMl-Mp4XKcWe2EneVLpvd_sw1TWaafv4ZwN5E166x_r0QNnS50E88OrRh9vCYVybtuIp29zIxjcihvaUHVKzSN6xUaICL7AFKNfKOtOGdqWsfTE-eUliDhUqpPFY6NbdIovCayoOepbmAjEBCVcy6YaNcNpYrzGXixbDJnDSAUOIwY_tl4z3XpBCDkumRnSVFgXeOaow56rtSrKwjMN-H-ELZ8R8LnNsJH9wRGeVWNi4nHzVPBaU--Hi09BzCjPtOE7AsM4sBUZsdx4o0Vv3i06YRVv7KUeDMHBTitM2JT9qw3-bkh-yKYUJm1I_XlPazNaU9gbpEHo5HZMfA_4nzABg3wdANZZjGjBBD8fQRpcpjS58YKPpEUooKjZuJl21Xdn-3cE9HSgPlJD7w8OOnes13XY42ePoer2x_D87_tPsmBvGlUzl3bl6izyBZvLqx3GahAIuRfWbbg2OTo7Gfb2v_D6TrkOxay5kW2-I8BobeaGNf9GPk4kq_MQ1uoJOLZ3hGeelknAIk9fJ7GT80_hoPD5JbjBpOMdXWBxcxKUPlWQS65o-QvQr6tJK2H3uir5kJZA8wuRdSl4d2mxif0ulJAvURs67wLfo0FfNu4tMw_GOK4W_u6hAhQgxlmR-5y8b0DNB2fsn6UlJomkqmUfixEvDEc3Y1N4CU6tEiwutkZ9geMvOlHDPg0lvas9bcFZpfeeDIRYG9w6z72Ck49q1JVcVCYC5RL1o8Ie_etPJ0JfdZ-q6Kc-lXwUB7OuH_tTftoD9W9xNgdJW-bw4k1wV0HxINjssdHwvrkEaO7GWcbVHr_P6Zv0P77jnpyoMAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W0W7bNhT9lQs9JQBtJMC6bgX6YMQNZiApgtVDH-pioKkriatEaiRlR3P97zukJDvJir5v2BvJy8t7eM6hrg6ZkQ1nb7L367t7clzLnqTJSXahYhO0kkFbM1OWncKAgrW1NmUmsj87dv2aHwOSl7zTih-cVez9ux0S_cZ8pX3Fjmmh4hHrvmV6-5Y22bjtxrEMnG-y885bXfN7wKFK-t-l6elik5lQNwnW4yYTyFbsgm77YdJy0KG1QTZjMMJkNwadNoHdtiuHeV74IT5MfSVzu1cuQojzL277sk5hfLXJLsk6mkDbpgE9d9r8e0Bi32wmc-UHqltn_2AVaK0b9gDVCvqVW-vCKhc0CHkeRTUEFFS2M-HZZGkbqc1p-luL8aQfRrbO2T3IUIlvoBK0MjpoWMuUY_Sc-o_Qk0TYznU1L9krp9toq2S-gPt4gmFHA7eoS57ZkIZj95ZKu2NnGvgSK8F1HplejK77yNs7W2o1s06XSFBDPeJHVl2sESkrHZBwDv_TWWySJTjwgRZLuvlAFxHBwMuNRRlb1-wocNPWcLqgSa259O0lyQK601l_mt7YnG5rWXqK3moHCoDUeqYCJFF8r1HsCWYdZY6L_gmyoRgsKOhsP0Gj9cSTsoJOlhN0tpugk9VSsRG6iJPO88D2YCsqABcBQx-1QbqPe6BW9zinBamapYEuvqtBvqe_2Fly2DWHmBIEhbUO9YsvULre8y_OKAckwNrhcLbn8Tgd9L8t_iO2KByjuxjVr8w9EgL77M2VyBK2nax_sZ0bVpLsHxgq6tBD80qX1eSGG5BbWheX0Wry2Mxkja8VeMOWRgfHa1aV0SiF0z5l6-vrn14jtL5-9er1_OrqOo1__OHn7DM-OxyJZZNzPvQzpGSLkxCRaDRNQ89N_L0uOqdVAlX0iTSw51LnbaWLhhxPFjEYidpp3lOeXIRzTjaKGUnTIhbhWaxoIxtUW5ilAIhGqgpmmMnhS02G4X33JW7ANdIJL905m9z59GxKqng8qcLZJoH2qVlbH3AZb1NCXI4r6dwR9vAOgLrQZecSF3SRay-3MG5iDAt73hKbWD8-SIFxCr97WFxGT0SqQr_kQsf-kPj_dBhX478F5LgfLnravMpvNdc5dh6yqbGdflYwPMJSfoH3i18YvH4-fj7-DaX0-90PCQAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X32_bNhD-Vw56mY3Jir1lHZChW4KkQQMsRda42INlFAx1trhIJEdScVzb-9t3JOVfqR2g73073R15d999PFKLRLIak7PkWlQIja4UK8ApYKCbh0pwmOFDqdQjKANSOTERnDmhJFg0T4Jjkib_NmjmQ3x2tEuFDv6OK-6jg4W3UMwpiOCdUZ5IN5lntsyTNE_arTMrHAaF_7KZrRh_zLiqg64QlitT-O8TpsVJu8juGpnWh-2kyBxWODWszpSZBqUWGguDpJHogsYg1WDdg5C7eeXJuPtbLn1J753Tl5VA6V6UwxtTxTXTdi89d6WSO-LPUcbWUZc6xmwe5kGQqsA21BV6xD6gmynz-O7Jh8vlEmYlGgQhp5QjQf_ZiRo7Xfgd2FR1BmV363MjhRPUHzm9M4qwt9eqKtDcMVeCdcw4OxMk5slJnmxXXXC_7XCufRDo5MmlkhKD8mNEhhKFXfV9w_3uUR3A2ZhupNUkYRGN97Y6aHs1aaLiB2IlZfMfdHaw73oWHnffq3Ddh29Z4luzzesj1srhJ1NByexnJufQeUHtw_lcqrpmsvhTSDy-8pXyd9fXzPGSzpDBKT7DeZ50er2COdYjrjIzX_Z68cj2JlQRfU2UqZeti2GzVlz2imXvetkbdkdv89yOfxz9QIUm4z_Oj-BzsIQ8qZvKCU2Ixd7upbJW7eTTdlkb9Q91HYZEW8K71ilBq5VxN0UKkfJbyXcl3WFk-nVyF5yrRrroecx6pWom5HH7J33IuOZF-iok6ZYaa_Hmbi3dUWEp0CKnuKpoPJqmwiu03Ajti6IheYWO8LCAz4SSM3GeqgnwGAJU43TjwIseRguuNKqZli9Hsnc4NJMt5M1P_cEprUO4FdwoqyYOrGoMp35S9VQWhLENlZ-VQLQBqqx5Bj_QQCsbXNroCvzUHmVjW0I4KnuNh_MMhqWw8ITG-iy48hK0kz6Fez_Pqb9xVoesh-1M3pSCstBK0BFPYfdWCM578zqFiVF1SJNcaegGF4-crz-CTJkbXyTRDUgbCkuDnx_0wpCahdpasgIz06amAQOdF5WlsEdo-ryGLMu8fhgEf3o2p6KbwQXwCpmkQJa0QKh8QaPAqJnNiAusQuOGwlX-xo2A60gvWCyOsnG1ai9mLNrE4w29Bq9te0RmsdgepNVqHfM7Ab8T0BNwEp46ks9v5C1l5dAmZ2_6aUKVU-tY9Z5aRKpB1m-Jc4-EpXBzYk2NhWjqNaMumcOpMt7wbodGZK6FMzhEXkrhHw_J2SgZDn5582vW75-SeTjonw6SMQ1G9KgR8FjEeU-uyQXsHwvPBIw0JJApSwLpG56nGU3lJ4Gz1684zz5P1c0pC-G0fzX5pnlT4d9eMu7tlKbItKYNnpKV4Kv9VnSnk3vcLuxS0gvMAjdYUOqCVdYvpAdrtc7U9zuS46FS_PGraGICjWQNvWaM-IJFBpclkhsyQ4-iva165DGlF5wtsaqAEaZP1Dno_BUO2qAbmbrJJDCKiDKhV4j0h7Z1PO16pngfN7_CifDIheaMFq3WX8zUq1vGS6p543xTXAukapOzRbK-18O0acUV8cxeWIv0p-BMg6vx6n_Qm8fxfwwAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227jNhD9lYGebEBRJd-dIgWMpIsY6C68ifsUBQuaHMXsyqRLUvFqU_fbO5TlW-IAiyLpU19kYzicyzmHHD4Fii0wOA8mxSyXdo4CpBKSM6cN2BXiEtKiFScduCxnaG6dkV9xNCanzDDrTMFdYRCYErDC2RkFyHOYMzsPwuDPAk05xW-OwufoYKz5eGLhAkRJSSVv3KVBK2r1okEcdZM0CCEN-oOo04-SVjtK2v00uG_-nKp675VeMKme7ZfKoVHozhZaYRl9K78fb7qmUvDZniHvx7Newjo8FqwlRE8M-HA4YN0W7896MR-KThx3sYXtHva6Axx2WDbMkkE262RJO0vqDIWSWqWqcYWPkuMndCttvv76iMrZVMFfsJojISPVA1pHnl-cXGCjCb8Ae9CNZN48cLrBhXY4npA3NDYwNYEI2Nh_NxWkX5gqq9UaiE2ApdF_IHcwpejWscUypF1LbdxYhLApbf_vE3Edwq0uDMcpm-V4kQanyicqxlsVXMgsa5wqMNyVHe4LJevEaI7W-lwXYyWdZI5AqK0fZF5XURsu9WJB6vlNqhPeB4vNcAe1j_HvcL69HrW6PfL9u-piI443xfGgtiMQN5mPwXkLLOrFt4TDC-9F9vdH7riTFwo8XUAIW2Bfqbj545AfoPpfnmLv8f7onoKVa5aj5dj4kROeBmlAhr3ra_0cXAa7XSe5eMO7gYaNKXK8om6MXHqeaOTcoDPaLgk8-Yj1LMsIbDdHWL6cdvYcLlsgqi7geKzcRfc0WELgWlmdIxBKLbK1evQZxPTpJiEYzFn5k9ArlWsmvE9_QEudPn1onvlvux9Wk9JXMLmeHExMAuiskjHjVLMFtbmOQ8gIk9CLwLcMDal4XggCAZbMEKNn2xU_cptV8AdUaFgOouIdsCI-ghHwHJmiMm2RO5AWvqPRYPTKbie8L0uglYZg0YXjeoERIUsiMW4qXe6fCUevgLNcqq9HL4anp5281mvQM4vm0UdTtLKX6Hq9Dfs_Y-_BWGaQ3l6Kl2P1UarCoQ3Oe3G4eSw9svyaLggyJVFc03BLOY10JXEwlw_zLTuXzOGDNt5cn7aREpdaEUs5-SykMzhFPleS0lHAu2CaxMM4iuOElqdJEner327cJVs7uKdjilTkApVAMeKedtoWjLatE12OcUfd7Ol-RXFHz0_SCJEingnlmDCPdwRjQeDKrNy41lR4EgqSKl1vpBZqugbW1-RlQskJoMq4j7fh2W815Igr-EzPXUlvzQSchk610tvJ15LsYa6ti-BGO5-CLZe51zFhUPkK5tiMWQKB2PRFstx6Mv1fV15hJv0NWAF291Rbp-XSH8qPjM_pGtw5j8UHSXCQ51OwHRHktvu7JinYkbVIL3PCENf3638AkDZxmQgMAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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
