# Python Supply Chain Attack Hunting — LiteLLM / PyPI Compromise

**Created:** 2026-03-25  
**Platform:** Both  
**Tables:** DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, ASimDnsActivityLogs, DeviceEvents, DeviceRegistryEvents, CloudAppEvents, DeviceTvmSoftwareInventory  
**Keywords:** litellm, pypi, pip install, supply chain, credential stealer, python package, site-packages, .pth file, secret exfiltration, environment variable harvesting, cloud credential theft, models.litellm.cloud, checkmarx.zone, trivy, CI/CD compromise, sysmon.py, node-setup, kubernetes lateral movement, fork bomb, uvx, MCP server, transitive dependency, TeamPCP, aquasecurtiy.org, GitHub Actions tag poisoning, mutable tags, startup folder, msbuild masquerade, wav steganography  
**MITRE:** T1195.002, T1059.006, T1027, T1555, T1552.001, T1041, T1071.001, T1547.001, T1547.004, T1082, T1083, T1005, T1543.002, T1610, T1552.007, T1499.004, T1036.005  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)

---

## Overview

This hunting campaign targets TTPs from the **LiteLLM PyPI supply chain compromise** disclosed March 24, 2026:  
**[Security Update: Suspected Supply Chain Incident](https://docs.litellm.ai/blog/security-update-march-2026)**

LiteLLM was one of several downstream targets in a broader supply chain campaign attributed to threat actor **TeamPCP**. The campaign originated with the **Trivy compromise** (March 19, 2026), where attackers leveraged access from a prior, incompletely remediated incident to poison Trivy's binary releases, GitHub Actions (`trivy-action`, `setup-trivy`), and subsequently expanded to **Checkmarx KICS** and **LiteLLM**. All three campaigns share the same credential-stealing payload architecture (AES-256-CBC + RSA-4096 → `tpcp.tar.gz` exfil) and overlapping C2 infrastructure.

**Related intelligence:**
- **[Microsoft: Detecting, Investigating, and Defending Against the Trivy Supply Chain Compromise](https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/)** — Microsoft Defender coverage, Advanced Hunting queries, and mitigation guidance
- **[Aqua Security: Trivy Supply Chain Attack](https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/)** — Aqua's own post-mortem and remediation timeline

### Threat Summary

| Aspect | Detail |
|--------|--------|
| **Threat Actor** | **TeamPCP** — attributed by Microsoft Defender Security Research. Same actor behind Trivy (March 19) and Checkmarx KICS compromises |
| **Campaign Chain** | Trivy binary + GitHub Actions (March 19) → Checkmarx KICS → LiteLLM PyPI (March 24). Shared payload architecture and overlapping C2 infrastructure across all three |
| **Affected Packages** | `litellm==1.82.7`, `litellm==1.82.8` (removed from PyPI) |
| **Compromise Window** | March 24, 2026, 10:52–~12:00 UTC (v1.82.8 uploaded at 10:52, PyPI quarantined within ~46 minutes, 46,996 downloads) |
| **Downloads During Window** | 46,996 (32,464 for v1.82.8, 14,532 for v1.82.7) |
| **Dependent Packages** | 2,337 on PyPI — 88% had version specs allowing compromised versions |
| **Attack Vector** | Compromised maintainer PyPI account (via Checkmarx/Trivy CI/CD compromise chain). No GitHub tag for v1.82.7 or v1.82.8 — published directly to PyPI bypassing normal release process. Trivy was compromised via Git tag abuse: attackers force-pushed 76 of 77 tags in `trivy-action` and all 7 in `setup-trivy` to malicious commits, plus published infected binary v0.69.4 |
| **Patient Zero Infection Chain** | Cursor auto-update (10:59) → extension host restart → MCP server reconnection → `uvx futuresearch-mcp-legacy` → pulls `litellm==1.82.8` + 77 transitive deps (10:58) → `.pth` triggers on Python startup → fork bomb + credential theft |
| **Three-Stage Malware Architecture** | Stage 1: `litellm_init.pth` one-liner spawns child with base64 payload → Stage 2: RSA-4096 public key loader → Stage 3: `B64_SCRIPT` credential harvester → `run()` encrypts with AES+RSA and POSTs to C2 |
| **v1.82.8 Payload** | `litellm_init.pth` — .pth startup hook, runs on ANY Python interpreter start including `pip install` itself. Fork bomb bug: each `subprocess.Popen([sys.executable, ...])` child also triggers `.pth`, causing infinite recursion |
| **v1.82.7 Payload** | Injected in `proxy_server.py`, drops `p.py` — triggers only when `litellm.proxy` is imported (proxy servers, not SDK) |
| **C2 Domain (v1.82.8)** | `models.litellm[.]cloud` (NOT a legitimate BerriAI domain) |
| **C2 Domain (v1.82.7)** | `checkmarx[.]zone/raw` (typosquat of legitimate Checkmarx security vendor) |
| **Exfil Method** | AES-256-CBC encryption (random session key) + RSA-4096 public key wrapping → tar archive → POST to C2 |
| **Persistence (Linux)** | `~/.config/sysmon/sysmon.py` + `~/.config/systemd/user/sysmon.service` |
| **Persistence (Windows)** | `msbuild.exe` dropped in `%AppData%\Microsoft\Windows\Start Menu\Programs\Startup\` — masquerades as legitimate Microsoft Build Engine. Payload delivered via WAV steganography. See [startup_folder_persistence.md](startup_folder_persistence.md) for dedicated hunting queries |
| **K8s Lateral Movement** | Reads ALL cluster secrets, deploys privileged `alpine:latest` pods (`node-setup-*`) on every node in `kube-system` with host filesystem mount. **Note:** On macOS/non-pod hosts, K8s lateral movement likely fails — no service account token at `/var/run/secrets/`, and fork bomb may crash process before reaching K8s code path |
| **Credential Targets** | Env vars, SSH keys, AWS/GCP/Azure creds, K8s tokens/configs, DB passwords, git creds, Docker configs, npm/vault tokens, shell history, crypto wallets, SSL private keys, CI/CD files, IMDS metadata |
| **MCP Attack Surface** | Cursor/Claude Code MCP servers with unpinned litellm transitive deps pulled malicious version via `uvx` auto-download. **Re-infection risk:** Opening Cursor again re-triggers `uvx` which pulls from uv cache — must purge `~/.cache/uv` before restarting IDE |

### Patient-Zero Timeline (March 24, 2026 UTC)

Reconstructed from the [FutureSearch discovery transcript](https://futuresearch.ai/blog/litellm-attack-transcript/):

| Time (UTC) | Event |
|------------|-------|
| 10:52 | Poisoned `litellm==1.82.8` uploaded to PyPI — no corresponding GitHub tag (only v1.82.6 existed) |
| 10:58 | Cursor's `futuresearch-mcp-legacy` MCP server runs `uvx`, pulling litellm (14.9 MiB) + 77 transitive packages |
| 10:59 | Cursor auto-update triggers extension host restart → MCP servers reconnect → re-triggers package download |
| ~10:59–11:08 | `.pth` file executes on Python startup → fork bomb: 11,000+ Python processes spawn (each child triggers `.pth` again) |
| 11:07 | Malware attempts persistence: `~/.config/sysmon/sysmon.py` created (0 bytes — write interrupted) |
| 11:09 | Victim force-reboots — persistence only partially installed, malware partially neutralized |
| 11:13 | Investigation begins with Claude Code — initially diagnosed as runaway Claude Code loop |
| 11:40 | `litellm_init.pth` identified as malware (27 min after investigation start) |
| 11:58 | Confirmed still live on PyPI via isolated Docker container download |
| 12:02 | Disclosure blog post published |
| 12:10 | Victim opens Cursor again → malware re-triggers from uv cache (second infection) |

**Key forensic insight:** Claude Code initially misidentified the `exec(base64.b64decode(...))` pattern as normal tooling behavior — this is a legitimate pattern used by Python tools for shell escaping. It took deliberate human skepticism to push past the false-negative and discover the malware. AI-assisted security tooling should not dismiss base64-encoded Python execution without deeper inspection.

### MITRE ATT&CK Coverage

| Technique | ID | Relevance |
|-----------|----|-----------|
| Supply Chain Compromise: Compromise Software Supply Chain | T1195.002 | Malicious PyPI package upload |
| Command and Scripting Interpreter: Python | T1059.006 | Python payload execution via pip install |
| Obfuscated Files or Information | T1027 | Double base64-encoded payload, AES-256 + RSA-4096 encrypted exfil |
| Credentials from Password Stores | T1555 | Credential harvesting from config files |
| Unsecured Credentials: Credentials In Files | T1552.001 | SSH keys, cloud credential files, .env files, git creds, Docker configs |
| Unsecured Credentials: Container API | T1552.007 | K8s service account tokens, IMDS metadata endpoint queries |
| Exfiltration Over C2 Channel | T1041 | POST to models.litellm[.]cloud (v1.82.8) and checkmarx[.]zone (v1.82.7) |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTPS C2 communication |
| Boot or Logon Autostart Execution: .pth Startup | T1547.004 | `litellm_init.pth` runs Python code at interpreter startup |
| Create or Modify System Process: Systemd Service | T1543.002 | `~/.config/systemd/user/sysmon.service` persistence |
| Deploy Container | T1610 | Privileged `alpine:latest` pods (`node-setup-*`) on every K8s node |
| System Information Discovery | T1082 | Environment variable enumeration, hostname, whoami, uname |
| File and Directory Discovery | T1083 | Scanning for credential files (SSH, cloud configs, crypto wallets) |
| Data from Local System | T1005 | Collecting secrets from local filesystem |
| Boot or Logon Autostart Execution: Startup Folder | T1547.001 | `msbuild.exe` payload dropped in Windows Startup folder for login persistence. See [startup_folder_persistence.md](startup_folder_persistence.md) |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Payload named `msbuild.exe` to impersonate Microsoft Build Engine |
| Endpoint Denial of Service: Application or System Exploitation | T1499.004 | Fork bomb from .pth re-trigger bug (detection artifact) |

### IoCs

| Indicator | Type | Notes |
|-----------|------|-------|
| `models.litellm[.]cloud` | Domain | C2 exfiltration endpoint for v1.82.8 (NOT legitimate BerriAI) |
| `checkmarx[.]zone` | Domain | C2 exfiltration endpoint for v1.82.7 (typosquat of legitimate Checkmarx) |
| `litellm_init.pth` | Filename | Malicious .pth file in site-packages (v1.82.8), sha256=`ceNa7wMJnNHy1kRnNCcwJaFjWX3pORLfMh7xGL8TUjg` |
| `p.py` | Filename | Secondary script dropped by v1.82.7 payload |
| `~/.config/sysmon/sysmon.py` | File path | Persistent backdoor installed on compromised host |
| `~/.config/systemd/user/sysmon.service` | File path | Systemd persistence service for backdoor |
| `node-setup-*` | K8s pod name | Privileged pods deployed in `kube-system` for lateral movement |
| `litellm==1.82.7` | Package version | Compromised PyPI release (proxy_server.py payload) |
| `litellm==1.82.8` | Package version | Compromised PyPI release (.pth payload) |
| `tpcp.tar.gz` | Filename | Encrypted exfil archive created before POST to C2 |
| `scan.aquasecurtiy[.]org` | Domain | TeamPCP C2 for Trivy campaign (typosquat of "aquasecurity" — note deliberate misspelling) |
| `%AppData%\...\Startup\msbuild.exe` | File path | Masquerading payload in Windows Startup folder — NOT the legitimate MSBuild (`C:\Windows\Microsoft.NET\Framework\`) |
| `45.148.10.212` | IP | TeamPCP C2 IP address (Trivy campaign) |
| `plug-tab-protective-relay.trycloudflare.com` | Domain | TeamPCP C2 — Cloudflare Tunnel relay |
| `tdtqy-oyaaa-aaaae-af2dq-cai.raw.icp0.io` | Domain | TeamPCP C2 — Internet Computer Protocol canister |
| `trivy==0.69.4` / `0.69.5` / `0.69.6` | Software version | Compromised Trivy binary releases (same campaign) |

### References

| Source | URL |
|--------|-----|
| BerriAI Official Disclosure | https://docs.litellm.ai/blog/security-update-march-2026 |
| FutureSearch — Initial Discovery | https://futuresearch.ai/blog/litellm-pypi-supply-chain-attack/ |
| FutureSearch — Post-Mortem | https://futuresearch.ai/blog/no-prompt-injection-required/ |
| FutureSearch — Blast Radius Analysis | https://futuresearch.ai/blog/litellm-hack-were-you-one-of-the-47000/ |
| FutureSearch — Discovery Transcript | https://futuresearch.ai/blog/litellm-attack-transcript/ |
| GitHub Issue #24512 | https://github.com/BerriAI/litellm/issues/24512 |
| Snyk Analysis | https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm/ |
| Microsoft — Trivy Supply Chain Detection & Defense | https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/ |
| StepSecurity — Trivy Compromised a Second Time | https://www.stepsecurity.io/blog/trivy-compromised-a-second-time---malicious-v0-69-4-release |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [— Direct litellm Installation Detection (DeviceProcessEvents)](#query-1--direct-litellm-installation-detection-deviceprocessevents) | Detection | `DeviceProcessEvents` |
| 2 | [— Broad pip/pip3 Install Activity Audit (DeviceProcessEvents)](#query-2--broad-pippip3-install-activity-audit-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 3 | [— litellm File Artifacts on Disk (DeviceFileEvents)](#query-3--litellm-file-artifacts-on-disk-devicefileevents) | Investigation | `DeviceFileEvents` |
| 4 | [— Malicious .pth File Detection (DeviceFileEvents)](#query-4--malicious-pth-file-detection-devicefileevents) | Detection | `DeviceFileEvents` |
| 5 | [— C2 Domain Network Connections (DeviceNetworkEvents)](#query-5--c2-domain-network-connections-devicenetworkevents) | Investigation | `DeviceNetworkEvents` |
| 6 | [— C2 Domain DNS Resolution (ASIM DNS)](#query-6--c2-domain-dns-resolution-asim-dns) | Investigation | `ASimDnsActivityLogs` |
| 7 | [— PyPI Download Activity on Compromise Date (ASIM DNS)](#query-7--pypi-download-activity-on-compromise-date-asim-dns) | Investigation | `ASimDnsActivityLogs` |
| 8 | [— PyPI Download Activity Baseline (ASIM DNS)](#query-8--pypi-download-activity-baseline-asim-dns) | Dashboard | `ASimDnsActivityLogs` |
| 9 | [— Python Process Spawning Suspicious Network Connections (DeviceNet...](#query-9--python-process-spawning-suspicious-network-connections-devicenetworkevents) | Investigation | `DeviceNetworkEvents` |
| 10 | [— Environment Variable Access by Python (DeviceProcessEvents)](#query-10--environment-variable-access-by-python-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 11 | [— SSH Key and Cloud Credential File Access (DeviceFileEvents)](#query-11--ssh-key-and-cloud-credential-file-access-devicefileevents) | Investigation | `DeviceFileEvents` |
| 12 | [— Python Package Installation via CI/CD Agents (DeviceProcessEvents)](#query-12--python-package-installation-via-cicd-agents-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 13 | [— Unpinned pip install Detection (DeviceProcessEvents)](#query-13--unpinned-pip-install-detection-deviceprocessevents) | Detection | `DeviceProcessEvents` |
| 14 | [— Post-Compromise Secret Exfiltration Pattern (DeviceNetworkEvents)](#query-14--post-compromise-secret-exfiltration-pattern-devicenetworkevents) | Investigation | `DeviceNetworkEvents` + `DeviceProcessEvents` |
| 15 | [— Suspicious Domain Resolution After pip install (ASIM DNS + Device...](#query-15--suspicious-domain-resolution-after-pip-install-asim-dns--deviceprocessevents) | Investigation | `DeviceNetworkEvents` + multi |
| 16 | [— Python Fleet Inventory (DeviceProcessEvents)](#query-16--python-fleet-inventory-deviceprocessevents) | Posture | `DeviceProcessEvents` |
| 17 | [— Docker Build with pip install During Compromise Window (DevicePro...](#query-17--docker-build-with-pip-install-during-compromise-window-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 18 | [— Broad DNS Hunt for Newly Registered / Suspicious Domains from Pyt...](#query-18--broad-dns-hunt-for-newly-registered--suspicious-domains-from-python-asim-dns) | Investigation | `ASimDnsActivityLogs` |
| 19 | [— Second C2 Domain: checkmarx[.]zone DNS Lookups (ASIM DNS)](#query-19--second-c2-domain-checkmarxzone-dns-lookups-asim-dns) | Investigation | `ASimDnsActivityLogs` |
| 20 | [— Second C2 Domain: checkmarx[.]zone Network Connections (DeviceNet...](#query-20--second-c2-domain-checkmarxzone-network-connections-devicenetworkevents) | Investigation | `DeviceNetworkEvents` |
| 21 | [— Sysmon.py Persistence Backdoor File Creation (DeviceFileEvents)](#query-21--sysmonpy-persistence-backdoor-file-creation-devicefileevents) | Investigation | `DeviceFileEvents` |
| 22 | [— Systemd User Service Persistence (DeviceFileEvents)](#query-22--systemd-user-service-persistence-devicefileevents) | Investigation | `DeviceFileEvents` |
| 23 | [— Kubernetes Secret Enumeration and Lateral Movement (DeviceProcess...](#query-23--kubernetes-secret-enumeration-and-lateral-movement-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 24 | [— Fork Bomb Detection: Exponential Python Process Spawning (DeviceP...](#query-24--fork-bomb-detection-exponential-python-process-spawning-deviceprocessevents) | Detection | `DeviceProcessEvents` |
| 25 | [— MCP Server / uvx Transitive Dependency Pull (DeviceProcessEvents)](#query-25--mcp-server--uvx-transitive-dependency-pull-deviceprocessevents) | Investigation | `DeviceProcessEvents` |
| 26 | [— Git Credential and Docker Config File Access by Python (DeviceFil...](#query-26--git-credential-and-docker-config-file-access-by-python-devicefileevents) | Investigation | `DeviceFileEvents` |
| 27 | [— IMDS Metadata Endpoint Access from Python (DeviceNetworkEvents)](#query-27--imds-metadata-endpoint-access-from-python-devicenetworkevents) | Investigation | `DeviceNetworkEvents` |
| 28 | [— v1.82.7-Specific: proxy_server.py Modification or p.py Drop (Devi...](#query-28--v1827-specific-proxyserverpy-modification-or-ppy-drop-devicefileevents) | Investigation | `DeviceFileEvents` |
| 29 | [— Shell History and Package Manager Config Access by Python (Device...](#query-29--shell-history-and-package-manager-config-access-by-python-devicefileevents) | Investigation | `DeviceFileEvents` |
| 30 | [— TeamPCP Full Campaign C2 Infrastructure (DeviceNetworkEvents)](#query-30--teampcp-full-campaign-c2-infrastructure-devicenetworkevents) | Investigation | `DeviceNetworkEvents` |
| 31 | [— Compromised Trivy Versions in Software Inventory (DeviceTvmSoftwa...](#query-31--compromised-trivy-versions-in-software-inventory-devicetvmsoftwareinventory) | Posture | `DeviceTvmSoftwareInventory` |
| 32 | [— TeamPCP DNS Lookups Across Full Campaign (DeviceEvents)](#query-32--teampcp-dns-lookups-across-full-campaign-deviceevents) | Investigation | `DeviceEvents` |


## Query Catalog

### Query 1 — Direct litellm Installation Detection (DeviceProcessEvents)

**Goal:** Detect any `pip install litellm` commands across the MDE fleet.  
**MITRE:** T1195.002, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "pip install litellm detected on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "Verify litellm version installed. If v1.82.7 or v1.82.8, treat as confirmed compromise. Isolate device, rotate all secrets, check for litellm_init.pth in site-packages."
adaptation_notes: "Already row-level. Add DeviceId + ReportId columns."
-->

```kql
// Detect pip install litellm commands — direct or as dependency
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "litellm"
    and (ProcessCommandLine has "pip install" 
         or ProcessCommandLine has "pip3 install"
         or ProcessCommandLine has "-m pip install")
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessCommandLine,
    InitiatingProcessFileName,
    FileName,
    FolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1UXU_bMBT9K1d-aqUQmm4w4GFSRUFUGhPSsr0QhDznpvFI7Mx2OqIu_33XSWg76CakLU_2_TjnfhxnzRQvkZ2xuTQoHBTSYVGUsFDW8aLgTmoFc3Tk86fRHFdS4I3RAq29WKFydswC9r1G08T46Ajp8HBIgEpWIHugDbDQZclVaiGpp5PoLaQ9rzbALaRYoUpRiSZRe5gS9RN-5GiQUJdofUX3TpY4GsN74Es9ivLxNmZIPe8JP0iFkBNHwoZSEpYooI-cMPpj8E4PCYM-o_uo4r8lvdlmvTLpoITfyLpWKqO_-fn0GDE1S96yCvp7P6OPtMHBMBNC18rtWF7SDY6Fkk7SftXy9SGXsthle37VRYrmhrucFGHqAudohZGV39M_K4wXaFwsXeHFuk9YaQeBKRDIer2dTNvC14YsO6Np2yfA_1lhZpCeAWl3oa6lqh1adnY8CZhUDs2KF1e6NmSKwslA_glXaKRriLnEVNblU1Xn3OFSG--4eERRd-UFrJTOYIwiV5KICOqWxVF0ehROJlNyx9Hk6JTOx-yOxo_-ofnHlM66simcfSG6rNn0R-zWNzRMEtMQFhmsovBkGr7zUu2PJwEQL3f-gQqtMmmoWv-OSZultEhZVtOUkFbgBxOA0c5f_XYsCoPOBiByFA-QEepAfy9JXWHlcuIHS7aDiosHTu86pGZoqDSZOWY-qi__dj1Y46byIrjmIietboIX6aXEIqXINbvSttu0X-pGCaylZdiZtUi_KWdqbINnkJ8tmr14A9aOhl6C3bW_ACfTdAFNBQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 2 — Broad pip/pip3 Install Activity Audit (DeviceProcessEvents)

**Goal:** Enumerate ALL pip install commands for supply chain exposure review. Useful to understand which devices run pip and what packages are being installed.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Audit/inventory query using summarize with make_set and dcount — not suitable for CD alerting."
-->

```kql
// Audit all pip install activity across fleet — useful for supply chain exposure assessment
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "pip install" 
    or ProcessCommandLine has "pip3 install"
    or ProcessCommandLine has "-m pip install"
| extend PackageRaw = extract(@"pip3?\s+install\s+(.+)", 1, ProcessCommandLine)
| extend Package = trim_start(@"[\s""]+", trim_end(@"[\s""]+", PackageRaw))
| summarize 
    InstallCount = count(),
    Devices = make_set(DeviceName, 20),
    Users = make_set(AccountName, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by Package
| order by InstallCount desc
```

---

### Query 3 — litellm File Artifacts on Disk (DeviceFileEvents)

**Goal:** Detect `litellm_init.pth` (the malicious .pth startup file from v1.82.8) and any litellm files in site-packages.  
**MITRE:** T1547.004, T1195.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "litellm file artifact detected on {{DeviceName}}: {{FileName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Check if litellm_init.pth is present — this is the malicious .pth loader from v1.82.8. Isolate device, rotate all credentials, preserve artifacts for forensics."
adaptation_notes: "Already row-level with SHA256. Add DeviceId + ReportId columns."
-->

```kql
// Detect litellm files — especially litellm_init.pth (malicious .pth loader)
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName has "litellm" or FolderPath has "litellm"
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVU32vbMBD-Vw49JRDcOKRd24dBSFYaWEuhfmtKEfK5vlWWMumcLWT-33dq4ma0e9qMDb4fuu8-fSftlNMNqktlidHaBq7IIswCU6UNR_AOFhRfYLDADRlM0S8bdByHaqS-txi2Bf5kWX9yAgtkNAx9pUpyI6zayTifAsY1GtLWbvv4EznibM01DBptyZBvI7za1usSw3Dl3mOu3C_4UWNAIPeMkcm7J6YGB0P4DPrZD_J6eMxJ626FHNRa2ugJrhT4AFfeCsSdFrR30bR-Hfy3xGTlQJ5CECLrZj3a2_uuUuWDY2ZSJ8V23Tt65N58Azs4lsKcNAuJu-ANxvhuwYf43DeNduVXcn3K_fVscnomGoTW4gKjCbROXfyjktpi4ILY_jkKSUDQhwJQvqqLZSq02x03oesuxe4ZdF1f7f-bqgLKhDmzXbobci1jVJdn45Eixxg22l77Nogrz8YHyHvcYCDeCl6DJbVN38tcMz77kAJ3GCJFlrIo0YY4YIGmdiRQUuxBFfnp9FM2Hk8lXOT5xan8T9Sj7DQakQFdieVecUlX8xrNC1D1caopyhxhFDL9GeBafPJyjfDXkYcq-AY2eXY-yc4zWEZvpXHZ-bQ3IwiekymHCEzAUirLgYqjPUzYHLWKUMmMy4cukomZMEnJvF1glfrb9_6wO3jT5AqVG21qGbC35GV5RWhLydypax_5dn9RHJVXnWgRZzGiXAAcWuweu99vS594UAQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 4 — Malicious .pth File Detection (DeviceFileEvents)

**Goal:** Broader hunt for ANY suspicious `.pth` files in Python site-packages. The `.pth` file mechanism runs arbitrary Python at interpreter startup (T1547.004) and is increasingly abused in supply chain attacks.  
**MITRE:** T1547.004

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Suspicious .pth file in site-packages on {{DeviceName}}: {{FileName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Inspect .pth file contents — .pth files execute arbitrary Python at interpreter startup. Verify the file is legitimate (expected package) or malicious (supply chain persistence)."
adaptation_notes: "Already row-level with allowlist exclusions. Add DeviceId + ReportId. 24H schedule suitable — .pth persistence is not time-critical."
-->

```kql
// Hunt for suspicious .pth files in Python site-packages
// .pth files execute Python code at interpreter startup — supply chain persistence mechanism
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName endswith ".pth"
| where FolderPath has "site-packages" or FolderPath has "dist-packages"
// Exclude common legitimate .pth files
| where FileName !in~ (
    "easy-install.pth",
    "distutils-precedence.pth", 
    "setuptools.pth",
    "virtualenv.pth",
    "zope.pth",
    "_virtualenv.pth"
)
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    SHA256
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVUwW4aMRD9FdcnkBJCEGklDpWikAikJkIK6iUbRa53YN167a3tJWwJ_fY-w24ghF7ave34jefNm3lecSNy4gN-K7SSypaedYqQsRuliQ0pkAzKGtYa0kJJitHrBZng2_yE_yzJVVNaBqSfnbFRaQKbWcd86Yv9u2bI8kwZNqlChsu8CnRaCPlDzMknBql7MFqSLAM1WGlTYiIgO5ArHAjh_iBcKAuWlL3ueR_likJXTGYCJQpyXvlARhLLCTGjfJ6YQ_qJeWHPGTnCxSARe3wKKqdWm31mYm5bvX7W3oFi4h10YmRS_6xANuGRc8L3MFan5CYCh5nwALxtkzMo8w6TguseZiPG9VLqEl1Lm-dQQNNcgZqAJjuZjlD7oMxv1koMw5dwEr46VQZSab1letIcxZplUNqfQk9JadSqhrAG4wkCB2u1P0heKEgvNJnFwcEvW9BB6OkQnJiNpoWz37FXdbEpZAfNvKjztqOKLdWBy80KTquiCTQtN7-votaBsYFgImCyE2cleX-Q8O78CkoLk35RpoHcjy57Fx-x467UNCQvnSoii38zCiRwYaqCjka7P-KOaI4368Jw1Wq1k2K9HuC_6WO9bi79b2ozR7CxkdXY3CoD43k-OO_3uyd847iF0CNbOgR7_U63LnpPC3IqVKiYU6rKvGFzhSWdWxcPJjsf4jRXwdEUdjQK1XDbA5-eX_Q_dbrdPn-EyhSXHeaidDttQPjY-CKuyU4lacEJxBvnH3k2hPuGWsJVzQNy_O3osK9oYVaxkFE9Ab_vtBYtY21KWT2RdrRv_qpv62-PTruDdsER8gxppuKmbbp5WNXRuMebUckM6_YKHqc3inQK5IqPrA9321d5twF8jZH4Sw9n8kFwJa0f138AsbTQ9b0FAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 5 — C2 Domain Network Connections (DeviceNetworkEvents)

**Goal:** Detect outbound connections to the litellm C2 exfiltration domain `models.litellm[.]cloud`.  
**MITRE:** T1041, T1071.001

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Exfiltration"
title: "Outbound connection to litellm C2 domain from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "CRITICAL: This device connected to the litellm C2 exfiltration domain. Isolate immediately. Rotate ALL secrets. Check for litellm v1.82.7/1.82.8 installation. Preserve network and process artifacts."
adaptation_notes: "NRT-suitable — high-fidelity IoC match on known C2 domain. Remove let statements. Already row-level. Add DeviceId + ReportId."
-->

```kql
// Detect outbound connections to litellm C2 domain
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "models.litellm" 
    or RemoteUrl has "litellm.cloud"
    or RemoteUrl has "litellm"
| project 
    Timestamp,
    DeviceName,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    ActionType,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1UTU_bQBD9K6M9tVLkJqgSiFuUgLAUaJS6J8JhWU_wlP1Id8eBKOS_d_wRCKJSpaq-2DszfvPmzbN3ymuH6lxNTmAanCYPN8hPIT7CJHiPhin4BJ-muCGDfepig57TZzVQv2qM2wKfWRD-ULL0L_BUYURYoAuMP6KFSidYKhdKtCmzxGitWypYepArxA-VfUlmbKjLpfpbXVPxAusYfgr3HrUgh4m1Ww-6c89UBu8Dr1jvzvn83XEeIveBcStLsV0fAHJPTJrJP8xjMJjSJdnjBh_yk-Cc9uWMPIqMsbY4xWQirRvgf16Hthi5ILbNRr_VfB9qX4J5fRM4QK8TSIey67CKwcFu96bKfn_A-h-kVhHFJt5sc39NvmZM6nw4UOQZ40bbq1DHLtJ2_I4bjMRbaeewpNodqEw040OITeLieUWWo25pDZQjjligqTxJI8G6VcVo-HUkKbmfjrLhcKTuRGU0ojr6EstugamZaZEX-WQ8O4eiogRlO8NBMiwbxbjCY9XwqHsvYQZ5ClYIArmGtTzZbQaLwE1sPJtBQhORUwaTCs0jrMTAB8jNKDs7yU6_tLczIC9WtbaFz2AeMYlMCL5XXEzTuLvxEOjItNJGYGVUkVtkm-KKGq-1w93u-mjjVJn1WpuqM1wXzstLQltK5U5dhcQ33a_gzQhqL3tK45RQPnCONe7v9r8Be-N1rzIEAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 6 — C2 Domain DNS Resolution (ASIM DNS)

**Goal:** Detect DNS lookups for the litellm C2 domain `models.litellm[.]cloud` using ASIM-normalized DNS logs. This catches resolution attempts even if the HTTP connection was blocked.  
**MITRE:** T1041, T1071.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "DNS resolution of litellm C2 domain detected from {{SrcIpAddr}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "DNS lookup for litellm C2 domain detected — even if the HTTP connection was blocked, a compromised package attempted to resolve the C2. Identify the source device via SrcIpAddr, check for litellm installation, rotate secrets."
adaptation_notes: "Sentinel/LA table — use TimeGenerated. Dvc may serve as DeviceName proxy. No native ReportId — use EventUid as proxy. Verify Dvc populates as hostname."
-->

```kql
// Hunt for DNS resolution of litellm C2 domain via ASIM DNS logs
ASimDnsActivityLogs
| where TimeGenerated > ago(30d)
| where DnsQuery has "litellm"
| project 
    TimeGenerated,
    SrcIpAddr,
    DnsQuery,
    DnsQueryTypeName,
    DnsResponseName,
    DnsResponseCodeName,
    EventResult,
    Dvc,
    EventProduct
| order by TimeGenerated desc
```

---

### Query 7 — PyPI Download Activity on Compromise Date (ASIM DNS)

**Goal:** Identify any devices that resolved PyPI domains during the compromise window (March 24, 2026 10:39–16:00 UTC). These devices may have pulled the malicious package.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "One-time forensic query for a fixed time window (March 24 compromise). Not suitable for ongoing CD — hardcoded datetime range."
-->

```kql
// Identify devices resolving PyPI during the compromise window
ASimDnsActivityLogs
| where TimeGenerated between (datetime(2026-03-24T10:39:00Z) .. datetime(2026-03-24T16:00:00Z))
| where DnsQuery has "pypi.org" 
    or DnsQuery has "files.pythonhosted.org"
    or DnsQuery has "pythonhosted"
| project 
    TimeGenerated,
    SrcIpAddr,
    DnsQuery,
    DnsResponseName,
    DnsResponseCodeName,
    EventResult,
    Dvc
| order by TimeGenerated asc
```

---

### Query 8 — PyPI Download Activity Baseline (ASIM DNS)

**Goal:** Broader 30-day view of PyPI-related DNS lookups to understand which devices regularly pull Python packages. Useful for scoping supply chain exposure.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline/inventory query using summarize — designed for exposure scoping, not alerting."
-->

```kql
// Baseline: which devices resolve PyPI domains (30-day lookback)
ASimDnsActivityLogs
| where TimeGenerated > ago(30d)
| where DnsQuery has "pypi.org" 
    or DnsQuery has "files.pythonhosted.org"
    or DnsQuery has "pythonhosted"
| summarize 
    QueryCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    DnsQueries = make_set(DnsQuery, 10)
    by SrcIpAddr, Dvc
| order by QueryCount desc
```

---

### Query 9 — Python Process Spawning Suspicious Network Connections (DeviceNetworkEvents)

**Goal:** Detect Python processes making outbound connections to unusual domains — catches both litellm-specific and generic Python-based exfiltration.  
**MITRE:** T1041, T1071.001, T1059.006

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summarize aggregation by RemoteUrl/RemoteIP — designed for threat hunting review, not CD. High false-positive rate without tuning to specific environment."
-->

```kql
// Python processes making outbound connections — look for exfiltration patterns
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "pythonw.exe", "python3.11.exe", "python3.12.exe", "python3.13.exe")
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
// Exclude common legitimate Python network targets
| where RemoteUrl !has "microsoft.com"
    and RemoteUrl !has "azure.com"
    and RemoteUrl !has "windows.net"
    and RemoteUrl !has "office.com"
    and RemoteUrl !has "github.com"
    and RemoteUrl !has "pypi.org"
    and RemoteUrl !has "pythonhosted.org"
    and RemoteUrl !has "googleapis.com"
| summarize 
    ConnectionCount = count(),
    Devices = make_set(DeviceName, 10),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by RemoteUrl, RemoteIP
| order by ConnectionCount desc
| take 50
```

---

### Query 10 — Environment Variable Access by Python (DeviceProcessEvents)

**Goal:** Detect Python processes that enumerate environment variables — a key TTP of the litellm stealer payload. Looks for `os.environ`, `printenv`, `env`, and `set` commands spawned by Python.  
**MITRE:** T1082, T1552.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Python process spawned environment enumeration on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "Python spawned a child process that enumerates environment variables. This is a key TTP of credential-stealing packages (litellm, ultralytics, etc.). Investigate the parent Python script and check for recent pip installs."
adaptation_notes: "Already row-level. Add DeviceId + ReportId. May need FP tuning for legitimate dev workflows."
-->

```kql
// Python spawning environment enumeration commands (credential harvesting indicator)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "pythonw.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe")
| where ProcessCommandLine has_any ("env", "set", "printenv", "Get-ChildItem Env:", "os.environ")
| project 
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1UTW_bMAz9K4RPCeC6SYcOQw4DgrRdA6xDgXm7NEWhykysVZY8SXZqeN5vHxXbtdeP0xb4EJHUI_n4qDpQLMNgEZyrUhitMlQOvjMj2L1EWHKO1sJ9BdeVS7WCyRmWguO10d5xXlK0nQZh8LNAU8X46Ajp-LiPtjnbK6F2gCNwVEWGhjlBAVxnGVOJhQk3mJBXMAkpMyVa5-8JlQjOnDbTjXol80b9gn2KBilw569odedEhpMpfAS205N5Oh1i1koQvsftQC6ExC_UPd3-DZNNkB-qjvARN0EI_fndc8O-NYyQnwPxLBld0ns0NkUpR7a9TYfTPRuf-v8j_K7eVcvWZ6GQSLJ3TFU-G5Hb3UTXwRuh3JP5E7qjVSpksnaYAc150dq1jbq5dMlyo38gd7BRQL-YiLSOZXnYnlv-fZudgcShC-VGlp6H7viy7M7x5iTe8o8gSGymkHiGlhuR-5H_s3iZRONi4aTfgy42b4NaCWPypoLpq-uBmqbx-ep6xE3T9Cn-Z81bg7RzildrdSVU4dAGi_ezMPCDNyWTl7owZJpHsy75VyzRCFdR5gwTUWR9VSvmcKeNd6yelrCtg0Iy4QzGyFMlKB8h3gTxfPbhhFzx_PT0JJrN5sEtzQT9LqNKMFly36EduOw5ZMC9DJ-4dSkbyET7F8dlx4iNIE6FBfoYPGAFcXwNegvDe3FkHTLpX4uc8QdG7wBMpHC0b1kIhXSGycoJbkNAx6NpROo6PC87ykklIF0zPmNf7GFEQGqjapE_wFYboO58SC5yWnFaCiltRAz4Alx1hlvhBXvo-aburHGVezldMer5oNrWvE4uBMqEIuvgUtuDQihsUFDQ0BDt0tIyBwtnCmzCZ5DfLJpX8TqskfZegt02fwAG5ige8gUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 11 — SSH Key and Cloud Credential File Access (DeviceFileEvents)

**Goal:** Detect Python processes reading SSH keys and cloud provider credential files — the litellm stealer specifically targets these.  
**MITRE:** T1552.001, T1005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Python accessed credential file on {{DeviceName}}: {{FileName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Python process accessed sensitive credential files (SSH keys, cloud provider configs, .env files). Investigate the initiating Python script, check for recently installed packages, and verify whether access was legitimate (e.g., Ansible, Terraform) or malicious."
adaptation_notes: "Already row-level. Add DeviceId + ReportId. May generate FPs from legitimate tools (Ansible, cloud SDKs, Terraform) — tune exclusions per environment."
-->

```kql
// Python process accessing SSH keys and cloud credential files
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "pythonw.exe")
| where (
    // SSH keys
    FolderPath has ".ssh" and FileName in~ ("id_rsa", "id_ed25519", "id_ecdsa", "known_hosts", "authorized_keys", "config")
    )
    or (
    // AWS credentials
    FolderPath has ".aws" and FileName in~ ("credentials", "config")
    )
    or (
    // Azure credentials
    FolderPath has ".azure" and FileName in~ ("accessTokens.json", "azureProfile.json", "msal_token_cache.json")
    )
    or (
    // GCP credentials
    FolderPath has "gcloud" and FileName in~ ("credentials.db", "access_tokens.db", "application_default_credentials.json")
    )
    or (
    // Kubernetes tokens
    FolderPath has ".kube" and FileName in~ ("config")
    )
    or (
    // Generic env/secret files
    FileName in~ (".env", ".env.local", ".env.production", "secrets.json", "credentials.json")
    )
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1WXW_bNhT9K4SebEBQ7A4esDwMMJKlCboWASKgD3VhMNS1xZqiPJKyq7reb98hKcGaCzcBNj_E5uXlPYeH9yOHRPOKkuvk6emevaOWcV2wG1U3-GuoIO0kV-xOKmJzIchaNrqlnRTkTX_ssG_HSZr81ZBpc_rqEOnqij22rqw125o6HOHhpNRr5lE21NoAIwKMOMGsENMu9DnAQn9n-5IMMYQg62Stl05WNBqz3xlf16NpOT75PGiJYA6ujxHeB_qAS-L032y0SLaBXEZfaZGkrF__cm7YR8Mg8mihGT64X3-NaLirVUHmkbuSldwiQGZtuUjCHc_BZbE0lkcc_KbizWw2_e20FkW_u9H1Xi_L2kKAYOANaBn5jYplwA5GUeuVXAeankr3VZsB2fnHp4HIFznzvb3AeXj41aDfGij2GljveAE45k1eb0jb7IutdSeEP4LH9ekyMFeWq6XzzkvBRdlv_YTk25vHV1Bchzx9WZuseO74BdqRysC63SopeMjegla8UW45PP0i23fNMxlNjiyLoS9JuoHjJbovv9xb0mSkYKR3V5bA0PV1GdDOAmZwi_fzvzJVC64Ga3SAohH-ztEYAw4f82cSfPcd5AsJx6IpR9Fbx6ttGtexUXg6nWEeoPJ22xt6uum5Vp3hYrO4tH9TVxWE_VNqQtszjaJbssLIrQf-z22UKzIul075jtw10ZhN9EOjZNg7HE4SHI_XWPf8j8c-3P_Jb2UInV6L9kG_l7pBKibXv07SRGpHZsfVfd0YmKbZpAN_oh2SybVArqiQTdWzuuGO1rXxGycCERoulXSGchKllsBDxE9JPp3N3mSTyRTb-XQymSWfoT8JvAfpgor49Pak27-HD_SzKBm85o5-GDls1Df0tBtKOLyTSBUWCwZ2n87Re5whLXZ-Dq1xCeZKXwx9mvSjL2qOcCWJDVuhwsAVmKqFM3JYKTDacrHhmGhpeA6v1Kr1swYhTceb7VHTitaIX3m0EWXrLGVzXOVZUcpyMoYjfDX2VVxxtBhZNzaDSv6Grr2lVWAXtPl06Ky-RCDVe_TJmMnR_FDcSVIFPA_JPSbPh_i_wSnJkiMe286hJya9Mw0dPx__AQtssl1DCAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 12 — Python Package Installation via CI/CD Agents (DeviceProcessEvents)

**Goal:** Detect pip install activity from CI/CD runners or automation accounts. These are high-risk because they often have unpinned dependencies and broad secret access.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "pip install from CI/CD context on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "pip install detected in a CI/CD or automation context. These environments typically have broad secret access and unpinned dependencies — high supply chain risk. Verify packages are pinned to safe versions and review the process tree."
adaptation_notes: "Already row-level. Add DeviceId + ReportId. Tune AccountName has_any list for org-specific service accounts."
-->

```kql
// pip install from CI/CD or automation contexts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "pip install" 
    or ProcessCommandLine has "pip3 install"
    or ProcessCommandLine has "-m pip install"
// Look for CI/CD indicators in the process tree
| where AccountName has_any ("runner", "agent", "build", "deploy", "service", "automation", "system")
    or InitiatingProcessCommandLine has_any ("actions-runner", "azagent", "vsts-agent", "jenkins", "gitlab-runner", "GitHub Actions")
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUyW7bMBD9lQFPNuB4SRegORQI7KYxkBQGqvYSBQFNjSXGEqmSlFLV0b93aDGxE6fppdWJGg7fvHmzbJjiBbITtmhcphUsuFjzFGGurON5zp0kYy05TOej6QxOU1TOQm-GtRS4MFqgtZ9qb-yzAftRoWki_OkIcDSCUpYgOyBYGV0EEG2AV04XHbjQytELG6sXQGN1D3cZGiScFK1_cONkgb0-fASe6t4k6-98wtOpLgqukgupEDJuIWZ7RGIGsQL6iMVr_m92D_7uf1TAkxCxouwvtF7Dip51WUuVSMGdNpaO4DKEsoMDZxB3SZwKoSvlvlBZPPoNVw30YmYqpdDEbEDhuK9Cd1xWMk-6Y4JlrpvubNF4LYP7o9jhsrEOi5j1HxObK-kkeaj05RQfSHDhUezREzK_9ujU1tmjvf9bVGtSpftJpcv58snjz9KdV0vKeYu7pXTvdblF4UKdIio3yVqUg-6_6xIvTzDsCRYsh0mEi4M8z2S-D_WaDsHlTOcJmgV3GfW7qXKcoRVGlj6BfzVGPEfjIlLLD-YfhiiMDRDuZrPTpG1h2ZBlT5S2fYD8D1RXBmnolWjm6lKqyqFlJ-_HAyaJnal5fq4rQ6bJcBw4fMUajXQNESgwkVXxQG7KHaba-IuuDDnlQLHovpA0IhGKTEkKRnBXLJpMPrwbjsfH7JrKgILqhCrBJHTSM90SdNRQmPjJ469toSFEGVoEVLU0WhXb3F1T0uTmeUOjUCMsjeYJWBQGHfAtR6AegUqVkjo7oWil56KERFoO1fF48hYymWZgq7IkFJFx4mGkXQ_hO4mxaqDsikBAtAECjNNg-QqB9LI-p20QQ2XAu4P1MSSViCvpOsOV9PJtRbjaBGvUlL6XLrnIqJUfnefJmcQ8Ic8NO9d22y7ktmsn1lIp7am1SCvdmQrbwTPIb7RqXsQLWHuNeAh23f4GpkjPuoAGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 13 — Unpinned pip install Detection (DeviceProcessEvents)

**Goal:** Find pip install commands that DON'T pin a version — these would have pulled the latest (compromised) version during the window. `pip install litellm` without `==1.82.6` or similar is the exact attack vector.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "InitialAccess"
title: "Unpinned pip install detected on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "A pip install command was executed without version pinning. This is the exact attack vector for PyPI supply chain compromises — unpinned installs pull the latest version, which may be malicious. Verify the package integrity and pin to a known-safe version."
adaptation_notes: "Already row-level. Add DeviceId + ReportId. 24H schedule — informational/posture detection, not urgent. May be noisy in dev environments — tune exclusions."
-->

```kql
// Detect unpinned pip installs (no version specifier) — highest supply chain risk
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "pip install" 
    or ProcessCommandLine has "pip3 install"
    or ProcessCommandLine has "-m pip install"
// Exclude requirements file installs (those may or may not be pinned, different risk)
| where ProcessCommandLine !has "-r " and ProcessCommandLine !has "--requirement"
// Look for installs without version pinning (no ==, >=, ~=, !=)
| where ProcessCommandLine !has "==" 
    and ProcessCommandLine !has ">=" 
    and ProcessCommandLine !has "~="
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessCommandLine,
    FileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1VbU8aQRD-K-N9ggQRKP1QE0yMaCSxjUmxX8Q0694cN-Vu99wX9YL42zt7HC9WpaYp4SDszj7zzDPPLPNIiRyjw-hKFaQUxlBQAaSsE1kGQ3QoHWkFjSHek8RLoyVae3qPytlm1IruPJpyjI-OIQ4O6gPg3wCz0FAa7tHYgGcLlJQQmiZMfK_T7UNK0xStA-uLIitBpoIUGLKziXoj90Q9wUOKBhl-yscY86ejHBtNOAIx1Y1eP21uguqzJzrPhYovSCGkwsIk2iI4iWCigF_a7Iz_tDnw9_j9HF6kmChW6fRRZj5GMHjnyWAeCoKEMtzSyqXaIuSiDPDhS2kHtwhLYVsQU5JwZcpVGu0uda_mYvgDeHFXzP4WqZruhdYzSJjGmt0DMT3v1t0MpLgPVYcHgxYc8fPMz97gQ8QGg7X2u9kdfTTweRC4P0Fh9K9gyOWZMRuEK8iL1vL30lffeADqhWMptVdua-V1inpjpMiRcFz1uyFn3NEAxWNifIZDtNJQEaz67_MmMjRuTC57d2bjCoMXGWU-35S4WMBtyStbNS4WK8T_wi0J1kEly5H6Sso7tNFht9_vtCJSDs29yM61N7zY67c7deLvyB4iV3LWHGPy-YrRiXA41SZsLKXOmDin4_2cnMExylQR52O862jc7X753O50etENi42Se4Eqxvi4Yswh0fGLYuSyWfDAbsFHlD4I9o6r2zBOyQK_XYocLdhPwjkhZxwpHc9FmI3L8nL08u7iHGy_nCza1R23vhfXk1R4ZhNwM67XrnO3eGZIptXg34ZrICNJ2ts2_GC5krI6UjAFMQ2XBksVRKyGgjOA0yBgpvSD2rciwRVqm8XjZnHkEBMKqlbaXM_r1XFZBFt9FTJlF6-DR_EZYRZz5Dw617ayDodtrBUtuMX22FrkvwFnPC5af0BeWTRv4tVYW6Z8DXaz-A1PYaC4pgYAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 14 — Post-Compromise Secret Exfiltration Pattern (DeviceNetworkEvents)

**Goal:** Detect the specific exfiltration pattern: Python process making an outbound POST with encrypted data. The litellm stealer encrypts harvested secrets and POSTs them to the C2.  
**MITRE:** T1041, T1027

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table join with let variable and time-window correlation (PipTime + 1h). Not suitable for NRT. Could be adapted for 1H schedule but join complexity and potential FP volume makes it better as a hunting query."
-->

```kql
// Python processes making outbound connections shortly after pip install
// Correlate: pip install → Python network activity within 1 hour
let pipInstalls = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "pip install" or ProcessCommandLine has "pip3 install"
| project PipTime = Timestamp, DeviceName, AccountName, ProcessCommandLine;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "pythonw.exe")
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
| join kind=inner pipInstalls on DeviceName
| where Timestamp between (PipTime .. (PipTime + 1h))
| project 
    PipInstallTime = PipTime,
    NetworkTime = Timestamp,
    DeviceName,
    AccountName,
    PipCommand = ProcessCommandLine,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    InitiatingProcessCommandLine
| order by PipInstallTime desc
```

---

### Query 15 — Suspicious Domain Resolution After pip install (ASIM DNS + DeviceProcessEvents)

**Goal:** Cross-reference devices that ran pip install with DNS resolution of unusual domains shortly after. Catches C2 callbacks from compromised packages.  
**MITRE:** T1041, T1071.001, T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table join with let + summarize aggregation. Designed for hunting correlation, not CD alerting."
-->

```kql
// Step 1: Identify devices that ran pip install in last 30 days
let pipDevices = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "pip install" or ProcessCommandLine has "pip3 install"
| distinct DeviceName;
// Step 2: Check DNS queries from those devices for suspicious domains
// (Adapt join if SrcIpAddr needs mapping through DeviceNetworkInfo)
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where DeviceName in (pipDevices)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "pythonw.exe")
// Look for non-standard domains that might be C2
| where RemoteUrl !has "microsoft.com"
    and RemoteUrl !has "windows.net"
    and RemoteUrl !has "azure.com"
    and RemoteUrl !has "github.com"
    and RemoteUrl !has "pypi.org"
    and RemoteUrl !has "pythonhosted.org"
    and RemoteUrl !has "office.com"
    and RemoteUrl !has "googleapis.com"
    and RemoteUrl !has "amazonaws.com"
| summarize 
    HitCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, RemoteUrl, RemoteIP
| order by HitCount desc
| take 50
```

---

### Query 16 — Python Fleet Inventory (DeviceProcessEvents)

**Goal:** Understand the Python-capable attack surface — which devices have Python installed and actively run it. Essential for scoping supply chain exposure.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Fleet inventory query using summarize with make_set — designed for attack surface scoping, not alerting."
-->

```kql
// Python fleet inventory — which devices actively run Python
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("python.exe", "python3.exe", "pythonw.exe", "pip.exe", "pip3.exe")
| summarize 
    ProcessCount = count(),
    UniqueProcesses = make_set(FileName, 10),
    Users = make_set(AccountName, 10),
    LastSeen = max(Timestamp),
    FirstSeen = min(Timestamp)
    by DeviceName
| order by ProcessCount desc
```

---

### Query 17 — Docker Build with pip install During Compromise Window (DeviceProcessEvents)

**Goal:** Detect Docker builds that may have pulled the compromised package via `pip install litellm` inside a container build.  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "One-time forensic query for a fixed time window (March 24 compromise). Not suitable for ongoing CD — hardcoded datetime range."
-->

```kql
// Docker builds running pip install during the compromise window
DeviceProcessEvents
| where Timestamp between (datetime(2026-03-24T10:00:00Z) .. datetime(2026-03-25T00:00:00Z))
| where (InitiatingProcessFileName in~ ("dockerd", "docker.exe", "containerd", "buildkitd")
    or InitiatingProcessCommandLine has "docker build"
    or InitiatingProcessCommandLine has "docker-compose")
| where ProcessCommandLine has "pip install"
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

---

### Query 18 — Broad DNS Hunt for Newly Registered / Suspicious Domains from Python (ASIM DNS)

**Goal:** Find DNS queries for uncommon or recently-registered domains that originate from machines with Python activity. Useful for detecting C2 from ANY compromised Python package, not just litellm.  
**MITRE:** T1071.001, T1041

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summarize aggregation with broad TLD-based hunting — high FP rate without environment-specific tuning. Better as periodic hunting query."
-->

```kql
// DNS queries from the DNS server — look for unusual .cloud TLDs and other suspicious patterns
// The litellm C2 used .cloud TLD which is commonly abused
ASimDnsActivityLogs
| where TimeGenerated > ago(7d)
| where DnsQuery has ".cloud" 
    or DnsQuery has ".top"
    or DnsQuery has ".xyz"
    or DnsQuery has ".icu"
    or DnsQuery has ".buzz"
    or DnsQuery has ".life"
| where DnsQuery !has "microsoft" 
    and DnsQuery !has "azure"
    and DnsQuery !has "windows"
    and DnsQuery !has "google"
    and DnsQuery !has "amazon"
    and DnsQuery !has "oracle"
    and DnsQuery !has "cloudflare"
    and DnsQuery !has "icloud"
    and DnsQuery !has "salesforce"
| summarize 
    QueryCount = count(),
    UniqueSources = dcount(SrcIpAddr),
    Sources = make_set(SrcIpAddr, 10),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by DnsQuery
| order by QueryCount desc
| take 100
```

---

### Query 19 — Second C2 Domain: checkmarx[.]zone DNS Lookups (ASIM DNS)

**Goal:** Detect DNS resolution of the v1.82.7 C2 domain `checkmarx.zone` — a typosquat of the legitimate security vendor Checkmarx. Any hit is high-fidelity.  
**MITRE:** T1071.001, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Exfiltration"
title: "PyPI Supply Chain — checkmarx.zone C2 DNS Lookup"
description: "Detects DNS queries for the checkmarx.zone typosquat domain used as C2 by compromised litellm v1.82.7. Any resolution of this domain is a strong compromise indicator."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// v1.82.7 C2 domain — typosquat of legitimate Checkmarx security vendor
ASimDnsActivityLogs
| where TimeGenerated > ago(30d)
| where DnsQuery has "checkmarx.zone"
| project 
    TimeGenerated,
    SrcIpAddr,
    SrcHostname,
    DnsQuery,
    DnsResponseName,
    EventResultDetails,
    DnsQueryType,
    EventResult
| order by TimeGenerated desc
```

---

### Query 20 — Second C2 Domain: checkmarx[.]zone Network Connections (DeviceNetworkEvents)

**Goal:** Detect direct network connections to the v1.82.7 C2 domain from endpoints. Covers cases where DNS resolution isn't logged but the connection is.  
**MITRE:** T1071.001, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Exfiltration"
title: "PyPI Supply Chain — checkmarx.zone C2 Network Connection"
description: "Detects outbound network connections to checkmarx.zone, the C2 domain used by compromised litellm v1.82.7 to exfiltrate stolen credentials."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// Outbound connections to v1.82.7 C2
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "checkmarx.zone" or RemoteUrl has "checkmarx[.]zone"
| project 
    Timestamp,
    DeviceName,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 20 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrWTTW_bMAyG_wqhUwIErh0U65DDgMJpUQPrZizeqQ4GTWFirbbkSXQaL8t_H4U6bYOut80n8UMPX5LyXhjZoJiJBSprVpBOYW4bqc0MVIXqvpFudxctf1mD8Anpwbp7SK0xqEhb42E0x61WOISutmjIj8VE_OzQ9QXuiNFnZ_C5o--2Y756cZcsbJPo_TS64LKl-QupNL_hoUKHoM0Gfbj2jXSDozF8ALmxo6QaP-d8wcYSfnU1VNJDKZ4aiIL8UoB1b-cMTZYi8Fpnf7BKKA3wV3BFT7JpJ4_2IJTnNjieoCd2lp-YuXU0ODKjSUvinnJnFXp_reuXvFfx1DaNNKuP2ryZcqkUD5gChcfvuhrn6JXTbRjav9-vrNFRoakObyfv8wwWXdvWPaQVw6HspnFyDqcbCMVf1zjC_qvctUN-kUb1mbnVpiP0YvYunghtCN1W1je2c-xKonhQs8AtOk09S6n0pjqKTCXhxrrgvtqtdU1ODj00mhwWqCqjuRKz7kSRxBdMjBMO8_k8EcuJYEWMneNahw2yZs7cD96ib8M4b6WqeNPimJytrjXWK87cixvrH3c8E8_PUBy4E3_pPfLvRq7Dw_LwB2H7lPXZAwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 21 — Sysmon.py Persistence Backdoor File Creation (DeviceFileEvents)

**Goal:** Detect creation of the persistent backdoor file `sysmon.py` in `~/.config/sysmon/`. The malware installs this to maintain access after the initial package is removed.  
**MITRE:** T1547.004, T1543.002

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Persistence"
title: "PyPI Supply Chain — sysmon.py Persistence Backdoor"
description: "Detects creation of sysmon.py in ~/.config/sysmon/ — a persistent backdoor installed by the compromised litellm package to survive package removal."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// Persistent backdoor dropped by the malware
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has ".config/sysmon" 
    or FolderPath has ".config\\sysmon"
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 21 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1TTW_bMAz9K4ROCRDka2kH9DAgSxYkwFoEiG9zMagyY3OzKU-S0xlZ_vuoxUGKDtupOkmP1HuPFHVUrCtUd2rX-srysG5hi86TD8gG4aM23zNrHayoRFg41IEsQ2-JBzIYwU8H5OD7aqB-NOjaBH8GYRuNrjQBni4smbN1jRk8tRAKhEqXz9phyq_pUv4FzwU6BOIcfdT8GqjCXh8-gM5tb1L0rzkrW2botjoUUGgPqRoay3vKR_5PTamClEFWLOMfqamsS3Ykrp39hiZ0FxOR9kFX9eB8Ptt9kMZ1wNxEi0lbX4BYyov4VbYDduv59Oa2O2yYAkljOd86a9D7V7f_ii9sVWnOPhOj9N01JS7RG0d1dPEmb6lLdCGhUMbR2LbbDeyaui5bWBSaGNJmOp7MwP9X50Lz1t72DmXU2LQbviduAnp1dzseKOKA7qDLtW2cQJPhuDOwwwM6Cq2oF5QXF18LHTC3LsIvrEi0ouAwQVMwiZBQfVHJ5Gb2fjgezyQc9-9kP1WPAyWmhHmJe4qPZDlmHzs0zoOQ32tTnF_qDG-yFWGZSeZRra0PD-cPeB0qdZJi_Nx7lK8UXIOnx9Nv4SgMzKgDAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 22 — Systemd User Service Persistence (DeviceFileEvents)

**Goal:** Detect creation of the systemd user service `sysmon.service` used for persistence. This ensures the backdoor restarts automatically.  
**MITRE:** T1543.002

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Persistence"
title: "PyPI Supply Chain — Systemd User Service Persistence"
description: "Detects creation of sysmon.service in ~/.config/systemd/user/ — systemd persistence mechanism installed by compromised litellm to auto-restart the backdoor."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// Systemd persistence for the backdoor
DeviceFileEvents
| where Timestamp > ago(30d)
| where (FolderPath has ".config/systemd/user" or FolderPath has ".config\\systemd\\user")
    and FileName endswith ".service"
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 22 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1TUWvbMBD-K4eeEgiJk7V96MMgJAsJrMVg72kuQ7Uv1m225ElyOpPlv--E7XXtGIMxPUmf7r7vuzvpLLSsUdyKpHMe6wI-OLSQoD1RjhCjdcS45v1kiwHbUYXvTqi9m4qZ-Nqi7VL85plhsYCRpPkl72gseIXwKPMvhTE206-JMv0dnhRaBNIlOk9Gf_JU42QKb0GWZrJU0-eYyc5UBdpYegVKOsjEPDf6SOXC9eqLlkvIBLDun0IzXkN02PYJrAG8pC4geLvnvgDqwj0Rp3Oq65uSieClseYz5h76nJTdOi_rZtaf-woDwwCs81BV2jUjMCqMx59GByDZr1fXN8PhoMmT9Nyd2JocnXuV_dv9xtQ11_GeNPKQbFvhFl1uqQku_nnYskLrU_JVeC9xFx8gaZum6mCjJGnI2lW0vIK_cY9E_8PR0SK_QJ13B31HuvXoxO1NNBOkPVPIam9ay9ByHg2iCZ7Qku9YUVGpRi8b6bE0NsAvndbkLaaYK00sxFQfRbq8vnozj6KVeJgJNsJsWzxSGIHRIeI8oGHaTHgnc9XPoYcPxY6wKjjyLPbG-fv-_z0_GXHhAtzaOeRf5W2Ll4fLD91c5IWnAwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 23 — Kubernetes Secret Enumeration and Lateral Movement (DeviceProcessEvents)

**Goal:** Detect kubectl commands used by the malware to enumerate secrets across all namespaces and deploy privileged pods. The attack creates `node-setup-*` pods in `kube-system` on every node with host filesystem mounts.  
**MITRE:** T1552.007, T1610

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "LateralMovement"
title: "PyPI Supply Chain — K8s Secret Theft and Privileged Pod Deployment"
description: "Detects kubectl commands for enumerating all secrets across namespaces or creating privileged pods (node-setup-*) — K8s lateral movement from the compromised litellm payload."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// K8s lateral movement: secret theft + privileged pod creation
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("kubectl", "kubectl.exe")
| where ProcessCommandLine has_any (
    "get secrets --all-namespaces",
    "get secrets -A",
    "get secret --all-namespaces",
    "get secret -A",
    "node-setup",
    "create -f" // pod creation from manifest
    )
    or (ProcessCommandLine has "run" and ProcessCommandLine has "alpine" and ProcessCommandLine has "privileged")
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 23 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVTTW_aQBD9K6M9gQoEoiatOFRCkCgooULCPdVRtLUHe9v1rrsfbixKf3vHeAm0IWoPrS_Wzrx5bz43TPEC2Zjd-k9oFDq0sMLEoIMr5Qs03AmtgKsU7rijp4SFrrBA5aAzw0okuDQ6QWuvKrLZLuuxrx5NHeGjI9qzM7h9a0GG2CLEjsG2Ii7HtYNXUBpRCYkZplDqFMi3E47VCY1YfYdvORoEoTK0De7BiQI7XXgHPNOdUd49YK6J9j3VSOAf0InZFyo0cTJmPXh6DPARY3YUFPSmuiio9DuhEHJuH7iqiUIBfTHLKP22Cgv9Ppey37TSlpwiif0kbHLS8Xfhv0YrnWLfovPlkXHXNoT-OmZAnT_uJKyNLoCqEWtqWRvQbX_aQOd0wURpvCKyZv4vQrgs6fEn1GHCodOl0Z-p-dAmEdEAreNFGYpp594MLhgmSaK9ckeW51LBMVfCCapaZQGy34GX_EcUtL_GS5yhTYwom8792-PgEo2LhJPN0S3r5RxWvixlDdOcCwWxPx-OXu9uJihFuwtpW_t0I0ua7AxLqetGbE_735JeG6SjVkk9VwuhPFGy8eWwx4QigorLG-0NmUaDYchkhRUa4WpKIxdZvk9wSoKZNo05aO-lCVEIZzDCJFeCxIjuI4tGFxfng-HwDbmj0eVoyO57jNDEPMO1aMaoVYPcBGtUl01fFzzJ21m25nl6LVCmhNywG213S0Sww46xLRVjJ5YOio2d8bjt_Ub5waI5yRe4jtbzOdn99icuUWQCaAUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 24 — Fork Bomb Detection: Exponential Python Process Spawning (DeviceProcessEvents)

**Goal:** Detect the .pth file bug that causes exponential Python process spawning. The `litellm_init.pth` re-triggers on every Python startup including its own subprocess, creating a fork bomb. This is a high-confidence detection artifact — any device with 50+ Python processes in an hour is likely affected.  
**MITRE:** T1499.004, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Execution"
title: "PyPI Supply Chain — Python Fork Bomb (.pth Re-trigger)"
description: "Detects exponential Python process spawning caused by the litellm_init.pth bug. The .pth file triggers on every Python startup including its own child, creating a visible fork bomb — 50+ processes/hour is abnormal."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// Fork bomb from .pth re-trigger bug — extremely high Python process count
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("python.exe", "python3.exe", "python", "python3", "pythonw.exe")
| summarize 
    ProcessCount = count(),
    UniqueCommandLines = dcount(ProcessCommandLine),
    SampleCommands = make_set(ProcessCommandLine, 5),
    Users = make_set(AccountName, 5)
    by DeviceName, bin(Timestamp, 1h)
| where ProcessCount > 50
| order by ProcessCount desc
```

**Detection Wizard:** [Open Query 24 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVT227aQBD9ldE-GcklpoVIQWqklIuC1FSouE8lihYz2KvYu-7umuBS-u2d9QVCymv85J05c87M7Nk9kzxDNmRTpZ_hi8pWMEaLkRVKDmGyy5VEaQVPYV7aREmYaxWhMbDI-YsUMgZvjFsRYROfbAluOsxnvwrUZYg7S-RXV1Dxrxz_RqsMurlNQOMHq0Uco4ZVEcOy-Bj0-kAlGjNMS0hEnLS6eaMbqULapbwgupR_4CVBjUBtoXETPFmRodeBW-Cx8npJ54SZihS_0egE_gvekuWVTBd3uGQ-tOdPbwNnydeHlxpZKZgiy7gWvxGWEuhr2hy51uFzPYLX8evkDyloVSNFJXL9VUg0BFnXmGPhMdlWLXiWp22Vq8j4Mz4ZvFTjw-AoZlCfoe-iSsltwsFq1KqEer91eCWkF9IijSVRH87WeDbaLQwCunldpDhGE2mRu0t4D3PxFLUNhU2ddeflfAaLIs_JMqOEC9k6qWE9qXuV7b4fbXekeud2NxrpjmVUzuSDkIVFw4bXgc-EtKi3PL1XhaZQrxs0_Sxwi1rYkppxj6Btc8Qtxkq78GSHUVH167NM0IsJMUoqKxHRTxb2-jc33SDoUzrsBQP3f80efeYmsOUYN0IKV-7Q-yYalrnb5wOPErINa8Gz9VRguibknt0rU5mFYCeLsAONYu4MGYoNrS7w4L-hdL67yNdwvbLh_2SPh39Glz_CpgQAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `AccountName`.**

---

### Query 25 — MCP Server / uvx Transitive Dependency Pull (DeviceProcessEvents)

**Goal:** Detect `uvx` commands that may have pulled litellm as a transitive dependency. Cursor and Claude Code MCP servers using unpinned litellm deps auto-downloaded the compromised version via `uvx`.  
**MITRE:** T1195.002, T1059.006

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Hunting query for MCP/uvx vector — broad filter on uvx commands requires environment tuning. Not all uvx invocations are malicious."
-->

```kql
// MCP server / uvx transitive dependency pull
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("uvx", "uvx.exe", "uv", "uv.exe")
    or (ProcessCommandLine has "uvx" and ProcessCommandLine has_any ("litellm", "mcp"))
| project 
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

---

### Query 26 — Git Credential and Docker Config File Access by Python (DeviceFileEvents)

**Goal:** Detect Python processes reading git credentials (`.gitconfig`, `.git-credentials`) and Docker configs (`config.json` in docker/kaniko paths). These are high-value targets in the Stage 1 credential sweep.  
**MITRE:** T1552.001, T1005

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "CredentialAccess"
title: "PyPI Supply Chain — Git/Docker Credential Access by Python"
description: "Detects Python processes reading git credentials (.gitconfig, .git-credentials) or Docker configs — high-value targets in the litellm Stage 1 credential sweep."
severity: "Medium"
impactedAssets: ["DeviceId"]
-->

```kql
// Git credential and Docker config access by Python processes
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "python", "python3", "pythonw.exe")
| where (FileName in~ (".gitconfig", ".git-credentials", "credentials") 
        and FolderPath has_any ("home", "Users"))
    or (FileName =~ "config.json" 
        and FolderPath has_any (".docker", "kaniko"))
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 26 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUUW_aMBD-Kyc_gcRC6MYeKm0SgrEirRVSs6elqjznIFcSO7Md2qilv702TgZFq7SHLW_33d33fedz_MgkL5Gds69kYaoxQ2mJF8BlBjMlNqhhquSK1jCnAmEiBBoDPxtYNjZXEnoz3JJAn_yydb2mzwbsV426SfDBOt7hEDy1-CO1CNT8lLXSyiNoUnnKn8onuM9RI5Bco7Gk5K2lEnt9-Ax8rXqjvH-oWUhymtaVLgOlJ7pyE7vuZ-ilrNoLRviAKRtAF78_BV4lj4P7UHkk2TuViNZkw6Ch0cfvDudhAvoK6EMqof38cc1VkaFecptDzs0tl40nzlXZmvxuUPu2fmhT-sjFp2fPvteP7owf5a_Io2y_osC_4ZI2Kgg8-e3cobAtTeIO31heVoMQh4V56RaYCL-kpKk6oLPWhb_1W-DNpb2Vn6qydJN8I4nu9um6wBkaoanywv_4bvMCtU3IFv6nWTbLBVzXVVU0MM05SUjrs3j0wV_5YSdxED5V6Oj-n9uVRvczStEs5CXJ2qJh5x_jASNpUW95caFq7aBRFLdWrnGLmmzjfJSYUV12Hqfc4lppnziYCyZcSUlWY4Iil-T0HOMPlozG47MojkcunYzieMxuBsy32WaGK_I7VNJXPraovyGO_ZKLPCwywItsTlhkrvKRXShjr8J7dbhmbOfmMRP3XLj3xuoadze7FxxWazHXBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 27 — IMDS Metadata Endpoint Access from Python (DeviceNetworkEvents)

**Goal:** Detect Python processes connecting to the cloud Instance Metadata Service (169.254.169.254). The malware queries IMDS to steal cloud instance credentials (AWS IAM role tokens, Azure managed identity tokens, GCP access tokens).  
**MITRE:** T1552.007, T1082

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "CredentialAccess"
title: "PyPI Supply Chain — IMDS Metadata Access from Python"
description: "Detects Python processes connecting to the cloud IMDS endpoint (169.254.169.254) to steal instance credentials — AWS IAM role tokens, Azure managed identity tokens, GCP access tokens."
severity: "Medium"
impactedAssets: ["DeviceId"]
-->

```kql
// Cloud IMDS metadata endpoint access from Python
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP == "169.254.169.254"
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "python", "python3", "pythonw.exe")
| project 
    Timestamp,
    DeviceName,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 27 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCq1TwW7aQBD9ldGeQELEpiFtkFIpgkSxVCKrOKc6qlb2gLe1d93dMcQi9Ns7BluUptyyF2tm3r73Zme8FVoWKCYimM8WMEeSqSQJdzotjdIEt0mCzsHSmgLCmjKjoTfDtUrwEWlj7M-7NWpyfTEQvyq0dYQvxGwXFzDNTZXCnrboaLGjlW9oY_0f2li_wiZDi6D0Ch0po7-TKrDXh88gV6bnZ_0j5isWhjAI4eYGYuFfXQ9H48th-43FERhoRUoSc4bWNEbuVY6P_A4s8xt6sSj3lob4grEYQBd_-DdxUvw72ByQe2-lNT8wIYg18InYvSNZlIND3DbN2m2ia-IkDI2lk8STzdv4bC_n6lNTFFKnX5Q-C-Ghm0pTw8JztVWOM3SJVWUzgHfZFZmjpUhR3qxeWIcBLKqyzGuYZlJpiKuR51_Cqc5b-o7ovd0tLfIy66QO9FzpitCJyZU3EEyDdi3zB1NZTvlDrzWwwDVaRTWrF5iqquicTSXhytimMLWYsoCS-cEJQwpFFiNMMq1Yjxm_icgfj0dDz_vI5cj3Po3E80A016ie4VI1kzK6QW7bbFSXzRvOZZLxREUHDtJ7hXnKyK14MO4wy4k4rpvYcT_u1jnk_5Vshbvn3R-CF3-7DQQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 28 — v1.82.7-Specific: proxy_server.py Modification or p.py Drop (DeviceFileEvents)

**Goal:** Detect artifacts specific to v1.82.7: modification of `proxy_server.py` (where the payload was injected) or creation of `p.py` (the dropped secondary script). These are distinct from the v1.82.8 .pth attack.  
**MITRE:** T1195.002, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "Execution"
title: "PyPI Supply Chain — v1.82.7 proxy_server.py / p.py Artifacts"
description: "Detects v1.82.7-specific artifacts: modification of proxy_server.py (payload injection point) or creation of p.py (dropped secondary script). Distinct from the v1.82.8 .pth attack vector."
severity: "High"
impactedAssets: ["DeviceId"]
-->

```kql
// v1.82.7 specific artifacts
DeviceFileEvents
| where Timestamp > ago(30d)
| where (FileName =~ "p.py" and FolderPath has_any ("litellm", "site-packages", "temp", "tmp"))
    or (FileName =~ "proxy_server.py" and FolderPath has "litellm" 
        and ActionType == "FileModified")
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    SHA256,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 28 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUwY7aMBD9lZFPILGQoEK7SFsJwSKQygqJ3JoVspyBuE1s13Yo0ZZ-e8dNWFra6_rkeZ557409yQtTvEQ2Yce4_2HYf3-3NSjkXooJGKtP9c6hPaLtmxrWOgsH3EutQFswAZxbbaAzx6MUuJAFPh5ReddlPfatQlsnePJEPhhAyw-u5Qduvdxz4V2qbstT9QO-52gRpDqgC4I7L0vsdOEj8IPuxHn3mtMJhU_UBTz8hJQFWykDrjJY6CJDu-E-h5y7HVc1dFJWSI9FUaasR9mOgjvDxVdOQg3ksTTtLmy6JAW0qONbpb8v6L-i8IceNERhhcSpCI0ltSG6B8oL5M0dY0ayoUFS-ILCt4UJXYHzvDS9Jm6uLfhpgStjC1z8XsJXay2wXU6Ho3EbrJT0kl5XHTZWC3Tupvqf85kuS2rkk1RI722rAufohJUmuHiLkeIFWp9IX4SB3dSbFWwrY4oaZjmXCtJqGMXvXiftVmzQ0E8vc3chfGPTe4v0KShRr9RaqsqjY5Nx1GNSeaLkxVJXlqC4H7V-tkhC0tdkJpeH_GJzxj0etA3w4wlF9dtvj5XSW0xQ5EqSDBF9Zkkc34_6UTSk4ySORve0H7PnHiNLxDvHvQxPqVXIfmnRMDVEveYib96zgVfZQmKRUeYLW2rnn5q_xXX02JlacVPnkD50bys8P59_AUzuTVhVBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 29 — Shell History and Package Manager Config Access by Python (DeviceFileEvents)

**Goal:** Detect Python processes accessing shell history files and package manager configs. The malware harvests `.bash_history`, `.zsh_history`, `.mysql_history`, `.psql_history`, `.npmrc`, `.vault-token`, `.netrc`, `.my.cnf`, `.pgpass`, and `.mongorc.js` for credentials and operational intelligence.  
**MITRE:** T1552.001, T1005, T1083

<!-- cd-metadata
cd_ready: true
schedule: "1h"
category: "CredentialAccess"
title: "PyPI Supply Chain — Shell History and Config Harvesting by Python"
description: "Detects Python processes reading shell history files (.bash_history, .zsh_history) and package manager configs (.npmrc, .vault-token, .pgpass) — credential and operational intelligence harvesting from the litellm payload."
severity: "Medium"
impactedAssets: ["DeviceId"]
-->

```kql
// Shell history and package manager config harvesting
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("python.exe", "python3.exe", "python", "python3", "pythonw.exe")
| where FileName in~ (
    ".bash_history", ".zsh_history", ".mysql_history", ".psql_history", ".rediscli_history",
    ".npmrc", ".vault-token", ".netrc", ".my.cnf", ".pgpass", ".mongorc.js"
    )
| project 
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 29 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUUW_aMBD-K5afQGJp0o5p6sMkBKtAGlUk8rZUlesciVvHTm2HNmP0t-_cJMBAfdvyYvm78_fd-b54SxUrgV7TVQFSkrmwTpuGMJWRmPEnlgNZMoWLIVOt1iInE87BWvLQkLhxhVZkMION4HAjJHzfgHJ2SEf0uQbTJPDqkPrigrTsxRF71bGXHTtv2QtmNmCdUHmqTnlT9Zu8FGCAYNgnaXXvRAmDIflGWK4HUTE85CyUcIJ5pthoX7InusVm8fQbGaS0ei8_gFdI6Yj0-6tT4K_g8ealzTySPFFQBL-UBg_MFvdd7y1B8OsMKRv7LE-w6hwykAnLpTiC9zqqKg3v8jaslu6T00_QNRAocPto2QRcrXuVvGLW9hGtcm148IhAS_zeX2X0I3BHWijBS7eOlVWn3Q7Kd94BE-6HkzRVD_Q302-1zMDEzBUd8OGwPopPdYnOyX4IBeg2U0uYgeVGVF7439uZSTAuEU76XyVu4gVZ1VUlGzItmFAkrS_D6DM5F-1E5ntXH4R61v9a99oA_omKNwu1FKp2YOn1l3BEhXJgNkzOdW0QioKwq2YFGzDCNVhKiVary77MKXOAzvCBKZoQBQSTbRGYUgpnIAFeKIF6yPiTJtF4fBmEYYThJArDcbt-vaJ3I-qPu2YGa-EHq5U_se1QbxtUWTJetNNt4UV2I0BmmLmlc23dbftuHbxHd9iXnVgL-Og4U8PubvcHCFXvJd8EAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 30 — TeamPCP Full Campaign C2 Infrastructure (DeviceNetworkEvents)

**Goal:** Detect network connections to ANY TeamPCP C2 infrastructure across the entire campaign — Trivy, Checkmarx KICS, and LiteLLM compromises. This is the broadest IoC sweep; covers domains and IPs from Microsoft's attribution analysis.  
**MITRE:** T1071.001, T1041, T1568  
**Source:** [Microsoft Defender — Trivy Supply Chain Detection](https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/)

```kql
// TeamPCP full campaign C2 infrastructure — all compromises
let TeamPCP_C2_Domains = dynamic([
    "models.litellm.cloud",                              // LiteLLM v1.82.8 C2
    "checkmarx.zone",                                     // LiteLLM v1.82.7 + Checkmarx KICS C2
    "scan.aquasecurtiy.org",                               // Trivy C2 (typosquat of aquasecurity)
    "plug-tab-protective-relay.trycloudflare.com",         // Trivy C2 — Cloudflare Tunnel
    "tdtqy-oyaaa-aaaae-af2dq-cai.raw.icp0.io"             // Trivy C2 — ICP canister
]);
let TeamPCP_C2_IPs = dynamic([
    "45.148.10.212"                                        // Trivy C2 IP
]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (TeamPCP_C2_Domains)
    or RemoteIP in (TeamPCP_C2_IPs)
| project
    Timestamp,
    DeviceName,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    ActionType
| order by Timestamp desc
```

---

### Query 31 — Compromised Trivy Versions in Software Inventory (DeviceTvmSoftwareInventory)

**Goal:** Identify devices with compromised Trivy binary versions (v0.69.4, v0.69.5, v0.69.6) installed. These versions were backdoored by TeamPCP with the same credential-stealing payload used in the LiteLLM compromise. Affected organizations should treat any device running these versions as potentially compromised.  
**MITRE:** T1195.001  
**Source:** [Microsoft Defender — Trivy Supply Chain Detection](https://www.microsoft.com/en-us/security/blog/2026/03/24/detecting-investigating-defending-against-trivy-supply-chain-compromise/)

```kql
// Compromised Trivy versions in software inventory
DeviceTvmSoftwareInventory
| where SoftwareName has "trivy"
| where SoftwareVersion in ("0.69.4", "0.69.5", "0.69.6")
| project
    DeviceName,
    DeviceId,
    SoftwareName,
    SoftwareVersion,
    OSPlatform
| order by DeviceName asc
```

---

### Query 32 — TeamPCP DNS Lookups Across Full Campaign (DeviceEvents)

**Goal:** Detect DNS resolution attempts for all TeamPCP C2 domains. DNS queries may appear even when network connections are blocked by firewall/proxy, providing evidence of compromise even without successful C2 contact.  
**MITRE:** T1071.001, T1568

```kql
// TeamPCP campaign DNS lookups (all compromises)
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "DnsQueryResponse"
| where AdditionalFields has_any (
    "models.litellm.cloud",
    "checkmarx.zone",
    "scan.aquasecurtiy.org",
    "plug-tab-protective-relay.trycloudflare.com",
    "tdtqy-oyaaa-aaaae-af2dq-cai.raw.icp0.io"
    )
| extend DnsQuery = tostring(parse_json(AdditionalFields).DnsQueryString)
| project
    Timestamp,
    DeviceName,
    DnsQuery,
    AdditionalFields
| order by Timestamp desc
```

---

## Triage Playbook

If any of the above queries return positive results:

### Immediate Actions (CRITICAL)

1. **Isolate affected device** via MDE device isolation
2. **Identify installed version**: On affected system run `pip show litellm` — if version is 1.82.7 or 1.82.8, treat as confirmed compromise
3. **Check for .pth file**: Search for `litellm_init.pth` in Python site-packages directories
4. **Check for persistence**: Look for `~/.config/sysmon/sysmon.py` and `~/.config/systemd/user/sysmon.service` (may be 0 bytes if write was interrupted)
5. **Purge package manager caches**: `rm -rf ~/.cache/uv` and `pip cache purge` — the compromised package persists in cache and **re-infects on next IDE/tool launch** (confirmed: patient zero was re-infected when reopening Cursor)
6. **Kill all Python processes** before further investigation: `killall python3` / `taskkill /IM python.exe /F` — the fork bomb may still be running
7. **Rotate ALL secrets** accessible from that device: API keys, SSH keys, cloud credentials, K8s tokens, DB passwords, environment variables, git creds, Docker registry tokens

### Investigation Steps

1. **Scope impact**: Run Query 2 to find all pip activity on the affected device
2. **Check C2 traffic**: Run Query 30 (full TeamPCP campaign sweep) first, then Queries 5 + 6 (v1.82.8 C2) AND Queries 19 + 20 (v1.82.7 C2) to confirm exfiltration attempts
3. **Persistence check**: Run Queries 21 + 22 to detect installed backdoors
4. **Fork bomb evidence**: Run Query 24 — if Python process counts spiked, device was affected by the .pth bug
5. **Credential file access**: Run Queries 11 + 26 + 29 to check what secrets were accessed
6. **K8s lateral movement**: If K8s environment, run Query 23 for secret enumeration and privileged pod deployment
7. **Cloud credential theft**: Run Query 27 for IMDS metadata access
8. **Timeline correlation**: Run Query 14 to trace pip install → network activity chain
9. **Lateral movement risk**: Check if stolen credentials were used elsewhere (pivot to user-investigation or authentication-tracing skills)
10. **Trivy exposure**: Run Query 31 to check if any devices have compromised Trivy versions (v0.69.4–v0.69.6) installed — same TeamPCP payload as LiteLLM

### Evidence Preservation

- Export `DeviceProcessEvents` for affected device/timeframe
- Capture DNS logs around the compromise window
- Preserve network connection logs showing C2 communication to `models.litellm[.]cloud`, `checkmarx[.]zone`, `scan.aquasecurtiy[.]org`, `plug-tab-protective-relay.trycloudflare.com`, and `tdtqy-oyaaa-aaaae-af2dq-cai.raw.icp0.io`
- Check for persistence artifacts: `~/.config/sysmon/` directory, systemd user services
- If K8s: enumerate `node-setup-*` pods in `kube-system` namespace
- Document all rotated credentials and rotation timestamps

---

## Mitigations & Guidance

### 1. MCP Architecture: Vendor-Hosted vs Self-Built

The litellm attack directly illustrates the risk of self-hosted MCP servers with transitive Python dependencies. Cursor and Claude Code users running MCP servers via `uvx` with unpinned litellm deps auto-downloaded the compromised version — the MCP server itself became the attack vector.

| Risk | Self-Built MCP | Vendor-Hosted MCP |
|------|---------------|-------------------|
| PyPI supply chain | 🔴 Full exposure — you own the dependency tree | ✅ Not applicable — no user-managed Python |
| Dependency management | 🔴 Your team patches, pins, audits | ✅ Vendor owns patching and SBOMs |
| .pth startup hooks | 🔴 Python runtime risk on every install | ✅ No local Python interpreter needed |
| Credential exposure | 🔴 API keys, secrets in `.env` files and env vars — prime exfil targets | 🟢 OAuth / Entra ID auth — no stored credentials on disk |
| Patching cadence | 🟠 Depends on your CI/CD | ✅ Vendor SLA |
| Incident response | 🔴 Your team scopes and remediates | 🟢 Shared responsibility with vendor |
| Customizability | 🟢 Fully customizable | 🟡 Limited to vendor's API surface |

**Key point:** Microsoft-hosted MCP servers (Sentinel, Graph, Azure, KQL Search, Learn) have zero user-managed Python dependencies. You consume a service endpoint — Microsoft owns the supply chain. For most security tooling use cases, this eliminates an entire threat class without meaningful functionality loss.

**Authentication model:** Microsoft-hosted MCP servers authenticate via OAuth / Entra ID — there are no API keys, secrets, or tokens stored on disk. Compare this to self-built MCP servers that typically require stored credentials (API keys in `.env` files, service account JSON files, connection strings in environment variables) — exactly the artifacts this malware was designed to harvest. With OAuth, there is nothing for a credential stealer to exfiltrate from the local filesystem.

### 2. Dependency Pinning and Lock Files

88% of the 2,337 packages that depend on litellm had version specs that accepted the malicious release. CI/CD pipelines pulling `latest` got compromised within minutes.

**Mitigations:**
- **Pin exact versions**: `litellm==1.82.6` not `litellm>=1.80`
- **Use lock files** (`pip-compile`, `poetry.lock`, `uv.lock`) that capture the full dependency graph with hashes
- **Verify hashes**: `pip install --require-hashes -r requirements.txt`
- **Private PyPI mirrors** with approval gates (Azure Artifacts, Artifactory) — the 46-minute window between upload and quarantine is enough to poison a cache
- **Artifact signing**: PyPI now supports Sigstore attestations — verify them in pipelines

### 3. Python Runtime Hardening

The `.pth` file executes code on ANY Python interpreter startup — not just litellm imports. Most organizations don't monitor `site-packages` directories.

**Mitigations:**
- **Audit `.pth` files**: `find / -name "*.pth" -exec grep -l "import" {} \;` — legitimate `.pth` files rarely contain `import` statements
- **Set `PYTHONNOUSERSITE=1`** in production to prevent user site-packages from loading
- **Container isolation**: Run Python workloads in minimal containers (distroless/Alpine) with read-only filesystems — the malware writes to `~/.config/sysmon/` which fails on read-only
- **Monitor Python process counts**: The .pth fork bomb bug created hundreds of processes per minute (Query 24 detects this)

### 4. Credential Hygiene (Blast Radius Reduction)

Even if the malware executes, limit what it can steal:

| Mitigation | What It Prevents |
|------------|-----------------|
| **Managed identities** instead of stored credentials | Env var harvesting finds nothing — no `AWS_SECRET_ACCESS_KEY` on disk |
| **Workload Identity Federation** (Azure/AWS/GCP) | No long-lived tokens on disk to exfiltrate |
| **Secret managers** (Key Vault, AWS Secrets Manager) | Secrets fetched at runtime, never written to `.env` files |
| **Short-lived tokens** (< 1 hour) | Stolen tokens expire before attacker can use them |
| **K8s bound service account tokens** | Default tokens are cluster-wide — bound tokens scope to namespace/audience |
| **SSH certificate-based auth** | No `id_rsa` private key to steal — certs expire automatically |
| **Git Credential Manager** over `.git-credentials` | No plaintext credentials on disk |
| **Docker credential helpers** over `~/.docker/config.json` | No plaintext registry tokens |

**Principle:** *Assume the workstation will eventually be compromised. When the malware runs `cat ~/.aws/credentials`, does it find anything?*

### 5. CI/CD Pipeline Hardening

46,996 downloads in 46 minutes — most were automated pipelines, not humans.

- **Never `pip install` without a lock file** in production builds (Query 15 hunts for this)
- **Use `--no-deps`** when you control the dependency tree and install deps from your lock file
- **Separate build and runtime environments** — build containers should never have access to production secrets, K8s tokens, or cloud credentials
- **Network segmentation** — build environments should have restricted egress (allow PyPI/npm registries, deny everything else)
- **Ephemeral build agents** — destroy after each build, preventing persistence mechanisms from surviving

### 6. Detection Requirements

What to have in place BEFORE the next supply chain attack:

| Capability | Purpose | Coverage |
|------------|---------|----------|
| **MDE on developer workstations** | Process, file, network telemetry | Queries 1–29 in this pack |
| **DNS logging** (ASIM-normalized) | C2 domain resolution detection | Queries 6, 7, 8, 18, 19 |
| **Process command line auditing** | `pip install`, `uvx`, `kubectl` with full arguments | Queries 1, 2, 15, 23, 25 |
| **File integrity monitoring on `site-packages/`** | `.pth` file creation alerts | Queries 3, 4 |
| **Network monitoring for Python outbound** | Unusual POST destinations | Queries 5, 9, 20, 27 |
| **Container/K8s audit logging** | Privileged pod creation, secret enumeration | Query 23 |

### 7. The "46-Minute Window" Problem

The malicious version was live for 46 minutes before PyPI quarantined it. 46,996 downloads occurred. No scanner, advisory, or security tool caught it in time.

**Implications:**
- **Reactive security** (CVE scanning, advisory monitoring) is insufficient for supply chain attacks — the advisory comes *after* the damage
- **Proactive controls** (pinning, lock files, private mirrors, managed identities) are the only reliable preventive defense
- **Detection in depth** (this query pack) provides the forensic capability to scope impact after the fact
- **Vendor-hosted services** remove this entire attack class from your threat model for that component
