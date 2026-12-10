# Storm-1175 / Medusa Ransomware — Threat Hunting Campaign

**Created:** 2026-04-07  
**Platform:** Both  
**Tables:** DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceRegistryEvents, DeviceTvmSoftwareVulnerabilities, AlertInfo, AlertEvidence  
**Keywords:** Storm-1175, Medusa ransomware, Gaze.exe, SimpleHelp, AnyDesk, Rclone, Bandizip, PDQ Deploy, PsExec, Impacket, wmiexec, smbexec, Cloudflare tunnel, LSASS, WDigest, NTDS.dit, SAM, web shell, RMM tools, credential theft, lateral movement, defense evasion, data exfiltration, nanodump, pypykatz, Veeam  
**MITRE:** T1190, T1059.001, T1136.001, T1098, T1021.001, T1021.002, T1219, T1003.001, T1003.002, T1003.003, T1112, T1562.001, T1486, T1567, T1572, T1048, T1569.002, T1072, T1036.005  
**Domains:** endpoint, exposure  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Microsoft Security Blog — Storm-1175 focuses gaze on vulnerable web-facing assets in high-tempo Medusa ransomware operations](https://www.microsoft.com/en-us/security/blog/2026/04/06/storm-1175-focuses-gaze-on-vulnerable-web-facing-assets-in-high-tempo-medusa-ransomware-operations/)

---

## Threat Overview

**Storm-1175** is a financially motivated cybercriminal actor operating high-velocity Medusa ransomware campaigns. Key characteristics:

- **Initial access** via N-day (and occasionally 0-day) exploitation of web-facing applications
- **Time-to-ransomware** as short as 24 hours, typically 5–6 days
- **Target sectors:** Healthcare, education, professional services, finance (AU, UK, US)
- **Key tools:** SimpleHelp, AnyDesk, PsExec, Impacket, PDQ Deployer, Rclone, Bandizip, Cloudflare tunnels, Mimikatz
- **Ransomware variant:** Medusa (Gaze.exe), deployed via PDQ Deployer or Group Policy

### Attack Chain Summary

```
Exploitation → Web Shell/RAT → New Admin Account → RMM Install / Cloudflare Tunnel
    → PsExec/RDP Lateral Movement → LSASS/NTDS.dit Credential Theft
    → Defender Tampering → Rclone Exfiltration → Medusa Ransomware (PDQ/GPO)
```

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [SHA-256 File Hash IOC Hunt](#query-1-sha-256-file-hash-ioc-hunt) | Investigation | `DeviceFileEvents` + multi |
| 2 | [C2 IP Address IOC Hunt](#query-2-c2-ip-address-ioc-hunt) | Investigation | `DeviceNetworkEvents` |
| 3 | [RMM Tool Installation/Execution Detection](#query-3-rmm-tool-installationexecution-detection) | Detection | `DeviceProcessEvents` + `PDQInventory` |
| 4 | [AnyDesk Safe Mode Persistence](#query-4-anydesk-safe-mode-persistence) | Investigation | `DeviceProcessEvents` |
| 5 | [New Local Admin Account Creation](#query-5-new-local-admin-account-creation) | Investigation | `DeviceProcessEvents` |
| 6 | [Cloudflare Tunnel Masquerading or Execution](#query-6-cloudflare-tunnel-masquerading-or-execution) | Investigation | `DeviceProcessEvents` |
| 7 | [WDigest Credential Caching Registry Modification](#query-7-wdigest-credential-caching-registry-modification) | Investigation | `DeviceRegistryEvents` |
| 8 | [LSASS Credential Dumping Detection](#query-8-lsass-credential-dumping-detection) | Detection | `DeviceProcessEvents` |
| 9 | [NTDS.dit / SAM Database Access](#query-9-ntdsdit--sam-database-access) | Investigation | `DeviceProcessEvents` |
| 10 | [Defender Antivirus Tampering (Registry)](#query-10-defender-antivirus-tampering-registry) | Investigation | `DeviceRegistryEvents` |
| 11 | [PowerShell AV Exclusion / Encoded Commands](#query-11-powershell-av-exclusion--encoded-commands) | Investigation | `DeviceProcessEvents` |
| 12 | [Rclone / Bandizip Data Exfiltration Tools](#query-12-rclone--bandizip-data-exfiltration-tools) | Investigation | `DeviceProcessEvents` |
| 13 | [PsExec / Impacket Lateral Movement](#query-13-psexec--impacket-lateral-movement) | Investigation | `DeviceProcessEvents` |
| 14 | [RDP Firewall Modification](#query-14-rdp-firewall-modification) | Investigation | `DeviceProcessEvents` |
| 15 | [Medusa Ransomware File Artifacts](#query-15-medusa-ransomware-file-artifacts) | Investigation | `DeviceFileEvents` |
| 16 | [Web Shell Creation on Web Servers](#query-16-web-shell-creation-on-web-servers) | Investigation | `DeviceFileEvents` |
| 17 | [Vulnerability Exposure Assessment](#query-17-vulnerability-exposure-assessment) | Posture | `DeviceTvmSoftwareVulnerabilities` |
| 18 | [Correlated Defender Alerts for Storm-1175 TTPs](#query-18-correlated-defender-alerts-for-storm-1175-ttps) | Detection | `AlertInfo` |
| 19 | [Veeam Backup Credential Recovery](#query-19-veeam-backup-credential-recovery) | Investigation | `DeviceProcessEvents` |
| 20 | [PDQ Deploy Weaponized for Payload Delivery](#query-20-pdq-deploy-weaponized-for-payload-delivery) | Investigation | `DeviceProcessEvents` + `PDQInventory` |


## IOCs (2026 Campaign)

| Indicator | Type | Description | First Seen | Last Seen |
|-----------|------|-------------|------------|-----------|
| `0cefeb6210b7103fd32b996beff518c9b6e1691a97bb1cda7f5fb57905c4be96` | SHA-256 | Gaze.exe (Medusa Ransomware) | 2026-03-01 | 2026-03-01 |
| `9632d7e4a87ec12fdd05ed3532f7564526016b78972b2cd49a610354d672523c` | SHA-256 | lsp.exe (Rclone) | 2024-04-01 | 2026-02-18 |
| `e57ba1a4e323094ca9d747bfb3304bd12f3ea3be5e2ee785a3e656c3ab1e8086` | SHA-256 | main.exe (SimpleHelp) | 2026-01-15 | 2026-01-15 |
| `5ba7de7d5115789b952d9b1c6cff440c9128f438de933ff9044a68fff8496d19` | SHA-256 | moon.exe (SimpleHelp) | 2025-09-15 | 2025-09-22 |
| `185.135.86[.]149` | IP | SimpleHelp C2 | 2024-02-23 | 2026-03-15 |
| `134.195.91[.]224` | IP | SimpleHelp C2 | 2024-02-23 | 2026-02-26 |
| `85.155.186[.]121` | IP | SimpleHelp C2 | 2024-02-23 | 2026-02-12 |

### Exploited CVEs

| CVE | Product | Year |
|-----|---------|------|
| CVE-2023-21529 | Microsoft Exchange | 2023 |
| CVE-2023-27350, CVE-2023-27351 | PaperCut | 2023 |
| CVE-2023-46805, CVE-2024-21887 | Ivanti Connect Secure | 2023–2024 |
| CVE-2024-1708, CVE-2024-1709 | ConnectWise ScreenConnect | 2024 |
| CVE-2024-27198, CVE-2024-27199 | JetBrains TeamCity | 2024 |
| CVE-2024-57726, CVE-2024-57727, CVE-2024-57728 | SimpleHelp | 2024 |
| CVE-2025-31161 | CrushFTP | 2025 |
| CVE-2025-10035 | GoAnywhere MFT | 2025 |
| CVE-2025-52691, CVE-2026-23760 | SmarterMail | 2025–2026 |
| CVE-2026-1731 | BeyondTrust | 2026 |

---

## Hunting Queries

---

### Query 1: SHA-256 File Hash IOC Hunt

**MITRE:** Multiple | **Tactic:** All Phases | **Tool:** Advanced Hunting  
**Tuning:** Direct IOC match — no false positives expected.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: File Hash IOC Hunt"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1486", "T1219", "T1567"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 / Medusa Ransomware - SHA-256 IOC Hunt (files + processes)
let Storm1175_Hashes = dynamic([
    "0cefeb6210b7103fd32b996beff518c9b6e1691a97bb1cda7f5fb57905c4be96", // Gaze.exe (Medusa)
    "9632d7e4a87ec12fdd05ed3532f7564526016b78972b2cd49a610354d672523c", // lsp.exe (Rclone)
    "e57ba1a4e323094ca9d747bfb3304bd12f3ea3be5e2ee785a3e656c3ab1e8086", // main.exe (SimpleHelp)
    "5ba7de7d5115789b952d9b1c6cff440c9128f438de933ff9044a68fff8496d19"  // moon.exe (SimpleHelp)
]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 in (Storm1175_Hashes)
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, ActionType,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWUXW_bNhSG_wqhKxtVGvFbzLACQbLOBpqtSHxXBwU_Dm0OEqVJdFovy38fFdsJthXophsJh0fP-_LopR6LqFsoLoq7xeUZ4QK9Dw2ghR63aPnrFVrsYirK4vcdDPsVfE258fwc3aVuaM8wlhydoxtwu1GjWx3Hrv2iB0Bn6AQ7IdDMZ-yI3qB-6CyMI4zzdWwgHVAT6fOkmVt-RG6fLQU7-7SOKF_rorLgwQiCKyNxRb2jxCglDHjPcW2VEYCFwlpJY7B1WnruDZeq4pYZUGJdlCi7_ln_AW_hK6DZwfL8xFeCEieB6VqCxcQ7V3FwlFPiJReME1FhYWStJDHEOqa0yDY4c0ISTqg98puxP-BvbdNFeMEDl0ZjzYASWilmtXKSSeMNpRUzLgtS0NQABwIga64pCC4s1QZDXdUn-60O8cC_C23fwAKa_kWDGy0dSMcx5tmoUZw4lYchrPeMVVZhUntGaweKUu9VxZgWtfe-Zko4rNYFetboum9p3M9_WMddDF1E1_AQLEwh-ekBYhrLY-Xj4bv-vbhs9QY-dNodyuv4J_qyhZyQEDcwpsz7nEILszl6h_SmmxG2nb825RBNGQoxu_lHSp67cpR-A5vQKiPGpNv-JPtLTnT5HOTjU9c4GD7qtC2P0BJd2kl-te-hPMxwGUMKOmVnx628vv-vpauubXV0H0LMq7fQd0NaupdNu3xghl0D1zDaIfSTzvfOl25gSKuQGvhPnf-D7AfIhzfa_TLehLhLMBYXOCeiLEJMMDzoZtHthlwk7G11xN_BAwwh7TN7Gzbbk-qVTrDphqm8bHttJ3wb0gArsNsYskzGfCpWmNUiL60wwer5zoUs7ssiRyBDr8GHaZ5dnLofj9XpQ2TujbbbPNTi1Lx07wM0Lnc-Fi_TvXh9fMrbGC_z7yT_mNKwg6f7p78AXTrfaNEEAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 2: C2 IP Address IOC Hunt

**MITRE:** T1219 | **Tactic:** Command and Control | **Tool:** Advanced Hunting  
**Tuning:** Direct IOC match across network connections.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: C2 IP IOC Hunt"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1219"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 / Medusa - C2 IP IOC Hunt
let Storm1175_C2_IPs = dynamic([
    "185.135.86.149",  // SimpleHelp C2
    "134.195.91.224",  // SimpleHelp C2
    "85.155.186.121"   // SimpleHelp C2
]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (Storm1175_C2_IPs)
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ActionType, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCo2TUWvbMBCA_8qhpwRcp3adrcnYIDgrMaxbWL2nOgRjX2NtsuRJ53Qhy3_fuYlT2EY3g0CcPn2nO8l7ofMaxVTEISRLmJWlRecg-RTDotUkPPG9RbtL8QcxNBrBHRlbXwTB6zGM4BbL1uVwAcfd_a5MK6Qj2YHrOFwnSwdvodxxNlkM7jMN_GUiuB77wdXYv37lB9EkEx5Al0PWjcIFqobFZ_Qq8oPJ2J8EfhhGL6KddMyjs4ZBJuBv6Gr4JtNz3MoCPyI9Gvvt_RY1uUz_hMcKLYLUG3QkjV6TrHEwhHeQb8wgjKrhM_QZa0PIxUsNg99LfuIaa75iQZCyxFFeNx6c0nLnvbOgny2NpX7-xSrvWFSiJcmc-EhLawq-ohupToI_lmJT17kuP0jNq7OiqyDdNU-pGpYnZX-ApOT7ta3CObrCyqYjX3oKuUJLqSSF_6T-0_hgkd-XLnaJvpW6JXRiGkTRpSekJrTbXC1MazkYRv7lSX2HW7SSduyt5KbqM8Y54cbYLnxqwEyXsdFkjWKmlmQxxaLSkjOy8V6k_DgmYuUJvnb2zfFBdq00ulvdn6Jd51h5mxcV91P0cFLeSFQlk3txbub0eXrgCtzMOeTfhmyLh9XhF8alBbNrAwAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 3: RMM Tool Installation/Execution Detection

**MITRE:** T1219 | **Tactic:** Persistence, Command and Control | **Tool:** Advanced Hunting  
**Tuning:** Refined to match on process file names only (not command lines) to avoid false positives from unrelated processes mentioning RMM tool names. AnyDesk Safe Mode persistence pattern added as separate detection.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: RMM Tool Execution"
frequency: "24h"
lookback: "24h"
severity: "medium"
mitre: ["T1219"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: RMM Tool Installation / Execution
// Detects execution of RMM tools commonly used by Storm-1175
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ (
    // Atera
    "AteraAgent.exe", "AteraSetupWizard.msi",
    // Level RMM
    "level-windows-amd64.exe", "level.exe",
    // N-able
    "BASupSrvc.exe",
    // DWAgent
    "dwagent.exe", "dwagsvc.exe",
    // MeshAgent
    "MeshAgent.exe",
    // ConnectWise ScreenConnect
    "ScreenConnect.ClientService.exe", "ScreenConnect.WindowsClient.exe",
    // AnyDesk
    "AnyDesk.exe",
    // SimpleHelp
    "SimpleHelp.exe", "SimpleService.exe",
    // PDQ Deployer
    "PDQDeploy.exe", "PDQDeployRunner.exe", "PDQInventory.exe"
)
| summarize Count = count(),
    Devices = make_set(DeviceName, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Accounts = make_set(AccountName, 10),
    arg_max(Timestamp, ReportId, DeviceId, DeviceName)
    by FileName, FolderPath
| order by Count desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1UXW_aMBT9K5afQApQENs0pE1iUFSkUtEmEg9LVbnJLVj1R2Y70LTrfvtuPmnoXlZesM8995wb-16_UMUk0Am9Wa1IoLUgS2UdE4I5rtXg_AmiNF-ROTiI8hX16K8UTBbAk8O8wYD4ThvZGw6_fCJBsJ6Qf0qRAWnEQoVZpaAl0FjohyLVYaolkZZSK5GR1EJM7rM3LqGaw55HsDY6AmvP96CcDdVvctiBAcLVFmwueOe4hE6XfCdsqzuj8a57JC24gCv8cmT_IZ1QEfxhUVMHhpW7kBab6RbV-1hkSL0a88GlyYY_MxP3peUYaQQuYQ8i_4xaRORA78BVrA-2x2T8eXxUK4LVtpG46rF7AXX-j6mfJr7ZR6e0-aYorebFB9auNAfs-7QV2F0rsQFOmTOtFN7QhlsgfmQAVIXUmS2wPxMcRXww-dUcy2iTNuU5lNxTw6nK5mAfm-Mvt6csn8tEwAWIpKmjQd7YFli7mkZiPb_G9kuEzsDUIoiV0FGjgW5SrN60AkuVd502FT1URW_ZVEpm-DPg4aXKkW_Yxvjf6VbeZd9axCV7hDsLrlNCeSt6ZHRWExfcWDxLUDmVq06AnYyzJJOacMmOcfb0Pj6NCueWVYWVXsPGi5ntXUvDIzeQaOOWsVdVfFzlyd0yD2eyniKPLLSIwayZ2-H7YFIBeHWR4UnxYvzf68IEGBdwJ-AjiR_3fTCAD5uKsqVacZU6sHQyHI_PPMoVTv2eiQudGgRH4_5Z5ebjABvuMrSSEPNU1mXMmIMttgcGZviSMRVPVYxT4IwWyJHcGQgg2imOnqj5kwbD0fArvfUo9hUqzuGBK56XlkdfKjTIkvxUVizacQW0Ji_jBQcRI_OF1jeGtGb5it9gpxabgE6cSeH19vUvnGGq3_kFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 4: AnyDesk Safe Mode Persistence

**MITRE:** T1219, T1547 | **Tactic:** Persistence | **Tool:** Advanced Hunting  
**Tuning:** Specifically targets AnyDesk being registered as a Safe Mode service — a technique used by ransomware operators to persist even when the system is booted into Safe Mode.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: AnyDesk Safe Mode Persistence"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1219", "T1547"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: AnyDesk / RMM Safe Mode Persistence
// Detects registration of RMM tools as Safe Mode services via registry
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "reg.exe"
| where ProcessCommandLine has "SafeBoot"
    and ProcessCommandLine has_any ("AnyDesk", "ScreenConnect", "SimpleHelp", 
        "MeshAgent", "DWAgent", "Atera", "Level")
| project Timestamp, DeviceName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVTUWvbMBD-K4eeUvCaOqSUBTbwkpUG6hEawx7mUoR9sbXZJ0-Ss5o0--07JfbSsQ46PUl33313991pJ0jWKGYiom6B9hus5QYh1jnCCo1V1iFlKALxvUXTJfjoGDsew9ppU78Jw6tLSJLVDIbwMdzF8cskKXHcAh1mzoLBgs1GOqUJ9OYQ5bSuLEj7LNyi2aoMLWyVHGK6lBborSuj2WU_bpGcTekJfpRoEBQVaD3vg1M1js7gPchCjybT8uwEulYVfuLO4d1PSAUzn-MjpuIE6Mnnuq4l5beKEEouLRW-uA9aOw8GPuz9B_hBUgejdJA2FYEPzwwizTUR69CbVN1UeINVc3gfWP1JRYy2jApu7whcfH72iBwaebze4harVBzaa4z-ysyQcO_WyboJ4KiW7zZ4odIAoizTLbkD4Jh9Scopng0VPX6QK_jb9QfVHTbauGU-JF3mvDqmrZAFyIxq_FhesWyyQuMS5Sp8Lfj_-DcGeZ8p65YUK2odWjELp9OLQChiWbeyutGtYeNken7RZ1izyEa5julLVZRD4rl0WGjjzb0SEeU8Xmd0xZhaOYMJZiUpzsiMX0QSTsK37ErCy-mVuA8Ej5R5F7hRXltNHrXrrUnXeA1imZUssBjAy_xaYZUzcid-Kz07XffciY2sRf6uzrS4v9__AnPMP3XqAwAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 5: New Local Admin Account Creation

**MITRE:** T1136.001 | **Tactic:** Persistence, Privilege Escalation | **Tool:** Advanced Hunting  
**Tuning:** Targets `net.exe`/`net1.exe` with `/add` for user creation AND localgroup administrator additions. High-fidelity for detecting the specific Storm-1175 pattern of creating backdoor admin accounts.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Local Admin Account Creation"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1136.001", "T1098"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: New Local Admin Account Creation via net commands
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("net.exe", "net1.exe")
| where (ProcessCommandLine has "user" and ProcessCommandLine has "/add")
    or (ProcessCommandLine has "localgroup" and ProcessCommandLine has "administrators"
        and ProcessCommandLine has "/add")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWT7WvbMBDG_5VDn1LwkpixDvJhEJKVBdoSVn-byxDy1b5hS97pnDak2d--c16ajb201Sfr9Oj3SI_OG-Ntg2ZirvEeLoOzNUyLhjxMnQudF5gxWqHgTWK-d8jrDB9E5aMR3Ejg5k2avn8HWbacwHMEWJEFjwIuNI31Rcz9HFfkcMnBYYwfV-hFi49wXyEjkC8x9hu_CjU4OIMPYMswSKuzk-aCarzWC6j4Bwxyo_ghPmBuEthN0v3slx2Dg9tsf4hL8giVjSrvInJuQIvwT83IFsUOBzoC_4dW90mUHLr2Oabt06IobDXQmJs9vB8vO8ojtBy-oRPINKcotmkT2CfbR5M8hZT8BZYcn2kn2FsvPAnpk_nyoD8B_lj6DfUZ28CyKI72i0K7hrsa5xgdU7vroxe1mq2RJSOp8RX6V7vcMWpPe7de-CvynWA0k_NxYsgL8srWn0LHWkqH44PDDa6QSdaKr6isjsYzK1gG7stL5KhvqVDU1YaEMUNXeVIjRX0xWZq-PR-Ox6m5TYw2vNLmeEd9rsH3is2hmq3b_vJX1lUarjmKF8UFYV2ocmOeUp6cPrd6_DiNEfUvFe5we7v9CS5EIejkAwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 6: Cloudflare Tunnel Masquerading or Execution

**MITRE:** T1572 | **Tactic:** Command and Control | **Tool:** Advanced Hunting  
**Tuning:** Two-pronged detection: (1) cloudflared.exe running from non-standard paths, (2) any binary named conhost.exe running outside System32/SysWOW64 (masquerading). Excludes credential harvesting noise from `find`/`grep` commands that mention `.cloudflared`.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Cloudflare Tunnel Activity"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1572"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: Cloudflare Tunnel masquerading or execution
// Prong 1: Actual cloudflared binary execution (suspicious outside IT context)
// Prong 2: conhost.exe running outside legitimate system paths (masquerading)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // Actual cloudflared execution
    (FileName =~ "cloudflared.exe" and ProcessCommandLine has "tunnel")
    or
    // conhost.exe outside System32 (masquerading — Storm-1175 renames cloudflared to conhost.exe)
    (FileName =~ "conhost.exe"
        and not(FolderPath has_any ("\\Windows\\System32\\", "\\Windows\\SysWOW64\\"))
        and FolderPath != "")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVUXU_bQBD8K9t7siUXiBtAikSlKICIVFrUWOKhRuhqL_FV5zv3PgJWoL-9e0mcmJKXtvd02ZuZnd31ZskUr5GN2ERqXz5IbhAyrxRKuOb2p0fDS6HmoA1cPGHhndCKJSw8tBk-OWIeHsLMaVO_HwxOjyHLbkbwVqz-Qww7sVwR_8ZoCg9GMC6c5xKKLb-E70Jx0-4IEFlvG1EI7S1o76woEaYZFFo5MhT3BNNRiFbaugOigyErq_QbksS5cKLmDsG21mENDXeVhahvlvTOcSEKJMkCrb1YoHI2V8_wWCHVRxC0wdc9SWEUw0fgcx2lwyregnIFdMjWnvJ6jQig6FJI_EwjgbNfkLMeMpSQM-CqhI2Via5r-vlJKISKW4K7VbNzFq_FtNlm7vehq3-2KvpD-rpgyH16NBj2Z2owfCT2lW-n-5rxfvc7QM7WiHBCCUq76FLLEs0N9TzYv-eqhYhwdG6FKvWjDdfOZLjnLIF9gNsvtyfDNSCOX-fp5Xh3FshsNZbG6B9YOMhoZtbxuklgPeVgPoGujKTHT2B2NU6PT5I97U_WSaeKvifuqIkbyE7nzVOfDV-x0cZNy87FtKQdM17iOdrCiGa1dX-7o1yicZlwEv-N-j-5HwzSmyraqboWyju0bDQYDo8SJmhLzYLLK-0NBdPhwdEm3wwXaIRrKVkl5lVnY0L7OdcmhDc9G6tyQstutCRMLZzBDItKCcpIit9YNjg-TdldwmhTSe8cH0TovlbhdbmJZm0T-nLNi4pGwDrwtLwUKEtCLtl2FqPd9YUqsGNrkf75nPH4cvfyG0NtJ1RDBQAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 7: WDigest Credential Caching Registry Modification

**MITRE:** T1112, T1003.001 | **Tactic:** Credential Access | **Tool:** Advanced Hunting  
**Tuning:** High-fidelity — any modification to `UseLogonCredential` under WDigest is always suspicious.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: WDigest Credential Caching"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1112", "T1003.001"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: WDigest Credential Caching Enablement
// Enables cleartext credential storage in LSASS memory
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has "WDigest" and RegistryValueName =~ "UseLogonCredential"
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData,
    ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVTS2_TQBD-K6M9tZJpbRAgRaJSFLfCIkERMXCoK7SsJ_YgezfsjgNWGn474zwaRCUO1Cd75nvNznqjrG5RjdTnlCoMDBOPJVom3cBEm5psBR-wosC-h5kraUlGMzmrIvW9Q9_n-JOFfnkJC3a-fZYkr19Cns9H8A_Fa6u_NthKtbDC3H8GMA1qzyII5sQJIqsrBLIwXYwXC2ixdb4vbIprMngMd70WfCjsPfyo0Q_wwVyCfmFq8ewcrkBX7iypz0-YI_cd9lDrAMXxFAoF2pYP_U-66fC9nBO8-SWgjwGnrnL2NFihBtGVd9_QMORiGFi3qwj2GQdq9Kdb9Fj6r1KqWUeFBXnGZhgj71eCySyJH8twc-8MhnBDzYH-qDVxbStTTMnuxFfOc1YeI2WlLNB3DaYYjKfVbqX_dQt0g55z4gafwH9yiqVHuY7W9Jmdke0Ygxq9iiNFltGvdfPWdV5KyUV8cFzgGj1xL3Y1VfUxyEQzVnK9pDxHH8RLRFG6LbHHHE1tSYxE6lblSZI8l1aexPGLizhO1F2khrzcp7ikYR_ODsjNoTrsUIRnu1kG0X05K28Im1KQG_WwndHpdStjhHEIKD8a-w63d9vfYjtBgrcDAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 8: LSASS Credential Dumping Detection

**MITRE:** T1003.001 | **Tactic:** Credential Access | **Tool:** Advanced Hunting  
**Tuning:** Excludes legitimate MDE Client Analyzer procdump activity (dumps msinfo32, not lsass). Added explicit lsass target requirement for procdump matches.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: LSASS Credential Dumping"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1003.001"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: LSASS Credential Dumping
// Tuned to exclude MDE Client Analyzer (procdump on msinfo32)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // Procdump targeting lsass specifically
    (FileName in~ ("procdump.exe", "procdump64.exe")
        and ProcessCommandLine has "lsass")
    // Mimikatz and alternative credential dumping tools
    or FileName in~ ("mimikatz.exe", "sekurlsa.exe", "nanodump.exe", "pypykatz.exe")
    // Task Manager dumping lsass
    or (FileName =~ "taskmgr.exe" and ProcessCommandLine has "lsass")
    // Comsvcs.dll MiniDump (rundll32 LSASS dump technique)
    or (FileName =~ "rundll32.exe" and ProcessCommandLine has "comsvcs.dll"
        and ProcessCommandLine has "MiniDump")
    // Direct LSASS process access patterns
    or (FileName =~ "powershell.exe" and ProcessCommandLine has "lsass"
        and ProcessCommandLine has_any ("dump", "memory", "minidump", "sekurlsa"))
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1VbWvbMBD-K4c-JeClSbt1ENggxC0LNKMs_jaXIuSLrVWWPElO67799p3f4q1bIZ2_xDk9d89zb_ID0zxHNmcXm8VmA0uLCWovuYKwzAupUwjRo_DSaBawnyXaKsI7Tw5HR7DxxubvZrOPHyCKLufwWoxYEzgqNSbgDeCdUGWCsA7PYKkkQWGhuaru0cKosEYk5AVGQ-6k3pqT43GsQ9xJgZd0iM6d7cjHxfoRbjO0CMSArlZ47WWOozF8Bp6a0Swb7zGxBnpIxWUf33Oboq8TVI47B65AIbdScKWqFj06lwq_UnWI4BlGMeu1TfAOYxbAYDl939rGrWf9cJ1Ap3dp8pz-XkiNkHFHfg3lHk6y1jKXN9zfN25cebSae7lDEEMxk64h3hjlWk9j4aXIvIs0iHR4U1piHCyaa_MikaqoBq9BV8TdDay55ik1pxfQqu8FDGX69EyRPHnkqW0DvbEKBHE74SaJUlQRLevxgZEtNRlOjrvxaruHItOSxnH8mo7e6xAhYuCN2YEt7PX9rj-Ullal01m0nsBF81NwX3f11boV5haty1CpN5TuEK3XXFf1YCSN2LrZOebGVt07pTGc9KNCSTW7Qzn8qDOKaK-c53kRQLuJte5gP3vBP6gDWAhhSu0bQCt0pSVNcr10HX4I8NfRH6G-YWGsXyU9_Sqhy8iWCkN0wsqiuZ4OvMO4Qusj6RW-yeM_mLYWaUK1qFaapqX06Nj8dBowqWkSdlx9MaUl02wy7Tg2uEMrfUUEmUyznnrJPabUMTIPjItmrAiSS28x6veB4n1n0Ww6PZlMpzN2FbAa7qsQt7IusdE14qGzRlVRV2HNRUZ1Zj14lZxLVAkhH9i-4PPh9YlycAvnkL4D3pb4dPX0C-VHIPFIBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 9: NTDS.dit / SAM Database Access

**MITRE:** T1003.003, T1003.002 | **Tactic:** Credential Access | **Tool:** Advanced Hunting  
**Tuning:** High-fidelity for AD credential theft. Targets ntdsutil, vssadmin shadow copies, esentutl copies of ntds, and secretsdump. Excludes Linux `find` credential harvesting noise.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: NTDS.dit / SAM Access"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1003.003", "T1003.002"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: NTDS.dit / SAM Database Access
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // ntdsutil execution (AD database manipulation)
    FileName =~ "ntdsutil.exe"
    // Volume shadow copy creation (precursor to NTDS.dit theft)
    or (ProcessCommandLine has "vssadmin" and ProcessCommandLine has "shadow"
        and ProcessCommandLine has "create")
    // esentutl copying NTDS
    or (FileName =~ "esentutl.exe" and ProcessCommandLine has "ntds")
    // secretsdump (Impacket)
    or ProcessCommandLine has "secretsdump"
    // PsExec to DC with NTDS/SAM operations
    or (ProcessCommandLine has "ntds" and ProcessCommandLine has_any ("stop", "start", "dit", "SidHistory"))
    // Direct SAM hive extraction
    or (FileName =~ "reg.exe" and ProcessCommandLine has "save"
        and ProcessCommandLine has_any ("sam", "system", "security"))
// Exclude Linux find/grep noise
| where FileName !in~ ("find", "grep")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVVbWvbMBD-Kzd9SsDLy8Y2CGwQ4pYG1lEWsy9LKZp1jbXZkied05q-_Pad7Nhp2RoyQ0Cxnrvnued08p0wskAxE1-SeDVSmmAMq_k5xJLkD-kR5mmK3otI_K7Q1QneEoPHDCLritfT6Yd3kCQXMzgcvzYxbnWKF86GvydbNMQv7-EmQ4egzQY9aWuuSBc4GMInkBs7mGbDHrM2wA8TG1K-Ip0D3mJahSAYzGNQHWEhjS6rXIadYRt1qnP8wmXCx0dYiy7BiBOsRZ_3m80rhvhMKnsDqS1rSB3KlqB0zOW8dUB2XypleE07Dt4a7Kpb2IJFqM_aIGTSM-XWe6kKbdYCeANexLXknajwHIQ3-riGYV8Eeja2orzRz642WvcCnxvRgVsjDlMF054SeWRy8qoqShgsi1Kmv_CJFS9XuI974v2FP-FmBm_jBdxoyhrd43CQbImuaYI_wudW5YFKrqSpYcAyyDJ_FASRdNQuuaXtYqXVmWaIq7nkfc2x5lNAzfHO9Bb5AJKTadD2ksMON8eY6-UWj2t6r18WO_m1J-zW4Yxq2olmwSe3aV4pBI6ubuFaGzXeOCzBWO1xP3295lfaPIbsAdmmDPCm7fdQOvszlJ_whLJpRRlBO9MhNOqTRP9QHoVbwFaGGkBb59Jo0txYs9nh9wn-2nqW6iuW1tFSdfRLxZeTq3KM0adOl6Efx9xnMkdHiaYcj0b_J8O1Q740TVovzTl3gNCL2ftJJLQhdFuZn1m-UsRsOprs8q9wi6GBnDzTm6yjXfCQb_gw8uuFQ8VDq2XesxSaHCaYZkYzG-f7LpLpZPJ2xD_e7tZvxGUkQijVMXKDdTNTjL7bvU3qMjhxLtOMfRYdeKlONeaKkXeiN3y2Xz5wPX7uPfJ3gVyFD5cPfwD-PwqaVAYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 10: Defender Antivirus Tampering (Registry)

**MITRE:** T1562.001 | **Tactic:** Defense Evasion | **Tool:** Advanced Hunting  
**Tuning:** Monitors registry changes to Defender settings. Excludes TemporaryPaths set by MsMpEng.exe itself (normal scanning behavior) — focuses on actor-initiated exclusions.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Defender AV Tampering"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1562.001"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: Defender Antivirus Tampering via Registry
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has "Windows Defender"
    and (RegistryKey has_any ("Exclusions\\Paths", "Exclusions\\Extensions", "Exclusions\\Processes",
        "DisableAntiSpyware", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
        "DisableOnAccessProtection", "DisableRoutinelyTakingAction"))
// Exclude Defender engine self-managing temporary exclusions
| where not(InitiatingProcessFileName =~ "msmpeng.exe" and RegistryKey has "TemporaryPaths")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData,
    ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1UUW_aQAz-K6d7AolSmNROQtokVqiGNjZUou1hqSovMcltiY_dXQIRZb99PkhgdGxSd0-5s_199mc7G0mQoxzIES6QYjRiSE6VyhRWBJAv0ShKROsOE2WdqdqyI38UaKoA146jLi_F3GmTX_T7L69EEMwG4p9ApQLRYIU0wlJF2NzHJZKzIT2KVYoGBfujdUrTg1M5ttritYBEt_pp--jTxL7DSqRgRSg_K4r1yh7SCGVIgg9QfCyjdn8AqkQrlON1lBWWmWzIZwYutaHsiKeG8doh7W9nrDOjI7QWvXFP6U8oR8rC1wy9GvNltQKD--j6_Q4h8_VNNSlWkos-Mb_BFEqlzYn5DPxHGkaenrNwGHnVTll04RRhVgXwnTGGtUebpeQW7gqJ8dg6pIS9hcVscZEDQeJ75zBfagOmEngs_NAJ0q414RwVMFFSi3GrMvzA8yVe_eRccstjQEkX1yzBriF_ti9oSOou7Hq9NPobFyUC1sk6HqaO2I-Ox-78jnK8fIKseGLfPY3AQS3gXoWgWrLPX1M_Y7rROYsSv2eJPDjn6yZxk9Ik5hUxRYYjtJFRS0_xrPWCDI0LlMvw-WH_y7kwyFtNUTWhqaLCoZWD615HKnJoSsje6sLwU7_bq4nmWDKMq5glVUna8N-Aw0SbqiG3OC7BDwo75MoZDDBKSTEXo32RQf_q-kW31-vL-47k5WdADlNeb54t9tjUr75HjDmFKGXRZeM8iW8VZjF7buRB_cHxc8sV2CHvJP-qnClwe7_9BSv8i1PwBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 11: PowerShell AV Exclusion / Encoded Commands

**MITRE:** T1562.001, T1059.001 | **Tactic:** Defense Evasion, Execution | **Tool:** Data Lake  
**Note:** This query must use Data Lake — Advanced Hunting safety filter blocks queries containing AV-disabling command patterns.  
**Tuning:** Excludes Azure Guest Configuration (`gc_worker.exe`) and Intune agent encoded commands which are benign.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Must use Data Lake due to AH safety filter. Contains PowerShell exclusion patterns that trigger content filtering."
-->

```kql
// Storm-1175 TTP: PowerShell AV Exclusion Path Manipulation
// MUST run via Data Lake (mcp_sentinel-data_query_lake) — blocked by AH safety filter
DeviceProcessEvents
| where TimeGenerated > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("Add-MpPreference", "Set-MpPreference", "-ExclusionPath")
// Exclude known benign sources
| where InitiatingProcessFileName !in~ ("gc_worker.exe",
    "microsoft.management.services.cloudmanageddesktop.agent.exe",
    "senseir.exe")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName
| order by TimeGenerated desc
```

---

### Query 12: Rclone / Bandizip Data Exfiltration Tools

**MITRE:** T1567, T1048, T1560 | **Tactic:** Exfiltration, Collection | **Tool:** Advanced Hunting  
**Tuning:** Targets both known process names and Rclone-specific command line patterns.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Rclone / Bandizip Exfiltration"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1567", "T1048", "T1560"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: Rclone / Bandizip Data Exfiltration
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // Known Rclone binary names (including Storm-1175's renamed lsp.exe)
    FileName in~ ("rclone.exe", "lsp.exe")
    // Bandizip archiving tool
    or FileName in~ ("Bandizip.exe", "bz.exe")
    // Rclone command-line patterns
    or (ProcessCommandLine has "rclone" and ProcessCommandLine has_any ("sync", "copy", "move", "config"))
    // Cloud storage provider keywords (catches Rclone even when further renamed)
    or (ProcessCommandLine has "sync"
        and ProcessCommandLine has_any (
            "mega:", "s3:", "b2:", "onedrive:", "gdrive:", "ftp:", "sftp:",
            "dropbox:", "azureblob:", "wasabi:", "backblaze:"
        ))
    // RunFileCopy.cmd — Storm-1175 ransomware deployment script
    or ProcessCommandLine has "RunFileCopy.cmd"
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName,
    SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1V30_bMBD-Vyy_rJUyaLsCUx8msRZEtTEhyNuCkONcEw_HzmynbQrsb9-Z_GgHTGPkpefz5---u_O5d1SxHOiEXnKpFZB98pmpRGxEQWbMMXKyXgjpDHNCKxJqLS0N6M8STBXC2uG5_X1y5bTJ3w-HRwckDC8m5BVUkZrBUnC4MJqDtSdLUM5G6p6sMjBAhErBetyNEzn0-uQTYanujcZZvwNFiuCH4b8ovVJt0FgoZirik7KkJxSXZYJsOxrfWWLA7ydE2mIP1tCvqU6FhG_ox-i_SC-i5pHRAyIakIg26Ij2u9BdgszwTCx9IIc1qve1eUbZ4rek8eYpZ5MI13mO6PdS4KJgzoFRtiPuNYWb1qivHpQxS1rVESXoJi-jbpiqvBpbKV6r4LqoaivXS2h9aiFSVLaVNpW6TIjFUrIURRm9FAkYcgvVSpsE682Z4xkWvskBsK2-WYosSuOwaW3l-69IpFZXA_33z3w6pP8wE0jZpE7FfmiMeNQYqC4xYgnNMt1dLFzRnmvMp9SJ0UWs1w2KbUoDsdRxs14xy2LRRmT8NpZs48m3NDs1vSyVvyVT7MAezxMSlaPBcLw7U4Ypq_MVw7lIoJC6ynFYiOVGFK6r41_L-ITfq7j3rfsB3JEQp8s6lhcBqefRX9agu7ZoaYkdvmAuC14IEZBjznWp3CO41nJ1djw6OAzIXAkncNZV2pzbkj7b-oPyEgpt3DxpJc0TfHFMKWEGdc74LPzne8UkGBcKJ-EtB98ed2EAn0rFq7k6F6p0YOlkOB4PAioUzvOSyTNdGnSOxnuDJtoVDo0RrsJQmUizVsSUOUi18e7dULidC2cgBJ4pgcGQ7DsNhweHR7gVDgfjj4-_B4cDeh1QvDhIPYOF8C3QyqPvGm9YFb485wxfMgW0Bc-TUwEyQeQd7Roy2ZoPmIw9thbwz8CZEh6uH34D8Gws3VQGAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 13: PsExec / Impacket Lateral Movement

**MITRE:** T1021.002, T1569.002 | **Tactic:** Lateral Movement | **Tool:** Advanced Hunting  
**Tuning:** Detects both PsExec and Impacket-based lateral movement. PsExec detection covers both source-side execution and target-side service creation (`services.exe → cmd.exe /c`). Impacket detection covers `wmiexec`, `smbexec`, `atexec`, and `dcomexec` modules.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: PsExec / Impacket Lateral Movement"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1021.002", "T1569.002"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: PsExec and Impacket Lateral Movement
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // PsExec source-side execution
    FileName in~ ("psexec.exe", "psexec64.exe", "PsExec.exe")
    // PsExec target-side: service creation spawning cmd
    or (InitiatingProcessFileName =~ "psexesvc.exe"
        and ProcessCommandLine has_any (
            // Credential theft tools
            "Rubeus", "mimikatz", "sekurlsa", "lsass", "ntds", "secretsdump",
            // Payload delivery from suspicious paths
            "Temp\\", "ProgramData\\", "AppData\\",
            // Scripting engines
            "powershell", "cmd /c",
            // Collection / exfil / ransomware
            "rclone", "bandizip", ".MEDUSA"
        ))
    // Impacket lateral movement modules
    or (ProcessCommandLine has_any ("wmiexec", "smbexec", "atexec", "dcomexec")
        and FileName in~ ("python.exe", "python3.exe", "cmd.exe", "powershell.exe"))
    // Impacket target-side: services.exe spawning cmd.exe /c (PsExec service pattern)
    or (InitiatingProcessFileName =~ "services.exe" and FileName =~ "cmd.exe"
        and ProcessCommandLine has "/c" and ProcessCommandLine has_any (
            "echo", "\\\\127.0.0.1\\", "__output"))
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1VbW_TMBD-K5Y_rVJY28GGqARS1Q5RaUMTDZ8Imjzn2pj5JdhOSxnjt3Ou3bSlG9rIpNV3eXzP3eM7545qpoAO6JU7_wGcdMlE1YzfgicXzINlklyaBSjQnmb0ewN2lcMPjxu6XTL1xqoX_f7rU5LnVwOSYjBdPh6l0GNYCA5X1nBw7nyBPlfoX2RZgQUi9BycF0Zfe6HgqEPeETY3R_2q02IKTfBB-kTnTGM5vHCiBALoaML2CHovJHzE-jDsb3JU0NoFwDH-K2hGNvbZq60nxox2528mz-wc_JppQBzYUAfhFlhgJK5mS435E67KuNNYcjTRwgsE6HmquM3p7e9NBm6RGOO28AQN04aRUQrNC6GBVMxdM73CWlpkSnFkoUQpBUrtK5h54o2Rbh9W0E_NDTQulqqEErfM_4yWg9vGSseihQuXYNqXbgPBWr0rG1Wj4yCDK7aShpWkBCkW2CdkZo0irnG14MI0jtTMVwcZ5YDRwhPlt2ZumRozz7bOYV3vOA54p9yKOghMQM9RpAOK2izBugqkjPHwfEiXPxRqZKQEvj7NLvbSTEj8tUw7o5Zs03nbwJZLo1Pj3OARiZ-ijtbx5fn483S4e6KdbTu1wyHTcKg0HLgoG7mpILTPP3uALpUIDZyOR91sDQzcrktuVLQ6-w12MB4rXxm9Mx5r--XWgcrtvG1lTePyQIEPTYwL8L1pWTu6HKtNE51GCxsG9dGdJ0_TLkNB92tcA9oCnjJpiA9t8sxZLCjwykSJivT0T14f9_Cvv23q62vT-LrxUbdfpLbmG7YeyfHac56pOiPxogzJZ20Z2QOZZGTIuWm0XwNiNo8KlR2-2gv1CWpj_aTc0E9KvPctNuUYXBw0o5_6uWASrM-Fl_CsHf_BNLOA3ybNVxN9KXTjwdHBWS-jQiN0weQH_Eagq3_cSxxTwCtK-BUSVGJebahHGHpubHAnlh0SJbyFHE9XCyTDcF9o3u-dYNDeCb7O-6dnb9brrxkNV7FfjWEmgtpGB_Rd8uarOghyyXiFktMNeFK-FyBLRN7RVvvBdnmP5bihc4BfX28buP96_wczsyNgvgcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 14: RDP Firewall Modification

**MITRE:** T1021.001, T1562.004 | **Tactic:** Lateral Movement, Defense Evasion | **Tool:** Advanced Hunting  
**Tuning:** Detects enablement of RDP via firewall rule changes or registry modification.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: RDP Firewall Modification"
frequency: "1h"
lookback: "1h"
severity: "medium"
mitre: ["T1021.001", "T1562.004"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: RDP Firewall Enablement
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // netsh firewall modification for RDP
    (FileName in~ ("netsh.exe") and ProcessCommandLine has "firewall"
        and ProcessCommandLine has_any ("3389", "Remote Desktop"))
    // Registry modification to enable RDP
    or (FileName =~ "reg.exe" and ProcessCommandLine has "Terminal Server"
        and ProcessCommandLine has "fDenyTSConnections")
    // PowerShell firewall rule changes for RDP
    or (FileName in~ ("powershell.exe", "pwsh.exe")
        and ProcessCommandLine has_any ("Enable-NetFirewallRule", "Set-NetFirewallRule")
        and ProcessCommandLine has_any ("3389", "RemoteDesktop"))
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVUYW_aMBD9Kyd_AiltSbt2G9ImVdBqSKVCJN-WqvKSg3iL7cx2oBGlv31nQmCoW8W0fHLsd-_evTt7xRSXyPpsOpzArTC45EUBY52JmUi5E1qxgP2s0NQxPjnCnZ1B5LSRJ2H4_hLieNKHg9Abxb8VKFG5RA1xIVKcGJ2itTcL2rOJeoZljgZBqDlan-DRCYmdLnwGPtedMO_uMIkC-iijQmdzmLU55G_yYKaNV9BgO7eiwHuqiOhfoJOwTeQpPmHCusBVBls1Ay0l_d4JhZBzCwlr2RPWUPnv7wGPXNWe_-Liw8eEBRQ_RakdwhDtD6dLStfdyZ_iXFhn6kPhTgNuzNrLp1L2FXx6IVaD80b92-JjNFIoXkCEZoHmuBp80UNUdRwNtFKYelWWhO90T_QSTZQjWb7z3lQkOM25796h9wfit_aXnsF6hqYKb1S53HXkX5xuBuvkHl07a1OS0lBG6F4fdP-njwdtfIbS6O9kEMQ0qtZxWQbQDLcvNoC27OAPWQK4TlNdKbcBNJpGSjhBU6DmW_ye4NXRAdUUS23cKGvTjzK6nr4lpDc1otxc2LcvMy_QuFi4Ao8BHs87M0jvhErrkRoLVTm0rH_VC5hQjmaSF190ZWgrPO1tqSOkSRWuJl6Jmahkm3PAHc618Qd3tDS8GOvF5kkhhBTOYIxprgSlI8KvLA5750TbC-k4Di-vzmn9jj0EjCKIf4gz4U2l4Sb0arsb16U3YMzTnJxlLXiU3QosMkKu2M7i_n65poLstbVIb6EzFa4f1r8A-41JZUMFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 15: Medusa Ransomware File Artifacts

**MITRE:** T1486 | **Tactic:** Impact | **Tool:** Advanced Hunting  
**Tuning:** Searches for Medusa-specific file patterns: `.MEDUSA` encrypted extension, ransom note, Gaze.exe binary.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Medusa Ransomware Artifacts"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1486"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 Impact: Medusa Ransomware File Artifacts
DeviceFileEvents
| where Timestamp > ago(30d)
| where
    // Medusa encrypted file extension
    FileName endswith ".MEDUSA" or FileName endswith ".medusa"
    // Medusa ransom notes (multiple observed variants)
    or FileName in~ ("!!!READ_ME_MEDUSA!!!.txt", "MEDUSA_README.txt")
    // Broad catch for any MEDUSA-related file creation
    or (FileName has "MEDUSA" and ActionType == "FileCreated")
    // Known Medusa binary names
    or FileName in~ ("Gaze.exe", "gaze.exe")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, ActionType,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 15 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVUXW_aMBT9K8ZPIKW0TGs3IXUSA7qijakC9rRUyHUuxFNiZ9c30Kxjv33XpKRoH9qap-Tc43Pul_MgrcpB9uUUktIrMVPWu3yrEMSVyUAMkMxKafIykl9LwGoB98T001MxJ4f5Sa_36lxM8oI5ffEvkdiOYGM0BHS8ARuQ72KbAjONXYMn4-ySTA7tjngj1Nq1e2mn4cRW8MPWjz5gNVYFQSJWwYYzA-tZoeYFk49cHNMSvzWUilh2p-PRp_kglsLhnwn5XjqWv3rhviZhHYEX7bzMyBTs6e484IYz2Cg0igvq1AeP5Y39IdqxbLVas_FgtJyOl3UWDHTpnmIZsXENLQNjOq7hTpPDW3QqEVqRTsWKpZWtRH3gBCFTTQc0gqKmAUxsN0mkyjcuXL6yiRjowF1UBYjLSw4G7jAoQHJs_t66rT204c5YhZUIS-P_Wuk79Q26cA91Zevmaz_JAt0X0CQWPGVPKi8iUS9FUIgaLX5zWQJ4oyiNxPx68OL8IjpKOardJ9aQ4Zrt-gadBu-fzv8WGro857o_GMvRGRQOaZIc3CcJbziWGYzAazRF8Pm_a6EyQFoYyuAZ_Ge7rBD4_lldTezU2JK3UPYvziJpLPECquzalchQr3v26DCHDaChiuVTs04PxkMe79phgOtby4HcEMICdGoNe7DKZ7novXx9IW8jyZeURUawMqGdzobowyMa5hCyVzrlnsoDeZJcGcgSZj7Iprn9p9cdZ-0H3gP_SAhL2N3ufgIOjYpShwQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 16: Web Shell Creation on Web Servers

**MITRE:** T1505.003 | **Tactic:** Persistence | **Tool:** Advanced Hunting  
**Tuning:** Detects creation of web-executable files in web server directories — common Storm-1175 initial persistence mechanism.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Web Shell Creation"
frequency: "1h"
lookback: "1h"
severity: "high"
mitre: ["T1505.003"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: Web Shell Creation on Web Servers
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where (FileName endswith ".aspx" or FileName endswith ".asmx" or FileName endswith ".ashx"
    or FileName endswith ".jsp" or FileName endswith ".jspx"
    or FileName endswith ".php" or FileName endswith ".cfm")
| where FolderPath has_any ("inetpub", "wwwroot", "webapps", "htdocs", "www", "public_html",
    "SmarterMail", "Papercut", "TeamCity", "ScreenConnect",
    "Exchange", "OWA", "ECP", "tomcat", "nginx")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 16 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVU24rbMBD9FaGnLLi7SUu2ENhCcBI20LSmNuxDvQRFnlgKluRKci6k-feOY-cCZdOu8YM0c-Yc-WjGe6qZAjqgL7AgsYCiIKEF5qXRBN9jFOwarKMB_VWB3SWw9Yh_eCCxN1Z96PU-90mSRAPyT4pUj2AtOUxkAeM1aI-R32QjwAKROgdX18y9VNC5I18Iy02nJ-4umCGvAcmuBPL0RFJa8xylIEvpBdap49_wswjozG2kF4i9Z67cppQYS95Iq9tpsa01CD5vYVauvMGwOurfZijFLQa-VCm9smNiigxsxDArmJszvSOdlEoNvqwWKQ2wZrPZWGN8u4EFK0vXbITPDHdnVLPAukLyufCqwEBz1pTGilkPdsZk0cAiVoLlVUubAFOh9LtmF3MLoEOjNXB_RTLecsHwjhvU95dhsxiHUbPwRnHWMupc6m37qaU1K2QiCXaF80yVAWmaqLYnOBsVXLkRkPh5-LH_2GpPtfQS21HnkTUcnLvU_JUKjVJMZ1_RxID8gNJYP81OitMMZ8BWBYzAcSvLuhn_c3JYAdYn0hfwnoL36ywt4JBqvpvqmdSVB0cHj90AmwIvcM2KZ1MhbtC777YSMWAlXh7yC5mLk3KIM5UbW4cjZJbOIylgVklvIQEutEQhpPpJk16_27_vdj_R14DiUCPbCJayttboGrFvo_XgIuGMcYH-0hN4mk0kFBki9_Rs9OCyPODx3dA5wN-OtxUcXg9_AMDgsYi2BAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 17: Vulnerability Exposure Assessment

**MITRE:** T1190 | **Tactic:** Initial Access | **Tool:** Advanced Hunting  
**Tuning:** Checks TVM data for any devices vulnerable to CVEs exploited by Storm-1175.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "DeviceTvmSoftwareVulnerabilities has no Timestamp column. Assessment query only — cannot be scheduled as custom detection."
-->

```kql
// Storm-1175: Vulnerable Software Inventory Check
DeviceTvmSoftwareVulnerabilities
| where CveId in (
    "CVE-2023-21529", "CVE-2023-27351", "CVE-2023-27350",
    "CVE-2023-46805", "CVE-2024-21887",
    "CVE-2024-1709", "CVE-2024-1708",
    "CVE-2024-27198", "CVE-2024-27199",
    "CVE-2024-57726", "CVE-2024-57727", "CVE-2024-57728",
    "CVE-2025-31161", "CVE-2025-10035",
    "CVE-2025-52691", "CVE-2026-23760",
    "CVE-2026-1731"
)
| summarize CVEs = make_set(CveId), Software = make_set(SoftwareName)
    by DeviceName, VulnerabilitySeverityLevel
| order by VulnerabilitySeverityLevel desc
```

---

### Query 18: Correlated Defender Alerts for Storm-1175 TTPs

**MITRE:** Multiple | **Tactic:** All Phases | **Tool:** Advanced Hunting  
**Tuning:** Searches existing Defender alerts for titles matching Storm-1175 TTP detections.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summary/correlation query for alert review — not suitable for custom detection deployment."
-->

```kql
// Storm-1175: Correlated Defender Alert Review
AlertInfo
| where Timestamp > ago(30d)
| where Title has_any (
    "Medusa", "ransomware", "PsExec", "credential theft",
    "LSASS", "suspicious account", "remote monitoring",
    "SimpleHelp", "AnyDesk", "Rclone", "web shell",
    "Mimikatz", "antivirus exclusion", "Defender detection bypass",
    "remote access", "lateral movement", "data exfiltration"
)
| join kind=leftouter AlertEvidence on AlertId
| summarize
    Devices = make_set(DeviceName, 10),
    Users = make_set(AccountUpn, 10),
    EvidenceCount = count(),
    AlertTime = min(Timestamp)
    by AlertId, Title, Severity, Category
| order by AlertTime desc
```

---

### Query 19: Veeam Backup Credential Recovery

**MITRE:** T1555 | **Tactic:** Credential Access | **Tool:** Advanced Hunting  
**Tuning:** Detects scripts targeting Veeam backup credentials — a Storm-1175-specific technique for pivoting to additional hosts.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: Veeam Credential Recovery"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1555"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: Veeam Backup Credential Recovery
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // Scripts targeting Veeam credential database
    (ProcessCommandLine has "VeeamBackup" and ProcessCommandLine has_any ("password", "credential", "SqlConnection"))
    // Known Veeam credential extraction tools
    or ProcessCommandLine has_any ("Veeam-Get-Creds", "VeeamHax", "veeam_cred")
    // PowerShell accessing Veeam database
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Veeam"
        and ProcessCommandLine has_any ("Invoke-Sql", "SqlConnection", "password"))
    // SQL tools querying Veeam backup database directly
    or (FileName in~ ("sqlcmd.exe", "osql.exe") and ProcessCommandLine has "VeeamBackup")
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 19 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWUUW_aMBDHv4rlJ5BCWyrQJB4mdbCuaO3ESrSXpapc50q8OnZqO0BE2WffOSZkVbvR5gVs_-9-d_-cs6GK5UBH9AcAy8knxh_KgowNpKCcYJJcA9dLMBWN6GOJvzGsHcqPj8ncaZP3-v0PQxLHsxE5lCFRE1gKDjOjOVj7eYnnNlFPZJWBASLUAqwTWt06kUOnSz4SttCd00HW3YsSRfDxbG5E4SxxzCzAYeiOzltsyhy7Y3YX09lRxzrPmUovhQKSMUuS0HioOqEEz8jr0lumKtJJaMGsXWmTJjTC6BYY1vNHOdZKAfedJLTb3Zf8VemVelkm2mlYrSZOa2mDXpsDVdR5el_A9bzTNsDrzQu2DqulX916FNaxL2OmV2DmGUhJGPeA1rznjmEJnXMh4RvOB76c33XvPtj64CNYQ8AUK5uFVfc_7jXVJTRk989hr6dqqR-gh6a-6m6N37-Ov7yef78MbpJ6ZtsW78J0Np2SVBhMJqt_t2wfJc_Ttl2NG29vt5mreoQLo38hjcQ439axvIhIuBGeF5GGHL2SMyJnnOtSuVoQqp0qgRPkh3-nbxO8OHqW6hoKbdw0bfDTFC-3KSVMwNb3Cs192xeBSTAuFk7CO_TvptwbwNeoeDVVV0KVDiwd9QeDk4gK5cAsmbzQpcHN08HRyQ4yBwwWrkJCJhZZwx4zBwtt_HbLOqvvAUpy4QzEwDMlEIgJf9K4PxwO6U1EvdRVE7gX3lut_OlmtxtXhTfgivEMDaaNeJqeC5ApKjd07_So_bvFBuyZtYAfVGdK2N5s_wA15vRPjwUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 20: PDQ Deploy Weaponized for Payload Delivery

**MITRE:** T1072 | **Tactic:** Lateral Movement, Execution | **Tool:** Advanced Hunting  
**Tuning:** Detects PDQ Deploy execution and child processes. Storm-1175 uses PDQ Deploy to distribute Medusa ransomware and `RunFileCopy.cmd` across domain-joined systems at scale. PDQ Deploy is a legitimate IT tool — focus on unexpected installations, non-catalog payloads, and deployments outside maintenance windows.

<!-- cd-metadata
cd_ready: true
name: "Storm-1175: PDQ Deploy Payload Delivery"
frequency: "24h"
lookback: "24h"
severity: "high"
mitre: ["T1072"]
impacted_entity: "DeviceName"
-->

```kql
// Storm-1175 TTP: PDQ Deploy Weaponized for Payload Delivery
DeviceProcessEvents
| where Timestamp > ago(30d)
| where
    // PDQ Deploy execution
    FileName in~ ("PDQDeploy.exe", "PDQDeployRunner.exe", "PDQInventory.exe")
    // Child processes launched by PDQ Deploy runner
    or InitiatingProcessFileName =~ "PDQDeployRunner.exe"
    // RunFileCopy.cmd — Storm-1175 ransomware deployment script distributed via PDQ
    or ProcessCommandLine has "RunFileCopy"
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 20 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVUbWsaQRD-K8N-UrgmKpaA0ELQhApNsclBP_RC2eyN3pS72evunsnVmN_eOU-vhjbQF78o8_K8zMy6UawLVBO1mH2EGZa5reET6tIyfccUltbBQte51alkc1qjq1WkvlXyHeNDkMbTU7gJ1hWvhsOz1xDHiwn8OVbCM1yTwYWzBr2_WCMHn_Aj3GfoEIhX6ANZ_hKowF4f3oJe2d5onPW7ooRBPqLiiBUf0FRNX5u8pBw_iE3Be4Je0nhtC0-kMFERHIWuK2Z0zxJzbmRZty_vd4zTjPIUylY7esh1xSYTq3f1sRq3g2y7ZAZzpkA6iLe9607em6eXlHSUEmzKp7asT0yRQlKNBsPx8QacZm-Ley3jS3c4hYgHbxyVAVLywdFdFUTkmnSjstO1VzO1RaE5fU-MkGkvio44GyWPjeOvaALEshQfdFFG0K6xcRF1445-AxnBuTG24rAraLlfHEj0a-oZ1DWW1oV5eqCfp3Kbrspxhq1fuYC_PW2dowsxhRz_qfM_mJcO5V2xqed8RSwr8moyHI8HkSIO6NY6f2crJ8HR-GSwp7tBaaZQC1dGq-ygYqoDruRgJXxxeAqSKyg4jNFkTMIkSJ9VPBycjdRtpORIBGeGS2pGbrnJbvbRuC6baVxpk8nc1aF4nl4S5qlUblS3gMnPn1tR7s_lZcjfRHAVbm-3PwCZSGhsbwQAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Tuning Notes

These queries were tested and tuned to reduce false positives in a production Defender XDR environment:

| Query | Issue Found | Tuning Applied |
|-------|-------------|----------------|
| Q3 (RMM) | `reg.exe` false positives from command line matching | Split into Q3 (process name only) + Q4 (Safe Mode persistence pattern) |
| Q8 (LSASS) | MDE Client Analyzer procdump on msinfo32 matched `-ma` flag | Added explicit `lsass` target requirement for procdump |
| Q9 (NTDS) | Linux `find` commands listing ntds.dit as search target | Added `FileName !in~ ("find", "grep")` exclusion |
| Q10 (Defender) | MsMpEng.exe self-managing TemporaryPaths exclusions | Excluded `InitiatingProcessFileName =~ "msmpeng.exe"` + `TemporaryPaths` |
| Q11 (PS AV) | Azure Guest Config (`gc_worker.exe`) + Intune agent encoded commands | Excluded known benign parent processes; moved to Data Lake (AH safety filter blocks) |
| Q6 (Cloudflare) | Credential harvesting `find` commands mentioning `.cloudflared` directory | Refined to require `tunnel` keyword for cloudflared.exe execution |
