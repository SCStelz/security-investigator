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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWUXW_bNhSG_wqhKxtTGvFb7LABQbLOBpquSHxXBwU_Dm0OEqVJdFo3y38fFdsJthVoqxsJh6-e95B8yYci6haK18Xt4uKMcIHehAbQQo9btPzjEi12MRVl8dcOhv0KPqcsPD9Ht6kb2jOMJUfn6BrcbtToRsexaz_pAdAZOsFOCDTzGTuin1A_dBbGEcb5OjaQDqiJ9HHyzJJfkNvnloKdfVhHlJ91UVnwYATBlZG4ot5RYpQSBrznuLbKCMBCYa2kMdg6LT33hktVccsMKLEuSpS7_l1_gVfwGdDs0PL8xFeCEieB6VqCxcQ7V3FwlFPiJReME1FhYWStJDHEOqa0yG1w5oQknFB75Ddjf8Df2KaL8IwHLo3GmgEltFLMauUkk8YbSitmXDakoKkBDgRA1lxTEFxYqg2GuqpP7bc6xAP_NrR9Awto-mcPbrR0IB3HmOdGjeLEqbwYwnrPWGUVJrVntHagKPVeVYxpUXvva6aEw2pdoCePrvuax93853XcxdBFdAX3wcIUkt_uIaaxPFbeH_b138VlqzfwttPuUF7Hv9GnLeSEhLiBMWXexxRamM3Rr0hvuhlh2_mLKIdoylCIuZv_pORJlaP0J9iEVhkxJt32J9t3OdHlU5CPX13jYHiv07Y8Qkt0YSf71b6H8rCGyxhS0Cl3dpzKy___G7rs2lZH9zbEPHoDfTekpXuetMsHZtg1cAWjHUI_-XzrfOkGhrQKqYHvUv4A2Q-QD2-0-2W8DnGXYCxe45yIsggxwXCvm0W3G3KRsFfVEX8L9zCEtM_sbdhsT66XOsGmG6bysu21nfBtSAOswG5jyDYZ86FYYVaLPLTCBKunNxeyuCuLHIEMvQIfpvXs4qR-OFanjcjca223eVGLk3jp3gRoXFY-FItuTO8Od9XLNhePeSLjRb5Q8tWUhh083j3-A42OU9nTBAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCo2TUWvbMBCA_8qhpwRcp3adrenYIDgrMSxdWL2nOgRjX2NtsuRJ57Qhy3_fuYlb2EY3g0FIn77T3Ul7ofMaxZWIQ0iWMC1Li85B8jmGeatJeOJHi3aX4iMxNBrBLRlbnwXB2zGMYIFl63I4g-PuflemFdKR7MB1HK6TpYP3UO44miwGd5kG_jIRXI794GLsX77xg2iSCQ-giyHrRuEcVcPiZ_Qi8oPJ2J8EfhhGr6KddMx_Zw2DTMDf0NXwXaZnuJUF3iA9GPv94xY1uUz_hIcKLYLUG3QkjV6TrHEwhA-Qb8wgjKrhC_QFa0PIyUsNg99TfuIaa75hQZCyxFFeNx6cwnLlvWdBP1oaS_34q1XeMalES5I58ZGW1hTcomupToI_lmJT17kuP0nNq9OiyyDdNU-hGpYnZX-ApOT-2lbhDF1hZdORr12FXKGlVJLCf1L_aby3yPdLF7tEL6RuCZ24CqLo3BNSE9ptruamtTwZRv75SX2LW7SSduyt5KbqI8Y54cbYbvpUgKkuY6PJGsVMLcliikWlJUdk451I-XJMxMoT3Hb2zfBedqU0ulvdn2a7yrFykRcV11P0cFJeS1Qlk3sxN45ujq_opbHiwDm4qXPID4dsi4fV4RdTiFYrbQMAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
    Accounts = make_set(AccountName, 10)
    by FileName, FolderPath
| order by Count desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1U72_aMBD9Vyx_AonfYpuGtEkMiopUJtZE4sOoKje5glX7nNkONO26v32XhIRC92XlC_G7d--d7Ts_cxQa-IhfLxYsNEaxOTovlBJeGuxePEKU5l9sCh6i_Iu3-K8UbBbCo6e8bpcF3ljd7vc_fWBhuByxf0qxLqvF1khZpaBjUFuY-yLVU6pjkdHaoMpY6iBmd9krlzVOYScjWFoTgXMXO0Dv1vib7bdggUncgMsFb73U0Giyr0xsTGMw3DaPpJlU8J12Tuw_rLFGRj8qauzBinK15sVivCH1DhW55q0KC8CnyUo-CRt3tJMUqQWuYAcq30YlonKgvZcYm71rCx1_HB7ViuBhWUt8b4s7BVX-t3GQJoHdRee06aooreLFe3FaaQ64t2kLcNuTxBo4Z04MIt3QSjpgQWQB8IBUmSdgZ6IkiQRg86s5lnFKWpXnUHLPDceYTcE91MdfLs9ZgdSJgktQSV1HjbyyLbDTamqJ5fQHtV-iTAa2EiGshI4aNXSdUvX2JDDHvOuMPdDXWPSWS7UWVj4BHV6Knn2hNqb_RvPgXfatI1yLB7h14BsllLdiiw16FXEmraOzBMypEhshdTLNkk4qwpU4xsXj2_g4KpxPrA5Y6dXvNUsmjVY1DC02MyoGuxR-S2NuUwV0A5GVSTH4__dICAXWh9IreE_i-33vLdD7hFE2x4XE1IPjo_5w2GtxiTS8O6EuTWoJHAw7vYNbQHNopc_ISkMsU12VMREeNnTLFJjQgyQwHmNMzeytUcTR0lsIIdqiJE_S_MnD_qD_md-0OLUHKU7hXqLMS8ujzwc0zJL8VBYi2koEXpHn8UyCion5zC-NK26KaMcW4S-0Czd2dJt85G0KLzcvfwHXB6aOwgUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceName`, `Timestamp`.**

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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWTYWvbMBCG_4rQpxS8pg4pZYENvGQlgXqExrAPcynCvtja7JMnXbKaLPvtOzk26VgHnT5Zp-fe070nHySqGuRMRtguwH0TG7UFEZscxBqs044AM5CB_L4D2ybwRMyOx2JDxtZvwvDmWiTJeiaG9LG4j-OXRVLkvAUQZOSEhYLDVpE2KMy2yyJjKieUe5buwO51Bk7stRpy2hQX4KNra_jIfdwDkkvxp_hRggWhsQDndR9J1zC6EO-FKsxoMi0vztCtruATdy7e_RKpZOVLeIJUnoFefG7qWmF-pxFEyVdLpb_cB2PIw4IXn_4DflTYilE6WJvKwKdnFgDnBpF96EO6bipYQtV0-07Vr1TG4Mqo4PZO4OLzs01EYNXp8w72UKWya6-x5isri4R7d6TqJhAnt3y3wQs3DUSUZWaH1AGn6ivUpHk2WPT8YFfw99EfUvfQGEurfCi6yvnp2F0FbEBmdePH8orHpiqwlGiq4LXw_-lvLfB7xqxdYaxxR-DkLJxOrwKpkW3dq2ppdpaDk-nlVV9hwyZbTS3Ll7ooh8JzRVAY68O9ExHmPF6ypmKm1mQhgaxEzRVZ8YtMwkn4lo-S8Hp6Ix8CySNl3QVstffWoKcOfTRpG-9BrLKSDZYDvMpvNVQ5kwe5NK6bHWPnScsj9-Ii54B_WLI7OD4cfwNozYqG7AMAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWTb2vbMBDGv8qhVyl4ScxYB3kxCMlKDW0Jq9_NZQj5at-wJe8kuw1p9tl3tpNlY3_a-p1Oj36P9Nx5p6yuUS3UDT7AlTO6gmVek4WlMa61AVaMOpCzKlLfWuRtio9B5LMZ3AbH9Zs4fv8O0nSzgOcI0JEGiwGMq2ttc5_ZNXZkcMPOoPcfO7RBik_wUCIjkC3Q9we_BKpxcgYfQBduEpdnJ80FVXgjDxDxd5hkSvBTfMRMRTAs4nH1y4nJwW01XuKKLEKpvchbj5wpkCL8UzPTeT7gQD7H_6FVfRIFu7Z5jqn7tMgH1hKoz9QI77-XXeUJGnZf0QRIJScfdN1EMCbbRxP9DCn6Cyw6tmkQjNaJpUDSMlsc9CfAH1u_oT5h4zgk-dE-yWVquK1wjd4wNcMcvWjUdIUcUgoVvkL_apd7Rplpa7aJvSbbBvRqcT6PFNmA3Onq0rUspXg6PzjcYodMYSv4koryaLzSAQvHfXmD7KWXAkXZrSkwpmhKS2IkqM8qjeO359P5PFZ3kZKBF9oa76nP1dlesTtU023TP_5am1LCVUdxkl8QVrkod-rS-aFvIjv1W-3lAX7pPcp_GrjF_d3-B314_GrmAwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVU70_bMBD9V27-lEgZ0KyAVIlJVQFRaTC0RuLDgpCXHI0nx878oxAx9rfv3DZtOvplmz8l9nvv3t35_MIUr5GN2ERqXz5KbhAyrxRKuOb2h0fDS6HmoA1cPGPhndCKJSwctBk-O2IeHsLMaVO_HwxOjyHLbkfwVqz-Qww7sVwR_9Zo2h6MYFw4zyUUG34J34Tipt0SILLeNqIQ2lvQ3llRIkwzKLRyZCjuCaajsFtp6w6IDoasLMOvSRLnwomaOwTbWoc1NNxVFqK-WdI7x4UokCQLtPZigcrZXP2EpwopP4KgDb4eSAqjGD4Cn-soHVbxBpQroEW29qTXK0QARZdC4g21BM5-Qc56yJBCzoCrEtZWJrqu6feTUAgVtwR3y2LnLF6JabOJ3K9Dl_9smfSHdDdhyH16NBj2e2owXBK749vpvma83_0WkLMVIqyQgtIuutSyRHNLNQ_2H7hqISIcrTuhSv1kw2dnMnznLIF9gLvPdyfDFSCOd-P0Yrw7C2S2bEtj9HcsHGTUM-t43SSw6nIwn0CXRtLjJzC7GqfHJ8me8ieroFNF94k7KuIastV5c9RnwxdstHHTsnMxLWnGjJd4jrYwollO3d_OKJdoXCacxH-j_k_sR4N0pop2qq6F8g4tGw2Gw6OECZpSs-DySntDm-nw4Ggdb4YLNMK1FKwS86qzMaH5nGsTttc1G6tyQsNutCRMLZzBDItKCYpIil9ZNjg-Tdl9wmhSSe8cH0Wovlbh9GW9m7VNqMs1LypqAevA0_JSoCwJ-cKu6O7erF7H7eVgr5SDHVuL9PY54_H1_vU3_Ukd-EUFAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVT3W_TMBD_V05-2qSwJSBAqjSkqtm0iHaqaBgPZELGuSaHErvYl0JUyt_OpR8UMYkHlrfc_b7OZ2-U1S2qkfqQUoWBYeKxRMukG5hoU5Ot4B1WFNj3MHMlLcloJmdVpL526Pscv7PQLy9hwc63z5Lk9UvI8_kI_qF4bfXnBlupFlaY-98ApkHtWQTBnDhBZHWFQBami_FiAS22zveFTXFNBo_hrteCD4X9Ad9q9AN8MJegn5haPDuHN6Ard5bU5yfMkfsWe6h1gOJ4CoUCbcvf_XvddHgn5wRXPwX0PuDUVc6eBivUILry7gsahlwMA-t2FcE-40CN_nSLHkv_VUo166iwIN_YDGPk_UowmSXxYxlu7p3BEG6oOdAftSaubWWKKdmd-Mp5zspjpKyUBfquwRSD8bTarfS_boFu0HNO3OAT-E9OsfQo19GaPrMzsh1jUKNXcaTIMvq1bm5d56WUXMQHxwWu0RP3YldTVR-DTDRjJddLynP0QbxEFKXbEnvM0dSWxEikPqo8SZLn0sqTOH5xEceJeojUkJf7FJc07MPZAbk5VIcdivBsN8sgui9n5Q1hUwpyo25d4Lv9izzdHbWVQcI4BJSnxr7D7cP2F7l-iva5AwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1VXU_bMBT9K1d-aqWstLAxCWmTqhZEJTqhNW8LQpZzm3g4dmY7hcDgt-86H2RjQyrLS9ubc-4598PuA9O8QHbCLjbzzQYWFlPUXnIFy6oopc5giR6Fl0aziP2o0NYx3nkiHBzAxhtbvJvNPn6AOL48gddyJJrAcaUxBW8A74SqUoT18hQWShIU5pqr-h4tjEprREosMBoKJ_XWHB2OE73EnRR4SS_RudMdcVyif8JtjhaBFNAFh9deFjgaw2fgmRnN8vEzJtFAD7m47PN7bjP0oUDluHPgShRyKwVXqm7RozOp8At1hwSeYJSw3tsE7zBhEQyR4_dtbNwyw8N1Cp3fhSkK-nkhNULOHfEayWc42VrLQt5wf9_QuPJoNfdyhyCGZqbdQLwxyrVMY-GlyaLLNJh0eFNZUhwimmvzopC6rAfW4Cvm7gbWXPOMhtMbaN33BoY2fXqiTJ4YRWbbRG_sAkHcTrhJqhR1RMuwPjCylabA0WG3Xu30UORa0jqOX_PRs_YxIgbdhO05wt7f7_6X0tJR6XyWLRO4aD5K7sNUX-1baW7RuhyVekPr9vF6zXUdFiNtzIZhF1gYW3ffqYzhTb8qVFRzdqiG76GimM6V87woI2hPYvAdPe9e9A_pCOZCmEr7BtAaXWlJmxwOXYcfEvz16o9UX7E01q_SXn6V0mVkK4VLdMLKsrme9rzDuELrY-kVvonxH0pbi7ShWtQrTdtSeXTs5HgaMalpE3ZcnZvKUmg2mXYaG9yhlb4mgVxmeS-94B4zmhiFB8V5s1YEKaS3GPfngfJ9Y_FsOj2aTKczdhWxAPf1ErcytNjogHjoonFdhi6sucipz6wHr9IziSol5AM7N64ZIcGG0bNHqsLNnUP6J_C2wserx19DPvvbSgYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVVbWvbMBD-Kzd9SsDLy8ZWCGwQ4pYG1lIWsy9LKZp1jbXZkied05i-_Pad7Dhp2RoyQ0Cxnrvnued08r0wskAxEZdJvBgoTTCExfQCYknyh_QI0zRF70Ukflfo6gQ3xOAhg8i64u14fPIBkuRqAofjlybGtU7xytnw93SNhvjlA9xl6BC0WaEnbc0N6QJ7ffgMcmV746y_wywN8MPEhpSvSOeAG0yrEAS9aQyqIyyk0WWVy7DTb6POdI6XXCZ8eoKl6BIMOMFS7PJ-s3nFEJ9JZe8gtWUNqUPZEpSOuZy3DsjuS6UMb2nLwVu9bXUzW7AI9UUbhEx6plx7L1WhzVIAb8CruJa8ExWeg_BGH9fQ3xWBno2tKG_0s6uN1r3Al0Z04NaIw1TBtOdEHpmcvKqKEnrzopTpL3xmxesV7uOeeX_lT7mZwdt4Bneaskb3MBwkW6JrmuCP8LlVeaCSG2lq6LEMsswfBUEkHbVLbmm7WGh1rhniai55X3Os-RRQc7wzvUY-gORkGrS95rDD1THmernG45q-0y-LrfzaE3brcEY1bUWz4NNNmlcKgaOrDdxqo4YrhyUYqz3up2-n-Y02TyF7QLYpA7xp-wOUzv4M5Sc8oWxaUUbQznQIjXZJon8oj8ItYCtDDaCtc240aW6sWW3x-wR_bb1I9RVL62iuOvq54svJVTnG6FOny9CPY-4zmaOjRFOOR6P_k-HWIV-aJq3n5oI7QOjF5OMoEtoQurXMzy1fKWIyHoy2-Re4xtBATp7pVdbRznjIV3wY-fXMoeKh1TLfsRSaHCaYZkYzG-f7LpLxaPR-wD_e7tbvxHUkQijVMXKDdTNTjL7fvk3qMjhxIdOMfRYdeK7ONOaKkffi3PqmhQzbt148ckV-6j3yl4FchY_Xj38A_WcTLFYGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1UUU_bQAz-K6d7aqUC7SSYhLRJHS2i2mCIRtvDgpCXmOS2xNfdOaFRYb99vjahg3WT2L3d2f4--7N9K01Qoj7WE7xFStGpMbGpjau8iqBcoDOUqd4VZsaza_p6oH9U6JoIlyxRBwdqztaVe6PR60MVRZfH6p9AtQHVYcU0wdok2N2nNRL7mO7VXY4OlfijZ2Pphk2Jvb56qyCzvVHe3_p0se-xUTl4FevPhlJ75x_TiHVMSg5Qui2jdb8BalQv1tNlUlRemHws5xI497EeqOeG6ZKRNrcd1ktnE_Qeg3FDGU6sJ8bD1wKDGvNFcwcON9Ht-xVCEeo7t2RESSn6ifkd5lAb656Yd8B_pHES6CULxiSo9pTFVmwIiyaC74Ixbj36IqW0cF1IitvWIWXirTwWt3slEGShd4zlwjpwjcJt4Y-dIMu9meRoQIiyVoxTU-CFzJd681NyKb2MAWX7uBQJ1g35s31RR9J2Yd3rhbPfpCgViU6eZZgGajM6AXvwO8r28gmK6pl9_TQBhlbAjQpRsxCfv6a-w3RiSxEl_SASBXDJl2dpl9IslRVxVYET9Ikzi0DxovWCAh1Hhgt8edj_ct46lK2mpJnRuaGK0evjo-FAG2J0NRRntnLyNNoftkRzrAWGG2HJTZZ3_CfAmFnXdOQepzWEQRGH0rDDCJOcjHAJ2hcdjQ6PXu0PhyN9PdCy_AIoYSboLbMlHqv2NfRIMM8hyUV03TnP0lODRSqeK31mPV90X1k3G_pBavBj2Ur5rNhV-HD98AssDDHS8gQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1VXU_bMBT9K5Zf1koZtF0LUx8msRZEtTEhyNuCkOPcJh6OndlO2xTYb991k7QdMI2Rl_rj-Jxz7_V176liOdAxveJSKyCH5DNTiViLgkyZY-R0NRfSGeaEViTUWloa0J8lmCqElcNzh4fk2mmTv-_3j0ckDC_H5BVUkZrCQnC4NJqDtacLUM5G6oEsMzBAhErBetytEzl0uuQTYanuDIZZdwuKFMEP5b8ovVStaCwUMxXxQVnSEYrLMkG2PY_vLDHg9xMibXEAK-jWVGdCwjdcR_VfpBNRs2H0gIgGJKINOqLdrfQ2QGZ4JhZeyGGO6n1tnlG2-B1pvH7K2QTCdZ4j-r0UOCmYc2CU3RJ3msRNatRXD8qYJa3riBJcJi-jbpmqvBtbKV674Lqo6lGuF9CuqblI0dnO2kTqMiEWU8lSNGX0QiRgyB1US20SzDdnjmeY-CYGwLL6YikyL43DorWZ774ikNpdDfTfP-PZIv2HkUDKxnUo9kMziAfNAN0lRiygmab7k7kr2nPN8Cl1YnQR61WDYuvSQCx13MyXzLJYtIqM38WSrT35jmYvp1el8rdkghU44HlConLQ6w_3e8owZXW-ZNgXCRRSVzk2C7HciMJt8_jXND7h9y4efOl-AHckxO6yjuVFQOp-9Jc12F5bHGmJFb5kLgtekAjICee6VG4Drr1cn58MRkcBmSnhBPa6SptzO9JnW39QXkGhjZslraVZgi-OKSVMoY4Zn4X_fK-YBONC4SS85eDbdecG8KlUvJqpC6FKB5aO-8NhL6BCYT8vmDzXpcHFwfCg16hdY9MY4SqUykSatSYmzEGqjV_el8LtXDgDIfBMCRRDsu807I-OjnEr7PeGHze_o6MevQkoXhyknsJc-BJo5dH3zWpYFT49FwxfMgW0Bc-SMwEyQeQ9Pdd2U2qE7a4LfcRw7Im1gH8HzpTwePP4GxsN8kBWBgAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCp1V204bMRD9FctPRFpIQguoSK2ECIhIUCGyfeoiZLyTrIsvW9ubEG7f3nHs3BqooEYintnjOXO1H6lmCughvXQn98BJm_RVzfgdeHLOPFgmyYUZgwLtaUZ_N2CnOdx7PNBuk4E3Vm13uwd7JM8vD0mywXT5tpVC92AsOFxaw8G5kzHqXKGfyKQCC0ToETgvjL7xQsFWi3wjbGS2ulVrgSk0wYX0ic6ZxnLYdqIEAqhowvEIOhUSvmN8aPaFbBW0dgGwg_8KmpG5vP95qYk2o9z6m8kzOwI_YzokDmyIg3ALLDASV7OJRv8JV2U8aSzZ6mvhBQL0KEW88Onry9wDN06M8VhYIYfpwLFRCsVzoYFUzN0wPcVYFsjk4rGFElMpMNW-gqEn3hjp1mEFvWpuoXExVCWUuGP-IUoO7horHYsSblyCaV-6OQRj9a5sVI2KDQ8u2VQaVpISpBhjn5ChNYq4xtWCC9M4UjNfbXiUA1oLK6bfmpFlqsc8WyqP6npFscE74FbUIcEE9AiTtEFRmwlYV4GU0R7Wh7T5a6aOjZTAZ9VsYy8NhcRfy7QzasLmnbc0bLk0OjXOLZZIPIg6SjsXJ70fg6PViraW7bQYDpmGQ6XhwE3ZyHkEoX3-2QN0okRo4FQedbsU0PBiX3KjotRab7CN8Zj6yuiV8ZjJn5YKzNzK10Va07i8EuBrE-MCfG1aZoo2x2jTRKfRwobB_OjWu6dplaGg6zHOAIsA3jNpiA9t8sFZLCjwysQUFWl1dw92OvjXXTb1zY1pfN34mLcnUlvzC1uP5HjtOc9UnZF4UQbns0UY2SueZOSIc9NoPwNEb95MVLb5ac3UFdTG-n45p--XeO9bbMoeuDhoRr_3uWASrM-Fl_ChE__BNLSAb5Pm076-ELrx4OjhfiejQiN0zOQZvhGo6u50EscA8IoSfooElRhVc-pjND0yNqgTywqJEt5CjtXVAsnQ3E-adzu7aLSzi5_z7t7-l9n-OqPhKvbTHgxFyLbRAf2YtPm0Dgm5YLzClNM5uF-eCpAlIh_pmXGzaiJs2QX0GQNyR84Bvr_eNvB8_fwH3PtJtsAHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 14 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVUYW_aMBD9Kyd_AiltSbu2G9ImVVBUpFIhyLelqrzkIN5iO7MdaETpb9-ZEBjqVjEtnxz73bt3785eMcUlsi6b9McwEAaXPM9hpFMxEwl3QisWsJ8lmirCZ0e4szOYOm3kSRheX0IUjbtwEHqr-LccJSoXqz4uRIJjoxO09nZBezZWL7DM0CAINUfrEzw5IbHVhi_A57oVZu0dJlZAH2VU6GwGsyaH_E0ezLTxCmpsayByfKCKiP4VWjHbRJ7iM8asDVylsFXT01LS771QCBm3ELOGPWY1lf_-HvDEVeX5Ly4-fopZQPETlNoh9NH-cLqgdO2d_AnOhXWmOhTuNODGrL18KmVfwedXYjU4r9W_Lz5CI4XiOUzRLNAcV4Mvuo-qiqY9rRQmXpUl4TvdY71EM82QLN95b0oSnGTcd-_Q-wPxW_sLz2A9Q12FN6pY7jryL07Xg3XygK6ZtQlJqSmn6N4etP-njwdtfIHC6O9kEEQ0qtZxWQRQD7cvNoCm7OAPWQK4SRJdKrcB1JqGSjhBU6DmW_ye4M3RAdUEC23cMG3SD1O6nr4lpDcxothc2PcvM8_RuEi4HI8BHs87M0jvhEqqoRoJVTq0rHvVCZhQjmaS53e6NLQVnna21FOkSRWuIl6JqShlk7PHHc618Qf3tDQ8H-nF5kkhhBTOYIRJpgSlI8KvLAo750TbCek4Ci-vzmn9gT0GjCKIv48z4U2l4Sb0arsbVYU3YMSTjJxlDXiYDgTmKSFX7E7bTdMItm82W1NJ9sZapNfQmRLXj-tfW74LdEUFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 15 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVUXW_aMBT9K66fQEppmVY2IXUSK3RFG1UF7GmpkOtciKfEzq5voGnHfvuuCaTVPrQ1T8m5x-fcL-dRWpWD7MsJJKVXYqqsd_lGIYhLk4EYIJml0uRlJL-VgNUc7onpJydiRg7z4273zZkY5wVz-uJfIrEdwtpoCOhoDTYg38UmBWYauwJPxtkFmRxabfFOqJVrddN2w4mt4Iet9z5gNVYFQSKWwYYzA-tZoeYFk2sujmmJ3xhKRSw7k9Hw82wQS-Hwz4R8Jx3LX71wV5OwjsCLVl5mZAr2dHcecM0ZrBUaxQW164PP5Y39IVqxPDo6mo4Gw8VktKizYKBD9xTLiI1raBEYk1ENt5sc3qNTidCKdCqWLK1sJeoDxwiZajqgERQ1DWBiq0kiVb5x4fKVTcRAB-68KkCcn3MwcC-CAiTPzT9at7GHNtwZq7ASYWn8Xyv9oB6gA_dQV7ZqvnaTLNB9BU1izlP2pPIiEvVSBIWo0eI3lyWAN4rSSMyuBq_OetGzlKPafWwNGa7Zrm7QafD-6fxvoQuX51z3J2M5OoXCIY2Tg_s44Q3HMoMheI2mCD7_dy1UBkhzQxm8gP9ilyUC3z-rq7GdGFvyFsp-7zSSxhIvoMquXIkMdTune4cZrAENVSyfmlV6ML7g8a4cBri-tRzIDSHMQafWsAerfJHz7uu3PXkbSb6kLDKEpQntdDZEH_domEPIXumUeyoP5HFyaSBLmPkor5yn6_oP8zRlueW8_cB74F8JYQnb2-1PYJzAHYkEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 16 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpVU24rbMBD9FaGnLLjZpCVbCGwh5EICzdbUhn2ol6DIE0vBklxJzoVs_r3j2NkEyqZd4wdp5sw50lx0oJopoH36DEsSCchzMrTAvDSa4H-ygt2AdTSgv0uw-xh2HvH39yTyxqpP3e7XHonjsE_-SZHoEWwkh4nMYbwB7dHySrYCLBCpM3BVzMJLBa078o2wzLS64u6CGfAKEO8LII-PJKEVz0kK0oReYK3K_oTXIqBTt5VeILbNXLFLKDGWvONWt91iV2kQ_N7DrF1xg2F90r_NUIhbDHylEnqVjonJU7AhQ69gbsH0nrQSKjX4olwmNMCY7XZrjfHNBpasKFy9ET413L2h6gXG5ZIvhFc5GuqzJjRSzHqwcybzGhayAiwvG9oYmBpKv693EbcAemi0Bu6vSMY7LhjWuEb9eB7Ui_EwrBfeKM4aRp1JvWuuWlizRiYSY1c4z1QRkLqJqvQEb4kKrrIRkGg6-Nx7aLRnWnqJ7aiz0BoOzl1i_nINjVJMp98xiQH5CYWxfpaeFWcpzoAtcxiB41YWVTP-5-SwHKyPpc_hIwEf11lZwCHVfD_Tc6lLD472HzoBNgUWcMPyqSkR1--2O41EBBiJxUN-ITNxVh7iTGXGVuYQmaXzSAroVdJbiIELLVEIqX7RuNvr9Nqdzhf6ElAcamQbwUpWqTW6QhwaazW4SDhnXGB-6Rk8SycS8hSRBzo1zj_VD9KlyvSIF3AD5wAfHm9LOL4c_wB-obp7uAQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 19 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCpWUUU_bMBDHv8rJT62UDopaTeJhEitjVIOJ0WgvC0LGORoPxw620xIx9tl3jptmCDagL5Xt_93v7u9z7pnmJbJ99h2Rl_CRi5u6gpnFHLWXXME5CrNC27CE3db0n-KdJ_nODiy8seVoPH4_hTQ924eXMmT6EFdS4Jk1Ap37tKJzl-lfsC7QIki9ROel0ZdeljgYwgfgSzPYmxTDrSjTQL_AFlZW3oHndomeQjd00WNz7vkVd5uYwYY6M2XJdX4iNULBHWSx8Vh1xoDO4HnpJdcNDDJWcefWxuYZSyi6B8b14lbNjNYoQicZGw63JX_RZq2flkl2Wt6qwRujXNQb-0IVbZ7RZ_Sj4LSL8HbzmN_F1SqsLgOK6tiWcWbWaBcFKgVcBEBv3mPHqITBkVT4leaDLud323sIdiH4Hd5hxFRrV8TV8D_uddVlLGYPv5e9nuuVucERmfqsuy1-ex1_eb34dhLdhHZm-xav4nR2nUIuLSVTzb9bdrdKlHnfrqGN17fbzVU7wpU1P4kGKc2387ysEogvIvAS6MjJMzkTOBDC1Nq3gljtXEuaoDD8G32f4MnRo1TnWBnr53mHn-f0uG2t8BBd-67I3Nd9EbhC61PpFb5B_2bKtUW6Ri2auT6Vuvbo2P54MtlNmNQe7YqrY1Nb2tybvNvdQBZIwdI3RCjksujYM-5xaWzY7lkH7TsgSSm9xRRFoSUBKeEPlo6n0ym7SFiQ-uYQr2Xw1uhwer_ZTZsqGHDKRUEGs048z48kqpyU9-zYuPbuSNbfOXugFtyBc0ifVG9rfLh4-AP21hL7kQUAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 20 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVU22rbQBD9lWGfbFAd27gEDC0EOyGCpriJoA9VKJvV2Jqy2lV3V05Ux_n2jCxbdWgDvfhFMHPmnDOX9UYYWaCYisX8E8yx1LaGzyhLa-gHZrC0Dhay1lZmnNW0RleLSHyv-JvgQ-DCkxO4CdYVb0aj07eQJIsp_DlXaua4JoULZxV6f75GE3xqHuE-R4dAZoU-kDVfAxXY68N7kCvbG0_yfgdKDfCPXRyp4gOqqqlrkxek8SO3yXxP0EubXlvggIGpiOAodF0Zg-5FIjaNLev28H6nOMtJZ1C23tGDlpVRObd6Vx-7cTvKtopnEBsKJAP3tu-6s_fu6TUnnSQHG_jMlvVAFRmk1Xg4mhxvwEnjbXEveXzZjqdg8-CVozJARj44uqsCm1yTbFx2vvZuZrYopMk-kEHIpWdHR5qNk8em42-oAiS8FB9kUUbQrrHpIurGHf2GMoIzpWxlwg7Qar86kOjX1AuqayytC3F2kI8zvk1XaZxj2y9fwN-ettToQkJB4z9V_ofy0iG_K6Pq2FyR4RV5MR1NJsNIkAno1lJf2spxcDwZDPdyN8jFFGrWymmVH1zMZMAVHyyHzw9PgXMFBYcJqtwQKzHTF5GMhqdjcRsJPhLmmeOSmpFb02Q3-2hSl800rqTKee7iAI6zC0KdMXIjLq3frZRhP09BbNm7P-O3wX8UwVW4vd0-A2CIzshxBAAA) — prefilled every 24 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
