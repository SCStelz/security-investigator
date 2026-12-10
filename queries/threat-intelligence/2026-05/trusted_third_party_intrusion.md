# Trusted Third-Party Intrusion (HPE OA / HPOM Abuse) — TTPs & Hunting

**Created:** 2026-05-12  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceRegistryEvents, DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceImageLoadEvents  
**Keywords:** trusted relationship, third-party IT, HPE Operations Agent, HPE Operations Manager, HPOM, HP OpenView, opcacta, opcle, opcmona, opcmsga, network provider DLL, NPLogonNotify, NPPasswordChangeNotify, mslogon, password filter DLL, LSA notification package, passms, msupdate, credential interception, web shell, Errors.aspx, Signoff.aspx, ghost.inc, ngrok, RDP tunneling, WMI lateral movement, abc003.vbs, external IP discovery, Ipd file, icon02.jpeg  
**MITRE:** T1199, T1078, T1556.002, T1556.008, T1505.003, T1059.001, T1059.005, T1547.005, T1572, T1021.001, T1047, T1016, T1018, T1083  
**Domains:** endpoint, identity  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Microsoft Incident Response — Undermining the trust boundary: Investigating a stealthy intrusion through third-party compromise (May 12, 2026)](https://www.microsoft.com/en-us/security/blog/2026/05/12/undermining-the-trust-boundary-investigating-a-stealthy-intrusion-through-third-party-compromise/)

---

## Threat Overview

Microsoft Incident Response (DART) reports a **123-day stealthy intrusion** in which a threat actor compromised a **third-party IT services provider** managing the victim's HPE Operations Manager (HPOM) / HPE Operations Agent (HPE OA) platform, then used that trusted operational channel to execute scripts, drop tooling, and steal credentials without triggering classic exploit-driven detections. This aligns with **MITRE ATT&CK T1199 — Trusted Relationship**.

### Attack Chain Summary

```
Compromised 3P IT provider → HPOM operator console → HPE OA on managed hosts
    → VBScript discovery (abc003.vbs) + web shell drop (Errors.aspx / Signoff.aspx / ghost.inc)
    → Malicious Network Provider DLL on DC01 (mslogon.dll → NPLogonNotify/NPPasswordChangeNotify)
        → cleartext creds to C:\Users\Public\Music\abc123c.d
    → Malicious Password Filter on DC01/DC02 (passms.dll registered as LSA Notification Package)
        → encoded creds to C:\ProgramData\WindowsUpdateService\UpdateDir\Ipd
    → msupdate.dll exfil (SMB → icon02.jpeg / SMTP "Update Service")
    → ngrok tunnels on internal servers → inbound RDP from threat actor
    → WMI used to push ngrok to additional hosts
```

### Distinguishing TTPs

| TTP | Detail | Why it evades detection |
|---|---|---|
| **HPE OA as delivery channel** | `opcacta.exe` / `opcle.exe` (HPE OA action / launcher agents) executed `abc003.vbs`, dropped DLLs, modified `Signoff.aspx` | Signed, allow-listed enterprise tooling; activity blends with legitimate operator-initiated automation |
| **Trusted-third-party origin** | Operator console (HPOM) and the credentials driving it were owned by an outsourced IT provider | No internal user attribution; perimeter trust boundary effectively bypassed |
| **Network Provider DLL hijack** | `mslogon` registered under `HKLM\System\CurrentControlSet\Services\<name>\NetworkProvider` and added to `\Control\NetworkProvider\Order` — DLL exports `NPLogonNotify` / `NPPasswordChangeNotify` to capture cleartext creds at sign-in & password change | Uses documented Windows extensibility; no LSASS injection or token theft signal |
| **LSA Notification Package** | `passms.dll` added to `HKLM\System\CurrentControlSet\Control\Lsa\Notification Packages` on domain controllers; `PasswordFilter()` API receives cleartext on every password set/change | Loaded by LSASS as a "legitimate" filter — typical LSASS-protection controls do not block it |
| **Encoded credential staging** | Captured passwords double-encoded (Base64 + custom alphabet) and written to `C:\ProgramData\WindowsUpdateService\UpdateDir\Ipd`; companion `msupdate.dll` ships them via SMB as `icon02.jpeg` or SMTP with subject *"Update Service"* | Cleartext signatures and DLP keyword rules miss the encoded payload; `.jpeg` masquerade defeats simple file-type egress filters |
| **Web shell persistence on web tier** | Initial `Errors.aspx` web shell drops files; later `Signoff.aspx` is **modified** (not replaced) to load `ghost.inc` from `%TEMP%` | File-creation-only detections miss `Signoff.aspx` modification; servers in scope had no EDR coverage |
| **ngrok-fronted RDP** | `ngrok` deployed on SQL-01 and other internal servers with outbound internet; inbound RDP arrives over the tunnel | Defeats perimeter ACL / RDP brute-force telemetry — the inbound source IP is loopback / tunnel egress |
| **WMI distribution of ngrok** | Compromised web servers used `wmiprvse.exe` to spawn ngrok on additional internal hosts | Lateral movement without SMB/PsExec signals |

### Coverage Delta vs Existing Query Library

| Existing file | Overlap | Gap this file fills |
|---|---|---|
| `queries/endpoint/startup_folder_persistence.md` | None | Authentication-package persistence (NetworkProvider, LSA Notification) is distinct from autostart persistence |
| `queries/endpoint/rare_process_chains.md` | Generic parent-child rarity | No specific HPE OA / `opc*.exe` parent chain |
| `queries/endpoint/smb_threat_detection.md` | SMB-based lateral movement | Does not cover `.jpeg`-masqueraded SMB writes to staging shares |
| `queries/endpoint/rdp_threat_detection.md` | RDP brute force / lateral RDP | Does not cover RDP arriving over ngrok loopback tunnel |
| `queries/identity/aitm_threat_detection.md` | Cloud token theft | Does not cover on-prem cleartext credential capture via network provider / password filter |

**This file (NEW):** End-to-end on-prem hunting for trusted-third-party IT tooling abuse, authentication-package backdoors, and ngrok-fronted persistence — modeled directly on the May 12 2026 DART case study.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Suspicious LSA Notification Package (Password Filter) Registered](#query-1-suspicious-lsa-notification-package-password-filter-registered) | Investigation | `DeviceFileEvents` + `DeviceRegistryEvents` |
| 2 | [Suspicious Network Provider DLL Registered](#query-2-suspicious-network-provider-dll-registered) | Investigation | `DeviceFileEvents` + `DeviceRegistryEvents` |
| 3 | [Unsigned DLL Loaded by LSASS as Notification Package or Network Pro...](#query-3-unsigned-dll-loaded-by-lsass-as-notification-package-or-network-provider) | Investigation | `DeviceImageLoadEvents` |
| 4 | [HPE Operations Agent Spawning Script Interpreters](#query-4-hpe-operations-agent-spawning-script-interpreters) | Investigation | `DeviceProcessEvents` |
| 5 | [VBScript Discovery and External-IP Reconnaissance](#query-5-vbscript-discovery-and-external-ip-reconnaissance) | Investigation | `DeviceProcessEvents` |
| 6 | [Web Shell Creation or Modification on IIS](#query-6-web-shell-creation-or-modification-on-iis) | Investigation | `DeviceFileEvents` |
| 7 | [Credential Drop File Path Indicators](#query-7-credential-drop-file-path-indicators) | Investigation | `DeviceFileEvents` |
| 8 | [Filename IOC Sweep (mslogon / passms / msupdate / ghost.inc / abc003)](#query-8-filename-ioc-sweep-mslogon--passms--msupdate--ghostinc--abc003) | Investigation | `DeviceFileEvents` + multi |
| 9 | [ngrok Execution and Tunnel Network Activity](#query-9-ngrok-execution-and-tunnel-network-activity) | Investigation | `DeviceNetworkEvents` + `DeviceProcessEvents` |
| 10 | [WMI Remote Execution Spawning Tunnel Tools](#query-10-wmi-remote-execution-spawning-tunnel-tools) | Investigation | `DeviceProcessEvents` |
| 11 | [Image-Masquerade Files Created Over SMB](#query-11-image-masquerade-files-created-over-smb) | Investigation | `DeviceFileEvents` |
| 12 | [Correlated Defender Alerts for T1199 / Credential Interception](#query-12-correlated-defender-alerts-for-t1199--credential-interception) | Detection | `AlertInfo` |


## IOC Reference

> The DART blog publishes **filenames, paths, and registry artifacts** but does **not** publish hashes or external C2 IPs for the credential-theft DLLs. All indicators below are behavioral / path-based.

| Type | Value | Context |
|---|---|---|
| **Filename** | `mslogon.dll` | Malicious network provider DLL (cred capture at sign-in) |
| **Filename** | `passms.dll` | Malicious password filter DLL (cred capture at password change) |
| **Filename** | `msupdate.dll` | Exfil module (SMB → `icon02.jpeg` / SMTP "Update Service") |
| **Filename** | `abc003.vbs` | VBScript launched by HPE OA for discovery |
| **Filename** | `Errors.aspx` | Initial web shell (file write / upload capability) |
| **Filename** | `ghost.inc` | Secondary web shell loaded from `%TEMP%` by modified `Signoff.aspx` |
| **Filename** | `icon02.jpeg` | SMB exfil masquerade file |
| **Path** | `C:\Users\Public\Music\abc123c.d` | Cleartext credential drop (from `mslogon.dll`) |
| **Path** | `C:\ProgramData\WindowsUpdateService\UpdateDir\Ipd` | Encoded credential drop (from `passms.dll`) |
| **Path fragment** | `\ProgramData\WindowsUpdateService\` | Attacker staging directory |
| **Registry** | `HKLM\System\CurrentControlSet\Control\NetworkProvider\Order` — `ProviderOrder` value containing `mslogon` (or any non-default name) | Network provider DLL hijack |
| **Registry** | `HKLM\System\CurrentControlSet\Services\<name>\NetworkProvider` — `ProviderPath` REG_EXPAND_SZ pointing at unsigned DLL | Network provider DLL hijack |
| **Registry** | `HKLM\System\CurrentControlSet\Control\Lsa\Notification Packages` — value `passms` (or any non-default name) | Malicious LSA password filter |
| **Process** | `ngrok.exe` (and variants) | Tunneling tool for inbound RDP |
| **Process tree** | `opcacta.exe` / `opcle.exe` / `opcmona.exe` → `cscript.exe` / `wscript.exe` / `powershell.exe` / `cmd.exe` | HPE OA spawning script interpreters |
| **SMTP subject** | `Update Service` | Email exfil from `msupdate.dll` |
| **ATT&CK** | T1199, T1078, T1556.002, T1556.008, T1505.003, T1547.005, T1572 | Primary techniques |

---

---

## Query 1: Suspicious LSA Notification Package (Password Filter) Registered

Detects new entries in `HKLM\...\Lsa\Notification Packages`. Windows defaults are `scecli`, `rassfm`, `kdcsvc` (DCs only). Any other entry — `passms`, `mslogon`, etc. — is suspicious and must load as a DLL into LSASS, giving cleartext password visibility. Joins to `DeviceFileEvents` to retrieve the on-disk path and invokes `FileProfile()` to flag unsigned / invalid-signature DLLs.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
mitreTechniques: ["T1556.002"]
title: "Suspicious LSA Notification Package registered on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Treat as confirmed credential interception until proven otherwise. Isolate the host (DC if applicable), capture the DLL listed under C:\\Windows\\System32\\<name>.dll, submit to threat analytics, reset the krbtgt and all privileged passwords twice, and review domain replication for the same package value."
adaptation_notes: "AH-native. Uses FileProfile() so retains AH-only deployment path. ingestion_time() preferred over Timestamp filter for CD; using Timestamp here so it doubles as an investigation query."
-->
```kql
// Suspicious LSA Notification Package (password filter) registration — adapted from DART blog (2026-05-12)
let lookback = 30d;
let defaults = dynamic(["scecli","rassfm","kdcsvc"]);
DeviceRegistryEvents
| where Timestamp > ago(lookback)
| where RegistryKey has @"\Control\Lsa"
| where RegistryValueName =~ "Notification Packages"
| where isnotempty(RegistryValueData)
| extend Packages = split(RegistryValueData, " ")
| mv-expand Package = Packages to typeof(string)
| extend Package = tolower(trim(@"\s", Package))
| where isnotempty(Package) and Package !in~ (defaults)
| extend DllPath = tolower(strcat(@"c:\windows\system32\", Package, ".dll"))
| join kind=leftouter (
    DeviceFileEvents
    | where Timestamp > ago(lookback)
    | extend DllPath = tolower(FolderPath)
    | project DeviceName, SHA1, DllPath
) on DeviceName, DllPath
| invoke FileProfile(SHA1, 1000)
| where isempty(SHA1) or SignatureState in~ ("SignedInvalid","Unsigned")
| project Timestamp, DeviceName, Package, DllPath, SHA1, Signer, SignatureState, IsExecutable, GlobalPrevalence, RegistryValueData, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bNhT9K3d6kgHFdbKtD-lazIjbNWtaBLW3PpTFwFDXNhuK1EjKrpCmv32HkmUnbQb0cQ8L8iBT9_uce6ibzMqKs9Ns3oRaK-2aQBfzKb1xUS-1klE7S5dSXcsVU34pQ9g6X9ILbSL7Eb3llQ544jIrsr8b9u2CP0WEe_SIvitiPURc7iL6LqLvzURzMjn-iWQp68iw8a6i2fTtgq6MW1F-Mjl5fDT5-ej4ZCSs4UglL2VjYqCnVLZoTKv8vciCYmW0yAqReaRbVt3jdanCRonsw-iJsDPeaMV9N759vmEbg7CfabtGb6TtikMq6K-oK85H9IzkyuXH69HBZvB9xS2tZaBfRSbEmbPROyPERZD4_Y3xn9I0_AYA0NMvJLKHRhTu-ulgXeSqjm1-L8RMRtnVguGzLfe-mEOojY7fWhdIh__Oqdoc8adaHvzgto8QHcW2ZrfM4Y9BPJAG5tEZt2Wfw6TKu9ZRdzEYjEYPtjC8pbupf9D2C-UDkHezzYy5lHF9JxsqwrBSPnUqxFbb0m0DUregZPXjiRB3akgNj0tj0HMX9KPTlq7h8tTwMroG5KNcWMJfTwZQnAcipNPvIUNv96_1vnCmZJ8O97a1dx9ZxV3ORIWC5i-nx8XgLuyIwIa77_dvPqOYjbvmtI586R12iPPe-3gymdybej_y9BLxPM31ysrYeJ5HGVNTGLrI0imX53YjjS67LfnDhu5sR5Wh3AVaD1FWdXGvsv2sdyUOvXRxffFV1oLOw_NPrJoorwx-_WbclTSXnpGercLJA7R9y7Xz8bwcEp8n5fGN4RkH5XWdkIH-zDiizkCWtwQMvQaVAfjLVxevhRiPx_1Kigc3bkzveiod9ERihr2MFNRrSEG9gFA-OwtAyLSjMU1tSy5i4l3OdtCvJHJVKKgKkC1nC-KoxsNLHSgclDKtQtWESMbJkqAjkmYXFygdewgVnc8LWukNOEjKsPQRXKO9hm500Fca-96O6Xfwu9ver9mczjyniWyYUCtqPyp1uEYYkDXl70kV7rFqlNyWRq6o2TGCHiXDRJSjMMCaag1jAAIAfVzoaL73avH7iySx_ebmwKrb2yHe_wj_hxBeesZ9b1V7bl9rC_kM2enjSZGhD_Zweukaj6Pj8WSH3hzVeBQO6NZ6tR5APYMQrJxPx2dAH_VraaZKcQgwqXT0vGC1thrZEO_9B2w7K1dVkFgupyrhivNs4VnGNE7l7FL7CuWrfTzqqlLccQf9RW2SlGFaPZhb6OMYauRMEsM0srUDQgCe9JJkjTtUJY0aFaTwKZLmkIwSbibRtkRMKDud4RoS4t1wEQkxP1xF4pf0pfUs3UEF-HCF1rrLdd0XbqVpo1bgkOeAT5kU_9pfxVXsEJMmVQxeGF4h3UAIYL3VSSmTDYRTYxlKV0ksgueu6q7jJRQ_BQzpU6PerdwmiWqCMs0otjNeaqt343x_sztd4O7HdF9LtdaW98bn5QvNpoTlTbbX4dPD4y2IEKYBjWSn0Td8--H2H5DbukhqCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 2: Suspicious Network Provider DLL Registered

Detects custom entries in `\Control\NetworkProvider\Order` and their corresponding `ProviderPath` registrations. Windows-built-in providers (`RDPNP`, `LanmanWorkstation`, `webclient`) are excluded; everything else — including `mslogon` from the DART case — is flagged. Joins to `DeviceFileEvents` to retrieve the DLL path and `FileProfile()` to confirm signing state.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
mitreTechniques: ["T1556.008","T1547.005"]
title: "Suspicious Network Provider DLL registered on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Network providers run inside Winlogon and can capture cleartext credentials at sign-in via NPLogonNotify / NPPasswordChangeNotify. Isolate the host, capture the DLL, reset credentials for every account that signed in since the registry change, and audit the Services\\<name>\\NetworkProvider key on peer machines."
adaptation_notes: "AH-native. Two-stage: first build the suspicious-provider list from ProviderOrder, then resolve each per-service ProviderPath. webclient is added to the default exclusion because it ships with WebDAV-enabled Windows servers."
-->
```kql
// Suspicious Network Provider DLL registration — adapted from DART blog (2026-05-12)
let lookback = 30d;
let defaults = dynamic(["rdpnp","lanmanworkstation","webclient"]);
let SuspiciousProviders =
    DeviceRegistryEvents
    | where Timestamp > ago(lookback)
    | where RegistryKey has @"\Control\NetworkProvider\Order"
    | where RegistryValueName =~ "ProviderOrder"
    | extend Providers = split(RegistryValueData, ",")
    | mv-expand Provider = Providers to typeof(string)
    | extend Provider = tolower(trim(@"\s", Provider))
    | where isnotempty(Provider) and Provider !in~ (defaults)
    | distinct Provider;
DeviceRegistryEvents
| where Timestamp > ago(lookback)
| where RegistryKey has_all (@"\Services\", @"\NetworkProvider")
| where RegistryValueName =~ "ProviderPath"
| extend Provider = tolower(extract(@"\\Services\\([^\\]+)\\NetworkProvider", 1, RegistryKey))
| where Provider in~ (SuspiciousProviders)
| extend DllPath = tolower(replace_string(replace_string(RegistryValueData, "%SystemRoot%", @"C:\Windows"), "%windir%", @"C:\Windows"))
| join kind=leftouter (
    DeviceFileEvents
    | where Timestamp > ago(lookback)
    | extend DllPath = tolower(FolderPath)
    | project DeviceName, SHA1, DllPath
) on DeviceName, DllPath
| invoke FileProfile(SHA1, 1000)
| where isempty(SHA1) or SignatureState in~ ("SignedInvalid","Unsigned")
| project Timestamp, DeviceName, Provider, DllPath, SHA1, Signer, SignatureState, IsExecutable, GlobalPrevalence, RegistryValueData, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-KzcBBSRMSexg64d0KRbE7eotzYzYWz9EWcBQZ5sNRWokZUdI09--o94se85a7Mu-LEAg63gvz91zvNNjoFiGwUkwLWwuuNCFhUt0a23uYWL0SqRoYHRxAVe4ENahwTSIgz8LNOUMHxwZHh3Bl2xNZWuYE1pBUhwPht8BS1nuMIW50RmMzq5mcCf1AsLjwfHLg8H3B8PjKFESHaQ4Z4V0Fk4hLQms4OF1Epg0V3kSxEkgmcqY8kGtqyJU0jXecSlQuSS4iV7VnjYwW3TkNFFAfyNcCY51jqZ8syJDW598gvWSsgahFmi9-1snMgwjeA1socPhMtrWa338giUsmYUfkyBJzrVyRsskacrTxk-SX41_BPt9_M5kgZfED5x-hiRorXZsiAZUKfRyAptL4cItNyPmWAxVbTrE2eoAH3LWMybbjR-nwZU56nlIXij_6JmIZOS01Gs0IellYZWypVCdRrRTJGGVdpjlrgw7FdjC8Y1QnyFsue_MU0pIKO46RaJ2P3dfw9sznN0yKaHOYorGO7dJ4tOpRLsUBnscPUPchLml5-2fKkgnhnFXh98CkITXf_jHzbeRf_wNRwzDuJ9K1APWBarKuuciRD1UIyk90h4og7lkHG_rPth93dtnL6YljYvsSmv3oqnd-UmSfBAq1WtqjqhSWtOrMPsVKkgftVBwT7JTiXOnC5pAEPbv7Fsh8d_d12ezfatlQ1anmxv9Eant6pie2Rim786o4I15oiKg4dY_704-EZiVvkfwWKnic3qEtfVwMBj0aBK2vhT-kPwZmIqFYq4wOKXZhjV7SeClmI7VikmRVlf6N2UrWdONLdwZpU5TMcvjLWQt6x3GNpnKsYl3wsYwtm8ekBeO3Ul6-0nqOyYnBik-Ko4x7OmAK8y1ceO0jTz2e8MUEkdouRG5p4a2xwgdAbXAC-toERCPRqClROGLU7MaGG6JwgDXxqDNNTWTWkD_um3tHnsITXsd3BVCugMKk3fjLrwaTS4nMVxUC-XDZqHE0G0TmlJEEz5wWaSYvgJc0SJ0Sx8VpcV2udGIIgUvzSxtNWqMas0R2HrVcdbTtTCXbLHA9BB-pm6v5u5ub3uZQV-bFdZuaK3mPj9fhH5fRV6VazUXJgPfFB6FTwQPiQAizLiZcPJrVr7pVr5v7cfHTQs9PbW-_mfzP2RzbpC-xBQvx-q9UDQbbXDychAHQhFrdDnf6cKQaHg4aNia-gyFK4mqpVgsWxLPyd9CGy8-J7YJomDyjNPasaSSCWdwhnypBEUjf9c3dJOR6yyj-YnpGa_YIOO2izYsmEJR-Sy9eK7q4vkcOVP0n_sRA1wiM46mMfAuuAXmqnw9qSvB4HJy4Y0vtRPzEo7ofcKspWjp-ZLRqK8PDmlSaeknpa_qUlsXd2GaOsdUeYvbseY0aSvugXGuC-VIuYlPvU8ILLVA7aFpwBJ4FTausmHUHa467q_rH_yX9es9qxru6TuDCpEj_c4Yp4ZD6_n0eFw5wrlQoqnp9WMjndGXGJX4fa3eKY_TtwJlSpqPQTdoTzY_n6gb7JmljIMTZwp8unn6CyxA92HzCwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 3: Unsigned DLL Loaded by LSASS as Notification Package or Network Provider

Complementary load-side detection. `lsass.exe` and `winlogon.exe` legitimately load notification-package and network-provider DLLs at boot; an unsigned or invalid-signature DLL loaded by either process — especially from a non-`System32` path — is a strong credential-theft signal. Particularly valuable on hosts where the registry-write event was not captured (host enrolled after install, or `passms` / `mslogon` registered prior to lookback).

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "CredentialAccess"
mitreTechniques: ["T1556.002","T1556.008"]
title: "Unsigned DLL loaded by LSASS or Winlogon on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Capture the DLL, validate the file path against system-baseline DLLs, and treat as credential interception if the DLL exports NPLogonNotify, NPPasswordChangeNotify, or PasswordFilter."
adaptation_notes: "AH-native. ImageLoad telemetry can be high-volume; FileProfile + tight InitiatingProcessFileName filter keeps it bounded. ASR rule 'Block credential stealing from LSASS' will not catch DLLs loaded as registered notification packages — this query is the complement."
-->
```kql
// Unsigned auth-extension DLL loaded by LSASS / Winlogon
let lookback = 30d;
DeviceImageLoadEvents
| where Timestamp > ago(lookback)
| where InitiatingProcessFileName in~ ("lsass.exe","winlogon.exe")
| where FileName endswith ".dll"
| where isnotempty(SHA1)
| summarize arg_min(Timestamp, *) by DeviceId, SHA1, FolderPath
| invoke FileProfile(SHA1, 1000)
| where SignatureState in~ ("Unsigned","SignedInvalid")
| where FolderPath !startswith @"c:\windows\winsxs\"  // tolerate Microsoft side-by-side store
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath, SHA1, Signer, SignatureState, GlobalPrevalence, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W3W7jRBR-lYOvUmSn6ZYLVCRE1LJspLSKcBAX69VqYp_YQ8czZmac1BvCs_ONHaehiBdAXNmdzvn5fs5xDpEWNUd30S_ayVJzQQ_LJS2NKPC66WiZztOUhKMn4-VW5sJLo2kl8mdRMhlLT-z3xj7TypqdLNhGcfR7y7Zb84tH2utrOmcWra8SHDMOkCQUUm8KXdOvUitTGp3pB97JnBc1CoV-ftyx9i7Tf9C-YsskdckudPPZy5onV_Q9idJMbqur1zsLLb1Ey7pEezk7914qfgJgRP9JkyxSTjg35RfOojiL9qfaw8FFnnMY68Ltpa8oi6aFUll00Y_TxnPd-G6Sfpjf9NGurWth5RcmYcvPtdSTNXp1XtRNTF9fBdwnlEVMISqm90aBxZXwVUgg9c48D_WBYIvHZLh2M5vNLhpMwbDwreXUC39GNzLfg0v714XeCSWLv6M7l6Sv0Jv1A8Qfsii_yzKQUpi961_cC55ZRARZvVFsQ7FHmVvjzNaTgwGSTZeEJzlvLIcijTW_ce7pAvoAOjAa_7tGMV28nVsceerh2PgN8ph-UmYj1MoycLLOcfIzN8b6wPDINTxqW8UP7HIrm-AhOPXe1I3iGiYTtuuNOeAo2KN73JnS2S0kdEGXbiHFJWDUaEENwaQvBiZpTgMT4vQwMUlzmpgwCI6Ep40x_jtcoXacGMyXHARL3IjzzdwwpEKOZuCOsvbd7OYbYtdwLoVCM1trahJoRydp5-DQ23fUBK1PVyVqQyxrdEm55QIEIDBB1l5RVFVTDLz1Mm-VsMiIhlqxURh_TZVx3p18hBCy4AHJumRvJbzBYWhpj_0BOigXTUBQ0CSEYZisUSoshq3ngBTuUCoOqBsQXTusg9r1HJ_ycghurMQNb0CCed6A2KspBIXa1q-lV_9YZm93DILHJRMQHA6vbjwex0z_e-M_5I2tZXyTdN4t9KPUrWcX3d18O4sjqRGGlj-Y1uLsdjo7yZ-iOTTZQftKltXointoWBobju_PdMzzwC6u1NJbXnNeaYlyyPfxExYN56aGcyDJvLeKC8ED2J4VSBZTr2NYpuEkrPlBBlGKgJxcL06yEY6V1H2Mi3vDoCLcAQ5f5aEeVc69eUluxyrEL2ER4lO-Wgbe-i96F-PPFRiF7Yr7SuCjOp6DyPEfWMRIGagMJXz3wFsZ1naP5uPhdLrumjB8jyKv0OT58gLhrArcPETnDXz3-nqEDm7uHOP3grctHz8d_wL5GBGPlggAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 4: HPE Operations Agent Spawning Script Interpreters

The DART case showed `abc003.vbs` and follow-on tooling executed via HPE OA process tree. HPE OA legitimately runs scripted policies, but spawning `cscript.exe` / `wscript.exe` / `powershell.exe` / `cmd.exe` from `opcacta.exe` / `opcle.exe` (action / launcher agents) is rare in steady-state and worth review on every occurrence. Mirrors the generic "monitoring agent spawning interpreter" pattern but anchored on the specific HPE binaries.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
mitreTechniques: ["T1199","T1059.001","T1059.005"]
title: "HPE Operations Agent spawned script interpreter on {{DeviceName}}"
severity: "medium"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Validate with the HPOM operator team whether the policy / scheduled job is sanctioned. Compare against the third-party IT provider's change log. Examine the child process command line, the spawned script content, and any subsequent DLL drop or registry write within 1 hour on the same host."
adaptation_notes: "HPE OA binary set is documented (opcacta, opcle, opcmona, opcmsga, ovbbccb, opcjmd, opc). If your environment uses HP OpenView under a different binary name, add it. Generic parent-folder filter is the safety net."
-->
```kql
// HPE OA / HPOM spawning script interpreter
let lookback = 30d;
let hpeAgents = dynamic([
    "opcacta.exe","opcle.exe","opcmona.exe","opcmsga.exe","opcmsgi.exe",
    "ovbbccb.exe","opcjmd.exe","opc.exe","opcgeni.exe","opceca.exe","ovconfd.exe"
]);
let interpreters = dynamic(["cscript.exe","wscript.exe","powershell.exe","pwsh.exe","cmd.exe","mshta.exe"]);
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where FileName in~ (interpreters)
| where InitiatingProcessFileName in~ (hpeAgents)
    or InitiatingProcessFolderPath has_any (@"\hp\hp bto software", @"\hp openview", @"\hpbsm", @"\hpoa", @"\hp\hpoa")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine, FileName, ProcessCommandLine, ProcessId, InitiatingProcessId, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32sjNxD-V4Z9qQOOL6HQh5SWmnOOMyS9cDF9icOh1Y69ClppK2m9WVz3b-8nrX-s73J9L9RgoxlpRjPffJrxNjOi4uwm-_hwS59qdiIoazxN12wCPdaiNcqs6VE6VQeam8Cudoxfn42zPxt23YJfA-zfvaPkYkpx8eme_MHW97bqZLs0mgOVNadbPP1CRYcwlBw9LQ3hs8xsLYUMYsKvvMzGSdY8lCprznYrv_5aVgf54HOT51Lmw1MvVTEUh2uEpoYyy4H_jbRmtTddmueLn_uUBjmeZ5XJHoWjh_YrubYtbErW-qRqfXkU5CDQypcHZNLNM94oyQ_OSvb-dhMhXZq_qC3ZMUJas481_RJUxaML-pXE2o6uy4vTmQ9K8--gAQ7_TaNhEoNDc6OCAjvMen_TudWxmhc93Na9YWF1we5BhJJK4b8I09HoNwC4LOv4pTxY8nYVWuFiprTfI1uz2ShuB7rcVwPJioFwUKTYa2dfWAZaIHkfRFWPqYcrRj6mqZS2MaEXvpvh-N9S2dOr_3xz7r2tKmGKO2Xg5eTvrd29bl68cV1UfubauhBXfQbzAk_QNZpn3JMJRcZDXJRMs-nnBUnhmXwJYhUkcnl19eNkk3vCfbSyWtv20hoK1ur4SMEm2QSc3ChxeMh1fzcFxzw5KDWvEVslAuuOXINW0V8O0xqupGI_prwJp_c_oD56Q3smndMeij3PaeVsRYMmgK1jC6ARtEgWOi0aI0FPcDpxj5QnJxLtyQcWRXeJqgdOWbeAryTHkUoEc96gfZGVsnGOjUSO98o5i6cbgCEcslMSfQOtRgXrYi7pmlNqw56WUS0CFiZlLxCWdQAlYgxvvmapVnAXYcyVEQ5ATVBAodmFhQr6u0043QZP3_bR6Hy7PfF5tzs4_J8S_2FKrBxjshrZzc29MiiBz25-uhpnyfVG6I-2wfi9uZ5c7av9GMNWoUOpKy5UUx1o8B55rq2LG7epmpEP46xSqN-CZWkULoKrp2d0EpboRmwKLqYJS-izP4RWRQSrVcApRp1mu00cRYsHnlWcDyECHrdTwTuUwaMGBZpTQS82jzXwyD-65WJC6Ht1LIlYC2V8SJahVK64hDp0NF9Epm0UWuwPnmQpMMRI2_WEbl8xUQ0nC1kqXRwpKfteSjo10x7gs4eDkR1QqnEqfJw9vsl9QjrQ7O6OCmfrOLYc6OwDaNAC0z5zUOeaSsB-rF2ce6X1IdYLDgD-jFcqtu0E3NN2r110dXzY9wLBGj4enhcfFOsCJ7fZsZvfnJY7VNtPvWf8tQqu4d3z7h_wrnr7qgkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 5: VBScript Discovery and External-IP Reconnaissance

DART reported `abc003.vbs` performing system network configuration discovery, AD discovery, and **external IP discovery via PowerShell** chained from VBScript. This query catches the chain regardless of parent process — `cscript.exe` or `wscript.exe` running a `.vbs` from a writable path, that then spawns `powershell.exe` reaching a public-IP-lookup service.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Join-based hunt across two DeviceProcessEvents windows in a single timeline — works in AH and Data Lake but exceeds NRT constraints. For CD, split into two narrower rules: (a) cscript/wscript running .vbs from C:\\Users\\Public, C:\\ProgramData, or C:\\Windows\\Temp; (b) powershell child of cscript/wscript invoking Invoke-WebRequest / Invoke-RestMethod against ifconfig.me, api.ipify.org, icanhazip.com, ipinfo.io, checkip.amazonaws.com."
-->
```kql
// VBScript -> PowerShell -> public-IP-lookup chain (T1016 + T1059.005 + T1059.001)
let lookback = 30d;
let ipLookupHosts = dynamic([
    "ifconfig.me","ifconfig.co","api.ipify.org","icanhazip.com","ipinfo.io",
    "checkip.amazonaws.com","myexternalip.com","ipecho.net","wtfismyip.com","ident.me"
]);
let suspiciousVbs =
    DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where FileName in~ ("cscript.exe","wscript.exe")
    | where ProcessCommandLine has ".vbs"
    | project VbsTime=Timestamp, DeviceId, DeviceName, VbsCmd=ProcessCommandLine,
              VbsParent=InitiatingProcessFileName, VbsParentPath=InitiatingProcessFolderPath,
              ScriptProcessId=ProcessId;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where FileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine has_any (ipLookupHosts)
   or ProcessCommandLine has_any ("Invoke-WebRequest","Invoke-RestMethod","System.Net.WebClient","curl ","wget ")
| where InitiatingProcessFileName in~ ("cscript.exe","wscript.exe")
| join kind=inner suspiciousVbs on DeviceId, $left.InitiatingProcessId == $right.ScriptProcessId
| project Timestamp, DeviceName, VbsCmd, VbsParent, VbsParentPath, PSCmd=ProcessCommandLine, AccountName
| order by Timestamp desc
```

---

## Query 6: Web Shell Creation or Modification on IIS

DART observed `Errors.aspx` newly created and a **legitimate** `Signoff.aspx` modified to load `ghost.inc` from `%TEMP%`. Standard "new .aspx" hunts miss the second case. This query covers both: file-create / file-modify events under web roots where the writer is `w3wp.exe` (IIS) or a script interpreter, plus a hash-change signal on `Signoff.aspx`.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
mitreTechniques: ["T1505.003"]
title: "Suspicious web shell creation or modification on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Isolate the web server, capture the modified or newly-created file, diff against source control or a known-good baseline, hunt for child processes of w3wp.exe (especially cmd.exe / powershell.exe) within 24h, and confirm whether the host is in HPE OA / HPOM scope."
adaptation_notes: "Filter on common IIS roots; extend FolderPath list if your environment uses non-default web roots. ActionType captures both Created and Modified; for known-good app-deployment writers (e.g., msdeploy.exe, deployment service accounts), add to the writer exclusion list."
-->
```kql
// Web shell create/modify on IIS — covers both new shells and modified-existing pages
let lookback = 30d;
let webRoots = dynamic([@"\inetpub\wwwroot", @"\inetpub\", @"\wwwroot\", @"\httpdocs\", @"\webapps\"]);
let knownNamesOfInterest = dynamic(["errors.aspx","signoff.aspx","ghost.inc","ghost.inf.aspx","updater.dll"]);
DeviceFileEvents
| where Timestamp > ago(lookback)
| where ActionType in~ ("FileCreated","FileModified","FileRenamed")
| where FolderPath has_any (webRoots)
   or tolower(FileName) in~ (knownNamesOfInterest)
| where FileName endswith ".aspx" or FileName endswith ".asp"
     or FileName endswith ".ashx" or FileName endswith ".asmx"
     or FileName endswith ".php"  or FileName endswith ".jsp"
     or FileName endswith ".inc"  or tolower(FileName) in~ (knownNamesOfInterest)
| where InitiatingProcessFileName in~ ("w3wp.exe","httpd.exe","tomcat.exe","cmd.exe","powershell.exe","pwsh.exe","cscript.exe","wscript.exe")
    or InitiatingProcessFolderPath has_any (@"\hp\", @"\hpbsm\", @"\hpoa\", @"\hp openview")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
          InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227jNhD9lYGABWxAcS7d7kOKFjVyQQzUjREb6EMULGhqZHFLkSxJWTa87rd3KMmy3CZpgaJvzYMRDoczw3OGZ7SLFCswuo5-wSXMc5QSbiwyL7QCbWGqU5EJ3q4VTCbzKI5-K9FuF7jxdO78HMJRVx_l4SieF-HUtvWHpLy6uPwIXK_ROlhqn4PCqjnhgKkUan-B6RluhPNCrcCwFbpESfRQ4fJJa-_ge0i3VKzgg-cfkyhJhEJvymWSVFVlySOJYjjd6CwHj6Ml996kmru-Ey6ZMbXlZfhdk_xXpSv1MyHkHrOJ8mjR-X4hSYTWautGzJkNRUoiJ1ZKZ9nRsMq18yOh-Mmq51CalECzo1TKNvMtrgXHeyHxbo3KExBfocopORA2VAGR8dmLAgdD-AHYSg8u8-HRZ8yDw2JrgvvvMEiiEKlmFdM6Y1hPW8w7wxOGTqB1L9S9linaGSPKcuY-M7WFwYEPcgMIPeK11BXaQQgSoBo2aV-Drh-69QZUqasEZUiiFpMQ9K1tIiqkhXd88vdDFJu_jWFyyvP29pd_UEbN97-AZ6KEFyy8hZnVHJ3rsrScVt9UZoQbrPmru7lbeV3Qi-2WvDhumVBK_fKOpsrlR1_HrTDHs1V_3TAe7vTX6l5plOadmf6jM0tXnKw1O1mCNqjWAqu2C43VX5B7WFCzO88KE0PzNgISca_T446FuNe0Mcwfxlfffopbsuq_N5GN37vWK5s3uihIvX4iuXlld8y5LpVvAj-h0dZP0kP5k5RU1JYSb7EBmK5BWno7flqAXjq0a0zh7qgsQTDltpXXtNZMBhJXlLMgC8x7otOpKXUeSM1S6BQIMqsL-LC4m84-jGDuKQ6zKbVr0OPD48upageFcA58juCQa0rHmcMRLHLhoFb_vpxfQ0YQnjXVwXmzamcA1gIGpSIcg5SDrbW8afIQv7KCmh8o7qGjYUBTYxjajEGDDvU8-RiL9BuDkSWNjdBn-RnPGSkiBNFlMgycPhIjAplJtH4hvAwzbl46I7jQdL46nVntuCv-NO52u2O77feHcP-T9h-TllmkehXfTtRUqNKji64_XcRRHXHN5IMuLZkuRxctI3OqmEraEh25WOUHom7oaittg3lG96ZvCwqKtFsIb3GBPFeCElGo5xd6jwRaUZCIY9oIC9mjidMyAFTfOvRMoJnuw5nxZYtGxx3dvub87MB5ADUG2s1oTDOh6OPBUe0ciQnlrZYNYPUsOFtpncKSKJO1ogRKIaN9nguZBikMsoIOdNZDHZ1BLpgMjdboPHF5qvJDCENJKLj6SDIW2pCSZ8IWgVCq39aXCO0WCCW_h9kdPI4pzsPscUpskigHVqgnCOJbzETQuhqe511rDRpMaE0ZFauwc56k9wJlSp67qFO-6-O_e-LUjelW9CXpbYn7l_0fbxpPW5EKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 7: Credential Drop File Path Indicators

Highly specific path-based hunt for the staging files used by `mslogon.dll` and `passms.dll`. `C:\Users\Public\Music\` is not a legitimate write target for sign-in or password-change workflows. The `WindowsUpdateService` directory is an attacker masquerade and is **not** a real Windows directory.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
mitreTechniques: ["T1556.002","T1556.008"]
title: "Credential staging file created on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Treat as active credential capture. Isolate the host, capture the file, reset every credential that signed in or changed password since the file was first written, and pivot to Queries 1 and 2 to find the registered DLL."
adaptation_notes: "AH-native. The masquerade path 'WindowsUpdateService' is high-fidelity (no legitimate Windows component uses this name). The C:\\Users\\Public\\Music\\abc123c.d filename pattern is from the published case — keep both the specific name and a permissive Users\\Public\\Music\\*.d wildcard."
-->
```kql
// Credential staging file paths from DART case
let lookback = 30d;
DeviceFileEvents
| where Timestamp > ago(lookback)
| where ActionType in~ ("FileCreated","FileModified","FileRenamed")
| where
       (FolderPath has @"\Users\Public\Music\" and (FileName endswith ".d" or tolower(FileName) == "abc123c.d"))
    or FolderPath has @"\ProgramData\WindowsUpdateService\"
    or (FolderPath has @"\ProgramData\" and tolower(FileName) == "ipd")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
          InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1UTW_bOBD9KwOdbEBxmyy2BwNd1IgbxEBSpImLPVRFwZBjiS1FqiRlV3Dd395HK_7INsWi9-pgS8OZx5n3ZmadWVFzNs7OPSu2UQtDU-8autCG6UbEimZWaSmi8yHLsy8t-27OXyNCnj2jo6gQRaltSYsU2CAw0MK7mqaT2zlJEbiwU15qyQn59RJRobDfaFWxZ0Igh6id_Rh1zYMh_UOidIPTanjwmcjkMO-a5P6dBkWWkJCBiKyKLO-_r53SC31kuOVUIb4PUIWl_hlcOKPYb8usRKBXRVYU7wL7UBQ37b3Rsiiu25D-ioyEVYgA5BsAElsVVhqBRTYCOjlP0Rm3Yr_3GdLLlzgW9_L07C-ZvIbD_m44P3X1jXelF_VURFEU_2qr3Cq8axQKvGOfuEt57BEG_wvxkPQv8tLNjpXGu08sI81BPnSsm5x6rZJ3fsR8TjuM_KiAnO4uJ2d_v8j3xOKZWY2-iFAWKUkO4RD589ER1E-H566uUcWVtk-FTqR0rY098C03zseZ2qU_U2hZ3xqecpBeN6kMNO6lLivTUWhYolfktltP7tGiiipg0SJpWfGjlg7UpvP7jupgXOnsSBmzZbcRIdQhfY7ofPyr_iEdyLpIggyXqKGGqLTyGr9R-JL7W4Mu7Ym2Sd0Eu3JenchKYDoI758X0DGMaI7cnuoOUtpDRue7dJuwJGIU8jN7qkVIkysUb1Pe54LhMTuoQ_QIrAnDPs51NP9ZDo_GXPbDR87Sen3omM1mB_CH99_lfeEZEVZ2M3utbRs5ZOMXz_NM24jLhLl0LRbx-HT0_IHiO14yyunAbwV-d8yfI70SmI_Uw7BgZOBS6-h5zrKyGrcB7_0HDApLjBr2Gqt-4mHP5kliwnYRMC23ku9aQYomtp5HNAvOJFqTdpULMd8dbS1JxRwVB3Cdcu2OMWIF9MQ-NO7572lXex1wauUBiVbIZaF9iFsVI9u87wa9BLPR0VvwrdE2p1vzWTItdFqCAPBogQAeAT-9ukp0pzRiN2W46IeS368frGnhgYFrISvsnr3zTF1oNgqe62y_ZsaH1w3ECpOAcrNx9C1vPmx-AHRlV1JmBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 8: Filename IOC Sweep (mslogon / passms / msupdate / ghost.inc / abc003)

Broad filename sweep across `DeviceFileEvents`, `DeviceImageLoadEvents`, and `DeviceProcessEvents`. These filenames are not published as hashes, but the names themselves are not part of any legitimate Microsoft, HPE, or major-vendor product, and `globalprevalence` on legitimate uses (if any) will be near-zero.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Union of three tables, useful for first-pass investigation but too broad for NRT/scheduled CD. For CD, split per-table and per-filename group: (a) DeviceFileEvents on FileName in~ list; (b) DeviceImageLoadEvents on FileName in~ (\"mslogon.dll\",\"passms.dll\",\"msupdate.dll\"); (c) DeviceProcessEvents on InitiatingProcessFileName or FileName in~ list. Names alone are weak indicators — pair with path or signing-state filters before going to CD."
-->
```kql
// Filename IOC sweep — DART trusted-third-party intrusion
let lookback = 30d;
let dllNames = dynamic(["mslogon.dll","passms.dll","msupdate.dll"]);
let allNames = dynamic(["mslogon.dll","passms.dll","msupdate.dll","abc003.vbs","errors.aspx","ghost.inc","ghost.inf.aspx","updater.dll","icon02.jpeg","abc123c.d"]);
let fileHits =
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where tolower(FileName) in~ (allNames)
    | project Timestamp, DeviceName, Source="DeviceFileEvents", Name=FileName, Path=FolderPath, Action=ActionType,
              SHA256, InitProc=InitiatingProcessFileName, InitCmd=InitiatingProcessCommandLine;
let loadHits =
    DeviceImageLoadEvents
    | where Timestamp > ago(30d)
    | where tolower(FileName) in~ (dllNames)
    | project Timestamp, DeviceName, Source="DeviceImageLoadEvents", Name=FileName, Path=FolderPath, Action="ImageLoad",
              SHA256, InitProc=InitiatingProcessFileName, InitCmd=InitiatingProcessCommandLine;
let procHits =
    DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where tolower(FileName) in~ (allNames) or tolower(InitiatingProcessFileName) in~ (allNames)
    | project Timestamp, DeviceName, Source="DeviceProcessEvents", Name=FileName, Path=FolderPath, Action="ProcessExec",
              SHA256, InitProc=InitiatingProcessFileName, InitCmd=InitiatingProcessCommandLine;
union fileHits, loadHits, procHits
| order by Timestamp desc
```

---

## Query 9: ngrok Execution and Tunnel Network Activity

DART observed `ngrok` deployed on internal servers (including SQL-01) for inbound RDP. This query catches both the **process** (binary renames included) and the **outbound tunnel network connections** that even a renamed ngrok cannot hide.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
mitreTechniques: ["T1572"]
title: "ngrok tunnel activity detected on {{DeviceName}}"
severity: "high"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Isolate the host. ngrok on an internal server with no documented business need is a high-fidelity indicator. Hunt for inbound RDP, WinRM, or SMB sessions originating from loopback / tunnel-egress addresses, and pivot to lateral-movement queries."
adaptation_notes: "ngrok rotates regional endpoints; the *.ngrok.io, *.ngrok-free.app, *.ngrok.app, *.ngrok.dev, and tunnel.us.ngrok.com endpoints are stable. Process-name detection catches default ngrok.exe; renamed binaries are caught by the network filter or by command-line signatures (authtoken, tcp 3389, tunnel start)."
-->
```kql
// ngrok execution + tunnel network activity
let lookback = 30d;
let ngrokDomains = dynamic(["ngrok.io","ngrok-free.app","ngrok.app","ngrok.dev","ngrok.com"]);
let procEvents =
    DeviceProcessEvents
    | where Timestamp > ago(lookback)
    | where tolower(FileName) == "ngrok.exe"
         or ProcessCommandLine matches regex @"(?i)\bngrok(\.exe)?\b"
         or ProcessCommandLine has_all ("authtoken")
         or (ProcessCommandLine has "tcp" and ProcessCommandLine has "3389" and ProcessCommandLine has "tunnel")
    | project Timestamp, ReportId, DeviceId, DeviceName, Source="Process",
              FileName, FolderPath, ProcessCommandLine, AccountName,
              InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
              RemoteUrl="", RemoteIP="";
let netEvents =
    DeviceNetworkEvents
    | where Timestamp > ago(lookback)
    | where RemoteUrl has_any (ngrokDomains)
         or RemoteUrl matches regex @"(?i)\b[a-z0-9-]+\.ngrok(-free)?\.(io|app|dev|com)$"
    | project Timestamp, ReportId, DeviceId, DeviceName, Source="Network",
              FileName=InitiatingProcessFileName, FolderPath=InitiatingProcessFolderPath,
              ProcessCommandLine=InitiatingProcessCommandLine, AccountName=InitiatingProcessAccountName,
              InitiatingProcessFileName="", InitiatingProcessFolderPath="", InitiatingProcessCommandLine="",
              RemoteUrl, RemoteIP;
union procEvents, netEvents
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVW32_bNhD-Vw7CHiRUdhIUGNYMXufFDWqgKTLHwx6ioKCps8WFIjWScuLZ_t93lOjIdRJvWB-nF_uo-_ndd0etI8VKjM4jtTD6Hj48Iq-d0AqYymFaK4USPqN70OYehtyJpXCrKI3-rNGspvjoyPLkBFpjfDJ-A641VcGUBdNMSXSt-kiXTCgLA8hXlIPg8W3WZtEXOovSIPTmBrHPqqo7OpByXO5JXJdZdJf82EaqjOYflqgcxckU0DPCpeB4TedobfuqfbGBhwINglALtL6KL06UGCfwE7CFjs-K5Gs9p6V-QBNfComfCcMEBgPYZUFQZFGr3zzaQAh5ocuSsP0kFELJHC_QgsEFPsLPWRS_F0mWzRofcZZ5N8l7OvgXvgpmvzApIc4iVrvC6XtUWZR8bRe_bEhpO06QNk1_VeXt2x_e_ZNO2_anuBvfgD-QO5gSltaxskphgpU2bpynoRfdPw9jCje6NhwHWRSi-OZ2VTTPDvMULrXM0VwzV6QvZJUSZ7mulWuUD72MlXCCOWp4sOzcPn-1F-fZy_2Ih0EmWGqHvxlJBVElQR5fN2JgKU3JSyQNc_ctJH2K3vJDrSDeH74DenTarzHzlvX-Ou296929IXa2NG0G1LO0Hwu9odHc0EBuaAyT73a0_TYaBBiO0GBwpJNd4wbHmnro-nlnB0fbvk-055r_iYWBMEeyfk1jP-tG5VVSdnwkKtbK7-5uZaYdMWnlm1riCC03ovLEo8U_Gk6moGcWzRLzcAfkWEm9IpE8CeXQKCah0TAWYqG4rHNKFG5-_dQ7PUtgTrQTakbo5DAZXfdhWggLzfUCPJBwpl0BrsAmNSoP4plQjBQM-svLQusW86RZTl5T1671eXAPcU0i9_lb0mMOkMoDFjztiuBMKe2gEDn2qXIm0bipcLK7J4Pb3bVGZTty25a9Xnc03m539v9P6Gg3UEKKr8bqSqjaoY3Ovz9No6a-JZMfacjp6Kx_GmC6Ia_Gf2OcR4VYFDv0LpjDhTb-OJB7qPILrZzRknRK4QxOkRdKUDhyeHtHhEVaQiUqqm7Y5k3WY6sl-WoqLbR1_ZB388VzCDs8CIJPacg1r8mTb_CstjRWhKRCkghwBj7R3pwqlp4KQuWC4NemDx9p5g_blMLvQk2uUr9vb65-oUjWNphqIxbUGz_GMDe6BKl1NWP8Hk5CK3q4MD4yy3P_izSgvmmVWBLiToMvzDDZK_USfbYNFwRa3wgSKbkRzoVfFg0Wt-twOl1VntlXjBdU2pPyOL8UKHPSXEe7Fe2pu_u7pTbaIeVBH4HO1Li92_4NxBojJ04KAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 10: WMI Remote Execution Spawning Tunnel Tools

DART reported WMI used to deploy and launch ngrok on additional internal devices from compromised web servers. `wmiprvse.exe` legitimately spawns many processes; the high-fidelity signal is `wmiprvse.exe` spawning a **tunneling tool or a process from a writable / non-standard path** within a short time of similar activity on another host.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "LateralMovement"
mitreTechniques: ["T1047","T1572"]
title: "WMI remote execution spawned tunnel/RAT-like process on {{DeviceName}}"
severity: "medium"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Identify the originating host from the WMI event (DeviceProcessEvents InitiatingProcessRemoteIP if populated, or correlate against AlertEvidence). Confirm whether the spawned binary is sanctioned tooling. If unsanctioned, treat both source and destination hosts as compromised."
adaptation_notes: "wmiprvse.exe spawning powershell/cmd is common in legitimate inventory tooling. DISM is the largest source of FPs (dismhost.exe from C:\\Windows\\Temp\\{GUID}\\) — both are explicitly filtered in the query. The 'writable path .exe' branch will still pick up some installers and updaters; pair with FileProfile() / Signer == 'Microsoft Windows' as an additional exclusion before promoting to CD. The suspectChildNames branch (ngrok / frpc / chisel / plink / gost) is the high-fidelity core."
-->
```kql
// WMI spawning tunnel / RAT-like processes
let lookback = 30d;
let writablePaths = dynamic([@"\users\public\", @"\programdata\", @"\windows\temp\", @"\appdata\local\temp\"]);
let suspectChildNames = dynamic(["ngrok.exe","frpc.exe","frps.exe","chisel.exe","plink.exe","gost.exe"]);
// Common legitimate WMI-spawned MS binaries — DISM helpers, telemetry, etc.
let knownBenignChildNames = dynamic(["dismhost.exe","tiworker.exe","trustedinstaller.exe","taskhostw.exe","compattelrunner.exe","sppsvc.exe"]);
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where InitiatingProcessFileName =~ "wmiprvse.exe"
| where tolower(FileName) !in~ (knownBenignChildNames)
| where not(FolderPath matches regex @"(?i)\\windows\\temp\\\{?[0-9a-f\-]{8,}\}?\\")  // DISM scratch dirs
| where tolower(FileName) in~ (suspectChildNames)
     or (FolderPath has_any (writablePaths) and FileName endswith ".exe" and FileName !endswith "msiexec.exe")
| project Timestamp, DeviceName, FileName, FolderPath, ProcessCommandLine,
          AccountName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessParentFileName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9K7M62YDtJEVRtFlsUzcfqIH1IkgM9BAFC0YcW2woUiUpK4br_e19lGxZabZ7662-WCJnhsP33sxomxhRcHKe_D6f0R0XNjBdv3BWBWUN3ZeiNsqsaFEZw5oW1mqfjJI_K3abBb8EOJ6cUPT1B9PQmp7Q3XQx1uqZqXQ2Y-_Zp0ZzoNqpIJ4034qQe_pAcoMUVDZ4-CVN0rTy7HyaltWTVlmapsmImnUEWTlRSBFEb7VWRtoa9oGLsrcuyrK11DYT-rj9OHzfJuErX3IWLnOl5Scg8CqRNDErZ58n_MKImCZLV2b9F9-9ZLnyrLvXUitzdFtZH9qX5lgAdWmLArBqXqmgCgGsAd24gY4lze_pSRnhFLJJq-9Oz76nq9n9nHLWJUAZUWDNBQe3GRGHbNLe5NnY2vzKRq3Mv91GKl_kXTLILKjaumd2xwVX-cBSGR-E1v0N4Z-ja328si1KEZCKi0QfLX1Z-nXWu-8Vr1XGty3512s2AQL4i-qcHROUwj5q7DOA4MGQfiaxsoOzfHi0mRmgJAJM90FulOZ4PfrwhdKkLlTp1p7bI49uwWpbsxscrIf0TpkvNPgqUL3jjA2DG6slu6hMAj1ZDiQdr_glqmpwoYbQ0FFznazw2148nI5_EuNlmo4ftz-Odmm6u2h2kiERqG-Y9JmLUUkq57-VcJPvG4kiV4o_66ifaC78Z2E2NHhVWEMSRlKHGBvpawXrNGnxer39rrdfeAWLPZMNPqi9P5AJLUAVBFKUI2rJjb6jLgqeuqxGtOcsSh5HfVSGR_v8m980y2xlQuv3hum-19vdb_veCgetHZO649K6MJOHpGcSHcxVmq8YfKgyqhB97Gp6twDZ0Ra1GFsaWpEEOSS51HbTAKZFZcBf0x4IlSykVNFfaHAW2MUH2ZziaelsQbFa8K9iqJqfCN1tjVqeUF-9vYagN20n9dAfOO1a53sKOVOuVvl4qSRrFWAIJceD_etgXScW-17cdGV07igccQjZpie6boyGbawZg14jhZNURmlFRSjcknwOWCiWKtklDi6UFgiWBbWOmUQkUD5QMzV9BgALdJGwUEEfhotrhwt3w-XQ9tokT_45LmLQ7faos93uEPV_3v5D3paOMd1NtpmZuTJVYJ-c_3A6ShqY1kL_ZiuHpbPJ6Z6NewYwCAYqCkyQqjjQdAlYVtbFjY94dELP7RrzywRYFCo4XnCWG4XjEPDhEUXJgB0GkuU0i_RgPZlJeKjlpgHSOrXCiIzV3mTcohF3IvEchwwNvjJ43naJ9ltndktqSaUtK40U0SIAdWad4_iKiSTiRKRpvM71GvyZjIcTjHGzVK6I7bvBLp5_UHMzwTeRXC9Mc4lGjDayOaHZkipz3MBIdywCPYED8kA240auMs7GeE0QFK_pSfi-JCNREZWwueKlMmqP1cN2v7rYlLHs5gLfJ4Y745m8UawlLLdJ1wvPj4870OynkC2-6_BFwLvH3d-2DsqCIAoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 11: Image-Masquerade Files Created Over SMB

`msupdate.dll` shipped encoded creds via SMB to a file named `icon02.jpeg`. Detects creation of image-extension files whose content / origin contradicts the extension — specifically, image files written from a service / system context to non-image directories, or image files written remotely via SMB by `System` from another host.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "DeviceFileEvents exposes remote SMB writes via RequestAccountName + RequestSourceIP (NOT InitiatingProcessRemoteIP, which is a DeviceNetworkEvents-only column). For CD, narrow to: ActionType == FileCreated + FileName endswith image-ext + FolderPath has \\C$\\ or \\admin$\\ or another share path + isnotempty(RequestSourceIP). Keep as investigation query for now."
-->
```kql
// Image-masquerade files written over SMB or to staging shares
let lookback = 30d;
let imageExts = dynamic([".jpeg",".jpg",".png",".gif",".bmp",".ico"]);
let knownNames = dynamic(["icon02.jpeg","icon02.jpg"]);
DeviceFileEvents
| where Timestamp > ago(lookback)
| where ActionType in~ ("FileCreated","FileModified","FileRenamed")
| where tolower(FileName) in~ (knownNames)
     or (FileName has_any (imageExts)
         and (FolderPath has @"\$\" or FolderPath has @"\admin$\" or FolderPath has @"\c$\"
              or FolderPath has @"\ProgramData\WindowsUpdateService\"))
| where InitiatingProcessFileName in~ ("system","System","ntoskrnl.exe","")
     or isnotempty(RequestAccountName)
     or isnotempty(RequestSourceIP)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, FileSize, SHA256,
          InitiatingProcessFileName, InitiatingProcessAccountName, RequestAccountName, RequestSourceIP
| order by Timestamp desc
```

---

## Query 12: Correlated Defender Alerts for T1199 / Credential Interception

If Defender for Endpoint has already raised alerts for the related techniques (web shell, credential theft, suspicious LSA/notification-package modification, ngrok, WMI lateral movement), this query rolls them up per-device for fast triage. Acts as the "have we already detected this?" overview when starting from the article.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Alert correlation queries don't deploy as custom detections — they exist to summarize MDE-native detections. Use as the first triage query when responding to this article."
-->
```kql
// Correlated Defender alerts mapped to TTPs in the DART blog
let lookback = 30d;
let ttpKeywords = dynamic([
    "web shell","webshell","credential theft","credential stealing",
    "lsa","notification package","network provider","authentication package",
    "ngrok","tunnel","wmi","lateral movement","powershell empire","cobalt",
    "mimikatz","secretsdump","password filter","credential dump"
]);
AlertInfo
| where Timestamp > ago(lookback)
| where Title has_any (ttpKeywords) or Category has_any (ttpKeywords)
| join kind=inner (
    AlertEvidence
    | where Timestamp > ago(lookback)
    | where EntityType in~ ("Machine","File","Process","User","Url")
    | project AlertId, EntityType, DeviceName, FileName, SHA256, AccountUpn, RemoteUrl
) on AlertId
| summarize
    AlertCount = dcount(AlertId),
    Severity   = make_set(Severity, 16),
    Titles     = make_set(Title, 16),
    Categories = make_set(Category, 8),
    Files      = make_set_if(FileName, isnotempty(FileName), 32),
    Users      = make_set_if(AccountUpn, isnotempty(AccountUpn), 32),
    Urls       = make_set_if(RemoteUrl, isnotempty(RemoteUrl), 32),
    FirstSeen  = min(Timestamp),
    LastSeen   = max(Timestamp)
    by DeviceName
| order by AlertCount desc, LastSeen desc
```

---

## General Tuning Notes

These apply regardless of environment — the rule of thumb is **path / signing / parentage**, not name alone:

| Query | What to tune in your environment |
|---|---|
| **Q1 (LSA Notification Packages)** | If your DCs run a third-party password-policy product (Specops, ManageEngine ADSelfService, Anixis PPE, nFront), the product DLL will appear here. Validate with the product vendor's documented DLL name, then add to `defaults`. Never blanket-exclude on filename — always require a **signed-by-known-publisher** check. |
| **Q2 (Network Provider DLLs)** | Citrix Workspace, Cisco AnyConnect VPN posture modules, some VDI agents, and OS-bundled add-ons (`p9np` on WSL hosts) all legitimately register network providers. Validate against the provider's publisher and add to the exclusion only after `FileProfile()` confirms a trusted signer. WebDAV (`webclient`) is already excluded. |
| **Q3 (Unsigned DLL into LSASS/Winlogon)** | Endpoint protection, DLP, and FIM products legitimately load DLLs into LSASS. Expect noise on day 1 from the agent's own DLLs — review `Signer` and add the trusted publisher to a session allowlist, do **not** name-allowlist. Filter `FolderPath !startswith @"c:\windows\winsxs\"` is already in the query; consider also tolerating `\program files\<knownEdrVendor>\`. |
| **Q4 (HPE OA → interpreter)** | If your operator team runs sanctioned VBScript / PowerShell policies via HPOM, expect baseline volume. Validate the child command line and the spawned script path against the HPOM policy library before excluding. Do not exclude by `AccountName` — the HPE OA service account is exactly what the attacker abuses. |
| **Q5 (VBScript → public IP lookup)** | Some legitimate tooling (asset inventory, geo-aware portals) calls public-IP APIs. The chain `cscript/wscript → PowerShell → ifconfig.me` is unusual; if it appears, attribute to a named script. |
| **Q6 (Web shell create/modify)** | App-deployment pipelines (msdeploy, Octopus, Azure DevOps agent) write `.aspx` files legitimately. Add the deployment service account or InitiatingProcessFileName to a writer allowlist. Modifications to existing files by `w3wp.exe` are always suspicious — w3wp should not be writing source. |
| **Q7 (Credential drop paths)** | `C:\Users\Public\Music\` and `C:\ProgramData\WindowsUpdateService\` should not see writes in any environment. If they do, treat the result as high-fidelity even before content inspection. The masquerade name `WindowsUpdateService` is not a real Windows component. |
| **Q8 (Filename sweep)** | Pure-name detection is the weakest control here — pair with path / signing checks. If a benign script in your environment happens to use one of these names, add the exact `FolderPath + Signer` combination to an allowlist, not the bare name. |
| **Q9 (ngrok)** | ngrok has legitimate use cases (sanctioned bug bounty, developer tunnels, demo environments). The high-fidelity branch is **server-class hosts** (DCs, SQL, file servers, web servers) running ngrok — add a device-tag filter (`DeviceCategory == 'Server'` or `OnboardingStatus has "server"`) if your environment carries developer workstations with sanctioned ngrok. The renamed-binary branch (regex on command line) catches most evasions. |
| **Q10 (WMI lateral movement)** | `wmiprvse.exe` legitimately spawns many child processes. The query intentionally limits child set; the "writable path .exe" branch will produce noise from installers and updaters — promote that branch to CD only after pairing with a signing-state check or hash allowlist. |
| **Q11 (image masquerade over SMB)** | False positives from Group Policy logon-script image distribution, SCCM application packages, and OneDrive sync. Add the writer process or the destination share path to an allowlist once attributed. |
| **Q12 (Defender alert rollup)** | The keyword list is broad on purpose — narrow to your priority categories when re-running for daily triage. |

### Telemetry & Coverage Caveats

- **EDR coverage gap.** DART explicitly notes the web servers in the case had **no EDR**. Queries 6 (web shell), 9 (ngrok), and 11 (SMB masquerade) will under-report when run only against onboarded hosts. Cross-reference with IIS logs (`W3CIISLog`), Sysmon if deployed, and firewall logs for outbound to `*.ngrok.*`.
- **Image load on DCs.** `DeviceImageLoadEvents` volume on domain controllers is high; Query 3 is bounded by `FileProfile()` and unsigned filter but may still produce hundreds of weekly events on first run. Triage by `GlobalPrevalence < 100` for the most novel DLLs first.
- **Registry write timing.** `passms` was added to `Notification Packages` only on **DC01 and DC02** in the DART case. If your detection misses the window (registry write outside lookback), Query 3 (image-load side) is the fallback.
- **Custom-detection deployment.** Queries marked `cd_ready: true` are ready for the `detection-authoring` skill. Queries marked `cd_ready: false` are investigation-only by design — joins, unions, or `invoke FileProfile()` arity exceed NRT constraints. See `.github/skills/detection-authoring/SKILL.md` for the NRT / scheduled-rule constraints reference.
- **Adapt to Sentinel Data Lake.** For >30d lookback or to avoid Advanced Hunting safety filters, change `Timestamp` → `Timestamp` (XDR-native tables retain the name in Data Lake) and remove `invoke FileProfile()` (not supported in Data Lake — substitute a join to a known-good signer table or accept the missing signing check).

---

## References

- [Microsoft Security Blog — Undermining the trust boundary: Investigating a stealthy intrusion through third-party compromise (DART, 2026-05-12)](https://www.microsoft.com/en-us/security/blog/2026/05/12/undermining-the-trust-boundary-investigating-a-stealthy-intrusion-through-third-party-compromise/)
- [MITRE ATT&CK T1199 — Trusted Relationship](https://attack.mitre.org/techniques/T1199/)
- [MITRE ATT&CK T1556.002 — Modify Authentication Process: Password Filter DLL](https://attack.mitre.org/techniques/T1556/002/)
- [MITRE ATT&CK T1556.008 — Modify Authentication Process: Network Provider DLL](https://attack.mitre.org/techniques/T1556/008/)
- [MITRE ATT&CK T1547.005 — Boot or Logon Autostart: Security Support Provider](https://attack.mitre.org/techniques/T1547/005/) (closely related Winlogon/LSA extensibility abuse pattern)
- [MITRE ATT&CK T1572 — Protocol Tunneling](https://attack.mitre.org/techniques/T1572/)
- [Microsoft Learn — NPLogonNotify callback](https://learn.microsoft.com/en-us/windows/win32/api/npapi/nf-npapi-nplogonnotify)
- [Microsoft Learn — PSAM_PASSWORD_FILTER_ROUTINE (PasswordFilter) callback](https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nc-ntsecapi-psam_password_filter_routine)
