# Sapphire Sleet — Mastra npm Supply Chain Compromise (easy-day-js) — Threat Hunts

**Created:** 2026-06-24  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents  
**Keywords:** Sapphire Sleet, npm, supply chain, postinstall, easy-day-js, dayjs, typosquat, mastra, setup.cjs, protocal.cjs, NvmProtocal, NodePackages, dropper, second-stage payload, detached node process, NODE_TLS_REJECT_UNAUTHORIZED, reflective .NET, PowerShell backdoor, onweblive, maskasd, Defender exclusion, scdev, svchost, service persistence, RunOnce, Registry Run key, anti-forensic, PSReadLine, North Korea, BlueNoroff, UNC1069, crypto wallet theft  
**MITRE:** T1195.002, T1546.016, T1059.007, T1059.001, T1027, T1140, T1071.001, T1105, T1547.001, T1543.003, T1620, T1562.001, T1070.003, T1217, T1082, T1555.003, T1539, T1041  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** [From package to postinstall payload: Inside the Mastra npm supply chain compromise by Sapphire Sleet (2026-06-17)](https://www.microsoft.com/en-us/security/blog/2026/06/17/postinstall-payload-inside-mastra-npm-supply-chain-compromise/)

---

## Threat Overview

Microsoft Threat Intelligence attributes (high confidence) a large-scale npm supply chain attack — affecting **140+ packages** across the `mastra` and `@mastra` scopes — to **Sapphire Sleet**, a North Korean state actor focused on the financial/cryptocurrency sector (overlaps: BlueNoroff, UNC1069, STARDUST CHOLLIMA, CryptoCore). The compromise originated from takeover of the `ehindero` npm maintainer account, which was used to inject `easy-day-js@^1.11.21` — a malicious typosquat of the popular `dayjs` library — as a new dependency into every poisoned package.

`easy-day-js@1.11.22` carried a `postinstall` hook that executed an obfuscated dropper (`setup.cjs`), disabled TLS certificate verification, beaconed to attacker C2, downloaded a ~41 KB cross-platform Node.js tasking implant, and spawned it as a **detached, window-hidden** process. Because the payload runs during `npm install`, any developer workstation or CI/CD pipeline that ran `npm install`/`npm update` after the compromised versions were published was exposed. On high-value Windows hosts the actor escalated to a PowerShell backdoor (separate infrastructure), reflective .NET assembly injection into `cmd.exe`, Registry Run-key persistence, Microsoft Defender exclusions, and a SYSTEM-context service implant (`scdev`).

### TTP Summary
| Capability | TTP |
|---|---|
| Compromised npm dependency auto-runs on install | Supply Chain Compromise (T1195.002) + npm `postinstall` hook (T1546.016) |
| Obfuscated `setup.cjs` dropper executed by `node` | JavaScript execution (T1059.007), Obfuscated/Encoded payload (T1027, T1140) |
| TLS verification disabled, C2 beacon, second-stage download | App-layer C2 (T1071.001), Ingress tool transfer (T1105) |
| Detached, hidden Node.js implant (`protocal.cjs`) | Masquerading as NVM/Node; hidden window execution (T1027) |
| Registry Run-key + RunOnce persistence (`NvmProtocal`, `MicrosoftUpdate`) | Registry Run Keys (T1547.001) |
| Cross-platform login persistence (LaunchAgent / systemd / Run key) | Boot/Logon Autostart (T1547.001) |
| PowerShell backdoor download cradle (`iwr … | iex`, hidden window) | PowerShell (T1059.001) |
| Reflective .NET assembly loaded in-memory, injected into `cmd.exe` | Reflective Code Loading (T1620) |
| Microsoft Defender exclusion added for `System32` | Impair Defenses: Disable/Modify Tools (T1562.001) |
| Service-level SYSTEM implant (`scdev` shared `svchost.exe -k`) | Create/Modify System Process: Windows Service (T1543.003) |
| PSReadLine history file deleted + history disabled | Clear Command History (T1070.003) |
| Crypto-wallet extension + browser credential/cookie theft | Credentials from Web Browsers (T1555.003), Steal Web Session Cookie (T1539) |

### ⚠️ Hunt Pitfalls
| Pitfall | Mitigation |
|---|---|
| `node`/`node.exe` and `npm install` are ubiquitous on developer & CI hosts | Anchor on the campaign artifact strings (`setup.cjs`, `easy-day-js`, `protocal.cjs`) or pair with a C2/persistence hit; scope to non-developer assets where node activity is itself anomalous |
| Published IOCs (hashes, C2 IPs, domains) rot quickly after disclosure | Treat IOC sweeps as point-in-time; refresh from current Microsoft TI / VirusTotal and re-run in Sentinel Data Lake (>30d) for retrospective coverage |
| `setup.cjs` runs only during install — short-lived process, easy to miss | Hunt continuously (NRT/hourly) and corroborate with the dropped marker files (`.pkg_history`, `.pkg_logs`) and the detached implant |
| Second-stage payload is a randomly named `.js` in home/temp | The filename is not a stable IOC — pivot on the parent `node` install context and outbound C2 instead |
| Reflective .NET stage is fileless | Disk/file IOC sweeps will miss it — rely on the network C2 and PowerShell cradle signals |
| Generic `iwr … | iex -w h` is noisy in admin-heavy estates | For alerting, anchor on the actor C2 domains (`onweblive.org`, `maskasd.com`); keep the generic branch for hunting only |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Malicious npm postinstall dropper / implant execution by node](#query-1-malicious-npm-postinstall-dropper--implant-execution-by-node) | Investigation | `DeviceProcessEvents` |
| 2 | [Outbound connections to Mastra-compromise C2 IPs](#query-2-outbound-connections-to-mastra-compromise-c2-ips) | Investigation | `DeviceNetworkEvents` |
| 3 | [Post-compromise backdoor domain/URL beacons](#query-3-post-compromise-backdoor-domainurl-beacons) | Investigation | `DeviceNetworkEvents` |
| 4 | [File-hash IOC sweep (dropper, tarballs, implant, scripts)](#query-4-file-hash-ioc-sweep-dropper-tarballs-implant-scripts) | Investigation | `DeviceFileEvents` |
| 5 | [Registry Run-key / RunOnce persistence (NvmProtocal / MicrosoftUpdate)](#query-5-registry-run-key--runonce-persistence-nvmprotocal--microsoftupdate) | Investigation | `DeviceRegistryEvents` |
| 6 | [NVM/Node masquerade persistence artifacts on disk](#query-6-nvmnode-masquerade-persistence-artifacts-on-disk) | Investigation | `DeviceFileEvents` |
| 7 | [Post-compromise PowerShell backdoor download cradle](#query-7-post-compromise-powershell-backdoor-download-cradle) | Investigation | `DeviceProcessEvents` |
| 8 | [Defender exclusion for System32 + SYSTEM service implant](#query-8-defender-exclusion-for-system32--system-service-implant) | Investigation | `DeviceProcessEvents` |
| 9 | [Anti-forensic PowerShell history tampering](#query-9-anti-forensic-powershell-history-tampering) | Investigation | `DeviceProcessEvents` |


## IOC Reference

> All indicators below are transcribed verbatim from the article's *Indicators of compromise* section. **IOCs rot** — operators rotate infrastructure after disclosure. Refresh from current Microsoft TI before relying on direct-match hunts, and run IOC sweeps in Sentinel Data Lake (>30d) for retrospective coverage beyond the 30-day Advanced Hunting window.

**Network indicators**

| Indicator | Type | Description |
|---|---|---|
| `23.254.164.92` | IP | Primary C2 server |
| `23.254.164.123` | IP | Secondary C2 (from deobfuscated strings) |
| `https://23.254.164.92:8000/update/49890878` | URL | Payload download endpoint |
| `teams.onweblive.org` | Domain | Post-compromise PowerShell backdoor delivery |
| `https://teams.onweblive.org/api/update/8555575039/4` | URL | PowerShell backdoor download endpoint |
| `maskasd.com` | Domain | Post-compromise C2 beacon domain |
| `https://maskasd.com/8555575039` | URL | Post-compromise C2 beacon endpoint |

**File indicators (SHA-256)**

| Indicator | Description |
|---|---|
| `B122A9873BEDF145AE2A7FD024B5F309007DBB025149F4DC4AC3F7E4F32A36A4` | `setup.cjs` (malicious postinstall dropper) |
| `AE70DD4F6BC0D1C8C2848E4E6B51934626C4818DCB5AF99D080DDBD7DC337185` | `easy-day-js-1.11.22.tgz` (weaponized tarball) |
| `4A8860240E4231C3A74C81949BE655A28E096A7D72F38FBE84E5B37636B98417` | `easy-day-js-1.11.21.tgz` (clean bait tarball) |
| `B73DE25C053C3225A077738A1FCBD9CA6966D7B3CD6F5494A30F0AA0EAE55C7E` | `mastra-1.13.1.tgz` (compromised CLI tarball) |
| `221c45a790dec2a296af57969e1165a16f8f49733aeab64c0bbd768d9943badf` | `protocol.cjs` (detached implant) |
| `50eae63d3e24be9ca8803f4b5a0408aef97ee3fab7af018d8c2dde7c359edd65` | Downloader and backdoor PowerShell script |
| `1d1bf5e8c1539d2f05b1429235b8f4990f87036774be95157b315a7803dd5526` | Second-stage PowerShell script |

**Host / package indicators**

| Indicator | Type | Description |
|---|---|---|
| `$TMPDIR/.pkg_history` | File artifact | Install path of the compromised package |
| `$TMPDIR/.pkg_logs` | File artifact | XOR 0x80–encoded string `easy-day-js` |
| `protocal.cjs` (deliberate misspelling) | File artifact | Persisted implant (Windows: `C:\ProgramData\NodePackages\`) |
| `NvmProtocal` / `MicrosoftUpdate` | Registry value | Run-key persistence value names |
| `C:\ProgramData\system.bat` | File artifact | Backdoor persistence loader |
| `scdev` / `scdev.dll` | Service / DLL | SYSTEM-context service implant |
| `easy-day-js` | npm package | Malicious typosquat of `dayjs` |
| `ehindero` / `sergey2016` | npm accounts | Compromised publisher / typosquat publisher |

---

## Query 1: Malicious npm postinstall dropper / implant execution by node

**Purpose:** Detects `node` executing the campaign's dropper or persisted implant by command-line artifact (`setup.cjs`, `easy-day-js`, `protocal.cjs`). A clean estate returns 0; any hit on a non-build host is high-confidence.  
**Severity:** High  
**MITRE:** T1546.016, T1059.007, T1195.002
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Malicious npm postinstall payload executed by node on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "A node process referenced a Sapphire Sleet Mastra-compromise artifact (setup.cjs / easy-day-js / protocal.cjs). Isolate the host, capture $TMPDIR/.pkg_history and .pkg_logs and any randomly named .js in the user home/temp, review npm install history for easy-day-js / compromised @mastra versions, and rotate credentials/tokens present on the device."
adaptation_notes: "Already row-level. Add DeviceId + ReportId for CD. High fidelity — artifact strings are campaign-specific."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("node", "node.exe")
| where ProcessCommandLine has_any ("setup.cjs", "easy-day-js", "protocal.cjs", "protocol.cjs")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
    FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V7W4bNxB8lcWhQGzgJEtB7SIuUFSIY0RAHRix8isKDIZc6ZjwSJbkKTmo6rN3eKeT1MTIA0R_RC6X-zEz3NsWVtRcXBd3wmipXRPJ-pq8i0nbmIQxpILzngNdkK69ETYRf2XZJO0sfWzJOsVFWfzdcGgX_DUh1g1vtOT74CTH-GrDNsWl_Ye-VByYtF1zzJcfk6757Jz-ILF2Z9Pq_Ohzqw2_QV1w_pfOlkXOsSxK6ldj5F8WJ-77TC9dXQur_tKWqRLxUdg2X46cGj-Wn2IfgUVsR0q0o8Hgg0tOCnN06S1ub-kSwfSJZaIFagYstS-p7zKXWdJMStfY1G-G6ssnCiuXlvC7dUZxuBepKmluddICcK_37sf73x2dRtoXMFclvWXvQpor8BAawzccZdA-g9yxkVB57IgaqLNrShWTRCNCr-2zeGDZBcJf1DGxOhAOmmWfeWQyuiIkvRKA4-wAbkknwJZ0Cur5mGYkDQtLGbvEFHAr2EiT3ymTVOlEEJNAiXb0sdFGUQUBko44Wlcj6exKK7aSx-hQGA5poZP5sWy9aI0Tat8xmtlrNWfabo_k7XZDzJ8btlVgvFEr27m90xaIxOL6alIW2iYOG2FeuybANB1P9nA88IaDTi2wyOEGlF6ikrUL2fxqmAM4q3UKvGBZWY00CPS-WEwvf70aT6ZXOF5MJ5cvxpPJb916-uIS6-fFB-iVM0RsFauZzLFwtZj1qPte9Oh7hWeOPhSafRDeVxqv_sEwJ7oTMQWBXmt41zo-iTJm1wnM2H2D8zw6kwHO5GYIS1DsgTXTL4u7-5v524ux_7x-rEAvOgf4ijqDcevY7TIdAQtXG6gMqoIDEmnbhWwiFFK5mi8S58kRID7-0il2UOsQegUh_b_UY2eK_qy7bmmTpQaoyi45esnFy8AgG_PCxIvkPjOE4gNHmLJKch2qE30WQ_ZL7Q2vdJ4wHejvt3vrovX9y5IVRHtwnqtbzUbBc1sMk-cw67HcQUpxFoF5cZ1Cw7vym4DvgMKT0d70X6CTGfp9sA-7_wAacRXvqgYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. The artifact strings are campaign-specific, so any match warrants immediate triage.

---

## Query 2: Outbound connections to Mastra-compromise C2 IPs

**Purpose:** Direct network IOC sweep for the primary/secondary C2 addresses. Mirrors the article's published hunt.  
**Severity:** High  
**MITRE:** T1071.001, T1105
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to Mastra-compromise C2 IP from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Device contacted a published Sapphire Sleet C2 IP. Isolate, identify the initiating process, and hunt for the npm postinstall chain (Query 1) and persistence (Queries 5-6). IOCs rot — confirm against current Microsoft TI."
adaptation_notes: "Row-level network IOC match. Add DeviceId + ReportId. Refresh IP list periodically."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in ("23.254.164.92", "23.254.164.123")
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVUTW_TQBD9KyNfaCTXxOkHogekKqXCEqGBhlNToa09iQfsXTM7TrBC_juzzkdBSFzJabM7-_bNe_O8iaypMbqK7lp5cq0tIHfWYi7krAdxMDFe2Jzmrm7Y1eQRxiPIpj6Ko-8tcjfDH6LXb3BFOX5AWTv-9naFVvzc_oR1iYxAdok-IH4RqvFkAG_ALN1JWg6eaz5h7QSzqRbDyTwanSWji_MkvTxPXo_mUQx_bKWjs3nUX1ZSX5UtzBTYi6mbGPZUtK34iHpYTR3LYf2Zq3huQX-ZJSEjSnPKLkfvb6naA_x1NHZ1bWzxniwensqKANkodFaoLNxWeIM-Z2pCz0Ec4sDR7tSB7G4Mfo3YwMIxSInaBdWGu5ceVf1CV0FkUxSsD6JPYELMjn1fa1gor_CFh6Z9qsiXWEDZWkn0aVMhy4ykCo6Oj0b-w0dY6D_YbJ5F224PQP-piQWjTpbNu8xOyLaCPrq6HMYRWUFemeqda1m30mS453mPK2SSTkmWtCwP9MdGcOm466XoTbu2hYoi7CqtqUkYZ5iXlvQ5BXyIZunwlcIOUz2epenwInpUO7WdukZbYHG9i8Vx3ENWxOSi5M1vjdybpilVLbivEGWncwKZd5UyioEKTQctul4IOs5XGOUwYDEo016Mo7K2qaFxmiCrI15VkJcmpORjyB-kg_5Cg-zJi-qGuxNCDxenl4MkWOWBncC8HQ3T88B6QVxrBk1AhLxlVkpqUM7Ou4WmKQtGBJrS3eCiJ9k3_rDZ7866JszYxOSlJuFYnBW3hFWhlZvoEI6jXLrcqo3-WudBvxnCLW4ft78AC9ocHYIEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected (post-disclosure infrastructure). A hit is a high-confidence compromise indicator.

---

## Query 3: Post-compromise backdoor domain/URL beacons

**Purpose:** Network IOC sweep for the post-compromise PowerShell backdoor and beacon domains/URLs.  
**Severity:** High  
**MITRE:** T1071.001, T1105
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to Sapphire Sleet backdoor domain from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Device resolved/contacted a published post-compromise backdoor domain (onweblive.org / maskasd.com). Treat as hands-on-keyboard escalation: isolate, hunt for the PowerShell cradle (Query 7) and service persistence (Query 8)."
adaptation_notes: "Row-level URL IOC match. Add DeviceId + ReportId. Domains rot — refresh from current TI."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any ("onweblive.org", "maskasd.com")
    or RemoteUrl has "23.254.164.92" or RemoteUrl has "23.254.164.123"
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1U3W_aMBD_V05-AilNCf3a-jCpoqsWqd1YSZ9KVZn4IB6OndkXGGL877uwAG0nbW_L08k-3_0-7rIWVpYoLsXQBTrKXVl5V-qAMJH5XDnnQblSanv8cH8LE5S5s0FE4nuNfpXhD-KX17jQOX5GWjo__7hAS2Fsf8KyQI-g7QwDaWefSZfY6cIHkDPXSYruIeceS0f44A0UMjxLu4LOWDi7xInRC4ydn41FBGNRyjCXQcWMciz4PfDHAF8957T-Sdw_O42T89P4fX8s_pGS9E_GosHCxL9hTpAxzkCyrCJombFA0aHELkyHu2joPEW_4aRWk5bErIfe5RjCjTZtgT-uBq4spVW32uKuVaqamhXXSxWr7GuD1xhyr6tGQta6VRnSLwMIS8QKpkyPCoTqjX9Dt0Q_KtCYg5XcrfWwdTU0toaYW0mDnjJNppmFgbOWpeCWQA5GsqoKzT6NDCK9HQyYckNYrw9abTa7ev8J-9Qjz6PNV6m907YmDOLyvBcJbQn9QppPrvZ8lMS9FtcIF-g1rRhUoWfFDu5AEs6cX20V2HpzZRVrQd4Zzik1ecwwL6zmdlzwUWRJ74LL9hK-zpKkdyae2DVkKiVahepqK2LYLwl4DM4sUB0zD5I5oQIJVc2DHgqOq78vIXRebQUcw4uV6MaQeZQEPOEFYw9Hzh7NcTVx0itgJ6SRDZpL0IyBqUZQ1Jb2JrwQPfdSGYTO12bL4aK7FT-wlg2FCn3QgVjvfca7bmMDLz5reo1T3Uz6lvbjuj3NVlUzWHcyL3jc98mputFoFGeuxW4D9mJxuGETw1UIyP8Z8jVunja_AIjT03axBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected. Any hit indicates post-compromise C2 and should be escalated.

---

## Query 4: File-hash IOC sweep (dropper, tarballs, implant, scripts)

**Purpose:** Direct SHA-256 sweep for the published file indicators across file events. Note the reflective .NET stage is fileless and will not appear here.  
**Severity:** High  
**MITRE:** T1195.002, T1105
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Mastra-compromise file IOC observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A published Sapphire Sleet file hash was written/observed on the device. Isolate and triage. Hashes rot as samples are rebuilt — refresh from current Microsoft TI / VirusTotal."
adaptation_notes: "Row-level hash match. Add ReportId. For full coverage also sweep DeviceProcessEvents.SHA256 and DeviceImageLoadEvents.SHA256 with the same list."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (
    "b122a9873bedf145ae2a7fd024b5f309007dbb025149f4dc4ac3f7e4f32a36a4",
    "ae70dd4f6bc0d1c8c2848e4e6b51934626c4818dcb5af99d080ddbd7dc337185",
    "4a8860240e4231c3a74c81949be655a28e096a7d72f38fbe84e5b37636b98417",
    "b73de25c053c3225a077738a1fcbd9ca6966d7b3cd6f5494a30f0aa0eae55c7e",
    "221c45a790dec2a296af57969e1165a16f8f49733aeab64c0bbd768d9943badf",
    "50eae63d3e24be9ca8803f4b5a0408aef97ee3fab7af018d8c2dde7c359edd65",
    "1d1bf5e8c1539d2f05b1429235b8f4990f87036774be95157b315a7803dd5526")
| project Timestamp, DeviceName, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessAccountName, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1V224bNxD9FWKfbEBWeOcyDwWM2IH14DRohL7EQcHL0GKx2lVJyo7h-N87K9mJgP5A94kgh2fOnDnDfe5Gt4XuffcxD3CxcXVDVr9_IPURYEfOYpl2OygL0lzxbhjqguTtbnBjW5AaSt61et4tun_2UJ7W8L0hzhU85AAz2vUDjK3ejT_I4wYKkDzeQ215Gv9qeQtn5-Q34u6nM7Y5_xXz5eaSK42h5OxuJPjddZ5x7mxvhIeYmFQOuDMpUi69SoJaSk30nnLFpE0yBumCSAZkEtwJ7eRdt3iDcmBojDJpH2hkoQ-8lz1I0F4xK6TmOsie9TF45ZK1kfYY7qOJQQjDenUCJV3fa-RAQXLBgnBGhp5ZaT1opRzvgVrtTDQ8iT556CUoL4wW2tteMnMC5Y2IwFWgSgTBuXLUGCN6x1Lw0QanrdbReBGiTkpa6QRN1DkKDpQKBk6gOGcBFTKWRgjccaSQlLHaAmNaOaZTn6Q1QjhwXstAPVan-2itFN7FdAKlZnwtogAUGpBG31ORUHNHJe0dJGsARHLeuERRMxQzRjBBKAsx6lOtWGQ-KegDU8JGnqjyTHLLhfIzHUtTb6jQxsyJFFNYK8MiMF-MSnF91x0csivT3xAaWaN7anPb3YIczfYJHbwgs-VeV9MQoXx2bbN4NdQrldWYW3YNjfi5TAFq_XXnP0eXIUz7sR1Pj3lWcUH-gN1U2iqi68t-gCs4jgG6evZ-LjNBzHkxu_g4RGkqpG2A7PZ-yHUDkSTMihaPObg2lUpcKFOtx204DM2SfJoaHK4VSAOC5gcgy0_Xa4KV3-PtY_iARIkbI3nMw0DGqRGH8-oKmYdpiRzdAKWtcxvmEb91tRV3EaYtSrnNFY4p53mffIXygNymkTw__5L15eUN5P9eaSqAz9AYnlbjbR73DWr3XtNFl8eGlbnhZtoX3GJL-lrQFyRQcnvCajb5fvNW5wfX4H4q8_b1dwj7Q8GLbptbgTWEzZgxDQJ97daMWbWklOMxrqnqvqEpAOXdwhghXob5LoZ2lyeSfEHemzw_dQNAO0pxeHYfXSWPSKjB-O60HbM08dCQJVnVaUB-ByFayajPktzgZaikzJJUUnEuUCviyiyo3-ehkbs9p0zO-hbARAmbT8K-FNSf3Oa5JVPCsVqRd-TPXPZ1PTU3zJpiAAp0BSnP03Go5evz6-76aXf0VNjkEX4Gr-LHDEPEyOfubWp-_hVw-YIdqZe1Av4rWtnDy7eXfwFqH3cfgwYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. A match is a direct compromise indicator. Pair with `DeviceProcessEvents` / `DeviceImageLoadEvents` SHA-256 sweeps for execution/load coverage.

---

## Query 5: Registry Run-key / RunOnce persistence (NvmProtocal / MicrosoftUpdate)

**Purpose:** Detects the campaign's autostart persistence — Run-key values pointing at the Node implant or `system.bat` loader.  
**Severity:** High  
**MITRE:** T1547.001
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Sapphire Sleet Run-key persistence on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Run/RunOnce value matching the Mastra-compromise persistence was created (NvmProtocal / MicrosoftUpdate / NodePackages / system.bat / protocal.cjs). Inspect the value data, remove persistence after triage, and hunt for the implant and C2."
adaptation_notes: "Row-level registry event. Add DeviceId + ReportId. Value names/data are campaign-specific — high fidelity."
-->

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has @"CurrentVersion\Run"
| where RegistryValueName has_any ("NvmProtocal", "MicrosoftUpdate")
    or RegistryValueData has_any ("protocal.cjs", "system.bat", "NodePackages")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName,
    RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UXW_aMBT9K1d-GUgpharbpD5MQ7BqaIOhlvWlqSrPuRC3iZ3ZN7QR5b_vGgiE8bDX5cmxfY_POfdjJYzMUVyJG1xoT66Cm9KcPWMF52H1wyiEAp3nMwzr1mSZT50lq2TGV8ZaOevtnH4WiSRsi0j8LtFVM3wlBh3iUiusob8s0ZCPzRu8pOgQtFmgJ23NI-kcW234BHJhW720fbhTx35jRqn08DkWg9I5BroLrKyJY6YZi9OIO5mVOGFxIe5RmgpasWiwj0UEsfhLQCz4beDPumOgoSTZBCp2KB315LdIvmKL8s4vSdv_iU1wKtWzZJEb2DfgoCdUBDOW60nmRQRbhwLNCPoqmDGrCl43dEenkqItyROGEYyMJi2JrWWdCr2_1tkO_uRoYPNcmuS7NlgTGSXhtcI6GiWcS1dmOESvnC4CtU1GiRV4oBRBsQKpF-adB1mSZUWOjoolLi-6vct9RS0DTQ-F1SawAEkbmGAU6LzIpKHg-8FIyKxM0HWYiczQ0UxTFmr1VhZFqjnXtxki7fGbT1sDq9XB3PW6xvg_5Mwdcp8YVY3MWJuS0IurD91IMBQ6Bv5qS8dbvU53R_sWl-g0Vcw51Yu0VjPgml1YF7anB6Z8mmtyOEOVGs0PMdS9mPXeX37sdLs98cCZRcXZR5Ngsi07viL6Qdt53fYbfZBLUmmQF7SNJZebPONQLuVc--PZ8ML9qRwypeQfc4J3mu3Bvw2XzqHZXO0OF64vQtsEBltSyabWHeZ2eUxBztk_IKcZNgIubkhLTsOc8xCi67SEg8FFSAQPEnZ1iHMdumNjw_1qtxs6kV0Zy2AA7i-PkmuNWcI3V6Lumv2s4-Wa0-j73iNPQHIlrh_WfwAO0HK5ZgUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected. The `NvmProtocal`/`MicrosoftUpdate` value names and `system.bat`/`NodePackages` data are campaign-specific.

---

## Query 6: NVM/Node masquerade persistence artifacts on disk

**Purpose:** Detects the dropped implant files that masquerade as legitimate Node/NVM installs across Windows/macOS/Linux drop locations.  
**Severity:** High  
**MITRE:** T1547.001, T1027
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Node/NVM masquerade implant file on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An implant file mimicking Node/NVM (protocal.cjs / NodePackages / nvmconf / com.nvm.protocal.plist) was written. Triage the path, capture the file, and correlate with Run-key persistence (Query 5) and C2 (Queries 2-3)."
adaptation_notes: "Row-level file event. Add DeviceId + ReportId. NodePackages/nvmconf are non-standard directory names — low FP."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName in~ ("protocal.cjs", "protocol.cjs", "nvmconf.service", "com.nvm.protocal.plist")
    or FolderPath has_any (@"\NodePackages", "nvmconf", "NodePackages/")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath,
    InitiatingProcessFileName, InitiatingProcessAccountName, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UbU_bMBD-Kyd_aqWQtmwMiQ_TKhhapcE6iLYPBCHLuTZHHTuznZaqdL9954bSoO0HLJ-cu_M9z3Mv3ggjKxRn4vrH1eDaFgiV9L8adJKPNTpPPqBRCNIFmkkVPFgDBfmFSESMW2f4FPj-BS5J4SVp_LxEE3xunmFVokMgM0cfyJqHQBX2-vAR5Nz2RmX_EBPvXTMRDv4NvVzUzgarpE7Vo89FAnuL7VjMslLWzFKPLkK3RmWrlB3pa4Jas4JcMBbwZx1cWl2gm8pQQin9gzRr6H3KRZ5H9VOpFpLpvkFof7ruwS7hMzDKI6oAGQvzQVZ1Am0dopYExirKztY1n_cKkw6BpCU1MRRIBq7T1FmF3h9i_3KNlbKNCa23xZoUCdxgbV2YFNwU12i8QK8c1RF915qAsXGhRCicrWssgKpaSxNgxlDRI0O38dKDxjlDVzIgROUDng9uDovU2oNUznoPP8kUduUHlVTfbgdfyTRPOwDQXPoI7lMmJDW6kFHQuzHb5-qgdbnE6dpsDkXcbvcZ_itNM4ec16j1xFxxSEAvzj4ME0Em8DRK_cU2jk2jdPjC_haX6CismXpJ83Iv6py5zK2L5ulh2dhbUXCYoSoNMRCnuhPZ6OT9aTocjtidjYbHp-Keu4088RWaAot22jhUjM3bmlZUkVrwEB1k97obBgPoTjf_vkw-n_69UH1YcT1XrIgJp5A54ou7ZtRxrkHJOjSutUQKCUhTcC7nUMfyr4jX76YxRwtcv3lmet_jmwIn_d2F8-PWQEzq-OhdP5aeHxeu4wXOKO7GTvDd5sUaV431X0lVksHX4ElxSagLjtyI_c68Pll83HLj_Nh75IcsuAa399s_srvFIBgFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected. `protocal.cjs` is a deliberate misspelling and the `NodePackages`/`nvmconf` directories are not standard Node paths.

---

## Query 7: Post-compromise PowerShell backdoor download cradle

**Purpose:** Hunts the hidden PowerShell download-and-execute cradle delivering the Sapphire Sleet backdoor. The actor-domain branch is high fidelity; the generic `iwr … | iex` hidden-window branch is hunt-only and noisier.  
**Severity:** High  
**MITRE:** T1059.001, T1105
<!-- cd-metadata
cd_ready: false
adaptation_notes: "Hunt-only as written. The generic iwr/iex hidden-window branch is noisy in admin-heavy estates. For custom detection, keep only the actor-domain branch (onweblive.org / maskasd.com) as a high-fidelity row-level rule, or pair the generic branch with a C2 hit."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("onweblive.org", "maskasd.com")
    or (ProcessCommandLine has_any ("iwr", "invoke-webrequest", "iex", "invoke-expression")
        and ProcessCommandLine has_any ("-w h", "-windowstyle hidden", "-w hidden"))
| project Timestamp, DeviceName, AccountName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Expected results:** Actor-domain matches are 0 in a clean estate. The generic branch may surface benign admin tooling — review and allowlist known-good automation before alerting.

---

## Query 8: Defender exclusion for System32 + SYSTEM service implant

**Purpose:** Detects the post-compromise defense-evasion and service-level persistence: adding a Defender exclusion for `System32` and creating the `scdev` shared-`svchost` service.  
**Severity:** High  
**MITRE:** T1562.001, T1543.003
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Defender exclusion / scdev service persistence on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Defender System32 exclusion or the scdev svchost service was created — both are late-stage Sapphire Sleet actions implying SYSTEM-context compromise. Isolate immediately, review the service DLL (scdev.dll), and engage IR."
adaptation_notes: "Row-level process event. Add DeviceId + ReportId. scdev is campaign-specific; the Defender-exclusion-of-System32 branch is rare and high fidelity."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (ProcessCommandLine has_any ("Add-MpPreference", "Set-MpPreference")
        and ProcessCommandLine has "ExclusionPath" and ProcessCommandLine has "System32")
    or ProcessCommandLine has "scdev"
    or (ProcessCommandLine has "sc " and ProcessCommandLine has "create"
        and ProcessCommandLine has "svchost.exe -k")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUTU8bMRD9KyOfgrpJE6AccqgUQVBXIhUie6lYhFx7yLr1ere2N2QV8t873o-ElgLn5rSxn2fmvXkzW2Z4jmzKLvABjUQLuBG6cqow8FBYWNbOY35yDB9g-W2ZzBfg0K6VQFB5qbnxLGK_KrR1ghvfhAmX17YQ6Nx8jca71DzBY4aWnpgVOk-h773KcXAEn4GvisEkOzpgBt3b8yLPuZFXyiBk3N1zU8MgZTMph4vy2lK1Fo3AlEWQsiX6v04pInQ_igL_Dkov5z3ba-6zlL0N7sXYhyeBXgU7IXGdsj1w8AYS3sssLHKPfbR3Wbm1yArnR7hBGP5syn2C0hY_UHhISHvneV5G0HbrKzkggpkQRWV8--dS6e74ZY6oLSI2yivuqacd5PDmxdXz113SWEZwg2VhfSzJQ7bSeIFOWFUGgzRO8lStA58hlERmKIqcKOTKIchgVodDXPPGqUGMzpdDjWvUUKJ1irpFZpgCl5JqAQ7vmTzEaaQO8JC4aSK4jFuUw07VPtOIyuYarU-U16-M0Mc-Qjc0z8oCut5uDx3Y7fp4_6EODxZpCxhRx2ahTOXRsenZOGLKeAJx_aWoLB1NRuOO45Kqs8rXRDBTq6ynfk4uXxW27tV0OG-pESBX3mKCIjOKclG0W5ZMPp0dj8bjCV3T9-kJfZ-wO7ITkkp54ChnIghJcDY78N4zPQhA_J8x_ZMiPNJYtTMoIa2Ox5NT-F74DEgP0HQ6pIFaISx5WWaKzpYa0QNvUzersg5StiuUOkiybDwcOjmC2BUhEGFzlDQ8qOsILLkDH9u6ukourq5g0BQ5klofRU2v0KxC-vgm9IJ2LglLVFUYw4b67bY7TeoyOHXBRUazuAfH8lKhloTcsn4898ucPnfUSTdzDmnFe1vh7m73G1MoIk05BgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected. Adding a Defender exclusion for `System32` or creating an `scdev` service is highly anomalous outside this campaign.

---

## Query 9: Anti-forensic PowerShell history tampering

**Purpose:** Detects the backdoor's anti-forensic cleanup — deleting the PSReadLine history file and disabling future history recording.  
**Severity:** Medium  
**MITRE:** T1070.003
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "PowerShell history tampering on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "PowerShell command-history deletion or HistorySaveStyle=SaveNothing observed — consistent with Sapphire Sleet anti-forensics. Correlate with the backdoor cradle (Query 7) and C2 before closing; some hardening tooling legitimately disables history."
adaptation_notes: "Row-level process event. Add DeviceId + ReportId. Rare-but-not-unique — allowlist sanctioned hardening/EDR tooling that sets SaveNothing."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has "HistorySavePath"
    or (ProcessCommandLine has "Set-PSReadLineOption" and ProcessCommandLine has "SaveNothing")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U3W_TMBD_V05-oZOyKh0IpCGQqm7TKrFRlr4tE3Lta2Nw7GBfOqrS_53LR9dO03gmT4lzH7-PO2-FkyWKczF2ZE6XPqCLRsHMP2LICrQWChPJhw2QLCsMxq1EIn7VGDZz_E2ceIFro3AWvMIYL9foKObuDzwWGBA4HCMZ776TKXFwAp9BrvxgVJwcYvrUiS9L6fQX4xAKGSEX113nTK5xJqnIRe6AHx9g8GpOhnQ6y-5Qtodfq6Z3LoCDXu_TNLj1VDDYXLTAquB_oCKYM-jYEE-go3nLYiUwVsrXjrqPK2P745cNkg7x1Bkykrh-H3LIefHrOLtvOtUJ3GHlA001ix9qixcYVTAtu9YCYrQRqEBYSPVTex_eRCZ9bKmyKF1dQV6fpaN3oNFi07ZNOij2ZPeSIbayaRPlwjaRy5rqcIgIqHzQ_GPIoKTFQHNDtpmlf00PeAfb7UHN3W6f_d9xWgbkQXdqM3U3xtWEUZy_TxNhHGFYS3vt68BHo2HaM8hwzRxpw_BL1KYu99QmknDF9VteS8aOl2sZG6KJKA0FnKMqnOFuXO9ezEfph3SYpm_FA9vNkMoSnUY9Vo048bnCqhuY0z2FTgRWmffkaIMy2lj8dDTq4BeRaaDeq6e4NMfzAsOjoQIyWVWFYXEyi0jPlY9DmPgQ0DKxLvrYJ1BBapZ68K25J-DDSSv65AwW2BRg23xkBB8h-rJZwqDRtbZ535piccVbUXJtu-m9wrj3qHGGMbLMLKVp1qeV5H7bn843VTODN1IxS3wKnuorg1Zz5Fbs1-rp9uLXHfsaxzEi32kUatw97P4CjxVhPhwFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** Typically 0–low. Investigate any hit; allowlist sanctioned hardening/EDR scripts that legitimately disable PowerShell history.

---

## General Tuning Notes

1. **IOC refresh.** Every hash/IP/domain here is point-in-time from the 2026-06-17 disclosure. Sapphire Sleet rotates infrastructure quickly — refresh IOC lists from current Microsoft Threat Intelligence / VirusTotal and re-run Queries 2–4 periodically. For retrospective coverage beyond the 30-day Advanced Hunting window, run the IOC sweeps in **Sentinel Data Lake** (`mcp_sentinel-data_query_lake`), changing `Timestamp` → `TimeGenerated` for the Device* tables as applicable.
2. **Developer / CI noise.** `node`, `npm install`, and PowerShell automation are normal on developer workstations and build agents. The artifact-anchored queries (1, 5, 6, 8) are campaign-specific and low-FP; the broader behavioral branch in Query 7 is hunt-only. Where possible, scope behavioral detections to non-developer assets or maintain a developer/CI allowlist.
3. **Telemetry gaps.** The second-stage reflective `.NET` injection is fileless and the second-stage `.js` payload is randomly named — neither yields a stable disk IOC. Rely on the network C2 (Queries 2–3) and the PowerShell cradle (Query 7) for those stages. Host marker files (`$TMPDIR/.pkg_history`, `$TMPDIR/.pkg_logs`) are useful corroboration on Unix-like dev hosts.
4. **Prevention corroboration.** Mastra `1.13.0` / `@mastra/core` `1.42.0` and earlier are unaffected; `npm install --ignore-scripts` blocks postinstall execution. Auditing lockfiles for `easy-day-js` is a strong complementary control to these runtime hunts.
5. **CD-readiness summary.** Queries 1–6, 8, 9 are row-level and suitable for custom detections (add `DeviceId` + `ReportId`, then apply the detection-authoring Query Adaptation Checklist). Query 7 is `cd_ready: false` as written — restrict it to the actor-domain branch for production alerting.

---

## References
- Microsoft Threat Intelligence — [From package to postinstall payload: Inside the Mastra npm supply chain compromise by Sapphire Sleet](https://www.microsoft.com/en-us/security/blog/2026/06/17/postinstall-payload-inside-mastra-npm-supply-chain-compromise/)
- Microsoft Threat Intelligence — [Mitigating the Axios npm supply chain compromise (Sapphire Sleet, April 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/01/mitigating-the-axios-npm-supply-chain-compromise/)
- MITRE ATT&CK — [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/), [T1546.016 Installer Packages](https://attack.mitre.org/techniques/T1546/016/), [T1620 Reflective Code Loading](https://attack.mitre.org/techniques/T1620/), [T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- Companion files: [`queries/threat-intelligence/2026-05/npm_dependency_confusion.md`](../2026-05/npm_dependency_confusion.md), [`queries/threat-intelligence/2026-03/npm_supply_chain_attack.md`](../2026-03/npm_supply_chain_attack.md), [`queries/threat-intelligence/2026-04/sapphire_sleet_macos_intrusion.md`](../2026-04/sapphire_sleet_macos_intrusion.md)
