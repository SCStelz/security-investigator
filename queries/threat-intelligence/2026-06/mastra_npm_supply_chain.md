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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt2Vb2_bNhDGv8pBGLAEkB17WDI0A4YZTYMaWIqg8V7VRcCSZ4ktRXIk5VZwvc--h5Ice22wD7C8CXU83p_fPaR3hRUNF9fFnTBaatdGsr4h72LSNiZhDKngvOdAF6Qbb4RNxF9Ytkk7Sx86sk5xURZ_tRy6FX9JiHXDWy35PjjJMb7ask1xbb_S55oDk7YVx3z4MemGz87pNxKVO5vX50efW234DeqC8990ti5yjnVR0rCaIv-6OHEfM710TSOs-kNbplrER2G7fDhyav1UfoxDBBaxmyjRTQ4GH1xyUpijy2Bxo6VPBNNHlolWqBlYGl_S0GUus6SFlK61afg4VF8-U1i5toS_W2cUh3uR6pKWVictgLsa3Y_nv9s6jTQWsFQlvWXvQloqzCG0hm84yqB9htxPI6Hy2A_qMDpbUaqZJBoRurI_xqcpu0D4F3VMrJ4GjjHLIfPEZLoiJL0RwHH2BLekE7AlnUI9n9KCpGFhKbNLTAGngo00-5XykGqdCGISKNFOPrTaKKohQNIRW1U9kc5utGIreYoOheGQVjqZ_5atF51xQo0do5lRqznTbncc3n5_iPn_xrYJjDtqZbe0d9qCSCyur2ZloW3isBXmtWsDTPPpbMTxwFsOOnVgkcMdKL1EJZUL2fzq8A5gr9Ep8IplbTXSINC7YjW__PlqOptfYXs1n12-mM5mv_Tr-YtLrH8q3kOvnBGxVawWMsfC0WIxUPeD6NH3BtccfSg0-yC8rzVu_YNhTnQnYgoCvTbwbnR8ljLerhPM-PqG8zI6kwHn4WaEJUbswZrph9Xd_c3y7cXUf6oea4wXnQO-ot5gXBX7rzyOgIVrDFQGVcEBibTtQ7YRCqldwxeJ88sRID7-3Cv2oNZD6A2E9O9Sj50p-r3pu6VtlhpQlX1y9JKLl4ExbLwXJl4k94khFB84wpRVkutQveizGLJf6m54o_ML00N_txutq84PN0vWEO2T81LdajYKnrviNRi9GX43jhep2ENMcRFBvbhOoeV9-U3IP8Hh2XhjrJNX9Ptg7_f_AFBBJf6sBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVUTW_TQBD9KyNfaCTXxOkHogekKqWqJdIGGk5Nhbb2JB6wd83sOMUK-e_MOh8FIXElp83u7Ns3773xOrKmxugiumvlybW2gNxZi7mQsx7EwcR4YXOcu7phV5NHGI8gm_oojr63yN0Mf4hev8IV5XiL8uz42_sVWvFz-xOeS2QEskv0AfGLUI1HA3gHZumO0nLwUvMJayeYTbUYjubR6CQZnZ0m6flp8nY0j2L4Yysdncyj_rKS-qpsYabAXkzdxLCjom3FB9T9aupY9uvPXMVzC_rLLAkZUZpTdjl6f03VDuCvo7Gra2OLD2Rx_1RWBMhGobNCZeG2wiv0OVMTeg7iEAeOdqsOZHdj8M-IDSwcg5SoXVBtuHvtUdUvdBVENkXB-iD6BCbE7Nj3tYaF8gpfeWjap4p8iQWUrZVEnzYVssxIquDo-GDkP3yEhf6D9fpFtM1mD_SfmlgwarJs3mV2QrYV9NHF-TCOyAryylQ3rmXdSpPhjuc9rpBJOiVZ0rLc0x8bwaXjrpeiN-3SFiqKsKu0piZhnGFeWtLnFPAhmqXDNwo7TPV4lqbDs-hR7dR26hptgcXldiwOcQ-zIiYXJW9-a-TeNE2pasF9hShbnRPIvKuUUQxU6HTQouuFoEO-QpRDwGJQpr0YB2VtU0PjdIKsRryqIC9NmJKPYf4gHfQXGmRPXlQ33J4Qejg7Ph8kwSoP7ATm7WiYngbWC-JaZ9AERMhbZqWkBuXsvFvoNGXBiEBTuitc9CT7xh_Wu91Z14SMTUxe6iQcirPimrAqtHId3Sjj2-3H5SVd0UaN9JeaCP1qCLe4edz8AuTjuJWEBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1U3W_aMBD_V05-AilNCf3a-jCpoquK1HaspE-lqkx8EA_HzuwDGjH-911ogLaTtrflyUrOd7-vy0pYWaA4FwMX6CBzReldoQPCWGYz5ZwH5Qqp7eHD_Q2MUWbOBhGJn3P0VYovxDcvcaEzvENaOj_7ukBLYWR_wTJHj6DtFANpZ59JF9hqwxeQU9dK8va-5h4LR_jgDeQyPEtbQWsknF3i2OgFxs5PRyKCkShkmMmgYkY5Enwf-GGA765zWfco7p4cx8npcfy5OxL_KEm6RyNRY2HiPzAjSBlnIFmUETTMWKBo32J77A-2p4HzFL3C6VtNWhKzHniXYQhX2jQN_vjUc0UhrbrRFrej-qruWXK_vmKV_dzgJYbM67KWkLVuVIb-tx6EJWIJE6ZHOUL5wb-BW6If5mjM3kqe1njYuBpqW0PMo6RBT6kmU2eh56xlKXgkkIOhLMtcs09Dg0gfgwETHgir1V6r9Xrb7z9hn3jkPNqs6ttbbeeEQZyfdiKhLaFfSHPt5p5fJXGnwTXEBXpNFYPK9TTfwu1Jwqnz1UaBjTcXVrEW5J3hmkKTxxSz3Goexw0fRZp0zrhtJ-HPaZJ0TsQTu4ZMpUCrUF1sRAy7JQGPwZkFqkPmQTIjVCChnHPQQ87n8u9LCK13WwGH8GYl2jGkHiUBJzxn7OHA2YMZVmMnvQJ2QhpZozkHzRiYagT53NLOhDeiZ14qg9D6Xm85nLU34gfWsqZQog86EOu9q_jUrm3gxWdNL3Gi66RvaD-umrdpVdbBupVZznHfFffVlUajuHIlrpn73eu_aJ8lsWYbw0UIyH8a8nNcP61_Awf7yvyzBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1Vy24bORD8FWJONiArfHOYwwJG7MA62BtshL3EwYKPpsXFaEZLUnYMx_--PZKTCNgfWJ1GnGZ3VbGK89KNbgvd--5jHuBi4-qGrH7_QOoTwI6cxTLtdlAWpLni3TDUBcnb3eDGtiA1lLxr9bxbdP_soTyv4VvDPlfwmAPM3a4fYWz1fvxOnjZQgOTxAWrL0_hXy1s4Oye_EfcwnbHN-a-azzeXXGksJWf3I8HffecZ5872RniIiUnlgDuTIuXSqySopdRE7ylXTNokY5AuiGRAJsGd0E7ed4sfrRwYGqNM2gcaWegD72UPErRXzAqpuQ6yZ30MXrlkbaQ9lvtoYhDCsF6dtJKu7zVioCC5YEE4I0PPrLQetFKO90CtdiYankSfPPQSlBdGC-1tL5k5aeWNiMBVoEoEwbly1BgjesdS8NEGp63W0XgRok5KWukETdQ5Cg6UCgZOWnHOAipkLI0QuOMIISljtQXGtHJMpz5Ja4Rw4LyWgXpkp_torRTexXTSSs39tYgCUGhAGH1PRULNHZW0d5CsARDJeeMSRc1QzBjBBKEsxKhPtWKR-aSgD0wJG3miyjPJLRfKz3AsTb2hQhszD1JMIVeGJHBejEpxfd8dHLIr098QGlmje2pz292CHM12hw5ekNlyb0_TEKF8cm2zeDPUG5TVmFt2DY34qUwBav215z-vLkOY9mM7vj3OWcUF-QN2U2mriK4v-wGu4BgDdPXs_VxmgDjzYnbxMURpKqRtgOz2fsh1A5EknIoWjzm4NpVKXChTrcdlOIRmSe6mBodtBdKATfMjkOXd9Zog8wfcfSwfEChxYyRPeRjIODXiMK-ukDlMS8ToBihtndswR_zW1VbcRZi2KOU2VziOnPM--QrlEbFNI3l5-SXr6-uPJv93pqkAXkNjeF6Nt3ncN6jde00XXR4bMnPDzbQvuMSW9I3QZwRQcntGNpv8sPnB84Nr8DCVefn6G4T9gfCi2-ZWYA1hM2Ycg42-dGvGrFpSyvE1PlPVfUVTAMq7hTFCvAzzXiztLk8k-Yy4N3m-6gaAdpTicO0-uUqeEFCD8d3pcczSxMOBLMmqTgPiOwjRSkZ9luQGN0MlZZakkoq5QK2IK7Ogfp-HRu73nDI561sAByU8fBL2paD-5DbPRzIljNWKvCN_5rKv66m5YdYUC1CgK0h5TseBy5eXt9X18-7oqbDJI_wsXsWPGYaIlS_dzVQP-fn5VTj8ecUzqZe1An4tWtnD69fXfwFWjVAChQYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UXW_aMBT9K1d-GUgpharbpD5Mq2BV0QZDLetLU1WecyFuEzuzb-giyn_fNSEljIe9Lk-OP47POfdcr4WROYoLcYNL7clVcFOak2es4DSMvhuFUKDzvIZh3Jmu8pmzZJXMeMtEK2e9XdCPIpGEXRGJXyW6ao6_iUFHuNIKG-gvKzTkY_MKLyk6BG2W6Elb80g6x04XPoFc2s4g7e73NGe_MqNUevgci2HpHAPdBVbWxDHTjMXxiTuZlThlceHcozQVdGLRYh-LCGLxl4BY8N3An3WHQCNJsg1U7FB66snXSL5ii_LeT0n1_9QmOJPqWbLILewr8KEnVARzlutJ5kUEtUOBZgSXKpgxrwoet3RHx5KimuQRwwjGRpOWxNayToXeX-lsB3-0NLR5Lk3yTRtsiIyTcFthHY0TrqUrMxyhV04Xgdq2osQKPFCKoFiB1EvzzoMsybIiRwdhicuz_uD8LVGrQNNDYbUJLEDSFiYYBTovMmko-L43EjIrE3Q9ZiIzdDTXlIWs3sqiSDXX-jZDpDf89tXWwHq9N3ezaTD-DzkLh9wnRlVjM9GmJPTi4kM_EgyFjoGvbel4atDr72jf4gqdpoo5p3qZNmqGnNmldWF6tmfKq7kmh3NUqdF8EUPdi_ng_fnHXr8_EA9cWVRcfTQJJnXseIu4DNpOm7bf6oNckkqDvKBtIjlu8oSPcpRz7Q_fhhfuT-WQKSX_eCd4pt0e_Nty6RTazdXtcXB9EdomMKhJJdusO8zt6pCCXLB_QE4zbAQcbkhLLsOC6xBON2UJC8OzUAh-SNjVES506I6tDffr3WzoRHZlIoMB-LZ5nFxpzBLeuRbXHJNp_YDuwyY2XEh_6T3yG0iuxM3D5g_RWhoIaAUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U227bMAz9FUJPCeA6SXcp0IdhQbuiAdYua43toSkKQWZiNrLkSXLSIM2-fZTdNC62D5ifZJLiOYcXbYWRJYpTcf3janBtc4RS-l81OsnHCp0nH9AoBOkCzaUKHqyBnPxSJCLGbTJ8Cnz_HFek8II0flmhCX5mnmFdoEMgs0AfyJqHQCX2-vAJ5ML2RkX_EBPvXTMRDv4NvZmonA1WSZ2qRz8TCewttmMxq1JZM089ugjdGpUtU3akrwkqzQpmgrGAP-vgwuoc3VSGAgrpH6TZQO_zTMxmUf1UqqVkum8Q2p-ue9AkfAZGeUQVIGNhPsiySqCtQ9SSwFhF2dmm4vNeYdIhkLSkJoYCycB1mjqr0PtD7F-usVK2NqH1tliTPIEbrKwLk5yb4mqN5-iVoyqiN60JGBsXCoTc2arCHKistDQB5gwVPTJ0Gy89aFwwdCkDQlQ-4Png5rBIrT1I5az38JNMbtd-UEr17XbwlUz91ACA5tJHcJ8yIanRhYyCbsZsn6uD1uUSp2u7PRRxt9tn-K80zR1yXqM2E3PFIQG9OP04TASZwNMo9aWtHZtG6fCF_S2u0FHYMPWCFsVe1BlzWVgXzdPDsrG3pOAwQ1UYYiBOdSey0Yf3J-lwOGJ3Nhoen4h77jbyxJdocszbaeNQMTZva1pSSWrJQ3SQ3etuGAygO938-zL5fPr3QvVhzfVcsyImnELmiC82zajiXIOSVahda4kUEpAm51zOoY7lXxOv301tjpa4efPM9L7HNwU-9JsLZ8etgZjU8dG7fiw9Py5cx3OcU9yNRvDd9sUaV431X0lVkMHX4El-QahzjtyKS-ub7Xl9spqfHbfOj71HfsqCq3F3v_sDApoKmhoFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVTU8bMRD9KyOfgrpJE6AcOFSKIIiVCEJsLhWLkGsPWbde79b2hqxC_nvH-5HQUuDcnJLx88y8N2-cDTM8R3bKzvERjUQLuBa6cqow8FhYSGrnMT86hE-QfEsWszk4tCslEFReam48i9ivCm29wLVv0oTDG1sIdG62QuNdap7hKUNLV8wSnafUD17lODiAr8CXxWCSHewxg-7uWZHn3MgrZRAy7h64qWGQsqmUw3l5Y6lbi0ZgyiJIWYL-ryhlhO5DWeDfSenmrGd7w32WsvfBvRi79CTQm2AnJK5StgMO3kHCR5WFRe6xz_YhK7cSWeH8CNcIw59Nu89Q2uIHCg8L0t55npcRtNO6JgdEMBWiqIxvf1wo3YVf14jaJmKjvOKeZtpB9ndeHb283RWNZQS3WBbWx5I8ZCuN5-iEVWUwSOMkT9068BlCSWSGosiJQq4cggxmdTjEFW-cGsTofDnUuEINJVqnaFpkhlPgUlIvwOEjk4c8jdQBHgo3QwSXcYty2KnaVxpR21yj9Qvl9Rsr9LnP0C3Ni7aAjjeb_QS22z7ff6jDo0V6BYyoYzNXpvLo2OnJOGLKeAJxfVlUlkKT0bjjmFB3VvmaCGZqmfXUz8jly8LWvZoOZy01AuTKW1ygyIyiWpTtji0mX04OR-PxhI7p-_ERfT9i92QnJJXywFFORRCS4Gy6571juheA-L9g-idFeKK1andQQlodjifH8L3wGZAeoCk6pIVaIiS8LDNFsUQjeuBt6eaprIOU7RNKEyRZ1h72kxxB7IqQiLA5Sloe1HUEltyBT21fXSfnV1cwaJocSa0PomZWaJahfHwbZkFvLglLVFVYw4b63aaLLuoyOHXORUa7uAPH8kKhloTcsEvifd3_J_TmZFuapZs6h_TIe1vh9n77G7b3abQ7BgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U3W_TMBD_V05-oZOyKh0IpCGQqm7TKrFRlr4tE3Lta2Nw7GBfOqLS_51L0q6dpvFM3mLfx-_jzhvhZIniXIwdmdOlD-iiUTDzjxiyAq2FwkTyoQGSZYXBuJVIxK8aQzPH38SJF7g2CmfBK4zxco2OYu7-wGOBAYHDMZLx7juZEgcn8Bnkyg9GxckhZpc68WUpnf5iHEIhI-Tiuu-cyTXOJBW5yB3w5wMMXs3JkE5n2R3K7vBr1fbOBXDQ633aBreeCgabiw5YFfwPVARzBh1b4gn0NG9ZrATGSvnaUf9zZezu-GWDpEc8dYaMJK6_CznkvLg6zt41neoE7rDygaaaxQ-1xQuMKpiOXWcBMdoIVCAspPqpvQ9vIpM-tlRZlK6uIK_P0tE70GixbdslHRR7snvJEDvZtIlyYdvIZU11OEQEVD5ovhgyKGkx0NyQbWfpX9MD3sFmc1Bzu91n_3eclgF50J1qpu7GuJowivP3aSKMIwxraa99HfhoNEx3DDJcM0dqGH6J2tTlntpEEq64fsdrydjxci1jSzQRpaGAc1SFM9yN692L-Sj9kA7T9K14YLsZUlmi06jHqhUnPldY9QNzuqfQi8Aq854cbVBGjcVPR6MOfhGZBuq9eopLczwvMDwaKiCTVVUYFieziPRc-TiEiQ8BLRPro499AhWkZqkH39p3Aj6cdKJPzmCBbQG2zUdG8BGiL9slDBpdZ5v3nSkWV7wVJde2zc4rjHuPWmcYI8vMUpp2fTpJ7je703lTtTN4IxWzxKfgqb4yaDVHbsS1j93yPr1e3c-WnY3jGJFfNQo1bh-2fwH3QozBHgUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
