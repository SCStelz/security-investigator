# OpenClaw Shadow AI Agent — Threat Hunting Queries

**Created:** 2026-03-30  
**Platform:** Both  
**Tables:** DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceCustomFileEvents, DeviceCustomScriptEvents, DeviceCustomImageLoadEvents, SecurityAlert  
**Keywords:** openclaw, shadow AI, AI agent, telegram bot, node.js, npm, gateway, persistence, scheduled task, startup folder, clipboard access, self-hosted AI, process chain, C2, device pairing  
**MITRE:** T1053.005, T1547.001, T1059.001, T1071.001, T1071.004, T1564.001, T1119, T1132, TA0003, TA0011  
**Domains:** endpoint  
**Timeframe:** Last 90 days (configurable)

---

## Overview

This collection contains KQL queries for **hunting OpenClaw** — a self-hosted AI agent runtime distributed as an npm package. OpenClaw installs a persistent gateway daemon on endpoints, communicates with external APIs (Telegram Bot, OpenAI/ChatGPT, npm registry), and provides clipboard access, device pairing, and terminal UI capabilities.

**Context:** OpenClaw itself is a legitimate tool (see [Microsoft Security Blog — Running OpenClaw Safely](https://www.microsoft.com/en-us/security/blog/2026/02/19/running-openclaw-safely-identity-isolation-runtime-risk/)). However, it represents **Shadow AI** risk when deployed without organizational approval: it establishes persistence, communicates with external C2-like endpoints, accesses the clipboard, and can execute arbitrary commands. The ClawHavoc supply chain variant uses compromised `openclaw-agent.zip` packages to deliver malware.

### Architecture

```
Persistence Layer:
  ├─ Startup Folder BAT → cmd.exe → gateway.cmd → node.exe (dist/index.js gateway --port 18789)
  ├─ Scheduled Task ("OpenClaw Gateway") → cmd.exe → gateway.cmd → node.exe
  └─ PowerShell -ExecutionPolicy Bypass → openclaw-startup.ps1 → polls gateway → launches TUI

Gateway Daemon (node.exe PID on port 18789):
  ├─ api.telegram.org:443      — Bot API (built-in, not a skill/plugin)
  ├─ chatgpt.com:443           — AI inference
  ├─ auth.openai.com:443       — OAuth token refresh
  ├─ registry.npmjs.org:443    — Update checks
  └─ localhost:18789            — Local gateway API

Data Files (.openclaw/):
  ├─ agents/main/agent/auth-profiles.json  — Credential/token store (rotating content, fixed 2.7KB size)
  ├─ agents/main/sessions/*.jsonl          — AI conversation logs
  ├─ cron/jobs.json                        — Cron scheduler (PID-encoded temp files)
  ├─ devices/paired.json + pending.json    — Device pairing state
  ├─ identity/device-auth.json             — Device authentication
  └─ update-check.json                     — Version check metadata
```

### Key Behavioral Facts

- **Telegram integration is built-in** to the gateway binary (`dist/index.js`), NOT a separately installed skill. Connections to `api.telegram.org` begin within seconds of gateway startup.
- **AMSI is blind to Node.js** — AMSI hooks PowerShell/VBScript/JScript but NOT the V8 engine. AMSI captures the PowerShell startup scripts but none of the gateway's JavaScript HTTP calls.
- **Standard DeviceFileEvents may miss `.openclaw/` directory activity** due to MDE's default telemetry thresholds for Node.js I/O. CDC `DeviceCustomFileEvents` captures the full picture.
- **Only one native addon**: `@mariozechner/clipboard-win32-x64-msvc` (clipboard read/write). All other dependencies are pure JS and invisible to ImageLoad.
- **`auth-profiles.json` content mutates every 1–5 minutes** during active use (25+ unique SHA256 hashes with constant 2.7KB size) — indicates rotating session tokens alongside static API keys.

### Community Detection Rules

Source: [move78ai/OpenClaw-Threat-Hunting](https://github.com/move78ai/OpenClaw-Threat-Hunting) (Abhishek G Sharma, Move78 International)
- Rule 1: Shadow AI Process Execution (triggers on `openclaw` in process command lines)
- Rule 2: Connection to ClawHub/Moltbook infrastructure (supply chain C2 endpoints)
- Rule 3: ClawHavoc Supply Chain Artifacts (`openclaw-agent.zip`, `.openclaw\skills` directory)

### ClawHavoc Supply Chain IOCs

| IOC | Type | Context |
|-----|------|---------|
| `openclaw-agent.zip` | File | ClawHavoc dropper — trojaned agent package |
| `.openclaw\skills` directory | Path | ClawHavoc uses skills directory for implant staging (legitimate OpenClaw does NOT create this) |
| `clawhub.com` | Domain | Malicious skill marketplace impersonating official |
| `moltbook.com` | Domain | ClawHavoc C2 infrastructure |
| Port `18789` | Network | Default gateway listener — may attract scanners/probes |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [OpenClaw Process Execution Detection](#query-1-openclaw-process-execution-detection) | Detection | `DeviceProcessEvents` |
| 2 | [OpenClaw Persistence Mechanisms](#query-2-openclaw-persistence-mechanisms) | Investigation | `DeviceProcessEvents` |
| 3 | [OpenClaw Network Connections — External API Map](#query-3-openclaw-network-connections--external-api-map) | Investigation | `DeviceNetworkEvents` |
| 4 | [ClawHavoc Supply Chain IOC Check](#query-4-clawhavoc-supply-chain-ioc-check) | Investigation | `DeviceFileEvents` + `DeviceNetworkEvents` |
| 5 | [Fleet-Wide OpenClaw Spread Assessment](#query-5-fleet-wide-openclaw-spread-assessment) | Posture | `DeviceNetworkEvents` + multi |
| 6 | [Gateway Port 18789 Exposure Scan](#query-6-gateway-port-18789-exposure-scan) | Investigation | `DeviceNetworkEvents` |
| 7 | [Telegram Bot API Communication Pattern](#query-7-telegram-bot-api-communication-pattern) | Investigation | `DeviceNetworkEvents` |
| 8 | [OpenClaw .openclaw Directory File Activity (CDC)](#query-8-openclaw-openclaw-directory-file-activity-cdc) | Investigation | `DeviceCustomFileEvents` |
| 9 | [auth-profiles.json Token Rotation Tracking (CDC)](#query-9-auth-profilesjson-token-rotation-tracking-cdc) | Investigation | `DeviceCustomFileEvents` |
| 10 | [OpenClaw AMSI Script Content Capture (CDC)](#query-10-openclaw-amsi-script-content-capture-cdc) | Investigation | `DeviceCustomScriptEvents` |
| 11 | [Native Addon ImageLoad — Clipboard Access Module (CDC)](#query-11-native-addon-imageload--clipboard-access-module-cdc) | Investigation | `DeviceCustomImageLoadEvents` |
| 12 | [OpenClaw Gateway Instance Timeline via Cron Job Files (CDC)](#query-12-openclaw-gateway-instance-timeline-via-cron-job-files-cdc) | Investigation | `DeviceCustomFileEvents` |


## Query 1: OpenClaw Process Execution Detection

Detects any process execution involving OpenClaw binaries or command lines. Primary Shadow AI discovery query.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "OpenClaw Shadow AI process execution on {{DeviceName}} by {{AccountName}}"
impactedAssets:
  - type: device
    identifier: deviceName
  - type: user
    identifier: accountName
recommendedActions: "Verify if OpenClaw is authorized in this environment. If unauthorized, isolate the device and check for persistence mechanisms (Scheduled Task, Startup folder). Run Query 4 to check for ClawHavoc supply chain IOCs."
adaptation_notes: "Remove summarize — convert to row-level project. Add DeviceId, ReportId columns."
-->

```kql
// OpenClaw Shadow AI Process Detection
// Tables: DeviceProcessEvents
// Lookback: 30d (configurable)
let lookback = 30d;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where ProcessCommandLine has "openclaw" or InitiatingProcessCommandLine has "openclaw"
| summarize 
    EventCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Commands = make_set(ProcessCommandLine, 20),
    ParentCommands = make_set(InitiatingProcessCommandLine, 10),
    arg_max(Timestamp, ReportId)
    by DeviceName, DeviceId, AccountName, FileName
| order by EventCount desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVU22rbQBD9lUFPNgjHaUsfDC0YJyGC3Bq7fYlDWO-OrcHSrrq7UqI6_vfOyvIldSh9qxF4mZkzOmfmrFaRFjlGg-i2QD3KxDPcWSPROTh_QVl6MhrO0KMMpyiOfpZo6wm-eIacnMAONU6FMs8wTHb4HWqquXAiZhm6AUcrktjWnFeovWvyV8YsZ0IuB_Cxr6AjjZ7TorQB1Z3qd1Gv8JyiRSC9QBde9OQpx04XvoJYmM5p2t3XtNCRyXOh1RVphFQ4mEaGBUgWMI3AWEg0eRKeO_4DIHR3Ject_UKYauBfw21kSu3hC8jw3-nGm9QFWefHiJozOenOhMk6L_JiW3Al9nnxcpxvubgmv8Qnh75zTDOGD_0t4k7Yhs4x7m9CYzjddRB28fSGTAz3WBjrE9XdVMzqdqc37KO4PScqhqFs9G_CF5Q1BewgW2Z4hk5aKhpPDaKNUxwIXUPRugd37iNdmaxipnuzzUjz0NGFlckNcciYuevxookXUh_4UZGTpmLXQuPdHlMQGVo_IZ-9Mf4eckyCn9Vqr3O9DrpXqwON6_W28X8WN7fIZy3rRF-TLj26aPC5H0ekPdpKZJemtBw67fVbvmPkBuRrJpujojLfChkJjwtjQ2L3MeBcTt7iBGWqiV_ErR4eeasYuKJWqIbNred49IP7zmug-V4d8SRKn5pwZxTLB59yCHVF1mjG-x4kcyj1vihmjMmYCpciqGYHEIYiU5RLmPOYCrSOnGfRCDkTE5pc7qAz5hLFdlP8-XHLGMZeWF8WjMkU2m4P7ksN38Lg4BN4c9AxcL0UlZF8w4siqzklmGxyO3JhxsyTB3aGcwr3qBH7sGqjk7oItroWMuWt7YoTdUGYKa5cRdtL0tijPa55Q27o-HJGA29LXMd_NPzu0L7b7WbzAT_w4nGzx_VvqM7v2ekFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 2: OpenClaw Persistence Mechanisms

Detects the three known persistence methods: Startup folder BAT, Scheduled Task, and PowerShell ExecutionPolicy Bypass.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "OpenClaw persistence mechanism detected on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Inspect the persistence method (Scheduled Task, Startup folder BAT, or ExecutionPolicy Bypass). Remove unauthorized persistence entries. Check for ClawHavoc supply chain artifacts."
adaptation_notes: "Already row-level with project. Add DeviceId + ReportId columns."
-->

```kql
// OpenClaw Persistence Detection
// Tables: DeviceProcessEvents
// Lookback: 90d
let lookback = 90d;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where 
    // Scheduled Task persistence
    (ProcessCommandLine has "schtasks" and ProcessCommandLine has "openclaw")
    // ExecutionPolicy Bypass with openclaw startup script
    or (ProcessCommandLine has "ExecutionPolicy" and ProcessCommandLine has "Bypass" and ProcessCommandLine has "openclaw")
    // Gateway.cmd launched by svchost (Scheduled Task) or explorer (Startup folder)
    or (ProcessCommandLine has "gateway.cmd" and ProcessCommandLine has "openclaw")
    // Startup folder BAT file
    or (ProcessCommandLine has "openclaw" and InitiatingProcessFileName in~ ("explorer.exe", "svchost.exe"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, 
    InitiatingProcessFileName, InitiatingProcessCommandLine, ProcessId, ReportId, DeviceId
| order by Timestamp asc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1VUU_bMBD-K6c8NVJU4GXS-jCpFBiVYENr3giajH1tvDp2Zjtps6789p2blFIoG-JpkSKl9t193919d11FmhUYDaKvJeqRYgu4Qeuk86g5wjXynGnpChcl0c8KbZPi0pP10REcdDhDj9xLozNNJim7V-gGdFpLjjfWcHTuvEbt3eb-ypj5PePzAXw8Fpk-aPYbFjlaBKln6ELk714W2IvhE7CZ6Z3k8c4m00APBZ7wHEWlUBAFN4dyx7A16XUgI1MUTIsrqRFy5iCLHM89ubgsArqAV-0MZc8p-yyKH1HPl8irQPHGKMkbOG1K5hwspM9haw_OM-urEhy3svStr7F_YfQs6r-ItaDvof-ZeVywps8LAYpVOtQQ7htwNc-N89Dbr2ocaOOyVMYi8Z90eU2NEmjjNyQ22-G9h-4-IJwOU5hKhW8A3kXboI619JJ5EljncUFhvtBUkOYeoJdF2yT7uMQsSoJK2pK0B_FGgaU1P0j6kJI6qcdFmXSyD5ESGHJuKu3bH1uA5EDGSafiV1klL6_23LuzsUjgG5bG-vDVUhkLGmNLHTzDVn6kKhrmdmgd-BzptYgw12ahn44NFOhzI2iWX5Y9eTZuSdtLs0A7yVGpV-aiT1yYQutT6dXeBtrH7TYQiA1LwjAaVqtdbdfrbaD_JaupRdqVmjdjfS115dFFgw_HSSS1R1szdWkqS0cn_eOO-ARrtNI3xLpAIatim9GIRmRmbLh4smXptpDeYkq10ZKgKNjtHXUWOQkBtUAx3CxhOo_G2pVBl6EML1N_PtTJwUrQNB3ONu6TxgpTI1SaVRTQyl8U6SkObXEr0fVhlCOfU1gLocmXrDYcXFWWqgFqsdRAuHLKqGWhhuRGBTnDqQxi36Ryu-pO06YMerlmPCfFPxqPxYVEJchyFT3qfbD7XFMH3NA5pD8wbytc363_AFwRA6n-BgAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 3: OpenClaw Network Connections — External API Map

Maps all external destinations contacted by the gateway daemon. Critical for identifying Telegram Bot, OpenAI, and update-check traffic.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Fleet-wide aggregation query (summarize by RemoteUrl, DeviceName). Useful for threat hunting, not suitable for CD — no single-event row output."
-->

```kql
// OpenClaw External Network Connections
// Tables: DeviceNetworkEvents
// Lookback: 30d
let lookback = 30d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where InitiatingProcessCommandLine has "openclaw"
| where RemoteUrl != "" or RemoteIP !in ("", "127.0.0.1", "::1")
| summarize 
    Connections = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Ports = make_set(RemotePort),
    IPs = make_set(RemoteIP, 10)
    by RemoteUrl, DeviceName
| order by Connections desc
```

---

## Query 4: ClawHavoc Supply Chain IOC Check

Checks for connections to malicious ClawHub/Moltbook infrastructure and presence of supply chain artifacts.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "ClawHavoc supply chain IOC detected on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "CRITICAL — ClawHavoc supply chain compromise. Isolate device immediately. Check for openclaw-agent.zip dropper and .openclaw/skills directory. Investigate all processes spawned by node.exe. Rotate all credentials on the device."
adaptation_notes: "Union of two queries — cannot use NRT. Convert each branch to project row-level. Add DeviceId + ReportId. May need to split into two separate CDs (network IOC + file IOC) since union is fragile in CD."
-->

```kql
// ClawHavoc Supply Chain Detection
// Tables: DeviceNetworkEvents, DeviceFileEvents
// Lookback: 90d
let lookback = 90d;
let MaliciousDomains = dynamic(["clawhub.com", "moltbook.com"]);
// Check network connections to malicious infrastructure
let NetworkIOCs = DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where RemoteUrl has_any (MaliciousDomains)
| project Timestamp, ReportId, DeviceId, DeviceName, RemoteUrl, RemoteIP, RemotePort, 
    InitiatingProcessCommandLine, InitiatingProcessFileName;
// Check for supply chain file artifacts
let FileIOCs = DeviceFileEvents
| where Timestamp > ago(lookback)
| where FileName =~ "openclaw-agent.zip" 
    or FolderPath has ".openclaw\\skills"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, ActionType,
    InitiatingProcessCommandLine;
NetworkIOCs
| union FileIOCs
| order by Timestamp asc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVVbW_TMBD-K6d86qTQdgghUTSkqmVapHVUW_m0TJNrXxtTxw620xJK-e2c06YvGxOCL-STdb6X5567x1lHmuUY9aKBYqsrtjQc7sqiUBUMMiY1JJ8GdEK-iOLoa4m2muA3T-6dDrwQMUSP3EujU01OEzZV6HpkXUqON-hXxi4-LlF7F--Ml1Lh1lJHXBuzmDK-6MG7rki1Qg8jpiSXpnRDk1MJBxcgKsItees-jTjhyMppm5s8jWJIo9woP6UsW8vD2fs6b90F6C0C4EbrLUwH3kDeVACpZ5Y5b0vuS4vb-jvYxEUo_ZtWUv0DVhlapPA5upD20cscW2fwAdjctM6zs4PPLebG42erIGPukekKWk87rL0La74QRphQJudZXsQUWhjrE9Fwdzjd0BjjQ-rmmIyb05gCiR0N9CVaesk8gR1bw9G5gclzpsW11JTk2W2YUMh_TOTMWHDbufN67jNyAma9nDEeGAnEhcAT1o5n_TeUNQjg4icN2BSow9RfsTmlan-XRRrtOiNUl0YJtGPms8Avubcb_5Q-t5BKuTT6R4IbIPFRmRj69SZNqgLjPxNMLB4tVMBRaorek0VKs6XCITpuZRESB3kG0l3N-ourWwuynHZGu_1_sstA9alldEQGgpmdjm8_uTbVZwqtn0ivTl-Gk4DwMoha6yiA4K_XB542mybJ_-xiZpGeLM2rRI-kLj26qPe2G0dSe7RLpq5Macl03u7uwN7hEq30FSHNUcgyb7oYMI9zY8PFbpB9LQZGe2sU-eTSW5wgz7SkgpTy_oFmiPT85KgFiu16uBB9m0ySQf8a0vJ19_wNvMAtRdJu5tJhGxJnFJUnrgO7IPMAjQyqah9J8bkkQFhTFGhrwvYS6Gz3H4QkfJ5aogJ6GfQ3D0WYUkEVYWPRgSvYStN0pxVoI7CN3wjPrfGNJ7coqJpklJA2wGcNysB-uPDVEGcyaKFu_369swalEBsjxjMSxN45EZcSlSDPddTIj9z2xw3NzvUJGv2BaB9w87D5BQzTtjrABgAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 5: Fleet-Wide OpenClaw Spread Assessment

Identifies all devices in the environment with OpenClaw activity — process execution, network, or file events.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Fleet-wide spread assessment with fullouter join and multi-table summarize. Statistical baseline query — not suitable for CD."
-->

```kql
// Fleet-Wide OpenClaw Presence
// Tables: DeviceProcessEvents, DeviceNetworkEvents
// Lookback: 90d
let lookback = 90d;
let ProcessDevices = DeviceProcessEvents
| where Timestamp > ago(lookback)
| where ProcessCommandLine has "openclaw"
| summarize ProcessEvents = count(), FirstProcess = min(Timestamp), LastProcess = max(Timestamp) by DeviceName;
let NetworkDevices = DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where InitiatingProcessCommandLine has "openclaw"
| summarize NetEvents = count(), FirstNet = min(Timestamp), LastNet = max(Timestamp) by DeviceName;
ProcessDevices
| join kind=fullouter NetworkDevices on DeviceName
| extend DeviceName = coalesce(DeviceName, DeviceName1)
| project DeviceName, ProcessEvents, FirstProcess, LastProcess, NetEvents, FirstNet, LastNet
| order by ProcessEvents desc
```

---

## Query 6: Gateway Port 18789 Exposure Scan

Checks for inbound connection attempts to port 18789 from other devices — if the gateway binds to 0.0.0.0 instead of 127.0.0.1, it may be probed by other machines on the network.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "LateralMovement"
title: "Inbound probe to OpenClaw gateway port 18789 on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Investigate inbound connections to port 18789 — the OpenClaw gateway may be exposed to the network. Verify if the gateway is bound to 0.0.0.0 or 127.0.0.1. Review source IPs for lateral movement or scanning activity."
adaptation_notes: "Remove summarize — convert to row-level project. Add DeviceId + ReportId columns. Filter already limits to non-localhost."
-->

```kql
// Port 18789 Exposure — Inbound Probes to OpenClaw Gateway
// Tables: DeviceNetworkEvents
// Lookback: 30d
let lookback = 30d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where LocalPort == 18789 and ActionType in ("ConnectionAttempt", "InboundConnectionAccepted")
| where RemoteIP != "127.0.0.1" and RemoteIP != "::1"
| summarize 
    Attempts = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    SourceIPs = make_set(RemoteIP, 20),
    arg_max(Timestamp, ReportId)
    by DeviceName, DeviceId, ActionType
| order by Attempts desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1Ua2_aMBT9K3f5BFJEQzdtXSQmVbTdkOhWDbQvTVUZ5wIWsZ3ZTmjG-O-7zgPo4xcMvkS-5z7OucfeBYpJDOLgK3O4ZRXcaeNgePHp4jNcP-XaFgZhxpkKwuB3gaaa45Mj-NnZm8ikOI-GH2CiFrpQKdwZvUALTsOPHNU4Y1to-ySKKszZIkMbwxWWguN3dFttNtclKmfr-FTrzYLxTQzvozRRb8L-wnaN1FmoFVontHp0QmKvD1-ArXRvuO4fMVPNWVaPPRq1kzOa8pL7vHmV-yrQS4KxVgrrw0vnUOYuCUJIgpbVSZRzzB2mSXDS5CdK7XByB-9GlDM8_zSI6D9MgrrX82gc07lPtYWUzIg_pKAC-rV9LYyAU0_X64dN4EYY62aIiiJSqN6cyFrHZN4BpuwYZ0-v4zNdGE4D2BqwwUeLrtdNFcJ51AGZWT0-qxDS8DmJN0n7DWJRdZsjC4Xt9yQNTwQl15giwyu03Ijcn5J3xmvkGwtLbUjvxij8oCmwjjq5Jj9abGm0BO1IYkjrRrYzm1gCHcOqNfBCqLROjmrhI-phHbIU9BIO2whBOKJPaITcmzT1bJrykvG1UFSfhvGFVWO4AXFhGRo3Fy7zN6YzeZ3_zOPdKCfjU63d7qjWft9V-1-kWRqk90HxaqJuhSoc2iD-GIWBUA5NybJv5Ds6Gg6ilvgMSzTCVcRaYioK2SkypmlX2vjAlD4Ny251iZKuOyGkcAbnyNdKUDsqeP9AFkOuJQFSTBvr2Xo9pX8QPPc3tHypYSuYJ_Vqja0Y6B85UoMST7nDL6KxrF5qLSw0PU_kpq0eZB7QbSoFbsHWFxL8jfRrzxrKIFvOPsnS-6vogQNGs5ekmRecYvR1hUuhRMv5ftee1lcvDm6bdR3Ak_RGYJYSchd0t5Vgh889rcteWnoRgtiZAvcP-39BXt25IAYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 7: Telegram Bot API Communication Pattern

Detects connections to Telegram Bot API from any process — not limited to OpenClaw. Useful for fleet-wide C2 detection.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Non-Telegram app connecting to Telegram Bot API on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Investigate the process connecting to api.telegram.org. If node.exe with openclaw, check if OpenClaw is authorized. If powershell.exe or other unexpected process, investigate for C2 implant. Check process command line and parent process."
adaptation_notes: "Remove summarize — convert to row-level project. Add DeviceId + ReportId columns. Keep the Telegram Desktop exclusion filter."
-->

```kql
// Telegram Bot API Communication — Fleet-Wide
// Tables: DeviceNetworkEvents
// Lookback: 30d
// NOTE: Also catches legitimate Telegram Desktop app — filter by InitiatingProcessFileName to differentiate
let lookback = 30d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where RemoteUrl has "api.telegram.org" or RemoteUrl has "telegram.org"
| where InitiatingProcessFileName !in~ ("telegram.exe", "Telegram.exe")  // Exclude desktop app
| summarize 
    Connections = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Processes = make_set(InitiatingProcessFileName, 10),
    CommandLines = make_set(InitiatingProcessCommandLine, 10),
    arg_max(Timestamp, ReportId)
    by DeviceName, DeviceId, RemoteUrl
| order by Connections desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1VTW_TQBD9K4NPiWRCCohDJJBC2opIpVQ0iANB1dY7jldZz5rdcT4I4bcz68R1S0Fcycna-XrzZt5kl5AqMRklM7S48KqEt45hfDWFiSvLmkym2DiCK8WMnpI0-Vaj385wwxL07Bn8I25ePx-evIRzi8hPPxuNc4pB6tZiGMEprkyGl8hr55dnKyQOjf3CueWtypYjeDHUzcvlh9nZCMY2OJDMWYEBpK5hUyrGDsQphiW7ClRVtaVzYwU53G5hSuIvsGhx5V2GIZwbi5fSPrADbfIcvSAQDwH5R2Q_YF2ID0gGDLG9G6mPvT68AbVwvZOi3_l8xNIxfvIWChVgnqjKDPgIc-D8Yp6A84-8Hnp02f4O_Ymhn9C7F4kbnCep5Jo9eOkDCI1nm8zWGkF3PMUioS5L5c13hDmB_CaOCLPYYYDXkLmauNdPD7Zz4wNfI5JYSkO9mVAQWJVV63ChOrvaPLYfO8DQOCzxJiD3_tpgCifDNjKuliJ9Yegfwfcc78crv7h5ACmVAVTO81T3Dx6yJcfJN6UP31OddoMSBfjaoixa5k0VKRIdnCILXUGY6niTnXqkjdy7EhRtoTrgbHeUxG5NaRh1jPtQIU2sWg_gU8C8tpDLquSNhNYiIZg8lwHyodBAACmLnmeGbRTypaOnd4WjDlpQtPgjJhHpbtc1vd-3Cf-rFnOPcngo207pvaGaMSSjV8M0MSTiXin7ztVenk4GwyP6a1yhN7wV6CVqU5dtWxPR98L5aDiuyZi0LDx7F4crCD3OMCvISEFJ-eWrTBwzcUXSqMeH3iV6Sqt4BRbxAHGBdw0_5Pt33Q9gmgsZGqMsYW24ACdcZMJFCnLXsiWY_I4eMAFUzYWL4tRNbOXW6EOB1jYZhDYn1T3UhJtK6gq_RySpHKoOYiRYWDVlZRXxACZNrQ50Q4WMiBDiR6XiMWztcQTxNvL2FHMT5dZw8GV3fJ1tq7h771VWSII756k-N2i1eO6SVkvNLh0_9zLAMJZbIH8m7Gvcf93_AqlMEeyRBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 8: OpenClaw .openclaw Directory File Activity (CDC)

**Requires CDC:** This query uses `DeviceCustomFileEvents` which requires MDE Custom Data Collection rules (specifically "FileCreation Collect All"). Standard `DeviceFileEvents` may return 0 results for `.openclaw/` activity due to Node.js I/O falling below MDE's default telemetry threshold.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "CDC table — requires DeviceCustomFileEvents (not available in all environments). Summarize aggregation for directory mapping. Not suitable for CD."
-->

```kql
// .openclaw Directory — Complete File Activity Map (CDC)
// Tables: DeviceCustomFileEvents
// Lookback: 90d
let lookback = 90d;
DeviceCustomFileEvents
| where TimeGenerated > ago(lookback)
| where FolderPath has ".openclaw"
| summarize 
    Events = count(), 
    FirstSeen = min(TimeGenerated), 
    LastSeen = max(TimeGenerated),
    ActionTypes = make_set(ActionType)
    by FileName, FolderPath, DeviceName
| order by Events desc
```

---

## Query 9: auth-profiles.json Token Rotation Tracking (CDC)

**Requires CDC:** Tracks content mutations in the credential store file. High mutation rate (25+ hashes in 10 days) is normal — indicates rotating session tokens. A sudden size change or new write process would be anomalous.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "CDC table — requires DeviceCustomFileEvents. Summarize aggregation for SHA256 mutation tracking — baseline query, not suitable for CD."
-->

```kql
// auth-profiles.json Credential Store Mutation Tracking (CDC)
// Tables: DeviceCustomFileEvents
// Lookback: 90d
let lookback = 90d;
DeviceCustomFileEvents
| where TimeGenerated > ago(lookback)
| where FileName == "auth-profiles.json"
| where FolderPath has ".openclaw"
| where isnotempty(SHA256)
| summarize 
    FirstSeen = min(TimeGenerated), 
    LastSeen = max(TimeGenerated), 
    WriteCount = count()
    by SHA256, FileSize, DeviceName, InitiatingProcessFileName
| order by FirstSeen asc
```

---

## Query 10: OpenClaw AMSI Script Content Capture (CDC)

**Requires CDC:** AMSI captures PowerShell script content from the startup chain. Note: Node.js V8 execution is invisible to AMSI — this only captures the PowerShell bootstrap scripts. Look for the `openclaw-startup.ps1` content and any unexpected PowerShell commands.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "OpenClaw PowerShell startup script captured by AMSI on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Review the AMSI-captured script content for malicious payloads. Legitimate openclaw-startup.ps1 polls the gateway health endpoint. Unexpected PowerShell content (encoded commands, downloads, credential access) indicates tampering."
adaptation_notes: "CDC table — requires DeviceCustomScriptEvents. Already row-level with project. Add DeviceId + ReportId. Column is ScriptContent (NOT AdditionalFields). Uses TimeGenerated (not Timestamp)."
-->

```kql
// AMSI Script Content from OpenClaw Startup Chain (CDC)
// Tables: DeviceCustomScriptEvents
// Schema note: Column is "ScriptContent" (NOT "AdditionalFields")
// Lookback: 90d
let lookback = 90d;
DeviceCustomScriptEvents
| where TimeGenerated > ago(lookback)
| where InitiatingProcessCommandLine has "openclaw"
| where isnotempty(ScriptContent)
// Filter out PowerShell engine boilerplate
| where ScriptContent !startswith "{ Set-StrictMode" 
    and ScriptContent != "$global:?"
    and ScriptContent !startswith "& { Set-StrictMode"
    and ScriptContent !startswith "@{"  // Module manifests
    and ScriptContent !has "FullyQualifiedErrorId"  // Error formatters
| project TimeGenerated, DeviceName, ScriptContent, InitiatingProcessCommandLine, 
    InitiatingProcessFileName, InitiatingProcessId
| order by TimeGenerated asc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCqVU224aMRD9lalVVUTakOSlUpF6QUvSIIUk7dKnEFXGHnbdeO2t7YWsKP_e2QshNE3VqrwgzMw5M2fOzJoZniMbsKsCTaz5CoaTZAyJcKoIEFsT0NA3L0LpEHrxKD5gEfteoqumeB8o8ejotykLZ3N4AE0Cd6EsIM64Mi3MzFDmlM81-gGMcKkExqUPNm-BTpeE4pugRGSYczA24IDwdZkbUB5mrI3sGGcMepdXU3oeSqmCsobrM4Va-hlryS6svZtzcTeAN8dyZp7n_AGrDKldZVL0NdLXoHLsHcA74KntnWQHu5ixIS4eKPTaWYHexzbPuZEXyiBkvC7TkgqCVJixR9C-bicvQtXb66Kt9EzpgA5sGeDartAlGWoNaNIadG6VRldoHnCHtwcCL3ytt1-pkBH_GhIMh0lwSoSJlUhKzQzQh8r8NfEtxb9MtZ1zPXhfF_xM3B7BK3hK8XeZH9ZUDFDHlFRqBFJOLUhz_2x6K-lZqXX1qeRaLRTKU-esG8sOqvkFC-tyHkjFZp6Fs99QBJjSHD-iQUfiyaiz3SVtQLTPE_1xrlGn35MYmluH9uSvsaS9cdTjCH3DRLb617XjNPcwVUHvLewjh_huzVoGEG2-hHnV4lsD6_Wu6c1mC_ofRS0c0jkwohqbiTJlQM8Gr48jpijcLbk-t6Wjp5P-cceV4BKdChUR5ShVmW-LiGkoqXX1H6f3KMqmmojlKjicosiMIiKCurklJVHQPNBIlENRB9I7-0yd4QpChk3lhw_9b_XY3ibyR07eEcqWHgpeacul78MFpjQ1sg3CdmcPO0n7hT-BwmrtG_iUYla8ggy5JiNTHYWlhvvwxeB9QU4j0kdz2RL3CJS2Q4JozeQjkHZlGvoIBJVKUYpr4KL2zAFdIKkEcRErzwuSzaR9kqSOCtUIF8qorvmbdfc6rYraHhMuMrLqQ_BYtseQDdbs3Ppw2Z79nRnYhmbmh94jXfXgStzcbn4Cy0unGx4GAAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 11: Native Addon ImageLoad — Clipboard Access Module (CDC)

**Requires CDC:** Detects loading of the clipboard-access native addon. This is the only OpenClaw-specific native module — all other dependencies are pure JavaScript.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "CDC table — requires DeviceCustomImageLoadEvents. Summarize aggregation for load counting. Could be adapted to row-level but clipboard addon loading is expected behavior for legitimate OpenClaw — low detection value as CD."
-->

```kql
// OpenClaw Clipboard Access Native Addon (CDC)
// Tables: DeviceCustomImageLoadEvents
// Lookback: 90d
let lookback = 90d;
DeviceCustomImageLoadEvents
| where TimeGenerated > ago(lookback)
| where FolderPath has "openclaw" and FolderPath has "clipboard"
| project TimeGenerated, DeviceName, FileName, FolderPath, FileSize, SHA256,
    InitiatingProcessCommandLine, InitiatingProcessFileName
| summarize LoadCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by FileName, FolderPath, DeviceName, SHA256
```

---

## Query 12: OpenClaw Gateway Instance Timeline via Cron Job Files (CDC)

**Requires CDC:** Maps gateway restart timeline by extracting PIDs from cron temp file names. Each gateway start produces a `jobs.json.<PID>.<hex>.tmp` file.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "CDC table — requires DeviceCustomFileEvents. Summarize aggregation for PID-based timeline reconstruction. Forensic analysis query, not suitable for CD."
-->

```kql
// OpenClaw Gateway Instance Timeline from Cron Temp Files (CDC)
// Tables: DeviceCustomFileEvents
// Lookback: 90d
let lookback = 90d;
DeviceCustomFileEvents
| where TimeGenerated > ago(lookback)
| where FolderPath has ".openclaw\\cron"
| where FileName startswith "jobs.json." and FileName endswith ".tmp"
| extend GatewayPID = extract(@"jobs\.json\.(\d+)\.", 1, FileName)
| summarize 
    FirstSeen = min(TimeGenerated),
    Events = count()
    by GatewayPID, DeviceName
| order by FirstSeen asc
```

---

## Investigation Playbook

### Triage Order

1. **Query 1** → Confirm OpenClaw presence and scope
2. **Query 5** → Fleet-wide spread assessment
3. **Query 4** → Check for ClawHavoc supply chain compromise (CRITICAL — if positive, escalate immediately)
4. **Query 3** → Map external communications
5. **Query 7** → Fleet-wide Telegram Bot API check (catches non-OpenClaw C2 too)
6. **Query 2** → Document persistence mechanisms
7. **Query 6** → Check gateway port exposure

### CDC Deep-Dive (if Custom Data Collection is enabled)

8. **Query 8** → Map complete `.openclaw` directory structure
9. **Query 9** → Track auth-profiles.json credential rotation
10. **Query 10** → Extract PowerShell startup script content from AMSI
11. **Query 11** → Confirm clipboard access addon loading
12. **Query 12** → Map gateway restart timeline

### What AMSI Cannot See

AMSI hooks PowerShell, VBScript, and JScript engines but **NOT** Node.js V8. This means:
- ✅ AMSI captures: `openclaw-startup.ps1` content, PowerShell module loads, `schtasks` commands
- ❌ AMSI misses: Telegram Bot API calls, OpenAI API calls, all gateway JavaScript execution, credential reading from `auth-profiles.json`

To investigate what the JavaScript gateway actually *does*, you must rely on:
- `DeviceNetworkEvents` for API destinations
- `DeviceCustomFileEvents` (CDC) for file system access patterns
- `DeviceCustomImageLoadEvents` (CDC) for native addon loading
- Process command-line analysis for gateway entry points

### Legitimate vs Malicious Differentiation

| Indicator | Legitimate OpenClaw | ClawHavoc / Malicious |
|-----------|--------------------|-----------------------|
| npm package source | `registry.npmjs.org` | Sideloaded `openclaw-agent.zip` |
| Skills directory | **Does NOT exist** | `.openclaw\skills\` present |
| Network destinations | `api.telegram.org`, `chatgpt.com`, `auth.openai.com` | `clawhub.com`, `moltbook.com` |
| Persistence | Scheduled Task + Startup folder (user-configured) | May add additional persistence |
| Process integrity | `node.exe` with signed Node.js binary | May use renamed/unsigned binaries |

---

## Related

- **`queries/endpoint/local_ai_agent_discovery.md`** — fleet-wide local AI agent inventory and posture via `AgentsInfo` (`Platform == "LocalAgents"`) and the exposure graph. Start there to see whether OpenClaw (or another self-hosted runtime) is present, then use this file's process/network/file/CDC queries for the deep dive. Query 6 (Recently Removed / Uninstalled Local Agents) pairs directly with this hunt.
- **`.github/skills/ai-agent-posture/SKILL.md`** — posture assessment for *cloud* agents (Copilot Studio, Agent Builder, Foundry) via the same `AgentsInfo` table.
