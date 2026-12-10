# Internet Exposure Analysis

**Created:** 2026-03-31  
**Platform:** Both  
**Tables:** ExposureGraphNodes, ExposureGraphEdges, DeviceInfo, DeviceNetworkEvents, DeviceNetworkInfo  
**Keywords:** internet exposure, public IP, customer-facing, inbound connections, RDP, SSH, firewall rules, NSG, attack surface, listening ports, exposure score, network scanning  
**MITRE:** T1190, T1133, T1021.001, T1021.004, TA0001, TA0043  
**Domains:** exposure  
**Timeframe:** Last 7-30 days (configurable)  

---

## Overview

Combines three tiers of internet exposure intelligence to identify, validate, and prioritize internet-facing assets:

| Tier | Source | Signal | Reliability |
|------|--------|--------|-------------|
| **1. Authoritative** | `DeviceInfo.IsInternetFacing` | MDE-confirmed via external scan or observed inbound connection. Auto-expires after 48h of no activity ([MS Docs](https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices#use-advanced-hunting)) | Highest — ground truth from Microsoft's external scanning infrastructure |
| **2. Theoretical** | ExposureGraph (`isCustomerFacing`, firewall rules) | What topology/config ALLOWS — `isCustomerFacing` is a business-function flag, NOT a confirmed internet exposure indicator | Medium — may overcount (public IP + open rules ≠ reachable) |
| **3. Observed** | `DeviceNetworkEvents` inbound connections | What traffic is ACTUALLY arriving from public IPs | High for confirmation, but requires active attackers/scanners to generate signal |

**Start with Tier 1 (DeviceInfo)** for the authoritative list, then enrich with Tier 2 (ExposureGraph) for topology context and Tier 3 (DeviceNetworkEvents) for traffic validation.

### Data Source Summary

| Table | Source | What It Tells You |
|-------|--------|-------------------|
| `ExposureGraphNodes` | Exposure Management | Which devices/IPs are flagged as customer-facing, exposure scores, public IPs |
| `ExposureGraphEdges` | Exposure Management | Firewall/NSG rules: what ports are allowed from what CIDRs |
| `DeviceInfo` | MDE | **`IsInternetFacing`** (bool) — authoritative internet-facing classification via external scans + observed inbound connections. `AdditionalFields` provides reason, port, public IP, protocol, last-seen. Auto-expires after 48h. [MS Docs](https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices) |
| `DeviceNetworkEvents` | MDE | Actual inbound connections accepted, connection failures (probes), listening ports |
| `DeviceNetworkInfo` | MDE | Network adapter config: public IPs, `IsConnectedToInternet` flag, network categories |

### ⚠️ RemoteIPType FourToSixMapping Pitfall

**CRITICAL:** Filtering `RemoteIPType == "Public"` misses connections to services using IPv4-mapped IPv6 sockets (e.g., IIS dual-stack listeners). When IIS accepts an IPv4 connection through its `::ffff:` binding, MDE classifies `RemoteIPType` as `FourToSixMapping` — even though the source IP is a public internet address. This means **queries filtering only on `"Public"` will report 0 inbound web connections** while `W3CIISLog` shows hundreds of requests from the same IPs on the same port.

**Fix:** All queries in this file use the inclusive filter `RemoteIPType in ("Public", "FourToSixMapping")` by default to avoid silently missing dual-stack web traffic. Alternatively, use RFC1918 exclusion filters (as in `queries/endpoint/endpoint_failed_connections.md` Query 2) which catch all non-private IPs regardless of MDE's type classification.

### Key ActionTypes in DeviceNetworkEvents

| ActionType | Meaning | Use For |
|------------|---------|---------|
| `InboundConnectionAccepted` | Remote IP successfully connected inbound | Confirming exposure — something is listening AND reachable |
| `ConnectionFailed` | Connection attempt failed (RST/timeout) | Detecting scanning/probing against closed ports |
| `ConnectionAttempt` | Outbound or inbound TCP attempt | Port probing (when LocalPort is populated with RemoteIPType=Public) |
| `ListeningConnectionCreated` | Process opened a listening socket | Service discovery — what ports are open on each device |

---

## Quick Reference — Query Index

**Investigation shortcuts:**
- **Internet-facing device with RDP exposed** (TP Q11, Q4): **Q1** (which devices — authoritative) → **Q7** (RDP cadence + top attackers) → **Q6** (source IP enrichment)
- **Critical asset exposure posture** (TP Q11): **Q1** (authoritative internet exposure list) + **Q4** (all inbound traffic — includes Azure infra, not just internet) + **Q5** (port breakdown — same caveat)
- **Scanning/probing against exposed device** (TP Q11, Q4): **Q8** (failed connections) → **Q6** (top attackers) → **Q12** (specific port hunt)
- **Full exposure validation for incident device** (TP Q1): **Q1** (MDE confirmed) + **Q2** (ExposureGraph topology) + **Q11** (cross-reference rules vs traffic)
> **⚠️ Inbound traffic ≠ Internet exposure.** Q4–Q8 show connections from non-private IPs, which includes Azure management plane, VPN/hybrid-join clients, and backbone traffic — not just public internet. **Always start with Q1 (`DeviceInfo.IsInternetFacing`)** for the authoritative list of truly internet-exposed devices. Use Q4–Q8 for visibility into all allowed inbound traffic patterns, then cross-reference with Q1 to distinguish internet attacks from expected Azure infrastructure traffic.

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [MDE Internet-Facing Devices (DeviceInfo)](#query-1-mde-internet-facing-devices-deviceinfo) | Investigation | `DeviceInfo` |
| 2 | [Customer-Facing Devices (Exposure Graph)](#query-2-customer-facing-devices-exposure-graph) | Investigation | `ExposureGraphNodes` |
| 3 | [Internet-Exposed Firewall Rules (Exposure Graph)](#query-3-internet-exposed-firewall-rules-exposure-graph) | Detection | `ExposureGraphEdges` |
| 4 | [Inbound Connections Accepted — Device Ranking](#query-4-inbound-connections-accepted--device-ranking) | Investigation | `DeviceNetworkEvents` |
| 5 | [Inbound Connections by Port](#query-5-inbound-connections-by-port) | Investigation | `DeviceNetworkEvents` |
| 6 | [Top Inbound Attackers by Source IP](#query-6-top-inbound-attackers-by-source-ip) | Triage | `DeviceNetworkEvents` |
| 7 | [RDP Brute-Force Analysis](#query-7-rdp-brute-force-analysis) | Detection | `DeviceNetworkEvents` |
| 8 | [Connection Failures — Scanning/Probing Detection](#query-8-connection-failures--scanningprobing-detection) | Detection | `DeviceNetworkEvents` |
| 9 | [Listening Ports — Service Discovery](#query-9-listening-ports--service-discovery) | Investigation | `DeviceNetworkEvents` |
| 10 | [DeviceNetworkInfo — Devices on Public Networks](#query-10-devicenetworkinfo--devices-on-public-networks) | Investigation | `DeviceNetworkInfo` |
| 11 | [Exposure Validation — Cross-Reference Graph Rules with Observed Tra...](#query-11-exposure-validation--cross-reference-graph-rules-with-observed-traffic) | Detection | `DeviceNetworkEvents` + `ExposureGraphNodes` |
| 12 | [Specific Port Exposure Hunt](#query-12-specific-port-exposure-hunt) | Investigation | `DeviceNetworkEvents` |
| 13 | [ExposureGraph Node Type Inventory](#query-13-exposuregraph-node-type-inventory) | Posture | `ExposureGraphNodes` |
| 14 | [IP Address Nodes — Public IP Inventory](#query-14-ip-address-nodes--public-ip-inventory) | Posture | `ExposureGraphNodes` |


## Query 1: MDE Internet-Facing Devices (DeviceInfo)

Authoritative internet-facing classification from Microsoft Defender for Endpoint. MDE flags devices as internet-facing based on **external scans** (Microsoft probes detecting reachable ports) and **observed inbound connections** (actual incoming traffic from public IPs). The tag auto-expires after 48 hours of no activity — stale data is automatically cleaned. This is the ground-truth source for internet exposure and should be checked **before** ExposureGraph topology queries.

**Reference:** [Internet-facing devices — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/internet-facing-devices#use-advanced-hunting)

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "InitialAccess"
title: "Internet-facing device {{DeviceName}} detected via {{InternetFacingReason}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Verify device should be internet-facing. Review exposed port and protocol. Check NSG/firewall rules. Investigate the InternetFacingReason — PublicScan (externally detected) vs InboundConnection (observed traffic)."
adaptation_notes: "Remove summarize — convert to per-DeviceId rows. Add DeviceId column. Consider filtering to critical assets only by joining with ExposureGraphNodes criticality"
-->

```kql
// MDE-confirmed internet-facing devices (authoritative source)
DeviceInfo
| where Timestamp > ago(7d)
| where IsInternetFacing == true
| summarize arg_max(Timestamp, *) by DeviceId
| extend InternetFacingReason = extractjson("$.InternetFacingReason", AdditionalFields, typeof(string)),
    InternetFacingLocalPort = extractjson("$.InternetFacingLocalPort", AdditionalFields, typeof(int)),
    InternetFacingScannedPublicPort = extractjson("$.InternetFacingPublicScannedPort", AdditionalFields, typeof(int)),
    InternetFacingScannedPublicIp = extractjson("$.InternetFacingPublicScannedIp", AdditionalFields, typeof(string)),
    InternetFacingLocalIp = extractjson("$.InternetFacingLocalIp", AdditionalFields, typeof(string)),
    InternetFacingTransportProtocol = extractjson("$.InternetFacingTransportProtocol", AdditionalFields, typeof(string)),
    InternetFacingLastSeen = extractjson("$.InternetFacingLastSeen", AdditionalFields, typeof(datetime))
| project DeviceName, InternetFacingReason, InternetFacingLocalIp, InternetFacingLocalPort,
    InternetFacingScannedPublicIp, InternetFacingScannedPublicPort,
    InternetFacingTransportProtocol, InternetFacingLastSeen, Timestamp, ReportId, DeviceId
| order by InternetFacingLastSeen desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W0W7bNhT9lQthD9agOGngh8FABhhJ2glYiqAx9lIXBU1dyewkUiMpJZrnf9-hLNtL6zTZurfN8INs3Xsu77mHh1xHWlQcTaObq2tKtWer2Z-8FlLpgq64VZIdjbYPqc5NHCXRbw3bbs4PHmmnp4TME2l0rmzFGakdRr7FyHYYovErY5UXXrVMzjRWcrzQB-iF_oPuV2wZGAU7r4z-6FXFo5h-JFGY0flkFR-CUrdb7rDaiwvytuEQ4ZqqElb9ziRs8bESD6M5gJwXVZ3Q9zEtu6G3NAvhaIV1Ro_x3rFwRtNFeGuF9J_wa7SIvhsfC1tECc2yTIVFi_K14jJzCfmuZpOPnLcIjONkoQmfx_k_GynKW2P9s5X2kV8tBv6fqHQnhdac3TbLUskXVdyG7vL-pcpp_ffqpvU3kvuCgkPcPy80t0K7GgzdWuONNOWzJb_I-IYuhfN3zM9rdRf41VKZ8By2XdzvtdqaTyz9sF3ewiuSo_skOc588pTaX6KT5DkBv2wUyRN0JfQXU3jHISXNkr0xwOhsU_IVO2lVHaiC3c0emdjnXidL4ZzKlRQhnHJrKrpR0hpn8kBhDpdhS7mxdK2z2iB_HOyT8lIUbm-Vwn2BvBQO3grMYFUWQyMHMuCqB3hMaskBxGNeIceykCuxLJlCay4mAY8zS8e27X16aRr8AefWIcEENEinAbbS0lQBAmLK0c62k7rnndJbF49pvmLyoiC4ujnhh1rZsPAci6PJD7SCuzsyOWlDwFSt8h0tmvOzVxMC4VgSVCZIuT6_Al2QRdmBQBaYcIDHO3w9yhQ2LPQE3u5Xw7nRU7jjCJzUxjU4EkKDDrXLjJZMcsXyVw6PiGa6HqLeWFGvyJvalKboKBxmit0Y48a6rJ8rX4bzMD16jtF6fdgJm83ANoq0SuDdsZ2x2eyg_5fSf0ZKuWX80rJL9Y3SjWcXTV9NJmdJ1JdqRflT6Cuank_GZ4M87rhFvu-gDVykVFPtdHMJRy6M7XpVwrRFOZMYrsP7SnnLc5YrrVAPeO8_wLYYnFdBINlsOw5k_gLsvNvJ-NDaZ_IYwwlbxfdbJtByGHjPRj3Y6ZguAxv09u7NKe58fA-6KTilG8No23BxK7Dgnu-jN6pheIdDnkY7KZbdfkfF1Drk98q63AuLRnvVDYKKA92sPYjDrlBaDQ2_Xw__znGshfstFKw074PTbHvuRdN1tLf86eFxg1G5mXOMW264Vm4-bP4EP_R1jSwLAAA) — prefilled every 24 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Key fields:**
- `IsInternetFacing`: Boolean on DeviceInfo — set by MDE when device is confirmed reachable from the internet
- `InternetFacingReason`: `PublicScan` (Microsoft's external scanner detected the device) or `InboundConnection` (device received external incoming communication)
- `InternetFacingLocalPort` / `InternetFacingScannedPublicPort`: The port confirmed open
- `InternetFacingScannedPublicIp`: The public IP that was scanned/connected to
- `InternetFacingLastSeen`: Last time the device was confirmed internet-facing (tag removed after 48h of no events)

**Comparison with ExposureGraph flags:**

| Property | Source | Meaning | Reliability |
|----------|--------|---------|-------------|
| `DeviceInfo.IsInternetFacing` | MDE | Confirmed via external scan or inbound connection | **Authoritative** — auto-expires after 48h |
| `ExposureGraphNodes.rawData.isCustomerFacing` | Exposure Management | Device serves a business function | **Not internet exposure** — business flag only |
| `ExposureGraphNodes.rawData.publicIP` | Exposure Management | Device has a public IP assigned | **Inconclusive** — NSG may block all inbound |
| `ExposureGraphNodes.rawData.IsInternetFacing` | Exposure Management | Legacy internet-facing flag | **Unreliable** — not populated in many environments |
| `ExposureGraphNodes.rawData.exposedToInternet` | Exposure Management | Current internet-facing flag | **Unreliable** — not populated in many environments |

---

## Query 2: Customer-Facing Devices (Exposure Graph)

Devices flagged as customer-facing by Exposure Management, with exposure scores and public IPs. Note: `isCustomerFacing` is a **business-function flag** indicating the device serves a customer/business role — it does NOT confirm actual internet reachability. Use Query 1 (`DeviceInfo.IsInternetFacing`) for authoritative internet-facing classification.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Posture inventory query — ExposureGraphNodes summarize/project, not suitable for row-level alerting"
-->

```kql
// Customer-facing devices with exposure scores
ExposureGraphNodes
| where NodeLabel == "device"
| extend Props = parse_json(tostring(NodeProperties.rawData))
| extend isCustomerFacing = tobool(Props.isCustomerFacing)
| extend publicIP = tostring(Props.publicIP)
| extend deviceName = tostring(Props.deviceName)
| extend osPlatform = tostring(Props.osPlatformFriendlyName)
| extend exposureScore = tostring(Props.exposureScore)
| extend deviceType = tostring(Props.deviceType)
| extend onboardingStatus = tostring(Props.onboardingStatus)
| extend riskScore = tostring(Props.riskScore)
| where isCustomerFacing == true
| project deviceName, publicIP, osPlatform, deviceType, exposureScore, riskScore, onboardingStatus
| order by exposureScore desc
```

**Key fields:**
- `isCustomerFacing`: Boolean — business-function flag, NOT internet exposure. Devices serving authentication, file sharing, or customer-facing apps get flagged regardless of actual internet reachability
- `exposureScore`: None / Low / Medium / High — composite vulnerability + configuration score
- `publicIP`: The public IP assigned to the device — does NOT confirm reachability (NSG/firewall may block all inbound)

---

## Query 3: Internet-Exposed Firewall Rules (Exposure Graph)

Extracts all firewall/NSG rules that allow traffic from `0.0.0.0/0` (the entire internet) to specific resources, with port and protocol details.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Posture inventory query — ExposureGraphEdges topology, not event-driven. Use for scheduled posture snapshots, not CD alerts"
-->

```kql
// Firewall rules allowing traffic from the internet
ExposureGraphEdges
| where EdgeLabel == "routes traffic to"
| extend edgeProps = parse_json(tostring(EdgeProperties.rawData))
| extend trafficRaw = tostring(edgeProps.allowedAffectiveTraffic)
| where isnotempty(trafficRaw) and trafficRaw has "0.0.0.0/0"
| extend srcIP = tostring(SourceNodeName)
| extend tgtResource = tostring(TargetNodeName)
| extend tgtType = TargetNodeLabel
| project srcIP, tgtResource, tgtType, trafficRaw
```

**To parse individual port rules from the nested JSON:**

```kql
// Parsed firewall rules — one row per allowed port range
ExposureGraphEdges
| where EdgeLabel == "routes traffic to"
| extend edgeProps = parse_json(tostring(EdgeProperties.rawData))
| extend trafficStr = tostring(edgeProps.allowedAffectiveTraffic)
| where isnotempty(trafficStr) and trafficStr has "0.0.0.0/0"
| extend srcIP = tostring(SourceNodeName)
| extend tgtResource = tostring(TargetNodeName)
| extend tgtType = TargetNodeLabel
| project srcIP, tgtResource, tgtType, trafficStr
| extend trafficJson = parse_json(trafficStr)
| mv-expand rule = trafficJson
| extend destPorts = tostring(rule.destinationPortRanges)
| extend srcCIDR = tostring(rule.sourceCidr)
| extend protocol = case(
    tostring(rule.protocolRanges) == '["6"]', "TCP",
    tostring(rule.protocolRanges) == '["17"]', "UDP",
    tostring(rule.protocolRanges) == '["1"]', "ICMP",
    tostring(rule.protocolRanges))
| where srcCIDR has "0.0.0.0/0"
| project srcIP, tgtResource, tgtType, destPorts, protocol, srcCIDR
| order by tgtResource asc
```

**Risky port filter — find resources with RDP/SSH/SMB open from internet:**

```kql
// High-risk ports exposed to the internet
ExposureGraphEdges
| where EdgeLabel == "routes traffic to"
| extend edgeProps = parse_json(tostring(EdgeProperties.rawData))
| extend trafficStr = tostring(edgeProps.allowedAffectiveTraffic)
| where isnotempty(trafficStr) and trafficStr has "0.0.0.0/0"
| where trafficStr has_any ("3389", "22", "445", "1433", "3306", "5432", "27017", "6379")
| extend srcIP = tostring(SourceNodeName)
| extend tgtResource = tostring(TargetNodeName)
| extend tgtType = TargetNodeLabel
| project srcIP, tgtResource, tgtType, trafficStr
```

---

## Query 4: Inbound Connections Accepted — Device Ranking

Shows which devices are receiving inbound connections from non-private IPs, ranked by volume and source IP diversity. **This is Tier 3 (Observed) data — it does NOT confirm internet exposure.** Inbound traffic from non-RFC1918 IPs includes Azure management plane, VPN/hybrid-join traffic, and other legitimate Azure backbone sources. Cross-reference with **Query 1 (DeviceInfo.IsInternetFacing)** to distinguish genuine internet exposure from expected Azure infrastructure traffic. High unique-IP counts with low-IP-count ports (e.g., SMB/Kerberos on DCs from 5–7 IPs) typically indicate Azure AD hybrid-join or management traffic, not internet exposure.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "InitialAccess"
title: "Internet-exposed device {{DeviceName}} accepted {{InboundConnections}} inbound connections"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Review NSG/firewall rules for this device. Verify that inbound services are intentionally exposed. Check if the device should be customer-facing."
adaptation_notes: "Remove summarize — convert to row-level with per-connection rows. Add DeviceId, RemoteIP, LocalPort columns. Consider threshold filter (e.g., > 50 connections/day) to avoid noise"
-->

```kql
// Devices receiving inbound connections from the internet
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| summarize 
    InboundConnections = count(),
    UniqueSourceIPs = dcount(RemoteIP),
    TargetPorts = make_set(LocalPort, 20),
    DistinctPorts = dcount(LocalPort),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    arg_max(Timestamp, ReportId)
    by DeviceName, DeviceId
| order by InboundConnections desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2VX4_iNhTFv8pVnkACZpjy0CJNJTRTWqQddnZI92VZjYxzQ1wSm9oOTJby3XucP9Bq-tD3FvGQxNfH9577s32KtCg4mkYLvTGlTujBaM3SK6MdzaTkveeE1uXd7XhCj3xQkulF6J3S22gQ_V6yrWJ-8xC4uWnHHVmWrA4IIdWqyr-optYU5DPGoGer2a91M3HJ_mjs7qcDa-_W-g86ZmxD2JZdmPrqVcG9Pv1IYmt6d5Osfw2a1eJxtWe6v6d1V861mq6WdXSd9MKF8bx4rqcpTb119FxuciXX0QAac1Pa2KzU25PY75HFOqoXdGVRCKu-Ma014fduKUf3KLjUvtcfNCG_agWrVtCTWC6MJ01Al0EXGAu7Zf9srA9Bhdjxq2Pf-2CkyMPXAd3ddrGPCq5oeYluJS-xXdxcWedXzDooKt2L4aLzoth3AR_EdVy8vR9HTq9_GxjAuT1WWCT9JmJTtb1fAqZB-7xIQIgtc35kJ63aB2vAySozR4cGKJlR0gIj0Ix_AY02eri36iA8E2wckAWJwBPLH0xeFkwC01xtMwIoUQe2TvlqRHGmHOEfK7b0HfU-bhzbAyd9SoQXHeDKU2KQz_JjHFZPlS0ulBK_7Y0rLY-6jpO3Ik2VvCb3Mn8Y_zD-PiSHeTIvE4jNvmESnNViywXQpn0uNFz6_Ly8yaqNVcnwNwP6WrVBXYTBBrGU81YB-lBvo7IRcrcxmtsi3YgerHFuaDkF0BplH5XP6FPYlzSmXtsJnZrRwi3aSuZCwuY-eQOHAkPbUrmMtqxLpfl9wU19eEMz4HaTidKpBTe2lD68tsmP0HKRs_Wx8nlzrDRiw1oMs5uW0-l0BeZ8JtGdNKfT--2E8X9Aolvpf7r-U3SllnGUalkt9JPSpWcXTceTye0gqpUPIv8FyePj3WR02yKyYnQKjQIfBSeqLDp2HlD71tiqBhVeiDxcEy6wVShvOWaZ1Uc39L58xWnG0hRwOeFk1lI4jV7gAh9pufr5Bi3lo8hzCscesDIWFx24aEgc0WekkVb4JvyFw0DKBdNQgw7CEKmo3TNoQ8ZyRyqtr812B7nMlDnoZJKl86ZgO0xr64NLQcRXj5yqUFad55dT-zXcdkj7ScgMDbkEL5K54jxB5Cm6HODT6-MZDruZw3UUTdEYPn89_wkRMjYPPQgAAA) — prefilled every 24 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 5: Inbound Connections by Port

Shows which ports are receiving the most inbound traffic from non-private IPs — useful for identifying both exposed services AND expected Azure infrastructure ports. **Not all ports receiving traffic are internet-exposed.** Ports like 445 (SMB), 88 (Kerberos), and 443 (HTTPS) on domain controllers often receive traffic from Azure management IPs, VPN concentrators, or hybrid-join clients — not from the public internet. Use Query 1 (`DeviceInfo.IsInternetFacing`) as the authoritative internet exposure source; use this query for visibility into all allowed inbound traffic patterns.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Statistical summary grouped by port — useful for posture reporting but not row-level alerting. Use Query 4 or 12 for CD-ready variants"
-->

```kql
// Inbound accepted connections by destination port
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| summarize 
    Connections = count(),
    UniqueSourceIPs = dcount(RemoteIP),
    Devices = make_set(DeviceName, 10),
    DeviceCount = dcount(DeviceName)
    by LocalPort
| extend Service = case(
    LocalPort == 22, "SSH",
    LocalPort == 80, "HTTP",
    LocalPort == 443, "HTTPS",
    LocalPort == 445, "SMB",
    LocalPort == 1433, "MSSQL",
    LocalPort == 3306, "MySQL",
    LocalPort == 3389, "RDP",
    LocalPort == 5432, "PostgreSQL",
    LocalPort == 5985, "WinRM-HTTP",
    LocalPort == 5986, "WinRM-HTTPS",
    LocalPort == 8080, "HTTP-Alt",
    LocalPort == 8443, "HTTPS-Alt",
    LocalPort == 18789, "OpenClaw-GW",
    strcat("Port-", tostring(LocalPort)))
| order by Connections desc
```

---

## Query 6: Top Inbound Attackers by Source IP

Identifies the most active source IPs sending inbound connections — useful for enrichment and threat intel correlation.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "High-volume inbound attacker {{RemoteIP}} targeting {{DeviceCount}} devices"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Enrich the source IP via enrich_ips.py or TI lookup. If abuse score is high, consider blocking at NSG/firewall level. Check if connections were to risky ports (RDP, SSH, SMB)."
adaptation_notes: "Restructure to row-level: remove summarize, project per-connection rows with RemoteIP, DeviceName, LocalPort. Add threshold (e.g., dcount(DeviceName) > 3) to detect multi-device scanners"
-->

```kql
// Top source IPs making inbound connections
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| summarize 
    Connections = count(),
    TargetDevices = make_set(DeviceName, 10),
    DeviceCount = dcount(DeviceName),
    TargetPorts = make_set(LocalPort, 10),
    PortCount = dcount(LocalPort),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    arg_max(Timestamp, ReportId, DeviceId, DeviceName)
    by RemoteIP
| order by Connections desc
| take 25
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UwW7aQBD9lZFPILkEqqqHSKlEIWkshQgV30KElvWAR6x33d01hFL-vbPGhtCq93JA9s6bt_PezPgQaVFgdBulpoREL02lMxh6L-QGrYPlHmamshIhmUZx9KNCu0_xzXPCzQ2EHNeGHRRiQ3oN1LBIozVKT0a7uR7jliQ-o98Zu7nfovZ8-At2OVrkjDW6AFx4KrDThS8g1qYzyLsXzLBmSvclwt0dzKOm1tH5kqGUWHrM5tEl6TsWxmMyrdNIQ2ceTaulIjmPYuZ44NpTM6O3iShLLmIe1Re6qiiEpZ8Icw38u9zh4I5lVdp3uvEplgq7Rn9SF6LsAS4c-k4jmM2NYdBv4afTUaBgcHbiukCvWafG-ivOJyOFCqfvKcP7H4RnXIt5IOv8DFEHNtKdlG12XhRlC3gSl7h4-zvO9SyuAjF7W_INSRY3oi5PtZJTHs9P2wMeH1spHKOTlsrgJg9RkvEk0IrYO58jFMZ5EGz1Ft8PlkOd_WOyYF597A8-QeVwVSlYGQuoLcm8YGIQDPa5ReE516PiTGtRiZDa44KEQutT8ipswCOt8w9bo6oCzzeJZhPgcGh1HI_g6_aEig6Hdx3lSHYahJb6vxK7ssj7q-U-0RPSlecybz_34yiA7VaoR66Bjwa9flP9DLdoye-59AIzqopW1kh4XBsbAokmT0KF5XNBdkHeYooy18SXMd3LK_cdpSm4xgyz0xrzeXRfV147cVYPWxKNpAWVrlfugTWmCShjNlXZg2QFYsnywbE4bpODnLsWB5McZdynpTKy_gqxC8-zbzcrsrgTSoFiMaoHoxzlBmh1ZesufCu8AUtus4eyXrvO9_E0htnskf8mX7vBwNA9vx_jioLoWsXLoTkNXxgWNREyJ41ncJI9EKqMkYeoXROGnR-PbL8bOl7u6NbbCo-vx98ACL7TkgUAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 7: RDP Brute-Force Analysis

Deep-dive into RDP (3389) exposure — hourly attack cadence, top attackers, and target device distribution.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "RDP brute-force activity on {{DeviceName}} from {{RemoteIP}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Verify RDP should be internet-exposed. Consider restricting to JIT access or VPN-only. Enrich attacker IP. Check for successful RDP logons following brute-force attempts."
adaptation_notes: "First KQL block (hourly cadence) is statistical — not CD-ready. Second block (top attackers) needs row-level conversion: remove summarize, project per-connection rows. Add DeviceId, ReportId"
-->

```kql
// RDP inbound — hourly attack cadence
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| where LocalPort == 3389
| summarize Connections = count(),
    ReportId = take_any(ReportId)
    by bin(Timestamp, 1h), DeviceName, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVUwW7bMAz9FUKnBHDSdh2GrUAHZE2LeViLIDV6qYtCkZhEqCx5Ep3Wy_zvo9yk2S67zieBIvn4Hp-8FU5WKM7EfDqDL6EhHF35oBAmTto2migy8aPB0Bb4Qpx2dAQp07iFb5yGsnl3fPIe1r4JtgVJJNUTKKnRKSzdFDdG4Q3Ssw9Plxt0FEv3C57XGJBbrDCS8e6RTIWDIXwGufKDk_XwkDNRKaFoa4TzcyhF_gp74Z3D_mqiFNaEuhSHojlWnjCf9WXGwaAUs2ZhjSpFxj2ueNbC35qXa1nXPEQp_gD87pW0Mx8o4Z2efvyUrmJTVTKYnwgH4AjnoHgWGgyz0gF_c6y5Ltd8QfIJH6VrB_vY8DVl0cLCuEHBfCPJqs6A2Wawk4n3sD_nmmUPjcUpRhVMnRBZ_CliPdJmk2iR7xcxSEMOAV9qHxsm8K-FZEC-3sUwxAwkb5BkWCGB7nFBm0jBLJoEOOYZpMVAhSG7t8iit8iyt4hkJTaGWvAOttsDi66DZfAVx_ar6Lp9r_9NaBmQ7exUm7tr45hLFGcfjjPB-Bg20n5lHA6djI93A9_iBgOT5Gkr1Kap9kwuJOHKh3SRO0NG2mTGmB5MZShggWrtDINxu_sHXicqX1XoNOpXW3Nc3HHvZdsTj0zRalj0WmBwSKNeBNTj5LtoNAYImOhwuVsxd_iWF7yFhAo-wN3sZuSdbcdw6Thp_aYM5DPusUZWjjfHfu5Llo3tga1fJT8vvbX-OTX-a8dEWNUUk3b8flmIKS5N4tsTuN_uoumxMZ9rqdbG4Vtyrq8MWs2ZW_Fm7bPDsWPl4yRG5H8LhQa7h-43dUZdgpIEAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

```kql
// RDP inbound — top attackers (for enrichment)
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| where LocalPort == 3389
| summarize 
    Hits = count(),
    Devices = make_set(DeviceName, 10),
    DeviceCount = dcount(DeviceName)
    by RemoteIP
| order by Hits desc
| take 20
```

---

## Query 8: Connection Failures — Scanning/Probing Detection

Detects failed inbound connections — indicates port scanning or probing against closed/filtered ports.

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "Discovery"
title: "Port scanning detected — {{Failures}} failed connections on port {{LocalPort}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Review which ports are being probed. If high-value ports (RDP, SSH, SMB), verify firewall rules are blocking. Enrich top source IPs for threat intel."
adaptation_notes: "Summarize by LocalPort — needs restructure to row-level per-device. Add DeviceName to group-by or convert to per-connection rows. Add threshold filter to avoid ephemeral port noise"
-->

```kql
// Failed inbound connections — scanning detection
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "ConnectionFailed"
| where RemoteIPType in ("Public", "FourToSixMapping")
| summarize 
    Failures = count(),
    UniqueSourceIPs = dcount(RemoteIP),
    Devices = make_set(DeviceName, 10),
    DeviceCount = dcount(DeviceName),
    arg_max(Timestamp, ReportId, DeviceId, DeviceName)
    by LocalPort
| where Failures > 5
| extend Service = case(
    LocalPort == 0, "SYN-Scan (port 0)",
    LocalPort == 22, "SSH",
    LocalPort == 445, "SMB",
    LocalPort == 3389, "RDP",
    LocalPort == 18789, "OpenClaw-GW",
    LocalPort < 1024, strcat("Well-Known-", tostring(LocalPort)),
    strcat("Ephemeral-", tostring(LocalPort)))
| order by Failures desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVU204bMRD9ldE-baQNhJtKUUECAiVqQyOSClUsQo53krXw2lvbS0jT_HvHewtIqfrYPCSR58yZmWOfWQWKZRicBJdaKeROaAXXTMjCoIW42O_tHcKYM6WEmu-OjJ7SL_TRVdAgCn4WaJYTfHXEsbtb5mICQk11oRLgLWvLZms2SBqWWPXxRXC8RbfQ5vnqBZWzsfoNixQNEtccrcc9OZFh2IEzYHMdHqSdDea8JJosc4TTU4jfTFM1FAcb7B1m2uFgVKKFgjAORsVUCh4HEaVe68JM9Fi8DlmeU-04KOvYIsuYEb8QYgX0aUU6pSEL5cJOVAW-K0GajImFUxEfTypAU7cBVkN7QMae8cmiC2sd6EYi2Ou9B156kg3bBtrAmJk_Zew1nJBK1rEsj2jUXBs3SKKaY_OvTKzypkv4qjmTI4JuVGrnO4Mjf0o3jHShYzQ-3U_NLIYVQ5vuxe95Ecc_brv-2UDoG4Beh7Tdgt3fL8Hjm-3hw8OjMj682B4_ODj-6AF3_dF2wN7xhwrxLUd1Kdmi-_l-C_ITib1_GIF1hjNH7-Eepex-UXqhuv5ROE0Regphm9JpRG9TrvIUMzRM_jWjQ24xhcQ-Wm5EXvrnJKi8ZGH2T-MIlQiqRVdSatr6SBvIa2OyORPKOuBSW0x2Z0I6usukTLA7VJ9JNG4inPSWH72jqexI4LrcatU8gfW66e5tV7Qoyj5Wq3bG9bop8T9nnBkkAyq-HKihUAWRBSd7x70oEIqQL0zekDfp7GCnV3c7xhc0wi2p1QwTUWTNGJfUylwbH-gLyzXBlhTLhDM4QZ6WVieqh0e6WuQ6y8gjmFTbiM6DOzIbLshSgqdVh2RThCn6SfxEmOzAYAapmKddaq3AGhXSm46AnEFfw4tOBL7D2RJmwuCCSQn-JdVkUvNn4tuBK2V8HadzsOX-Ab-AZiSeSw0yB14B6TWiDUvz9nEmlKh7fVjVp34vUutDxlOhsAUPkmuBMiHkKmi2SXm39d81CWzPLa2x4MSZAteP6z9S2M9iXQYAAA) — prefilled every 3 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 9: Listening Ports — Service Discovery

Shows what ports each device has opened for listening in the last 7 days. Focus on well-known ports (< 10000) to identify actual services vs ephemeral.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Discovery"
title: "New listening port {{LocalPort}} opened on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Verify the listening process is authorized. Check if the port is exposed to the internet via NSG/firewall. Investigate the InitiatingProcess for unexpected services."
adaptation_notes: "Remove summarize — convert to per-event rows with DeviceName, LocalPort, InitiatingProcessFileName, InitiatingProcessCommandLine. Add DeviceId, ReportId. Filter to risky ports only for CD (22, 80, 443, 445, 3389, 8080, 18789)"
-->

```kql
// Well-known listening ports per device
let lookback = 7d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType == "ListeningConnectionCreated"
| where LocalPort > 0 and LocalPort < 10000
| summarize 
    Devices = make_set(DeviceName, 15),
    DeviceCount = dcount(DeviceName),
    Occurrences = count(),
    arg_max(Timestamp, ReportId, DeviceId, DeviceName)
    by LocalPort
| extend Service = case(
    LocalPort == 22, "SSH",
    LocalPort == 80, "HTTP",
    LocalPort == 139, "NetBIOS",
    LocalPort == 443, "HTTPS",
    LocalPort == 445, "SMB",
    LocalPort == 2869, "SSDP/UPnP",
    LocalPort == 3389, "RDP",
    LocalPort == 4317, "OpenTelemetry",
    LocalPort == 5040, "CDPUserSvc",
    LocalPort == 5985, "WinRM-HTTP",
    LocalPort == 6516, "Azure-MMA-6516",
    LocalPort == 6601, "Azure-MMA-6601",
    LocalPort == 6602, "Azure-MMA-6602",
    LocalPort == 7680, "WUDO (Delivery Opt)",
    LocalPort == 7768, "BeyondTrust/Other",
    LocalPort == 8080, "HTTP-Alt",
    LocalPort == 18789, "OpenClaw-GW",
    strcat("Port-", tostring(LocalPort)))
| order by DeviceCount desc, LocalPort asc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVbW_iOBD-K6N8Aol3KKXV9SQKt1ukpaCSXj8sq8qXDMRqYudsB5rl-O83TghBe-QHHF-Ixs88nmfGM3NwBIvQuXe-cW1QcLGFpVRGwzrpdboDWKHacQ9hyrUnd6hSp-H8ndC_i5-G3NpteMMwbH4IuRcQnknijCRGBT5agrWYZv_PaPZSffyxQ2H0WvwD-wAVArmgNlyKd8MjrNXhd2BbWesNgnoJGnsW4aYxwsMDrMuQJ1IIzA4nCplBf-2UXt-kx0KriTg7wIR_YfkNuh36WbBOoogp_hNhLYB-ebgaHiBiH_iu0dROCihfDeje1BuXwIlMhCGw79mPC2gBW3heohSKnDNHFWdMbd8j9llzSbs2LIob8II2gzO_ceIvvzLS3O-vtNRiNVBJkPQVNaNrmMZaji1FU-56vQblb7V6WjuNK8ejjj1-ct3l9fNu_84CqJaPs8XqOmYw6BcklYibLIr54_Xz3mh4l4c5XbZfl6IimH5_lMFephWAQb97awGLGIWLIUZoVHodetMZZNIn0-WrRrXaeRW4u1EW-xsXL_NmdaKGN92hxY1_Jgqb8_m4aS0V2GGn-wuWLJXY3n-wvevY22FezrfX6QLoYYbctjEsYlOvcCAP6_CIqRS-qxJt2gtDvVT1WMrn0hyHpuLJjG7zMtkqTEK2b359OyO1UR4ztbVj0U0yg5Fko86unUnq9TqNHpWEOEXtKR7bdqcBtArkXlOrM3OaOci84DR0IGAaJF2IPmykuhhPXAApgpBpA7fgs1S34Iv0EoIL2JcDLaesneZEneIC7tPo4psUmGcSFoLOu03Dju6OA3peioUtipWFqIzLTWjH6zPuf5mOcDicxR2PRZh0_eFQNvrxWBD9X1RvFNJ-EF46E3MuEoPaue8OqK0cLgw5sfBJJoqMvUGrc9K2QnqS3KQkLEKfJ1EhekLDfCuVPbhcQBE3Cl30AsHpLuL6_oOeBnoyimj-oZ8vCrI7fxIvBZ2pLrOvJEWugWtgiQmknfp-CyYBeh_ANxk6qxAB8DOWmhJJKbDmTINAAzvO4Hn1tb3hCvcsDFswEzu7wrYUcgadCW44M3Th8nSfLUYiiJF2FVEWKbRZs8k16RQ33HplsX8_nKx24ZGUOVWYCzyDZ_4XjqFPyINT7Aibp-LzSBnXY02Ly7k3KsHjj-O_NGZ3AO0HAAA) — prefilled every 24 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## Query 10: DeviceNetworkInfo — Devices on Public Networks

Lists MDE-enrolled devices that report being connected to the internet, with their public IP assignments and network category.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "DeviceNetworkInfo snapshot query — reports current state, not security events. Not suitable for CD alerting. Use for posture enrichment in other queries"
-->

```kql
// Devices with IsConnectedToInternet = true and public network category
DeviceNetworkInfo
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, *) by DeviceId
| mv-expand Net = parse_json(ConnectedNetworks)
| extend IsInternet = tobool(Net.IsConnectedToInternet)
| extend NetCategory = tostring(Net.Category)
| where IsInternet == true and NetCategory == "Public"
| mv-expand IPset = parse_json(IPAddresses)
| extend IPAddr = tostring(IPset.IPAddress)
| extend IPType = tostring(IPset.AddressType)
| project DeviceName, IPAddr, IPType, NetCategory, Timestamp
| order by DeviceName asc
```

---

## Query 11: Exposure Validation — Cross-Reference Graph Rules with Observed Traffic

Joins ExposureGraph firewall rules (what's allowed) with DeviceNetworkEvents (what's observed) to find gaps — rules that allow traffic but no observed connections (unused exposure), or connections on ports not in the rule set (unexpected exposure).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table join with let statements and leftouter join — multi-table correlation query not suitable for CD. Uses ExposureGraphNodes (static topology) + DeviceNetworkEvents. Use for scheduled posture reporting"
-->

```kql
// Step 1: Get customer-facing devices from ExposureGraph
let ExposedDevices = ExposureGraphNodes
| where NodeLabel == "device"
| extend Props = parse_json(tostring(NodeProperties.rawData))
| where tobool(Props.isCustomerFacing) == true
| extend deviceName = tolower(tostring(Props.deviceName))
| extend publicIP = tostring(Props.publicIP)
| extend exposureScore = tostring(Props.exposureScore)
| project deviceName, publicIP, exposureScore;
// Step 2: Get observed inbound connections
let ObservedInbound = DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType in ("Public", "FourToSixMapping")
| summarize 
    InboundCount = count(),
    UniqueIPs = dcount(RemoteIP),
    Ports = make_set(LocalPort, 20)
    by DeviceName
| extend deviceName = tolower(DeviceName);
// Step 3: Cross-reference — what's exposed vs what's seeing traffic
ExposedDevices
| join kind=leftouter ObservedInbound on deviceName
| extend HasObservedTraffic = isnotnull(InboundCount)
| project deviceName, publicIP, exposureScore, 
    HasObservedTraffic, InboundCount, UniqueIPs, Ports
| order by InboundCount desc
```

**Interpretation:**
- `HasObservedTraffic = true` + high InboundCount → **Confirmed exposure, actively targeted** (corroborate with Query 1 `DeviceInfo.IsInternetFacing`)
- `HasObservedTraffic = false` + customer-facing → **Theoretical exposure only** — `isCustomerFacing` is a business-function flag, not confirmed internet reachability. Verify via Query 1
- Not in ExposureGraph but receiving inbound → **Shadow exposure** (missing from topology model — check Query 1 for authoritative status)

---

## Query 12: Specific Port Exposure Hunt

Template query for hunting inbound connections on a specific port — replace `<TARGET_PORT>` with the port of interest (e.g., 18789 for OpenClaw gateway).

<!-- cd-metadata
cd_ready: false
schedule: "1H"
category: "InitialAccess"
title: "Inbound connection activity on monitored port {{LocalPort}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Verify whether this port should be reachable from the internet. Investigate the listening process. Enrich source IPs for threat intel. If port is OpenClaw (18789), check for Shadow AI agent installation."
adaptation_notes: "Hunting only. Parameterized template: replace <TARGET_PORT> with one port, then (for a rule) remove the summarize so it returns per-connection rows with Timestamp, ReportId, DeviceId and RemoteIP, and split into one rule per port."
-->

```kql
// Hunt for inbound activity on a specific port
let targetPort = <TARGET_PORT>;
let lookback = 30d;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where ActionType in ("InboundConnectionAccepted", "ConnectionAttempt", "ConnectionFailed")
| where RemoteIPType in ("Public", "FourToSixMapping")
| where LocalPort == targetPort
| summarize 
    Accepted = countif(ActionType == "InboundConnectionAccepted"),
    Attempts = countif(ActionType == "ConnectionAttempt"),
    Failed = countif(ActionType == "ConnectionFailed"),
    UniqueIPs = dcount(RemoteIP),
    TopIPs = make_set(RemoteIP, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName
| extend Status = case(
    Accepted > 0, "🔴 ACCEPTING CONNECTIONS",
    Attempts > 10, "🟠 Being Probed (likely closed)",
    Attempts > 0, "🟡 Minor probing",
    Failed > 0, "🔵 Connection failures only",
    "✅ No activity")
| order by Accepted desc, Attempts desc
```

---

## Query 13: ExposureGraph Node Type Inventory

Discovery query — enumerate all node types and counts in the ExposureGraph to understand your topology coverage.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Pure inventory/discovery query — summarize count() by NodeLabel/EdgeLabel. No security event to alert on"
-->

```kql
// ExposureGraph node type inventory
ExposureGraphNodes
| summarize Count = count() by NodeLabel
| order by Count desc
```

```kql
// ExposureGraph edge type inventory
ExposureGraphEdges
| summarize Count = count() by EdgeLabel
| order by Count desc
```

---

## Query 14: IP Address Nodes — Public IP Inventory

Lists all public IP address nodes in the ExposureGraph with their associated categories and properties.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "ExposureGraph topology inventory — static IP listing with route-to edges. Not event-driven, not suitable for CD"
-->

```kql
// All IP address nodes in ExposureGraph
ExposureGraphNodes
| where NodeLabel == "IP address"
| extend Props = parse_json(tostring(NodeProperties.rawData))
| extend ipAddress = tostring(Props.ipAddress)
| extend fqdn = tostring(Props.fqdn)
| project NodeName, ipAddress, fqdn, Categories = tostring(NodeCategories)
| order by ipAddress asc
```

**Follow-up: what resources does each IP route traffic to?**

```kql
// IP → resource routing with traffic rules
ExposureGraphEdges
| where EdgeLabel == "routes traffic to"
| where SourceNodeLabel == "IP address"
| extend edgeProps = parse_json(tostring(EdgeProperties.rawData))
| extend traffic = tostring(edgeProps.allowedAffectiveTraffic)
| project 
    SourceIP = SourceNodeName, 
    TargetResource = TargetNodeName, 
    TargetType = TargetNodeLabel,
    TrafficRules = traffic
| order by SourceIP asc
```

---

## Investigation Workflow

### Full Internet Exposure Assessment

1. **Run Query 1** — Get MDE-confirmed internet-facing devices (`DeviceInfo.IsInternetFacing`) — authoritative starting point
2. **Run Query 2** — Identify customer-facing devices in ExposureGraph for additional topology context
3. **Run Query 3** — Check what firewall rules allow from `0.0.0.0/0`
4. **Run Query 4+5** — Confirm which devices/ports are actually receiving inbound traffic
5. **Run Query 11** — Cross-reference: customer-facing devices with vs without observed traffic
6. **Run Query 8** — Check what scanning/probing is hitting closed ports
7. **Run Query 9** — Inventory all listening ports across the fleet
8. **Enrich top attacker IPs** using `enrich_ips.py` from Query 6 output

### Specific Port Hunt (e.g., OpenClaw 18789)

1. **Run Query 12** with `targetPort = 18789`
2. **Run Query 3** (risky port variant) — check if NSG/firewall allows 18789
3. **Enrich source IPs** from Query 12 output
4. Cross-reference with process-level evidence (DeviceProcessEvents for the listening service)

### Key Telemetry Gaps

| Gap | Impact | Workaround |
|-----|--------|------------|
| ExposureGraph only covers resources with Azure/GCP/AWS connectors | On-prem or unmanaged devices won't appear in topology queries | Use DeviceNetworkEvents `InboundConnectionAccepted` to detect exposure empirically |
| `ConnectionAttempt` may not always populate for inbound probes | Missing some scanning evidence | Use `ConnectionFailed` as primary probe detection |
| DeviceNetworkInfo `IsConnectedToInternet` is self-reported by the OS | NAT'd devices behind corporate firewalls may report true | Cross-reference with `DeviceInfo.IsInternetFacing` (Query 1) for authoritative internet reachability — NOT `isCustomerFacing` which is a business-function flag |
| `DeviceInfo.IsInternetFacing` auto-expires after 48h of no activity | Intermittently-exposed devices may lose the tag between scan cycles | Check `InternetFacingLastSeen` in `AdditionalFields` for last confirmation time. Use DeviceNetworkEvents (Query 4) as backup confirmation |
| ExposureGraph has 30-day retention in Advanced Hunting | Can't look back further for historical topology changes | Snapshot key queries periodically for trend analysis |

---

**Last Updated:** 2026-04-11  
**Author:** Security Investigation System
