# RDP Threat Detection — Brute-Force, Lateral Movement & External Access

**Created:** 2026-01-28  
**Platform:** Both  
**Tables:** SecurityEvent, DeviceLogonEvents  
**Keywords:** RDP, lateral movement, brute force, password spray, credential stuffing, failed logon, remote desktop, EventID 4624, EventID 4625, LogonType 10, RemoteInteractive, external RDP, internet-facing  
**MITRE:** T1021.001, T1110.001, T1110.003, T1133, TA0008  
**Domains:** endpoint, identity  
**Timeframe:** Last 7 days (configurable)

---

## Overview

This file covers **two RDP threat scenarios** with queries for both `SecurityEvent` and `DeviceLogonEvents`:

**Companion files:**
- **SMB / Network Logon threats:** See `queries/endpoint/smb_threat_detection.md` for LogonType 3 (Network) / `LogonType == "Network"` detection

### NLA Coverage Note

RDP with Network Level Authentication (NLA) enabled generates `LogonType 3` / `LogonType == "Network"` for **failed** logons (NLA rejects at the CredSSP layer before the RDP session starts). Only **successful** RDP sessions produce `LogonType 10` / `LogonType == "RemoteInteractive"`. This file's internal lateral movement queries (Part A Q2–Q6) and external brute-force queries (Part B Q7, Part C Q10) already include `LogonType in (3, 10)` / `LogonType in ("RemoteInteractive", "Network")` to capture NLA failures. The SMB query file (`smb_threat_detection.md`) covers the same `Network` logon type — if both files surface during a drill-down, use the [disambiguation query](smb_threat_detection.md#-nla-rdp-ambiguity--read-before-interpreting-results) to determine the actual port (3389 = RDP-via-NLA, 445 = SMB).

---

## Quick Reference — Query Index

**Investigation shortcuts:**
- **Internet-facing device with RDP brute-force** (TP Q11, Q4): **Q7/Q10** (scope attack) → **Q8/Q11** (success check) → **Q9/Q12** (breach correlation)
- **RDP failure reason triage** (TP Q11, Q4): **Q7** (has SubStatus — distinguishes username enumeration `0xC0000064` from bad password `0xC000006A`) — Q10 does NOT surface failure reasons
- **Internal lateral movement from incident device** (TP Q1): **Q3** (baseline) → **Q2** (failed-then-success) → **Q4** (spray across targets) → **Q5** (failure reasons)
- **Post-compromise RDP timeline** (TP Q1, incident follow-up): **Q6** (chronological progression for a specific source IP)
- **Part B vs Part C:** Use Part B (SecurityEvent) if connector is configured — provides SubStatus failure reasons. Fall back to Part C (DeviceLogonEvents) if not — richer device context but no failure codes

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Successful RDP Authentications (Baseline)](#query-1-successful-rdp-authentications-baseline) | Dashboard | `SecurityEvent` |
| 2 | [RDP Lateral Movement - Failed Attempts Before Success (PRIMARY DETE...](#query-2-rdp-lateral-movement---failed-attempts-before-success-primary-detection) | Detection | `SecurityEvent` |
| 3 | [RDP Activity Summary with Failure Rates](#query-3-rdp-activity-summary-with-failure-rates) | Dashboard | `SecurityEvent` |
| 4 | [RDP Spray Detection - One Source, Many Targets](#query-4-rdp-spray-detection---one-source-many-targets) | Detection | `SecurityEvent` |
| 5 | [Failed RDP Attempts by Failure Reason](#query-5-failed-rdp-attempts-by-failure-reason) | Investigation | `SecurityEvent` |
| 6 | [RDP Timeline - Visualize Attack Progression](#query-6-rdp-timeline---visualize-attack-progression) | Investigation | `SecurityEvent` |
| 7 | [External RDP Brute-Force Summary (SecurityEvent)](#query-7-external-rdp-brute-force-summary-securityevent) | Dashboard | `SecurityEvent` |
| 8 | [External RDP Successful Access (SecurityEvent)](#query-8-external-rdp-successful-access-securityevent) | Investigation | `SecurityEvent` |
| 9 | [External RDP Failed-Then-Success Correlation (SecurityEvent)](#query-9-external-rdp-failed-then-success-correlation-securityevent) | Investigation | `SecurityEvent` |
| 10 | [External RDP Brute-Force Detection (DeviceLogonEvents)](#query-10-external-rdp-brute-force-detection-devicelogonevents) | Detection | `DeviceLogonEvents` |
| 11 | [Successful External RDP Access (DeviceLogonEvents)](#query-11-successful-external-rdp-access-devicelogonevents) | Investigation | `DeviceLogonEvents` |
| 12 | [External RDP Failed-Then-Success Correlation (DeviceLogonEvents)](#query-12-external-rdp-failed-then-success-correlation-devicelogonevents) | Investigation | `DeviceLogonEvents` |


## Part A: Internal Lateral Movement (SecurityEvent)

> **Source filter:** RFC 1918 private IPs only. For external/internet-facing RDP, skip to [Part B](#part-b-external-rdp-brute-force-securityevent).

### Query 1: Successful RDP Authentications (Baseline)

**Purpose:** Identify all successful internal RDP connections to establish baseline activity

**Use this query to:**
- Understand normal RDP usage patterns in your environment
- Identify which systems have RDP enabled and are being accessed
- Verify query is returning data before running detection logic

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline verification query. Returns raw events with `take 100` for data validation, not detection logic."
-->
```kql
// Successful Internal RDP Connections (Last 7 Days)
// Use this query first to verify SecurityEvent data is available
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4624  // Successful logon
| where LogonType == 10  // RemoteInteractive (RDP)
| extend SourceIP = IpAddress
| where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."  // Internal IPs only
| project TimeGenerated, Computer, Account, SourceIP, LogonType, WorkstationName
| order by TimeGenerated desc
| take 100
```

**Expected Results:**
- `TimeGenerated`: When the RDP logon occurred
- `Computer`: Target system that was accessed via RDP
- `Account`: User account that logged on
- `SourceIP`: Internal IP address of the source system
- `WorkstationName`: Name of the source system

**Tuning:**
- Adjust timeframe: Change `ago(7d)` to desired lookback period
- Increase results: Change `take 100` to see more events
- Focus on specific systems: Add `| where Computer has "server-name"`

---

### Query 2: RDP Lateral Movement - Failed Attempts Before Success (PRIMARY DETECTION)

**Purpose:** Detect potential credential stuffing or brute force attacks on internal RDP connections where multiple failed attempts precede a successful logon

**Thresholds:**
- Minimum 3 failed attempts
- Within 10-minute window before successful logon
- From same source IP to same target computer

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "LateralMovement"
title: "RDP Brute Force Success: {{FailedAttempts}} failures then logon on {{TargetComputer}} from {{SourceIP}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Multi-let correlation query. CD supports `let` blocks. Remove `order by` for CD. Thresholds (failureThreshold=3, windowTime=10m) are tunable."
-->
```kql
// RDP Lateral Movement Detection - Multiple Failed Attempts Before Success
// Detects internal RDP connections with 3+ failed auth attempts within 10 minutes before successful logon
let timeframe = 7d;
let failureThreshold = 3;  // Minimum number of failed attempts to flag
let windowTime = 10m;      // Time window to correlate failures with success

// Get failed RDP logon attempts (internal IPs only)
// NLA-aware: LogonType 3 (Network/NLA) captures NLA-blocked RDP failures; LogonType 10 captures non-NLA failures
let FailedLogons = SecurityEvent
    | where TimeGenerated > ago(timeframe)
    | where EventID == 4625  // Failed logon
    | where LogonType in (3, 10)  // Network (NLA) or RemoteInteractive (non-NLA)
    | extend SourceIP = IpAddress
    | where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."
    | project FailureTime = TimeGenerated, TargetComputer = Computer, TargetAccount = Account, SourceIP, WorkstationName;

// Get successful RDP logons (internal IPs only)
let SuccessfulLogons = SecurityEvent
    | where TimeGenerated > ago(timeframe)
    | where EventID == 4624  // Successful logon
    | where LogonType == 10  // RemoteInteractive (RDP)
    | extend SourceIP = IpAddress
    | where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."
    | project SuccessTime = TimeGenerated, TargetComputer = Computer, TargetAccount = Account, SourceIP, WorkstationName;

// Correlate: Find successful logons that had failed attempts from same source within time window
SuccessfulLogons
| join kind=inner (
    FailedLogons
) on TargetComputer, SourceIP
| where FailureTime < SuccessTime  // Failure happened before success
| where SuccessTime - FailureTime <= windowTime  // Within time window
| summarize 
    FailedAttempts = count(),
    FirstFailure = min(FailureTime),
    LastFailure = max(FailureTime),
    FailedAccounts = make_set(TargetAccount1),
    SuccessfulAccount = any(TargetAccount)
    by TargetComputer, SourceIP, WorkstationName, SuccessTime, TimeGenerated = SuccessTime
| where FailedAttempts >= failureThreshold
| extend TimeToSuccess = SuccessTime - FirstFailure
| project-reorder SuccessTime, TargetComputer, SourceIP, SuccessfulAccount, FailedAttempts, FailedAccounts, FirstFailure, TimeToSuccess
| order by FailedAttempts desc, SuccessTime desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVXbW_iRhD-KyN_MqpJILmmPVJO5UJyhxTSKCCdqpCeNvYAe7F33d01hBL-e2fXNtiQtJ9atQgJxztvzzMvO1l7giXodby7_i1cM4OKxTCUC0xQGGjCFeMxRtAzBpPUaPiIU6kQRlkYotbg394Nhr27X6F_Ob68GA9-uWl4gfd7hmo1xmdDdo-P4VXTfTQYGi4FORlmseFpjH_jbSLIWK6ngQsyKMiitR5KIXJrGpbczOH0O5jmtlhGf7LSoD3kAtotSLjIDGp4zF3o3MU0iyGWMykmIkbjbGQKx3OFei7jCLpweg5AYQy54EmWgMiSR1Qgp1t_pSsjYRqzWW5oyUUkl2OeIJlotxIyYj9kyL3Lj61KKJXCmMgqfReAdEmBI-FTERv5s_BdxDvP_pabwa0GKeJVw2ndXPeabMkUduDaaoxXKcIp-DdollI9HdN5A0KWGufWSj_GMnwqnJTxnFeUicetvJCiSTpbuRx4nlGnoQn6CMNMcbO6XFANTITl4AWWc6QMcDFDbVP41RAlfgM-AJtJvz1v1OWc6qAP3S68Ozv53pFY1E2Ruar0LlZKu38aUMgNp1KAJvQWtVRwh4k0OLDUMSqlBYJfQNoGQBWNIoKRzFSIg1vCM0h7UaRcYqpetxLaMGW0y-DEa7eOJp51tT1OmAnnxJ3CGT7DzxPvt_YPJ5PJkd--P2u-f3g5uW_Zn9P7VvuhQe_31OvW358ctc9-JJkyllTJb9QVjh1bxXn12Z9PKAilwSiAMVMzNBcySakdFJ2Xj-VRLwxlRg3bheIp2AYQwBeikKKwabuhOXJeqc9KR21r9I3atIUy2or_c8XyzmV-dNDqrxdM13aq03ilNAjS_70sCh7-xbK4KIdbB65o4h0MXRqac2ZgzqKDaTpVMgFNtkA7L-UkN7vxORH7NTQRL_BNktQTCXQ53REK_JyG6lyaCBoAYg_yDo61kuev2kg_1fgrhxCdUvhpSkRGe1fLzkxVsVk32q3eFNbol1dgvpDJJGGK_4FQRbO9NrvgMuI3guKYK23K8Lr26vMrXkupa1YTYs-vCRWe8pRrJ_eEXzUav1YW7VJ-l5JdwTCxqksXnfS4ejMHByUVVFkM6tVrR8fusJ6-Cksfugf3u5UtutmqjmW553T3k1Zh1CoVPdVUKFVEVVYP7k1QB-wEe0EGe4QHNc9BPUravFQWYx91qHhqmaL9K9-XIKUBJgynuRsqjIpHbbLplEapnR6PKrNLh7S9RV3Hwic7nv9izXKUJuXmtt-vqcKQ_AA7aHKKksWozJibuFw8PzrnV855AaYD63Wdi81mtxOZOYpi7aHvel2n2EraebFel1RvNqXb_z47U4W0QItwNRDDfEn1OmetwHPOFiz-TJjoVfuoVUAa4QLtPUl4Eox4lpRYL6gbZlLZg2L_Ltdvkki4ocrHcC44uSOD9w-BZ6GbVR8JN3dI6PW6eGsvRbI0ZCFNJPRK4UF0xTGOSHLtfZba3OT_T9Qz4m0oft3TNCi8jlEZbh42fwIA0CpNewwAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Expected Results:**
- `SuccessTime`: When successful logon occurred after failures
- `TargetComputer`: System that was accessed
- `SourceIP`: Source IP that attempted the connections
- `SuccessfulAccount`: Account that successfully logged on
- `FailedAttempts`: Count of failed attempts in window
- `FailedAccounts`: List of accounts that failed authentication
- `FirstFailure`: When failed attempts began
- `TimeToSuccess`: How long from first failure to success

**Indicators of Lateral Movement:**
- **High failure count (10+):** Likely automated credential stuffing
- **Multiple failed accounts:** Attacker trying different credentials
- **Short time to success (<5 minutes):** Rapid brute force succeeded
- **After-hours activity:** RDP connections outside business hours
- **Server-to-server:** Unusual RDP from one server to another

**Tuning:**
- **More sensitive:** Decrease `failureThreshold` to 2
- **Less noise:** Increase `failureThreshold` to 5
- **Tighter window:** Decrease `windowTime` to 5m
- **Broader detection:** Increase `windowTime` to 30m

**False Positives:**
- Users who repeatedly mistype passwords
- Password expiration causing lockouts
- Service accounts with incorrect cached credentials

---

### Query 3: RDP Activity Summary with Failure Rates

**Purpose:** Aggregate view of all RDP activity showing success/failure patterns for baselining and anomaly identification

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline aggregation query. Summarizes all RDP activity per Computer/SourceIP pair for pattern analysis, not alertable detection."
-->
```kql
// RDP Activity Summary by Computer and Source
// Shows all internal RDP activity (successes and failures) for baselining
let timeframe = 7d;

// NLA-aware: Includes both LogonType 3 (NLA failures) and LogonType 10 (non-NLA + successful RDP sessions)
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where (EventID == 4625 and LogonType in (3, 10))  // Failed: NLA (LT3) or non-NLA (LT10)
    or (EventID == 4624 and LogonType == 10)          // Success: RDP session established (always LT10)
| extend SourceIP = IpAddress
| where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."
| extend LogonStatus = case(
    EventID == 4624, "Success",
    EventID == 4625, "Failed",
    "Unknown")
| summarize 
    TotalAttempts = count(),
    SuccessfulLogons = countif(LogonStatus == "Success"),
    FailedLogons = countif(LogonStatus == "Failed"),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    UniqueAccounts = dcount(Account),
    Accounts = make_set(Account)
    by Computer, SourceIP, WorkstationName
| extend FailureRate = round((FailedLogons * 100.0) / TotalAttempts, 2)
| where FailedLogons > 0  // Only show entries with at least one failure
| project-reorder Computer, SourceIP, TotalAttempts, SuccessfulLogons, FailedLogons, FailureRate, UniqueAccounts, FirstSeen, LastSeen
| order by FailedLogons desc, TotalAttempts desc
```

**Expected Results:**
- `Computer`: Target system
- `SourceIP`: Source system IP
- `TotalAttempts`: Total RDP authentication attempts
- `SuccessfulLogons`: Count of successful authentications
- `FailedLogons`: Count of failed authentications
- `FailureRate`: Percentage of failed attempts
- `UniqueAccounts`: Number of different accounts attempted
- `FirstSeen` / `LastSeen`: Time range of activity
- `Accounts`: List of all accounts involved

**Indicators of Suspicious Activity:**
- **High failure rate (>50%):** Possible credential guessing
- **Many unique accounts:** Attacker testing multiple credentials
- **Persistent failures:** Repeated failures over days/hours
- **100% failure rate:** Reconnaissance or failed attack
- **Zero successes + high attempts:** Blocked attack attempt

**Use Cases:**
- Identify systems under sustained RDP attack
- Find compromised credentials (low failure rate = valid creds stolen)
- Baseline normal RDP patterns per system
- Detect unusual source-to-target relationships

---

### Query 4: RDP Spray Detection - One Source, Many Targets

**Purpose:** Detect attackers using a compromised system to RDP into multiple other systems (common post-exploitation behavior)

**Thresholds:**
- Minimum 5 unique target systems
- Within 1-hour window
- From single source IP

<!-- cd-metadata
cd_ready: false
schedule: "1H"
category: "LateralMovement"
title: "RDP Spray: {{SourceIP}} targeted {{UniqueTargets}} systems"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Hunting only. The impacted entity is a source IP with a list of target systems (TargetSystems); the wizard has no IP entity and a single-device mapping would misattribute the alert. To alert per target, add `| mv-expand Computer = TargetSystems to typeof(string)` (one alert per target device) and accept the duplicate alerts. Thresholds (targetThreshold=5, windowTime=1h) are tunable."
-->
```kql
// RDP Spray Detection - One Source Connecting to Many Targets
// Identifies single internal source attempting RDP to multiple systems (possible lateral movement)
let timeframe = 7d;
let targetThreshold = 5;  // Minimum number of unique targets to flag
let windowTime = 1h;      // Time window for spray activity

// NLA-aware: LogonType 3 (NLA failures) + LogonType 10 (non-NLA + successful RDP sessions)
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where (EventID == 4625 and LogonType in (3, 10))
    or (EventID == 4624 and LogonType == 10)
| extend SourceIP = IpAddress
| where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."
| extend LogonStatus = iff(EventID == 4624, "Success", "Failed")
| summarize 
    TotalAttempts = count(),
    SuccessCount = countif(LogonStatus == "Success"),
    FailCount = countif(LogonStatus == "Failed"),
    UniqueTargets = dcount(Computer),
    TargetSystems = make_set(Computer),
    Accounts = make_set(Account),
    FirstAttempt = min(TimeGenerated),
    LastAttempt = max(TimeGenerated)
    by SourceIP, bin(TimeGenerated, windowTime)
| where UniqueTargets >= targetThreshold
| extend TimeSpan = LastAttempt - FirstAttempt
| project-reorder TimeGenerated, SourceIP, UniqueTargets, SuccessCount, FailCount, TotalAttempts, TimeSpan
| order by UniqueTargets desc, TimeGenerated desc
```

**Expected Results:**
- `TimeGenerated`: Start of time window
- `SourceIP`: Source system performing the spray
- `UniqueTargets`: Number of different systems targeted
- `SuccessCount`: Successful RDP connections
- `FailCount`: Failed RDP attempts
- `TotalAttempts`: Total connection attempts
- `TimeSpan`: Duration of spray activity
- `TargetSystems`: List of all systems targeted
- `Accounts`: Accounts used in attempts

**Indicators of Lateral Movement:**
- **Many targets + high success rate:** Active lateral movement
- **Many targets + all failures:** Reconnaissance phase
- **After-hours timing:** Attacker activity
- **Short time span (<30 min):** Automated/scripted activity
- **Server IPs as source:** Compromised server being used as pivot

**Tuning:**
- **More sensitive:** Decrease `targetThreshold` to 3
- **Large environments:** Increase `targetThreshold` to 10
- **Detect rapid sprays:** Decrease `windowTime` to 30m
- **Slower campaigns:** Increase `windowTime` to 4h

---

### Query 5: Failed RDP Attempts by Failure Reason

**Purpose:** Understand why RDP authentications are failing to distinguish between legitimate issues and attacks

**Sub-Status Codes (Common):**
- `0xC000006A`: Bad username or password (most common)
- `0xC000006D`: Bad username or password (alternate)
- `0xC0000064`: User name does not exist
- `0xC000006E`: Account restriction (disabled, locked, expired)
- `0xC0000072`: Account disabled
- `0xC000006F`: User logon outside authorized hours
- `0xC0000070`: Workstation restriction
- `0xC0000193`: Account expired
- `0xC0000071`: Password expired
- `0xC0000224`: User must change password

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summary aggregation by FailureReason/SubStatus. Intended for failure reason analysis and baselining, not per-event alerting."
-->
```kql
// Failed RDP Attempts - Categorized by Failure Reason
// Helps distinguish legitimate failures from malicious activity
let timeframe = 7d;

// NLA-aware: LogonType 3 (NLA failures) + LogonType 10 (non-NLA failures)
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 4625  // Failed logon
| where LogonType in (3, 10)  // Network (NLA) or RemoteInteractive (non-NLA)
| extend SourceIP = IpAddress
| where SourceIP startswith "10." or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or SourceIP startswith "192.168."
| extend FailureReason = case(
    SubStatus == "0xC000006A", "Bad username or password",
    SubStatus == "0xC000006D", "Bad username or password (alternate)",
    SubStatus == "0xC0000064", "User name does not exist",
    SubStatus == "0xC000006E", "Account restriction",
    SubStatus == "0xC0000072", "Account disabled",
    SubStatus == "0xC000006F", "Logon outside authorized hours",
    SubStatus == "0xC0000070", "Workstation restriction",
    SubStatus == "0xC0000193", "Account expired",
    SubStatus == "0xC0000071", "Password expired",
    SubStatus == "0xC0000224", "User must change password",
    strcat("Unknown: ", SubStatus))
| summarize 
    FailureCount = count(),
    UniqueAccounts = dcount(TargetAccount),
    UniqueSources = dcount(SourceIP),
    Accounts = make_set(TargetAccount),
    SourceIPs = make_set(SourceIP),
    TargetComputers = make_set(Computer),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by FailureReason, SubStatus
| project-reorder FailureReason, FailureCount, UniqueAccounts, UniqueSources, FirstSeen, LastSeen
| order by FailureCount desc
```

**Expected Results:**
- `FailureReason`: Human-readable failure reason
- `FailureCount`: Total failures with this reason
- `UniqueAccounts`: Number of different accounts affected
- `UniqueSources`: Number of different source IPs
- `Accounts`: List of accounts that failed
- `SourceIPs`: List of source IPs
- `TargetComputers`: Systems where failures occurred

**Indicators of Malicious Activity:**
- **High "Bad password" count:** Credential guessing/brute force
- **"User does not exist" errors:** Username enumeration
- **"Account disabled" spikes:** Attacker testing old/disabled accounts
- **Multiple failure reasons from same source:** Systematic probing
- **After-hours + "Outside authorized hours":** Policy bypass attempts

**Legitimate Patterns:**
- **"Password expired":** Routine IT maintenance
- **"Account disabled":** Expected after offboarding
- **Low counts across reasons:** Normal user errors

---

### Query 6: RDP Timeline - Visualize Attack Progression

**Purpose:** Create a timeline view of RDP activity from a specific source to understand attack progression

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation/timeline query requiring manual IP parameter (`<SOURCE_IP>`). Intended for ad-hoc forensic analysis after suspicious source is identified."
-->
```kql
// RDP Attack Timeline - Detailed View
// Shows chronological progression of RDP attempts from a specific source IP
// Replace <SOURCE_IP> with IP address under investigation
let timeframe = 7d;
let sourceIPFilter = "<SOURCE_IP>";  // CHANGE THIS to IP under investigation

SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID in (4624, 4625)  // Both success and failure
| where (EventID == 4625 and LogonType in (3, 10)) or (EventID == 4624 and LogonType == 10)  // NLA-aware
| extend SourceIP = IpAddress
| where SourceIP == sourceIPFilter or sourceIPFilter == "<SOURCE_IP>"  // Remove filter if default value
| extend 
    EventType = iff(EventID == 4624, "✅ Success", "❌ Failed"),
    FailureReason = case(
        EventID == 4625 and SubStatus == "0xC000006A", "Bad password",
        EventID == 4625 and SubStatus == "0xC0000064", "User not exist",
        EventID == 4625 and SubStatus == "0xC000006E", "Account restriction",
        EventID == 4624, "Successful logon",
        "Other")
| project 
    TimeGenerated, 
    EventType, 
    SourceIP, 
    TargetComputer = Computer, 
    Account, 
    FailureReason,
    WorkstationName
| order by TimeGenerated asc
```

**Usage:**
1. **First:** Run Query 2 to identify suspicious source IPs
2. **Then:** Replace `<SOURCE_IP>` with the IP from Query 2
3. **Analyze:** Look for patterns in the timeline

**What to look for:**
- **Multiple failed attempts followed by success:** Brute force succeeded
- **Systematic progression through accounts:** Enumeration
- **Sudden burst of activity:** Automated attack
- **Success on multiple systems:** Active lateral movement
- **Failures stopping after success:** Attacker moved on

---

## Part B: External RDP Brute-Force (SecurityEvent)

> **Source filter:** Non-RFC 1918 IPs only. Use for internet-facing devices flagged by Threat Pulse Q11, `DeviceInfo.IsInternetFacing`, or exposure investigations. NLA-aware (LogonType 3 for failures).

### Query 7: External RDP Brute-Force Summary (SecurityEvent)

**Purpose:** Identify external IPs brute-forcing RDP on a specific device or fleet-wide. Aggregates failed logon attempts by source IP with failure reason breakdown and timeline.

**MITRE:** T1110.001, T1110.003, T1133 | **Tactic:** Credential Access, Initial Access

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Brute-Force: {{SourceIP}} → {{Computer}} ({{FailedAttempts}} failures, {{UniqueAccounts}} accounts)"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "NLA-aware. No minimum threshold — every external RDP failure surfaces. For CD deployment, consider adding `| where FailedAttempts >= 5` to reduce alert volume. Entity substitution: add `| where Computer startswith 'HOSTNAME'` to scope to a specific device (case-insensitive, matches short name or FQDN). Remove the Computer filter for fleet-wide scan."
-->
```kql
// External RDP Brute-Force Summary (SecurityEvent)
// NLA-aware: LogonType 3 (NLA) + LogonType 10 (non-NLA) for failures
let timeframe = 7d;
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 4625
| where LogonType in (3, 10)
| extend SourceIP = IpAddress
| where isnotempty(SourceIP)
| where not(SourceIP startswith "10." or SourceIP startswith "192.168."
    or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\."
    or SourceIP in ("127.0.0.1", "::1", "0.0.0.0", "-"))
| extend FailureReason = case(
    SubStatus == "0xC000006A", "Bad password",
    SubStatus == "0xC0000064", "User does not exist",
    SubStatus == "0xC000006D", "Bad password (alt)",
    SubStatus == "0xC0000072", "Account disabled",
    SubStatus == "0xC000006E", "Account restriction",
    SubStatus == "0xC0000234", "Account locked out",
    strcat("Other: ", SubStatus))
| summarize
    FailedAttempts = count(),
    UniqueAccounts = dcount(Account),
    SampleAccounts = make_set(Account, 5),
    TopFailureReasons = make_set(FailureReason, 3),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TimeGenerated = max(TimeGenerated)
    by SourceIP, Computer
| order by FailedAttempts desc
| take 25
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVbXPaRhD-Kzv3SUwFkcAhCTPulBi7YcZJPYF8stzMoVvgxtIdvTsZFMJ_756EeEndePqx4oPE7j77drvPbZniObIBu944NIpn8Hl0B-9N4bB9o02KMCnynJsSggmmhZGuvH5C5VosZH8VaMopbhzBX72C_-ohUQT6dDts8zU3OIBbvdBqWq4QehCQvAW_nMjiCAKlVbtSzLWBOZdZYdAm6sxtor7DeokGQaoFWie1-upkjkELfgW-0EG8bB1tKsh4BJeXcNHvvj4qjoGlgqAXUvwKRtWiEjDRBVU2voNLGK-GQlAe9iSyVdphvnJl0BiexCTdQQzWcePsWrolJCyOOgkDqu1f1O-6nbj_lmwSBfScGubcpUu0YHCBG_gtYX_Gb7pJ0gni-3773cP37n3kX737KH5okfw5H75SitJ904noFycspKCDwf4jqqRR_aedsNZpP27qw_iM3GpFTUm5xaCOMClmE8ddYX2Tyc3mKvJPf1h7es8FrLi1a20ESX6OuagxXywaEJrKpV5SCtK6F6Gjf4aDgGc0hi8gqY0VcpimulAOhLR8luHLyV6f42hEnJGpH8gXoN3exTk00-kjCtDFsUzylXJHx_WHo6EagAccvNVHY6u1k9-wRvgjQjF01WBaf0bed9DaO_yiJO3zPqJXi1q_lzRmE56vslOznD_iV4sHwxBeN7ZTvTqbizPzM00IvQZ0I411E0Q_RblUwZR293dUaLhD0Rjd8qMN3zxvcyZ81rC2m5WHDQjhSucrIi5D7GaKDEdoUyNX_syI48aCyELOy2roK6Yb31mYVUxHjJQS4VTcRxvAwa4wlXOZgsAnSSToGStDdO21FNiB4WJBq0pp2IrIKMPMMw7w5nwoLVulRUGgIoA94dEgVUs2o_ej0GvC0AJ6isukwg5lzjM0bipd9jNeH8B229S920FSdIleSNZ0gGTBdns-NCRrWDf8cWD4_qPVJPD_7N3cIFWl0nKsPkpF2Vk26Echk4rSfuLZB_JLorgT7cuc4BP6y4dqzFHIIm_qv6IEF9p4xVhJJ3lGvaJrgvS5dAanmC6rFpK7ezaNY2L_KIpJ3Xz36u9ejz2EzLfPlSOcS--MlolQ273U31MU5iNPl1QGa4zH4kZiJshyyz5o6z7VN_1hxndUlh1a2kY2cKbA3cPub4bNW80PCAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Entity substitution:** Add `| where Computer startswith "<HOSTNAME>"` after the `EventID` filter to scope to a specific device (case-insensitive, matches short name or FQDN).

**Verdict guidance:**
- **`FailedAttempts >= 50`:** Automated brute-force — consider IP block
- **`FailedAttempts 5–49`:** Sustained probing — enrich IP via threat intel
- **`FailedAttempts 1–4`:** Low-volume probe or short uptime window — still noteworthy on internet-facing devices
- **`UniqueAccounts >= 5` + "User does not exist":** Username enumeration / dictionary spray
- **`FailureReason == "Bad password"` + low account count:** Targeted password guessing
- **`Account locked out` events:** Brute-force successfully triggered lockout policy

**Why no threshold:** Any external failed RDP attempt is suspicious — even 1 failure from a public IP is a signal. Internal queries (Part A) use thresholds because internal failed logons are common (password typos, expired creds). External queries intentionally have no minimum to avoid silently dropping low-volume attacks on devices with short uptime or low attacker traffic.

---

### Query 8: External RDP Successful Access (SecurityEvent)

**Purpose:** Detect successful RDP logons from external IPs. High-severity — any external RDP success on a non-VPN/non-Bastion host is suspicious.

**MITRE:** T1021.001, T1133 | **Tactic:** Initial Access, Lateral Movement

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Access: {{Account}} from {{SourceIP}} on {{Computer}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "High-severity alert. Exclude known VPN/Bastion IPs via allowlist. Entity substitution: add `| where Computer startswith 'HOSTNAME'` for device-specific scoping (case-insensitive, matches short name or FQDN)."
-->
```kql
// Successful External RDP Access (SecurityEvent)
let timeframe = 7d;
SecurityEvent
| where TimeGenerated > ago(timeframe)
| where EventID == 4624
| where LogonType == 10
| extend SourceIP = IpAddress
| where isnotempty(SourceIP)
| where not(SourceIP startswith "10." or SourceIP startswith "192.168."
    or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\."
    or SourceIP in ("127.0.0.1", "::1", "0.0.0.0", "-"))
| project TimeGenerated, Computer, Account, SourceIP, LogonType, WorkstationName
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UTW-bQBD9K6M92RJ2WBI5iaVUTeO0QWoiq0btwbgVgrHZFnbp7uLEIvz3zmI7dtT0XjjAzsebeTMPGiaTEtmY3T5Z1DIp4MtkCrM6TdGYZV3AdfcGvRmmtRZ2c7tGafvMY79r1JsInywln5wcp7yCejs_lq_OsXyGxxw1gpArNFYo-cOKEnt9eAfJSvV43j_EdCnhBK6u4GwUnB0cn9VKyWhToXNx3zmoP5QZzFStUwyncAVhdZ1lmno6KmqkslhWdtPbBx6VI9-LGYxNtDWPwuYQM-4PYwZKwz_cl8GQjy4oJpZA13Fgmdg0RwMaV_gE72P2nZ8HcTzs8flocLl4Dua-e5zOfb7ok_0tDCGhR1WC86FPN4-ZR0XH492L31n97WEQs35HqdLqJ6YWIpruJ5SoE4uZBzeqrGramuf2pWppvZcy3mGsHnxT-hdxdAt6cLrxmK4LnKBJtaiclcQwQesqmIMgnA4KB2JgqVXZLaUTSDg1Q7gTq3xgcI1ODhDXgc_PIJGbQ5jL38GBkpDQSuTg6_ThxD0_JJ1eIFfG0iYp0FQiFao2Q2ovKVDbSNjiL41vhTmGptlRbtttd02zp04WAm6a_XTado_4HzNeaqRPU6abUN4LSW0bNh75HhOSsNdJcUfkyMSH_o7LbNcIESkxE3W5J3lD2lgp7RyhFFYkxXZm5C-F1RhhmktBxQhuziLuBwTqc3JHnJ-esoXH6EMl5AkuhQOgcVBks7M6RRH0fZLmQjopbc1h9lFgkVFkw-6I4cP2_zTBtUixO7RExlwbg_TrsbrGdtH-AV3rlenHBAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Tuning:** Exclude known VPN/Bastion egress IPs: `| where SourceIP !in ("1.2.3.4", "5.6.7.8")`

---

### Query 9: External RDP Failed-Then-Success Correlation (SecurityEvent)

**Purpose:** Highest-fidelity external breach detection — correlates failed external RDP attempts with a subsequent success from the same IP. This means an attacker guessed correct credentials.

**MITRE:** T1110.001, T1021.001 | **Tactic:** Credential Access, Initial Access

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Breach: {{SourceIP}} brute-forced {{TargetComputer}} ({{FailedAttempts}} failures then success as {{SuccessfulAccount}})"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "Multi-let correlation query. CD supports `let` blocks. Remove `order by` for CD. Thresholds (failureThreshold=3, windowTime=30m) are tunable."
-->
```kql
// External RDP Failed-Then-Success (SecurityEvent)
// NLA-aware: failures use LogonType in (3, 10); successes use LogonType == 10
let timeframe = 7d;
let failureThreshold = 3;
let windowTime = 30m;
let ExternalFailed = SecurityEvent
    | where TimeGenerated > ago(timeframe)
    | where EventID == 4625
    | where LogonType in (3, 10)
    | extend SourceIP = IpAddress
    | where isnotempty(SourceIP)
    | where not(SourceIP startswith "10." or SourceIP startswith "192.168."
        or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\."
        or SourceIP in ("127.0.0.1", "::1", "0.0.0.0", "-"))
    | summarize
        FailedAttempts = count(),
        FailedAccounts = make_set(Account, 5),
        FirstFailure = min(TimeGenerated),
        LastFailure = max(TimeGenerated)
        by SourceIP, TargetComputer = Computer;
let ExternalSuccess = SecurityEvent
    | where TimeGenerated > ago(timeframe)
    | where EventID == 4624
    | where LogonType == 10
    | extend SourceIP = IpAddress
    | where isnotempty(SourceIP)
    | where not(SourceIP startswith "10." or SourceIP startswith "192.168."
        or SourceIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\."
        or SourceIP in ("127.0.0.1", "::1", "0.0.0.0", "-"))
    | project SuccessTime = TimeGenerated, TargetComputer = Computer,
        SuccessfulAccount = Account, SourceIP;
ExternalFailed
| where FailedAttempts >= failureThreshold
| join kind=inner ExternalSuccess on SourceIP, TargetComputer
| where SuccessTime between (FirstFailure .. (LastFailure + windowTime))
| project TimeGenerated = SuccessTime, SourceIP, TargetComputer, FailedAttempts, FailedAccounts,
    FirstFailure, LastFailure, SuccessTime, SuccessfulAccount
| order by FailedAttempts desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTXPaSBD9K106iVpBJOw4G1KklrXjNVVOyhXrZjmpsdSgiaUZdmZkTAj_fXv0AUiE7F5ySS0-WEw_9XS_ft3N2hEsR2fkvHs2qATL4OPFDVwynmHSD1MU_dsijlFrOJdKYcYMlwLcW4wLxc3q3RMK03M85-8C1SrEZ0OuXryAf_XW8RAJeunD9aTPlkzhCGb0SqFQQ6ERruVcinC1QOB09YkHgd97A7rydIAZj8keiQxN4yVMyVMqswTGcPKmMi25SOQy5DnaQz-vj5u4q5DJ1AozEkCfb7BMUdlg5qgtHZ8NuXF78BbYXLpB2mvjylenFzaw07Phy7bxe7k1CGITRQK3slAxTm8omulikiSUjO5EooU0mC_Mym3AnRjIvjWBNkwZveQmhcgJ_EHkgFRwxPx6OAjOfidM5dB-9sE5M3FKNVA4x2f4I3I-Ba-GUTRwg7uz_uv7b8M73_47ufOD-x6dH_Njs6fbhq8GPv0FkePR5aNR_eCXp371pR85vW16ushzpvhX3LmtajcxJSOaWItlIYzb8w4gcWmxkJw94meNxq3PPHjZwnOlzWWlJovmwrXS-QsFKmYw2cdesxaUPXegO-TDapu_ByFTczTnMl8UJEF6s3nsKLNpoJ8gzdNj0qxb6n9V_ldVLpT8grGBulj1mGnp4AcV3xNT7WBWZLUwCbaVaBMmKaQ9tyLRMNzphbfjg5losV8kJfpIE3HMBYV3oDWa-MeEurtqP9cHNEtEIq_VOIMBuPvd8dveFLbc7XhrMWWlvvPtHQ3F62Trddq8pnU_JG-_W73ONV3qacupIsML1LHiC9tdtOuu-JyEZvoznmBGzVi2R7n5HhSyOIUEDWVkl2ZUDP3glKZRtUdJnrNqy-D-smRNrUqpMxpwDxppu1Lp640HMyVzMCmCptUN05sBhCnXkCMTGpiwLlj8SHWcF3ZBJtWVRGusMCFHnGV6QNmwDJUJuckO9v-fZewjWK8bsjcbSohY7s8kfU_I0iaf7O563S4AnW33OIUrtgkwfchurwno1-F3pkrH8Woq3nNBLGlndOZ7DhcUzxPLrohbOgoGfp36LT6hneiUd44JL_KGk3NKZy6VNUwFtxdMylDJnnND3YxxKjhdRu7unDAIaH76fkDmMPCHQfl87zk2NrO6wBm3TqSw6HV9agc9uX9PnHKBTgOeJpccs4SQa-dKavOh-rXYLr6zoaT0hLign39GFbi53_wDK8j0s1kKAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Entity substitution:** Add `| where Computer startswith "<HOSTNAME>"` inside both `let` blocks after the `EventID` filter (case-insensitive, matches short name or FQDN).

---

## Detection Rule Deployment

### Recommended Scheduled Analytics Rules

| Priority | Query | Scenario | Severity |
|----------|-------|----------|----------|
| 1 | **Q9** (External Failed-Then-Success) | External brute-force succeeded | High |
| 2 | **Q8** (External RDP Success) | Any external RDP logon | High |
| 3 | **Q2** (Internal Failed-Then-Success) | Internal lateral movement | Medium |
| 4 | **Q7** (External Brute-Force Summary) | External brute-force in progress | Medium |
| 5 | **Q4** (Internal RDP Spray) | Internal spray across targets | Medium |

### Configuration (applies to all rules)

**Schedule:**
- Run every: 5 minutes
- Lookup data from last: 15 minutes

**Alert threshold:**
- Generate alert when number of query results: Is greater than 0

**Severity:** Medium (High if FailedAttempts > 10)

**Entity Mappings:**
- Account → SuccessfulAccount
- Host → TargetComputer
- IP → SourceIP

**Tactics & Techniques:**
- Tactic: Lateral Movement
- Technique: T1021.001 - Remote Services: Remote Desktop Protocol

**Custom Details:**
- FailedAttempts
- TimeToSuccess
- FirstFailure

**Incident Configuration:**
- Create incidents: Enabled
- Group related alerts: By TargetComputer and SourceIP
- Re-open closed matching incidents: Enabled
- Lookback: 2 hours

---

## Tuning Recommendations

### Reducing False Positives

1. **Exclude known admin workstations:**
   ```kql
   | where SourceIP !in ("10.0.0.100", "10.0.0.101")  // Admin jump boxes
   ```

2. **Exclude expected server-to-server RDP:**
   ```kql
   | where not (SourceIP has "10.0.1." and Computer has "APP-SERVER")
   ```

3. **Filter out single-character typos:**
   ```kql
   | where FailedAttempts >= 3  // Increase threshold
   ```

4. **Business hours only:**
   ```kql
   | extend Hour = hourofday(TimeGenerated)
   | where Hour < 6 or Hour > 18  // After hours only
   ```

### Increasing Detection Sensitivity

1. **Lower failure threshold:**
   ```kql
   let failureThreshold = 2;  // Was 3
   ```

2. **Expand time window:**
   ```kql
   let windowTime = 30m;  // Was 10m
   ```

---

## Investigation Workflow

### Internal Lateral Movement (Part A alerts)

1. **Context gathering:** Run Q3 for the source IP's overall activity profile
2. **Timeline analysis:** Run Q6 with the suspicious source IP
3. **Failure reason analysis:** Run Q5 — "User does not exist" = enumeration, "Bad password" = credential guessing
4. **Spray confirmation:** Run Q4 to check if the source is targeting multiple systems
5. **Response:** Isolate source, reset credentials, review target for post-compromise activity

### External Brute-Force (Part B/C alerts)

1. **Scope the attack:** Run Q7/Q10 to see all external IPs targeting the device
2. **Check for breach:** Run Q9/Q12 — any failed-then-success correlation is critical
3. **Verify successful access:** Run Q8/Q11 — any external RDP success warrants immediate investigation
4. **Enrich attacker IPs:** Use `ioc-investigation` skill or `enrich_ips.py` for threat intel on source IPs
5. **Response:** Block IPs at NSG/firewall, restrict RDP to VPN/Bastion/JIT, investigate device for post-compromise activity

---

## Prerequisites

### Required Data

- **SecurityEvent table** populated from Windows Security Event logs
- **Event ID 4624** (Successful Logon) collection enabled
- **Event ID 4625** (Failed Logon) collection enabled
- **Audit Logon Events** enabled in Windows Security Policy

### Log Analytics Configuration

Enable Security Event collection via:
- Legacy Security Events connector (Common/All Events)
- Windows Security Events via AMA (Azure Monitor Agent)
- Ensure LogonType field is captured

### Test Data Availability

Run this query to verify data collection:
```kql
// NLA-aware test: checks both LogonType 3 (NLA failures) and LogonType 10 (RDP sessions)
SecurityEvent
| where TimeGenerated > ago(24h)
| where (EventID == 4625 and LogonType in (3, 10))
    or (EventID == 4624 and LogonType == 10)
| summarize Count = count() by EventID, LogonType
```

Expected results:
- EventID 4624, LogonType 10: Successful RDP sessions
- EventID 4625, LogonType 10: Failed RDP (non-NLA / legacy)
- EventID 4625, LogonType 3: Failed RDP via NLA (most common on modern Windows)
- **⚠️ If you only see LogonType 10 failures but not LogonType 3:** NLA is enabled and the old `LogonType == 10` filter is silently missing brute-force attempts

---

## Additional Resources

**Microsoft Documentation:**
- [Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) - An account was successfully logged on
- [Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) - An account failed to log on
- [LogonType Values](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-logon-events)

**MITRE ATT&CK:**
- [T1021.001 - Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [TA0008 - Lateral Movement](https://attack.mitre.org/tactics/TA0008/)

**Security Best Practices:**
- Enable Network Level Authentication (NLA)
- Use Azure Bastion for RDP access
- Implement MFA for privileged accounts
- Disable RDP on systems that don't require it
- Use jump boxes/bastion hosts for administrative access

---

## Part C: External RDP — DeviceLogonEvents (MDE)

> **When to use:** These queries use the `DeviceLogonEvents` table from Microsoft Defender for Endpoint. Use them in environments with MDE onboarded devices — they provide richer context (`RemoteIP`, `Protocol`, `IsLocalAdmin`) without requiring SecurityEvent log forwarding. Available in both Advanced Hunting (30d) and Sentinel Data Lake (90d+).

### Query 10: External RDP Brute-Force Detection (DeviceLogonEvents)

**Purpose:** Detect external IPs performing RDP brute-force against MDE-enrolled devices. Covers both password spray (1 IP → many users) and brute-force (1 IP → many attempts) patterns on internet-facing RDP endpoints.

**MITRE:** T1110.001, T1110.003 | **Tactic:** Credential Access, Initial Access

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Brute-Force: {{RemoteIP}} targeted {{TargetUsers}} users on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "DeviceLogonEvents alternative to Q7. No minimum threshold — every external RDP failure surfaces. For CD deployment, consider adding `| where FailedAttempts >= 5` to reduce alert volume. Entity substitution: add `| where DeviceName == 'HOSTNAME'` to scope. "
-->

```kql
// External RDP Brute-Force Detection (DeviceLogonEvents)
// Platform: Both (AH uses Timestamp, Data Lake uses TimeGenerated)
DeviceLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonFailed"
| where LogonType in ("RemoteInteractive", "Network")
| where isnotempty(RemoteIP)
| where not(RemoteIP startswith "10." or RemoteIP startswith "192.168."
    or RemoteIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\."
    or RemoteIP in ("127.0.0.1", "::1"))
| summarize
    FailedAttempts = count(),
    TargetUsers = dcount(AccountName),
    SampleTargets = make_set(AccountName, 5),
    TargetDevices = make_set(DeviceName, 3),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    arg_max(Timestamp, ReportId, DeviceId, DeviceName)
    by RemoteIP
| order by TargetUsers desc, FailedAttempts desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVUUW_aMBD-Kyc_JVKghGrditRptLQrUluhlj0RVrnJAVYTO7MdCkv57zsnpIC67WGvg4dY_r77zne-zyWTPEPWY5cri1ryFO4HIzjXhcXWldIxwgAtxlYoCd4AlyLGGzVX8nKJ0hqfBexHgXo9xpUlkaMj-DedSFLoKOV2pnTWg3NlF-D1r6EwaGAsMjSWZ3kAA2453PBn3CFfUaLmFhMSeSccyVd4WaBGEHJOIpT-0VKQ58Nn4HPlhQt_x-lX5xuvc4SzM4hYJXTFRYpJxHa0artiCSomYveYKYtDSYVzUlhixAKKvkP7ovRzxPYyCCOJmuV27W2jRnsoYW_bQBVra14EdSJiYacdMVAa_gCfdtvhyae2OyXQb5-YcRsvqFca57iCLxH7Hn7sRlHbCycnrdPpa3fScZ_jSSec-rT_O426zrD7sd2hf1jX1-vRwq-Ob4os41r8xDq0blnfVpUaOINYFdJ6flDDY67naL8Z1A5LarAfV987msaG90BXnmLNdsyM7v3R4AE3gA-HsvUIHNDrrZp93LCvhDb2AVE6ppDe25A1hBu-w_nqPU7ZHg-AgPqVK22HCc1plXK3qsqq457Wb30l9-gixQGaWIvczR55qPYJYOOj4chAjtoZg2a4stVTZatZZSs-50IaC7eDyxZKrVLqPCR1E9pwoZauy0_OTzk3hgYyAZNrvgYvJGmIii4ND1Uo185S2vjAZXKQ4T2Rb2_WJ03rjmmAbC2cASTa1ozHzUlRJrkiwLSpVp6itmNh07-9Nz0oy6Y_mw3Y6lKppLLcGxsCqsO6tGW5a_Fm06T5X3o600gPsIzXQ3krJCUwrHfSCVgVuOTptSo0bYXtzrYxD0inF3ZNXckwEUXWdOyC3tC50g4YSmEFT8lmaAzhmbAaxxgvpKBkJDdh4zCkN6nTCQlu1sdsGjB6dUl9gDPhRJR07HK7695Mkr_l8UJIZA15mFwJTBNilqwxTnVp2-WGyjF9Q1ZmPasL3Ew3vwAwbpSYtwYAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Tuning:**
- Add `| where FailedAttempts >= 10` for noisy internet-facing honeypots with high scan volume
- Add `| where DeviceName in ("server1", "server2")` to scope to known internet-facing assets

**Why no threshold:** Same rationale as Q7 — any external failed RDP attempt is noteworthy. Add a threshold back only if the query returns excessive noise in high-traffic honeypot environments.

---

### Query 11: Successful External RDP Access (DeviceLogonEvents)

**Purpose:** Detect successful RDP logons from external (non-RFC1918) IP addresses. Critical for identifying successful breaches on internet-facing RDP endpoints and unauthorized external access. Filters out `0.0.0.0` (RDP Gateway/AVD broker sessions where source IP is stripped).

**MITRE:** T1021.001, T1133 | **Tactic:** Lateral Movement, Initial Access

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Success: {{AccountName}} from {{RemoteIP}} on {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "DeviceLogonEvents alternative to Q8. High-severity. Exclude known VPN/Bastion IPs via allowlist. For Data Lake: replace Timestamp with TimeGenerated."
-->

```kql
// Successful External RDP Access (DeviceLogonEvents)
// Platform: Both (AH uses Timestamp, Data Lake uses TimeGenerated)
// Filters: Excludes RFC1918 (internal), 0.0.0.0 (RDP Gateway/AVD broker), loopback
DeviceLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonSuccess"
| where LogonType == "RemoteInteractive"
| where isnotempty(RemoteIP)
| where RemoteIP != "0.0.0.0" and RemoteIP != "::1" and RemoteIP != "127.0.0.1"
| where not(RemoteIP startswith "10." or RemoteIP startswith "192.168."
    or RemoteIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\.")
| project Timestamp, DeviceName, AccountName, AccountDomain, RemoteIP,
    LogonType, Protocol, IsLocalAdmin, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 11 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V227aQBD9lek-GclxMJFysZSqNOSClFQoQX3BtNrYA2xj77q7axLX4d87a3AgbaOq74UHYObsmbNnZkzNJM-RReyuTBI0ZlZmcP5kUUuewe1gBP0mDN4AlyLBazVX8nyJ0poO89n3EnU1xidLBPv78O8csaRjo4zbmdJ5BB-VXYDXv4LSoIGxyNFYnhc-DLjlcM0fcJu5RImaW0zXJBcio4omospJVqYEur04C0_CY_CEXGvp-NANmjd4TtYlnX7k1X7_8wDutXpATYhMqeKeJw-x_E1tLJ_hcYEaQcg5KRNKfrWkxOvAe-Bz5YWLzhbTTxxgXBUIp6cQs4Zo41DMtrgmvoXdYq4sDp1kTgxL3MUKIymZF7byNrjRTsU2BO8c0eaqMQMu019yURT-MR72jppT4W5RKvlSDagf2ppHQX0ieDcgGqXhjfRJLwgPjwNHBvTaBebcJgtqksY5PsGHmH0Jj3pxHHjh5HDvZPrcm3Tdx8GkG047FI9Zc9FCq2-Y2Fej0bTpE02x7wZNldK--jFQORfSfyntr8W82O7DSCurEpX5MDTXKuFZP83XJwql7TBtawxTGnldZjhAk2hRuP7S4A_QOklmO_xuuDLHb2CmVQ7YLoMnldzbzGUHyAaeppoOoQngTAsrqDjQKoBIaeDErKJB2yW-18gb25SE9VSj3ZvxxMFcUZRpoShhmt6Wkpd2obT4gelWA2_YgnZhQJX2b2sBJNAId531RBhV6gSdfmGo5WRFQWsYkDs8Q23HwmbukfLqGbCZ_AjqeqdLq9Xaobpu20MRulxdb9u6WrXE_31_y_eZRnoWy6QayhshS4uGRYddnzVilzy7opMUCoPuxso7XCJdvCIfc0xFmbcen5GKudIuMZTkDG1DI5zyubAax5gspKBiRDdh47DbI9JuSOlxGB4csKnPnIW2GuBMOAKST8h6E3UbR9Q3ZKeQyFrwML0QmKWErNnLskXbryu6iulTw-ifxuoSV9PVT92rjC66BgAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Why filter `0.0.0.0`?** Windows Cloud PC, Azure Virtual Desktop, and RDP Gateway sessions route through a broker that strips the original source IP before the logon event is recorded. These appear as `RemoteIP = 0.0.0.0` and are legitimate broker-mediated sessions — not direct external RDP connections.

**Tuning:**
- Add known admin IPs to an exclusion list: `| where RemoteIP !in ("1.2.3.4", "5.6.7.8")`
- Scope to specific critical assets: `| where DeviceName in ("dc01", "sql-prod")`
- For Data Lake (90d+): replace `Timestamp` with `TimeGenerated`

---

### Query 12: External RDP Failed-Then-Success Correlation (DeviceLogonEvents)

**Purpose:** Correlate failed external RDP attempts with subsequent successful logons from the same IP — the highest-fidelity indicator of a successful external brute-force attack.

**MITRE:** T1110.001, T1021.001 | **Tactic:** Credential Access, Initial Access

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "External RDP Breach: {{RemoteIP}} brute-forced {{DeviceName}} ({{FailedAttempts}} failures then success)"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
adaptation_notes: "DeviceLogonEvents alternative to Q9. Uses `invoke ExternalFilter()` function. Thresholds (failureThreshold=3, windowTime=30m) are tunable. For Data Lake: replace Timestamp with TimeGenerated."
-->

```kql
// External RDP Failed-Then-Success (DeviceLogonEvents)
// Platform: Both (AH uses Timestamp, Data Lake uses TimeGenerated)
let timeframe = 7d;
let failureThreshold = 3;
let windowTime = 30m;
let ExternalFilter = (T:(RemoteIP:string)) {
    T
    | where isnotempty(RemoteIP)
    | where RemoteIP != "0.0.0.0" and RemoteIP != "::1" and RemoteIP != "127.0.0.1"
    | where not(RemoteIP startswith "10." or RemoteIP startswith "192.168."
        or RemoteIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\.")
};
let Failed = DeviceLogonEvents
    | where Timestamp > ago(timeframe)
    | where ActionType == "LogonFailed"
    | where LogonType in ("RemoteInteractive", "Network")
    | invoke ExternalFilter()
    | summarize
        FailedAttempts = count(),
        FailedAccounts = make_set(AccountName, 5),
        FirstFailure = min(Timestamp),
        LastFailure = max(Timestamp)
        by RemoteIP, DeviceName;
let Success = DeviceLogonEvents
    | where Timestamp > ago(timeframe)
    | where ActionType == "LogonSuccess"
    | where LogonType in ("RemoteInteractive", "Network")
    | invoke ExternalFilter()
    | project SuccessTime = Timestamp, DeviceName, DeviceId, ReportId,
        SuccessAccount = AccountName, RemoteIP, IsLocalAdmin;
Failed
| where FailedAttempts >= failureThreshold
| join kind=inner Success on RemoteIP, DeviceName
| where SuccessTime between (FirstFailure .. (LastFailure + windowTime))
| project Timestamp = SuccessTime, ReportId, DeviceId, RemoteIP, DeviceName, FailedAttempts, FailedAccounts,
    FirstFailure, LastFailure, SuccessTime, SuccessAccount, IsLocalAdmin
| order by FailedAttempts desc
```

**Detection Wizard:** [Open Query 12 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVUW_bNhD-K5yeZEx2JXdLWw8p5tZNayAtglZvUVYw0tliI5EeSdnxXP_3fpIlWbIz7GkDJj-Y4B2_u_u-43HnSJ6TM3HePVrSkmfs8-yGXXGRUTIMU5LDL0UckzHsrdKaMm6Fksyd0VrEdK2WSr5bk7Rm4HjOnwXpbUiPFnDPnrF_RHwCJZI4eIMoC6XzCXujbMrc6QdWGDIsFDkZy_OVx2bccnbNH-hoeU-SNLeUACQjyxaIWGgKU00mVVnCLtnz3w6mjZCJ2pSHyk0_r7ebhK9EhgVMbjhxP1OuLM1vJsZqIZeDAdtFkuELD3_f2SYlTUwYCb98ZbftkUHfo9lmP12yyPFH1S9yGJfJiW0yCZ7cD8YvqlOw9qERuo3KQJG2ZiNAHY74I0Apzf7G_Go8Ci5ejhrA8us659zGKQjWtKRH9nvk_BG8GEfRyA1uL4av7r6Pb_3y7_mtH9wNsB85KHpf83nQHDye6XxCnVxCV_TVVwtJ3AF7zfhSuUF6QuA0Lp3C7QqylXRUgIcgp4RUpspToFsjpy5IQlcOlDVFjgeET2Q3Sj9UWR-OC7lW6Kp-K7it2RR5zrX4i450HRKY2kp8g2pjVUjrDrwzl7iylC45OverIevWe59wBz32a--M0MZeHXq4PCGk2_Z_1--a99z4Y8ft6HW_bTX1ajnKmLVQzYX8d5Wqo_xXUq20-kZxW1x927szpKWhWc8TDzStlLZYHcmrEWqtANJT7cjr3FyrmGfTBGKB2bozZVPoSaO8vjwbUaXvNwUaHjCgLoXEQGu1wdR9SsEjfLfOe5BFBDp7XTQaMbfbLj93BuFgUCI1nLUsodgOboedHmPnaXkn1Xond6Bmt5ue121lrx-2r0CfaTw8ushoRibWYlX2HZ6f5rGiimMMIeo-RrzRoJqCprg3hLcL0ppDnEWRsaxsS8MWWuXMpsQMqmKYiFEx9oNfqq1ULDEb7XAhEsqE3aIjExFziwGqFox30drw97qwNMTrFlOZBo8fRiiAZ6RtKGx29hK_0cTjdMJ2u4bm_b4LksBypB02d7frU4-9us9MmbVs0ho0cf_XzC10lUC8ncuPQsLDOJML33NEOT_WPPugCo2tYOTX1X6hNWmERKk5JaLIGxreoual0qVhLoUVaK8qCdhzYXFLKU6lQDDA3TphEOBp9f0A5jDwx0G1vvMckAH0GS1ECQIi4L2rd8spB_iPUFRIchrneXIlKEvguXOaawW3drlHOWZq8F44E6sL2t_tfwD1kkNbtwkAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Tuning:**
- `failureThreshold`: Minimum failed attempts before flagging (default: 3)
- `windowTime`: Time window after last failure to check for success (default: 30m)
- For Data Lake: replace `Timestamp` with `TimeGenerated`

---

## Version History

- **v1.0 (2026-01-28):** Initial query collection created
  - 6 core detection queries
  - Tested against Microsoft Sentinel SecurityEvent table
- **v1.1 (2026-04-11):** Added DeviceLogonEvents (MDE) queries
  - Query 10: External RDP brute-force detection
  - Query 11: Successful external RDP access (with 0.0.0.0 RDP Gateway filter)
  - Query 12: External RDP failed-then-success correlation
  - Validated against live DeviceLogonEvents data (180d lookback)
  - All queries validated for syntax and performance
- **v1.2 (2026-04-11):** Restructured file into Parts A/B/C + NLA fix + external SecurityEvent queries
  - Fixed NLA LogonType pitfall across all queries (LogonType 3 for failed RDP via NLA)
  - Added Part B: External RDP brute-force via SecurityEvent (Q7–Q9) — mirrors Part A patterns for internet-facing devices
  - Restructured overview with scenario selection table for LLM agents
  - Renumbered DeviceLogonEvents queries to Q10–Q12 (Part C)

---

## Support & Feedback

For questions, improvements, or additional use cases, please update this document or consult your security operations team.
