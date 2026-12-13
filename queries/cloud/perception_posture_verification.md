# Perception Posture Plan — Theme Re-Test Queries

**Created:** 2026-12-13  
**Platform:** Microsoft Defender XDR  
**Tables:** ExposureGraphNodes, AgentsInfo, IdentityInfo  
**Keywords:** Perception, Plan for posture remediation, prioritize-posture, Posture Prioritization Agent, posture, internet exposure, management ports, RDP, SSH, storage account, sensitive data, exposed to internet, AI agents, compromised owner, published agent, creatorId, confirmedCompromised  
**MITRE:** T1133, T1078, T1530, T1098, TA0001, TA0006  
**Domains:** cloud, exposure, identity, perception  
**Timeframe:** Point-in-time (Exposure Graph snapshot; latest `AgentsInfo` / `IdentityInfo` record)

---

## 📋 Overview

Free, read-only re-tests for the recurring themes in a Perception *Plan for posture remediation* report (`perception-plan-posture-remediation`, REFERENCE §12). Each answers "is this condition visible in this repo's own data?" so a Perception risk can be tagged `[verified: …]`, and a condition that disappears can be confirmed gone. They are **Advanced Hunting only** (`RunAdvancedHuntingQuery`, parameter `kqlQuery`). They never replace Perception's ranking: its recommendations come from Microsoft Defender exposure data (MDE, MDC, AI workloads) and use asset and recommendation context these queries do not see, so **counts will differ and a difference is not an error** (seen: 16 sensitive internet-exposed storage accounts here vs "nine reachable storage accounts containing sensitive data" in the report; 18 published agents created by confirmed-compromised users vs 7 to 8 agents in the report).

**Graph facts these queries rely on** (verified on a live tenant):
- Storage and VM nodes carry `rawData.exposedToInternet`, an object with `effectiveRules[]` (`sourceCidr`, `destinationPortRanges`, `protocolRanges`), `exposureWidth` (`high` or `low`) and `trustedExposure`. `containsSensitiveData` is present on storage accounts that hold data classified as sensitive.
- `AgentsInfo` holds the agent creator and published state in `RawAgentInfo` (`creatorId`, `publishedStatus`, `allowForAllUsers`); the creator GUID joins `IdentityInfo.AccountObjectId`. `IdentityInfo.RiskStatus` carries the Identity Protection state (`ConfirmedCompromised`, `AtRisk`). A creator is **not necessarily the current owner**.
- The Exposure Graph is a snapshot that lags live Azure; label results "graph snapshot" unless re-verified.

---

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Internet-exposed VMs with management ports](#query-1-internet-exposed-vms-with-management-ports) | Investigation | `ExposureGraphNodes` |
| 2 | [Sensitive storage exposed to the internet](#query-2-sensitive-storage-exposed-to-the-internet) | Investigation | `ExposureGraphNodes` |
| 3 | [Published AI agents created by compromised users](#query-3-published-ai-agents-created-by-compromised-users) | Investigation | `AgentsInfo` + multi |


## Query 1: Internet-exposed VMs with management ports

**Purpose:** Re-tests the "internet-facing VM management access" theme. One row: how many VMs the graph marks as internet-exposed, how many of them accept a management port (22, 3389, 5985, 5986, or any port) from any IP, and examples.

**Reading it:** `MgmtFromAnyIP` greater than 0 supports the theme. The port match is a token match on the rule's port list: a custom port range that contains 3389 but is written as a range is not matched, so a low count is not proof of safety. Confirm effective network security group rules in Azure before changing anything (portal path only).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; not event-driven. Posture theme re-test for a Perception report, not a detection."
-->
```kql
ExposureGraphNodes
| where NodeLabel == "microsoft.compute/virtualmachines"
| extend p = parse_json(tostring(NodeProperties.rawData))
| where isnotnull(p.exposedToInternet)
| extend ex = parse_json(tostring(p.exposedToInternet))
| mv-expand Rule = ex.effectiveRules
| extend Ports = tostring(Rule.destinationPortRanges), AnySource = tostring(Rule.sourceCidr) has "0.0.0.0/0"
| extend MgmtPort = Ports has_any ("22", "3389", "5985", "5986", "\"*\"", "0-65535")
| summarize ExposedVMs = dcount(NodeName), MgmtFromAnyIP = dcountif(NodeName, MgmtPort and AnySource), Examples = make_set_if(NodeName, MgmtPort and AnySource, 5)
```

---

## Query 2: Sensitive storage exposed to the internet

**Purpose:** Re-tests the "reachable sensitive storage" theme (network access or shared-key gaps). One row: storage accounts the graph classes as holding sensitive data and exposed to the internet, how many accept any source IP (`0.0.0.0/0`), the split by exposure width, and examples.

**Reading it:** `OpenToAnyIP` is the sharp number; `WidthLow` rows are restricted to a few source addresses. The graph does not carry the shared-key setting here, so check `allowSharedKeyAccess` in Azure (Azure portal → the storage account → Configuration) before reporting that part of the theme.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; not event-driven. Posture theme re-test for a Perception report, not a detection."
-->
```kql
ExposureGraphNodes
| where NodeLabel == "microsoft.storage/storageaccounts"
| extend p = parse_json(tostring(NodeProperties.rawData))
| where isnotnull(p.containsSensitiveData) and isnotnull(p.exposedToInternet)
| extend ex = parse_json(tostring(p.exposedToInternet))
| extend Width = tostring(ex.exposureWidth), OpenToAll = tostring(ex.effectiveRules) has "0.0.0.0/0", Trusted = tobool(ex.trustedExposure)
| summarize SensitiveExposed = count(), OpenToAnyIP = countif(OpenToAll), WidthHigh = countif(Width == "high"), WidthLow = countif(Width == "low"), Examples = make_set(NodeName, 4)
```

---

## Query 3: Published AI agents created by compromised users

**Purpose:** Re-tests the "compromised owners can place published AI agents at risk" theme. Counts agents by published state whose **creator** has `ConfirmedCompromised` in Identity Protection, with how many are broadly accessible (`allowForAllUsers`).

**Reading it:** Perception's recommendation concerns the agent's **owner**, which can differ from the creator, so expect different counts (and a `Draft` row that Perception may not count as published). Treat a difference as a finding to explain, not a disagreement to resolve. Route follow-up to `ai-agent-posture`; blocking an agent is a portal action (Defender → Exposure Management recommendation, or the agent platform's admin center), never a command.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Latest-state AgentsInfo joined to IdentityInfo; posture theme re-test for a Perception report, not an event detection."
-->
```kql
let agents = AgentsInfo
    | summarize arg_max(Timestamp, *) by AgentId
    | where LifecycleStatus != "Deleted"
    | extend Creator = tostring(RawAgentInfo.creatorId), Broad = tostring(RawAgentInfo.allowForAllUsers) == "true", Pub = tostring(RawAgentInfo.publishedStatus)
    | where isnotempty(Creator);
let comp = IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountObjectId
    | where RiskStatus =~ "confirmedCompromised"
    | project AccountObjectId;
agents
| join kind=inner comp on $left.Creator == $right.AccountObjectId
| summarize Agents = count(), Creators = dcount(Creator), BroadlyAccessible = countif(Broad) by Pub
```

---

## Related

- Skill: `perception-plan-posture-remediation`; shared rules in `.github/skills/perception-shared/REFERENCE.md` §12.
- Other themes route to existing skills: credentials in repositories or AI instructions → `ai-agent-posture` / `app-registration-posture`; Kubernetes API access and pipelines → Azure Resource Graph or the portal; vulnerable nodes → `exposure-investigation`; internet-facing devices → `queries/cloud/perception_recon_verification.md` Query 6.
