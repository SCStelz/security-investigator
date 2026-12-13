# Perception Recon Agent — Pre-flight, Candidate and Verification Queries

**Created:** 2026-12-13  
**Platform:** Microsoft Defender XDR  
**Tables:** ExposureGraphNodes, ExposureGraphEdges, DeviceInfo  
**Keywords:** Perception, Recon Agent, reconnaissance, Identify attack paths, Assess identity risks, assess-identity-risk, run-reconnaissance, managed identity, user-assigned managed identity, service principal, role assignment, blast radius, can authenticate as, has role on, authorization_denied, agent access, pre-flight, internet-facing, shortlist  
**MITRE:** T1078.004, T1098.003, T1552.005, T1021, TA0004, TA0008  
**Domains:** cloud, exposure, perception  
**Timeframe:** Point-in-time (Exposure Graph snapshot; DeviceInfo latest record)

---

## 📋 Overview

Read-only helpers for the `perception-identify-attack-paths` and `perception-assess-identity-risk` skills. All run in **Advanced Hunting** (`RunAdvancedHuntingQuery`, parameter `kqlQuery`); none exist in the Sentinel Data Lake. They answer four questions around a Recon Agent run:

1. **Before a run:** can the Recon Agent even read the subscription? (Q1) Which identities or resources are worth choosing? (Q2, Q5, Q6)
2. **After a run:** does the graph agree with what Perception reported about an identity's access and the resources that can use it? (Q3, Q4)

**Replace placeholders** (`<subscription-id>`, `<managed-identity-arm-id>`) before running. Values are never committed.

**Graph facts these queries rely on** (verified on a live tenant):
- Azure RBAC edges (`has role on`, `has permissions to`) carry `EdgeProperties.rawData.permissions.roles[]` with `name` and `roleAssignmentId`; the **scope** is the part of `roleAssignmentId` before `/providers/Microsoft.Authorization/`.
- Entra edges (target label `Microsoft Entra OAuth App`) carry `EdgeProperties.rawData.roles.rolePermissions[].roleValue` and **no** `roleAssignmentId`. A query that reads only the Azure shape shows such an identity as "no roles".
- `can authenticate as` (resource → managed identity) is **missing for some resource types** (Automation accounts, Container Apps, Arc machines and others). Absence of this edge is not proof that nothing uses the identity.
- A user-assigned identity is the only kind the *Assess identity risks* playbook accepts. In the graph its `alternativeNames` contains an ARM ID with `userAssignedIdentities`; system-assigned identities carry the owner resource's ARM ID instead.
- Resolve node IDs first, then filter edges with `in (ids)`. A direct join of the 6 M-row edge table against a computed node set was pre-empted by the Advanced Hunting CPU limit.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Recon Agent access on a subscription](#query-1-recon-agent-access-on-a-subscription) | Investigation | `ExposureGraphEdges` + `ExposureGraphNodes` |
| 2 | [User-assigned managed identity picker](#query-2-user-assigned-managed-identity-picker) | Investigation | `ExposureGraphEdges` + `ExposureGraphNodes` |
| 3 | [Identity reach: roles and scope level](#query-3-identity-reach-roles-and-scope-level) | Investigation | `ExposureGraphEdges` + `ExposureGraphNodes` |
| 4 | [Resources that can use an identity](#query-4-resources-that-can-use-an-identity) | Investigation | `DeviceInfo` + multi |
| 5 | [Shortlist: resources by reach through their identity](#query-5-shortlist-resources-by-reach-through-their-identity) | Investigation | `ExposureGraphEdges` + `ExposureGraphNodes` |
| 6 | [Shortlist: internet-facing or high-exposure devices](#query-6-shortlist-internet-facing-or-high-exposure-devices) | Investigation | `DeviceInfo` |


## Query 1: Recon Agent access on a subscription

**Purpose:** Pre-flight. Microsoft documents four subscription-scope roles the Recon Agent needs (Reader, Key Vault Reader, Log Analytics Reader, Security Reader). Without them a run still "succeeds" but its report says collection was `authorization_denied` and nothing could be established. Returns one row.

**Reading it:** `AgentFound = false` means no service principal named `Recon Agent…` is in the graph, so the check cannot say anything. `Missing` non-empty means a run on this subscription will be coverage-limited. The graph is a snapshot and can lag a recent role grant, so treat a miss as a strong warning, not a block.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; not event-driven. Posture pre-flight for a Perception run, not a detection."
-->
```kql
let subId = tolower("<subscription-id>");
let required = dynamic(["Reader", "Key Vault Reader", "Log Analytics Reader", "Security Reader"]);
let agentIds = toscalar(ExposureGraphNodes
    | where NodeLabel == "serviceprincipal"
    | where tostring(NodeProperties.rawData.accountDisplayName) startswith "Recon Agent"
    | summarize make_set(NodeId));
let held = toscalar(ExposureGraphEdges
    | where SourceNodeId in (agentIds) and EdgeLabel == "has role on" and TargetNodeLabel == "subscriptions"
    | mv-expand Role = parse_json(tostring(EdgeProperties.rawData.permissions.roles))
    | where tolower(tostring(split(tostring(Role.roleAssignmentId), "/")[2])) == subId
    | summarize make_set(tostring(Role.name)));
let heldSet = iff(isnull(held), dynamic([]), held);
print SubscriptionId = subId,
    AgentFound = array_length(agentIds) > 0,
    RolesHeld = heldSet,
    Missing = set_difference(required, heldSet)
| extend AgentHasAllFour = AgentFound and array_length(Missing) == 0
```

---

## Query 2: User-assigned managed identity picker

**Purpose:** *Assess identity risks* accepts only a user-assigned managed identity. Lists the top 10 by how many targets they hold a role on, with the number of resources that can authenticate as each. A high-reach identity with no attached resource (for example a deployment or pipeline identity) is as interesting as an attached one.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; candidate ranking for a Perception run, not a detection."
-->
```kql
let uami = ExposureGraphNodes
    | where NodeLabel == "managedidentity"
    | where tolower(tostring(NodeProperties.rawData.alternativeNames)) has "userassignedidentities"
    | mv-expand Alt = parse_json(tostring(NodeProperties.rawData.alternativeNames))
    | where tostring(Alt) startswith "/subscriptions/"
    | project MiNodeId = NodeId, MiName = tostring(NodeProperties.rawData.accountDisplayName), ArmId = tostring(Alt);
let ids = toscalar(uami | summarize make_set(MiNodeId));
let outbound = ExposureGraphEdges
    | where SourceNodeId in (ids) and EdgeLabel in ("has role on", "has permissions to")
    | summarize Targets = dcount(TargetNodeId), TargetKinds = dcount(TargetNodeLabel) by SourceNodeId;
let inbound = ExposureGraphEdges
    | where TargetNodeId in (ids) and EdgeLabel == "can authenticate as"
    | summarize AttachedResources = dcount(SourceNodeId) by TargetNodeId;
uami
| join kind=leftouter outbound on $left.MiNodeId == $right.SourceNodeId
| join kind=leftouter inbound on $left.MiNodeId == $right.TargetNodeId
| project MiName, SubscriptionId = tostring(split(ArmId, "/")[2]), ArmId, Targets = coalesce(Targets, 0), TargetKinds = coalesce(TargetKinds, 0), AttachedResources = coalesce(AttachedResources, 0)
| order by Targets desc, AttachedResources desc
| take 10
```

---

## Query 3: Identity reach: roles and scope level

**Purpose:** Verify what a Recon report says an identity can do. Summarizes the roles a managed identity holds, split by edge shape (`azure` or `entra`) and scope level, with the number of distinct targets. Scope comes from the role assignment ID, not from a scope property.

**Reading it:** `subscription` or `managementGroup` scope with a control role is the headline signal. `entra` rows are Entra-side roles (for example Owner on app registrations). No rows means the graph holds no role edge for the identity (compare with the report's own statement).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; verification of an identity's access after a Perception run, not a detection."
-->
```kql
let miArmId = tolower("<managed-identity-arm-id>");
let miId = toscalar(ExposureGraphNodes
    | where NodeLabel == "managedidentity"
    | mv-expand Alt = parse_json(tostring(NodeProperties.rawData.alternativeNames))
    | where tolower(tostring(Alt)) == miArmId
    | project NodeId | take 1);
ExposureGraphEdges
| where SourceNodeId == miId and EdgeLabel in ("has role on", "has permissions to")
| extend AzureRoles = parse_json(tostring(EdgeProperties.rawData.permissions.roles)), EntraRoles = parse_json(tostring(EdgeProperties.rawData.roles.rolePermissions))
| extend Roles = iff(array_length(AzureRoles) > 0, AzureRoles, EntraRoles), Shape = iff(array_length(AzureRoles) > 0, "azure", iff(array_length(EntraRoles) > 0, "entra", "none"))
| mv-expand Role = Roles
| extend RoleName = tostring(coalesce(Role.name, Role.displayName, Role.roleValue)), Scope = tostring(split(tostring(Role.roleAssignmentId), "/providers/Microsoft.Authorization")[0])
| extend ScopeLevel = case(Shape == "entra", "entra", Scope matches regex @"^/subscriptions/[^/]+$", "subscription", Scope matches regex @"(?i)^/providers/Microsoft\.Management/managementGroups/", "managementGroup", Scope matches regex @"(?i)/resourceGroups/[^/]+$", "resourceGroup", isnotempty(Scope), "resource", "unknown")
| summarize Edges = count(), Targets = dcount(TargetNodeId) by Shape, RoleName, ScopeLevel
| order by Targets desc
| take 15
```

---

## Query 4: Resources that can use an identity

**Purpose:** The inbound side Perception does not model (its runs assume the identity is already compromised). Lists the resources that can authenticate as a managed identity, with the Defender exposure view of any that are devices.

**Reading it:** `InternetFacing = 1` or `ExposureLevel = High` on an attached VM means an attacker has a realistic route to the identity. Missing rows do not prove the identity is unused (see the missing-edge note above).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot joined to DeviceInfo; verification of identity exposure after a Perception run, not a detection."
-->
```kql
let miArmId = tolower("<managed-identity-arm-id>");
let miId = toscalar(ExposureGraphNodes
    | where NodeLabel == "managedidentity"
    | mv-expand Alt = parse_json(tostring(NodeProperties.rawData.alternativeNames))
    | where tolower(tostring(Alt)) == miArmId
    | project NodeId | take 1);
let attached = ExposureGraphEdges
    | where TargetNodeId == miId and EdgeLabel == "can authenticate as"
    | project ResourceName = SourceNodeName, ResourceType = SourceNodeLabel, ResourceKey = tolower(SourceNodeName);
let devs = DeviceInfo
    | summarize arg_max(Timestamp, *) by DeviceId
    | project DeviceKey = tolower(tostring(split(DeviceName, ".")[0])), InternetFacing = IsInternetFacing, ExposureLevel, OSPlatform;
attached
| join kind=leftouter devs on $left.ResourceKey == $right.DeviceKey
| project ResourceName, ResourceType, InternetFacing, ExposureLevel, OSPlatform
```

---

## Query 5: Shortlist: resources by reach through their identity

**Purpose:** Helps a human answer the portal's *which starting points?* prompt for *Identify attack paths* (a run analyzes only what is selected, and cost rises with the number of starts). Ranks resources in one subscription by how many targets the managed identity they can authenticate as holds a role on. Top 10.

**Limit:** only resources with a `can authenticate as` edge appear. Automation accounts and several other types lack the edge; add them by hand when the portal lists them as candidates.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Exposure Graph snapshot data; candidate ranking for a Perception run, not a detection."
-->
```kql
let subId = tolower("<subscription-id>");
let mis = ExposureGraphNodes
    | where NodeLabel == "managedidentity"
    | mv-expand Alt = parse_json(tostring(NodeProperties.rawData.alternativeNames))
    | where tolower(tostring(Alt)) startswith strcat("/subscriptions/", subId, "/")
    | project MiNodeId = NodeId, MiName = tostring(NodeProperties.rawData.accountDisplayName);
let ids = toscalar(mis | summarize make_set(MiNodeId));
let reach = ExposureGraphEdges
    | where SourceNodeId in (ids) and EdgeLabel in ("has role on", "has permissions to")
    | summarize Targets = dcount(TargetNodeId) by ReachNodeId = SourceNodeId;
ExposureGraphEdges
| where TargetNodeId in (ids) and EdgeLabel == "can authenticate as"
| project Resource = SourceNodeName, ResourceType = SourceNodeLabel, MiNodeId = TargetNodeId
| join kind=inner mis on MiNodeId
| join kind=inner reach on $left.MiNodeId == $right.ReachNodeId
| project Resource, ResourceType, Identity = MiName, Targets
| order by Targets desc
| take 10
```

---

## Query 6: Shortlist: internet-facing or high-exposure devices

**Purpose:** The other half of the starting-point shortlist: devices Defender sees as internet-facing (`IsInternetFacing`, set from external scans or observed inbound connections) or at High exposure. `InternetReason` explains why (for example `PublicScan`). Top 10.

**Limit:** `IsInternetFacing` is null for devices Defender has no signal on; null is not "not exposed". A public IP alone is not internet reachability: Perception's own VM paths say effective network security group rules were not evaluated.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Latest-state DeviceInfo ranking for a Perception run shortlist, not a detection."
-->
```kql
DeviceInfo
| summarize arg_max(Timestamp, *) by DeviceId
| where IsInternetFacing == 1 or ExposureLevel in~ ("High", "Critical")
| extend InternetReason = tostring(parse_json(tostring(AdditionalFields)).InternetFacingReason)
| project DeviceName, OSPlatform, IsInternetFacing, ExposureLevel, InternetReason, CloudPlatforms = tostring(CloudPlatforms)
| order by IsInternetFacing desc, ExposureLevel asc
| take 10
```

---

## Related

- Skills: `perception-identify-attack-paths`, `perception-assess-identity-risk`; shared rules in `.github/skills/perception-shared/REFERENCE.md` §11.
- Exposure Graph query library: `queries/cloud/exposure_graph_attack_paths.md`.
