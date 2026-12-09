# Privileged Account Creation & Escalation Detection

**Created:** 2026-09-03
**Platform:** Microsoft Defender XDR
**Tables:** IdentityInfo, AuditLogs, IdentityDirectoryEvents
**Keywords:** privileged account, Global Administrator, Domain Admins, Enterprise Admins, Schema Admins, Defender for Identity, MDI, sensitive account, honeytoken, PIM, role assignment, privilege escalation, AssignedRoles, GroupMembership, Tags, on-prem, hybrid
**MITRE:** T1078.002, T1078.003, T1098, T1098.003, T1136.001, T1136.002
**Domains:** identity
**Timeframe:** Detection window 1d (recent) vs 14d (baseline), configurable

---

## Overview

This file covers two complementary detection angles for "a new privileged account appeared, or an existing account gained privilege it didn't have before":

1. **Cloud (Entra ID) roles** — `AuditLogs` for the real-time granting event + `IdentityInfo.AssignedRoles` for baseline/current-state comparison.
2. **On-prem / Hybrid (Active Directory via Defender for Identity)** — `IdentityInfo.GroupMembership` for explicit privileged AD group names (Domain Admins, Enterprise Admins, Schema Admins, etc.) + `IdentityInfo.Tags` for MDI's own computed `Sensitive`/`Privileged Account`/`Honeytoken` flags, which is the more robust signal because MDI resolves **nested/effective group membership** automatically (an account added to a group that is itself a member of Domain Admins will still get flagged, without needing to enumerate every nested group name yourself).

**Design pattern used throughout:** every "new privileged account" query is a **baseline-diff**, not a point-in-time snapshot — it compares a "current" window (last 1d) against a "baseline" window (the preceding ~14d) for the *same account*, and only fires when the account had **zero** privileged signal in the baseline but **has one now**. This is what actually satisfies "wasn't privileged before, is now" rather than just listing all privileged accounts every run.

**Recommended pairing:** Query 1 (event-driven, fast) gives you the *who/when/what role* the moment it happens; Query 2 and Query 4 (snapshot-diff) give you a *corroborating baseline check*; Query 3 combines both for the highest-confidence single detection. Query 5 is the on-prem/hybrid equivalent of Query 2, using MDI's own privilege classification instead of a hardcoded group list.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Real-Time Entra Privileged Role Assignment (Event-Driven)](#query-1-real-time-entra-privileged-role-assignment-event-driven) | Investigation | `AuditLogs` |
| 2 | [Entra Role Snapshot-Diff — Newly Privileged Account (No Real-Time E...](#query-2-entra-role-snapshot-diff--newly-privileged-account-no-real-time-event-required) | Investigation | `IdentityInfo` |
| 3 | [Corroborated Detection — First-Time Privileged Role Grant (Event + ...](#query-3-corroborated-detection--first-time-privileged-role-grant-event--baseline) | Dashboard | `AuditLogs` + `IdentityInfo` |
| 4 | [On-Prem / Hybrid — Explicit Privileged AD Group Membership](#query-4-on-prem--hybrid--explicit-privileged-ad-group-membership) | Investigation | `IdentityInfo` |
| 5 | [On-Prem / Hybrid — Newly MDI-Flagged Sensitive/Privileged Account (...](#query-5-on-prem--hybrid--newly-mdi-flagged-sensitiveprivileged-account-nested-membership-included) | Investigation | `IdentityInfo` |
| 6 | [PIM Eligibility Grant — Early Warning Before Activation (Bonus)](#query-6-pim-eligibility-grant--early-warning-before-activation-bonus) | Investigation | `AuditLogs` |


## Query 1: Real-Time Entra Privileged Role Assignment (Event-Driven)

🔴 **Fires the moment a Tier-0/Tier-1 Entra directory role is granted** — via `AuditLogs "Add member to role"`. This is the fastest signal (works whether the grant is a standing/permanent assignment or a PIM activation) but on its own **cannot tell you if this is the account's first time holding a privileged role** — see Query 3 for the corroborated version. Tested live against this tenant: correctly surfaced routine PIM activations by known admins, alongside one activation for an account with no prior high-privilege history.

**Tool:** `RunAdvancedHuntingQuery`

```kql
let CriticalRoles = dynamic([
  "Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
  "Security Administrator", "Application Administrator", "Cloud Application Administrator",
  "Exchange Administrator", "SharePoint Administrator", "Intune Administrator",
  "Conditional Access Administrator", "User Administrator"
]);
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Add member to role"
| where Result == "success"
| extend Target = TargetResources[0]
| extend TargetUpn = tostring(Target.userPrincipalName)
| extend TargetObjectId = tostring(Target.id)
| extend ModProps = Target.modifiedProperties
| mv-expand Prop = ModProps
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim(@'"', tostring(Prop.newValue))
| where RoleName in (CriticalRoles)
| extend Actor = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend ActorApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend EffectiveActor = iff(isnotempty(Actor), Actor, ActorApp)
| project TimeGenerated, TargetUpn, TargetObjectId, RoleName, EffectiveActor, Result
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_iRhD-V0Z-CUiGJNeqD1elKk3SK1JzRxPSlzg6bewxbGrvurtrCEf53_uNDYQQLlWlPlZCAmZn5pv55sfuMjKq5Oh9dM2q6I11yXRpglM0cnqmC55wRte2YBp4ryemZBOocznDV-8CGmy6URz9WbNbjPkpwE_Bgc6dDjpVhRh6OqNsARCddu4SQ5REHwr7oAoaZKU22gMsWJdEMU5egb6pMqjDFIEAKWhrXim3YDec1ghnccjXoKqKr1nj-LywNVDeUGohLp_SqTKTg-HeTJXjkdWg7cDp0ITa8FfcnluTaYEVrtKUvT_k4taz25cn5r77fWIGNex_tROfmL9oPmXHpBGmF5-fA0rd6dIPpCa2czrtPut8qtg16X5EZ9DZmRCVZVRy-QCoYMmhNAKyMbhmXxeh1fR1E2l7jI5gk9FYuQm64mz9A-q2dtC6O7l_pXVbGSgGi1wQa6cV9mskicKbVFeqkLC6rww_PTxyGobZAWud7apf2WzkbOW38fRLm-lccyNmFzQ3hJWzHj9VChYih_bG8DnxLZDI-5n2VaEWTXgtGdLD_Ytn8QtW5LBlmOCk7Px4lERH8Z5Pw_PfVVFzd6c-W0NtqPNi1HbTHKRohV0yKuU8f3701nS2sqGBtQqc_bTodhuW36a6cYqB-Hd-VfWSnB2Hl3mOqmGPbMLVed7R3tjAZRUWnUbcjVvgeIvfuKiclZKTLK0PbKRpOYuf-yje64x4y1y8hxuvWxirzNUFX7BPna5kBLDQzlVIp1hjPMOSo4lTGGWbkwIuu97JcfN1ut6aMhrUObTgYnpzucV0eFHFxCHtd6XWhpXrOVnTMrsxRGmBCTcTGg2vSEk6zdh6LOh9WpPo6qYHtSSiHALPRd5DoWc65V3LLkm_Z9rB-hizUCojC19td_8h31jCNK2hSkoip9vRx24fVKoCwzTWoZDrZSf5HaaSJImWy01ZViv531IMPWya5XJbzdVq4_L_8vwn5ckd49426WJorrSpA_vo_XcncYSrCsiq-AVLGqLT_sma9xuhGAyA9JIzXZebgqAEPLFODkbsPLiBW8ZpqYPjMadTowEFZ3f3mDBObYlgM84QoqQlVbQm165sgm1rOFeeFC546_QXlGSmFa1vWaSiJty8RJCgosymtfyDljD9WOOCy9c3dp-G-f6SwbLPESblzpY7t45QK_BNj2hPh7pEAP-hT5CxkpLQVE-m2FHaNl2T1O9OTr8lYTBf0FyHaQOmmog20KG9KFWa2lqym2Op0QOjJaBZFHYu3SSKHlesvEcwIqnFC8jU3Mery3rfwzCkf-BSV9r4QL_Jy4zeHX8jqp6RWA4HyA6fFr-BOgIb2vnQkxJL0JsMhQxpFnlmhcUF59rodc3ulmvpeFHJhMtDZKs5zH7WXGRQW0ZoOBxviY5W6DGP5yTjuRhczav71d8ZgEkXhgoAAA) — prefilled every 1 h rule (adapted: time window ago(1d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Purpose:** Catches every grant of a Tier-0/Tier-1 Entra role (Global Administrator, Privileged Role Administrator, Security Administrator, etc.) in near-real-time, including PIM activations (`EffectiveActor = "MS-PIM"` for self-service activations) and direct/permanent assignments (`EffectiveActor` = the human admin UPN).

**Tuning notes:**
- `RoleName` is extracted from `TargetResources[0].modifiedProperties` where `displayName == "Role.DisplayName"` — this is the only reliable extraction path; do not assume array position is fixed.
- `EffectiveActor = "MS-PIM"` means a **self-service PIM activation** by the target account itself (temporary, expires) — much lower risk than a **different** actor granting a **permanent** assignment to someone else. Always check whether `EffectiveActor` equals the target or is a distinct admin.
- Extend `CriticalRoles` with any tenant-specific Tier-0 roles (e.g., `Hybrid Identity Administrator`, `Partner Tier2 Support`).

**Verdict logic:**
- 🔴 Escalate: `EffectiveActor` ≠ `TargetUpn` AND role is `Global Administrator`/`Privileged Role Administrator` AND the grant is a **permanent** assignment (not a PIM activation)
- 🟠 Investigate: Any grant where `TargetUpn` has no prior PIM-eligibility or standing privileged role (cross-check Query 2/3)
- 🟡 Monitor: Routine PIM self-activation by an already-known/documented admin
- ✅ Clear: 0 results

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Privileged Entra role \"{{RoleName}}\" granted to {{TargetUpn}}"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: TargetUpn
recommendedActions: "Confirm the grant was authorized via change management or a documented PIM justification. If EffectiveActor differs from TargetUpn and the role is Global Administrator or Privileged Role Administrator, treat as high priority — verify with the actor and the target account owner before allowing the session to continue. Cross-check against Query 2/3 to see if this is the account's first-ever privileged role."
adaptation_notes: "Remove mv-expand if CD row-level constraints reject it in testing; pre-flatten RoleName via a scalar extraction instead. Add DeviceName/TimeGenerated per mandatory CD columns at deployment time."
-->

## Query 2: Entra Role Snapshot-Diff — Newly Privileged Account (No Real-Time Event Required)

🔴 **Baseline-diff detector** — flags any Entra identity that currently holds a Tier-0/Tier-1 role but held **none** of those roles in the preceding baseline window. Useful as a safety net if `AuditLogs` role-grant events are missed, delayed, or the grant happened via a path other than `"Add member to role"` (e.g., group-based role assignment). Tested live against this tenant and correctly surfaced a real newly-privileged account with 0 prior critical roles in the 14-day baseline.

**Tool:** `RunAdvancedHuntingQuery`

```kql
let CriticalRoles = dynamic([
  "Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
  "Security Administrator", "Application Administrator", "Cloud Application Administrator",
  "Exchange Administrator", "SharePoint Administrator", "Intune Administrator",
  "Conditional Access Administrator", "User Administrator"
]);
let Current = IdentityInfo
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, AssignedRoles) by AccountObjectId
| extend CurrentRoles = parse_json(tostring(AssignedRoles))
| extend CurrentCritical = set_intersect(CurrentRoles, CriticalRoles)
| where array_length(CurrentCritical) > 0;
let Baseline = IdentityInfo
| where Timestamp between (ago(14d) .. ago(1d))
| summarize arg_max(Timestamp, AssignedRoles) by AccountObjectId
| extend BaselineRoles = parse_json(tostring(AssignedRoles))
| extend BaselineCritical = set_intersect(BaselineRoles, CriticalRoles)
| project AccountObjectId, BaselineCritical;
Current
| join kind=leftouter Baseline on AccountObjectId
| extend BaselineCritical = iff(isnull(BaselineCritical), dynamic([]), BaselineCritical)
| where array_length(BaselineCritical) == 0
| project AccountObjectId, AccountUpn, AccountDisplayName, NewCriticalRoles = CurrentCritical, Timestamp
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXU_rRhD9KyO_1JZCBDRPVFTiAm0jtVzEx30hCC32OFm63vXdXRNcyn_vGSdOIHzcfrz2LfHOzpw5c2ZmHxOrKk72kmMbvaIzZ5jOrarDzMWtI12WNGl2t3dGdMJz09Kp1_fa8JQLOshz19hI6YmjM1Zm60JXTMf3jG9n_LXRnossGSRfG_btBT9EBDEc6dDrqHNlJFSgfSpaINB5ejWxRJPkZ-NulaGDotJWB2CKzk-SAU6exe5gfmxy0MQZoCBS1M6-Ml4EO-e8AZz2LV8HdW3eu43jQ-MaRPnAaBHi-CGfKTt9E-75THk-dRqMvXE6trGx_I7bQ2cLLWGFqzznEN5ycRnYb36f2Ovsh4ntStF4L-Xap3EhXMV2bEs3sX_SfMaeSQN3kCA3EbVNM_qR1NSlu6NZJkahqSrl9R9Myk9vKvWQigRCVFU96OVxWdvV7yMdaqPaEwgO30LQU8tFJ4OMbtve6vPtHedxXEgEqIZt0ePsFVMrH_jmLjibRoe8ADN96S57fbmXHe4HjjfgnOElj-lz54OX6szWVCjvVXtj2E7jLN1wKbxsLyn9pAIbjbK9x-mKIrrlOGe2lAqnO6Mio-Gw43enyP4Gv_-Avx7UvyOwv_0ugy_cv0Vh7Z1g2kQ4eOUaJC65lWt36Az6Xdti33AZXYN4a36l4b6Z8DPIGGWpDrYxJt08zQbrIXSdvUb1ngxe2dH-Pm1_mPC3ugJTdnM-bohtsFYQhqtvDB9xyL2upU8xYg9dhfLiJqt8RmoR47tA-bLXX9SZwnLUQ3dK2xBJx0BubtcHpXcV7XRL4HusgUK1QUQ6pM8W-6DUEgrcWMK4pXwJcsvLgF4pRKbjXAFSVWPWqki3fRUViqUDWWe3FofWzfuNoyj6hjHF5oK7wyF29XrGR0frf5OEJDNhCJLhGjqQe64EPA0qKpZBrENFU6-ADIHjEBQqwz5e6GhkC_ZL7fFxXamnJ7Ld8ps5UyD5ZzFpsTUl297T_9X4T9UoPZ4ObHNMzd-0RcuHZG9nNNoeJB3-e2V-cY3Hx93RcHtJ-Tnfs2xx8F1xoZuqr8Whijx1Xg5OkTt2IDxLpSodPV8AgtWIBm9X1-glzl1VCdDioGMJ35Mv8Fy2oBO8rLJbYF5VabHgtypl1ZQrSVNc-SIMaVwSdvhDDdoZ7e_5XvMcbxPs7l_dNFDpfFeqziHGMLma_eI5IcVQOVb2oPuZA48uMAG9ZNvZysWutKpTURdZiJYzmEMNVedKeF2soiMu8RRY5nb1uPx60daifXksrCzHxU-aIfdk7zG5PD1ZtwYaInlCNQKky3jTiSqerp_-AlvjcjVICgAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Purpose:** Compares each account's current `AssignedRoles` snapshot against its own snapshot from 1–14 days ago. Only fires when the critical-role intersection was empty at baseline and is non-empty now — a true "went from non-privileged to privileged" signal, independent of which mechanism granted it.

**Tuning notes:**
- Requires `set_intersect()` (not `set_intersection()` — that function does not exist in KQL).
- Accounts with **no baseline row at all** (brand-new identities, not just newly-privileged ones) will also match — `BaselineCritical` defaults to an empty array via the `leftouter` join. Consider adding `| where isnotnull(BaselineCritical_original)` if you want to exclude brand-new accounts and only alert on existing accounts gaining privilege.
- Widen the baseline window (e.g., 30d/90d) to reduce false positives from accounts whose `IdentityInfo` snapshot simply didn't refresh during a shorter window.

**Verdict logic:**
- 🔴 Escalate: Any `NewCriticalRoles` containing `Global Administrator` or `Privileged Role Administrator`
- 🟠 Investigate: Any other role in `NewCriticalRoles`
- ✅ Clear: 0 results

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "Account {{AccountUpn}} newly holds a privileged Entra role"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: AccountUpn
recommendedActions: "Verify this privilege grant against change-management records. If unexpected, review AuditLogs for the granting operation and actor, and consider reverting the role assignment pending confirmation."
adaptation_notes: "Contains a join across two sub-queries on the same table — not NRT-eligible. Deploy at 24H (or the shortest interval that still lets IdentityInfo refresh between runs)."
-->

## Query 3: Corroborated Detection — First-Time Privileged Role Grant (Event + Baseline)

🔴 **Highest-confidence single detection** — combines Query 1's real-time grant event with Query 2's baseline check via a `leftanti` join, so it fires **only** when (a) a critical role was just granted AND (b) the target account held no critical role in the prior 14 days. This is the query to deploy if you want one alert per genuine "new privileged account" event instead of three separate signals to correlate manually.

**Tool:** `RunAdvancedHuntingQuery`

```kql
let CriticalRoles = dynamic([
  "Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
  "Security Administrator", "Application Administrator", "Cloud Application Administrator",
  "Exchange Administrator", "SharePoint Administrator", "Intune Administrator",
  "Conditional Access Administrator", "User Administrator"
]);
let LookbackWindow = 1d;
let BaselineWindow = 14d;
let NewRoleGrants = AuditLogs
| where TimeGenerated > ago(LookbackWindow)
| where OperationName == "Add member to role"
| where Result == "success"
| extend Target = TargetResources[0]
| extend TargetUpn = tostring(Target.userPrincipalName)
| extend TargetObjectId = tostring(Target.id)
| extend ModProps = Target.modifiedProperties
| mv-expand Prop = ModProps
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim(@'"', tostring(Prop.newValue))
| where RoleName in (CriticalRoles)
| extend Actor = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend ActorApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend EffectiveActor = iff(isnotempty(Actor), Actor, ActorApp)
| project TimeGenerated, TargetUpn, TargetObjectId, RoleName, EffectiveActor;
let PriorPrivilegedAccounts = IdentityInfo
| where Timestamp between (ago(BaselineWindow) .. ago(LookbackWindow))
| summarize arg_max(Timestamp, AssignedRoles) by AccountObjectId
| extend PriorRoles = parse_json(tostring(AssignedRoles))
| extend PriorCritical = set_intersect(PriorRoles, CriticalRoles)
| where array_length(PriorCritical) > 0
| project AccountObjectId;
NewRoleGrants
| join kind=leftanti (PriorPrivilegedAccounts) on $left.TargetObjectId == $right.AccountObjectId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X227bRhD9lQERIBRKE3aTh8KFizq2kwrIxYiV9MEyjBU5FNcmd9ndpWVG1b_3LCnqZtlAX_pUQIDk2dm5nJk5s54HSpQcHAdn2hg90UY4TumcHSdOakXj-ufDo7f0XhrrDkayZLo08kEWPIXaV10wfTBCOQovHhhfP9E7YbmQigdBFPxVs2lG_Ohgv2BHZ0Y6mYjC37N0QmkD5zIJr8eKaBx8KPREFHSallJJ6xCKNuMgwsmuz5dVTmuXIxh4alPYVe6cXXFSI5xmn63Tqiqeu43js0LX8PKCUufi4jHJhZruDfcqF4YvtQRme06HytWKnzF7plUqvVuPVZKwtftMfLNsduVjdTP4dax8KT5qfT8Ryf2fUqV6hlocpcuTvoDrk7f90Weeefjbivv6ndYI5KOe2rH6m2Y5GyaJfK0P7tahWcIB_UZiqsM3-WCt86Vi0-L2Ga1HJyce8TSlkssJYnaaDJz4aPsLX9nWhes0bd2m3B2jtVilNBJmivBOlj-grmsDrevDmyda3yoFRacBCmINO2FcAy10kEpkJQof1uDJxS-TO8zEMN1zW6ab6p90eml0ZVfxxKVOZSa5FbNxklvAyocDfqwEbng5tPuL68RXjrw8TqWtCtG04XVg-GrE52vxFir-sEOYYKQMf389Dl5HOzYVz76LoubBRn1WF6WicGtmN9M8TdBTm2BUwli-vbNahSvZUOG2p5R3zWDQovwy1K1RTNa_syuqbXA2DF5kmWeyB-7DlVkWSqu047JyTdiKB1HnOFr5b01URvuSk6e9D6y45cZo3UfRTmdEK-SiHb_L-UHa2qyJCsOr626ShqknLNcMVabXhfCOrRNlRRN2M2aUww_T9oQOKI7bGdse6a6gti5LYeQPJkR6W4rHcGUTyVorp4rTrrQ0aWgZUZ_QBo5t6D1v76vItrHB7tW-jXDbsrsF7zFsJC5cG47oaa91OAhjRHNbsJq6PNwy5_nlcLNWOxkA-C3S8qp3YF26B0gnBWcOUknhM5UZEMj9lVeLd0nghF4ZOc1dvOMRa8_UBZ-zTYysPMth-e1xec8MitCqaEB3M0uZ0eUOwc5ybXmXfVKNEqB9CU3PwvgZfa6tlrtbxhxj7HPg2J1QKtPORGFYpA3lukhJUNLXyPOvN-zvHL09SEVDs24bTDjTnpdwMPVBxjTKpSV8vKjd957AK4GtJ-jqyxkJrKnGOmR6DMmUVY3ORdIgHhJ-PUWUbD490IUT7fLWHrdvCs-Q_i84wii1AU6WExADbVGAUkfSFf4VAwDRCquXwDLhY5rPV1O7WHSh43g-7wd2segt_V-4_6pwmWH4VQlI75NUtWMbHB_9chgFLTk8iOIPbHHI3sSHy9pcwa5_s6EwJaeyLvuinSGCqTb-4BK8An-wyzgtpTM84iRXEr5g7PoG88mJLktQk4fcFxryoIWjxznnwgO9BvZC4Q21BW_laweQCSDbNtWZsHRXA7G-vTTypO-IOGtI4E0KDH5078WZXALVqoI-4dmvp3B7bQxWEPaB6RnW0KqYaILuskVotfO40jDb3Xly2XbowKRG2j60toCEQ6FA0xXUIbwcfgI5F9mB8LfbSCPCOIgC8JIsPeb4VTS-et2-OudMKrnE8Hq-lI6ayg-jf4KuNIfpewlUoTYPvl1-9oj3ExksUHOLBcL4R8GZmhc3i38A_yWlsJgMAAA) — prefilled every 3 h rule (adapted: time window ago(1d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Purpose:** `join kind=leftanti` keeps only rows from `NewRoleGrants` whose `TargetObjectId` does **not** appear in `PriorPrivilegedAccounts` — i.e., the account did not already hold a critical role in the 14-day window before the grant. This is the query to page a SOC analyst on: a genuinely new admin, corroborated by both the event and the historical baseline.

**Tuning notes:**
- Tested live against this tenant: correctly excluded routine PIM re-activations by long-standing documented admins, while a first-time grant would pass through (validate this behavior periodically as your admin roster changes).
- Widen `LookbackWindow` to `3d` or `7d` if you run this on a less-frequent schedule and want to catch grants between runs.

**Verdict logic:**
- 🔴 Escalate: Any result where `RoleName` is `Global Administrator` / `Privileged Role Administrator` / `Privileged Authentication Administrator`
- 🟠 Investigate: Any other result (first-time grant of a non-Tier-0 critical role)
- ✅ Clear: 0 results

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "Persistence"
title: "New privileged account: {{TargetUpn}} granted {{RoleName}}"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: TargetUpn
recommendedActions: "This account held no critical Entra role in the prior 14 days and was just granted one. Verify authorization with the granting actor (EffectiveActor) and the account owner before treating as routine. If EffectiveActor is not a documented admin or an expected PIM self-activation, escalate immediately."
adaptation_notes: "Contains AuditLogs + IdentityInfo cross-table join — not NRT-eligible. Deploy at 3H for near-real-time coverage without join-related NRT restrictions."
-->

## Query 4: On-Prem / Hybrid — Explicit Privileged AD Group Membership

🔴 **Native AD privileged group detector** — flags any Hybrid/On-premises identity whose `GroupMembership` includes one of the classic Tier-0 Active Directory groups (Domain Admins, Enterprise Admins, Schema Admins, etc.), surfaced via Defender for Identity into `IdentityInfo`. Complements Query 5 (which uses MDI's own computed sensitivity tag instead of a hardcoded group list).

**Tool:** `RunAdvancedHuntingQuery`

```kql
let PrivilegedADGroups = dynamic([
  "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
  "Account Operators", "Backup Operators", "Server Operators", "Print Operators",
  "DnsAdmins", "Group Policy Creator Owners", "Cert Publishers", "Key Admins", "Enterprise Key Admins"
]);
IdentityInfo
| where Timestamp > ago(1d)
| where IdentityEnvironment in ("Hybrid", "On-premises") or SourceProvider in ("ActiveDirectory", "Hybrid")
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, GroupMembership, DistinguishedName) by AccountObjectId
| extend Groups = parse_json(tostring(GroupMembership))
| extend PrivilegedGroups = set_intersect(Groups, PrivilegedADGroups)
| where array_length(PrivilegedGroups) > 0
| project AccountUpn, AccountDisplayName, PrivilegedGroups, DistinguishedName, Timestamp
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V224iRxD9ldK8BCTA2OLJUSIR4-yiyGsk4ydjoWamgF5Pd8_2BTxL-PecnoEBo032B_LEUN11O-dU9S7RQnFymzzq7sSyoiv6XC6szGgWbvrXA7p_L3KZSk8TKzcy5xVnNBzRJ2tCQQ-sFmzdWhZJJ_kW2JZTfveIlvO5w3BUXXf0G2Ul8sm09TLTRLNkZJSQmoaZktrNkg5M99qzLax0_MH8lK5ZiQ-m6ls6b4U3NtrqmMM0NUF7eiy4OYH5D5G-oeQL6xPbDdtLK0q_CHAoV7vzAmoQJgYAlXRnOV6mx63mY5w7tsAhLHLp1o3xLy7_reHzo5l-bf860-OMtZe-HOulmem_aYtATFKv2Hlp9NxLxa02_U5iZVo3g3X7dOnoeq830hqt8A-O1JolNcV1ehBfgHikR9I2oYMnE2zKE2s2MgM2tcsw9XLDI2k5RZdl7XuMUyV1QSlh5XcmYVdzJd5bU9TmvFBFhw6kPBe6-R5JV-Si_AL9dWo9neTUIZx6dBkiclm806ZFeXR9XHxFGeMspoXgWGfUKKwQ1vH8qzO65Q3EgSCti-jt9pnjSaZNCMd-LiMrDllqZ9f5gZ7PsBbWinKes175desyZKSnH-8W1sTCf4rGZYAfwNGhBl3Mng05j9ilVhZRFZjAmilSTdOEAUrfIBMMnPPk10xbzvPumzZbjWBsu_2r6ueaFkHmvhsHcwQw0mChIlrV8Pi18PRhbrv8LciNyKO-imPlhGpELmI15CEI9q5H52LuXZBC0lFhigAfrBhwPeIl-IEAl9Dk0fMXh4K0g8Vzzoq9LavzWolXZ2ImWbtIdj0ghPKsn0qfH5ZdvHaqNqu7O4Prlna7E037fRyD3e6SmP3-GPp_9P8L_aVFlaxT5H6QOnh2ye31YNDvJNWcofzPWDow3gx6_QOiT4zNjKSAU3EmgzpCfYcaV9hBOJigekwGIjNOlfSWp5yutUQ2RHt5xWhwapSKvWRxhxkNe3Jn9FJaBTjRt_m5GiI8mUlD3KE4FtgbIvi1iesu62H3G-e6FpDZWAptpV9TvTGpWZmUVV95Sa3MiZ5yKR7bT-y7h3VSk9EmbyiOM5ng6WE0PiKei1WnSlwr6UhJE_5-A4Or6IjqCpG8vMTOqJvpKpPJpUxrTfCmegyWVYJUFD5YtCV95OoQl5d4XA94vewO1mlZxPl5dmybm-PsT8l5hmu75HnyBcenuUn2YNgNHTZqcutt4P3r_h_2OsFLcwgAAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Purpose:** Direct membership check against the well-known Tier-0/Tier-1 built-in AD security groups that Domain Admins-equivalent privilege escalation targets. `IdentityInfo.GroupMembership` is populated by Defender for Identity's sensor telemetry for `Hybrid`/`On-premises` identities.

**Tuning notes:**
- **⚠️ Only detects *direct* membership**, not nested group membership (e.g., a user added to a custom group that is itself a member of Domain Admins will NOT match here). Use Query 5 for nested/effective membership coverage — MDI itself resolves nesting when computing the `Sensitive` tag.
- 0 results is a valid, verified outcome in environments (including this lab tenant, verified 2026-09-03) that use custom-named security groups rather than the literal built-in group names — confirm your environment's actual privileged group names before assuming "0 results = no privileged accounts."
- For the "wasn't privileged before" requirement, wrap this query in the same baseline-diff pattern as Query 2 (compare `PrivilegedGroups` at `ago(1d)` vs a 14d-prior snapshot).

**Verdict logic:**
- 🔴 Escalate: `PrivilegedGroups` contains `Domain Admins` or `Enterprise Admins`
- 🟠 Investigate: `PrivilegedGroups` contains any other listed group
- ✅ Clear: 0 results (verify against your actual AD group naming before treating as "no privileged on-prem accounts")

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "On-prem privileged group membership: {{AccountUpn}} in {{PrivilegedGroups}}"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: AccountUpn
recommendedActions: "Confirm this on-prem privileged group membership is documented and authorized. Cross-reference with Active Directory directly (dsa.msc / Get-ADGroupMember) to rule out MDI sensor lag, and check IdentityDirectoryEvents for the underlying group-modification event if MDI captured it."
adaptation_notes: "Single-table row-level output; NRT-eligible if you accept a 1d lookback substituted for a shorter one at deployment. Extend PrivilegedADGroups with any tenant-specific Tier-0 group names before deploying."
-->

## Query 5: On-Prem / Hybrid — Newly MDI-Flagged Sensitive/Privileged Account (Nested Membership Included)

🔴 **Most robust on-prem detector** — instead of hardcoding group names, this uses Defender for Identity's own computed `Tags` classification (`Sensitive`, `Privileged Account`, `Honeytoken`) on `IdentityInfo`, which MDI derives from **effective/nested** group membership, `adminCount=1`, and other AD-native privilege indicators — catching cases Query 4's direct-membership check would miss. Applies the same baseline-diff pattern as Query 2/3, adapted for on-prem identities.

**Tool:** `RunAdvancedHuntingQuery`

```kql
let PrivilegedTags = dynamic(["Sensitive", "Privileged Account"]);
let Current = IdentityInfo
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, Tags, IdentityEnvironment) by AccountObjectId
| extend CurrentTags = parse_json(tostring(Tags))
| where array_length(set_intersect(CurrentTags, PrivilegedTags)) > 0;
let Baseline = IdentityInfo
| where Timestamp between (ago(14d) .. ago(1d))
| summarize arg_max(Timestamp, Tags) by AccountObjectId
| extend BaselineTags = parse_json(tostring(Tags))
| extend BaselinePriv = set_intersect(BaselineTags, PrivilegedTags)
| project AccountObjectId, BaselinePriv;
Current
| join kind=leftouter Baseline on AccountObjectId
| extend BaselinePriv = iff(isnull(BaselinePriv), dynamic([]), BaselinePriv)
| where array_length(BaselinePriv) == 0
| project AccountObjectId, AccountUpn, AccountDisplayName, IdentityEnvironment, Timestamp
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwNdIgGK8wGfUrhAGu92fUg2bZxTHAQ0OZKYpUiVH060rv97h7JkJ9ludoFeCxiQTXI4b968efI60azG5Cz5rA-vLdZwBJ_apZUCFuH0-GQMV_ikWriczg4_KlaWKOAGtZNervDo2sqVVBgXzzk3QXtIr9B5-n2J9RKtq2QDM81VECiyJE_-CmjbOT57yqjQw_6GOSsdTEC0hEfy9G6R7PIskhwWybfJFsl99stCx3sugrVI6ScwE_SUvp3pwiz03_BUoUWQuiRc0ugHL2tMM_gVWGnS03GVxUMu1DWz8isCs-VDzZ7TOR1zntVNPmS7bfTu-1S6RrH2iqjLISLPd3k_6JW0Rtf0K4NlO0R8Xj4i9zMRs1H5qMWAuS-8Ydbhw6MzOvXGeUuI07iVZfsqmLWsfVCoS1-lDv2D1J5IpovTF5flb1jNYrXHPVG_MYdKavwuU7vCYYn-CVFDGpk6GYsMRqOOtROR_Zi1LvP7BAxYfoqBNzGxRIp5TcLLC79hIV7SWBNRvMWUv7qWmOrZjCGPRmr4IrWYKCy8CZRrT6LRP1FeD1UWRSqdDkqlL3eyfK_5--w1ku-1_tUZmEzg-N3ifiTgf5FuvtcBTa0NCqfouJVNnCGa3RsKhGUP41BQbaBMKTkwB3_EGYfTHJbBR4Z8hZ0aoJCoBI0iGQQTYAo4d06WGsWfRqEbDMdX0gF9YpjRhw2Z0lG1tSSmGWWhh4gHyJMOHLDgK2OlZ9EpyCa6cNa7EX1tdipYJBDTMZXTU3MyBQ9MWcLSDgGE0VjQWwsrrQkNWHRGhVg2IWIUAZY9we9x74XHbeUKNfO8gnTLwDgDzrQ2fkQUMoXWz6VXvde-KqtHu17vO7XZEIzovEXvuvs64lBNsSCJkRQj3qF_Q5r_W_WfWlVYpNeU5mSMl1LTwLvk7GQ8Ps6TzmlWTH0ywdLi6Xh03FN-gyu0sQVnSY1ChnroxQXzWBobN64JgCS4VA_t1tJbnCOvtKRsdNvdPQ0aclPXsbPinMdCaD25MLqQtoaXdBGbJI_3X8VcMWpaITnrKKFgfG7IEuhIiqNylBNBwvAQ553WmKjJ6YxeGmYFMZSNYFZA0ENQTnJYxZdoSSWRKxHBW9rrPbfUkfMpME8Uk6IQeMXoxUvcBhf_E0xn4A21qUfWdsIZBNBrilfIv-wkPZV02hN_H1YYex71pLf6ibcd3ATXSC5NoC0hZEdZzOEGYrYY3QF03diKhhtrzdLYjpfY8T4XFlLLnvW7db86b5s4srcO7e7kTHyM80HH1snt9RVt7wc32ZBOHI0L0n8cbwNu7jf_ALr_-oZlCQAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Purpose:** Same baseline-diff logic as Query 2, but on the `Tags` field instead of `AssignedRoles` — this is the on-prem/hybrid analog and is MDI's authoritative "this account is privileged" signal, since it already accounts for nested group resolution that a raw `GroupMembership` string match (Query 4) cannot.

**Tuning notes:**
- `Honeytoken` is intentionally excluded from `PrivilegedTags` in this query — honeytoken accounts are decoys, not real privileged accounts, and belong in a separate honeytoken-activity detection, not a privilege-escalation one. Include it only if you specifically want to know when the `Honeytoken` tag itself is newly applied (e.g., a new decoy was provisioned).
- 0 results in a given run is valid — it means no account transitioned into `Sensitive`/`Privileged Account` status in the last 24h, not that MDI found no privileged accounts at all (query Query 4 or a plain "current state" version of this query without the baseline diff for a full inventory).
- Cross-reference hits with `IdentityDirectoryEvents` (`ActionType` values like `"Group Membership Changed"`, if your MDI sensor emits it) for the specific AD operation that caused the tag change.

**Verdict logic:**
- 🔴 Escalate: Newly `Privileged Account`-tagged identity with no clear business justification
- 🟠 Investigate: Newly `Sensitive`-tagged identity
- ✅ Clear: 0 results

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "Persistence"
title: "On-prem/hybrid account {{AccountUpn}} newly flagged privileged by Defender for Identity"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: AccountUpn
recommendedActions: "Confirm this account's new Sensitive/Privileged Account classification is expected (e.g., a documented admin onboarding). If unexpected, investigate what group membership or AD attribute change caused MDI to reclassify the account — check IdentityDirectoryEvents and native MDI 'Suspicious additions to sensitive groups' alerts for corroboration."
adaptation_notes: "Contains a join across two sub-queries on the same table — not NRT-eligible. Deploy at 24H matching the IdentityInfo refresh cadence."
-->

## Query 6: PIM Eligibility Grant — Early Warning Before Activation (Bonus)

🟡 **Earlier warning signal** — fires when an account becomes **eligible** for a privileged role via PIM (`"Add eligible member to role"`), before it ever activates that role. Useful as an earlier tripwire than Query 1/3, since eligibility grants are rarer/more deliberate admin actions than activations.

**Tool:** `RunAdvancedHuntingQuery`

```kql
AuditLogs
| where TimeGenerated > ago(1d)
| where OperationName == "Add eligible member to role"
| where Result == "success"
| extend Target = TargetResources[0]
| extend TargetUpn = tostring(Target.userPrincipalName)
| extend ModProps = Target.modifiedProperties
| mv-expand Prop = ModProps
| where tostring(Prop.displayName) == "Role.DisplayName"
| extend RoleName = trim(@'"', tostring(Prop.newValue))
| extend Actor = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| project TimeGenerated, TargetUpn, RoleName, Actor
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VyW4bRxD9lcJcTAIULTlBDjJkRIvjCIhkWqacgygYrekasp1eJtU9lAiG_57XM9y83Xz0iWTtr96r5rLwynFxXIwur-i1NVPzYKxJC3ojyieaNC8Oj36l10rsgv5W4o2f0hlXQZhOy2TmKpngqXcWfBP7xaD4t2FZjPkpoeRpo036K0zjxP9HjzNGDtI55pSPyTju9ekVqWnoHc36u5i3NUtb9hqT0ckJTYpTrYnb4SyTY_fAQimQBMuTYpd5w7GxqUuJTVlyjJ0b87DXNFYyZfjXXxAeGkHU3eH9V1G3tUdgCjEJhu51xmETWUYwlKZWNs_X30u8CnokoY7bBkMXtKkMt2aWZLhdhZsf8FOtkJHtiN4k7pBs-2b7UJtYW7Vo-3XoboB8eLEzfwYzO7vdEYq43u_PJsWzwRc1PT9-ULbh_j4CUBpkH3atJPLHTzH43tZ26U0yKrE-W_T77Ua-s5ZawicuE41B9Rv2mVXWg91-B9tJB11n6EcayxccSzF1lgBUdK7q1AhHSjNwHxxDlhEfwUNOkZzSvNMGRKE6WTKpVh80N4qyuNdSVqQR_dAOQ0o74w1wQW9zhqc0EV0HhI0nwElUSXBt516osCJSTQou4-hvGmX98xxTRaib3mX909FwvUoMWAnjKHzCAbGrcVk4njzQgRb09EhKLF5ZChvdx5fgjVUi5dcpXTFlg59GA7xwNL5SDqeqZE-wKtJjkDQDytIGkEI2hH-G2Kuy0N_YJLu5dd679Wm-ddbHtFxua61W7aDL5Yaj1WpT5ic_P56f9RTl4tJfGd8kjsXxb4eDou0-V_ZPvFQwHQ0P1yS8ByYBeWDAsTaN27BzDvTTINkxYolYFMoyvM5g6jGXM2_QCsXu7nFvXAYHzjTr_J4DXKY0-MpIt9dvagWspnIGzgFU1bjzOWvsOz-41AKJaUjnEmI8EK7woGECejQAvt7_81-yFCJDIhXagIb9HvhpgUK2WtF5ReAIzguuTH6A2knvlmvreFFnYd9ipdvIS_2HYasRtixuR9dwb4koVthsPI2R8T-VpOHV_ep_puE9wQoHAAA) — prefilled every 1 h rule (adapted: time window ago(1d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Purpose:** Captures the moment someone is made *eligible* to activate a role via PIM — a deliberate administrative decision, distinct from the (often automated) activation events in Query 1. `Actor` is frequently empty for PIM-driven internal operations; treat an empty `Actor` alongside an unfamiliar `TargetUpn` as worth a closer look.

**Verdict logic:**
- 🟠 Investigate: `RoleName` is Tier-0 (`Global Administrator`, `Privileged Role Administrator`) and `TargetUpn` is not a previously-documented admin
- 🟡 Monitor: Routine eligibility grants for known admin rotation
- ✅ Clear: 0 results

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "PIM eligibility granted: {{TargetUpn}} for {{RoleName}}"
impactedAssets:
  - type: user
    identifier: accountUpn
    column: TargetUpn
recommendedActions: "Confirm the PIM eligibility grant matches an approved access request. Cross-reference with Query 1/3 to see if this eligibility is later activated."
adaptation_notes: "Single-table, row-level — NRT-eligible if mv-expand behaves correctly in NRT mode; validate before deploying at schedule '0'."
-->

## Deployment Notes

| Query | CD-Ready | Recommended Schedule | Notes |
|---|---|---|---|
| Q1 — Real-time Entra role grant | ✅ | 1H | Fastest signal, no baseline correlation |
| Q2 — Entra snapshot-diff | ✅ | 24H | Safety net if Q1 misses the grant event |
| Q3 — Corroborated first-time grant | ✅ | 3H | **Recommended primary detection** — highest confidence |
| Q4 — On-prem explicit group membership | ✅ | 24H | Direct membership only; extend group list per environment |
| Q5 — On-prem MDI Tags drift | ✅ | 24H | **Recommended primary on-prem detection** — nested membership included |
| Q6 — PIM eligibility grant | ✅ | 1H | Earliest possible warning, higher noise |

See `.github/skills/detection-authoring/SKILL.md` for the full deployment workflow (single or batch) once you're ready to turn any of these into a live Custom Detection rule.

## References

- `.github/skills/identity-posture/SKILL.md` Query 4 — the org-wide (non-diffed) privileged account audit this file's baseline logic builds on
- `.github/skills/detection-authoring/SKILL.md` — CD Metadata Contract and deployment workflow
- [MDI: Investigate users tagged as sensitive](https://learn.microsoft.com/en-us/defender-for-identity/entity-tags)
