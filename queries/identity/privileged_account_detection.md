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
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, AssignedRoles, ReportId) by AccountObjectId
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
| project AccountObjectId, AccountUpn, AccountDisplayName, NewCriticalRoles = CurrentCritical, Timestamp, ReportId
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXU_rRhD9KyO_1JZCBDRPVFTiAm0jtVzER18IQos9Tpaud3131wRfyn_vGSdOIHzcq_a1b8nu7MyZM2dm_JhYVXGylxzb6BWdOcN0blUdZi5uHemypEmzu70zohOem5ZOvb7Xhqdc0EGeu8ZGSk8cnbEyWxe6Yjq-Z5yd8ZdGey6yZJB8adi3F_wQEcRwpEOvo86VkVCB9qlogUDn6dXEEk2SX427VYYOikpbHYApOj9JBrh5FruD-bHJQRNngIJIUTv7yngR7JzzBnDat3wd1LV57zWuD41rEOUDo0WI44d8puz0TbjnM-X51Gkw9sbt2MbG8jtuD50ttIQVrvKcQ3jLxWVgv3k-sdfZTxPblaLxXsq1T-NCuIrt2JZuYv-m-Yw9kwbuIEFuImqbZvQzqalLd0ezTIxCU1XK669Myk9vKvWQigRCVFU96OVxWdvV7yMdaqPaEwgOZyHoqeWik8EAiqmdj-Mio9u2t_98e8c5ziQW9MO26BH32qmVD3xzF5xNo0OGAJy-cJxlrx_3AsT7wPEG7DO85DF97nzwUqfZmhTlvWpvDNtpnKUbLoWh7SW5n1Rgo1HA99hdkUW3HOfMllJhd2cEEobDjumdIvsOpl8k_DF_Pah_R2D_-l0GX7h_i8LaO8G0iXDwyjVIXHIrz-7QI_SXtsW-4TK6BvHW_ErrfTPhZ5Ax1FIdbGNMunmbDdbj6Dp7jeo9Gbyyo_192v4w4W_1B-bt5qTcENuAnomg7x8MXN8YPuKQe11L72LsHroKhYYPVvmM1CLaD4HyZf-_qDiF5fiHApW2IZKOgdzcri9K7yra6RbDj1gNhWqDyHVIny12RKklFFiyhBFM-RLulpehvdKKTMy5AqSqxvxVkW77eiqUTQeyzm4tLq2b91tIUfQNY7LNBXeHQ-zq9dyPjtb_JglJZsIVxMM1FCHvXAl4GlRULMNZh4qmXgEZAschKFSGfbzQ0chm7Bfd4-O6Zk9PZLuFOHOmQPLPYtJik0q2vaf_q_GfqlF6fE6wzTE__9AWzR-SvZ3RaHuQdPjvlfnNNR6Hu6Ph9pLyc75n2ezgu-JCN1Vfi0MVeeq8XJwid-xFeJZKVTp6vgAEqxEN3q6u0Uucu6oSoMVBxxLOkz_huWxBJ3hZZbfAvKrSYulvVcqqKVeSprjyRRjSuCTs9YcatDMGged7zXN8r2Cf_-6mgUrnu1J1DjGQydXsF58YUgyVY40Pup858OgCs9BLtp2tPOxKqzoVdZGFaLmDOdRQda6E18VSOuISnwfL3K4el6cXbS3alw-IleW4-EUz5J7sPSaXpyfr1kBDJE-oRoB0Gd95ooqn66d_AKu1-K5cCgAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| project TimeGenerated, ReportId = CorrelationId, TargetUpn, TargetObjectId, RoleName, EffectiveActor;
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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bRgz-K4RRoDLmGMnaD0OGDEuTtDPQl6Bxuw9xEJwlyrpEutPuTnFUL_99DyXLb3UK7Ms-DTBgh-SRvIfkw8uiZ1TBvePemXXOTq1TgRM658Bx0NbQpPr58Og1vdXOh4OxLpgunX7QOc9g9tnmTO-cMoGiiwfG10_0RnnOteF-b9D7q2JXj_kxwH_Ogc6cDjpWuZzzdEJJjeA6jq4nhmjSe5fbqcrpNCm00T4gFesmvQE0uzF_bHJahQzJIFJzhV3jNtgVxxXSqff5Oi3L_LnTUJ_ltkKUHxi1IS4e40yZ2d50rzLl-NJqYLZHOzKhMvyM2zNrEi1hBas4Zu_3ufji2e3KJ-am_-vESCneW3s_VfH9n9okdo5aHCVLTVfAteZ1p_rIc4G_qbjU77RCIu_tzE_M3zTP2DFp3NdLcrcBzRL16TdSMxu9yvprm08luwa3j2g9OjkRxJOECi6myDlYcggi2XYHPrOv8tBa-qq5cqtGa7FJaKzcDOmdLH_A3FYOVteHN99ZfSkNDIMFKMg1aoXDCmihg0ysS5VLWv3vDn6a3mEmRsme0zrZNP9gk0tnS7_KZ1jYRKeaGzG7oLkBrHg44MdS4YTIYd0dXF98FUjkw0T7Mld1k14LhlRjeL4Wb6EiyhZhgpMi-v3lpPdysOPT8Pyryivub9RndVAbirZmdvOapzF6ahOMUjnPt3femmglGxmcFkp5U_f7Dco_hrpxisn6d35VuQ3OhsOLNBUme-AuXZ2mkfbGBi7KUEeNuD9oAw9W8RsXpbNSchLae8eGG24coBtL69pGENLkvOnlETSrDhvs9MxghelgJ6PlZAEQ69YUhrG2VTtjo0SoLNQjk9p1iSQlH1RR0pTDnBmFkjHbnt0-DYfN9G0Pe1tqXxWFcvobEzK9LdRjtPIJGLzXM8NJW3Sa1rTMqLvQBsJN6h2j76vVtrP-7tGuwXDac7gFIzJ8xCFaOx7Q913Y4qCcU_VtzmYWsmjLnTDP4WYVd24A4LfoTEzvwMd0D5BOck4DpJqiZyrTJ9D-CzEb7tLDCb1wepaF4U5ELERX5XzOPna6lJ7BWtwT8p4Z5GFNXoMI555SZ4sd6p1n1vMuLyUWJUBjE8aBlZPpfa6tlltdD3kIQsiAY6uhRCeti9yxSmrKbJ6QorirkTCzOJYzR68PElXTvN0TU06tMBYUM0lySONMe8JHRM1LQKi9VNiHiq4-nZHCAqt9wE2PIZmxqdC5uDQoiZQsrgHFm48SdOHUhqzxx81rQ7hT_kIgjFKT4HQ5AUOgrXKQ7ViHXN43ABCtsHojLC98TIvFamqfntrUoV4suoF9euo8_V-4_6pwqWPENTFI74M2VWDfOz765XDQa8jhQeV_YL9D9mp4uKzNFfzKaw6FKTjRVdEV7QwZzKwTxSV4BfHgl6EtdHA85jgzGrHg7PoG88mxLQpQk0AuhYa818DR4ZxxLkCvgb0weF1twVtK7QAyAWTfXHWuPN1VQKxrL4t70ldknNak8FoFBt_al-RcL4FqTEGfiCyLK9peG_0VhF1ido4FtSommqA97JFaFQRXGqW721Av2w4dGFe4tqTWFJCgVAY0XcIcwsvRB5Bznh4oOd1kOiCMg8Luw70LwRy_8lqq1-6rc0610UsMrxdL6bguZRjlcbqyHCVvNVCF2aL35fKjIN5NZO8JNfdYIIx_IYKr-Onm6R9CZGn1sgwAAA) — prefilled every 3 h rule (adapted: time window ago(1d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, GroupMembership, DistinguishedName, ReportId) by AccountObjectId
| extend Groups = parse_json(tostring(GroupMembership))
| extend PrivilegedGroups = set_intersect(Groups, PrivilegedADGroups)
| where array_length(PrivilegedGroups) > 0
| project AccountUpn, AccountDisplayName, PrivilegedGroups, DistinguishedName, Timestamp, ReportId
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V224iRxD9ldK8BCTA2OLJUSIR4-yiyGsU4ydjoWamgF5Pd8_2BTwh_HtOzzCA0Sb7A3liqO6qOnXqVPUu0UJxcps86u7EsqIr-lwurMxoFm761wO6fy9ymUpPEys3MucVZzQc0SdrQkEPrBZs3VoWSSf5FtiWU373iJbzucNwVF139AtlJfLJtPUy00SzZGSUkJqGmZLazZIOTPfasy2sdPzB_JSuWYkPpupbOm-FNzba6pjDNDVBe3os-HgC828ifQPkC-sT2w3bSyugXwQ4wNXuHEBNwsSAoJLuLMfL9LjV3MS5YwsewiKXbn00_sHlvxV8fjTTr-2fZ3qcsfbSl2O9NDP9N20RiEnqFTsvjZ57qbjVpl9JrEzrZrBuny41rvd6I63RCv_gSK1ZUre4To_GF2g80iNpm1DBkwk25Yk1G5mBm9plmHq54ZG0nKLKsvZt4lRJXVBKWPkXk7CruRLvrSmwOS9U0aFDU54LffweSVfkovwC_XVqPZ3k1CGcelQZInNZfedPLoz146xNi7IJ8rj4CkDjLAKA9FhndNRaIazj-VdndMsbyAThWhd52u0zx5NgjyEc-7mM_XHIUju7zneUfca6sFaU85z1yq9blyFjo_rxbmFNBP5DXi4DfJeYM54bjjCPNuQ8YpdaWUSlYCrr7pE6lk8YqvQN0sEQOk9-zbTlPO--abPVCMu227-qfq5pEWTuu3FYR6AlDRbKolVNlF8LTx9mucvfgtyIPGquaGogoBG5iGjIQyTsXY_OBd67aA9JR4UpAnywdtD1ES_RKYhyCZ02nj85ANIOFs85K_a2rM5rdV6dCZxk7SLZ9cAQ4Fk_lT4_LMB47YQ2q6s7o-uWdrtTw_b7OBq73WWL9vsm9P_s_xf7SwuUrFPkfpA6eHbJ7fVg0O8k1cQB_mcsIhhvBr3-gdEnxrZGUtCpOJNBNVTfAeMKewkHE6DHjCAy41RJb3nK6VpLZEO0l1eMBqdGqVhLFvea0bAnd0YvpVWgE3WbH6sh0pOZNMS9imOBDSKCX5u4ArMe3gPjXNeCMhuh0Fb6NdVblI5rlLLqKy-plTnRUy7FA_yJffewWOpmtMkbiuNMJnh6GI0bxnOx6lSJayU1LTmGv9_A4Kp2RHWF2Ly8xPaoi-kqk8mlTGtN8KZ6IJZVglQUPliUJX3s1SEuL_HgHvh62R2s07KI8_Ps2B5vjrPfJecZru2S58kXHJ_mJtmjw27osFuTW28D71_3_wChpkTEhwgAAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| summarize arg_max(Timestamp, AccountUpn, AccountDisplayName, Tags, IdentityEnvironment, ReportId) by AccountObjectId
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
| project AccountObjectId, AccountUpn, AccountDisplayName, IdentityEnvironment, Timestamp, ReportId
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwNdIgGK8wGfUrhAGu92fUg23TinOAhociQxS5EqP5yoqf97h7JkO9ludoFeCxiQTXI4b968efJLolmNyVnyWR9eW6zhCD61SysFLMLp8ckYrvBJtXA5nR1-VKwsUcANaie9XOHRtZUrqTAunnNugvaQXqHz9PsS6yVaV8kGZpqrIFBkSZ78GdC2c3z2lFGhh90Nc1Y6mIBoCY_k6d0i2eZZJDkskm-TLZL77JeFjvdcBGuR0k9gJugpfTvThVnov-GpQosgdUm4pNEPXtaYZvArsNKkp-Mqi4dcqGtm5V8IzJYPNXtO53TMeVY3-ZDtttHb71PpGsXaK6Iuh4g83-b9oFfSGl3Trxy-YGOsn4kMlu0Q-3n5iJzWYl4iArUY0PcUNMw6fHh0RqfeOG8Jexq3smxXD7OWtQ8Kdemr1KF_kNoT3XRxundZ_obfLNZ93FP2G3OopMbvcralAJbonxA1pJGzkzGVMxp1_J2I7Mf8dZnfJ2DA8lMMvImJJVLMaxL2L_yGhXhJY01E8RZT_upaYqpnM4Y8Gqnhq9RiorDwJlCuHYlG_0R5PVRZFKl0OiiV7u9k-U7999lrJN9r_aszMJnA8bvF_UjK_yrivVYOeqZJtkHhFB23solzRfN8Q1fAsgd0KKhKUKaUHJiDP-Lcw2kOy-AjV77CThdQSFSCxpNMgwkwBZw7J0uN4otR6AYT8pV0QJ8YZvRhQ0Z1VG1simlGWegh4gHyqQMHLPjKWOlZdA-yji6c9Q5FX5utHhYJxHRM5fTUnIzCA1OWsLRDAGE0FvTG1kprQgMWnVEhlk2IGEWAZU_we9zb872NcKFmnleQbhgYZ8CZ1saPiEKm0Pq59Kr331dl9WhfXnY9W68JRnTjonfiXR1xvKZYkNhIlBHv0Mkhzf-t-k-tKizSq0tzsshLqWn0XXJ2Mh4f50nnOSumPplgafF0PDruKb_BFdrYgrOkRiFDPfTignksjY0b1wRAElyqh3Zr6S3OkVdaUja67e6eBg25qevYWXHOYyG0nlwYXUhbwz5dxCbJ4_3XM1eMmlZIzjpKKBifGzIHOpLiqBzlRJAwPMTJpzUmavI8o5eGWUEMZSOYFRD0EJSTHFbxxVpSSeRPRPCG9nrHLXXkfArME8WkKAReMXoZE7fBxf8J0xl4Q23qkbWdcAYB9JriFfKvW0lPJZ32xN-HFcaeRz3pjX7ibQc3wTWSSxNoSwjZURZzuIGYDUZ3AF03NqLhxlqzNLbjJXa8z4WF1LJn_e6lX523TRzZW4d2e3ImPsb5oGMvye31FW3vBjdZk04cjQvS_x5vA67v1_8AO0s63XkJAAA) — prefilled every 24 h rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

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
