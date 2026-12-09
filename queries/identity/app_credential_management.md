# Application & Service Principal Credential Management Queries

**Created:** 2026-02-06  
**Platform:** Microsoft Sentinel  
**Tables:** AuditLogs  
**Keywords:** credential, secret, certificate, key, password, app registration, service principal, ownership, consent, permission, persistence, ApplicationManagement  
**MITRE:** T1098.001, T1136.003, T1550.001, TA0003  
**Domains:** spn, admin  
**Timeframe:** Last 90 days (configurable)

---

## Overview

This collection of KQL queries monitors credential lifecycle events for Entra ID Application Registrations and Service Principals. These operations are high-value targets for attackers seeking persistence — adding a secret or certificate to an existing application grants long-lived, non-MFA access that bypasses Conditional Access policies.

**Key Detection Patterns:**
- Secrets or certificates added to existing applications (persistence)
- New application registrations with immediate credential provisioning
- Service principal credential rotation anomalies
- Ownership changes that precede credential modifications
- Consent grants and permission escalation

**Relevant AuditLogs Operation Names:**
| Operation | Meaning |
|-----------|---------|
| `Update application – Certificates and secrets management ` | Secret/cert added or removed on an App Registration |
| `Create application – Certificates and secrets management ` | New App Registration created with credential context |
| `Add service principal credentials` | Certificate/secret added directly to a Service Principal |
| `Remove service principal credentials` | Certificate/secret removed from a Service Principal |
| `Add application` | New App Registration created |
| `Update application` | App Registration properties modified |
| `Add owner to application` | Owner added (can then manage credentials) |
| `Add owner to service principal` | Owner added to SP |
| `Add delegated permission grant` | OAuth2 consent granted |
| `Consent to application` | Admin or user consent given |

**Important Notes:**
- `InitiatedBy` and `TargetResources` are **dynamic fields** — always wrap in `tostring()` before using `has`
- `OperationName` values may have trailing spaces (e.g., `"Update application – Certificates and secrets management "`)
- KeyType `Password` = client secret; KeyType `AsymmetricX509Cert` = certificate

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [All Credential Changes — Full Detail (PRIMARY AUDIT)](#query-1-all-credential-changes--full-detail-primary-audit) | Investigation | `AuditLogs` |
| 2 | [Human vs Automated Credential Changes (Summary)](#query-2-human-vs-automated-credential-changes-summary) | Dashboard | `AuditLogs` |
| 3 | [New Application Registrations with Full Context](#query-3-new-application-registrations-with-full-context) | Investigation | `AuditLogs` |
| 4 | [Application Ownership Changes](#query-4-application-ownership-changes) | Investigation | `AuditLogs` |
| 5 | [Consent Grants & Permission Changes](#query-5-consent-grants--permission-changes) | Investigation | `AuditLogs` |
| 6 | [All ApplicationManagement Activity — Operation Breakdown](#query-6-all-applicationmanagement-activity--operation-breakdown) | Dashboard | `AuditLogs` |


## Query 1: All Credential Changes — Full Detail (PRIMARY AUDIT)

**Purpose:** Complete inventory of every secret/certificate add, update, or removal across all applications and service principals.

**Use this query to:**
- Audit all credential lifecycle events over 90 days
- Identify who added/removed credentials and on which apps
- Distinguish human-initiated changes from automated rotations
- Detect unexpected credential additions (persistence indicator)

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "App Credential Change: {{CredentialAction}} {{CredentialType}} on {{TargetName}} by {{Actor}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
adaptation_notes: "Reduce `ago(90d)` to `ago(1d)` or shorter for scheduled detection. Row-level output per credential change event. The `in~` filter list for OperationName includes trailing spaces — preserve them."
-->
```kql
// All Application & Service Principal Credential Changes (Last 90 Days)
// Shows actor, target, credential type, and what was added/removed
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| where OperationName in~ (
    "Update application – Certificates and secrets management ",
    "Create application – Certificates and secrets management ",
    "Add service principal credentials",
    "Remove service principal credentials"
  )
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend InitiatedByApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend InitiatedByAppId = tostring(parse_json(tostring(InitiatedBy)).app.appId)
| extend Actor = iff(isnotempty(InitiatedByUser), InitiatedByUser, strcat(InitiatedByApp, " (AppId: ", InitiatedByAppId, ")"))
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| extend TargetId = tostring(Target.id)
| extend TargetType = tostring(Target.type)
| extend ModifiedProps = parse_json(tostring(Target.modifiedProperties))
| extend KeyDescription = tostring(ModifiedProps[0].newValue)
| extend OldKeyDescription = tostring(ModifiedProps[0].oldValue)
| extend CredentialAction = case(
    OperationName has "Remove", "🔴 Removed",
    OperationName has "Create", "🟢 Created",
    array_length(parse_json(KeyDescription)) > array_length(parse_json(OldKeyDescription)), "🟢 Added",
    array_length(parse_json(KeyDescription)) < array_length(parse_json(OldKeyDescription)), "🔴 Removed",
    "🔄 Modified")
| extend CredentialType = case(
    KeyDescription has "AsymmetricX509Cert", "Certificate",
    KeyDescription has "Password", "Client Secret",
    OldKeyDescription has "AsymmetricX509Cert", "Certificate",
    OldKeyDescription has "Password", "Client Secret",
    "Unknown")
| project
    TimeGenerated,
    OperationName,
    Result,
    Actor,
    TargetName,
    TargetType,
    CredentialAction,
    CredentialType,
    TargetId,
    CorrelationId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1W62_jRBD_V0b-gGzJStNrQXcVRTKtDiKud1GaItClqhbvJNnD3jW76wYrhL-dWT_izaMHQXygqqJkdp6_ea4DyXIMroIky-BGI0dpBaOvSyYXaGBWvhqeX8Lbkp5v0TKRQTiejO6Syc-QPNyOplEQB7-VqKsp_m5Jz9kZOFVJUWQiZVYoCV_APepnkSKMtZCpKNhRU-E7Ziy8GcItq0w0k6TpfqlWBlhqlY7BMr1AG0Pai9qqwBiY5LBaMgsrRsycIz_TmKtn5DOZlFzYd2phZvIPYkKNIJw159iTFTmGEXwDbKHC82XU89wwiwulK7i-hlngBXPHJFtgTvZnQc_-oUBdP78nMMnAnxDOJNDfLHgoOOkC5uFRY3oBN6itmDsiBe9iMEihWQP51gbJx50iQuy_UZRwx9EkpNgmpEfVeLyTGse_Y3fcNXhUAkj2R1LQi0X-bfVAonANVhlLsouwYNrg0yejZLileexRNChJov7YFosD9QX1lJnTtBN8Ay5MkbHq82pH_HTFzIn5KhNXuaRHzOehMFJZzAtbhXv4RPE-YjGQDcpnuOtTTBmBsHbuymX0wGXHENG_78O0bhty4lgMzeMEjSp1iiaKPg4fD2TrovbAaKgvwdi87sLXSgh-yDilFj7C6jrbZ75TnEoc-Virwnw2mEHusbrOcGF5mn7A6hZNqkVR95BnescGATGQuPqRZeWOIx8yfoIGlfEDDf3oo_JoFKTMYDsxdkfJkiZa14Uu4dRrJX99wemTX1zCpB1zXcMeE27mxp7wHF9B89ALM61Z9ZShXNilX_C74Ub1vHyB9QCcKDowm7gBfbrRr_-10WNA-c_Dy211ue45lqi2SL007dVAA3ViqjxHKoX0py-Hb9xYbmD3BvTWg6MKxsyYldK8FcuEG9339TTvc3xQgKcbf0nHP7FPK03-KtVKtmAVWn3C1DaPU9qo36F0VYj8WFG2NJo4ZWbbH_WUbL_3E2eH4BLQEvbb54Ds8XazqONRWmNW-zLidLfoMkMPBLpeblReZGjdDn8mbe4CUHPAZ7pv2q16lvZ4umMjhrLe8DHQpK_PDtqOLNXK0C6mQ8jb191y3tulZkCusIzUToXN6luMttrBgXQF6_V-7JvNDtFFTiRK53rdA0mUX6oG5M7Q_yTouUY6HWVajeSdkCWdL8HVV8M4ENISP8u-p61EpPPBsPX73jklbEVO58hFmXcBdfcaPYxRG2GogVOk11xYjVNMl1KQKVL28TEOHFqWyn8u3P4kH4m8bqkOQ9LitnDQcY74W4EZJ7Z18DB-7zJUo7khV01iDNLha3WJm8fNX0BlWVxQCwAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Expected Results:**
- `Actor`: Human UPN or system app name that performed the change
- `TargetName`: Application or Service Principal name affected
- `CredentialAction`: Whether a credential was Added, Removed, or Modified
- `CredentialType`: Certificate or Client Secret
- `CorrelationId`: Links related operations (e.g., remove old + add new during rotation)

**Indicators of Malicious Activity:**
- **Unknown actor adding credentials to high-privilege apps** — persistence via app credential
- **Credential added outside business hours** — stealth modification
- **Client secret added to app that previously only used certificates** — downgrade to weaker credential
- **Credential added by service principal, not a human** — possible automated persistence
- **Credential added but no corresponding removal** — accumulation of access methods

**Tuning:**
- Adjust timeframe: Change `ago(90d)` to desired lookback period
- Focus on human-initiated only: Add `| where isnotempty(InitiatedByUser)`
- Exclude known automation: Add `| where Actor !has "ConnectSyncProvisioning"`

---

## Query 2: Human vs Automated Credential Changes (Summary)

**Purpose:** Quick overview distinguishing human-initiated credential changes from automated service account rotations.

**Use this query to:**
- Identify which credential changes require analyst review
- Confirm automated rotations are following expected cadence
- Spot unexpected human actors modifying application credentials

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summary/aggregation query — summarizes per actor with `make_set()`, `dcount()`, and `count()`. Output is one row per actor, not per event. Use Q1 for event-level detection."
-->
```kql
// Summary: Human vs Automated Credential Changes (Last 90 Days)
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| where OperationName in~ (
    "Update application – Certificates and secrets management ",
    "Create application – Certificates and secrets management ",
    "Add service principal credentials",
    "Remove service principal credentials"
  )
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend InitiatedByApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend ActorType = iff(isnotempty(InitiatedByUser), "Human", "Automated/Service")
| extend Actor = iff(isnotempty(InitiatedByUser), InitiatedByUser, InitiatedByApp)
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| summarize
    TotalChanges = count(),
    DistinctTargets = dcount(tostring(Target.id)),
    Targets = make_set(TargetName, 10),
    FirstChange = min(TimeGenerated),
    LastChange = max(TimeGenerated),
    Operations = make_set(OperationName)
    by ActorType, Actor
| order by ActorType asc, TotalChanges desc
```

**Expected Results:**
- Rows grouped by `ActorType` (Human vs Automated)
- `TotalChanges`: Count of credential operations per actor
- `Targets`: Applications/SPs affected by each actor
- `Operations`: Types of credential operations performed

**What to Look For:**
- **Unfamiliar human actors** — who is managing app credentials in your tenant?
- **Automated actors with unusually high counts** — possible runaway automation
- **Human actors modifying first-party Microsoft apps** — should be rare and reviewed

---

## Query 3: New Application Registrations with Full Context

**Purpose:** Detect new application registrations — the first step in establishing app-based persistence.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "New App Registration: {{AppName}} created by {{Actor}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
adaptation_notes: "Reduce `ago(90d)` to `ago(1d)` for scheduled detection. Row-level output per new app registration event."
-->
```kql
// New Application Registrations (Last 90 Days)
// Includes who created them and what permissions/credentials were set up
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| where OperationName =~ "Add application"
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend InitiatedByApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend Actor = iff(isnotempty(InitiatedByUser), InitiatedByUser, InitiatedByApp)
| extend Target = parse_json(tostring(TargetResources))[0]
| extend AppName = tostring(Target.displayName)
| extend AppId = tostring(Target.id)
| extend ModifiedProps = parse_json(tostring(Target.modifiedProperties))
| project
    TimeGenerated,
    Actor,
    AppName,
    AppId,
    Result,
    CorrelationId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UXWvbMBT9Kxc9xZCl6RiDBTLIGroZ2i506VNdimrdJLfIkibJ7Uya_fZd5aNxQ1fYy_xgrPt5zrXOXQojKxQDcYGPMHJOUykjWQOXOKcQ_foQ4JHiAk5rreHEmoi_ouiKnzX6Zpq-B-LoCN4u0DmTIcKnPoxlE7LCcEJuSl0r5OILC6VHGVFBXGAF0ig2yggOfUUhpApHHKHQRJKaM9AjBIxQu8KMakXxzM5DYZ44LbnIzDGkxreRKuxk8Bnk3HaOF9k-5oT7za1vYDiEQrSQn0sj51hxr0Lsw78zlrX7gucFw98pRymQ-7xNNM8DGX5uiKEyoy_NVUAPQ4iWp8HAOk76gLf3wZrOs60VnmW9mjPWrwk7S3JSp6bZ6-UZ-b9VZ8g9RcFp2RyWHZXRJqw0m3UoGBuxcrHpHJDJuof0ugeA2jWn0s_5Tw3hNWQb5yUGW_sSQ5Zd92_aeJzbjBsOMv5KwLlcvRJOqh11bhXNCNXEWxfeRNarWqHoIyWMqZLz9h7LWBjgZ8qX7CuadEFQdTe29Sh33xsa-1O-i2LmtY7bw4n1HvX6LuWKBeZrjWMMpSeXbCyzMUZuCoal1rp44F9Irajf948_JCXBjDyrLkR0LAlgScg7TWHB_FL-uzsZWHLMK3A6mhJ73FVq5jmlqFtb4YWYB7BcbhmtVs_CvWuSOZFerXZV_j_4mUdeS6ZscnNOpo4YxOBjvyuIl5Z_kPob3zM2Hff6W4g_8AE9xYbxVaiornbYd-uBHZN9D_ZWFD1OsVwY4lZc7PqmK9Jiis0YZ5R0wETYvNxap41Lo0w6EbvIXJ0SasVhS3E1uWD3enRixVDDKPBqE4Poa1zdrP4AxUOxm6IFAAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Follow-Up:** After identifying new apps, check if credentials were immediately provisioned by correlating the `CorrelationId` with credential management operations:

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "New App with Immediate Credential: {{AppName}} — credential added {{TimeDelta}}s after creation"
impactedAssets:
  - type: "user"
    identifier: "servicePrincipalName"
adaptation_notes: "Multi-let correlation query: new app registration joined with credential operations within 5 minutes. Reduce `ago(90d)` to `ago(1d)` for scheduled detection. High-signal — scripted persistence setup."
-->
```kql
// Check if new apps received credentials at creation time
let NewApps = AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName =~ "Add application"
| extend Target = parse_json(tostring(TargetResources))[0]
| project AppId = tostring(Target.id), AppName = tostring(Target.displayName), CreatedTime = TimeGenerated, CorrelationId;
AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName has "Certificates and secrets management"
| extend Target = parse_json(tostring(TargetResources))[0]
| extend AppId = tostring(Target.id)
| join kind=inner NewApps on AppId
| where abs(datetime_diff('minute', TimeGenerated, CreatedTime)) <= 5
| project
    CreatedTime,
    AppName,
    CredentialOperation = OperationName,
    CredentialTime = TimeGenerated,
    TimeDelta = datetime_diff('second', TimeGenerated, CreatedTime),
    CorrelationId
| order by CreatedTime desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTU_bQBD9KyNfiCUXQtX2kDaVoiDaSC1FkJ4wQot3bA-s1-7uGohc97d31o6TABWXVs3F8Xx45r15M02gRYHBJDjBe5hVlaJEOCo1nGFG1pnuxcI9uRyOa6VgXmqHDy6Igh81mtXS_58EBwcwzzG5BUpB85dEVVkwmCDdoYTEoETtSCgLwvnXvoajAmOt0AFXn_mUKcxqSe5LmdlY_4T7HA0C6QytT7jyCaMQPoLIytFhHm5jvlXY93rCcGD6C-JgJqXvY0AUBz6a20UtYSlMxmWnUAlj8erGlnrkSsbLtUa98wxtWZsEbRhejC99bmXKG0ycp2khOfdJwj7JMPLOvoVnbkm2UmLlvRw39ySgXFIX6x-fUHsMKNlZGoOqa3sh38f6n5CSC8uszNE4Sj0nyMNgKizyPJyFQmiRYcFz-num1rkvEOWjbkrScEtaTkkz9I0IWBld5haIuLYjyR17qFeS0nS0V5CuHe5Fz6jb8hqG8GEKb3dGF2vg305I1FvWQ4s2_rVcNwQyiEdkPov84xz7IG87QuUE-5-AYO5LLV8GMZTalQRvn6kVf9Umhipv4x08QufVuV6_zSKbR4sc16_Hh2_A5QgpGevAOqxYTMBiEteKbM5z8vmvroXl1WXQltNRJ7jPVYVi-SzJqZ2T0R-HRVGgJO56h5QJNM2a2rYdSm-PAQgpuUTTbBhqW9Zk6lgLw40Yav5_qKlBvnA6WS30105rNpi8G0cB8f0zd0J9Zs2z6XB_vG7xHO_QkFtxf56Kuhh6nzMrWWm843Rbg70FOYNLTHJNXIo_dnEZBZ4btzrClDR1QNjcrK3LVeWJ_27RBEPkQh4TKslhTXDS3_JzbpASPOWdS6gSqjO33LqdWYt8r52psb1sfwNSnfAF_QUAAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ServicePrincipalName`, `Timestamp`.**

**Indicators of Suspicious App Creation:**
- **App created by non-admin user** — may indicate compromised account or insider threat
- **Credential added within seconds of creation** — scripted/automated persistence setup
- **Generic or obfuscated app names** — attacker trying to blend in
- **App created outside business hours** — stealth creation

---

## Query 4: Application Ownership Changes

**Purpose:** Detect when owners are added to applications — owners can manage credentials, making this a privilege escalation vector.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "PrivilegeEscalation"
title: "App Ownership Change: {{NewOwner}} added to {{TargetName}} by {{Actor}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
adaptation_notes: "Reduce `ago(90d)` to `ago(1d)` for scheduled detection. Row-level output per ownership change event. High-signal when followed by credential modifications (see follow-up query)."
-->
```kql
// Application & Service Principal Ownership Changes (Last 90 Days)
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| where OperationName in~ ("Add owner to application", "Add owner to service principal")
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend InitiatedByApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend Actor = iff(isnotempty(InitiatedByUser), InitiatedByUser, InitiatedByApp)
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| extend TargetType = tostring(Target.type)
| extend ModifiedProps = parse_json(tostring(Target.modifiedProperties))
| extend NewOwner = tostring(ModifiedProps[0].newValue)
| project
    TimeGenerated,
    OperationName,
    Actor,
    TargetName,
    TargetType,
    NewOwner,
    Result,
    CorrelationId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1V22rbQBD9lUEPRQLhOKUUGkjBjXsx5GIapy9RCFvt2J5UWqm7KztCVb-9s7rEipMU-lY_GOvs2bPnjHbGladEit6RN8nzhGJhKVNwsVWozZpyOFkLtULjhd7PAnW5wHvL3IMDGNJfwSXqDcUIc00qplwkTyXAPxXGwrsxTEVpgkhNCkn2NFuZSP2C7Ro1Ajmik7y1lKIfwHsQq8w_XAc7zomwuMp0CcfHEA1dnwklVpiispG3o1_kqJvlc47JB_wGn3dJCZkzCDYDsZOIvBD2Vk2XLO-TRV5jhguBSsJMkSV2JD-UV0yFY95jLHNXfi60wds7kyn_ARvQg2BU8I7m66FszuQL8pz039Q510iSyRNR7stOYps5r7Rc-mRUZjHNbenvhQnC_XjhnqGh5kLoFVoWfc5Zu_gVTVboGE0QXI9vnuxt3tAgYou-lKFdXZT5c3ssw0PyWSZpSSjnOsvNXz2O0gEVtSXndqB0jtvmag8PfaTOyUYKt99EUrQWcp3dYWwjBfxZ8L3-jMrdSZRhiz26oh3WvKHu9646jwAXvQN6U90j17lIbPdwkmmNSaM_k9zHukhwiibWlDuMu3mKlv25flHtvTcguHOElCj3GsRAVLweH77pebFQkDZ9B7FGyb1HIjEhYz-4MGDXxFqudzaUIJP4XNF6gQ26iCN2JBKu84Js0o2hJ7PjCKqqj1jXO2NVtSsN499LRprC1XUv-38lXWrkMaricqbOSBWWB-vR23HokbI8ZkTyhduDocPRuLN_iRvUZEv2nqKkIu1z9VOQF-b9mR8fjmRWSlbjAuO1Ij6SRa9vQs-5tuUUl-TamEMyXHWou06s5trc65kz-YkwkUyrvKv5uXs9LopXs2UzMQb5z8DqAuub-g-5CpvSSAYAAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Why This Matters:**
- App owners can add credentials, modify redirect URIs, and manage permissions
- Attacker adds themselves as owner → adds credential → gains persistent access
- Look for ownership changes followed by credential additions (correlate via `TargetName`)

**Follow-Up:** Cross-reference ownership changes with subsequent credential modifications:

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "Persistence"
title: "Ownership→Credential Chain: {{TargetName}} — owner added by {{OwnerAddedBy}}, credential changed by {{CredentialChangeBy}} {{DaysAfterOwnerChange}}d later"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
  - type: "user"
    identifier: "accountUpn"
adaptation_notes: "Multi-let correlation query: ownership change joined with credential modification within 7 days on same app. Very high-signal for persistence via app takeover. Reduce `ago(90d)` to `ago(7d)` for scheduled detection."
-->
```kql
// Ownership change followed by credential change on same app (Last 90 Days)
let OwnerChanges = AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName in~ ("Add owner to application", "Add owner to service principal")
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| project OwnerAddedTime = TimeGenerated, TargetName, OwnerAddedBy = InitiatedByUser;
AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName has "Certificates and secrets management" or OperationName has "credentials"
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| join kind=inner OwnerChanges on TargetName
| where TimeGenerated > OwnerAddedTime
| where datetime_diff('day', TimeGenerated, OwnerAddedTime) <= 7
| project
    OwnerAddedTime,
    TargetName,
    OwnerAddedBy,
    CredentialChangeTime = TimeGenerated,
    CredentialChangeBy = InitiatedByUser,
    OperationName,
    DaysAfterOwnerChange = datetime_diff('day', TimeGenerated, OwnerAddedTime)
| order by OwnerAddedTime desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VUW_aMBD-Kye_lEhRS9tJW7sxiYK2VeraaqNPTVV58RGuC3ZmO3QRY799Z0hKoDxNfZjGA0i-z3ff3Xf-mAstpyhORb8ockqlJ6Ph6lGjdRMqYDCROkMnYvGjRFuN8Kdn7MFBC5IuITA2eW4eUcG3ClKLCrUnmTdRTuq4DsiigM6FdB5OujCUlYsSnaNfpauLQQ_6pSJ_YTKX6F_wOEGLQCEU2N17mmIngvcgM9M5nkRrzFWBdtnBZahF-jd0EtFXCkxID96E-k2XiYhhK-rQzihFKCzplAqZJ2KZnbtGrWAkbcZce1BI6_D-wRnd8cZ5RmedVfALOlPaFF0U3Xbvnt1d8urB1qV9Ra7IZRWi7XrnmniGHtVZdcPU2hd3MWjBo2i_5BvLr-ummaf0hTUPmNZD5wGgGtGSV_j5iDoMEVXc4hy3sGcVI7eovU30i0g2kY41GaD1NA4y8TJIHoRD3ijvYCq1zHDKq5UIMHbn5fXuuUT8h-I9GNLwnbTqkQ5ru_Fy-Jmtua6HvKErq7Ap_BqnOB6kulc0Hnf2lKz24u2l2LwbwbsevG4tVaKBP5ugeHXYWqdt1FlVHw2e1Fu1tHMxd0N37WVTqL0n9Vkwn_7Yo20NkBP8xQjYHG2Z4xBdaqkIZdgih-jDE-O56pW_8CbzhGW4tWVEvLXlUffwVYNLpa43vWWkLuYzlj0DPyHOFTxqRjkyiOvKfGXcM65p7D4zkjk_ohH5PHj7k1lzocOTo_Xkgr-TPoX5fC3OYrHBp6bMrj6ftwVbLOLnPl_jnkvDSXcNXAETR9vw_bdGOLbIf3o6rc71Z9Ilm5E4PXzTjQVp5jyT-Sd2Cz473u_W_L_iDC35islPUVE5bRobcJeZsSFwzfzIsUWkyNEpeYsjTCeauBYnu72LRaDrqyGOKWwzd8fH8_p0VBVB0bDcokGeqw-EuWLYXNxcXzaC10KJBTN2feeQ_7q9LXERv2Syu8UfdhHuDEMIAAA) — prefilled every 3 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `Timestamp`.** (entity mapped to the query's own column)

---

## Query 5: Consent Grants & Permission Changes

**Purpose:** Monitor OAuth2 consent grants and delegated permission changes — attackers use illicit consent grants to access data.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Consent/Permission Change: {{OperationName}} on {{TargetName}} by {{Actor}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
adaptation_notes: "Reduce `ago(90d)` to `ago(1d)` for scheduled detection. Row-level output per consent/permission event. Covers illicit consent grant attack (T1550.001)."
-->
```kql
// Consent Grants & Permission Changes (Last 90 Days)
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| where OperationName in~ (
    "Add delegated permission grant",
    "Remove delegated permission grant",
    "Consent to application",
    "Add app role assignment to service principal",
    "Remove app role assignment from service principal"
  )
| extend InitiatedByUser = tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName)
| extend InitiatedByApp = tostring(parse_json(tostring(InitiatedBy)).app.displayName)
| extend Actor = iff(isnotempty(InitiatedByUser), InitiatedByUser, InitiatedByApp)
| extend Target = parse_json(tostring(TargetResources))[0]
| extend TargetName = tostring(Target.displayName)
| extend ModifiedProps = parse_json(tostring(Target.modifiedProperties))
| extend PermissionDetails = tostring(ModifiedProps)
| project
    TimeGenerated,
    OperationName,
    Actor,
    TargetName,
    Result,
    PermissionDetails,
    CorrelationId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1VUW_aQAz-K1YeJiIhSqtp0ip1EgOtQyot2uhTqapbzgR3yV1253SLGPvt84UwUmin7m08VNT3ffbn785mFRmVY3QaDa3xaBjOnTLs4RVM0eXkPVkDw6UyKfqoG30r0VUz_MHCODqCF5Cgc6E8w9s-jFTl47kZlJr4wqZ-bn7C9yU6BApAFtIdU46dGN6BSm3neBnvMEPFmFpXwdkZzKNBUWSUqMCZKKNSzEXGPNrBrwp09fGltCcFfkFnbkA-wtUaNGaYSkYNxU5xGrqYR90t8BPm9gFfht06wRbUTlsLEKrKCTibIShJkpq8IXh0D5QgFI5MQoXKDjU8xVw4mz_FDdTaOLkmNBrGhpiC_vfVtcDhTGp6FnzaKZTzeHfvren8ibXgcdwrhVH_mW4LBEOfSS-38m_Zpa2eJl9kqtpPO0jYBq20WHTIG8uYF1x19pqJu_vtdfcEtXPOlEuRJelTyjaHn9Db0iXo4_imf3vArV9Tq8VN9LkeJlbTglBPnS38X8v28hYUHVMQ0Mq0m6sRsqLMt0U8KlOzCmfvMeHNI5rJTJ2jCfOAunlYj8ajidWON9933TYB8aXMuPnnQE0TH1rnMKvzjrVsC1dmOEKfOCpCTHbGxMrlyL1eDUpenkDSTE262R_KPDOZSbNL5uVJ__g1KGaVfEXnQV4mUCbjRryfLExiIhfpQStWPZGjMnF2Rpy19t3RwcY6hdXqkT3rNcjharXzRCJfKonUjq3X29T_UasLh7KqTVKNzYRMybK8T9_0uxEZloWhso_yyCV03Os32j_jAzriSoTnqKnMt01t926wzKGWqqSyQV1NIDmxwxkmS0NSTzLe3HajgOFqhAsKkyhSJbxqorOqCO6HSY22yLH-QJhpga2i6-mlHNfGRmvR6wfeo_zasCtxfbv-DYsfKAKvBgAA) — prefilled every 1 h rule (adapted: time window ago(90d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

**Indicators of Illicit Consent Grant (T1550.001):**
- **Consent granted to unknown/external application** — phishing-based consent attack
- **High-privilege permissions (Mail.Read, Files.ReadWrite.All)** — data exfiltration capability
- **User-consented app with broad scope** — should be admin-consented only
- **Consent followed by immediate data access** — correlate with sign-in logs

---

## Query 6: All ApplicationManagement Activity — Operation Breakdown

**Purpose:** High-level summary of all application management operations for baselining normal activity.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Summary/aggregation query — summarizes by OperationName with `count()`, `dcount()`, `countif()`. Output is one row per operation type, not per event. Use for baselining, not detection."
-->
```kql
// ApplicationManagement Operation Summary (Last 90 Days)
AuditLogs
| where TimeGenerated > ago(90d)
| where Category == "ApplicationManagement"
| summarize
    Count = count(),
    SuccessCount = countif(Result == "success"),
    FailureCount = countif(Result == "failure"),
    Actors = dcount(coalesce(
        tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName),
        tostring(parse_json(tostring(InitiatedBy)).app.displayName)
    )),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by OperationName
| extend FailureRate = round((FailureCount * 100.0) / Count, 1)
| order by Count desc
```

**Use this for:**
- Establishing baseline of normal application management volume
- Identifying unusual operations or spikes
- Confirming expected automated operations are running
- Spotting failed operations that may indicate unauthorized attempts

---

## Query 7: Credential Expiry Risk — Apps with Credentials Approaching Expiration

**Purpose:** Use Microsoft Graph API to identify applications with secrets/certificates nearing expiration. This is a Graph API query, not KQL — use with the Graph MCP tool.

**Graph API Approach:**

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Graph API query, not KQL — cannot be deployed as a custom detection. Use with the Graph MCP tool for point-in-time credential inventory."
-->
```
GET /v1.0/applications?$select=displayName,appId,passwordCredentials,keyCredentials
```

Then check `passwordCredentials[].endDateTime` and `keyCredentials[].endDateTime` against current date.

**Note:** AuditLogs only capture credential *changes*, not current credential state. For a point-in-time inventory of active credentials and their expiry dates, use Graph API.

---

## Detection Rule Deployment

### Recommended Scheduled Analytics Rules

**Rule 1: Credential Added to Application by Non-Automated Actor**

- **Query:** Query 1 filtered to `| where isnotempty(InitiatedByUser)`
- **Schedule:** Every 15 minutes, lookup last 20 minutes
- **Severity:** Medium
- **Entity Mappings:** Account → Actor, CloudApplication → TargetName
- **Tactics:** Persistence (T1098.001)

**Rule 2: Ownership Change Followed by Credential Modification**

- **Query:** Query 4 follow-up query (ownership → credential correlation)
- **Schedule:** Every 1 hour, lookup last 2 hours
- **Severity:** High
- **Entity Mappings:** Account → OwnerAddedBy, CloudApplication → TargetName
- **Tactics:** Persistence, Privilege Escalation

**Rule 3: New Application Registration**

- **Query:** Query 3 (new app registrations)
- **Schedule:** Every 30 minutes, lookup last 35 minutes
- **Severity:** Informational (Medium if credentials added at creation)
- **Entity Mappings:** Account → Actor, CloudApplication → AppName
- **Tactics:** Persistence (T1136.003)

---

## Tuning Recommendations

### Reducing False Positives

1. **Exclude known automated service accounts:**
   ```kql
   | where Actor !has "ConnectSyncProvisioning"
   | where Actor !has "Device Registration Service"
   | where Actor !has "Power Virtual Agents Service"
   ```

2. **Focus on human-initiated changes only:**
   ```kql
   | where isnotempty(tostring(parse_json(tostring(InitiatedBy)).user.userPrincipalName))
   ```

3. **Exclude specific known-good applications:**
   ```kql
   | where TargetName !in ("<YourConnectSyncApp>", "<YourPasswordProtectionProxy>")
   ```

### Increasing Detection Sensitivity

1. **Include all ApplicationManagement operations:**
   ```kql
   | where Category == "ApplicationManagement"
   // Remove OperationName filter to see everything
   ```

2. **Alert on any credential added to first-party Microsoft apps:**
   ```kql
   | where TargetName has_any ("Microsoft", "Office", "Azure", "Graph")
   ```

---

## Investigation Workflow

When a credential change alert fires:

1. **Identify the actor:**
   - Is this a known admin or service account?
   - Check sign-in logs for the actor around the same time — were they compromised?

2. **Examine the target application:**
   - What permissions does this app have? (Check Graph API: `/v1.0/applications/{id}?$select=requiredResourceAccess`)
   - Does this app have access to sensitive data (Mail, Files, Directory)?

3. **Check for lateral activity:**
   - Did the actor make other changes in the same session? (Correlate by `CorrelationId`)
   - Were permissions/consent grants added around the same time? (Query 5)

4. **Verify credential type:**
   - Client secrets expire (max 2 years) — lower risk if short-lived
   - Certificates can be long-lived — higher risk for persistence

5. **Response actions:**
   - If unauthorized: Remove the credential immediately via Azure Portal or Graph API
   - Revoke sign-in sessions for the actor: `Revoke-MgUserSignInSession`
   - Review Conditional Access: Ensure workload identity policies cover the app
   - If app owner was compromised: Remove ownership, rotate all app credentials

---

## Additional Resources

**Microsoft Documentation:**
- [Application and service principal objects in Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [Monitor app credential changes](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/recommendation-remove-unused-credential-from-apps)
- [Workload identity protection](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-overview)

**MITRE ATT&CK:**
- [T1098.001 - Account Manipulation: Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/)
- [T1136.003 - Create Account: Cloud Account](https://attack.mitre.org/techniques/T1136/003/)
- [T1550.001 - Use Alternate Authentication Material: Application Access Token](https://attack.mitre.org/techniques/T1550/001/)

---

## Version History

- **v1.0 (2026-02-06):** Initial query collection created
  - 7 queries covering credential lifecycle, ownership, consent, and baselining
  - All queries verified against live Sentinel AuditLogs
  - Schema validated: `InitiatedBy` and `TargetResources` use `tostring()` + `parse_json()` pattern
  - Known pitfall documented: OperationName trailing spaces
