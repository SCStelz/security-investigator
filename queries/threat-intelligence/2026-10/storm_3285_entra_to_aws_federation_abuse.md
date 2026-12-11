# Storm-3285 — Entra ID to AWS Federation Abuse Hunts

**Created:** 2026-12-10  
**Source date:** 2026-10-19  
**Platform:** Both  
**Tables:** AWSCloudTrail, EntraIdSignInEvents, CloudAppEvents  
**Keywords:** Storm-3285, Entra ID, AWS IAM Identity Center, SAML federation, AssumeRoleWithSAML, ConsoleLogin, AWS Federated Access, AWS Single-Account Access, temporary credentials, privileged role assumption, IAM role and policy changes, CreateRole, AttachRolePolicy, CreateSAMLProvider, CreateAccessKey, DeleteBucket, DeleteStack, CloudFormation, Amplify, MfaFromCredential, inherited authentication, password spray, destructive cloud operations  
**MITRE:** T1078.004, T1548.005, T1550.001, T1550.004, T1606, T1098.003, T1578.002, T1485  
**Domains:** identity, cloud  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-3285* (Defender TI actor profile; the profile reports it was first created on 2026-10-19, which is the source date used here; activity observed since mid-August 2026). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-3285** is a Microsoft-tracked cross-cloud activity campaign that abuses legitimate federation between **Microsoft Entra ID and AWS IAM Identity Center**. The actor uses access to a valid Entra workforce identity or authenticated session to sign in to Microsoft 365 and to assume pre-existing privileged AWS roles over SAML/SSO, obtaining temporary credentials without a native AWS password or long-term key. Observed activity includes rapid reconnaissance, creation and modification of IAM roles and policies and other cloud resources, access to OneDrive, SharePoint, Exchange Online and OAuth-enabled applications, and **destructive AWS operations** (deleting IAM objects, storage resources, application components and 16 CloudFormation stacks). Microsoft reports no confirmed initial-access mechanism: the identity or session was already valid, and inherited authentication context (`MfaFromCredential`) suggests replayed credentials rather than a fresh MFA challenge. The profile lists five source IP addresses tied to password spraying and follow-on AWS sessions; one of them (`104[.]28[.]228[.]78`) is shared Cloudflare infrastructure and is for correlation only.

Coverage here uses those five IPs plus behavior: the IP sweep across AWS, Entra and Microsoft 365 telemetry, Entra sign-ins to AWS enterprise applications in a risky or non-MFA context, Entra sign-ins followed by AWS role use under the same identity, first-seen federated identity-to-role pairs, high-risk IAM changes and destructive AWS operations.

### TTP Summary

| Capability | TTP |
|---|---|
| Indicators | Five published source IPs across AWS CloudTrail, Entra sign-ins and Microsoft 365 activity (T1078.004) — Query 1 |
| Initial access | Successful Entra sign-in to an AWS enterprise application with a non-MFA requirement or elevated risk (T1078.004, T1606) — Query 2 |
| Credential and session reuse | Entra sign-in to AWS applications followed by AWS role use under the same identity, flagging a source-IP mismatch (T1078.004, T1550.001, T1550.004) — Query 3 |
| Privilege escalation | First-seen federated identity-to-role pairs, flagging privileged role names (T1078.004, T1548.005) — Query 4 |
| Persistence / defense impairment | High-risk AWS IAM changes: roles, policies, access keys, SAML and OIDC providers (T1098.003, T1578.002) — Query 5 |
| Impact | Destructive AWS operations: bucket, CloudFormation stack, Amplify app and branch, and IAM object deletion (T1485) — Query 6 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **The profile has no confirmed initial-access method** | Every query assumes a valid identity or session; none detects how the credential was obtained. |
| **`MfaFromCredential` is not exposed in the Defender sign-in table** | The source's inherited-authentication signal could not be tested directly in `EntraIdSignInEvents`; Query 2 uses the documented `AuthenticationRequirement` and risk columns as a proxy and will miss replayed MFA claims that look like normal MFA. |
| **Shared Cloudflare IP** | `104[.]28[.]228[.]78` is shared infrastructure; the source says to use it for correlation, not standalone attribution. |
| **Session-name correlation depends on federation shape** | Queries 3 and 4 assume the AWS role session name carries the user's sign-in name (typical for SAML federation with the default `RoleSessionName`). Tenants that map a different session name or use IAM Identity Center permission-set sessions need that mapping adjusted. |
| **Source-IP mismatch is common** | The browser IP at Entra sign-in often differs from the IP AWS records (proxies, split tunnels, AWS-internal hops); Query 3's `IpMismatch` is a lead, not a verdict. |
| **Legitimate cloud administrators change IAM and delete resources** | Queries 5 and 6 exclude AWS service principals and common SDK user agents (as the source queries do) but still match administrators; allow-list approved change windows and automation roles. |
| **AWS tables are Sentinel connector tables** | `AWSCloudTrail` needs the Amazon Web Services connector; Queries 1 and 3 to 6 return nothing without it. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published Storm-3285 source IP sweep](#query-1-published-storm-3285-source-ip-sweep) | Investigation | `CloudAppEvents` + `EntraIdSignInEvents` |
| 2 | [Successful Entra sign-in to an AWS application without MFA or with ...](#query-2-successful-entra-sign-in-to-an-aws-application-without-mfa-or-with-elevated-risk) | Investigation | `EntraIdSignInEvents` |
| 3 | [Entra sign-in to an AWS application followed by AWS role use under ...](#query-3-entra-sign-in-to-an-aws-application-followed-by-aws-role-use-under-the-same-identity) | Investigation | `EntraIdSignInEvents` |
| 4 | [First-seen federated identity-to-role pairs](#query-4-first-seen-federated-identity-to-role-pairs) | Dashboard | — |
| 5 | [High-risk AWS IAM changes](#query-5-high-risk-aws-iam-changes) | Investigation | `ManagementEvent` |
| 6 | [Destructive AWS operations](#query-6-destructive-aws-operations) | Investigation | `ManagementEvent` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Storm-3285*, transcribed from the Perception Threat Intelligence report for the catalog record (Indicators section; the report shows them defanged); the original public source was not supplied, so values were not re-checked against a public page. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to the Sentinel Data Lake for more than 30 days.

| Type | Value | Context |
|---|---|---|
| IP address | `202[.]89[.]67[.]133` | Source IP associated with password spraying activity in Entra followed by suspicious AWS activities |
| IP address | `103[.]240[.]76[.]28` | AWS Identity Center administrator session seen from an IP address known to conduct password spray activity in Entra |
| IP address | `143[.]105[.]1[.]64` | Suspicious IP address conducting password spray activity on Entra with successful sign-in to AWS Identity Center |
| IP address | `94[.]73[.]38[.]35` | High-confidence cross-cloud access chain involving Entra ID authentication to AWS SSO |
| IP address | `104[.]28[.]228[.]78` | Follow-on AWS console and administrative activity after Entra-to-AWS federation; shared Cloudflare infrastructure; use for correlation, not standalone attribution |

---

## Query 1: Published Storm-3285 source IP sweep

**Purpose:** Retrospective sweep for the five published source IPs across the three places the source says they appear: AWS CloudTrail (any API call or console event from the IP), Microsoft Entra sign-ins (any attempt, successful or failed) and Microsoft 365 cloud-app activity. A clean result is the expected outcome; a hit on the first four IPs is a published Storm-3285 indicator, and a hit on `104.28.228.78` needs corroboration because it is shared infrastructure.  
**Severity:** High  
**MITRE:** T1078.004

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-source union (AWSCloudTrail, EntraIdSignInEvents, CloudAppEvents) with no single impacted entity, so it is a hunting sweep, not a Detection Wizard candidate. Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (a listed IP in each of the three sources matched, including an Entra value with padding; a non-listed IP in each did not). IPs are transcribed from the TI report's Indicators section. The Cloudflare-shared IP must be corroborated. A Sentinel analytics rule could map the AWS and Entra entities if promoted."
-->

```kql
let SourceIPs = dynamic(["202.89.67.133", "103.240.76.28", "143.105.1.64", "94.73.38.35", "104.28.228.78"]);
union isfuzzy=true
    (AWSCloudTrail
    | where TimeGenerated > ago(30d)
    | where SourceIpAddress in (SourceIPs)
    | project Timestamp = TimeGenerated, Source = "AWSCloudTrail", IPAddress = SourceIpAddress, Actor = tostring(coalesce(UserIdentityArn, SessionIssuerArn)), Activity = strcat(EventSource, ":", EventName), ErrorCode, ReportId = AwsEventId),
    (EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where trim(@"\s+", IPAddress) in (SourceIPs)
    | project Timestamp, Source = "EntraIdSignInEvents", IPAddress, Actor = AccountUpn, Activity = Application, ErrorCode = tostring(ErrorCode), ReportId),
    (CloudAppEvents
    | where Timestamp > ago(30d)
    | where trim(@"\s+", IPAddress) in (SourceIPs)
    | project Timestamp, Source = "CloudAppEvents", IPAddress, Actor = AccountDisplayName, Activity = strcat(Application, ":", ActionType), ErrorCode = "", ReportId)
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is activity from a published Storm-3285 IP; scope the account or AWS role session, and pivot to Queries 3 to 6. The sweep is limited to the 30-day Advanced Hunting window; repeat it in the Sentinel Data Lake for older history.

---

## Query 2: Successful Entra sign-in to an AWS application without MFA or with elevated risk

**Purpose:** Finds successful sign-ins to the AWS enterprise applications that federate Entra ID to AWS (for example *AWS Federated Access* and *AWS Single-Account Access*, or a custom SAML application with AWS in its name) where the authentication requirement is not multifactor, or the sign-in or aggregate risk level is medium or higher. This follows the source's detection opportunity: successful cloud-identity sign-ins without expected MFA or from unfamiliar infrastructure.  
**Severity:** Medium  
**MITRE:** T1078.004, T1606

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Successful sign-in to {{Application}} by {{AccountUpn}} without MFA or with elevated risk"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "Confirm the user's current risk state in Microsoft Entra ID Protection and the Conditional Access result, review the source IP against the published Storm-3285 IPs (Query 1), and check AWS CloudTrail for role use by the same identity (Query 3). Revoke sessions and require re-authentication if the sign-in is not recognised."
adaptation_notes: "Single table; executed in Advanced Hunting (30 days). The match logic was proven with a synthetic datatable (a single-factor sign-in, a medium sign-in risk and a high aggregate risk matched; a clean MFA sign-in, a failed sign-in and a non-AWS application did not). The telemetry baseline confirmed AWS federation applications appear in EntraIdSignInEvents with AuthenticationRequirement and risk columns populated. The source's MfaFromCredential and inherited-authentication signal is not a column in this table, so replayed MFA claims are not detected. The application match uses the name containing AWS; extend it with your federation application IDs. False-positive rate against real activity was not measured."
-->

```kql
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where Application has "AWS" and ErrorCode == 0
| where AuthenticationRequirement != "multiFactorAuthentication" or RiskLevelDuringSignIn >= 50 or RiskLevelAggregated >= 50
| project Timestamp, ReportId, AccountObjectId, AccountUpn, Application, ApplicationId, IPAddress, Country, AuthenticationRequirement, ConditionalAccessStatus, RiskLevelDuringSignIn, RiskLevelAggregated, IsManaged, IsCompliant, SessionId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2WbW_bNhDHv8pNbxYDimGva1YESAHDiTED9ZrFDvaiKQZGPElcKFLlgxPD83ffHS3HctcBez3slSzyeA__-_HkbWZEg9lltoxFgd6XUcONCU6AV5U5VwaCBWFg8tsSRNtqVYigrIFnFWobAyxmE7AuvQJqXIuAEpzyT1mefYnoNit8CeQ--ZzLJTmdm5s1muAfzJ_wXKNDUKZCz25_D6rBswG8B1HZs3E9ONpMesFr4eEho5QeMspNwo1z1k2tRLi6glHvTAw1ReqO3eGXqBw2tALfXZGDJuqgZqII1p1akluq6Y6q-IBr1NfRUYb71OH9FbwdnWxPqsphlQpPmxy_dfYPLAKsqB4fRNPmcIetdWEuc5gUhY0mfHxkk97CfWvyfp0nL2w3v51I6ahLOUz5gNvk_1wj2xipeFXoSWruMogQ6fA3K8u_VRHF9AthRLX_ObUNJSTY-ZL8pbSo0S5qvEZfONVyOGr3TBnpwR-Z6mjyjBMlnHiiJNG1BAv20SKTWgQoUaKjFDoa59d8kk-dlSQ-vpCmeu9m1llK2FeZkOCNJdWm8bxTt9vNuXcCiuiDbWA5WXz4G9fpMJGvgge-HYMOJ85bnMgNrseUImsbIFFVJqpSLD51uEsc-qBtuiWgWW8-2qBUsWGLWlUUbgirmpZLq7V99nsvNroCv_cgMRA5HN-2DFU0Kmwu-3IX2kZ5riSnGjZH9Q_XFl9a8kCSdfe3dCRGNKVoFPXXUfWlEz64WITocEg9FhpdWKmgvxoWvTGx3fZ43e3gccNLr2zTyr-ZGinQ_zT9t2kquVQ0xWZuFsrEgD67vBjlmeImroX-mZKjpfFw1AGxpMocBSca9rUdSJlS8ZV1vDGnxNVh1tF-o4LDFRa1URSM3H3KVuPRT--Go9GPtL0aX4wuss80vrCwDYkuUU6SEGSa0fAslWuSVNGjI6GK6By3JklNUz3wlwsWqnDW2zIc2bp19iAp08MuerP4ABYNcmpuTs-1wudeT2jOU2MFKRzSahsftfI16bskDJrzNz-8e0s2Hs5-5S8sjAd5ilPUWDwl3KbcsJUTSgPz7axORfCNTGEIQ3htZ-flzWBI36i1faL9_Wzfs99BSc_zr3BV5QmOHbGsZmXoGkpu9D7GNZbKqE7aT9tudbVpeZjck7qvlnM5U6glmW2z-9tfaPs4QLIdAeIn3iP9oyCacPd59xePc04twAgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows when AWS federation sign-ins always satisfy MFA and carry low risk. A hit is an AWS-application sign-in that skipped MFA or carried elevated risk; compare the IP and device to the user's normal pattern.

---

## Query 3: Entra sign-in to an AWS application followed by AWS role use under the same identity

**Purpose:** Correlates the Entra-to-AWS chain the source describes: a successful Entra sign-in to an AWS enterprise application, followed within 2 hours by AWS API activity from an assumed-role session whose session name is the same sign-in name. `IpMismatch` is true when none of the AWS source IPs equals the Entra sign-in IP.  
**Severity:** Low  
**MITRE:** T1078.004, T1550.001, T1550.004

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-source join of EntraIdSignInEvents and AWSCloudTrail (a Sentinel connector table). Executed in Advanced Hunting (30 days) and the join logic was baselined on live data (federated assumed-role sessions whose session name is the sign-in name exist). A source-IP mismatch is common in normal federation, so it is a lead rather than a detection; Perception also rated its own version as requiring tuning. The Detection Wizard cannot map the AWS resource entity (Perception maps AmazonResource), and the join key depends on the role session name being the user's sign-in name."
-->

```kql
let CorrelationWindow = 2h;
let EntraAwsSignIns = EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where Application has "AWS" and ErrorCode == 0
    | where isnotempty(AccountUpn)
    | extend IdentityName = tolower(trim(@"\s+", AccountUpn))
    | project EntraSignInTime = Timestamp, EntraReportId = ReportId, IdentityName, AccountUpn, AccountObjectId, Application, EntraIPAddress = IPAddress, ConditionalAccessStatus, RiskLevelDuringSignIn;
let AwsRoleUse = AWSCloudTrail
    | where TimeGenerated > ago(30d)
    | where EventTypeName == "AwsApiCall" and UserIdentityType =~ "AssumedRole"
    | extend RoleSessionName = extract(@"^arn:[^:]+:sts::[0-9]{12}:assumed-role/[^/]+/([^/]+)$", 1, UserIdentityArn)
    | extend IdentityName = tolower(RoleSessionName)
    | where IdentityName matches regex @"^[^@\s/]+@[^@\s/]+\.[^@\s/]+$"
    | project AwsTime = TimeGenerated, AwsEventId, IdentityName, UserIdentityArn, SessionIssuerArn, RecipientAccountId, SourceIpAddress, EventSource, EventName;
EntraAwsSignIns
| join kind=inner (AwsRoleUse) on IdentityName
| where AwsTime between (EntraSignInTime .. EntraSignInTime + CorrelationWindow)
| summarize AwsEventCount = count(), AwsOperations = make_set(EventName, 10), AwsAccounts = make_set(RecipientAccountId, 5), AwsSourceIps = make_set(SourceIpAddress, 5), FirstAwsUse = min(AwsTime), LastAwsUse = max(AwsTime) by EntraReportId, EntraSignInTime, IdentityName, AccountObjectId, Application, EntraIPAddress, RiskLevelDuringSignIn
| extend IpMismatch = not(AwsSourceIps has EntraIPAddress)
| project EntraSignInTime, EntraReportId, IdentityName, AccountObjectId, Application, EntraIPAddress, AwsSourceIps, IpMismatch, RiskLevelDuringSignIn, AwsEventCount, AwsOperations, AwsAccounts, FirstAwsUse, LastAwsUse
| order by EntraSignInTime desc
```

**Expected results:** Rows are expected wherever AWS federation is in use. Triage the rows with `IpMismatch` true and an elevated `RiskLevelDuringSignIn`, an AWS operation list that includes IAM or deletion calls, or an Entra IP that also appears in Query 1.

---

## Query 4: First-seen federated identity-to-role pairs

**Purpose:** Finds federated identities that assumed or signed in to an AWS role in the last 7 days that they had not used in the preceding window (days 8 to 30), using successful `AssumeRoleWithSAML`, `ConsoleLogin` and `SwitchRole` events. `PrivilegedRole` flags role names that suggest administrator, power-user, full-access or owner permissions, matching the source's privileged role assumption through federation.  
**Severity:** Low  
**MITRE:** T1078.004, T1548.005

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline-comparison query over AWSCloudTrail (a Sentinel connector table; the baseline window is 8 to 30 days and the detection window is the last 7 days). Executed in Advanced Hunting (30 days); the first-seen logic and privileged-name flag were exercised on live data. The Detection Wizard cannot map the AWS resource entity (Perception maps AmazonResource), so this is a hunting query; a Sentinel analytics rule could map it. A new tenant role or onboarding legitimately creates new pairs; allow-list approved role onboarding. SAML-user rows carry a principal identifier rather than an ARN, so the actor key falls back to the principal or user name."
-->

```kql
let Baseline = AWSCloudTrail
    | where TimeGenerated between (ago(30d) .. ago(7d))
    | where EventSource in~ ("sts.amazonaws.com", "signin.amazonaws.com") and EventName in~ ("AssumeRoleWithSAML", "ConsoleLogin", "SwitchRole") and isempty(ErrorCode)
    | extend Req = parse_json(RequestParameters)
    | extend ActorKey = tostring(coalesce(UserIdentityArn, SessionIssuerArn, UserIdentityPrincipalid, UserIdentityUserName)), TargetRole = tostring(coalesce(Req.roleArn, SessionIssuerArn))
    | summarize by ActorKey, TargetRole;
AWSCloudTrail
| where TimeGenerated > ago(7d)
| where EventSource in~ ("sts.amazonaws.com", "signin.amazonaws.com") and EventName in~ ("AssumeRoleWithSAML", "ConsoleLogin", "SwitchRole")
| where isempty(ErrorCode)
| extend Req = parse_json(RequestParameters)
| extend ActorKey = tostring(coalesce(UserIdentityArn, SessionIssuerArn, UserIdentityPrincipalid, UserIdentityUserName)), TargetRole = tostring(coalesce(Req.roleArn, SessionIssuerArn))
| where isnotempty(ActorKey) and isnotempty(TargetRole)
| join kind=leftanti (Baseline) on ActorKey, TargetRole
| extend PrivilegedRole = tolower(TargetRole) matches regex @"admin|poweruser|fullaccess|owner|breakglass"
| summarize EventCount = count(), PrivilegedRole = max(PrivilegedRole), SourceIps = make_set(SourceIpAddress, 5), arg_max(TimeGenerated, AwsEventId, EventName, UserIdentityType, RecipientAccountId) by ActorKey, TargetRole
| project TimeGenerated, ReportId = AwsEventId, ActorKey, TargetRole, PrivilegedRole, EventName, UserIdentityType, RecipientAccountId, EventCount, SourceIps
| order by TimeGenerated desc
```

**Expected results:** A few rows are normal after role or user onboarding. Prioritise `PrivilegedRole` true, source IPs outside your normal egress, and rows whose identity also appears in Queries 2 or 3.

---

## Query 5: High-risk AWS IAM changes

**Purpose:** Detects the persistence and defense-impairment changes the source describes: successful IAM writes that create or attach roles and policies, create access keys or login profiles, or add SAML and OIDC providers, grouped per actor, source IP and hour. A hit needs two or more changes, two or more distinct operations, or any single critical operation such as `CreateAccessKey`, `UpdateAssumeRolePolicy`, `AttachRolePolicy`, `PutRolePolicy`, `CreatePolicyVersion` or `CreateSAMLProvider`. As in the source's own queries, AWS-internal sources and AWS service or common SDK user agents are excluded.  
**Severity:** Medium  
**MITRE:** T1098.003, T1578.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "AWSCloudTrail is a Sentinel connector table and the Detection Wizard cannot map the AWS resource entity (Perception maps AmazonResource from the affected ARN), so this is a hunting query; a Sentinel analytics rule could map the actor ARN. Executed in Advanced Hunting (30 days). Tuning found by testing: excluding AWS-internal and service user agents, SDK clients and automation sessions, the way the source queries do, removed service-driven noise. Legitimate administrators and infrastructure-as-code pipelines also match; add an approved-role and change-window allow list when promoting. The predicate was exercised on live data."
-->

```kql
let HighRiskIamOperations = dynamic(["CreateRole", "UpdateAssumeRolePolicy", "AttachRolePolicy", "PutRolePolicy", "CreatePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "AttachUserPolicy", "PutUserPolicy", "AttachGroupPolicy", "PutGroupPolicy", "CreateUser", "CreateAccessKey", "UpdateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateSAMLProvider", "UpdateSAMLProvider", "CreateOpenIDConnectProvider", "UpdateOpenIDConnectProviderThumbprint", "AddUserToGroup"]);
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where EventTypeName == "AwsApiCall" and EventSource =~ "iam.amazonaws.com"
| where ManagementEvent == true and ReadOnly == false and isempty(ErrorCode)
| where EventName in~ (HighRiskIamOperations)
| where SourceIpAddress !in ("AWS Internal", "ssm.amazonaws.com", "cloudformation.amazonaws.com")
| where UserAgent !endswith "amazonaws.com" and UserAgent !startswith "aws-sdk-go" and UserAgent !startswith "aws-sdk-java"
| extend ActorArn = tostring(coalesce(UserIdentityArn, SessionIssuerArn))
| where isnotempty(ActorArn)
| summarize EventCount = count(), DistinctOperations = dcount(EventName), Operations = make_set(EventName, 25), AwsEventIds = make_set(AwsEventId, 10), arg_max(TimeGenerated, AwsEventId, UserIdentityType, RecipientAccountId, UserAgent, AWSRegion) by ActorArn, SourceIpAddress, WindowStart = bin(TimeGenerated, 1h)
| where EventCount >= 2 or DistinctOperations >= 2 or array_length(set_intersect(Operations, dynamic(["CreateAccessKey", "CreateLoginProfile", "UpdateAssumeRolePolicy", "AttachRolePolicy", "PutRolePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "CreateSAMLProvider", "UpdateSAMLProvider"]))) > 0
| project TimeGenerated, ReportId = AwsEventId, ActorArn, UserIdentityType, RecipientAccountId, SourceIpAddress, UserAgent, AWSRegion, EventCount, DistinctOperations, Operations, WindowStart
| order by TimeGenerated desc
```

**Expected results:** Rows are expected from approved cloud administrators and pipelines. Prioritise federated sessions, a source IP from Query 1, access-key or SAML-provider creation, and IAM changes minutes after an Entra sign-in in Query 3.

---

## Query 6: Destructive AWS operations

**Purpose:** Detects the destructive impact the source reports: successful deletion of S3 buckets, CloudFormation stacks, Amplify apps and branches, and IAM roles, users, groups, policies, access keys and identity providers. As in the source's own queries, AWS-internal sources and AWS service or common SDK user agents are excluded.  
**Severity:** High  
**MITRE:** T1485

<!-- cd-metadata
cd_ready: false
adaptation_notes: "AWSCloudTrail is a Sentinel connector table and the Detection Wizard cannot map the AWS resource entity (Perception maps AmazonResource), so this is a hunting query; a Sentinel analytics rule could map the actor ARN. Executed in Advanced Hunting (30 days); the match logic was proven with a synthetic datatable (DeleteStack and DeleteRole from a browser user agent matched; an SDK client, an AWS service source, a failed call and a read-only call did not). Authorised infrastructure teardown and automation also match; add an approved-role and change-window allow list when promoting. The operation list is the source's four destructive actions plus IAM deletions from the Perception proposal; extend it for other services in scope."
-->

```kql
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where EventTypeName == "AwsApiCall" and ManagementEvent == true and ReadOnly == false and isempty(ErrorCode)
| where EventName in~ ("DeleteBucket", "DeleteStack", "DeleteApp", "DeleteBranch", "DeleteRole", "DeleteUser", "DeleteGroup", "DeletePolicy", "DeleteRolePolicy", "DeleteUserPolicy", "DeleteGroupPolicy", "DeleteAccessKey", "DeleteSAMLProvider", "DeleteOpenIDConnectProvider")
| where SourceIpAddress !in ("AWS Internal", "ssm.amazonaws.com", "cloudformation.amazonaws.com")
| where UserAgent !endswith "amazonaws.com" and UserAgent !startswith "aws-sdk-go" and UserAgent !startswith "aws-sdk-java"
| extend ActorArn = tostring(coalesce(UserIdentityArn, SessionIssuerArn))
| summarize EventCount = count(), DistinctOperations = dcount(EventName), Operations = make_set(EventName, 25), AwsEventIds = make_set(AwsEventId, 10), arg_max(TimeGenerated, AwsEventId, UserIdentityType, RecipientAccountId, UserAgent, AWSRegion) by ActorArn, SourceIpAddress, WindowStart = bin(TimeGenerated, 1h)
| project TimeGenerated, ReportId = AwsEventId, ActorArn, UserIdentityType, RecipientAccountId, SourceIpAddress, UserAgent, AWSRegion, EventCount, DistinctOperations, Operations, WindowStart
| order by TimeGenerated desc
```

**Expected results:** 0 rows in an environment without ad hoc deletions by interactive principals. A hit on a federated session is high priority; confirm change tickets, then pivot to Queries 3 to 5.

---

## General Tuning Notes

1. **IOC refresh.** The five IPs are proxy and spraying infrastructure and rotate quickly; refresh from current Microsoft Threat Intelligence and extend the Query 1 sweep to the Sentinel Data Lake for more than 30 days.
2. **Connector prerequisite.** Queries 1 and 3 to 6 need the Amazon Web Services CloudTrail connector in Microsoft Sentinel; without it they return nothing, which is not evidence of safety.
3. **Inherited-authentication gap.** The source's `MfaFromCredential` and inherited-authentication context is not a column in `EntraIdSignInEvents`; Query 2 is a proxy. If your tenant ingests the non-interactive or Entra sign-in logs into Sentinel, check the authentication details there.
4. **Deferred behaviors** (list for a later extension): AWS resource provisioning by a federated identity after a suspicious role assumption (T1578.002; the source's `CreateRole`/`CreateStack`-style operations are high volume in normal operation and need a per-role baseline); Microsoft 365 collection bursts across Exchange, SharePoint and OneDrive (T1114.002, T1213.002, T1530; covered by the multi-mailbox and bulk-download hunts in the Storm-3014 campaign and not duplicated here); sign-in correlation to the five IPs by endpoint or proxy logs.
5. **CD-readiness summary.** Query 2 is `cd_ready: true`; Queries 1 and 3 to 6 are hunting queries because their entities are AWS resources or a multi-source union that the Detection Wizard cannot map. Each query was executed in Advanced Hunting, and every query that returned no rows was proven with a synthetic positive and negative. False-positive rates against real activity were not measured. Before promoting, restore the detection-style time predicate (`ingestion_time() > ago(...)`) in place of `Timestamp > ago(30d)`; the Detection Wizard link does this adaptation.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-3285* (Defender TI catalog; public URL not supplied)
- MITRE ATT&CK — [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/), [T1548.005 Temporary Elevated Cloud Access](https://attack.mitre.org/techniques/T1548/005/), [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/), [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/), [T1485 Data Destruction](https://attack.mitre.org/techniques/T1485/)
- Microsoft Learn — [Advanced hunting schema reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- Companion file: [`queries/threat-intelligence/2026-11/storm_3014_valid_account_cloud_data_extortion.md`](../2026-11/storm_3014_valid_account_cloud_data_extortion.md)
