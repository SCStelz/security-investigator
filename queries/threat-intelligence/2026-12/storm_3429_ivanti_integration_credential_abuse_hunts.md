# Storm-3429 — Ivanti Integration Credential Abuse, Graph Reconnaissance and Mailbox Collection Hunts

**Created:** 2026-12-31  
**Source date:** 2026-12-21 (catalog_created; low confidence)  
**Platform:** Microsoft Defender XDR  
**Tables:** EntraIdSpnSignInEvents, GraphAPIAuditEvents, AzureActivity, CloudKeyVaultEvents  
**Keywords:** Storm-3429, Ivanti ITSM, Ivanti integration credentials, exposed client secret, service principal, app-only access, agentic offensive framework, AOF, Microsoft Graph, mailbox search, $search, credential keywords, message collection, addPassword, addKey, listKeys, storage account keys, listClusterAdminCredential, Key Vault SecretList, KeyList, CertificateList, VM runCommand, python-requests, Python-urllib, curl, Intune, cloud-hosted infrastructure  
**MITRE:** T1199, T1078.004, T1526, T1087.004, T1098.001, T1552, T1114.002, T1119, T1555.006, T1651  
**Domains:** identity, spn, cloud, email  
**Timeframe:** Last 30 days (Graph discovery and Key Vault hunts use 7 days; configurable)  
**Source:** Microsoft Threat Intelligence — *Activity Profile: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access* (Microsoft Threat Analytics; catalog entry created 2026-12-21, source date basis `catalog_created`, low confidence; activity described from 2026-12-18; public URL not supplied). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the source's own hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

Microsoft reports that since 18 December 2026 **Storm-3429** has used client secrets that customers stored in **Ivanti ITSM** integrations to authenticate as customer-owned Microsoft Entra **service principals**, with no interactive sign-in and no MFA. Microsoft assesses that an unnamed **agentic offensive framework** automated the activity from rotating cloud-hosted infrastructure using scripted HTTP clients (`python-requests`, `Python-urllib`, `curl`).

With app-only tokens the actor enumerated tenant, user, group, role, application and Intune data through Microsoft Graph, searched mailboxes for credential-related terms and retrieved selected full messages, and tried to persist by adding secrets and certificates to other applications. Where permissions allowed it retrieved Azure storage account keys and AKS cluster-admin credentials, listed Key Vault secrets, keys and certificates, and submitted VM Run Command requests (execution not confirmed). The source stresses that an IP match alone does not prove compromise and that the exposed identities are customer integration applications, not a software vulnerability.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Failed app-only sign-ins to several applications from one address (secret probing) (T1078.004) — Query 1 |
| Initial access | One service principal signing in from several addresses, countries and resources within an hour (T1199, T1078.004) — Query 2 |
| Discovery | Graph reconnaissance across organization, users, groups, applications and Intune devices (T1526, T1087.004) — Query 3 |
| Persistence | An application adding secrets or certificates to another application or service principal (T1098.001) — Query 4 |
| Credential access / collection | Mailbox keyword search followed by retrieval of full messages (T1552, T1114.002, T1119) — Query 5 |
| Collection | Bulk application-driven message retrieval across several mailboxes (T1114.002, T1119) — Query 6 |
| Credential access | Application retrieval of storage account access keys (T1552) — Query 7 |
| Credential access | Application listing of Key Vault secrets, keys and certificates with denied requests (T1555.006) — Query 8 |
| Execution | VM Run Command submissions accepted from an application identity (T1651) — Query 9 |
| Command and control | Published actor IP addresses across sign-in, Graph and Azure activity (T1078.004) — Query 10 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Behaviors are not actor-unique** | Graph discovery, mailbox search, credential addition and Azure key operations are performed by legitimate integrations, backup tools, posture scanners and management automation. Correlate the application, source address and sequence; do not attribute on one hit. |
| **App identities do the same operations legitimately** | Queries 7, 8 and 9 flag operations that management services, security scanners and infrastructure automation perform routinely. They ship with empty `Authorized*` lists and are `cd_ready: false`; populate the lists with verified application IDs and resources before promoting any of them. |
| **`AzureActivity.ResourceId` can be empty** | A rule that requires `ResourceId` never matches where the column is blank. Queries 7 and 9 fall back to `_ResourceId` (lower-cased) for the target resource. |
| **High-volume tables time out** | `GraphAPIAuditEvents` and `CloudKeyVaultEvents` are very large. Keep the time filter first; Queries 3 and 8 default to 7 days and can be widened where capacity allows. |
| **Graph request URIs carry the host** | `RequestUri` is a full URL (host included, sometimes a doubled slash). The queries strip scheme and host before matching path shapes. |
| **Mailbox search needs the `$search` request** | Queries 5 and 6 depend on request URIs that include `$search`; applications that search in the request body or through other endpoints are not matched. |
| **Source IPs are Microsoft observations and rotate** | Query 10 is retrospective. The advisory-only address has different provenance and Microsoft observation is not claimed for it. |
| **User agents are not indicators** | `python-requests`, `Python-urllib` and `curl` are common; they are listed for context only and are not used as match keys. |
| **`EntraIdSpnSignInEvents` needs Entra ID P2** | The table is absent without it; Queries 1, 2 and 10 return nothing rather than an error on some tenants. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Failed app-only sign-ins to three or more applications from one IP ...](#query-1-failed-app-only-sign-ins-to-three-or-more-applications-from-one-ip-address) | Investigation | `EntraIdSpnSignInEvents` |
| 2 | [Service principal authenticating from several addresses, countries ...](#query-2-service-principal-authenticating-from-several-addresses-countries-and-resources-within-an-hour) | Investigation | `EntraIdSpnSignInEvents` |
| 3 | [Application-driven Graph discovery across organization, users, grou...](#query-3-application-driven-graph-discovery-across-organization-users-groups-applications-and-devices) | Investigation | `GraphAPIAuditEvents` |
| 4 | [Credential added to an application or service principal by an appli...](#query-4-credential-added-to-an-application-or-service-principal-by-an-application) | Investigation | `GraphAPIAuditEvents` |
| 5 | [Credential-keyword mailbox search followed by message retrieval](#query-5-credential-keyword-mailbox-search-followed-by-message-retrieval) | Investigation | `GraphAPIAuditEvents` |
| 6 | [Bulk application-driven message retrieval across several mailboxes](#query-6-bulk-application-driven-message-retrieval-across-several-mailboxes) | Investigation | `GraphAPIAuditEvents` |
| 7 | [Application retrieval of storage account access keys](#query-7-application-retrieval-of-storage-account-access-keys) | Investigation | `AzureActivity` |
| 8 | [Application listing Key Vault secrets, keys and certificates with d...](#query-8-application-listing-key-vault-secrets-keys-and-certificates-with-denied-requests) | Investigation | `CloudKeyVaultEvents` |
| 9 | [VM Run Command submission accepted from an application identity](#query-9-vm-run-command-submission-accepted-from-an-application-identity) | Investigation | `AzureActivity` |
| 10 | [Published Storm-3429 IP addresses across sign-in, Graph and Azure a...](#query-10-published-storm-3429-ip-addresses-across-sign-in-graph-and-azure-activity) | Investigation | `AzureActivity` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence activity profile, transcribed from the Perception Threat Intelligence report's Indicators section; the original public article was not supplied, so values were not re-checked against a public page. Addresses are defanged below; Query 10 uses plain forms. The first 11 were observed by Microsoft in service-principal sign-ins and Graph activity; the next 12 were also listed in the Ivanti advisory according to the article; the last is listed in the Ivanti advisory only. Indicators rotate — refresh from current Microsoft Threat Intelligence or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| IPv4 | `43[.]162[.]217[.]241` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]162[.]133[.]89` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `119[.]28[.]10[.]96` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `101[.]32[.]76[.]2` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]132[.]115[.]221` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]132[.]131[.]52` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]162[.]132[.]81` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `101[.]32[.]72[.]225` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]132[.]193[.]105` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]154[.]207[.]124` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `129[.]226[.]120[.]225` | Service-principal sign-ins and Graph activity observed by Microsoft |
| IPv4 | `43[.]135[.]41[.]35` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]135[.]19[.]148` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]129[.]162[.]44` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]135[.]87[.]132` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]135[.]15[.]21` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]132[.]198[.]185` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]132[.]192[.]10` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `101[.]32[.]202[.]214` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `124[.]156[.]107[.]54` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `43[.]159[.]193[.]195` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `150[.]109[.]104[.]46` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `101[.]32[.]207[.]229` | Microsoft-observed; also listed in the Ivanti advisory |
| IPv4 | `129[.]226[.]67[.]248` | Listed in the Ivanti advisory; Microsoft observation not claimed |
| User agent | `python-requests/2.31.0` | Observed scripted sign-in client; common, nonunique contextual artifact |
| User agent | `Python-urllib/3.12` | Observed scripted sign-in client; common, nonunique contextual artifact |
| User agent | `curl/7.88.1` | Observed scripted sign-in client; common, nonunique contextual artifact |

No malicious domains, mailbox addresses, hashes, certificate thumbprints or attacker-added credential values were published. Application display names containing Ivanti (for example "Ivanti Service Manager") are investigation pivots, not indicators.

---

## Query 1: Failed app-only sign-ins to three or more applications from one IP address

**Purpose:** Finds source addresses whose failed service-principal sign-ins hit three or more different applications with the codes for an invalid client secret (7000215), an expired secret (7000222), an application not in the tenant (700016) or a failed client assertion (700027), the secret-probing step that precedes successful app-only access. Adapted from the source's own hunting query. Misconfigured integrations produce the same errors, so a hit needs context.  
**Severity:** Low  
**MITRE:** T1078.004

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation over the whole hunting window grouped by source address; a scheduled rule would need a time bin and a persistence threshold to avoid re-alerting on the same address. Hunting form uses Timestamp > ago(30d) as the first filter; the source query's logic is otherwise unchanged. Zero-result query: proven with a synthetic datatable (positive: one address failing against three applications with three listed error codes; negatives: two applications only, managed identities, an unrelated error code). Requires Microsoft Entra ID P2 for the EntraIdSpnSignInEvents table."
-->

```kql
EntraIdSpnSignInEvents
| where Timestamp > ago(30d)
| where IsManagedIdentity == false
| where ErrorCode in (7000215, 7000222, 700016, 700027)
| summarize FailedSignIns = count(),
    ApplicationIds = make_set(ApplicationId, 100),
    ServicePrincipalNames = make_set(ServicePrincipalName, 100),
    ErrorCodes = make_set(ErrorCode),
    Countries = make_set(Country),
    UserAgents = make_set(UserAgent, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by IPAddress
| extend DistinctApplications = array_length(ApplicationIds)
| where DistinctApplications >= 3
| order by DistinctApplications desc, FailedSignIns desc
```

**Expected results:** 0 rows. A hit is one address failing against several applications; check whether the address is a known integration or scanner before escalating.

---

## Query 2: Service principal authenticating from several addresses, countries and resources within an hour

**Purpose:** Detects a confidential-client service principal (not a managed identity) with successful sign-ins from at least three IP addresses in at least two countries to at least two resources within one hour, the rotating cloud-hosted infrastructure pattern of the actor's app-only sign-ins. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1199, T1078.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Service principal {{ServicePrincipalName}} signed in from multiple countries and addresses"
impactedAssets:
  - type: cloudApplication
    identifier: appId
    column: ApplicationId
recommendedActions: "A service principal authenticated from several addresses and countries to several resources within an hour. Review the application, its stored credentials and the source addresses (compare with the published indicators in Query 10), check for Graph reconnaissance and credential changes from the same application (Queries 3 and 4), and rotate the client secret if the activity is unexplained."
adaptation_notes: "Single table with a let list and a summarize, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's thresholds (3 addresses, 2 countries, 2 resources per hour) were kept unchanged and the query was not flagged for re-testing. Zero-result query: proven with a synthetic datatable (positive: three addresses, two countries, two resources in one hour; negatives: a single country, a managed identity, failed sign-ins). Globally distributed integrations and multi-region automation can match; add verified application IDs to AuthorizedAuthenticationClients after review. Requires Microsoft Entra ID P2. False-positive rate against real activity was not measured."
-->

```kql
let AuthenticationWindow = 1h;
let MinimumIPs = 3;
let MinimumCountries = 2;
let MinimumResources = 2;
let AuthorizedAuthenticationClients = dynamic([]); // optional: verified multi-region integration application IDs
EntraIdSpnSignInEvents
| where Timestamp > ago(30d)
| where ErrorCode == 0 and IsManagedIdentity == false and IsConfidentialClient == true
| where isnotempty(TenantId) and isnotempty(ServicePrincipalId) and isnotempty(ApplicationId)
| where isnotempty(IPAddress) and isnotempty(Country) and isnotempty(ResourceId) and isnotempty(ReportId)
| where not (ApplicationId in~ (AuthorizedAuthenticationClients))
| extend TenantId = tolower(TenantId), ServicePrincipalId = tolower(ServicePrincipalId), ApplicationId = tolower(ApplicationId), Country = tolower(Country), ResourceId = tolower(ResourceId)
| summarize DistinctIPs = dcount(IPAddress), DistinctCountries = dcount(Country), DistinctResources = dcount(ResourceId),
    SourceIPs = make_set(IPAddress, 100), Countries = make_set(Country, 100), Resources = make_set(ResourceId, 100),
    FirstObserved = min(Timestamp), arg_max(Timestamp, ReportId, IPAddress, Application, ServicePrincipalName, ResourceDisplayName)
    by TenantId, ServicePrincipalId, ApplicationId, WindowStart = bin(Timestamp, AuthenticationWindow)
| where DistinctIPs >= MinimumIPs and DistinctCountries >= MinimumCountries and DistinctResources >= MinimumResources
| project Timestamp, ReportId, TenantId, ServicePrincipalId, ApplicationId, WindowStart, FirstObserved, DistinctIPs, DistinctCountries, DistinctResources, SourceIPs, Countries, Resources, IPAddress, Application, ServicePrincipalName, ResourceDisplayName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X32_bNhD-Vw56mQ0oqb0W25oiBQyn3fTQLasN7CEJAkY6W1wlUiMpO26W_e27o2SJqrU9DH1cHgKId7w7fvfdDz9FSpQYXUQrNDuZIlRGqlRWogBRuxyVk6lwUm1hY3QJFndoWJZlBq1FG0Oqa-WMRAtCZUCnujYpfe2ly6WiQ8jpJIqjP2o0hzU-OvJWoINFYF-r36TK9B4uYZ6_uVUs_yCVLOsyubZ0-nJ4uOycXsK3Q9HHLoJexK60kZ8xGzpdFpI-WDM7EA4yndzcTd_AixegK5aL4gLowXIjMYOyLpw8M7glAUjlcGu8ERBVVbQGIbmyt-odxSaSbFWpldyqRL3bsZdb9SfsczRIl7doWf3eyRInU3gLYqsn83za67wzRpulzhAuL2HmsU3sB6HEFrMk4ye4A4s2orDYipdabaSXiaJ5Gms4U2Pg2yrtsKzcYbJGJZRLsqm_HghaLlwfqTCisujfTNJR88n1omHJyeUme4eT82PqRvx9xEobN3BFMhjGQcD-RUf_nuypN0E0RPJwhIAY4HSh92h6VGI4xSHQGwEphmE4vfIQrhhaBAKNIyYx9CgE4gAaDt_WZSn4jXAliUkqdU2ZZL4aA-jjTiEsmVat93lUCounVQo8x7cK6G_VfHuHpfiE9xYDlzHMZ7PuiY2_Tqv1eNQJ3XU6vcNWrfH6XhrrfnmwBDsyMqVUkzWVj3WirMiWMNv7Ujz2Z2y-IU0MQXRBKk4z_DM1wz4sQqUqxIEPp00QD4eOMmP0-IIAMTRdbeWEoVKEhzDkeLQBBvwOM_v2MmyHXBunae11loOWfJrbXrM7Y7eV0b9j6mAUwf_67HiYuDh81gg5R6gY94QLWBWQ5yukl8aTqQu8Qpsa6Vs_DakrdAQHgUgzrm-sZ2nTWe3JwJxwRxJEZN-kQbZdeupHIZVsSrHaTV2ApalwJpVtZqpwUKCwDlxuEOkt_XQFHqCdeK-DYev0UHIyeLVCP3ljsotgtGvGeFroOjvLtXUcotoYMmDq1NXEuEo4h4aubvwdkTptvrE83860Kg5d3OewIDtIo5280lSkRg2f0VAQem_PCUtRoHFr6YrxzeLpaSwxz8_egQ-rQcZP3KrAL3aMDp6jp__T9nXStjFIS5pKD4mi_lA7Qvjiu1kc8bJjdqL4ieKio_n5rAV-xesgYcUbnd4f07EUtBtpw6eJkgz-wmNI8lI6g2tMcyXJE9m6idbz-evXJFrPZ9__cD6bvYruqBgx1WVJE5qGeMp5JdVoMZK8YEklYMZ3VE-aQQqOKv-0rZ5Tj9hJ3Dd4hh1FErEs4UvOUvrXcKvxwLqNucD1hN5RCUqSJxOrVPVDIW3u05ixXW08YX7l9ZgGHo2yNMf0E2y0gR-NqHJgNJQS0lqh0mbZ652TtuB9snm8D4KKabCUTtg2P_2lv_uKpyXv6kwu9Fe64iC7xIuOSHLHaybxpFb4SM1SUnkyU5oSucKN5AT79Nw8tafrQ8Vlv2TGBt24u5Vk7yUWGV15ikieZJzacH5Ez0Q5uyD86KcCb6_Pd89_AwgHQ3KoDAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a service principal with sign-ins from several addresses and countries to several resources in one hour.

---

## Query 3: Application-driven Graph discovery across organization, users, groups, applications and devices

**Purpose:** Detects an application identity that, within 30 minutes, successfully reads at least four of five Graph discovery categories (organization, users, groups and roles, applications, devices and Intune) and includes both application and device discovery, the post-authentication reconnaissance sequence. A clean result is zero rows outside inventory and posture tooling.  
**Severity:** Low  
**MITRE:** T1526, T1087.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Discovery"
title: "Broad Graph discovery by application {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: appId
    column: ApplicationId
recommendedActions: "An application read tenant, user, group, application and device data through Graph in one burst. Identify the application and its owner, check whether it is an inventory, posture or management tool, review the source address and the sign-in that issued the token, and look for credential additions (Query 4) and mailbox access (Queries 5 and 6) from the same application."
adaptation_notes: "Single table with let thresholds and a summarize, scheduled 1H. Hunting form uses a 7-day window because GraphAPIAuditEvents is very large; the detection form uses ingestion_time(). Perception's category rules and thresholds were kept unchanged and the query was not flagged for re-testing. Zero-result query: proven with a synthetic datatable (positive: five categories including applications and devices within 30 minutes; negatives: a burst without device discovery; only successful requests count toward the category threshold). Inventory, backup and posture tools can match; add verified application IDs to AuthorizedInventoryClients after review. False-positive rate against real activity was not measured."
-->

```kql
let DiscoveryWindow = 30m;
let MinimumCategories = 4;
let AuthorizedInventoryClients = dynamic([]); // optional: verified inventory or posture application IDs
GraphAPIAuditEvents
| where Timestamp > ago(7d)
| where EntityType =~ "app" and RequestMethod =~ "GET"
| where toint(ResponseStatusCode) between (200 .. 299)
| where isnotempty(TenantId) and isnotempty(ApplicationId) and isnotempty(ServicePrincipalId) and isnotempty(ReportId)
| where not (ApplicationId in~ (AuthorizedInventoryClients))
| extend UriPath = url_decode(tostring(split(replace_regex(RequestUri, @"(?i)^https?://[^/]+", ""), "?")[0]))
| extend UriPath = replace_regex(UriPath, @"(?i)^/(v1\.0|beta)/", "/")
| extend Category = case(
    UriPath matches regex @"(?i)^/(organization|domains)(/|$)", "organization",
    UriPath matches regex @"(?i)^/users/?$|^/users/[^/]+/(memberOf|transitiveMemberOf)/?$|^/users/[0-9a-f-]{36}/?$", "users",
    UriPath matches regex @"(?i)^/(groups|directoryRoles|roleManagement/directory)(/|$)", "groups_roles",
    UriPath matches regex @"(?i)^/(applications|servicePrincipals|oauth2PermissionGrants)(/|$)", "applications",
    UriPath matches regex @"(?i)^/devices(/|$)|^/deviceManagement/(managedDevices|detectedApps)(/|$)", "devices",
    "")
| where isnotempty(Category)
| extend TenantId = tolower(TenantId), ApplicationId = tolower(ApplicationId), ServicePrincipalId = tolower(ServicePrincipalId)
| summarize CategoryCount = dcount(Category), Categories = make_set(Category, 5),
    HasApplications = countif(Category == "applications"), HasDevices = countif(Category == "devices"),
    FirstObserved = min(Timestamp), arg_max(Timestamp, ReportId, IpAddress, UriPath, ResponseStatusCode)
    by TenantId, ApplicationId, ServicePrincipalId, WindowStart = bin(Timestamp, DiscoveryWindow)
| where CategoryCount >= MinimumCategories and HasApplications > 0 and HasDevices > 0
| project Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, WindowStart, FirstObserved, CategoryCount, Categories, HasApplications, HasDevices, IpAddress, UriPath, ResponseStatusCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XW1MbNxT-K5qdPKyni21IQhsyhLqQix-YUOJOHzBh5NWxrbIrbSQtxsHkt_fTXuxdMB2mL30pD6ysc3Qu37no6C5QPKXgIBhkWSJj7qRWO8LIG1Lso-HZnAlpY31DZsl4bLS1TJsZV_J7wRqx3JKxEZsZnWf48o0Yy7gSTNCNjMkGUfAth5AR3TpoS8ixk1rwn1IJvWCH7GU_fTtWnnYqlUzz9Jg7mmkjyYL6qqINcjfH3ncSQwUznTbL40Ri4ZnEEv7IOLy47LxlvR7TmTeFJwcMmuRUkmCyPgVPWKatyw017WbDEztWhfODs-EgF9K99yewuWKLOYFbqhlZz3vlZEphh71jfKbD3Xlnw_NeOemWo2VG7PAHGwfQMA4KSM4JUFh3SvBDlMSP70fjYHPWaalceE42A4z0xXGX22MtqMMm5BaE2IR7_T7rdtnemzcNndIq7SjN3DIckeLKDUWnUNkgNAK9hfqFjI_XmZEqlhlPtrCcU6aNl7zRCxprCwZEP7D1ZKg6xWkkA0H4H0aecTdH-HKTXAmK4WroEBlYMQstxLrQUJbwmK4Mzeg2rCDEwYj9Og7CI9n5Oncus0cHvd7F197lT-MgAq7joOM_R_he9C-fUNoWXe1v5PbCm93xuNtfAXve6ZWC8WkKqxJ1CWkxtxSOFcNfrSLlLp4jhwsFDbnNSloJnXKpbCfsrV50SiVNOnaeJbSox97Ri1W9LNDohSmlEzKfpytnuLLSocJPq61Oi72_84bvTHcu717u34NQWlLQnmtCWDaDlZCGYh_zc52QXRn8P-WKzyhFBvTW1KbH5ckrz_p8dc2es7IPEtiuNEcW7p2RSaW14EFl-wRsaG0KeK7Wqq8VUlb1z4Z7YVqsxUnJtxLk4C4JVElLdyVnrbbI2a0VXedYM-_qKkfeOZ3oBZlN4UesXZEblnYLiNjjom8wb-kI3gCbpyn3pb3O_WOdK-dbcOwXG3Mj1mrjKb-mK0sbhoi97lTOf-J20LxAUE1elpyGmwI7fBQwaMDBCugnz6yBrpV9kMa6zxOfMOQdTqUKR2jn1vE0g0xuZlcpv93sRaxufREbZgMhDFlceeuGsaVfl5omy3WgHgRlG_YRKy9EiDEez0nTrujhtdnIlXYg3h1uuUV9K38I8jvWr_drDLHlxWZG_4WkZVsR-LceRW3go7bZzWSJHprajPNzQ4DBw-QJnZCNjSyGAYwfJ0UxejhaF78UVFzazM05LFlIN5cKU4lPjdx5nTaPodtO8yRZoiNwARmOJcStY1OdG6anbIrW-mh2ijcxCP9hgCoCUXS_9igV1XNUwTBULldUXcwqTnIBwkSjWTW92UxfGzsiuEbF0LPju6J3t-JGM9ZKcbRIrnDC-gsWiy4bsBj-eQabJw4NiX0no2HkAqNg7ixAa4xUXmk9UzmtE1zgXYSAJ2TcSLrEj5q_Gc3FI4RQJE3r7-5aaXV_X0v5P5L_aSSnppS3HKrTEsvgYL8fBRhYUc88-QTssLXb7Vfx-kJ-8nZLP_XrRR3Fuuh9CGuXQEulMzSieK6kH_CCg4tgtPt6bx-k0W7_l5-7_f6r4BIlDR9T3LMCF2pc4OqfMO0c8EFlruhSZWyq0ERPYssdB6rgmc2rsCNptCI2gU-uy4ZFVk2XBfQPhUhkoV4orwbzQnztmzL4DAgeauC-xjZaA4sXSLqeGQqYI9h9I2lR6LAAE4bxss8VaoptOVM7MM0nN2TbnMp9p68JeejZEq2vkceGxYYKq3nixciy5Ye_-7cYe1UmHubOZKJv8b7zFVESfXq_Lqj7HTY1Oi0V463YdNwnRFloJzTFZVNF4uKu2vWvHwTmONG5aJTz-tRQfJCUCBy58w_QoWg_RPH7HpllBxbzQnDgTE73l_d_A7i6WTSzDgAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an application that read at least four discovery categories, including applications and devices, in one 30-minute window.

---

## Query 4: Credential added to an application or service principal by an application

**Purpose:** Detects a successful Graph `addPassword` or `addKey` call made by an application identity against another application or against a service principal other than itself, the persistence step of adding secrets and certificates. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1098.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Application {{ApplicationId}} added a credential to {{CredentialTarget}}"
impactedAssets:
  - type: cloudApplication
    identifier: appId
    column: ApplicationId
recommendedActions: "An application added a secret or certificate to another application or service principal. Identify the calling application and the target, check whether the change was an approved credential-rotation job, review the sign-in that issued the token, and remove the added credential if it is unexplained. Match the new key against later sign-ins from the target."
adaptation_notes: "Single table with let lists, scheduled 1H. Hunting form uses Timestamp > ago(30d) and a cheap substring prefilter (addPassword or addKey) ahead of the path parsing; the detection form uses ingestion_time(). Perception's logic was kept unchanged and the query was not flagged for re-testing. Zero-result query: proven with a synthetic datatable (positives: addPassword on another application, addKey on another service principal; negatives: a service principal adding a key to itself, a GET request, a failed request, a path that is not a credential call). Credential-rotation automation can match; add verified caller application IDs or target object IDs to the Authorized* lists after review. False-positive rate against real activity was not measured."
-->

```kql
let AuthorizedCredentialClients = dynamic([]); // optional: verified credential-rotation application IDs
let AuthorizedCredentialTargets = dynamic([]); // optional: "applications:<object id>" or "serviceprincipals:<object id>"
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where EntityType =~ "app" and RequestMethod =~ "POST"
| where RequestUri has_any ("addPassword", "addKey")
| where toint(ResponseStatusCode) between (200 .. 299)
| where isnotempty(TenantId) and isnotempty(ApplicationId) and isnotempty(ServicePrincipalId)
| where not (ApplicationId in~ (AuthorizedCredentialClients))
| extend UriPath = url_decode(tostring(split(replace_regex(RequestUri, @"(?i)^https?://[^/]+", ""), "?")[0]))
| extend UriPath = replace_regex(UriPath, @"(?i)^/(v1\.0|beta)/", "/")
| extend TargetType = tolower(extract(@"(?i)^/(applications|servicePrincipals)/[0-9a-f-]{36}/(?:addPassword|addKey)/?$", 1, UriPath)),
         TargetObjectId = tolower(extract(@"(?i)^/(?:applications|servicePrincipals)/([0-9a-f-]{36})/(?:addPassword|addKey)/?$", 1, UriPath)),
         CredentialAction = extract(@"(?i)/(addPassword|addKey)/?$", 1, UriPath)
| where isnotempty(TargetType) and isnotempty(TargetObjectId)
| where TargetType != "serviceprincipals" or TargetObjectId !~ ServicePrincipalId
| extend CredentialTarget = strcat(TargetType, ":", TargetObjectId)
| where not (CredentialTarget in~ (AuthorizedCredentialTargets))
| project Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, IpAddress, TargetType, TargetObjectId, CredentialTarget, CredentialAction, RequestMethod, ResponseStatusCode, RequestId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227jNhD9lVmhDxIq37bAonGbTY1k2xpFsMbGfbK8ASOObW4kUiUpO17H-fYOJTmWfOkWfW5eHJGcmTNnDme48SRL0et71xo5SitYAoxz5GAVMAksyxIRMyuUBKXBoF6KGCHTQsYio8MP64NjXuj9laNej_HJkt8ELQxyu1BafEW-j3KdCPrHwCXwNUEQsT-ZBj9BpwMqc25Y0oclajEThCV-NWtpZUs0dWTDGxPJc5HGTM_xG5Eir-bO9H9WD18wtiD4-8hzeUdelflr4geHIvmbZtliMBoOci7sh6VLLpLPsFqgRhByjsb5vrciRT-A98Dmyu8tgv2ZD4TWrsfrDOHypUREwZnk8AmJUWNvkZLj5ebo493YRd0ZV0f-1AIWzNwzuQafXHA-YsaslOaRF0Kx8AeuI68W1iohrf8JTUaZ4x2xm5trxTGAB7QrRAn-224X2m14e3FRsxNGKotpZtf-GCWTdsiDAm1tY7An9cTuXUnpaEcpHdm7p1PQtCcSX2jpvJaCwpxkhxSHmBgxu6Cq5zq55xhTSr5VxlK0uW_Ir_U1ZgmL8V7jHJ_8PYUh_BJ5_pUIPi-szcxVv9OZfO5Mvy85JPbczxX9TrrTM0Gbrqv1vd-Ov-xFUbv7TByzoFM67lR1qZyVui31QFVK1Aq1T3uaxdbfO6oL99kcUGqCzqTbumCtWWu6-eHdtuNf9WuieC71EHSuvnMQeuEugyAIIwm7vxLJx0LuVId_QkPuv4HHbwAK_huife0HcdEBLuEACxHzb7ye1vMr80eabVJRM69V683lqX5RNpIDKt-8wPEtqGngsItRnqRgYreG0Umn79I6i624S0euzl6nqmGWys60KrrcmPqWsSzNQuo1mdIUgSJWFz-Exk0NTyQVwjAbcK7RmBDq4Juow6OUw6Nih82G6D4Pm9frkSGneaTzBG_QxFoUDZ-m0g1aCmeAgcnjmDDN8gSKDg412biClcqBmCUJpIzj8cCjAYBF66aWzoQ0lvaVJeIPh-fr9okxWhrYBbkW1mAyC-mDDqA2wpAU6DD9ZKBmDhG1MPJBU9GlQDKJUVualBQKTRsGECdIjojrPKE6G_iKWoFWK9MmNlhCp8fCJm7s1-oGm02jittt9RJgtfnrngWbzWGNttud3_9p3tE8006BMl4P5a2QOZl4_Xfd0KNpS7BY8rvKNS312t2Kujt07x27Jt5S5CJPd5xeU7y50m5jtAdKu6mwGscYL6RwYvf6E2_c61782O52e96UdE9TL02pjyAvb45xFW-yuitxmafjr5Zl-Qg8yfIRt20YFgWarQtKXSUdf41YxKHbs9XFjhcYP7oeVVWFrKgyc4QVM1X1tVqeef99UQ8hcb8UuCpMjZjLlpCuuK4YJscqmHpEahkutsaU3BWrZdo1XYsZKcIVMZf4RLNbSORtuGU2XhQGksI84l58CdGjd0ENzLRKa7k5AZRqvcGZkKIif7KpVl3rc4_uROV80Hg7l_tD_qvAhJPJxl1R6mKNq0rfW1KSGRiD9Mi2OsftdPs3U-HrlMwLAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an application adding a credential to a different application or service principal.

---

## Query 5: Credential-keyword mailbox search followed by message retrieval

**Purpose:** Detects an application identity that searches a mailbox through Graph for credential terms (`password`, `secret`, `credential`, `token`, `apikey`) and, within 30 minutes and from the same address, retrieves individual full messages from the same mailbox (no `$select`, or a `$select` that includes the body), the actor's search-select-retrieve workflow. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1552, T1114.002, T1119

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Credential search then message retrieval by application {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: appId
    column: ApplicationId
recommendedActions: "An application searched a mailbox for credential terms and then read full messages. Identify the application and the mailbox, review the Mail.Read application permission and the source address, check MailItemsAccessed audit records for the retrieved message IDs, and revoke the application's credentials if the activity is unexplained."
adaptation_notes: "Self-join of one table on application, service principal, source address and mailbox, scheduled 1H. Hunting form uses Timestamp > ago(30d) and a cheap prefilter on the request URI ahead of the parsing; the detection form uses ingestion_time(). Perception's logic was kept unchanged and the query was not flagged for re-testing. Zero-result query: proven with a synthetic datatable (positives: a message GET without $select and a message GET with $select including body, both within 30 minutes of the search from the same address and mailbox; negatives: retrieval after 40 minutes, retrieval from a different address, retrieval selecting only subject, retrieval from a different mailbox). Mail-archiving and e-discovery applications can match; add verified application IDs to AuthorizedSequenceClients after review. False-positive rate against real activity was not measured."
-->

```kql
let CredentialTerms = dynamic(["password", "passwords", "secret", "secrets", "credential", "credentials", "token", "tokens", "apikey"]);
let CollectionDelay = 30m;
let AuthorizedSequenceClients = dynamic([]); // optional: verified mail-archiving or e-discovery application IDs
let Requests = materialize(
    GraphAPIAuditEvents
    | where Timestamp > ago(30d)
    | where EntityType =~ "app" and RequestMethod =~ "GET"
    | where RequestUri has "/messages"
    | where toint(ResponseStatusCode) between (200 .. 299)
    | where isnotempty(TenantId) and isnotempty(ApplicationId) and isnotempty(ServicePrincipalId) and isnotempty(IpAddress) and isnotempty(ReportId)
    | where not (ApplicationId in~ (AuthorizedSequenceClients))
    | extend RelativeUri = replace_regex(RequestUri, @"(?i)^https?://[^/]+", "")
    | extend UriPath = url_decode(tostring(split(RelativeUri, "?")[0])), UriQuery = extract(@"\?([^#]*)", 1, RelativeUri)
    | extend UriPath = replace_regex(UriPath, @"(?i)^/(v1\.0|beta)/", "/")
    | extend MailboxValue = extract(@"(?i)^/users/([^/]+)/", 1, UriPath)
    | where isnotempty(MailboxValue)
    | extend TenantId = tolower(TenantId), ApplicationId = tolower(ApplicationId), ServicePrincipalId = tolower(ServicePrincipalId), IpAddress = tolower(IpAddress),
        MailboxTarget = strcat(iff(MailboxValue contains "@", "address:", "id:"), tolower(MailboxValue))
    | project Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, IpAddress, MailboxTarget, UriPath, UriQuery, ResponseStatusCode
);
let Searches = Requests
    | where UriPath matches regex @"(?i)^/users/[^/]+/(?:mailFolders/[^/]+/)?messages/?$"
    | extend SearchValue = url_decode(extract(@"(?i)(?:^|&)(?:\$|%24)search=([^&]*)", 1, UriQuery))
    | where SearchValue has_any (CredentialTerms)
    | project TenantId, ApplicationId, ServicePrincipalId, IpAddress, MailboxTarget, SearchTime = Timestamp, SearchReportId = ReportId;
Requests
| extend MessageId = extract(@"(?i)^/users/[^/]+/(?:mailFolders/[^/]+/)?messages/([^/]+)/?$", 1, UriPath),
    HasSelect = UriQuery matches regex @"(?i)(?:^|&)(?:\$|%24)select=",
    SelectValue = url_decode(extract(@"(?i)(?:^|&)(?:\$|%24)select=([^&]*)", 1, UriQuery))
| where isnotempty(MessageId) and (not (HasSelect) or SelectValue has "body")
| join kind=inner Searches on TenantId, ApplicationId, ServicePrincipalId, IpAddress, MailboxTarget
| where Timestamp > SearchTime and Timestamp <= SearchTime + CollectionDelay
| distinct Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, IpAddress, MailboxTarget, MessageId, SearchTime, SearchReportId, ResponseStatusCode
| project Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, IpAddress, MailboxTarget, MessageId, SearchTime, SearchReportId, ResponseStatusCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YW2_bNhT-K4TWddKq-JK2A-rNS42kFz8U6BJvL1ESMOKxzUYiNZJyoibpb9-hKFmXOMBQdNvL_BJJ5Ll-3zk8zK0naArexDtUwEAYTpO9KyiupWIkpTy5lDdEA1XxmixlkshrYOSyICloTVdAFBjFYUMTL_T-zEEVC7gxqC0BQxqNC1CpJlPCCjTGY_808jKqtTUSeSFp3rR71RCj4vZztRBvVfbfqw1GXoFoPVafacYxqMg7C36OROkbxgKx4VIcQUIL9O35KK3WZrlZS8U_AzsBjEnEcJhwtNKJADWR4ZDIzOqgyYRsQPElB5e1PZswvuFiRaQisMe4jiXuKAjNsoTH1EqR-ZF2Fo-tHV0aSKlBRTRB834kCP7eKZqtZx_ns5xx82ZjHXELd-R6DQoIWkFhVHhheAp-QH4ldCX98Tro7nuDiTLFosiATL-USckij1DBavsfAANnbvHdm0XkdeWrXb8rTtZU455hxQLd32kkF8Y_Bp1JoeHEUJPrQ8kgIJdgrgEE8fdHIzIYkP1Xr3peci2kgTQzhb8AQYWZs6B0srUwa5K4Y_UE1IbH8FFxEfOMJju2zLMZYwq9f7ByDJlU1mbXK1wnXbOY9i_46TGuBFsFWBBQ5jhByQ3Y9E2xbrKExnChYAU3fpPZkLyOPP-AB-drYzJ9MBkOT8-HZ88cjSOvrxVFPlKzRo25Si4YxJhl30iNVSlWvkZ_LQ5by1bJAWo5HZ0FQWilf7NFi-KoT9HY-Gg-ig780_Pvzn4MrNVx2Hb9cfvdiKrvTThDfzOOosHoDhlAg6GLZ_gwoA-u5_xBkxy6bjk1uQalh36ZFKdmHNZePM6ktta-xZplaM1I2-BUQ7yQdDFvtnQpGJKHpGtt3sHIkGw52NrY8DJ0Xtpf5fyCqhX2iilBcNGwz5fLTlwklsJQLmxlvq7anlM2cW-c4QMaro11krLNSqbkJ-yMZIG9RBuaZhZ_VxPhNle9vOwKvxVg2A1hi1dDQGuj3ywiUTfrk_L8AZuoulN2ka5ZiM2z3FdykPQ4U1Jm6B9MbIN-KxPWfAwO6k42PHjSNLOKIM58zchWnfXIiarP757aP1H05O77_ReBOzinyNanTTXVMQc9urbNYH-9oKIgfu8MfYjStwHE2baQY4Qt5N33Gv8y_-4RkWmgaIrXZbHc-Ujl_j0U6vq2aHQqvCqL91SfgD3A0dC2ie1EfxcoVnCKip0up-jr4C01PQ7vrk5Up8idPH55sGzDCey40HbIHbSXkhVlq7wjn_BoJVdcsCkXAlRTGzhPfBMyNF5veYADRYsg1u1m6Zdpe-1Zf7Cy2nD4MWj4n20p27y2ydwn8O428-_0vK92ECdrlSdwBDpWvBw3cb4-AoMOawSjM1HyslmYgpg1NdXcjtyg21HerJXMV2s3VOJEr0gzQhNTjul-PYyHxM3eYWuPPT1wrA6Jm6hLEofkmps10vL5iKRc5MZaRJIslUzRIBBNLW3qvFRXBtyELMYZmeVoepknSX2p0D3J2nesFfLE1Vxo64TWby5aRCHJGUpbQVsx9qjDRyxhqX7QVTb2nMhe7QXBSK-WeCAOyIzECWBC0c08QX2afAYliZLXeoAg0ASUWXCTdG9L9e0ITYmH1yJ7V2oDdHvbIdH9fa34f3j_Y3iXyg3wxVx8cFF6k59GoYc3GaxzmryXucJP48GoQuwE7JXPFAhXCoznaQ3lIV7hVlLZhaYb4mLKjYIFxGvB7cnpTU69xfjly31cWozH4xeD0ah-fuWdYdXjMZSmeK4Cm5U6UMSbdRlRcYC1OLATdQtYyVAFlHXhGJB5uXdZuHy2tFdStWoL7obDdfnNtrfBsdXWlsjQGte6LawxcXGLIOhufFWKz_FM1LM4xs82Anu_JTZoxXQZhZWugWTb2sJbc1gqR2eQrH2nkQqt_woQvqxZglzEykHYcwE3eFfhApgF3pXUESy54FWWT2-rr_aybGFMZM5ahbuVmrO3HBKGIrcers-ZRahd4N49MkjPMEDjTYzK4f7s_i_3BqVicxEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a credential-term mailbox search by an application followed by retrieval of full messages from the same mailbox.

---

## Query 6: Bulk application-driven message retrieval across several mailboxes

**Purpose:** Detects an application identity from one source address retrieving at least 10 individual full messages across at least three mailboxes within 30 minutes (no `$select`, or a `$select` that includes the body), the automated collection phase. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1114.002, T1119

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Bulk message retrieval across mailboxes by application {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: appId
    column: ApplicationId
recommendedActions: "An application read many full messages across several mailboxes in a short window. Identify the application and its Mail.Read application permission, check whether it is an approved archiving, compliance or migration tool, review the source address and the sign-in that issued the token, and revoke its credentials if the activity is unexplained."
adaptation_notes: "Single table with let thresholds and a summarize, scheduled 1H. Hunting form uses Timestamp > ago(30d) and a cheap prefilter on the request URI; the detection form uses ingestion_time(). Perception's thresholds (3 mailboxes, 10 messages, 30 minutes) were kept unchanged and the query was not flagged for re-testing. Zero-result query: proven with a synthetic generated dataset (positive: 12 messages across three mailboxes in one window; negatives: only two mailboxes, only six messages). Archiving, e-discovery and migration tools can match; add verified application IDs to AuthorizedCollectionClients after review. False-positive rate against real activity was not measured."
-->

```kql
let CollectionWindow = 30m;
let MinimumMailboxes = 3;
let MinimumMessages = 10;
let AuthorizedCollectionClients = dynamic([]); // optional: verified archiving, e-discovery or migration application IDs
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where EntityType =~ "app" and RequestMethod =~ "GET"
| where RequestUri has "/messages"
| where toint(ResponseStatusCode) between (200 .. 299)
| where isnotempty(TenantId) and isnotempty(ApplicationId) and isnotempty(ServicePrincipalId) and isnotempty(ReportId)
| where not (ApplicationId in~ (AuthorizedCollectionClients))
| extend RelativeUri = replace_regex(RequestUri, @"(?i)^https?://[^/]+", "")
| extend UriPath = url_decode(tostring(split(RelativeUri, "?")[0])), UriQuery = extract(@"\?([^#]*)", 1, RelativeUri)
| extend UriPath = replace_regex(UriPath, @"(?i)^/(v1\.0|beta)/", "/")
| extend MailboxValue = extract(@"(?i)^/users/([^/]+)/", 1, UriPath),
    MessageId = extract(@"(?i)^/users/[^/]+/(?:mailFolders/[^/]+/)?messages/([^/]+)/?$", 1, UriPath),
    HasSelect = UriQuery matches regex @"(?i)(?:^|&)(?:\$|%24)select=",
    SelectValue = url_decode(extract(@"(?i)(?:^|&)(?:\$|%24)select=([^&]*)", 1, UriQuery))
| where isnotempty(MailboxValue) and isnotempty(MessageId) and (not (HasSelect) or SelectValue has "body")
| extend TenantId = tolower(TenantId), ApplicationId = tolower(ApplicationId), ServicePrincipalId = tolower(ServicePrincipalId), IpAddress = tolower(IpAddress),
    MailboxTarget = strcat(iff(MailboxValue contains "@", "address:", "id:"), tolower(MailboxValue))
| extend MessageTarget = tostring(pack_array(MailboxTarget, MessageId))
| summarize MailboxCount = dcount(MailboxTarget), MessageCount = dcount(MessageTarget),
    MailboxTargets = make_set(MailboxTarget, 100), MessageTargets = make_set(MessageTarget, 100),
    FirstObserved = min(Timestamp), arg_max(Timestamp, ReportId, ResponseStatusCode)
    by TenantId, ApplicationId, ServicePrincipalId, IpAddress, WindowStart = bin(Timestamp, CollectionWindow)
| where MailboxCount >= MinimumMailboxes and MessageCount >= MinimumMessages
| project Timestamp, ReportId, TenantId, ApplicationId, ServicePrincipalId, IpAddress, WindowStart, FirstObserved, MailboxCount, MessageCount, MailboxTargets, MessageTargets, ResponseStatusCode
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XS3PbNhD-Kxg2zZAto4eb6UyUcRTVzkMHT1NbbQ-m7YGJlYQaBBgAlKzYzm_vghBfknzrsb6Ywu5-u_vtLrh8CCTNIBgFvxXijtA8Fzylliv5imm-AkkyMIYugGiwmsOKCkJTrYwhBlag8WdGubhV92CCOPhagN7M4N4ioABLTpQQkDq4v7lkak2OyS-D7G0infCMS54V2Vll74Q7Iu_bSYaDrWhS2KXS_BuwBvxEcJDWqbENpsPT8PIqekv6faJyJ6diRDBYPufACNXpkq-4XMQEXjFuUoWiDVGaZHyhy9zbPJDpqUnkJ03z5eTLdFIwbj-snLdEPpL1EjQQxALjdG8szyCMyDtCFyocLqNG54O03G5mmxzI8XeSBOghCQiVjJwDsmbsGWBezAs_fZglQWO71fhTc7KkBuX9bVFMW8sqLm14DiZX0sCFpbYwJ4pBRG7BrgFLGR4NBqTXI0dv3rQi40YqC1luN-EMJJV2yqIysJZg0vBxQHoBesVT-KK5THlOxQGVc8iVdsiNX5SRLjAS-R2Pni9wVJpje0HJm0C7FThajrE9c0FTuNGwgPuwYSwm75MgHPPoemltbsajfv_yun_1cxLESGQStBFR_Qu1S0QrtLhhkCJ7oVUGG18uQoOROn5rrw5gjAiXg6soip31H6790RzxNE1tiK6TZBxeXv9w9VPkPA7jdtiHfXcz2Z43afTD1TBJeoNHrCqN-j6PfjeR7Uj9RUUB3XA8RGFAm35YEuEhhnEVQRQnkuDfdvawKs8ClPb9cDxyV8BHJVhzGI2rFq3djF8cdvSZmgtwdUZHNYcZtekSB78kocodPV0_vnT_kuTF449HryNTGh4jsMfyQFXerSruZPAsEgb7sqlVFU50eFzaNO91fM2fl4Rlu9e5Ru6-aUfrB_tWsU23lNVIYjpWCbUG3UxpTLrj06h05zUm-xPaUj4wvjGZ5hPGNObQUqzP6h7xBMyoXoArH04KOg35fN7hhqRKWsqly_C9b1jqgUb-F2f4gE4rRx1iO43tSa0d1sOZ0_TuhmpN66p4nbjpYw9kiiyj7napgj9RhXRQLHUPXeuoNt_VasdxkA3HW0bv4MaA3Q1pOBg0yIfU25KtunfxkWtjf7_F6VuBK2HGZTjDd46xNMsREy1uMnrfnLn7xt-87mnv1eBRbzd1m-201KHOafVGTPxrHRG1Y-e2HU689_ZvTVGH_HfH-7sAbaq9p1S9_BAt1-ofd3UcTPg_SCruUh53Au92R7zTALsVPlQAXJl0IeAUTKp5uarg4nQKFlNyFHT2EM6g3CHIXKuMKAnEqEKnQLazVG1oOA6EWiKAGou9gy9VhusOK3BVmxdCVAudqfa4WtcuNUCzzpE1t0sucWFzbVZYPMFLjLzwN2XsLjBa_UJbhEE2RcFQzy6BuKvMjTQ-0sIqvNCxY9O6I0iONx70yISk6F1i8KYQCGHIN9CKaLU2PWSHCtB2xq2oV9Rn99EmcOznNnEPD53yPz1VuP_T_hztc-0WKJlupvLMBxGMfh3EAW6YOAdUfEYK8GjYG2ypvHAfA8gS8pgB40VWcXyCASyUdoLmOkBhxq2GGaRLyd2qFowug9lwOHzdGwyOUOye3wRXOB74_s4yvPuBTUpbVA0m3RJpoAwJlJvDTO99qCBjyKHBLdMi227We2Ralnm-8cy1wMvXOraFG-7eufPUluagM24MPsYEF5b0zt1vCKHRxrHqm0mrVffDA3NCDCqxjTrfHVYpEWM-Kw7rMpKdXnPBlMd8IV9hFr7-xhTgz626A4zEqSEI_ihDTzWU2VGBqc99hsjlynU1xlhIuMeVk0tgrva-3U9hjrftlvDLh-2p-35xlRSqYK2hqq2m7CMHwdDkIUD5lLlitYcveMImMhODr7lgZHUBT1dP_wK9tza-gw4AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an application reading many full messages across several mailboxes in one window.

---

## Query 7: Application retrieval of storage account access keys

**Purpose:** Finds successful `listKeys` calls on storage accounts made by an application identity (`idtyp` = `app`), the retrieval of keys that grant full account data access and SAS generation. Management and security services also call this operation, so a hit needs context.  
**Severity:** Medium  
**MITRE:** T1552

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Single table with let lists; kept as a hunt (cd_ready false) because management, security and platform services list storage keys with application identities as part of normal operation. Hunting form uses TimeGenerated > ago(30d). Re-tested after correcting a field-shape defect: Perception's rule required AzureActivity.ResourceId, which is blank for these events in Advanced Hunting, so it could never match; the target resource is read from ResourceId with a fallback to _ResourceId (lower-cased). Decision: keep the logic, add the fallback, and leave the exclusion of known service identities to the operator through AuthorizedKeyClients and AuthorizedStorageResources (excluding an application hides activity by that application). Hits were recurring calls by a small number of application identities. False-positive rate against real activity was not measured."
-->

```kql
let AuthorizedKeyClients = dynamic([]); // optional: verified management or security application IDs that list storage keys
let AuthorizedStorageResources = dynamic([]); // optional: lower-cased storage account resource IDs
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue =~ "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION"
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where tostring(Claims_d.idtyp) =~ "app"
| extend CallerApplicationId = tostring(Claims_d.appid), TargetResourceId = tolower(iff(isnotempty(ResourceId), ResourceId, _ResourceId))
| where isnotempty(CallerApplicationId) and isnotempty(TargetResourceId) and isnotempty(EventDataId)
| where TargetResourceId startswith "/subscriptions/"
| where not (CallerApplicationId in~ (AuthorizedKeyClients)) and not (TargetResourceId in~ (AuthorizedStorageResources))
| extend OperationKey = iff(isnotempty(OperationId), OperationId, EventDataId)
| summarize arg_max(TimeGenerated, EventDataId, SubscriptionId, Caller, CallerIpAddress, OperationId, ActivitySubstatusValue)
    by TenantId, CallerApplicationId, TargetResourceId, OperationNameValue, ActivityStatusValue, OperationKey
| project TimeGenerated, EventDataId, TenantId, CallerApplicationId, TargetResourceId, SubscriptionId, Caller, CallerIpAddress, OperationId, OperationNameValue, ActivityStatusValue, ActivitySubstatusValue
| order by TimeGenerated desc
```

**Expected results:** Rows from legitimate platform and security services are expected; investigate callers that are not known management identities, especially from addresses outside your cloud provider ranges or shortly after a credential addition (Query 4).

---

## Query 8: Application listing Key Vault secrets, keys and certificates with denied requests

**Purpose:** Detects an application identity that lists at least two of secrets, keys and certificates in the same vault within 30 minutes and receives at least one denied (403) response, the Key Vault probing the actor attempted with scripted clients. Posture and recon scanners with reader-level access produce the same pattern.  
**Severity:** Low  
**MITRE:** T1555.006

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Single table with let thresholds and a summarize; kept as a hunt (cd_ready false). Perception flagged this candidate as requiring tuning because of recurring matches; it was re-tested in Advanced Hunting and the matches came from a single recurring automation identity listing several vaults, which is the shape of an inventory or posture scanner with reader-level access. Decision: keep the logic unchanged (raising the family threshold would not separate the two) and leave the exclusion to the operator through AuthorizedVaultClients and AuthorizedVaultResources (excluding an application hides activity by that application) before any promotion. Hunting form uses a 7-day window because CloudKeyVaultEvents is very large and longer windows can time out. False-positive rate against real activity beyond that scanner was not measured."
-->

```kql
let ListingWindow = 30m;
let MinimumFamilies = 2;
let AuthorizedVaultClients = dynamic([]); // optional: verified inventory or posture scanner application IDs
let AuthorizedVaultResources = dynamic([]); // optional: lower-cased vault resource IDs
CloudKeyVaultEvents
| where Timestamp > ago(7d)
| where ActivityName in~ ("SecretList", "KeyList", "CertificateList")
| where AccountType =~ "app"
| where isnotempty(AccountTenantId) and isnotempty(AccountApplicationId) and isnotempty(AccountObjectId)
    and isnotempty(AzureResourceId) and isnotempty(ReportId)
| where AzureResourceId startswith "/subscriptions/"
| where not (AccountApplicationId in~ (AuthorizedVaultClients)) and not (AzureResourceId in~ (AuthorizedVaultResources))
| where isnotnull(DataAggregationStartTime) and isnotnull(DataAggregationEndTime)
| where DataAggregationEndTime >= DataAggregationStartTime and DataAggregationEndTime <= DataAggregationStartTime + ListingWindow
| extend WindowStart = bin(DataAggregationStartTime, ListingWindow)
| where DataAggregationEndTime <= WindowStart + ListingWindow
| extend AccountTenantId = tolower(AccountTenantId), AccountApplicationId = tolower(AccountApplicationId),
    AccountObjectId = tolower(AccountObjectId), AzureResourceId = tolower(AzureResourceId), IPAddress = tolower(IPAddress),
    MaterialFamily = case(ActivityName =~ "SecretList", "secrets", ActivityName =~ "KeyList", "keys", "certificates")
| summarize FamilyCount = dcount(MaterialFamily), MaterialFamilies = make_set(MaterialFamily, 3),
    DeniedRows = countif(HttpStatusCode == 403), DeniedReportIds = make_set_if(ReportId, HttpStatusCode == 403, 100),
    StatusCodes = make_set(HttpStatusCode, 20), IntervalStart = min(DataAggregationStartTime), IntervalEnd = max(DataAggregationEndTime),
    arg_max(Timestamp, ReportId, DataAggregationStartTime, DataAggregationEndTime, ActivityName, HttpStatusCode)
    by AccountTenantId, AccountApplicationId, AccountObjectId, AzureResourceId, IPAddress, WindowStart
| where FamilyCount >= MinimumFamilies and DeniedRows > 0
| project Timestamp, ReportId, AccountTenantId, AccountApplicationId, AccountObjectId, AzureResourceId, IPAddress,
    WindowStart, IntervalStart, IntervalEnd, FamilyCount, MaterialFamilies, DeniedRows, DeniedReportIds, StatusCodes,
    DataAggregationStartTime, DataAggregationEndTime, ActivityName, HttpStatusCode
| order by Timestamp desc
```

**Expected results:** Recurring rows from inventory or posture scanners are possible; investigate an application that is not a known scanner, especially one that also appears in Queries 2 to 4.

---

## Query 9: VM Run Command submission accepted from an application identity

**Purpose:** Finds VM `runCommand` requests accepted by Azure Resource Manager from an application identity. The source notes that the actor submitted such requests but execution was not confirmed, so correlate with guest or endpoint evidence. Infrastructure automation also uses Run Command, so a hit needs context.  
**Severity:** Medium  
**MITRE:** T1651

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Single table with let lists; kept as a hunt (cd_ready false) because infrastructure and security automation submit Run Command requests with application identities. Hunting form uses TimeGenerated > ago(30d). Re-tested after correcting the same field-shape defect as Query 7: Perception's rule required AzureActivity.ResourceId, which is blank for these events in Advanced Hunting, so it could never match; the target resource is read from ResourceId with a fallback to _ResourceId (lower-cased). Decision: keep the logic, add the fallback, and leave the exclusion of known automation to the operator through AuthorizedRunCommandClients and AuthorizedVirtualMachines (excluding an application hides activity by that application). Hits were recurring submissions by a single application identity. Acceptance of a request does not prove execution; confirm with guest, extension or endpoint evidence. False-positive rate against real activity was not measured."
-->

```kql
let AuthorizedRunCommandClients = dynamic([]); // optional: verified automation application IDs that submit Run Command
let AuthorizedVirtualMachines = dynamic([]); // optional: lower-cased VM resource IDs
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue =~ "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION"
| where ActivityStatusValue in~ ("Accept", "Accepted")
    or (ActivityStatusValue in~ ("Success", "Succeeded") and ActivitySubstatusValue =~ "Accepted")
| where tostring(Claims_d.idtyp) =~ "app"
| extend CallerApplicationId = tostring(Claims_d.appid), TargetResourceId = tolower(iff(isnotempty(ResourceId), ResourceId, _ResourceId))
| where isnotempty(CallerApplicationId) and isnotempty(TargetResourceId) and isnotempty(EventDataId)
| where TargetResourceId startswith "/subscriptions/"
| where not (CallerApplicationId in~ (AuthorizedRunCommandClients)) and not (TargetResourceId in~ (AuthorizedVirtualMachines))
| extend OperationKey = iff(isnotempty(OperationId), OperationId, EventDataId)
| summarize arg_max(TimeGenerated, EventDataId, SubscriptionId, Caller, CallerIpAddress, OperationId)
    by TenantId, CallerApplicationId, TargetResourceId, OperationNameValue, ActivityStatusValue, ActivitySubstatusValue, OperationKey
| project TimeGenerated, EventDataId, TenantId, CallerApplicationId, TargetResourceId, SubscriptionId, Caller, CallerIpAddress, OperationId, OperationNameValue, ActivityStatusValue, ActivitySubstatusValue
| order by TimeGenerated desc
```

**Expected results:** Rows from known infrastructure automation are expected; investigate callers that are not known automation, then check the VM for the submitted script.

---

## Query 10: Published Storm-3429 IP addresses across sign-in, Graph and Azure activity

**Purpose:** Retrospective sweep for the published Storm-3429 source addresses in service-principal sign-ins, Microsoft Graph activity and Azure control-plane activity. A clean result is zero rows; an address match alone does not confirm compromise.  
**Severity:** High  
**MITRE:** T1078.004

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Indicator sweep over three tables (union), not a deployable rule; use a threat-intelligence indicator feed for continuous matching. Hunting form uses a 30-day window. Zero-result query: proven with a synthetic datatable (positives: one indicator address in each of the three sources; negatives: non-indicator addresses). Indicators come from the Perception Threat Intelligence report's Indicators section and were not re-checked against the public article. Addresses rotate; refresh from current threat intelligence."
-->

```kql
let IpIndicators = dynamic(["43.162.217.241","43.162.133.89","119.28.10.96","101.32.76.2","43.132.115.221","43.132.131.52","43.162.132.81","101.32.72.225","43.132.193.105","43.154.207.124","129.226.120.225","43.135.41.35","43.135.19.148","43.129.162.44","43.135.87.132","43.135.15.21","43.132.198.185","43.132.192.10","101.32.202.214","124.156.107.54","43.159.193.195","150.109.104.46","101.32.207.229","129.226.67.248"]);
union
(EntraIdSpnSignInEvents | where Timestamp > ago(30d) | where IPAddress in (IpIndicators) | project Timestamp, ReportId, Source = "EntraIdSpnSignInEvents", ServicePrincipalId, ApplicationId, IPAddress, Result = tostring(ErrorCode), Detail = ResourceDisplayName),
(GraphAPIAuditEvents | where Timestamp > ago(30d) | where IpAddress in (IpIndicators) | project Timestamp, ReportId, Source = "GraphAPIAuditEvents", ServicePrincipalId, ApplicationId, IPAddress = IpAddress, Result = ResponseStatusCode, Detail = RequestUri),
(AzureActivity | where TimeGenerated > ago(30d) | where CallerIpAddress in (IpIndicators) | project Timestamp = TimeGenerated, ReportId = EventDataId, Source = "AzureActivity", ServicePrincipalId = Caller, ApplicationId = tostring(Claims_d.appid), IPAddress = CallerIpAddress, Result = ActivityStatusValue, Detail = OperationNameValue)
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is an indicator address seen in sign-ins, Graph requests or Azure operations; review the application, the operations performed and any credential additions (Query 4).

---

## General Tuning Notes

1. **IOC refresh.** The published addresses rotate and the source lists only the addresses observed so far. Query 10 is retrospective; refresh from current Microsoft Threat Intelligence or a TI indicator table and extend the sweep to Sentinel Data Lake for lookbacks beyond 30 days. Pivot on Ivanti-named application registrations and any integration whose credentials were stored in a third-party ITSM.
2. **Detection-form promotion.** The queries use `Timestamp > ago(N)` / `TimeGenerated > ago(N)` as the hunting time filter. Perception authored its source rules without a time filter or with an ingestion-time filter and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Optional empty lists.** The `Authorized*` lists ship empty. Populate them only with verified application IDs, targets or resources after review; every entry hides activity by that application or resource.
4. **Thresholds and logic versus Perception.** Queries 2 to 6 keep Perception's logic and thresholds; Queries 4, 5 and 6 add a cheap request-URI prefilter ahead of the parsing (same semantics, lower cost). Queries 7 and 9 fix a field-shape defect (blank `AzureActivity.ResourceId`) with a `_ResourceId` fallback. Query 8 keeps the logic unchanged and is `cd_ready: false` after re-testing showed it matches inventory-scanner behavior. Query 1 is adapted from the source's own hunting query, and Query 10 is built from the source's published address list.
5. **Sequence correlation.** A credible intrusion chain is failed or unusual sign-ins (Queries 1 and 2) → Graph discovery (Query 3) → credential additions (Query 4) → mailbox search and collection (Queries 5 and 6) → Azure credential operations (Queries 7 to 9), all from one application. Correlate on `ApplicationId` and source address.
6. **CD-readiness summary.** Queries 2 to 6 are `cd_ready: true`, scheduled `1H` (each uses a `let` statement, a summarize or a join, so none is NRT). Queries 1 and 7 to 10 are `cd_ready: false` (window aggregation without a persistence threshold, recurring legitimate automation, or an indicator sweep). Predicate logic for every zero-result query was proven with a synthetic datatable positive/negative; false-positive rates against real activity were not measured.
7. **Deferred behaviors (candidates for a later extension).** A standalone credential-term mailbox search (the search half of Query 5; Query 5 and Query 6 cover the sequence and the bulk retrieval), AKS `listClusterAdminCredential` operations, Azure Resource Manager role-assignment reads on Key Vaults, Entra audit-log credential additions joined to later sign-ins by key ID (`AuditLogs` and `ServicePrincipalCredentialKeyId`), and Intune-specific discovery beyond the device category in Query 3.

---

## References

- Microsoft Threat Intelligence — *Activity Profile: Storm-3429 uses AOFs and targets Ivanti integration credentials for Microsoft Graph reconnaissance and mailbox access* (Microsoft Threat Analytics; public URL and publication date not supplied with the source record)
- MITRE ATT&CK — [T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/), [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/), [T1526 Cloud Service Discovery](https://attack.mitre.org/techniques/T1526/), [T1087.004 Cloud Account](https://attack.mitre.org/techniques/T1087/004/), [T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/), [T1552 Unsecured Credentials](https://attack.mitre.org/techniques/T1552/), [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/), [T1119 Automated Collection](https://attack.mitre.org/techniques/T1119/), [T1555.006 Cloud Secrets Management Stores](https://attack.mitre.org/techniques/T1555/006/), [T1651 Cloud Administration Command](https://attack.mitre.org/techniques/T1651/)
- Companion files: [`queries/threat-intelligence/2026-12/storm_0940_orb07_spray_oauth_persistence_credential_theft.md`](storm_0940_orb07_spray_oauth_persistence_credential_theft.md), [`queries/threat-intelligence/2026-12/consumer_retail_cloud_collection_edge_exposure_hunts.md`](consumer_retail_cloud_collection_edge_exposure_hunts.md), [`queries/threat-intelligence/2026-12/artex_ai_agent_pentest_framework.md`](artex_ai_agent_pentest_framework.md), [`queries/threat-intelligence/2026-09/storm_3168_agentic_cloud_spn_destruction.md`](../2026-09/storm_3168_agentic_cloud_spn_destruction.md)
