# Consumer Retail Sector Threats (Oct 2025 – Oct 2026) — Cloud Data Collection and Edge Exposure Hunts

**Created:** 2026-12-17  
**Source date:** 2026-12-15  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceEvents, DeviceInfo, CloudAppEvents, GraphAPIAuditEvents  
**Keywords:** consumer retail, Storm-3121, Storm-3189, ExfilSquad, Octo Tempest, Storm-3202, Storm-2581, ShinyHunters, Jasper Sleet, Mango Sandstorm, Peach Sandstorm, Seashell Blizzard, OAuth consent, Directory.ReadWrite.All, AppRoleAssignment.ReadWrite.All, Microsoft Graph collection, SharePoint, OneDrive, Exchange, MailItemsAccessed, Teams messages, cloud storage listing, web shell, internet-facing server, Power Pages, Dataverse, Salesforce
**MITRE:** T1190, T1671, T1619, T1213.002, T1530, T1114.002, T1213.005  
**Domains:** endpoint, identity, cloud, email  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Activity Profile: Threats to the consumer retail sector October 2025 – October 2026* (Defender TI activity profile; catalog entry created 2026-12-15, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

Microsoft's retail-sector assessment identifies **identity abuse, cloud data theft and hands-on-keyboard ransomware or extortion** as the main operational risks for consumer retail, e-commerce and consumer-goods organizations. **Storm-3121** automated collection of data across Microsoft cloud services (SharePoint, OneDrive, Exchange, Teams) and Salesforce using OAuth consent, application credentials and high-volume Microsoft Graph requests; **Storm-3189 (ExfilSquad)** extorted organizations over data exposed through misconfigured Power Pages and Dataverse; **Octo Tempest**, **Storm-3202** and **Storm-2581** used identity-based social engineering (help-desk MFA resets, vishing to fake passkey or SSO enrollment pages); **Jasper Sleet** sought legitimate engineering access with fraudulent personas; and Iran-linked **Mango**, **Mint** and **Peach Sandstorm** and Russia-linked **Seashell Blizzard** posed phishing and reconnaissance risks. Edge and public-facing application exploitation (Fortinet SSL VPN, Citrix, Qlik) preceded ransomware in several retail cases.

The source publishes **no indicators of compromise and no hunting queries**, and its five CVEs are contextual exposure priorities rather than confirmed exploit attribution, so coverage here is **behavioral and cloud-telemetry based**: a web-shell control on an internet-facing server, privilege-changing OAuth consent, broad Microsoft Graph and audit-log collection of storage, mail, mailbox items and Teams messages.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Web-shell ASR control event on a device recently marked internet-facing (T1190) — Query 1 |
| Persistence / integration | OAuth consent granting `Directory.ReadWrite.All` or `AppRoleAssignment.ReadWrite.All` (T1671) — Query 2 |
| Discovery | Broad successful Graph drive/folder listing by one app or principal (T1619) — Query 3 |
| Collection | Bulk SharePoint/OneDrive file downloads by one identity and source IP (T1213.002, T1530) — Query 4 |
| Collection | Broad Graph drive content retrieval by one app or principal (T1213.002, T1530) — Query 5 |
| Collection | Broad Graph raw-mail (`$value`) retrieval (T1114.002) — Query 6 |
| Collection | Broad audited mailbox item access (`MailItemsAccessed`) (T1114.002) — Query 7 |
| Collection | Broad Graph Teams chat and channel message retrieval (T1213.005) — Query 8 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Backup, eDiscovery, migration and indexing tools legitimately read at scale** | Queries 3 to 8 flag breadth and volume, not intent. Review the application or account against approved backup, compliance-export, migration and search-indexing integrations and add reviewed IDs to an exclusion list before promoting. |
| **First-party Microsoft services access mailboxes continuously** | Query 7 matches any client with at least 50 distinct items and 5 audit records per source; service-driven clients (for example Microsoft first-party services, security and compliance scanners) can dominate. It is `cd_ready: false` until tuned to the environment's approved client IDs. |
| **Web-shell ASR events only exist where the ASR rule is enabled** | Query 1 depends on the *Block web shell creation for servers* ASR rule in audit or block mode and on `DeviceInfo.IsInternetFacing` being populated; a clean result is not evidence that no web shell exists. |
| **Graph audit tables are large** | `GraphAPIAuditEvents` is high volume. Queries 3, 5, 6 and 8 add a cheap `has` pre-filter on the request URI before the regex extraction; keep it when changing the time window. |
| **Consent events are rare but legitimate admins grant these scopes** | Query 2 matches only two high-impact scopes; administrators and application owners (for example network-access or governance tooling) do grant them. Confirm who consented and why. |
| **Source-derived hunts are generic** | The source names actors and outcomes but no procedures, so thresholds (20 requests, 10 objects and similar) are engineering starting points, not actor figures. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Web-shell control event on a recently internet-facing server](#query-1-web-shell-control-event-on-a-recently-internet-facing-server) | Investigation | `DeviceEvents` + `DeviceInfo` |
| 2 | [Privilege-changing OAuth consent](#query-2-privilege-changing-oauth-consent) | Investigation | `CloudAppEvents` |
| 3 | [Broad cloud storage listing by one application or principal](#query-3-broad-cloud-storage-listing-by-one-application-or-principal) | Investigation | `GraphAPIAuditEvents` |
| 4 | [Bulk SharePoint and OneDrive file downloads](#query-4-bulk-sharepoint-and-onedrive-file-downloads) | Investigation | `CloudAppEvents` |
| 5 | [Broad Graph drive content retrieval](#query-5-broad-graph-drive-content-retrieval) | Investigation | `GraphAPIAuditEvents` |
| 6 | [Broad Graph raw-mail retrieval](#query-6-broad-graph-raw-mail-retrieval) | Investigation | `GraphAPIAuditEvents` |
| 7 | [Broad audited mailbox item access](#query-7-broad-audited-mailbox-item-access) | Investigation | `CloudAppEvents` |
| 8 | [Broad Graph Teams message retrieval](#query-8-broad-graph-teams-message-retrieval) | Investigation | `GraphAPIAuditEvents` |


## IOC Reference

> **No indicators explicitly attributed to the threat actors in the source.** The Microsoft Threat Intelligence *Activity Profile: Threats to the consumer retail sector October 2025 – October 2026* publishes no IPs, domains, URLs, hashes, filenames or other artifacts (Perception Threat Intelligence report, Indicators section), so there is no indicator sweep for this campaign. Actor names, product names and CVE IDs are not indicators.

Contextual CVEs named in the source (exposure priorities, not attributed exploitation): CVE-2020-1472 (Windows Netlogon), CVE-2022-22954 (VMware Workspace ONE Access and Identity Manager), CVE-2017-0199 (Microsoft Office), CVE-2021-40539 (Zoho ManageEngine ADSelfService Plus), CVE-2020-0601 (Windows CryptoAPI).

---

## Query 1: Web-shell control event on a recently internet-facing server

**Purpose:** Correlates Microsoft Defender attack surface reduction web-shell events (`AsrWebShellOnServerAudited` or `AsrWebShellOnServerBlocked`) with a `DeviceInfo` snapshot taken in the preceding 24 hours that marked the device `IsInternetFacing`. The source reports Fortinet SSL VPN, Citrix and Qlik exploitation of public-facing systems before lateral movement and ransomware.  
**Severity:** Medium  
**MITRE:** T1190  

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (an event on a device whose latest snapshot in the prior 24 hours is internet-facing matches; a non-internet-facing device, a stale snapshot, a different ASR rule and a device whose newest snapshot is not internet-facing do not). The ASR web-shell rule must be enabled in audit or block mode for events to exist, so the live sensor path was not proven. Not auto-promotable: the custom-detection conversion helper rejects it because the query uses two time windows (events in the last hour, DeviceInfo snapshots in the previous 25 hours, Perception's original form). To deploy, keep the event window at ingestion_time() > ago(1h) and the DeviceInfo window at ingestion_time() > ago(25h), schedule 1H, impacted asset device/deviceId. False-positive rate against real activity was not measured."
-->

```kql
let ExposureFreshness = 24h;
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("AsrWebShellOnServerAudited", "AsrWebShellOnServerBlocked")
| where isnotempty(DeviceId)
| join kind=inner (
    DeviceInfo
    | where Timestamp > ago(31d)
    | project DeviceId, SnapshotTime = Timestamp, IsInternetFacing
) on DeviceId
| where SnapshotTime <= Timestamp and Timestamp - SnapshotTime <= ExposureFreshness
| summarize arg_max(SnapshotTime, *) by DeviceId, ReportId, Timestamp
| where IsInternetFacing == true
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, SnapshotTime, IsInternetFacing, FileName, InitiatingProcessFileName
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is an ASR web-shell event on a server that was internet-facing; treat as probable web-shell compromise until the file and process are explained.

---

## Query 2: Privilege-changing OAuth consent

**Purpose:** Detects successful `Consent to application.` events that grant `Directory.ReadWrite.All` or `AppRoleAssignment.ReadWrite.All`. The source describes OAuth consent and application credentials enabling cloud-data collection across SharePoint, OneDrive, Exchange and Salesforce.  
**Severity:** Medium  
**MITRE:** T1671  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Privilege-changing OAuth consent by {{AccountDisplayName}}"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Confirm the consenting user and the application (GrantClientId) with its owner. Review the app's permissions, sign-ins and Graph activity after consent, and revoke the grant and the user's sessions if the consent was not an approved administrative action."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the match logic was proven with a synthetic datatable (a consent granting Directory.ReadWrite.All and one granting AppRoleAssignment.ReadWrite.All match; a low-privilege consent, a failed consent and a non-consent action do not). Rare by design but legitimate administrators and governance or network-access tools grant these scopes, so add reviewed approved client IDs to an exclusion list before promoting. Scheduled 1H because it parses dynamic audit properties. The placeholder approved-client list was dropped in hunting form; the detection form re-adds none, so review before deploying."
-->

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Consent to application."
| where isnotempty(AccountObjectId)
| where tostring(RawEventData.ResultStatus) =~ "Success"
| mv-expand Property = RawEventData.ModifiedProperties
| extend Property = parse_json(tostring(Property))
| where tostring(Property.Name) == "ConsentAction.Permissions"
| extend Grants = extract_all(@"(\[Id:[^\[\]]+\])", tostring(Property.NewValue))
| mv-expand Grant = Grants
| extend GrantClientId = extract(@"ClientId:\s*([^,\]]+)", 1, tostring(Grant)),
         GrantScope = trim(@"\s+", extract(@"Scope:\s*([^,\]]+)", 1, tostring(Grant)))
| extend ScopeTokens = split(GrantScope, " ")
| mv-expand ScopeToken = ScopeTokens to typeof(string)
| where ScopeToken in~ ("Directory.ReadWrite.All", "AppRoleAssignment.ReadWrite.All")
| where isnotempty(GrantClientId)
| summarize arg_max(Timestamp, *) by ReportId, GrantClientId, GrantScope
| project Timestamp, ReportId, AccountObjectId, AccountDisplayName, GrantClientId, GrantScope, ObjectId, IPAddress
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W224bNxD9lcG-dDdZC_FLChhwEcFKWz2kMSy1ffA6Br0cSUy55JbkSlZc59t7SEnWSnHSfEAFQRdy5pzhmQv3ITOi4ewsu3RqqTTP-aReCDNXZk7vh11YUG2NZxOyMvu7Y7ee8n2A-YW2nRy27dsl9nxl_qHVgh0T_NgHZc1tUA3nBf1EYm7z00WxtxnW0WC6bpnOz6nKLjYMFCyJttWqFnF_UGU9WG9s4KYN63xY17Yz4f3dR67DWPZwg_XBIYD8SqxSXCMRxOCKfafDJIjQ-YLOP4Nw0tU1e78haJYnfN8KI-nS2ZZdWNM5HSC8s1LNFMvtvuJ0XujAh06tcJ5vP3pr8qdQdtvFc3HuNge_IQfFgRgbjQaX7BrlPX5uo92y_uIEZAcn_jtRh1uhdf6myvKquh7Ls-sP-K6qm5uX-CiqrHyOk1d_CN3xJrK9CgkayBuKY84LrRDdWO6pI-1u9ayq_Iv8-kOZuBPxaY87IRRFWRnavdLSpLaxFghWTYQDysvo22NIJt8HX_RiTm5T-xebKJZHcYV8T1lCb7yPBNj7wKUPgPoMKFo7yzeEvZT2fJT5THmVjZRDfVq3RgEK-adTgQdDrWPMVYbGubKah8js3DSQ7tioeLb0DzKQTHzXNMKpT0zCzW8bcZ9P0XY-iKYt6UVBd2u64tY62JeHCSx70kek1tnYUNTz33se9dzTwkhBUrGO5fsN-JL2juPLoZQOzYd54jrNI_a1U20sdkyVEQfYeRwrNeis0_SV4UCcBg-FhQg0TyX7FcXJOvoPvQc0XTB527maSaaI7tgfzj-KpdGLgGrHEutKaE9sxJ2OI7OOY_FEYmrAT2tOXUyidtZ7miyE40urTIAihkeYuNDm7X0auJwIJkKzn1nEMYBA-OPCVAX9PQM65vrh4cvEPD7ukP7X-htazxzjfjP1emzeKdMF9tnZ61dlBgR2S6F_RcRYOh282qo5gSo41BpSNixV1-xkvhCB55Am5oydVx6TqGbsNio4nnK9MApUALvOpqevfzzNbtALXNsGakmWm9Hv4yVrzUy5BsLzTpp48M6zSyeI632ZjgYErRQ0VcicXRl2AzT0UvFq5_aDp3Z_vZQU83WiMOe2t0C7gJgBRYfLTcygwi6GMlk4XmLeJbBNTewiiuEB2_MGmNSsfwBaCU-YaDCPQTi7ZORaNspAKIdzLDnRou4gWTxxWI94hu2tKtcP29X4AAGRfgfdk-VY_qxYS5g9ZEMh495YwuhogGWPSKxHiTKeZYLr-PHm8V_6SRtcCgkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** Rare. Each row is a consent that lets an application change directory objects or app role assignments; validate the consenting admin and application.

---

## Query 3: Broad cloud storage listing by one application or principal

**Purpose:** Detects one application or principal (per source IP) that successfully lists at least 10 distinct OneDrive or SharePoint folder scopes with at least 20 listing requests via Microsoft Graph (`/drives/<id>/root|items/<id>/children`). The source describes automated, high-volume cloud requests used to map victim-held data and choose collection targets (T1619).  
**Severity:** Low  
**MITRE:** T1619  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Discovery"
title: "Broad Graph storage listing by app {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: name
    column: CloudService
recommendedActions: "Identify the application and the user or service principal behind the listing and compare with approved indexing, backup or migration tools. If unexplained, review the same identity for follow-on downloads (Queries 4 and 5) and revoke the app's consent or credentials."
adaptation_notes: "Executed in Advanced Hunting over 30 days after adding a cheap `has \"children\"` URI pre-filter before the regex (same result set); the zero-row result was proven with a synthetic datatable (25 listings over 25 scopes match; the same count over one scope, a count-only `$select` and a request below threshold do not). Entity is the cloud-application name (Microsoft Graph) as in the Perception rule; the app and principal identifiers are returned as evidence columns. Threshold values are engineering starting points. Scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let MinListings = 20;
let MinScopes = 10;
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where RequestMethod == "GET" and toint(ResponseStatusCode) == 200
| where ResponseSize > 0 and isnotempty(TenantId)
| where isnotempty(AccountObjectId) or isnotempty(ServicePrincipalId)
| where RequestUri has "children"
| extend Uri = url_decode(RequestUri)
| extend DriveId = extract(@"(?i)/drives/([^/?]+)/", 1, Uri),
         ListingScope = extract(@"(?i)/drives/[^/?]+/(root|items/[^/?]+)/children(?:/?)(?:\?|$)", 1, Uri)
| where isnotempty(DriveId) and isnotempty(ListingScope)
| where not (Uri matches regex @"(?i)/\$(count|metadata)(?:/|\?|$)")
| extend SelectFields = extract(@"(?i)[?&]\$select=([^&]+)", 1, Uri)
| where isempty(SelectFields) or not (SelectFields matches regex @"(?i)^\s*(count|@odata\.count)\s*$")
| summarize arg_max(Timestamp, *) by TenantId, ReportId
| extend ResourceScope = strcat(DriveId, "/", ListingScope)
| summarize Listings=count(), Scopes=dcount(ResourceScope), arg_max(Timestamp, ReportId) by TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress
| where Listings >= MinListings and Scopes >= MinScopes
| extend CloudService = "Microsoft Graph"
| project Timestamp, ReportId, CloudService, TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress, Listings, Scopes
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUVPjNhD-Kzse5mpfDUmY9mZKG3IpXK-ZKT16SZ8wxwh5E6snS64kB1Lgv3cl28QBrk-d6Ut5yGBptfvtt7ufdBcpVmJ0FP1oNMuBS13nYJ02bIUghXVCreB6A1ohsKqSgjMntAJtoDJCcVExGaXRnzWazQJvHXmS6OBMqF-awxbGcDj8PlPt8pzrCv3iyC--N6wqpuezaZ0L926NytlM3cNNgQaBTqP10a6cKDFO4BjYSsejItnafEQKbd0ZukLnMB5DFr1_t8giYCoHp4Vy8Ue0lVYW54652p7oHBNveDgc9t20NuIvpDDDcFxYpR2WldvEC1RMuVnei9zbnXKua-U-XP-B3Bt5dnrbczRrwfG842vHTZvA70ZAwSzB54WQuUGVRd6IKEWC4rfHUBt5lSOnDOLtsaRndmrEGmfEg18wjLv4bRbFE5EMcr9jB_HFp8Hk8utkkEUpjFLvN0kzBd1fW7RQpC97aZwMYqO1uxeUZbeUDDr08eRoMEnoN8sm93tJL9yLDLbAk6e89_H0TtI-xJ6TkjleUDsZXOEtdDCzbC8OFbkv0bGcOeaRDO47LH3K5iipaD8JlLl9nvHF5NUlebPBaEzsvaIkv5BMV-ytv9AIAetOlBdBf8oy-7pF_VZ7zFl2ED4Tv7PXorZ1WTLju5SZ1VXJbuMFzYZ1rKxSeJ34Ue16NaXeqrSh_3rpUqPr2nDsKmydoYnu-E-p_0JrPON9G7eb63EAFycpNCM9zpuFnQi0-wLODtcTuNOtvoTP3amiOM_mKIVZNc2p32xPNh6F53i8o0O-tVr1aXaajx45J1792ijgpeRMcKOtXjoIQtWMZGW0RwQvJJTuuEj_rdwe62E7sklyTS3xFC03ovJeSXhP0ZE3-49aDXGFBpoKwew8AVcwR9XlnOIsayk3QfWJLQcSmXWk05CH6JTyB4WhU7zLecEMnnuFhaWWuffakHsjXLE9fjh8vEZMo1kW1oLBE2oh7sTlB5EfD3rKEr47WUkOYFFghz8P6V9TTFY7TWOFxFohVsX-Wsu6xPY6e4xbW_SXAg1gRRg43Sr7BU0k-GkL7cELrS0d09KPq-fOUfsiHY0Xozej75IDIp5JNG4hnNxem00KL1ybVAa4u9sp_sND5-P_6v0H1VsGf4pvZookoHY0S0dvhmlETNAIMvkzgaOl0cGwrdIc12iE2_iXjb7pandCcFfa-NVTQdSRzYb2SuEMLpAXSnjU0dFFFEJHlzSwdHOXJekM5tMAj7ajWU5vHrHcUCV3yx7eL7RGWRtfMNvK0rYXrrEQrVFXo8CCLiuqbVvIitRqTbyRJd6SSQrXjH-uK--yFCvTBHNaS3sAsyXUCm8ryYTyxTC4FngTIlh6JYIIYN2GWsb4tiE-9ul0rm-UpDEgnn-jd6Cgin4ToHzb3OfkRn_GLsOvLEGkpxZ1HnnhBoNTRvGJv8b_KS6FEi1FF3ft6mJT-YkLCtubqMdTs7y5X6Oju-jX5lHbV-PogYpsp9YiPVKdqfHh8uFvQEXncP4KAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved indexers and backup tools. A hit is a principal mapping many folders, a typical precursor to bulk collection.

---

## Query 4: Bulk SharePoint and OneDrive file downloads

**Purpose:** Detects one identity, OAuth application and source IP with at least 20 audited `FileDownloaded` or `FileDownloadedFromBrowser` events on at least 10 distinct objects in SharePoint or OneDrive. The source describes Storm-3121 collecting SharePoint and OneDrive data through automated Graph requests.  
**Severity:** Low  
**MITRE:** T1213.002, T1530  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Bulk SharePoint/OneDrive downloads by {{AccountObjectId}}"
impactedAssets:
  - type: user
    identifier: accountObjectId
recommendedActions: "Confirm whether the account, OAuth application and source IP are a sync client, backup job or an approved migration. If not, review the account's recent sign-ins and consents, the downloaded sites and paths, and revoke sessions and the app's consent."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (25 downloads of 25 distinct objects match; 5 downloads, 25 downloads of a single object and a non-SharePoint/OneDrive application do not). Threshold values are engineering starting points. Scheduled 1H. Restore the detection-style time predicate when promoting and add reviewed approved automation object IDs to an exclusion list."
-->

```kql
let MinDownloads = 20;
let MinObjects = 10;
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileDownloaded", "FileDownloadedFromBrowser")
| where Application in~ ("SharePoint", "OneDrive")
| where isnotempty(AccountObjectId) and isnotempty(ObjectId)
| summarize arg_max(Timestamp, *) by ReportId
| summarize Downloads=count(), Objects=dcount(ObjectId), arg_max(Timestamp, ReportId, Application) by AccountObjectId, OAuthAppId, IPAddress, ApplicationId, AppInstanceId
| where Downloads >= MinDownloads and Objects >= MinObjects
| project Timestamp, ReportId, AccountObjectId, Application, ApplicationId, AppInstanceId, OAuthAppId, IPAddress, Downloads, Objects
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW8TMRD9KyNfSNA2JK3gEJRKaUMhB0RFl1NTVY49ybrdtRfbmzSE8NsZ70e-1ILEmdvuzPh55s2b8ZppniHrs4sifYSbhFu8Nkp74FrCF40jqxYIM5UiSLPUqeHSsYh9L9CuYnzydDJFD5-VHjVuGMBp9_1E1_Yv0wcUPlh7wXqZmkIO8_zDArV3E_0TlglaBKXn6Lwy-t6rDFttOAc-N61e0t7FDEUIiFd5CIfWhF1RXs29KCcsgmPblTXZhTVLh3bC9qHyPFWCBzzC-hXAdsVXQE31B-eU08ZjlvtVayiEKbSv6hvLdknZnn_rCKddkWXcqh8I3M7vM_7UiqlM53mWR_C6DdMVfMXcWIo_DN_SOihva7UjqBkdyMqyvSd6DrtBjfZLLu87yp9wh4VPKCp8j6-HUlp07uBcDTPWBK4FVrlWxOzafz44lEOppFoEla_-C4dza8I3PJ_xcYZ7qfw5rxeL2aa1pZHUbAuSDDphVR7QSNMj9GW-RlPLJSlV-VWNCXxPOqE2ZworkC6BpQpuDyly52kIgBdSeZRwqEkwFl5UKWA5GBDAG6ReF6Si4dBElKmZpAHYm1ZCbOTagTjBJilZVjVFBzfe2OzkrHfaA2HSlDBo4l4ceMk9B59YU8yposKbjIc6PlqeJ2CRxt951yHqeIrWx8qnz-yQNzu4rRhId-v1UV83mwbofxP-qQmz8keL1VjTdBUeHeu_60aMENEuePqJ8iBTr9Oteb6h-iyxGba3WTbsXxL83Nhgvayzoz5ELFPeYowi0Srcyfq3LKYSzjrd7im5497bsy67ozFCYbIMNXFZbWpXIumZslnYEp4WBdVDK7Dq_997SbwAB7fSAkSqMByZcvFY5PBgpoFvrsNpaxbES6bmtgTpwHgGtIYjImmhcLl_5ytHRkFI4NRcnyhd7SdByYaOR2Ws3KnEkXSqkJz7hPzhk2DNI7WXNkqosrSVd-Q54ddYoTGVZkc4U1rVhNyua2t4xoifbyS3beRYXilM6YXtr9mQy-AbSwo6Ghi2od66oXNI76-3BW7uNr8BNdadp8kHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside sync, backup and migration activity. A hit is one identity pulling many distinct files; check the source IP and the OAuth application.

---

## Query 5: Broad Graph drive content retrieval

**Purpose:** Detects one application or principal (per source IP) that successfully retrieves at least 10 distinct drive items (`/drives/<id>/items/<id>/content`) with at least 20 requests through Microsoft Graph. Complements Query 4, which sees only audited user-facing downloads, by covering API-driven collection.  
**Severity:** Low  
**MITRE:** T1213.002, T1530  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Broad Graph drive content retrieval by app {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: name
    column: CloudService
recommendedActions: "Identify the application and principal and compare them with approved export, backup or compliance tools. If unexplained, review the application's consent and credentials, revoke them, and assess which drives and items were read."
adaptation_notes: "Executed in Advanced Hunting over 30 days after adding a cheap `has \"content\"` URI pre-filter before the regex (same result set); the zero-row result was proven with a synthetic datatable (25 content reads of 25 items match; reads of a single item, a request below threshold and non-success responses do not). Entity is the cloud-application name (Microsoft Graph) as in the Perception rule. Threshold values are engineering starting points. Scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let MinRetrievals = 20;
let MinItems = 10;
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where RequestMethod == "GET" and toint(ResponseStatusCode) in (200, 206)
| where tolong(ResponseSize) > 0 and isnotempty(TenantId)
| where isnotempty(AccountObjectId) or isnotempty(ServicePrincipalId)
| where RequestUri has "content"
| extend Uri = url_decode(RequestUri)
| extend Path = tostring(parse_url(Uri).Path)
| extend Path = iff(isempty(Path), extract(@"^([^?]+)", 1, Uri), Path)
| extend DriveId = extract(@"(?i)/(?:v1\.0/|beta/)?drives/([^/]+)/items/[^/]+/content/?$", 1, Path),
         ItemId = extract(@"(?i)/drives/[^/]+/items/([^/]+)/content/?$", 1, Path)
| where isnotempty(DriveId) and isnotempty(ItemId)
| summarize arg_max(Timestamp, *) by TenantId, ReportId
| extend ResourceKey = strcat(DriveId, "/", ItemId)
| summarize Retrievals=count(), Items=dcount(ResourceKey), arg_max(Timestamp, ReportId) by TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress
| where Retrievals >= MinRetrievals and Items >= MinItems
| extend CloudService = "Microsoft Graph"
| project Timestamp, ReportId, CloudService, TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress, Retrievals, Items
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W33PjNBD-V3Y8zGBzvsTpwT0U0hLa48jcFEobnppeR5U2iThZMpKcNPT6v7OS7cYNeWAGHslT7N399tenT35MNCsxOU5-sIYJeG9ZtQJh5RqBG-1Re7DorcQ1U0me_FGj3c7wwVOEQg8XUl91ZgdjOCq-nevWMPVYhnej8C4CTy6nk1pI_25NuG6uP8NmhRZB6iU6L42-87LENIMTYEuTjlbZzucKKbfzF-hXRsB4DPPk_bvZPAGmBXgjtU-v0FVGO7z2zNfuzAjMCBrSo6LIqbK3PTRvlNHLXYT8E0PWIqJJpw3VXvltOkPNtJ-KXmjPOuHc1Nr_cv878uAExvbN12jXkuOllZrLiqkXMG0_v1kJK-aom3bc8yT40ISRKgnWMdRW3Qnk1E-6i8p6bpfMr8jPG0eroLYqZh3eUVgaHAfBfMBdLhapdE2p0SUPDpZxn34_Tz6mNx9Pb19l8ySHUR4qIfs-0nkgypTW0Y9MT2U2TE-P16P5fFAMP9-jZ8PsNJLKDQl2SLBDGdgxjA_DtvXh6RdttqacuYbuF7h0ME-L2uA0mF2Gw6gHF9n2ke2vv0kbY1xdlswST4DZ5V3JHtIZcdV5VlY5fJXB_RY6suS03MpY-tcbFVHN1JbjB9xSG7QoznyXN6f1D0ORB_PtDtg40i3NGkc3Fs1zD5pMB8rrytmrclJVSlIZdPDi40s25_B3_lLiaiKERef6TH4WgJPxniKEeTY60Jji_95UzpSpRZsHwpm-kNwaZxa-kaLmNFTWhJrgQEv5C4j8v-ou73XVTpvUz9YKz9FxK6sASxp4jp7gHBhNvNglDEJQdcCQVmihWRFMLzPwK-Zpv5xTokWt1LaTWKSBeVDInCfVBCFJFDX13ehxZDekHeW_k-KkZXz829I9g42k4_2Mc1QQehQNR4mtqZcr2BvyAM5MWSksgyrDr0Hi4euctiv5ChxiaI-KZEG6UUDt0L5eME5KA8JstKKLg4ZE1OJmjUGAgIT-dSxT0zulaEQ0lAFNkCm0fia9-odXTkClucLj44t1Pj11WP-v49-sYxFr0Xw71XQ4a48uOX5b5AndpnQ6mPqJpkSvRoOiHfc1Bki_Dde_2XRLOGMel8aGt2fP-GQspbc4Q77SMrScHN8ks9HR6M2gKI7IPBt986ZIbulc0eVWUrsCxSTGkmsyFdS_XGxpTC-XGTRlt83wRNF05WHwLNt5V6QZa5oOPgSdoHEw_qmuAhGCs5JM8_AVYJQbwHQBtSZHxaRGUgGLa4mb_bxfukBPF-gZc1qMBUaBoAjzqcmfRytzjtjU7qxhSHO3RNJsgmxaZCLsIID47TkupJZt7zeP7dvZtgoHJUpc7wA8R03FjxKVoJDH5OfmO64vh8kTrdJNqBb6XvO2xqfbp78AUlNDz_EJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved exporters. A hit is API-driven bulk file retrieval; pair it with Queries 2 and 3 for the consent and listing that preceded it.

---

## Query 6: Broad Graph raw-mail retrieval

**Purpose:** Detects one application or principal (per source IP and mailbox) that successfully fetches at least 10 distinct messages as raw content (`/users/<mailbox>/messages/<id>/$value`, or of an attachment) with at least 20 requests through Microsoft Graph. The source describes Storm-3121 collecting Exchange data through automated requests.  
**Severity:** Low  
**MITRE:** T1114.002  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Broad Graph raw mail retrieval from {{Mailbox}} by app {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: name
    column: CloudService
recommendedActions: "Identify the application and the mailbox owner and compare with approved archiving, eDiscovery or migration tools. If unexplained, review the application's consent and credentials, revoke them, and assess which messages were exposed."
adaptation_notes: "Executed in Advanced Hunting over 30 days after adding cheap `has` URI pre-filters before the regex (same result set); the zero-row result was proven with a synthetic datatable (25 `$value` reads of 25 messages match; repeated reads of one message do not). Entity is the cloud-application name (Microsoft Graph) as in the Perception rule. Threshold values are engineering starting points. Scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let MinRetrievals = 20;
let MinMessages = 10;
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where RequestMethod == "GET" and toint(ResponseStatusCode) in (200, 206)
| where tolong(ResponseSize) > 0 and isnotempty(TenantId)
| where isnotempty(AccountObjectId) or isnotempty(ServicePrincipalId)
| where RequestUri has "messages" and RequestUri has "value"
| extend Uri = url_decode(RequestUri)
| extend Mailbox = tolower(extract(@"(?i)/users/([^/?]+)/messages/[^/?]+/(?:attachments/[^/?]+/)?\$value/?(?:\?|$)", 1, Uri)),
         MessageId = extract(@"(?i)/users/[^/?]+/messages/([^/?]+)/(?:attachments/[^/?]+/)?\$value/?(?:\?|$)", 1, Uri)
| where isnotempty(Mailbox) and isnotempty(MessageId)
| summarize arg_max(Timestamp, *) by TenantId, ReportId
| summarize Retrievals=count(), Messages=dcount(MessageId), arg_max(Timestamp, ReportId) by TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress, Mailbox
| where Retrievals >= MinRetrievals and Messages >= MinMessages
| extend CloudService = "Microsoft Graph"
| project Timestamp, ReportId, CloudService, TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress, Mailbox, Retrievals, Messages
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WwXLjNgz9FYxmZyq12thOO3tI13HdZLv1IW0mcU9RmmFI2GIrkVoSsuNm_e8FZcmyszl12lt9skACD8B7gPQcGVFidBb96KxQ8NGJKgcn1m9LoQtwSE7jShRRGn2q0W3m-ER8uUCCK21uumMPYzgdfp-Z9uAKvRdLDOZRMDdhp9ezaa00fVihIZ-Zz7DO0SFowzdJW_NAusQ4gXMQSxuP8qS_c4MM7-kKKbcKxmPIoo8f5lkEwiggqw3FN-grazzekqDaX1iFCYeG-HQ4TDm5dwfRyBbWLHsP_RcG1GETTXtjCcuKNvEcjTA0UweuB6dTKW1t6NfHP1CGS2Dd4fEtupWWeO20kboSxVGYtp7fnIZceK6mbDvWlvTFOTe5xiwKEZgC5CvhbAy1Kx4USq427n2Sg2tXzOOjfeKroeo1upgPnJAU_5BF8UQng9qj84P47vfB5P6bZNBlMtgZBvHkTBAJmZeBts6aTLLsTZPUYMI3smzy-U2SRSmM0pBZkqSZge7XymHGzMHr6G3UPfY-m3-G_ipfbSeSlyzvs2vcfF2WwrEiQLjlQyme4jmr0pMoqxS-TuBxA50sUqapso7_HTv2YzFuFBInadcCP1Y7Uw-avgbUBX6BN62qQksRhqV5PFZgCl9qLoVZNVXKMVzaaeFQhvsBPh-_mOjQpf0c7067xwN5XRS2Vi0shLG80tJZbxe02yU7yVbOhhThlQrToxDpv15selBkTwPvM1cXeIleOl0FCN5ql0gc2oM1TH4PHua66kAgrtCBt7XjemfXTZfKTliUC2IdSMkoi7ooNrBAkjn3j-0FCk-8DkFp3naGu9GpHXjCeeWCtIZ7ShC3Q_G-DXzez8V7rc4HO-WnIS-74Aygn5AE1pryHu50yDu8WQues3O2XubwgqETmOfYVaSahjxyTrdkXfn229HpiPMqCm4M72n48CRzwfsalCCxjyhqsqUgVHuwE26wKNDRXFPxyusFjl8vsHC2hOfnlrPtNsieKWDTkQq22y7u_8z9h8wtmgcjNzPDU18Tz8vZu2Ea8WuWZ04UPzMkm0Ynw5aNW1yh07QJnwZ23XF0wYGX1gXrRZsIs5VGpSaHc5S50QEzOruL5qPR6LuT4fA0uufJ5PdZyT1RqKaND1-JZoqbpBcbTv2Y4-YLgG1ty8GuDfMcrBylErzldo2teAmtuFDhZK5X3JIU8FJ7yUa3CYyUeul2Icnawp_AbAG1waeqENogLxeHK43rlwl85QP9PtDfgDpsMm3WDXvYPzF4lGlzKrxnQfD21TLvVbQOu5iBrEcV-h_8aXOJC210W__dc2udb6owT83SPJiNvddM_aSxUOzyHP2y-7Q7XLDRlmn0U06Dv-PI1bi93_4NHUn-GAQKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved exporters. A hit is bulk raw-message export from a mailbox.

---

## Query 7: Broad audited mailbox item access

**Purpose:** Detects one account and client application (per source IP and mailbox) with at least 50 distinct items and at least 5 audit records in successful `MailItemsAccessed` events. This is the audited-mailbox counterpart to Query 6.  
**Severity:** Low  
**MITRE:** T1114.002  

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Executed in Advanced Hunting over 30 days; the match logic is plain aggregation over the `MailItemsAccessed` audit record. Not promoted: Perception itself marked this detection as requiring tuning, and the thresholds match continuous, service-driven mailbox clients (for example first-party Microsoft and security or compliance scanners) that access many items on a schedule. Build an approved-client list of expected `ClientId` values from a baseline period, exclude them, and re-evaluate thresholds before promoting to a custom detection (cd_ready true, impacted asset user/accountObjectId, schedule 1H). Restore the detection-style time predicate when promoting."
-->

```kql
let MinItems = 50;
let MinAudits = 5;
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "MailItemsAccessed"
| extend Event = parse_json(RawEventData)
| where tostring(Event.ResultStatus) =~ "Succeeded" and isnotempty(AccountObjectId)
| extend Mailbox = tolower(tostring(Event.MailboxGuid)), ClientId = tostring(Event.AppAccessContext.ClientAppId)
| where isnotempty(Mailbox)
| summarize arg_max(Timestamp, *) by ReportId
| mv-expand Folder = Event.Folders
| mv-expand Item = Folder.FolderItems
| extend ItemId = iff(isnotempty(tostring(Item.ImmutableId)), tostring(Item.ImmutableId), tostring(Item.Id))
| where isnotempty(ItemId)
| extend MailboxItem = strcat(Mailbox, "/", ItemId)
| summarize Items=dcount(MailboxItem), Audits=dcount(ReportId), arg_max(Timestamp, ReportId) by AccountObjectId, Mailbox, ClientId, IPAddress
| where Items >= MinItems and Audits >= MinAudits
| project Timestamp, ReportId, AccountObjectId, Mailbox, ClientId, IPAddress, Items, Audits
| order by Items desc
```

**Expected results:** Rows from continuous service clients until tuned. After excluding approved `ClientId` values, a hit is a client reading many mailbox items; confirm the client application and mailbox owner.

---

## Query 8: Broad Graph Teams message retrieval

**Purpose:** Detects one application or principal (per source IP) that successfully retrieves Teams chat or channel messages with message bodies (no `$select`, or a `$select` including `body`) across at least 5 distinct conversations with at least 20 requests through Microsoft Graph. The source lists Teams among the services in Storm-3121's cloud-data collection.  
**Severity:** Low  
**MITRE:** T1213.005  

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Broad Graph Teams message retrieval by app {{ApplicationId}}"
impactedAssets:
  - type: cloudApplication
    identifier: name
    column: CloudService
recommendedActions: "Identify the application and principal and compare with approved Teams compliance, archiving or migration exporters. If unexplained, review the application's consent and credentials, revoke them, and assess which chats and channels were read."
adaptation_notes: "Executed in Advanced Hunting over 30 days; the zero-row result was proven with a synthetic datatable (25 requests across 6 conversations match; a metadata-only `$select`, and 25 requests on one conversation, do not). Entity is the cloud-application name (Microsoft Graph) as in the Perception rule. Threshold values are engineering starting points. Scheduled 1H. Restore the detection-style time predicate when promoting."
-->

```kql
let MinRequests = 20;
let MinConversations = 5;
GraphAPIAuditEvents
| where Timestamp > ago(30d)
| where RequestMethod == "GET" and toint(ResponseStatusCode) == 200 and ResponseSize > 0
| where RequestUri has "messages"
| where isnotempty(TenantId) and (isnotempty(AccountObjectId) or isnotempty(ServicePrincipalId))
| where isnotempty(ReportId)
| extend Uri = url_decode(RequestUri)
| extend Conversation = extract(@"(/chats/[^/?]+|/teams/[^/?]+/channels/[^/?]+)/messages(?:/[^/?]+(?:/replies(?:/[^/?]+)?)?)?(?:\?|$)", 1, Uri), Selected = extract(@"[?&]\$select=([^&]+)", 1, Uri)
| where isnotempty(Conversation) and not(Uri matches regex @"\$(count|metadata)")
| where isempty(Selected) or Selected matches regex @"(?i)(^|,)body(,|$)"
| summarize arg_max(Timestamp, *) by TenantId, ReportId
| summarize Requests=count(), Conversations=dcount(Conversation), arg_max(Timestamp, ReportId) by TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress
| where Requests >= MinRequests and Conversations >= MinConversations
| extend CloudService = "Microsoft Graph"
| project Timestamp, ReportId, CloudService, TenantId, ApplicationId, AccountObjectId, ServicePrincipalId, IpAddress, Requests, Conversations
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WS1PjRhD-K12qrY2UaMGwRQ6kvI4Dm40PJBQ4JwTUILWtSUYz2pmRjQL893TrYSTgkEMqp5Qvnu6efn3d3-gh0KLA4Dj4yRqRwRcryhyWKAoHBTon1ggWvZW4ESqIg68V2nqJ955uKPRwJvUFktB5B1M4nPyQ6E58YvQGrRNeGs26I1I13ufni3mVSf95g9q7RD_CNkeLIPWa3JD1rZcFhhF8ArE24UEePdt0sc7Q5yaD6RSS4MvnZRKA0Bl4I7UPL9CVFBEvvfCVOzEZRmx4OJk0Rju1_AspwuSV79-thFw48tzV75JgkKTTxmNR-jpcohbaL7Ko8RsONPM0NZX2v939gWljYOzw4iXajUzx3EqdylIosojejHCBpbHsgLXUc6Q4nN4UKqtuM0ypuPA57aHZsPtkT1IrUh_-mAThfpoL7_avbvZn19897nvGujuxSmtU_Tna73sQzo47Gf-zWCo5FEYz_tE5SWaP76IkiOEg5lyjGC5RURswG6dxNXt_nSTvXKOchlc378nL4N6bDRlW1badVCG3pBA-zdHRrK7xHsg_-Q4bFB4L9CITXpD3kdcejDa7BqRdqq_chTMZhTePcXRnsjqMmxrZmauKQlieJWHXt4W4D5c0vM6Loozh2wjuaujnJIYez_HFfn-mTbohdWy0OtOslY9qj98KtxuXcdR5SWClzb3mOB5OxuflOMawKOdZZgn7V-vh4NN0tPXixbT1BiPZcDKVqbIuJvACn8nUGmdWviWftq-lNZwfvFFePHIR_1uVxrsKXwBArGcrhafoUitLFhH3naInpw6MJuSfw_IQlb17CEu04ExlqdLFeQSeFo-AT1MKt6qUqntqpUlrKZdXk310e9hTsIOt9PmOkGkGafsg1Aa6BYr5kuhPRKWpIorVazataVO4wwSVB4XCeTiCTBLVajJNR9A1YXZmhxNKsIPZ59ZU6xxeoLUHyxz7GpVky7YSURgK71nZdt1RVnDpjS0-fDw4PPiGimUYP_BqUhaKE6cc9qjdQqH1S-nVP3yXeN4JBHh4GE3A01Pv63_s_jPsVk1UndYLTSRQeXTB8feTOKCnmXwJ9QuFI9HB3qTD5pJaaKWv-YPCbHvEToTHtbEsPdn5J2UhvcUlprmWXFxwfBUsKaOPe5PJUXBNm0qPYlEQz2A2T9v1PQ4WGX1pyFXdlDREnLnrGXI-0e1SENu1zSyJhjb0HHQAk05JoZl0hE1zuWGUCLxCrm3rEO-ZowiTPVisoNJ0VkJqJKKxuJG4fZkCt5I_R7Rvw1tschXKNTfMn8g3irjRCudoioiPZZo349ayb_9ow5Z52qLIGAh24-tTXEktu0ZcPXTSZV3yajU8OliZ3a1F9rNEldGVh-DX9vNwyLnBE-Hp5pQNfQZ6W-HT9dPfHUR9c0gKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows outside approved compliance exporters. A hit is bulk Teams message retrieval.

---

## General Tuning Notes

1. **No indicator sweep.** The source publishes no indicators, so this campaign is behavioral only. Refresh from current Microsoft Threat Intelligence if actor infrastructure is later published.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links already convert each `cd_ready` query to custom-detection form (scheduled with an `ingestion_time()` predicate, no `order by`).
3. **Approved-client lists.** Perception's rules carried empty `Approved…` placeholders, which were dropped here. Populate exclusions only with reviewed backup, archiving, eDiscovery, migration and indexing integrations; empty lists exclude nothing.
4. **Thresholds are suggestions.** The 20-request, 10-object, 5-conversation and 50-item thresholds are engineering starting points from the Perception rules, not figures from the source. Tune them against the tenant's own approved automation baseline.
5. **Performance.** The Graph audit queries add cheap `has` pre-filters on the request URI before the regex extraction so a 30-day run completes within Advanced Hunting limits; the result set is unchanged.
6. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; each that returned no rows was additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. False-positive rate against real activity was not measured for any query.
7. **CD-readiness summary.** Six of eight queries are `cd_ready: true`, all scheduled at `1H` (each is an aggregation or dynamic-field parse). Query 1 is `cd_ready: false` (two time windows cannot be auto-converted) and Query 7 is `cd_ready: false` (requires an approved-client baseline first). Queries 3, 5, 6 and 8 bind to the cloud-application entity `Microsoft Graph` as in the Perception rules; the identifying application and principal are returned as evidence columns.
8. **Deferred behaviors (candidates for a later extension).** Password spraying and password-spray-then-success (the same logic is already published in [`storm_3355_n0n_credential_stuffing_ransomware.md`](../2026-12/storm_3355_n0n_credential_stuffing_ransomware.md) and [`artex_ai_agent_pentest_framework.md`](../2026-12/artex_ai_agent_pentest_framework.md)); high-confidence phishing delivered (overlaps native Microsoft Defender for Office 365 alerting and the email landscape campaigns and is noisy without a simulation-sender list); delivered attachment-classified threats (requires `EmailAttachmentInfo.ThreatTypes` to be populated, verify before use); high-volume Salesforce API file transfers (requires the Salesforce app connector in Microsoft Defender for Cloud Apps, `ApplicationId` 11114); and session-scoped storage discovery followed by collection (uses `MicrosoftGraphActivityLogs`, available in Sentinel or the Data Lake rather than Advanced Hunting). The source's help-desk MFA reset, vishing, AiTM, anonymous Power Pages/Dataverse access, remote-support tool and Jasper Sleet insider behaviors have no concrete telemetry in the source.

---

## References

- Microsoft Threat Intelligence — *Activity Profile: Threats to the consumer retail sector October 2025 – October 2026* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1671 Cloud Application Integration](https://attack.mitre.org/techniques/T1671/), [T1619 Cloud Storage Object Discovery](https://attack.mitre.org/techniques/T1619/), [T1213.002 SharePoint](https://attack.mitre.org/techniques/T1213/002/), [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/), [T1114.002 Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/), [T1213.005 Messaging Applications](https://attack.mitre.org/techniques/T1213/005/)
- Companion files: [`queries/threat-intelligence/2026-12/storm_0940_orb07_spray_oauth_persistence_credential_theft.md`](../2026-12/storm_0940_orb07_spray_oauth_persistence_credential_theft.md), [`queries/threat-intelligence/2026-11/storm_3014_valid_account_cloud_data_extortion.md`](../2026-11/storm_3014_valid_account_cloud_data_extortion.md)
