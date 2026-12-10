# Email Threat Detection & Investigation Queries

**Created:** 2026-02-06  
**Platform:** Both  
**Tables:** EmailEvents, EmailPostDeliveryEvents, EmailUrlInfo, EmailAttachmentInfo, UrlClickEvents  
**Keywords:** email, phishing, AiTM, adversary-in-the-middle, BEC, business email compromise, spam, malware, ZAP, inbox rule, attachment, URL click, Safe Links, first contact, DMARC, DKIM, SPF, authentication, forwarding, detection methods  
**MITRE:** T1566.001, T1566.002, T1598, T1114.003, T1534, T1020, TA0001, TA0009, TA0010  
**Domains:** email  
**Timeframe:** Last 30 days (configurable)

---

## Overview

This collection of KQL queries covers email-based threat detection across the Microsoft Defender for Office 365 (MDO) tables available in Sentinel Data Lake. These tables power investigations for phishing campaigns, AiTM attacks, BEC fraud, malware delivery, and email exfiltration.

---

## Quick Reference — Query Index

**Investigation shortcuts:**
- **Delivered phishing emails and recipients** (TP Q8): **2.4** (delivered phishing list) → **7.6** (URL clicks by recipients) → **3.3** (inbox rules created post-delivery)
- **Phishing posture and detection gaps** (TP Q8): **1.1** (threat breakdown) + **5.1** (detection methods) + **5.2** (overridden threats)
- **ZAP failure investigation** (TP Q8): **6.2** (failed ZAP — threats still in mailbox) → **6.3** (user activity after failed ZAP)
- **AiTM phishing full chain** (TP Q3+Q8): **3.2** (phishing → anomalous token → inbox rule) — cross-ref with aitm_threat_detection.md
- **Post-compromise email exfiltration** (TP Q9, incident follow-up): **9.1** (outbound from compromised account) + **9.2** (external forwarding) + **9.3** (OfficeActivity forwarding rules)

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1.1 | [Inbound Email Summary with Threat Breakdown](#11-inbound-email-summary-with-threat-breakdown) | Dashboard | `EmailEvents` |
| 1.2 | [Email Volume Trend by Day and Direction](#12-email-volume-trend-by-day-and-direction) | Dashboard | `EmailEvents` |
| 1.3 | [Top Sender Domains by Volume](#13-top-sender-domains-by-volume) | Dashboard | `EmailEvents` |
| 2.1 | [Phishing Emails — Detailed View](#21-phishing-emails--detailed-view) | Investigation | `EmailEvents` |
| 2.2 | [Top Phishing Sender Domains](#22-top-phishing-sender-domains) | Triage | `EmailEvents` |
| 2.3 | [Most Targeted Recipients for Phishing](#23-most-targeted-recipients-for-phishing) | Triage | `EmailEvents` |
| 2.4 | [Phishing Emails That Were Delivered (Not Blocked)](#24-phishing-emails-that-were-delivered-not-blocked) | Investigation | `EmailEvents` |
| 2.5 | [First-Contact Phishing Attempts](#25-first-contact-phishing-attempts) | Investigation | `EmailEvents` |
| 3.1 | [AiTM Proxy Sign-In Detection (OfficeHome App)](#31-aitm-proxy-sign-in-detection-officehome-app) | Detection | `SigninLogs` |
| 3.2 | [AiTM Full Chain: Phishing Email → Anomalous Token → Inbox Rule](#32-aitm-full-chain-phishing-email--anomalous-token--inbox-rule) | Detection | `AADUserRiskEvents` + `EmailEvents` |
| 3.3 | [Inbox Rules Created After Phishing Email Delivery](#33-inbox-rules-created-after-phishing-email-delivery) | Detection | `EmailEvents` + `OfficeActivity` |
| 4.1 | [Email Authentication Failures (DMARC/DKIM/SPF)](#41-email-authentication-failures-dmarcdkimspf) | Investigation | `EmailEvents` |
| 4.2 | [Authentication Failure Summary by Domain](#42-authentication-failure-summary-by-domain) | Dashboard | `EmailEvents` |
| 4.3 | [Envelope-From vs Header-From Mismatch (Display Name Spoofing)](#43-envelope-from-vs-header-from-mismatch-display-name-spoofing) | Investigation | `EmailEvents` |
| 5.1 | [Detection Methods Breakdown](#51-detection-methods-breakdown) | Dashboard | `EmailEvents` |
| 5.2 | [Overridden Threats (Allow Policies Bypassing Detection)](#52-overridden-threats-allow-policies-bypassing-detection) | Detection | `EmailEvents` |
| 5.3 | [Third-Party Detection Integration](#53-third-party-detection-integration) | Detection | `EmailEvents` |
| 6.1 | [ZAP Actions Summary](#61-zap-actions-summary) | Dashboard | `EmailPostDeliveryEvents` |
| 6.2 | [Failed ZAP Actions (Threats Still in Mailbox)](#62-failed-zap-actions-threats-still-in-mailbox) | Investigation | `EmailEvents` + `EmailPostDeliveryEvents` |
| 6.3 | [User Activity After Failed ZAP (Compromise Check)](#63-user-activity-after-failed-zap-compromise-check) | Investigation | `EmailPostDeliveryEvents` + `SigninLogs` |
| 7.1 | [URLs in Inbound Emails — Domain Summary](#71-urls-in-inbound-emails--domain-summary) | Dashboard | `EmailEvents` + `EmailUrlInfo` |
| 7.2 | [Suspicious URL Patterns (Long URLs, Encoded Params)](#72-suspicious-url-patterns-long-urls-encoded-params) | Investigation | `EmailEvents` + `EmailUrlInfo` |
| 7.3 | [Safe Links Clicks — All Activity](#73-safe-links-clicks--all-activity) | Investigation | `UrlClickEvents` |
| 7.4 | [Clicks Allowed on Malicious URLs (User Exposed to Threat)](#74-clicks-allowed-on-malicious-urls-user-exposed-to-threat) | Investigation | `UrlClickEvents` |
| 7.5 | [URL Click Summary by User](#75-url-click-summary-by-user) | Dashboard | `UrlClickEvents` |
| 7.6 | [Clicks on URLs from Delivered Phishing Emails (Investigation Query)](#76-clicks-on-urls-from-delivered-phishing-emails-investigation-query) | Investigation | `EmailEvents` + `UrlClickEvents` |
| 8.1 | [Attachment Summary by File Type](#81-attachment-summary-by-file-type) | Dashboard | `EmailAttachmentInfo` |
| 8.2 | [Malicious Attachments Detected](#82-malicious-attachments-detected) | Detection | `EmailAttachmentInfo` + `EmailEvents` |
| 8.3 | [Attachment Hash Lookup Against Threat Intelligence](#83-attachment-hash-lookup-against-threat-intelligence) | Investigation | `EmailAttachmentInfo` |
| 8.4 | [Attachments on Devices (Lateral Spread Check)](#84-attachments-on-devices-lateral-spread-check) | Investigation | `DeviceFileEvents` + `EmailAttachmentInfo` |
| 9.1 | [Outbound Emails from Compromised Accounts](#91-outbound-emails-from-compromised-accounts) | Investigation | `EmailEvents` |
| 9.2 | [External Forwarding Detection via Email Events](#92-external-forwarding-detection-via-email-events) | Detection | `EmailEvents` |
| 9.3 | [Email Forwarding Rules via OfficeActivity (Comprehensive)](#93-email-forwarding-rules-via-officeactivity-comprehensive) | Detection | `OfficeActivity` |
| 10.1 | [MDO Detection Efficacy (Pre vs Post-Delivery)](#101-mdo-detection-efficacy-pre-vs-post-delivery) | Dashboard | `EmailEvents` + `EmailPostDeliveryEvents` |
| 10.2 | [Delivery Action Breakdown](#102-delivery-action-breakdown) | Dashboard | `EmailEvents` |
| 10.3 | [Latest Delivery Location (Post-ZAP State)](#103-latest-delivery-location-post-zap-state) | Investigation | `EmailEvents` |
| 11.1 | [Phishing Email → Device Logon Correlation](#111-phishing-email--device-logon-correlation) | Investigation | `DeviceLogonEvents` + `EmailEvents` |
| 11.2 | [Malicious Email → PowerShell Execution Correlation](#112-malicious-email--powershell-execution-correlation) | Investigation | `DeviceProcessEvents` + `EmailEvents` |
| 11.3 | [Email with URL → URL Click → Sign-in Timeline](#113-email-with-url--url-click--sign-in-timeline) | Investigation | `EmailEvents` + multi |
| 12.1 | [All Emails for a Specific User](#121-all-emails-for-a-specific-user) | Investigation | `EmailEvents` |
| 12.2 | [Trace a Specific Email by NetworkMessageId](#122-trace-a-specific-email-by-networkmessageid) | Investigation | `EmailAttachmentInfo` + multi |
| 12.3 | [Emails from a Suspicious Sender](#123-emails-from-a-suspicious-sender) | Investigation | `EmailEvents` |


## 1. Mail Flow Overview

### 1.1 Inbound Email Summary with Threat Breakdown

High-level view of inbound email volume and threat categorization.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation/dashboard query — summarizes inbound mail volume with threat category breakdown. No row-level detection."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| summarize
    TotalInbound = count(),
    Clean = countif(isempty(ThreatTypes)),
    Phish = countif(ThreatTypes has "Phish"),
    Malware = countif(ThreatTypes has "Malware"),
    Spam = countif(ThreatTypes has "Spam"),
    HighConfPhish = countif(ConfidenceLevel has "High" and ThreatTypes has "Phish"),
    Blocked = countif(DeliveryAction == "Blocked"),
    Delivered = countif(DeliveryAction == "Delivered"),
    Junked = countif(DeliveryAction == "Junked"),
    DistinctSenders = dcount(SenderFromAddress),
    DistinctRecipients = dcount(RecipientEmailAddress)
| project TotalInbound, Clean, Phish, Malware, Spam, HighConfPhish,
    Blocked, Delivered, Junked, DistinctSenders, DistinctRecipients
```

### 1.2 Email Volume Trend by Day and Direction

Daily trend useful for spotting anomalous spikes (e.g., phishing campaigns).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Time-series aggregation query — bins email volume by day and direction. Baseline trend tool, not a detection."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| summarize Count = count() by EmailDirection, Day = bin(TimeGenerated, 1d)
| order by Day asc, EmailDirection
```

### 1.3 Top Sender Domains by Volume

Identify high-volume sending domains — useful for spotting impersonation or bulk senders.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — top sender domains by volume with take 20. Baseline/hunting tool."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| summarize
    EmailCount = count(),
    PhishCount = countif(ThreatTypes has "Phish"),
    SpamCount = countif(ThreatTypes has "Spam"),
    DistinctSenders = dcount(SenderFromAddress)
    by SenderFromDomain
| order by EmailCount desc
| take 20
```

---

## 2. Phishing Detection

### 2.1 Phishing Emails — Detailed View

List all emails detected as phishing with delivery details.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Row-level phishing listing, but redundant with existing MDO phishing detections. Better used as investigation query than CD."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish"
| project TimeGenerated, Subject, SenderFromAddress, SenderFromDomain,
    RecipientEmailAddress, DeliveryAction, DeliveryLocation,
    LatestDeliveryAction, LatestDeliveryLocation,
    ThreatTypes, ThreatNames, DetectionMethods,
    NetworkMessageId, InternetMessageId
| order by TimeGenerated desc
```

### 2.2 Top Phishing Sender Domains

Quick view of which domains are sending the most phishing emails.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — top phishing sender domains. Hunting/triage tool."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish"
| summarize Count = count() by SenderFromDomain
| top 10 by Count
```

### 2.3 Most Targeted Recipients for Phishing

Identify users receiving the most phishing attempts — high-value targets or compromised distribution lists.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes phishing count per recipient. Hunting/triage tool."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish" and EmailDirection == "Inbound"
| summarize PhishCount = count(), DistinctSenders = dcount(SenderFromAddress) by RecipientEmailAddress
| order by PhishCount desc
| take 15
```

### 2.4 Phishing Emails That Were Delivered (Not Blocked)

Critical: phishing emails that made it to user mailboxes — potential compromise indicators.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Phishing Email Delivered to Mailbox — {{RecipientEmailAddress}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Check if user clicked any URLs or opened attachments. Review Safe Links click activity via UrlClickEvents. Investigate user sign-ins for signs of compromise."
responseActions: "Purge email from mailbox via manual remediation. Revoke user sessions if compromise suspected. Block sender domain."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish"
| where DeliveryAction == "Delivered" or LatestDeliveryAction == "Delivered"
| project TimeGenerated, Subject, SenderFromAddress, RecipientEmailAddress,
    DeliveryAction, LatestDeliveryAction, DeliveryLocation, LatestDeliveryLocation,
    ThreatNames, DetectionMethods, NetworkMessageId, ReportId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTW8aQQz9K9aegkRRiKIeIqUSzUeLBFGUbNRDiKrJjGFddma2M95NVpT_Xg8LJJGQeisn8NjPz37PrDKnLGZn2cngFG4LigW5BVxZRWWEvFAMPzAgXGJJjXwxcHTjGb6WXi_R9LJ-9rvG0Ob4yoKxKbtq0HGcuT_wUqRSwcPI5N1PJotHPfgCauGPhkXvLScvAirO2wojFCrCLNtQmWVvKVsG7UgnLDg_l6Q9q1kGPsBEsXT6R2JCrIL_hZohF0Lf0GGQQtOH-_o5heULOoPhOng7MiZgjH24Q00VyWSbGXfhmQP5fOzYP8ijv8-aeK0O5e3jHWi3khsRJ6Zaxg3MFLnwRiI3yC8-LKfCQi1wbBLDygceG9Ek1CVeYtSBqlQkylwEYtKqPINqpzF2GnPS2CojQjGwhzpigPT07F9FjVl9cjw8hcqzzE6qBO2trM9STMoawWQf4kCaqhID58RlctNHJ72zj3SYduA76NXq4G7X6x3mf59kHlBc7XQ7dlNytYiUnX0-7mfkGEOjyu--DhIaDo63DO9RhiNuhZ5FQ7XdUb8QhRc-pIexo9R1pLUMJ--WOGCOunAkzQTu8UmEQyFlk_tMZ5uYJi5QL4Hm3UC6pHR6oFwLD3eTmIzvKzGxhJiVLmw6v4HYoSF8gXs1R5iQW8auEpTgNsIVGlLwEMqLFO1udgBj16RbXQjtrlukhftELsLcdz-k3_zd5tK60jq5vcQ5pRE3nB9X22g6aRlhK_k-eWyuCUsjmavd220gq-RaOvWl5qArsrXIEEcxovzfcKhx_bT-C7pxQr3DBAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

### 2.5 First-Contact Phishing Attempts

Emails from senders who have never emailed the recipient before. A strong AiTM/BEC indicator.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "First-Contact Phishing Attempt — {{RecipientEmailAddress}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Verify sender legitimacy. Check if user interacted with URLs or attachments. Review UrlClickEvents for Safe Links activity."
responseActions: "Purge email from mailbox. Block sender domain if confirmed malicious. Alert user not to interact with message."
adaptation_notes: "The UrlCount > 3 branch catches non-phishing emails with many URLs — consider removing for tighter CD scope."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| where IsFirstContact == true
| where ThreatTypes has "Phish" or UrlCount > 3
| project TimeGenerated, Subject, SenderFromAddress, SenderFromDomain,
    RecipientEmailAddress, IsFirstContact, UrlCount, AttachmentCount,
    ThreatTypes, DeliveryAction, NetworkMessageId, ReportId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UXU_bUAz9K1aeQMo6YB8PSEzqWtgi0QmVsBeKptsbp_Ga3Nv5Oi1V1_8-35QWJqE9Lk-RfWyfc-xkkzjTYHKenPU-wBVxkDcD78RYgZuKQkVuBn0RbBYSkjT51SKvc3wUrbhsDNWXS3QSJu43rCpkBMVjEPLuh1CDR8fwCczMH51Wx8-YrnBIjDYC4eICJknmpr51xSR5hmWh47OnozDhFp_zecVoJF8vMEBlgjbpGE8S8Ax3XA-0oej8d7Fkwf6nzoNcWX1Bh2wEixRu22kM6wu6AvmKfdMvCsYQXoaGXhm7dOJAnzFaWpCq7mQc0H-zTQ8E0mifsVWjFbvArs0L9ikMsaalOtvvHEnhG8rK83yknc0MMyU6xoVnyQrdAbc1DjFYpkVE7zcRoFSqEDrWQT3y6soSwaF2BowQLEAqBN4rgCmWnrEHfQjCPq6a8tHbz5cD3WNB1ojnnk40NbLkJHU8lH8fCUzas5PT97DZvOrTdrtv938VlIx6us6uMzci1wqG5PzjSZqQE-Slqb_6ljV02jt5oncbZ5KslVuDBbXNnvdAD2fmOSYyR0Km7luryjTfkDDmaCtHOkzb3T_ottD6pomSit12NZ58197l-kkp1DjTRo2x6x4MKrRzoBLaoJmOntqsslckFdyNr0O8bnM4qdDT01gSrrqDq8nOd18kqC1wa0qEa3LzANqElqonmqF5fRtiSVFAx-h-8xSNB6kER-r11D8ewFlxRVgXitzsczeslPVkd4vVmlcXnmzV5NAPAfWXEb_f7cP2DzFQhh90BAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 3. AiTM / Adversary-in-the-Middle Hunting

### 3.1 AiTM Proxy Sign-In Detection (OfficeHome App)

AiTM kits like Evilginx2 authenticate through the OfficeHome app. Cross-country or multi-IP sessions within the same `OriginalRequestId` are indicators.

> **Note:** This query uses `SigninLogs`, not `EmailEvents`, but is included because it directly follows from email-based AiTM phishing.

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "CredentialAccess"
title: "AiTM Multi-Country OfficeHome Session — {{UserPrincipalName}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
recommendedActions: "Verify whether user has legitimate multi-country VPN usage. Cross-reference with AADUserRiskEvents for anomalousToken detections. Check inbox rules via OfficeActivity."
responseActions: "Revoke user refresh tokens. Force MFA re-registration. Investigate concurrent sessions and inbox rule changes."
adaptation_notes: "Uses SigninLogs (available in AH via connected workspace). Change TimeGenerated to Timestamp for AH. The let variable is a constant AppId, not a parameter."
-->
```kql
// Detect OfficeHome sessions with multi-country sign-ins (AiTM token replay indicator)
let OfficeHomeAppId = "4765445b-32c6-49b0-83e6-1d93765276ca";
SigninLogs
| where TimeGenerated > ago(30d)
| where AppId == OfficeHomeAppId
| extend Country = tostring(parse_json(LocationDetails).countryOrRegion)
| extend City = tostring(parse_json(LocationDetails).city)
| summarize
    Countries = make_set(Country),
    Cities = make_set(City),
    IPs = make_set(IPAddress),
    SignIns = count(),
    TimeGenerated = max(TimeGenerated)
    by UserPrincipalName, OriginalRequestId
| where array_length(Countries) > 1
| project TimeGenerated, UserPrincipalName, OriginalRequestId, Countries, Cities, IPs, SignIns
| order by SignIns desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUTW_bSAz9K4ROMiC7ceymbRYpYCT9MNAkRuL2UhfBRKIl1tKMyhm5Vr3-78uRpcRuL72uLgKGb0i-N4_cBloVGJwHo8EQJjS_hhmbTQ33lOr-VMMVOowdGQ3h7XJJMX40BcKkLHtBFPyokOs5bpzcf_GixcIBzqK1ctfCT3IZFFXuqB-bSjuuwfoKJLGwKevMCjUwlrmqgXRCsXKGewud42FKqTxN4AIWwfjV2cvx-OVjf3Qan_XHbx5P-q9HeNYfJm9GEjp9dRarRfDPQnsqpD-Z1C70v_AzQ0YpkKL1tB4cFRj24C2o1ISjrPeMaUtd_F7dI4Qz6gQuWy4X0r51LFnDUrHFh-_W6PCTEQ5SQ3RRlNveoKV-y3eYynnvMBO5v08j2OaurYpCMf3ChQb59t0QWklUqBU-WHRh22IvajHkfgf4bG10OjsKTWeTJGF5wy7upZxqj2mohN35XET8gBpZOUyaDJvw6Ky3xz3W8Nkiz4RiTKXKb8R7EdwypaRVfodiKOv2Cu_fQDGr-iFHnbosfOLnn2voQSWb795yR7Wiv6oRPcsVtapEnn_UkRR_c5XjFdqYqfQPIC5vrLoiZyGnFcK7NeWSdnMKqnIZauddi-AyNlWayR8Pp0GV5QAu2Vj7NASG26mYzo6HhXRz20rzf_YusuDzjNiBtKpyZDcnl2PX5XWTt3PoQRv3-zqwqE5PhmPYbv-Qa7frMv5P2C_ZB3VcT_U16cqhDc6Hr0-igLRDXqv8o6lYzkaDk5bYPa6RxfnCqsCEqqJjfCkUUsM-cMmYeFYqn8SxtCeQghzjHONMk-8mOP_6TWyCsSkKmWJMJs2ulPPgi6Rf1t7GwoShEo0hU6KcjL7sHC_U8T78MrsRlEqxU4lxKSOgY9xvz8nkyj_UHdnVu7W0ZWEp-iltCpWbys6b_Zl069pKlgzjlQj1aDbgnWxhTap9Ed_nWuh78TxFV1_hkjS13X_dtqfzuvSG8oWfkNPkPWGeCGwbfJ7dtOEjAwU7kd5OrCyR4Nxxhbtvu_8Ae_0CqGoGAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. (entity mapped to the query's own column)

### 3.2 AiTM Full Chain: Phishing Email → Anomalous Token → Inbox Rule

Correlate the full AiTM attack chain: phishing email received → anomalous token detected → inbox rule created.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-stage investigation chain — uses let block with cross-table join (EmailEvents → AADUserRiskEvents). AADUserRiskEvents may not be available in AH. Better used as forensic follow-up after AiTM alert."
-->
```kql
// Step 1: Find phishing emails delivered to users
let PhishedUsers = EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish" and EmailDirection == "Inbound"
| where DeliveryAction != "Blocked"
| distinct RecipientEmailAddress;
// Step 2: Check for anomalous token risk events for those users
AADUserRiskEvents
| where TimeGenerated > ago(30d)
| where RiskEventType == "anomalousToken"
| where UserPrincipalName in~ (PhishedUsers)
| project TimeGenerated, UserPrincipalName, RiskEventType, RiskLevel,
    IpAddress, Location, RiskState
| order by TimeGenerated desc
```

### 3.3 Inbox Rules Created After Phishing Email Delivery

Detect inbox rules created shortly after a phishing email was received — key AiTM/BEC indicator.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table correlation (EmailEvents → OfficeActivity). OfficeActivity is Sentinel-only and may not be available in Advanced Hunting. Forensic follow-up query."
-->
```kql
let PhishRecipients = EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish" and EmailDirection == "Inbound"
| where DeliveryAction != "Blocked"
| project RecipientEmailAddress, PhishTime = TimeGenerated;
OfficeActivity
| where TimeGenerated > ago(30d)
| where OfficeWorkload == "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| join kind=inner PhishRecipients on $left.UserId == $right.RecipientEmailAddress
| where TimeGenerated between (PhishTime .. (PhishTime + 24h))
| project TimeGenerated, UserId, Operation, Parameters, PhishTime,
    ClientIP, SessionId
| order by TimeGenerated desc
```

---

## 4. Email Authentication Analysis

### 4.1 Email Authentication Failures (DMARC/DKIM/SPF)

Identify emails failing authentication checks — spoofing indicators.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Extremely noisy — DMARC/DKIM/SPF failures are common for legitimate email. Would generate thousands of CD alerts per day. Use as hunting/investigation baseline, not detection."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| extend AuthDetails = parse_json(AuthenticationDetails)
| extend
    DMARC = tostring(AuthDetails.DMARC),
    DKIM = tostring(AuthDetails.DKIM),
    SPF = tostring(AuthDetails.SPF),
    CompAuth = tostring(AuthDetails.CompAuth)
| where DMARC == "fail" or DKIM == "fail" or SPF == "fail" or CompAuth == "fail"
| project TimeGenerated, SenderFromAddress, SenderFromDomain,
    SenderMailFromDomain, RecipientEmailAddress, Subject,
    DMARC, DKIM, SPF, CompAuth, DeliveryAction
| order by TimeGenerated desc
```

### 4.2 Authentication Failure Summary by Domain

Aggregate authentication failures by sender domain to identify systematic spoofing.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes auth failure counts by domain. Hunting/triage tool."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| extend AuthDetails = parse_json(AuthenticationDetails)
| extend
    DMARC = tostring(AuthDetails.DMARC),
    DKIM = tostring(AuthDetails.DKIM),
    SPF = tostring(AuthDetails.SPF),
    CompAuth = tostring(AuthDetails.CompAuth)
| summarize
    TotalEmails = count(),
    DMARCFail = countif(DMARC == "fail"),
    DKIMFail = countif(DKIM == "fail"),
    SPFFail = countif(SPF == "fail"),
    CompAuthFail = countif(CompAuth == "fail")
    by SenderFromDomain
| where DMARCFail > 0 or DKIMFail > 0 or SPFFail > 0 or CompAuthFail > 0
| order by TotalEmails desc
```

### 4.3 Envelope-From vs Header-From Mismatch (Display Name Spoofing)

Detects when the MAIL FROM domain doesn't match the FROM header domain — common in spoofing.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes envelope/header mismatch count by domain pair. Hunting/triage tool for identifying spoofing patterns."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| where SenderFromDomain != SenderMailFromDomain
| where isnotempty(SenderMailFromDomain)
| summarize
    Count = count(),
    Subjects = make_set(Subject, 3)
    by SenderFromDomain, SenderMailFromDomain, SenderFromAddress
| order by Count desc
| take 20
```

---

## 5. Detection Methods & Policy Analysis

### 5.1 Detection Methods Breakdown

Understand what MDO detection methods are triggering on inbound mail.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes detection method frequency. Operational dashboard/reporting query."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where isnotempty(DetectionMethods) and DetectionMethods != "{}"
| extend DetMethods = parse_json(DetectionMethods)
| extend FirstDetection = tostring(bag_keys(DetMethods)[0])
| extend FirstSubcategory = iif(
    FirstDetection != "" and array_length(DetMethods[FirstDetection]) > 0,
    strcat(FirstDetection, ": ", tostring(DetMethods[FirstDetection][0])),
    FirstDetection)
| summarize Count = count() by FirstSubcategory
| order by Count desc
```

### 5.2 Overridden Threats (Allow Policies Bypassing Detection)

Emails detected as threats but allowed by policy — review for false negative risk.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes override/allow counts by policy type. Operational dashboard for policy tuning."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where OrgLevelAction == "Allow" and isnotempty(ThreatTypes)
| summarize Count = count() by ThreatTypes, OrgLevelPolicy, DetectionMethods
| order by Count desc
```

### 5.3 Third-Party Detection Integration

Emails detected by non-Microsoft security vendors integrated via ICES.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Monitoring/investigation query — lists all third-party detections without threat filtering. Volume varies widely by environment. Better as hunting tool."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where DetectionMethods contains "Thirdparty"
| project TimeGenerated, NetworkMessageId, RecipientEmailAddress,
    SenderFromAddress, ThreatTypes, DetectionMethods,
    LatestDeliveryLocation
| order by TimeGenerated desc
```

---

## 6. Post-Delivery Actions (ZAP & Remediation)

### 6.1 ZAP Actions Summary

Overview of Zero-hour Auto Purge activity — catches threats discovered after delivery.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes ZAP action counts by type. Operational dashboard for ZAP effectiveness monitoring."
-->
```kql
EmailPostDeliveryEvents
| where TimeGenerated > ago(30d)
| summarize
    TotalActions = count(),
    PhishZAP = countif(ActionType == "Phish ZAP"),
    MalwareZAP = countif(ActionType == "Malware ZAP"),
    SpamZAP = countif(ActionType == "Spam ZAP"),
    SuccessCount = countif(ActionResult == "Success"),
    ErrorCount = countif(ActionResult == "Error")
| project TotalActions, PhishZAP, MalwareZAP, SpamZAP, SuccessCount, ErrorCount
```

### 6.2 Failed ZAP Actions (Threats Still in Mailbox)

Critical: ZAP attempted remediation but failed — threats may still be in user mailboxes.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "ZAP Remediation Failed — Threat Still in Mailbox {{RecipientEmailAddress}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Manually remediate the email from affected mailboxes. Verify ZAP failure reason (e.g., message in shared mailbox, retention policy, user moved to subfolder). Check if user interacted with the threat."
responseActions: "Purge threat from mailbox via manual remediation. Review user activity for signs of compromise. Investigate UrlClickEvents if URLs were present."
-->
```kql
EmailPostDeliveryEvents
| where TimeGenerated > ago(30d)
| where ActionType has "ZAP" and ActionResult == "Error"
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(30d)
) on NetworkMessageId, RecipientEmailAddress
| project TimeGenerated, ActionType, ActionResult, RecipientEmailAddress,
    SenderFromAddress, Subject, ThreatTypes, LatestDeliveryLocation,
    NetworkMessageId, ReportId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UXWvbQBD8K4uebBAmCSUPgRRMYreGuITY9KFxKGdpZV1yH-reyolw_d-7J8lxQ1PoU_24tzs7MzvyLnHKYnKRnI_OYKq0wRy-jW9hnLH2LsBgWRIqDrBgbQxoB3NpWvuXYZImP2qkZokvLPMTK_VbH_gajd5KfbJFx2HlfsJziYQyusEQQb-ztjgYwkdQGz84LYfHnm7rsqkQShVglQiVVQLK5f3THYbaMFxeytuEyNMqidOPXog9aZdfaueQYLByIL-W04FHLPwLlyF4B1-Qnz09zTEEtcFZnsIdZrrSAtWCjvOc5C3ursg_YsawFKRPKNsVo_QfpaRvuP8FKe0ILtDlSFPy9lCHRb2O-Cl0l4iIUr2RLUevb3ym4ooe5T32lSee5XI0qg1eY8hIV3FETndFmnWmzEV7ecWMthINQGgx1y0wrGuGoovHqj47Of0A3AfDqgZCG451NBbqIAewXUgwjGSjMki81GxizuKKu9-Ap29AO41_hA12u3dd2-8P8P9XUUEo2XdZM3Nz7Wo5RXJxfpIm2jHSVpnPviYpnY5OenoLlDNpboRbZFDbA-8ruePGU3y4xgJdwMlWhagiTaxmwiVmpdOyTfDuH-R8mHlrY0zy_huV0blytTKmeRWIIgYBI2koJE2gikJCJFqPOuCrUCqa1qJoRC0fhhgQxJsBjjajFGwXoOhBKBUdp1NpZLlF9LHyRmdN2rvkt9LFHkK9LryRLA9HcFVi9gS66Fpaj1TL5Vlz2RLtnI_ORlBuxArtdK_uftdXY_RbsS2H1-ZZPtVocuncHd5uSVtFTZ8SmXk3PcleLhbGIaD8gTHVuH_Y_wLeOglIEAUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

### 6.3 User Activity After Failed ZAP (Compromise Check)

Check if users who received un-remediated emails had subsequent suspicious sign-in activity.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table investigation chain (EmailPostDeliveryEvents → EmailEvents → SigninLogs). Multi-step correlation with risk-based filtering. Better as forensic follow-up after ZAP failure alert."
-->
```kql
let FailedZAPUsers = EmailPostDeliveryEvents
| where TimeGenerated > ago(30d)
| where ActionType has "ZAP" and ActionResult == "Error"
| distinct RecipientEmailAddress;
SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName in~ (FailedZAPUsers)
| where RiskLevelDuringSignIn in ("medium", "high")
    or RiskLevelAggregated in ("medium", "high")
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress,
    RiskLevelDuringSignIn, RiskLevelAggregated, ResultType,
    parse_json(LocationDetails).countryOrRegion
| order by TimeGenerated desc
```

---

## 7. URL Analysis

### 7.1 URLs in Inbound Emails — Domain Summary

Top URL domains embedded in inbound emails — spot phishing infrastructure domains.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes URL domain frequency. Hunting/triage tool for identifying suspicious domains."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound" and UrlCount > 0
| join kind=inner (
    EmailUrlInfo
    | where TimeGenerated > ago(30d)
) on NetworkMessageId
| summarize
    UrlCount = dcount(Url),
    EmailCount = dcount(NetworkMessageId)
    by UrlDomain
| where UrlCount > 2
| order by UrlCount desc
| take 20
```

### 7.2 Suspicious URL Patterns (Long URLs, Encoded Params)

Hunt for URLs with characteristics common in phishing kits — long URLs, base64-like parameters.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Hunting query with heuristic thresholds (strlen > 200, contains patterns). Uses take 50 for manual review. Not precise enough for automated CD alerting."
-->
```kql
EmailUrlInfo
| where TimeGenerated > ago(30d)
| where strlen(Url) > 200
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(30d)
    | where EmailDirection == "Inbound"
) on NetworkMessageId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress,
    Subject, Url, UrlDomain, ThreatTypes, DeliveryAction
| order by TimeGenerated desc
| take 50
```

### 7.3 Safe Links Clicks — All Activity

Full Safe Links click tracking — who clicked what URL, and was it allowed or blocked.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Full activity listing — includes both blocked and allowed clicks without threat filtering. Too noisy for CD; use Q7.4 (allowed clicks on malicious URLs) instead."
-->
```kql
UrlClickEvents
| where TimeGenerated > ago(30d)
| project TimeGenerated, AccountUpn, Url, UrlChain,
    ActionType, IsClickedThrough, ThreatTypes,
    IPAddress, NetworkMessageId, Workload
| order by TimeGenerated desc
```

### 7.4 Clicks Allowed on Malicious URLs (User Exposed to Threat)

URLs that Safe Links identified as threats but the user was allowed through — high-risk exposure.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "User Clicked Malicious URL — {{AccountUpn}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
recommendedActions: "Check if user entered credentials after clicking. Review SigninLogs for anomalous sign-ins from new IPs/devices. Investigate the URL reputation and landing page."
responseActions: "Revoke user sessions if credential entry suspected. Reset password. Block URL at network/proxy level."
-->
```kql
UrlClickEvents
| where TimeGenerated > ago(30d)
| where ActionType == "ClickAllowed" or IsClickedThrough == true
| where isnotempty(ThreatTypes)
| project TimeGenerated, AccountUpn, Url, ThreatTypes,
    ActionType, IsClickedThrough, IPAddress, Workload, NetworkMessageId, ReportId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVTYWvbMBD9K4c_peBmySgbFDoIbbcZ2lLahH1oytCss32LLHnSKWlI8993ct2lYz9g_mDsd6e7d--ddplVLWan2cfxCZwbKlcBZsa4DWpwFq6VQORigMXdVYDRIqCHy6fOBYmzg3njUfFRlme_IvrtHJ9Yai286UtdrtFyWNpn2DToEcjWGJic_c7U4ugIPoGq3WjaHB1yZmVKmG87hLMzWGZ9oYHRMgPnoQg9hlqau1g3KY99xDd9gnWMbcfb0QvBVC70TTrvfmLJMBcCX9CiV4w6l66li5YXnc1B2Ofw5ly-tCDPgVj-DwVBbmdaewwhh2_Or4xTUvUGeSM_1wKrGgtB7rBzngstgvlo8AJD6alLhZNsSWJuFMO9qhCuyIoZpEVDqkj0VimaaAX4EVm-EWLyYyMBNXjGgybL-H4yPYGG6ubYU1gBJtOix7G0VgY9z4lNMr63dBjnb79fi-x2B3n2-9fz_4l75VFWzZbbwl6TjYwhO_0wyTOyjH6tzFcXvUDT8WTgeY9r9MRbIdmipti-DnAu1tfOp0BhiUkZGVOsknhL7HGOZWNJmkm5h0cxDEvXtmg16pddEDw7b7BcAVUv02AiIZOU8kqjKyPTVYJBmQSW_R_LCqwJN3BPtSV75eoAlSy1sq5VJgkfJHBMVmDvWrCSWtyGd1pOCbkxFHad7lAt5HsVk08eu8gqUZI6Goy8pBV0snRJssSEtxdYURqz5_2wG9C0z8MS_Mks9GdCoyVtly1ubyR88D_bi9RhFgLKRU-3bv-4_w2KAYjqRAQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**⚠️ Investigation pitfall:** This query only finds clicks where Safe Links **independently** tagged the URL as malicious (`ThreatTypes` populated). Safe Links and EmailEvents use **different detection engines** — an email flagged as phishing by EmailEvents may contain URLs that Safe Links allows without tagging. For drill-down investigations following delivered phishing, use **Q7.6** instead (joins delivered phishing NetworkMessageIds with all clicks).

### 7.5 URL Click Summary by User

Identify users with the most Safe Links click activity — potential risky click behavior.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes click counts per user. Behavioral analysis/reporting tool."
-->
```kql
UrlClickEvents
| where TimeGenerated > ago(30d)
| summarize
    TotalClicks = count(),
    BlockedClicks = countif(ActionType == "ClickBlocked"),
    AllowedClicks = countif(ActionType == "ClickAllowed"),
    ClickedThrough = countif(IsClickedThrough == true),
    PhishClicks = countif(ThreatTypes has "Phish"),
    DistinctUrls = dcount(Url)
    by AccountUpn
| order by TotalClicks desc
```

### 7.6 Clicks on URLs from Delivered Phishing Emails (Investigation Query)

Joins delivered phishing emails with URL click activity — catches ALL clicks on URLs from known-phishing emails, regardless of whether Safe Links tagged the URL as malicious at click time. **Use this query (not Q7.4) when investigating delivered phishing from EmailEvents.**

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation-only join query. Requires delivered phishing emails as input. Not suitable for CD — use Q7.4 for standalone detection. This query answers 'did anyone click URLs in emails we know are phishing?' vs Q7.4 which answers 'did Safe Links flag any clicked URLs as malicious?'"
-->
```kql
let DeliveredPhish = EmailEvents
| where TimeGenerated > ago(30d)
| where ThreatTypes has "Phish"
| where DeliveryAction == "Delivered"
| project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject;
UrlClickEvents
| where TimeGenerated > ago(30d)
| join kind=inner DeliveredPhish on NetworkMessageId
| project TimeGenerated, AccountUpn, RecipientEmailAddress,
    SenderFromAddress, Subject, Url, UrlChain,
    ActionType, IsClickedThrough, ThreatTypes,
    IPAddress, Workload, NetworkMessageId
| order by TimeGenerated desc
```

**Why this query exists:** Safe Links and EmailEvents use different detection engines. EmailEvents may flag an email as phishing (via heuristics, sender reputation, content analysis) while Safe Links allows the URL through if it doesn't match their real-time URL threat DB at click time. Q7.4 (`isnotempty(ThreatTypes)` on UrlClickEvents) returns 0 results in this scenario — a dangerous false negative during investigations. This query eliminates the gap by starting from known-phishing `NetworkMessageId`s.

---

## 8. Attachment Analysis

### 8.1 Attachment Summary by File Type

Breakdown of attachment types seen in email — identify uncommon/risky file types.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes attachment file type frequency. Operational dashboard for identifying risky file type trends."
-->
```kql
EmailAttachmentInfo
| where TimeGenerated > ago(30d)
| summarize
    Count = count(),
    DistinctFiles = dcount(FileName),
    DistinctSenders = dcount(SenderFromAddress)
    by FileType
| order by Count desc
```

### 8.2 Malicious Attachments Detected

Attachments flagged as threats — with sender and recipient details.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Malicious Email Attachment Detected — {{RecipientEmailAddress}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Verify delivery action (blocked vs delivered). If delivered, check if user opened the attachment. Cross-reference SHA256 with DeviceFileEvents for endpoint execution."
responseActions: "Purge email from mailbox if delivered. Block sender domain. Submit attachment hash to TI for further analysis."
-->
```kql
EmailAttachmentInfo
| where TimeGenerated > ago(30d)
| where isnotempty(ThreatTypes)
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(30d)
) on NetworkMessageId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress,
    Subject, FileName, FileType, FileExtension, SHA256,
    ThreatTypes, ThreatNames, DetectionMethods,
    DeliveryAction, NetworkMessageId, ReportId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUTWvbQBD9K4NONqgmCW0ohRZMnDQ6OJTG9JKEstkdWROvdtXdkWPj-r93VrISQ3PopTppd77ee_OkXeZUjdmn7OPkDObKkibfRpgyK13V6DjCDBk1o8ny7FeLYbvADUvBZa3IvuYVrvT37jc8VxgQyC0xMnn3k6nG0Ri-gFr60Wk1PsqJzjPWDW9Hiyqg4sW2wdglPHlysCJnPpNzGGB070CebuTlOqHqL_5l3Bi8gxvkZx9Wc4xRLbEwaUgT_JMQg4WUfEUZo4RkDrfoDIar4OupMUEKcviOmhqSsT3nw3UP4bZ9TF1yuCKLN6Jl_5a49G-XG0YXBZu0vp6efTg_FB5xzg-HVC6HXnCpmCNX3gyTZmhpLfpPu1j-F6eEs_GBi7Sp0FqcYdSBmpQt-zpeaWnVcokGVATuJke4b89OTt_DM3EFsZMAlDMQBupgkIV8nEhzZTHwgtgm47yaplPnyDovzhma73ZvKrnfDz3_G-IyoHjX6W3h5uRaxph9Oj_JM3KMYa3stW-DXJ1OTg5IblGkJt4KjBoNtfUA8UJcsvQhBQpHTMpOtRYSEq-JAy5QV45kmLS7e5BFoPZ1neCZfnFyn_2Q3uVWAPYbBdVFYPRovV4Jy3UcYmjGEyjK12MOukK9AiqhjULZN2JdI6IgqBe9JnARfIzvApZS4zQerNeLNcM1aey8ue7F9QEEYSNfHQNuULcJTtJNwiLCDEtKXDvwd7vDbbJut3-yj37zklyYK0JrJHM3xL4FqpUYt1-31Lxpg2wv-4jTGFF-Lxxa3D_s_wBePGT7nwQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

### 8.3 Attachment Hash Lookup Against Threat Intelligence

Cross-reference attachment hashes with external threat intelligence feeds.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Uses externaldata() with external URL — not supported in custom detections. The external TI CSV URL would need to be replaced with a Sentinel watchlist or ThreatIntelligenceIndicator join."
-->
```kql
// Replace the externaldata URL with your preferred TI feed
let abuse_sha256 = (externaldata(sha256_hash: string)
[@"https://bazaar.abuse.ch/export/txt/sha256/recent/"]
with (format="txt"))
| where sha256_hash !startswith "#"
| project sha256_hash;
abuse_sha256
| join kind=inner (
    EmailAttachmentInfo
    | where TimeGenerated > ago(7d)
) on $left.sha256_hash == $right.SHA256
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress,
    FileName, FileType, SHA256, ThreatTypes, DetectionMethods
```

### 8.4 Attachments on Devices (Lateral Spread Check)

Check if malicious email attachments were saved/executed on endpoint devices.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Malicious Email Attachment on Device — {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Investigate device for malware execution. Check DeviceProcessEvents for child processes spawned from the attachment. Review DeviceNetworkEvents for C2 communication."
responseActions: "Isolate device if active execution detected. Run full AV scan. Collect forensic artifacts from the device."
-->
```kql
// Requires DeviceFileEvents table
EmailAttachmentInfo
| where TimeGenerated > ago(30d)
| where isnotempty(ThreatTypes) and isnotempty(SHA256)
| join kind=inner (
    DeviceFileEvents
    | where TimeGenerated > ago(30d)
) on SHA256
| project TimeGenerated = TimeGenerated1, ReportId = ReportId1, DeviceId, DeviceName, FileName, SHA256,
    SenderFromAddress, RecipientEmailAddress, ThreatTypes, NetworkMessageId,
    EmailTime = TimeGenerated
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUwW7bMAz9FcKnBDDSpuiKoUAHBEm7BliLYcmtKQZNYmK2NuVKstMgy7-PsuPW62mX5aRQ5OPj45P3CasCk8vk8-gcJiEonRXIwYNlmGFNGj0MvqmATuWwKB0qA9MM9fMwSZOXCt1uia9B6k9O4Ae-VOSkoC28oRyv6wYsqF85rvi6UJS_N5nz2q74N2wzdAjEG_SBLP8MVOBgCF9AbexgnA17OZ5twKIMu8EyEy5huSvRD0Gx6d8tbidnny6auidLDM_E5oqY0cFgxSC_jwzb6L9QGUZl2gYRv3T2CXWApSR-RekgUhm4-vv_OBVtSuvCPF51R4m2NOamO93LLlKItNpT2ydt2S2QDbobZ4uJMSKzj6iaSpIBWmW7cE-bFO4xbK17vpMbtYm9WrSmIrL8SFb26qocZ-i1ozKqINttVg60hkLlpMlWHjACgOpZZhu186pGc4KvqKuohIgltEvZQgDT-mkkHVSOLiwp5NF6d2-YDameDd9dCKvq7HR8Dvv9u1KHQ4f0f8munRgbWe_mfEcsmT65vDhNE0lDV6v81lZOQuPR6ZHOAmt0FHbCpUBDVdHxnIrAG-vixXXTNBJOk4KCwyXqjEkaCdTDoywBtS2KuHMz0TFR4smc6-jMjeAcGcLaujjoVsk82IGO2kd6FO-7szKKPz7GWKAzyk00b4zLi_Wl2rIosBZ3QciwJ9VIXFYTbjuLtnbqYU3PIDKtmLRqestEcinzz3BNTEfuD_tjNPqy2bqQYHxLnpsbwtxI5j7p3oWkvR0PIrifCFv52gRX4eHx8Ae0UnuVvQQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

## 9. Business Email Compromise (BEC)

### 9.1 Outbound Emails from Compromised Accounts

After account takeover, attackers send BEC payment fraud emails from the victim's mailbox.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Parameter-dependent — requires let SuspectedUsers list to be populated with known compromised accounts. Investigation follow-up query, not standalone detection."
-->
```kql
// Provide list of suspected compromised users
let SuspectedUsers = dynamic(["<UPN1>", "<UPN2>"]);
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Outbound"
| where SenderFromAddress in~ (SuspectedUsers)
| project TimeGenerated, Subject, SenderFromAddress, RecipientEmailAddress,
    RecipientDomain, UrlCount, AttachmentCount, EmailLanguage,
    NetworkMessageId
| order by TimeGenerated desc
```

### 9.2 External Forwarding Detection via Email Events

Detect emails being auto-forwarded outside the organization.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Noisy without tenant-specific filtering — catches all forwarded emails including legitimate auto-forwards. Would need exclusion list for known-good forwarding rules before CD deployment."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where isnotempty(ForwardingInformation)
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress,
    Subject, ForwardingInformation, EmailDirection,
    NetworkMessageId
| order by TimeGenerated desc
```

### 9.3 Email Forwarding Rules via OfficeActivity (Comprehensive)

Detect inbox rule creation/modification that sets up forwarding or redirection.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "OfficeActivity is queryable via Advanced Hunting when the LA workspace is connected to the unified Defender portal (use TimeGenerated, not Timestamp). For CD, consider CloudAppEvents with ActionType containing inbox rule operations instead."
-->
```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where OfficeWorkload == "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules")
| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardingSmtpAddress")
    or Parameters has_any ("DeleteMessage", "MarkAsRead")
| project TimeGenerated, UserId, Operation, Parameters,
    ClientIP, UserAgent = tostring(parse_json(ExtendedProperties)[0].Value)
| order by TimeGenerated desc
```

---

## 10. MDO Efficacy & Operational Metrics

### 10.1 MDO Detection Efficacy (Pre vs Post-Delivery)

Measure the effectiveness of Defender for Office 365 at catching threats before and after delivery.

> Source: [Microsoft Learn — MDO Efficacy Query](https://learn.microsoft.com/en-us/defender-office-365/reports-mdo-email-collaboration-dashboard#appendix-advanced-hunting-efficacy-query-in-defender-for-office-365-plan-2)

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Complex statistical query with toscalar() calculations and multiple let blocks for pre/post-delivery efficacy measurement. Operational reporting, not event-driven detection."
-->
```kql
let _startTime = ago(30d);
let _endTime = now();
let PreDelivery = toscalar(
    EmailEvents
    | where TimeGenerated between (_startTime .. _endTime)
        and EmailDirection == "Inbound"
        and (ThreatTypes contains "Phish" or ThreatTypes contains "Malware")
    | where not(DeliveryAction == "Blocked" and DeliveryLocation in ("Dropped", "Failed"))
    | summarize PreDelivery = count()
);
let PostDelivery = toscalar(
    EmailPostDeliveryEvents
    | where TimeGenerated between (_startTime .. _endTime)
        and ActionType in ("Malware ZAP", "Phish ZAP")
        and ActionResult in ("Success", "UserTriaged")
    | summarize PostDelivery = count()
);
let Uncaught = toscalar(
    EmailPostDeliveryEvents
    | where TimeGenerated between (_startTime .. _endTime)
        and ActionType in ("Malware ZAP", "Phish ZAP")
        and ActionResult !in ("Success", "UserTriaged")
    | summarize Uncaught = count()
);
let PreDeliveryReal = toreal(PreDelivery);
let PostDeliveryReal = toreal(PostDelivery);
let UncaughtReal = toreal(Uncaught);
let Effectiveness = round(
    iif(
        (PreDeliveryReal + PostDeliveryReal + UncaughtReal) == 0,
        0.0,
        ((PreDeliveryReal + PostDeliveryReal) / (PreDeliveryReal + PostDeliveryReal + UncaughtReal)) * 100.0
    ), 2
);
union
    (print StatisticName = "Pre-Delivery Catch", Value = PreDeliveryReal),
    (print StatisticName = "Post-Delivery Catch", Value = PostDeliveryReal),
    (print StatisticName = "Failed ZAP / Miss", Value = UncaughtReal),
    (print StatisticName = "Efficacy %", Value = Effectiveness)
| project StatisticName, Value
```

### 10.2 Delivery Action Breakdown

Where are emails ending up? Inbox, Junk, Quarantine, or Blocked?

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes delivery location distribution. Operational dashboard for MDO effectiveness monitoring."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| summarize Count = count() by DeliveryAction, DeliveryLocation
| order by Count desc
```

### 10.3 Latest Delivery Location (Post-ZAP State)

After ZAP and manual remediation, where do emails currently reside?

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Aggregation query — summarizes current delivery location post-remediation. Operational dashboard for remediation effectiveness."
-->
```kql
EmailEvents
| where TimeGenerated > ago(30d)
| where EmailDirection == "Inbound"
| where isnotempty(ThreatTypes)
| summarize Count = count() by LatestDeliveryAction, LatestDeliveryLocation, ThreatTypes
| order by Count desc
```

---

## 11. Cross-Table Correlation Queries

### 11.1 Phishing Email → Device Logon Correlation

Find device logons within 30 minutes of receiving a phishing email — indicates user interacted with the phish.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Device Logon After Phishing Email — {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Investigate device logon source (local vs remote). Check if user clicked URLs in the phishing email via UrlClickEvents. Review DeviceProcessEvents for post-logon suspicious activity."
responseActions: "Isolate device if malicious activity confirmed. Revoke user sessions. Reset credentials if credential harvesting suspected."
adaptation_notes: "Cross-table time-bounded join (EmailEvents → DeviceLogonEvents within 30min). Both tables are AH-native."
-->
```kql
// Requires DeviceLogonEvents table
EmailEvents
| where TimeGenerated > ago(7d)
| where ThreatTypes has "Phish" and EmailDirection == "Inbound"
| where DeliveryAction != "Blocked"
| project EmailTime = TimeGenerated, Subject, SenderFromAddress,
    AccountName = tostring(split(RecipientEmailAddress, "@")[0])
| join kind=inner (
    DeviceLogonEvents
    | where TimeGenerated > ago(7d)
    | project LogonTime = TimeGenerated, AccountName, DeviceName, DeviceId, ReportId
) on AccountName
| where (LogonTime - EmailTime) between (0min .. 30min)
| project TimeGenerated = LogonTime, ReportId, DeviceId, EmailTime, AccountName, DeviceName,
    Subject, SenderFromAddress
| order by EmailTime desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UTW_aQBD9K1OfjEQIpFWlRqIqhaRFSqqIkFMcVct6wJPYu87u2hRR_ntnbYOJmkg91hev1zNv3puvbaBEhsF5MBj0BnCTkE1IreAiE5RCVJwNPp3BBEuSCFd6pRWMtTGYCkdaBd3guUCzmeMvxwinpzDD54IM2sal8rgoUTkLTixSjFQFXF9F6jesEzQIHBGtR_zpKMOwA59BrHQ4SDqtzTwxKNx8kzN6IixEQUU2CkCouOY74dDSw8BwyP-naqELFUdBCzLBlEpmPKrN3nmzr6mWT9iY5UY_MkaNN2cyMAT_-oYKjXAYd-G2WHgTPqCK0VwanY3imEXbbqSAn5GUHNf9EJW309YZFhjaPCUXzlBSTiy_irB3ZBpfoqBz33-oFD9qUvBEKh6S4rgQ1sB_JbW-_pcs1nZ7dRXE6-qOyHebgMfnKZvMMNfGTeNIdYCTeOTRJjpsQ5y0yezAAt0aUUHYz1hirwfv_aFznPoXhJjgAamNfMzmAP4291r-23XjPjZFihO00lBedfZ5cMnph7ju_NRTsLAmx8PBlIE5F44bUS-BWw6p9DMjIN-PD-7Hpz_4wHWJSQpvXlguJinH2qQX5wHBJVg79piHSNG4ObnUj-SLuRst2e2VAfURtttW7W63h_kf9CwNbwRUcjNV13WM4PxjvxtUTqVIv-vC8NWg129I3yLPJ7kNM84wpiLbqxlzxJU2_sdUkSORcrnr4mXkDM5RJoo4GMPdP3BFUeos86WO62m3lWfpR2TFWC9yAZZ58EfIu0CkUFpOQ6YddnowTlA-AS1rsTIlvyzgbnZlWXkrts1SSQLuTDr2lvWY9rhxS8J105M3RnvizV5cagM574iThkhhc5KkCwucUy6E2_g8simfJrgkr70Sc79tbv1OZG3XQjILPBhP40vCNGbLbbAfl0NT8XHHVbAja5F3tzMF7h52fwCXqHAvDQYAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

### 11.2 Malicious Email → PowerShell Execution Correlation

Detect PowerShell activity on devices shortly after receiving malicious emails.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "PowerShell Execution After Malicious Email — {{DeviceName}}"
impactedAssets:
  - type: "device"
    identifier: "deviceName"
recommendedActions: "Analyze PowerShell command line for encoded commands, download cradles, or reconnaissance activity. Check parent process chain. Review DeviceNetworkEvents for C2 callbacks."
responseActions: "Isolate device immediately. Collect PowerShell script block logs. Revoke user sessions and reset credentials."
adaptation_notes: "Cross-table time-bounded join (EmailEvents → DeviceProcessEvents within 30min). Both tables are AH-native. Consider expanding FileName filter to include pwsh.exe for PowerShell 7."
-->
```kql
// Requires DeviceProcessEvents table
let MaliciousEmails = EmailEvents
| where TimeGenerated > ago(7d)
| where ThreatTypes has "Malware" and EmailDirection == "Inbound"
| where DeliveryAction != "Blocked"
| project EmailTime = TimeGenerated, Subject, SenderFromAddress,
    AccountName = tostring(split(RecipientEmailAddress, "@")[0]);
MaliciousEmails
| join kind=inner (
    DeviceProcessEvents
    | where TimeGenerated > ago(7d)
    | where FileName =~ "powershell.exe"
    | project ProcTime = TimeGenerated, AccountName, DeviceName, DeviceId, ReportId,
        InitiatingProcessParentFileName, FileName, ProcessCommandLine
) on AccountName
| where (ProcTime - EmailTime) between (0min .. 30min)
| project TimeGenerated = ProcTime, ReportId, DeviceId, EmailTime, AccountName, DeviceName,
    Subject, SenderFromAddress, ProcessCommandLine
| order by EmailTime desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVVUY8SMRD-K-M-QYJ7cBoTz2BEuFMSz1zueLu9mNId2B7dKbZdOET87U53WVgNGl_cF5p2Ot83830dthGJHKOLqNeLz-FaaCWVKRxc5kJpSIrz3utzuDFrtHcZag2XTygLrwzB0FiLWoR11Im-Fmg3E3zynOrsDG7xa6EsOhjhSkm8sUaic5crJO_Ai6nGhDT6I2CJ56BfAVeBCX2HdYYWQdEcXUD64lWOrTa8BTE3rV7WPsZMMovCTzZLRs2EgyTi5GthMYlAUFolHjEpWdLv9zliTFNTUJpExzQj1GrFtQyqsGch7L02coH7sKU1j5yjyjdhOkw6_HxAQis8ph24K6YhhBdIKdora_JBmnI7XCch4G8gJeP6z6K87Y3zlktsuaVWvnWLUi0VN6BEqC8yjXdJ1L7vPrTfJPRb3wKvR6MIForSviJmAq0K6oQA1cG_9LYZd6U0VoR_MJdlsIQLlojxCUNnqti6OwHwdHMatXf27JrrMYfc4tJYz6sqa_jGpLxis9F8X8oNK0u-JtWB42ofMDR5zrp_UsReawNr2UA-6t06MH1-lLQNU_RrRIJWN-e2xjG8CIt20wC_1MV11oka_Bs1HXL_uQNVtX8xz4nS-OnZQuMInbRqWT7Gi2iEvtTg-GwFu3ml_Ca0IS0RHbiMSeoNiJlnu_C7QA6hOeSHIYCluWLGEBqtnyivw6g4OQ4GZZYTA6Tbewnb7bHM3a7O979JzyxPISS5GdO1osKjiy5edTuRIr67EvqjKSxv9eLuntAd8stnQGaTY6qKvGY6ZInnxoaDQ8V8litvcYIyI8VAnOr-geVAyfIE7dJqhvB-NCChN9-wWZ2sRATNKsLMWGCmhi_VByx3atakjeAtK1KNvGPKmg2RUM4JknhoUgzDDOUCluW7CCYNTgGZCUUxO3KlcF2bjb1t7GI_jQP08Byk0Hoq5KLsHB9wyhHOVHh2ZQn32_1umLBc0bWQWeW_anucXinUKUduo9r1par75Y777gbOIf9DeFvg7mH3EzLiXx18BgAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

### 11.3 Email with URL → URL Click → Sign-in Timeline

Full chain: phishing email with URL → user clicked the URL → subsequent sign-in activity.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "3-table join investigation chain (EmailUrlInfo → UrlClickEvents → EntraIdSignInEvents). Complex multi-step correlation with leftouter joins. Better as forensic investigation query, not automated CD."
-->
```kql
let SuspiciousClicks = UrlClickEvents
| where TimeGenerated > ago(30d)
| where ActionType == "ClickAllowed" or IsClickedThrough == true
| project ClickTime = TimeGenerated, AccountUpn, Url, NetworkMessageId;
SuspiciousClicks
| join kind=inner (
    EmailEvents
    | where TimeGenerated > ago(30d)
    | where EmailDirection == "Inbound"
) on NetworkMessageId
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(30d)
    | where ResultType == 0
    | project SignInTime = TimeGenerated, UserPrincipalName, AppDisplayName,
        IPAddress, parse_json(LocationDetails).countryOrRegion
) on $left.AccountUpn == $right.UserPrincipalName
| where SignInTime between (ClickTime .. (ClickTime + 1h))
| project ClickTime, SignInTime, AccountUpn, Url, SenderFromAddress,
    Subject, AppDisplayName, IPAddress
| order by ClickTime desc
```

---

## 12. Targeted Investigation Queries

### 12.1 All Emails for a Specific User

Pull all email activity for a specific user under investigation.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Parameter-dependent — requires let TargetUser to be populated. Investigation/forensic query for specific user analysis."
-->
```kql
let TargetUser = "<UPN>";
EmailEvents
| where TimeGenerated > ago(30d)
| where RecipientEmailAddress =~ TargetUser or SenderFromAddress =~ TargetUser
| project TimeGenerated, EmailDirection, SenderFromAddress, RecipientEmailAddress,
    Subject, ThreatTypes, DeliveryAction, LatestDeliveryAction,
    UrlCount, AttachmentCount, IsFirstContact, NetworkMessageId
| order by TimeGenerated desc
```

### 12.2 Trace a Specific Email by NetworkMessageId

Deep-dive into a single email across all related tables.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Parameter-dependent — requires let MsgId (NetworkMessageId). Multi-query investigation block using semicolons to query EmailEvents, EmailUrlInfo, EmailAttachmentInfo, and EmailPostDeliveryEvents separately. Forensic drill-down, not detection."
-->
```kql
let MsgId = "<NetworkMessageId>";
// Core email metadata
EmailEvents
| where NetworkMessageId == MsgId
| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Subject,
    EmailDirection, ThreatTypes, DetectionMethods, DeliveryAction,
    LatestDeliveryAction, LatestDeliveryLocation, AuthenticationDetails;
// URLs in the email
EmailUrlInfo
| where NetworkMessageId == MsgId
| project Url, UrlDomain, UrlLocation;
// Attachments in the email
EmailAttachmentInfo
| where NetworkMessageId == MsgId
| project FileName, FileType, FileExtension, SHA256, ThreatTypes;
// Post-delivery actions
EmailPostDeliveryEvents
| where NetworkMessageId == MsgId
| project TimeGenerated, ActionType, ActionResult;
// Click events
UrlClickEvents
| where NetworkMessageId == MsgId
| project TimeGenerated, AccountUpn, Url, ActionType, IsClickedThrough, ThreatTypes
```

### 12.3 Emails from a Suspicious Sender

Investigate all emails from a specific sender address or domain.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Parameter-dependent — requires let SuspiciousSender to be populated. 90-day lookback exceeds CD maximum. Investigation/forensic query for sender-based analysis."
-->
```kql
let SuspiciousSender = "<sender@domain.com>";
EmailEvents
| where TimeGenerated > ago(90d)
| where SenderFromAddress =~ SuspiciousSender
    or SenderMailFromAddress =~ SuspiciousSender
| project TimeGenerated, SenderFromAddress, SenderMailFromAddress,
    RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction,
    UrlCount, AttachmentCount, AuthenticationDetails, NetworkMessageId
| order by TimeGenerated desc
```

---

## Schema Quick Reference

### EmailEvents Key Columns

| Column | Type | Notes |
|--------|------|-------|
| `NetworkMessageId` | string | Primary key — joins to all other email tables |
| `InternetMessageId` | string | RFC 5322 message ID from sending system |
| `EmailDirection` | string | `Inbound`, `Outbound`, `Intra-org` |
| `ThreatTypes` | string | Pipe-delimited: `Phish`, `Malware`, `Spam` |
| `DetectionMethods` | string | JSON string — use `parse_json()` to extract |
| `AuthenticationDetails` | string | JSON string with DMARC/DKIM/SPF/CompAuth results |
| `DeliveryAction` | string | Initial action: `Delivered`, `Blocked`, `Junked`, `Replaced` |
| `LatestDeliveryAction` | string | Current state after ZAP/remediation |
| `IsFirstContact` | bool | True if sender has never emailed this recipient before |
| `SenderFromDomain` | string | Domain from the FROM header (visible to user) |
| `SenderMailFromDomain` | string | Domain from the envelope MAIL FROM (may differ) |
| `ForwardingInformation` | string | Present if email was auto-forwarded |

### Common Join Patterns

| Join | Left Table | Right Table | Join Key(s) |
|------|-----------|-------------|-------------|
| Email → URLs | `EmailEvents` | `EmailUrlInfo` | `NetworkMessageId` |
| Email → Attachments | `EmailEvents` | `EmailAttachmentInfo` | `NetworkMessageId` |
| Email → Post-Delivery | `EmailEvents` | `EmailPostDeliveryEvents` | `NetworkMessageId`, `RecipientEmailAddress` |
| Email → URL Clicks | `EmailEvents` | `UrlClickEvents` | `NetworkMessageId` |
| Email → Device Events | `EmailEvents` | `DeviceLogonEvents` | `AccountName` (extract from `RecipientEmailAddress`) |

### Known Pitfalls

| Field | Pitfall |
|-------|---------|
| `DetectionMethods` | JSON string, NOT dynamic — must `parse_json()` before accessing sub-keys |
| `AuthenticationDetails` | JSON string — must `parse_json()` before accessing DMARC/DKIM/SPF |
| `ThreatTypes` | String field — use `has` not `==` (values can be pipe-delimited) |
| `TimeGenerated` vs `Timestamp` | Data Lake uses `TimeGenerated`; Advanced Hunting uses `Timestamp` |
| `IsFirstContact` | May be null for non-inbound emails — always filter `EmailDirection == "Inbound"` first |
