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
    ThreatNames, DetectionMethods, NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTW8aQQz9K9aegkRRiKIeIqUSzUeLBFGUbNRDiKrJjGFddma2M95NVpT_Xg8LJJGQeisn8NjP7_nZrDKnLGZn2cngFG4LigW5BVxZRWWEvFAMPzAgXGJJjXwxcHTjGb6WXi_R9LJ-9rvG0Ob4yoKxKbtq0HGcuT_wUqRSwcPI5N1PJotHPfgCauGPhkXvLScvAirO2wojFCrCLNtQmWVvKVsG7UgnLDg_l6Q9q1kGPsBEsXT6R2JCrIL_hZohF0Lf0GGQQtOH-_o5heULOoPhOng7MiZgjH24Q00VibKNxl145kA-Hzv2D_Lo77MmXqtDeft4B9qN5EbMiamWcQMzRS68kcgN8osPy6mwUAscG3Ei1CVeYtSBqpQqflwEYtKqPINq5yx2znJy1ioj9jCwhzpigPT07F_Fg1l9cjw8hcqzKCZVgvZWhmYpJj-NYLIPcSBNVYmBc-Iy7dDH_Xm3NNJh2oHvoFergxNdr3eY_13JPKDsstPt2E3J1WJNdvb5uJ-RYwyNKr_7OkhoODjeMrxHEUfcCj2Lhmq7o34hvi58SA9jR6nrSGsRJ--WOGCOunAkzQTu8UmMQyFl086ZblliUlygXgLNO0G6pHRwoFwLD3eTmNbdV7K6EmJWurDp6Aaypg3hC9yrOcKE3DJ2laAEtxGu0JCCh1BepGh3qQMYuyZd6EJod90iLdwnchHmvvsh_ebvJpfGlcbJ7SXOKUnccH5cbaPpkEXC1vJ98thcE5ZGMle7t9tAVsmNdO5LzcGtyNZiQxzFiPIvw6HG9dP6L7JZG_W5BAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
    ThreatTypes, DeliveryAction, NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UTW_aQBD9KyOfEsmlIf04REolCqRFClUUnF5CVC3rMZ5i79LZMQRR_ntnTSCpFPVYn6z5ePPmzbO3iTM1JhfJeecDXBEHedP3TowVuCkplOTm0BPBeikhSZNfDfImw0fRjmFtqBqu0EmYut-wLpERtB6DkHc_hGo8OYVPYOb-pFuePte0jQNitLEQLi9hmozczDcunybPZaPQ8jnQ0TLhBp_zWcloJNssMUBpgoK0jKcJeIY7rvoKKDr_XWxZsv-p8yBTVl_QIRvBPIVJM4thfUGXI1-xr3t5zhjCy9DAK2OXTh3oc4uWlqRbt2scq_9mmx4JpFE-Y8taO_aBPcwL9ikMsKKVKttrFUnhG8ra82KsyGaOo1yV56bCAQbLtIw1B_0DFEoQQss1qDJetVghOFQ8wFiCOUiJwAfeMMPCM3agB0HYxwNTNn77edjX6-VkjXju6ERTIUtGUkV7_NsaMG3Oz7rvYbt9VZ3d7gD3fzcoGNWwzm5GbkyuEQzJxcezNCEnyCtTffUNa6jbOXuiN4kzSTbKrcacmvrAu692mXuOiZEjIVP1rNXNNF-TMGZoS0c6TOHuH_RaaH1dx5Xy_U01nnxX7GLztClUOFeg2thNB_ol2gVQAU3QTEtPZda11yQl3N1eh-hpczRS6KgNV4Tr1mYV2cX-OwSVBSamQLgmtwigILTSfaIYmte3ARYUF2gZ3W-fotGGSnCsWs_847F4lF8RVrlWbg-5G1bKatT9YbXn1YMnOxU59EJA_VHEr3b3sPsDUSAS52oEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
    SignIns = count()
    by UserPrincipalName, OriginalRequestId
| where array_length(Countries) > 1
| project UserPrincipalName, OriginalRequestId, Countries, Cities, IPs, SignIns
| order by SignIns desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVUy27iQBD8lZZPRgLCKy9WWQmRrIKUB0pILiGKBruxO9gz3pkxwcvy79sDJoHkkutyQZqu6a6qKffSkyJFr-u1603o0egahlotCrinSNYGEs7RYmBJSfBvp1MK8FKlCL0sq3hV73eOuhjhwvL9g4MSCzs4g8bwXQNvZGNI88RSLVC5tLoA4yYQ1_z1WKtmKEFjlogCSIYUCKt0ZSwT3G3JkwchnMHY6xwfHXY6h5NauxUc1Tqnk0btpI1HtWZ42uZS6_goEGPvx1g6KSSvVGTG8i-8xaiRB0RonKwXSyn6FfgJIlJ-O658YMpRZ5-nOwRrRhlCv9RyxvSN1dzVz4Q2-PJqlPSvFGvgGeyLoMRU6qX0W32HEZ9XdjuR_X4bxq7vmjxNhaY_OJbAvw0bQsONUjHDF4PWLylWqiWG7GeA61ZWB8O90mDYC0PNb7itOysH0mHWUvzK5nhSwINBPWTmAWUiueFIVeFWU0RSJHfIOTF2Y9zGWqG1KF4SlJGN_Xfa7hWaDpRp9eqS9J2m1Q_Z1VJd1emobslyTnWe4DmaQFPmjOS0riM3I2sgoRnCxZwSbrtogchtjNK69CHYWKs8ivkfd1MtsqwOfa2MeQ-z0mW6B8P90JNc3zZM_it39gE_sm7qTFUkqO2IbIJbltfrvtuk7dC438yBcd5qNDuwXH6xa7XadvxP1E-1K8qgGMhrkrlF43WbJ42qR9KinovkUuWaz9r1RinsHueoOcGsKsWQ8nSruM8SIqVdoa8xdKpE0gsCpseQlKzGEQaxJMfG6z49c0wwUGnKXyOGvfXO43PvkdtPC5dbVqIhZ48hFuwcf8K8O5xR-3vtcXjDKBHh1iWNU868DHCzBXu9c_dQd2RmF3OmZWDK_gmpUpGo3IzWezDcrl3DXWIMZmzURC3AJdnAnET5Io7nnOU785xEW5zjlCSV7J-W5emoyFyg3OB35CD8RZiEDFt6D8ObsrwXIG_F1pue4WXgda3OcfW8-geMTBsgMgYAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `Timestamp`.** (entity mapped to the query's own column)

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
    NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCr1UXWvbQBD8K4uebBAmCSUPgRRCYreBuITY9KFxKGdpZW1yH-7dnlPh-r93T5Ljpk2hT_Xj3u7szOzI28wqg9lZdjo6gYkijSV8ubiFi4LJ2QCDee1RcYAZk9ZAFqbStHTfh1mefYvomzl-Z5kfG6nfusBXqGkj9fEGLYeF_QHPNXqU0RWGBPqVyeBgCO9BrdzguB4eerqt82aNUKsAi0yoLDJQtuyf7jBEzXB-Lm9j751fZGn60QmxJ7LlOVmLHgYLC_JrOe15pMK_cBmCs_AJ-dn5pymGoFZ4XeZwhwWtSaBa0Iuy9PKWdq-9e8SCYS5IH1C2K0bpP0jJX3H_C1LeEZyhLdFPvDP7OsziMuHn0F0iIUr1RrYcvL5xhUorepTf2cupfNR4haHwtE6NcrBLT0yF0mftvRUzmrUwB48GS2rhYBkZqi4Ui3hydPwOuI-DUQ2ENhLLZCfEILabLhoYRrJRafQ8J9YpXWnF3S_Ak1egnbI_Igbb7Zte7XZ7-P-rqPIoibdFc22nZKMcIDs7Pcozsox-o_RHF72UjkdHPb0ZynGIG-GWGESz530p11s5nx6usEIbcLxRIanIM0PscY5FbUm2Cd79g5wPC2dMCkfZf5kyOlU2Kq2bF4EoYhAwkYZKMgSqqiQ6ovWgAz4LpappLUpGRPkcxIAg3gxwtBrlYLrYJA9CrfxhOpdGllskH9dOU9HkvUtuI13sIMRl5bQkeDiCyxqLJ6Cqa2k9Ui2XZ-K6Jdo5n5xNoNyIFWSpV3e_7asp8K3YlsNL83U5IdSldG73b7eejPJNnxKZeTM92U4uFi5CQPnbYh9x97D7CUB0ChwGBQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
    ActionType, IsClickedThrough, IPAddress, Workload, NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCsVTYWvbMBD9K4c_peBmySgbFDoIbbcZ2lLahH1oytCss32LLHnSKWlI8993ct2lYz9g_mDsu9O7d--ddplVLWan2cfxCZwbKlcBZsa4DWpwFq6VhMjFAIu7qwCjRUAPl0-dC5JnB_PGo-KjLM9-RfTbOT6xYC286aEu12g5LO0zbBr0CGRrDEzOfmdqcXQEn0DVbjRtjg41szIVzLcdwtkZLLMeaGC0zMB5KEIfQy3NXaybVMc-4ps-wTrGtuPt6IVgggt9k867n1gyzIXAF7ToFaPOpWvpouVFZ3MQ9jm8OZcvLchzIJb_Q0EitzOtPYaQwzfnV8YpQb1B3sjPtYRVjYUWmXw0eIGh9NQluCRWEpYbxXCvKoQrsmIBaVGOKhKVVcomMgF-RJZvhJhc2EhCDU7xoMQyvp9MT6Chujn2FFaAyarocSytlUHPc2KT7O6NHIb42-VXkN3uIMp-_3r-P3GvPMqC2XJb2GuykTFkpx8meUaW0a-V-eqil9B0PBl43uMaPfFWSLaoKbavA5yL4bXzKVFYYlJGxhSDJN8Se5xj2ViSZgL38CiGYenaFq1G_bIBEs_OGyxXQNXLNJhIyCSlvNLoysh0lcSgTALL1o_hDteEG7in2pK9cnWASlZZWdcqk4QPkjgmK2HvWrBSWtyGd1pOCbkxFHadbk4t5HsVk08eu8gqURIcDUZe0go6WbUkWWLC2wusKI3Z837YDdG0xcMS_Kks9GdCo6Vsly1ubyR98D_bi9RhFgLK9U53bf-4_w0l61oUOgQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
    DeliveryAction, NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUTWvbQBD9K4NONqgmCW0ogRZMnDQ-OJTG9JKEstkdWROvdtXdkWPj-r9nVrIcQ3PopTppd77ee_OkbeZUhdlF9nl0BjNlSZNvIoyZlS4rdBxhgoya0WR59rvBsJnjmqXgqlJk3_KmrvAP7g-8lBgQyC0wMnn3i6nCwRC-glr4wWk5PMqJzjNWNW8G8zKg4vmmxtgmPHtysCRnvpBzGGDw4ECeduTVKqHqLv5l3BC8g1vkFx-WM4xRLXBq0pA6-GchBnMp-YYyRgnJHO7QGQzXwVdjY4IU5PADNdUkYzvO--sOwl3zlLrkcE0Wb0XL7i1x6d6u1owuCjZpfTM--3S-LzzinO8PqVwOneBSMUMuveknTdDSSvQft7H8L06yn9BYnGDUgeqUI1s6XmRh1WKBBlQEbudFeGjOTk4_wgtxCbElDsoZCD1hMMhCOY6kubIYeE5sk13erNJqcmSYg1_65tvtu_rtdn3P_4a4CCiOdXozdTNyDWPMLs5P8owcY1gpe-ObIFeno5M9kjsUgYk3AqNCQ03VQ7wUbyx8SIGpIyZlx1oLCYlXxAHnqEtHMkza3T_KIlD7qkrwTLcuuc9-Su9iIwC7PYJqIzB4sl4vheUq9jE0wxFMi7djDrpEvQQqoIlC2ddiWCOiIKiDXiO4DD7GDwELqXEa94brxJrgijS2jlx14voAgrCWb40B16ibBCfpJmERYYIFJa4t-Pvt_jYZtt0_2Se_PiRPzTWhNZK57WPfA1VK7NqtW2retUG2k33EcYwoPxUODe4ed68T86yzlQQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
| project TimeGenerated, FileName, SHA256, DeviceName, DeviceId,
    SenderFromAddress, RecipientEmailAddress, ThreatTypes,
    NetworkMessageId
| order by TimeGenerated desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVUwW7bMAz9FcKnBDDStOiKocAGBEm7BliLYcmtKQZNYmK2NuVKstMgy7-Xsp3G2GmX-WRQ5OPj45P2CasCk-vk8-gSJiEonRXIwYNlmGFNGj0MvquATuWwKB0qA9MM9cswSZPXCt1uiW9B6s_O4Ce-VuSkoC28pRxv6gYsqN85rvimUJSfmsx5bVf8B7YZOgTiDfpAln8FKnAwhK-gNnZwng17OZ5twKIMu8EyEy5huSvRD0Gx6Z8t7iYXn66aumdLDC_E5gsxo4PBikG-vxm20X-hMozKtA0ifunsM-oAS0n8htJBpDIpROQHETbtUtOuYxtr_-cmbdsukA26W2eLiTGin09FSk0lCbNWsmO4N3RX-4Bha93LvRyrjUDKVlyV4wy9dlTGGWQ3zcKA1lConDTZygNGXFC9hW_j5F7VaM7wDXUlc8RRhVspGgYwrRtG0kHl6MKSQh6Nc_-B2XDtmejkIVhVF-PzS9jvTzIcDkek_0t27cSWyHo353tiyfTJ9dU4TSQNXa3yO1s5CZ2Pxh2dBdboKOyES4GGquLIcyq73VgXD26appFwmhQUHC5RZ0zSSKAen2QJqG1RxMWaiY6JEk_mXEdfbQSnYwhr6-KgWyXz4BF01F6xTrwfzsoovrtKsUBnlJtovRiX--ZLtWVRYC0WgpBhT6qRWKkm3B7919qlhzW9gMi0YtKq6S0TyaHMP8M1MXXcH_ddNJqv2bqQYPxInptbwtxI5j65sz48tK_Kad3JQST3E-Err0VwFR6eDu8ry5ZffQQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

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
    | project LogonTime = TimeGenerated, AccountName, DeviceName
) on AccountName
| where (LogonTime - EmailTime) between (0min .. 30min)
| project EmailTime, LogonTime, AccountName, DeviceName,
    Subject, SenderFromAddress
| order by EmailTime desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1UUU_bMBD-K7c8pVJXWjZNGlKndS0MJEAIyhNBk-tcmwPHDraTrur633dO0gU0kPY4XnCdu---77s7byMtcoyOotFoMIKrjFxGegXHuSAFSXk4-nwIM6xIIpybldEwNdaiEp6MjvrRU4l2M8efnhEODuAan0qy6NqUOuO4Qu0deLFQmOgauLlK9C9YZ2gRuCK6gPjDU45xD76AWJl4lPW6mHlmUfj5pmD0TDhIoppsEoHQacN3xqVlgIHxmL-f6YUpdZpEHcgMFVXMeNKEvQth35SRj9iGFdY8MEaDN2cyMIbw7ztqtMJj2oebchFC-IA6RXtiTT5JUxbt-okG_ptIyXX9paizvXHessDYFYp8fI2SCmL5dYV9ItP4mkS9u-F9rfjBkIZH0umYNNeFuAH-y9Tm-l9cbOL26mqI19U9I99vC4ZzonvAhj372pkad3DvO-N6sEC_RtQQD3OWMxjAh3DovWpzv-P0JofW3rf953m0pcIZOmmpqCf0KDphGyFtJliFGg7W5HnImQ4wn9LzQJkl8OggVWH2BRT7NcD9GgxHH9nflKQI4aXjppD2bJpk12pA8Bk2iQPmIRRaPyevwmq92J_JktNeWbRQYbvt1O52e5j_Qc_S8majlpszfdHUiI4-DftRnVQJdWpKy1ejwbAlfYO8Z-Q3zDjHlMp8r2bKFVfGhg9nmjwJxe1umpeTtzhHmWniYgx3d88dRWnyPLQ6bbbW1ZlVGPUVY73wAhzz4B8x77RQUDm2ITceewOYZigfgZaNWKkoLD3cXp87Vt6J7VyqSMCtVdMQ2azbgN-3inDdzuSVNYF4-74tjYWCd_19S6R0BUkypQP2lBvhN8FHDuXTDJcUtNdi7rbtbXjbWNuFkMwC_wSfpSeEKuXIbXTKBS6b97qblGjHfXAT55BfYW9L3N3vfgO4zmI71wUAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`, `Timestamp`.**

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
    | project ProcTime = TimeGenerated, AccountName, DeviceName,
        InitiatingProcessParentFileName, FileName, ProcessCommandLine
) on AccountName
| where (ProcTime - EmailTime) between (0min .. 30min)
| project EmailTime, ProcTime, AccountName, DeviceName,
    Subject, SenderFromAddress, ProcessCommandLine
| order by EmailTime desc
```

**Detection Wizard:** [Open in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCrVVUW_aMBD-K7c8gcRSYNOkdWIag3ZFWquq5a2pJuMcxMU5U9uBMsZ--84JEDShbS_LC5Z9vu-7-z4fm4hEjtF51OnEXbgWWkllCgcXuVAakqLbed-FW7NCe5-h1nDxgrLwyhAMjLWoRVhHrei5QLse44vnVGdncIfPhbLoYIhLJfHWGonOXSyRvAMvJhoT0uhrwBLPQa8CrgIT-gGrDC2Cohm6gPTNqxwbTfgIYmYanaxZx4wzi8KP1wtGzYSDJOLkK2ExiUBQWiUeMilZ0u_1OGJEE1NQmkR1miFqteRa-lXYqxD2WRs5x13YwponzlHlGzMdJh1-viChFR7TFtwXkxDCC6QU7aU1eT9NuR2ulRDw15eScf2NKG9747zlEhtuoZVv3KFUC8UNKBH2F5nGpyRqPrQfmx8S-q1vgdeTUQRzRWlPETOBRgV1QoDq4F96exx3qTRWhH8yl0WwhAuWiPEFQ2eq2H13AuDp5hzV3tqxK9dVhvCNSHnFxqLZjvYtq0h-T6AF9WoXMDB5zhp_VcS-agLrdoRSa9s4sHpdy9eECfoVIkGjnXML4xjehEXzpNitQ2V_q-QPJjhBm5-QLTQO0UmrFuWjOo-G6Mte1s9PsCuXyq9DiWmJ6MBlxnq9BjH1LDv7GzmEZpAfHjOWJokZQ2i0fqy8Dk_-5LPul1lODIJ25y1sNnWZ2-0-3_8mPbU8TZDkekTXigqPLjp_125FivjuUugrU1je6sTtHaF75BfMgMwmx1QV-Z7pgC04MzYcHCrms1x5i2OUGSkG4lQPjywHSpYnaJdWs4D3oz4Jvf6Ox9XJSkTQrCJMjQVmavjS_oDlTs2KtBG8ZUWqkXdMWbMhEso5QRIPTYphkKGcw6L0fDBgcArITCiKea4uFa72ZmPfGjvfTdUAPeiCFFpPhJyXneMDTjnEqQpPqizhYbPbDZOSK7oWMqv8V22P0kuFOuXITXTFg-mm-nuodY-23HnXdw551ntb4PZx-wtqwuwmRgYAAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`, `Timestamp`.**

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
