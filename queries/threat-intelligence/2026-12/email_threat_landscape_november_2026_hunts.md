# Email Threat Landscape, November 2026 — Phishing Exposure Hunts

**Created:** 2026-12-18  
**Source date:** 2026-12-14 (catalog_created; low confidence)  
**Platform:** Microsoft Defender XDR  
**Tables:** EmailEvents, EmailUrlInfo, EmailAttachmentInfo, UrlClickEvents  
**Keywords:** email threat landscape, November 2026, phishing, credential phishing, SaaS sender spoofing, email spoofing, authentication failure, SPF, DKIM, DMARC, CompAuth, verdict override, Allow override, SecOps mailbox, SVG attachment, HTML attachment, PDF attachment, QR code phishing, CAPTCHA gate, FedEx customs fee, Google Apps Script, HR handbook lure, dinner invitation, Adobe spoof, DocuSign spoof, Safe Links, ClickAllowed, delivered phish, ZAP  
**MITRE:** T1566.001, T1566.002, T1684.002, T1056.003, T1497.002  
**Domains:** email  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence catalog — Activity Profile *Email threat landscape, November 2026* (catalog entry created 2026-12-14, which dates this file; no article URL or publication date was supplied and a web search found no exact title match, so the date rests on the catalog stamp). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the Threat Intelligence report's recommended pivots, re-tested in Microsoft Defender Advanced Hunting. The catalog record carries no indicators and no hunting queries.

---

## Threat Overview

The profile summarizes **November 2026 email-borne social engineering**: more than 2.0 billion phishing threats, 96% link-based, with credential phishing behind 92% of malicious attachment activity. No actor is named. Key behaviors: spoofing of trusted SaaS sender domains (all observed messages failed authentication, yet 62% of the malicious detections were overridden by users or organizations), malicious SVG, PDF and HTML attachments that link to or locally render spoofed sign-in pages, QR codes inside bodies and DOC/DOCX/PDF attachments, CAPTCHA and browser-screening gates that hide the landing page from scanners, and three dated campaign case studies (a FedEx customs-fee lure collecting payment-card data through a Google Apps Script page, HR-handbook QR lures with browser screening, and an Adobe-spoofed dinner invitation routed through Google redirects). The profile also covers Teams impersonation, meeting fraud and vishing, which have no Defender email-table signal.

Because the record supplies **no concrete indicators**, coverage here is behavioral and exposure-based: delivered phish that reached a mailbox, messages whose authentication failed but were allowed by an override, delivered phish carrying URLs or attachments (the lure surfaces the source describes), and a click that was allowed shortly after a delivered phish. These are exposure hunts: a hit means a message the platform classified as phish or malware reached a mailbox or was clicked, not that a user was compromised.

### TTP Summary

| Capability | TTP |
|---|---|
| Defense evasion | SaaS sender spoofing with failed authentication and malicious-verdict overrides (T1684.002) — Query 1 |
| Initial access | Phishing links, QR destinations and redirects (T1566.002) — Queries 2, 4 |
| Initial access | Malicious SVG, PDF, HTML and QR-bearing attachments (T1566.001) — Query 3 |
| Credential access | Spoofed sign-in and payment-card capture pages (T1056.003) — landing-page content is not visible in Defender email tables; Queries 2 and 4 are the closest proxies |
| Stealth | CAPTCHA, browser-screening and inspection-evasion gates (T1497, T1622) — deferred |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **A SecOps-mailbox override is not an attack** | Messages delivered through an organizational *SecOps Mailbox* advanced-delivery policy (phishing simulations, security-training harnesses, test files such as EICAR) carry `OrgLevelPolicy = "SecOps Mailbox"` and can dominate the raw results of the Perception proposals. Queries 2 and 3 provide an optional, empty `ExcludedOrgPolicies` list for that policy; Query 1 deliberately has none (an Allow override is its subject). Populate the list only after confirming the SecOps-mailbox policy is scoped to genuine simulation or SecOps recipients, because an over-broad policy would hide real phish. |
| **`AuthenticationDetails` rarely says "fail" in a quiet environment** | The JSON carries `SPF`, `DKIM`, `DMARC` and (sometimes) `CompAuth`; values such as `pass`, `none`, `bestguesspass` and `temperror` are common. A zero from Query 1 can simply mean no failing-authentication delivery occurred, which is why a synthetic proof is included. |
| **Legitimate bulk mail can be classified as phish** | Vendor marketing email flagged by fingerprint matching and delivered to the Inbox is a known class of classification noise for Queries 2 and 3; classification, not a sender indicator, drives these queries. |
| **Exposure is recorded at event time** | `EmailEvents.Timestamp` is when the event was recorded (delivery or a later ZAP/action), not an immutable original delivery time; Query 4 therefore requires the click to follow a recorded exposure within one hour. |
| **Recipient case differs between tables** | Joins key on the lower-cased recipient address plus `NetworkMessageId`; a synthetic test confirmed a mixed-case recipient still joins. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Malicious email delivered under an Allow override with failed authe...](#query-1-malicious-email-delivered-under-an-allow-override-with-failed-authentication) | Investigation | `EmailEvents` |
| 2 | [Delivered phish or malware carrying extracted URLs](#query-2-delivered-phish-or-malware-carrying-extracted-urls) | Investigation | `EmailEvents` + `EmailUrlInfo` |
| 3 | [Delivered phish or malware carrying attachments](#query-3-delivered-phish-or-malware-carrying-attachments) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 4 | [Allowed link click shortly after a delivered phish](#query-4-allowed-link-click-shortly-after-a-delivered-phish) | Investigation | `EmailEvents` + `UrlClickEvents` |


## IOC Reference

> **No indicators.** The Microsoft Threat Intelligence catalog record supplies no hashes, domains, IPs, URLs, sender addresses or file paths: the Perception Threat Intelligence report notes that the five rotating FedEx sender addresses, the QR destinations and the redirect infrastructure are described but not enumerated, and that brand names, subject themes and image URLs are not indicators. No IOC sweep is therefore included. If you add indicators from a public source, verify each value against that source and add a separate sweep.

---

## Query 1: Malicious email delivered under an Allow override with failed authentication

**Purpose:** Finds inbound messages classified Phish or Malware that were delivered to the Inbox or Junk folder under an organizational or user *Allow* action and whose authentication failed (`CompAuth` or `DMARC` = fail), the verdict-override condition the source highlights for spoofed SaaS senders. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1684.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Malicious email delivered under Allow override with failed authentication to {{RecipientEmailAddress}}"
impactedAssets:
  - type: mailbox
    identifier: recipientEmailAddress
recommendedActions: "Open the message in Threat Explorer, identify which Allow policy (organization or user) overrode the verdict and whether it is still needed, and quarantine related messages. If the override is not justified, remove it and review whether the recipient interacted with the message (Query 4)."
adaptation_notes: "Single table; scheduled (1H) because the rule reads fields from the AuthenticationDetails JSON with tostring(), which NRT rules do not allow. The Perception ExcludedRecipientAddresses let-placeholder was dropped; add an exclusion for approved test or simulation recipients inline. The query was executed in Advanced Hunting; AuthenticationDetails is a JSON string whose CompAuth and DMARC members are compared case-insensitively. Synthetic datatable proof: a Phish message in the Inbox with an organizational Allow and DMARC/CompAuth fail matched; an Allow message with passing authentication, an outbound message with failing authentication, a quarantined message with failing authentication and a message with no Allow action did not. Perception did not flag the candidate for re-test. False-positive rate against real activity was not measured; legitimate Allow entries for authentication-failing senders (for example mailing-list forwarders) will fire."
-->

```kql
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection =~ "Inbound"
| where ThreatTypes has_any ("Phish", "Malware")
| where DeliveryLocation in~ ("Inbox/folder", "Junk folder")
| where OrgLevelAction =~ "Allow" or UserLevelAction =~ "Allow"
| where isnotempty(RecipientEmailAddress)
| extend Auth = parse_json(AuthenticationDetails)
| where tostring(Auth.CompAuth) =~ "fail" or tostring(Auth.DMARC) =~ "fail"
| project Timestamp, ReportId, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderMailFromAddress, Subject, ThreatTypes, DeliveryLocation, OrgLevelAction, UserLevelAction, OrgLevelPolicy, UserLevelPolicy, AuthenticationDetails
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW_bRhD9KwOeJIBV7CAICgMpIFg2oiBqXFs9RYGxIUfiOMtdZnYpmlGV397ZJWXRjgvk0GMOAoT5nvfeLHeJUSUmZ8lCacrI1g6wVKQhR01bZMyhNjkyKANTrW0DVqxMOUJDvoC1xEqMqn2BxlOmPFmTpMnXGrld4r2X0heh4MVW_G5l_oGmkLJAZoMuBN96KnE0hj9AbezotBgfY2LijBizEAhvvsMqmZvPViZaJcewZcGo_LKt0EGh3K0yLYxWyVVBrlglqSTJco1iXCWD4rNuwfa97YaWib6HtNDg_sXaatm6y35Xmy9wMAwqfODNe9ying7GixitErAMfzvk__IPcHDGeiwr346uMaOKBKa49zTPGZ2L_QRHNDlMBWV4A5Vih7d3zprR9BHuM_SS6AYjeus8C9QxcHJuyyr8GXezBO66UR-HzRbT6_NHMaFgxfZOiICl0OW8KqsUrrGy7Od5Cn-ibyx_WcjAaoPB8uwyKdxgUNMl2_KJaSFRj83159AvHdKb_sBa-oSF9Cnsx4ArKwpvBwEHw7Mgioa51jhDlzFVUdVnySWZ3IlQogSh7LZ1kGnlHK1JDiGKLkDaSw58oTw0gYvjRXkrZoSotBA7ENjx2ixvlKFvcSalQ1gtg_dHqDpJKZmiKazDJwd4OMvRgfGQHmkV-QTfOI0TyDg5Zf63h5vOrMkpVghuZ2vOEAraFFp-3smQDK6ydi3Fb5S6ARfJcxOYCgooYwt5tfYia_iGbIFt4yaCpdLIfkle_8xb89MPTUByt3tWavv9oesvCv8fCteM8qqbrJ2bBZnao0vOXp-kCRmPvFX6rbQS0-nkpAf-Ro6MybeCeok51eWBkXPlcWM5OGa4RuPwYqtc9-EoyTMuMSsMSTep9zFZnr7-_dXk5ORl8kmOEjNblmHkvDtwCUk-VNit2_Mp_PbPBlzcV9oycgoCjqC7bgVuyoqehSq-ATAaUnUgatxJ0OY4RLpnDMXEQBEm-Y5pDQZRhkqj_2utWEk3g4KmlnWPUpvAfB3rPTAmFeQbAHe11AkKTCWnFG-oHooxbgmbh54hlw-Sh4i-aEk6xDsZojD6K3yF4dU40BeW963gTYZ63D7uemt4XONdkhY9PwTP80tCnUvk7uC7YioVt_2RSc6zx5fsRRZu6hzK999zjftP-38B1jAScmoIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit shows the message, the sender, the policy that allowed it and the failing authentication results.

---

## Query 2: Delivered phish or malware carrying extracted URLs

**Purpose:** Finds inbound messages classified Phish or Malware that reached the Inbox or Junk folder and have extracted URLs, the link-delivered lure that makes up 96% of the November volume. It reports exposure, not a per-URL verdict. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1566.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Delivered phish with extracted URLs to {{RecipientEmailAddress}}"
impactedAssets:
  - type: mailbox
    identifier: recipientEmailAddress
recommendedActions: "Review the message and its URLs in Threat Explorer, confirm whether Safe Links or ZAP acted, and quarantine related messages from the same sender or with the same URLs. Check whether the recipient clicked (Query 4) and reset credentials if a sign-in page was reached."
adaptation_notes: "RE-TEST: tuned. Perception marked the candidate requires tuning with measured hits; it was re-run in Advanced Hunting and the matches grouped by delivery policy and sender. Messages delivered through an organizational SecOps-mailbox advanced-delivery policy (phishing simulations, security-training harnesses) are a common source of benign matches for this rule, and vendor bulk mail caught by fingerprint matching is another. Decision: tune. The query carries an optional `ExcludedOrgPolicies` list, empty by default; populate it (for example with the SecOps Mailbox policy name) only after confirming the policy is scoped to simulation or SecOps recipients, because an over-broad policy would hide real phish. Scheduled (1H) because the rule joins EmailEvents with EmailUrlInfo; the Perception let-lookbacks and ExcludedRecipientAddresses placeholder were dropped. Verified with a synthetic datatable proof: a phish with URLs matched; a message with no phish verdict, a message without URLs, and (with the list populated) a message under an excluded policy did not. False-positive rate against real activity was not measured."
-->

```kql
let ExcludedOrgPolicies = dynamic([]); // optional, environment-specific: e.g. dynamic(["SecOps Mailbox"]) after review
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection =~ "Inbound" and ThreatTypes has_any ("Phish", "Malware")
| where DeliveryLocation in~ ("Inbox/folder", "Junk folder")
| where OrgLevelPolicy !in~ (ExcludedOrgPolicies)
| where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
| extend RecipientKey = tolower(RecipientEmailAddress)
| join kind=inner (
    EmailUrlInfo
    | where Timestamp > ago(30d)
    | where isnotempty(NetworkMessageId) and isnotempty(Url)
    | summarize Urls = make_set(Url, 100), UrlDomains = make_set(UrlDomain, 100) by NetworkMessageId
) on NetworkMessageId
| summarize arg_max(Timestamp, ReportId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DeliveryLocation, Urls, UrlDomains) by NetworkMessageId, RecipientKey
| project Timestamp, ReportId, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DeliveryLocation, Urls, UrlDomains
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W224bRwz9FXaBAhKwluWiNRAHLiDENqrWTlxbeanXMMazXO1Ec9lwZiVvXOfbwxldrDhC0D70rfvIOeSQ55CcfcysMJgdZSeo1RwJS2hq5WtwBEbohSAEKYg6ZaeAD4GEDIx5f3Xuszz72CJ1EzZzAI0BTh-kbkss39H00mklFXo4hrLjO5Ts3dz2X8P-PrgmKGeFzgHtXJGzBm3Y8w1KVSl5BDiYDp6diuwa5bvGw4VQ-t49FNltH0QVkIBwrnBR2FPDR6dzjuIL-zcsaq4DOGH08aK7oAz2-vAriKnrHdT9Z0xyPFGEMgLh-DMU2djeu9aWRQbCljCpCUWYdA1XUgt_J2wHvSK7jBwVWc74iyVLRbYVd0Vmd-6kSJGV_RzdYuyH_crpEmnp_XtrZ7A2bEVgBs9xjjrR2MEPKcAOerdclLcuoGlC13uLYeFodoHeiymOy36qZQtwxVw3iglLDIzKkhiaYrGYyNgN4A_sWMLgtFsgfcfvg1MWZsqWx8pa1qZXWOAv4d6THtvKLS3_RJ-vcP-iLL5o4-1bYwSpTwhsjW1oxAzvPIaIyuFgOOzn8ejEcYr2JWBpXcLgvoOXVxe2D6zrt-btiwVN74x46E24QB-EaXLmtXEUxmUOO6nM4ZrZRzojZ55N7f0H7tB8uxnzb3osFeO3S9qZeP6VtDHfhlwMDzuz_I77f5Y3LxZqNZ6gl6TSruD1csat5blp0nCCWebjQWrhPa8N3kmX6721mkgItQi8I4Ss-TTUCGn8ImJr6lIL1WKOL7Zbnjy0srO9crMadbsOG3vFQ9vAq8MfwVUJ_NbN0dxzyLnTrcEBjOP1kUnPwRvn2TsHblYQ0CDt8TXAcUslwwBGXAoKyw6-1YGbGj4hOSC38AMmRGikMFFB79rVCxXqF-nzxMLj406tnp7W8f5neIvhipCfMyu7sb1Qtg3os6PDYZ4py0_NXOjfXEtsOhgMV-xd834mFTqmzmCpWrOm9Y0IOHUUD8ZWBSX0SEqmk8-NCoQTlLVVfBmHu8kmB78cHg6Gw5-yW-57lM6YOErlKL1JDMmu0jOXCFipstx7XHSSmhfvcsL4_W20I6QcpLOVIhN3KPsRXIsK4Zy59lGdv0aXkITIU6SPrSBhg7LI5GgRBdrIX_FEp6s9_yeAT1MeQ6Se29hjHgN4U6Ocba6Mh7RuQOZeyRkH7v0Z_xng5-XuZi34t0Gy8oxhoriYirXzamr3uKwm1roQft1jUacIDN0JVipymxi6eVxZ44phwlZ_ChvwuDxTqEtGPq7PLknxku5WI5FI3jEq2RPr70eek8yOArX4dPv0BXoKkmwyCQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. Any row is an exposure to triage; legitimate vendor bulk mail flagged by fingerprint matching is the expected false-positive class.

---

## Query 3: Delivered phish or malware carrying attachments

**Purpose:** Finds inbound messages classified Phish or Malware that reached the Inbox or Junk folder and have attachments (the SVG, PDF, HTML and QR-bearing documents the source describes, 92% of which are credential phishing). It reports exposure, not a file-level verdict. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1566.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Delivered phish with attachments to {{RecipientEmailAddress}}"
impactedAssets:
  - type: mailbox
    identifier: recipientEmailAddress
recommendedActions: "Review the attachment names and hashes in Threat Explorer, confirm whether Safe Attachments or ZAP acted, and quarantine related messages. Check SVG, HTML and PDF attachments for local sign-in forms or embedded links and whether the recipient opened the file."
adaptation_notes: "RE-TEST: tuned. Perception did not report matches for this candidate; the re-run in Advanced Hunting surfaced a benign match class, test files (for example EICAR) delivered through an organizational SecOps-mailbox advanced-delivery policy. Decision: tune, as in Query 2: the query carries an optional `ExcludedOrgPolicies` list, empty by default; populate it only after confirming the policy is scoped to simulation or SecOps recipients. Scheduled (1H) because the rule joins EmailEvents with EmailAttachmentInfo; the Perception let-lookbacks and ExcludedRecipientAddresses placeholder were dropped. Synthetic datatable proof: a phish with an SVG attachment and a Junk-folder malware message whose attachment recipient differed in case matched; a message with no phish verdict and (with the list populated) a message under an excluded policy did not. False-positive rate against real activity was not measured."
-->

```kql
let ExcludedOrgPolicies = dynamic([]); // optional, environment-specific: e.g. dynamic(["SecOps Mailbox"]) after review
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection =~ "Inbound" and ThreatTypes has_any ("Phish", "Malware")
| where DeliveryLocation in~ ("Inbox/folder", "Junk folder")
| where OrgLevelPolicy !in~ (ExcludedOrgPolicies)
| where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
| extend RecipientKey = tolower(RecipientEmailAddress)
| join kind=inner (
    EmailAttachmentInfo
    | where Timestamp > ago(30d)
    | where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
    | where isnotempty(FileName) or isnotempty(SHA256)
    | extend RecipientKey = tolower(RecipientEmailAddress)
    | summarize FileNames = make_set(FileName, 100), SHA256s = make_set(SHA256, 100) by NetworkMessageId, RecipientKey
) on NetworkMessageId, RecipientKey
| summarize arg_max(Timestamp, ReportId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DeliveryLocation, FileNames, SHA256s) by NetworkMessageId, RecipientKey
| project Timestamp, ReportId, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, ThreatTypes, DeliveryLocation, FileNames, SHA256s
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-KzcBA2xAcZwCDdAMGWA0yeKtab3E2IdFQUBTJ4s1X1SSsqOm6W_fkfKLvGVdN2zfpo_kc8e75-E91GOimcLkJDlDKZZoMYeqFK4EY0ExuWIWgTNrG6HnwLxnvFSovUvS5EONtpnig6doiR7OH7isc8zf2fnESMEFOjiFvKEDBO_d3vW_g8NDMJUXRjOZAuqlsEaHdAeuQi4KwU8AB_PBLihLbpC_qxxcMSFn5iFL7vrACo8WLC4FrjJ9rmjrfBmKyvQnWJXUBFC16MJB914o7PXhe2Bz0zsq-ztMDDwTFnkAwulnyJKxnpla51kCTOcwLS0yP20q6qRk7p7pBnpZMgkEZUlK-KuWoizp5F0z2bwxnMXMQn8OYSH3w2FhZI62jf6x1gvYLHQyEINvcIky0tjANzHBM_R2QoTTxqOqfNN7i35l7OIKnWNzHOf92EsHcE1cV4IIiwyM8twSNOYiMZGwW8BP2JCE3kizQvuFuPdGaFgInZ8KrUmbXqaBvha3vTRjXZh242tk2sP9C939Sb4LIfEtjUA_3PjO-s3l6MXL423cP2OmjXW1UsyKjwibw8JgKLbAe4d-W0EKR8NhP4X25D1Iu9QCYNbA70lI9wrLNDWj_xLULYzZ-b1iD70pyeA8U1UAV8b6vbBud1QnEYL2whq1W6pn72mc0u7kpH8YiHTHw7bbr2rrE1TWhAPg2Tq_EP4fVk5OaGuJZ-i4FdHcyA8vaBYcXe_oJqDaihxwyZwjnyOXnWxcdm0h4EvmydRoVmjXlwjRLwKiYxPxspdsiV0vhl6A3_zyQwqTs4sULqdXbyLw5-uDGZLAZN254XULDlhnassR8ljzLDTz6sW3YAoaD8FLiKZPTwHhBZPtg0BJ-gMYhxID344mojKutnRtaWaAQUHMHMhgW0CU5YL7AYyoY2SaYlwtPY0XfERrwJqVGxBvTKL1U-Hlcw_QSvhyr0tv4PHxWUWfnjbJ_lfh76tQWKSnXPNmrK-Erj265OR4mCZC0zO7ZPKSyqSlo8FwTfINpbfCN8SwwlzUasP-a-ZxbmzYGGsRqh5xTqzTvhLe4hR5qQUdRuluk-nRy-PjwXB4lNzRCCE3SoW5zEfxPSZIch2f-MjVjmjQ0UBbCVyJQeD11NIvSCWNRZsCN7oQVgW_p3ALN6xAGHXUIkV_HU2AcY9kFCHbh5pZRlxrJKYktbK7MgN4XSJftOpuhSWZ9y5AQTklOYUEJ-b6gMqiFRWPQjXDnHoDKfSiLX5TWejObm41_R6hXt-8IGXQJ-jvmzMsROA0MnP7uF4NPkVErf-OtuBxfiFQ5oR83OxNrCCvb9YTE8l9ZpKSJ9LdjRw9OsmJtzU-3T39BtNRRA0jCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit gives the message, the recipient, the attachment names and the SHA-256 values.

---

## Query 4: Allowed link click shortly after a delivered phish

**Purpose:** Finds an allowed or clicked-through email link click by a recipient within one hour after a recorded delivery of a Phish/Malware message with the same `NetworkMessageId`, the step that turns exposure into likely credential capture. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1566.002, T1056.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Allowed click after delivered phish by {{AccountUpn}}"
impactedAssets:
  - type: mailbox
    identifier: recipientEmailAddress
recommendedActions: "Treat the recipient as potentially exposed: review the clicked URL, the user's sign-ins and device activity after the click, reset credentials and revoke sessions if a sign-in page was reached, and quarantine related messages."
adaptation_notes: "Scheduled (1H): the rule joins UrlClickEvents with EmailEvents. The Perception let-lookback, SequenceWindow and ExcludedAccountUpns placeholder were dropped or inlined (the one-hour sequence window is inlined). The query was executed in Advanced Hunting; UrlClickEvents and EmailEvents both carry NetworkMessageId, so the join key is available. Synthetic datatable proof with all four tables' shapes: an allowed click 10 minutes after exposure matched, as did a click on a SecOps-policy message (this query does not exclude that policy); a click two hours after exposure, a Teams-workload click, a blocked click that was not clicked through, and a click before the exposure did not. Perception did not flag the candidate for re-test. Simulated-click harnesses False-positive rate against real activity was not measured."
-->

```kql
UrlClickEvents
| where Timestamp > ago(30d)
| where Workload =~ "Email"
| where ActionType =~ "ClickAllowed" or IsClickedThrough == true
| where isnotempty(NetworkMessageId) and isnotempty(AccountUpn)
| extend RecipientKey = tolower(AccountUpn)
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(30d)
    | where EmailDirection =~ "Inbound" and ThreatTypes has_any ("Phish", "Malware")
    | where DeliveryLocation in~ ("Inbox/folder", "Junk folder")
    | where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
    | extend RecipientKey = tolower(RecipientEmailAddress)
    | project NetworkMessageId, RecipientKey, RecipientEmailAddress, ExposureTimestamp = Timestamp, ExposureReportId = ReportId, SenderFromAddress, Subject, MessageThreatTypes = ThreatTypes, DeliveryLocation
) on NetworkMessageId, RecipientKey
| where Timestamp >= ExposureTimestamp and Timestamp - ExposureTimestamp <= 1h
| summarize arg_max(Timestamp, ReportId, AccountUpn, RecipientEmailAddress, Url, ActionType, IsClickedThrough, ExposureTimestamp, ExposureReportId, SenderFromAddress, Subject, MessageThreatTypes, DeliveryLocation, IPAddress) by NetworkMessageId, RecipientKey
| project Timestamp, ReportId, AccountUpn, NetworkMessageId, RecipientEmailAddress, Url, ActionType, IsClickedThrough, ExposureTimestamp, ExposureReportId, SenderFromAddress, Subject, MessageThreatTypes, DeliveryLocation, IPAddress
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW8bNxD9K4O9VAbWjtQiPghVACG2UbVxYdgyeogCg94daRntkhuSa3mjKr-9j_shbSTFTW49VCeKHL6Z92Y4s-tAiYyDYTBOU73imFKplhSlMlqSTbRxaUli7tiQoJhT-cQGRnkibRKEwaeCTTnlZweAe5O-9dcun1g5O1N_0yqBMUm1YOukVg9OZtw7oTckFro3SE52Nn9ps0y1iGn0hWbBZSZkOgt2x-PI35-WOdcGlZ8m4FlA2tDEVnscTxOji0VCoxE5U3AnDKu04yx3Ze9Pdis4vGZrxYIn8QkJFXcNxlGkC-Xuc1XFCH4Mg1uOZC5B7g8uCfDa-zf7xh-1VLSUKh5JpSBbb6YIv4pTK43f-B55unYVwIU0XGlR6zBRj3DtJfAEQJ2F8ypZSoR9EKqE9-DG52oWhLC_FulKGJ4Fe9gXdWLLdzoSFbpUX_xVj__8aq7TmE2N8HuB6mg39lB-ROGtlhWtcRwbmG7xXhb85bu50R-hEe2HEH4F1_nXRQnp8jnXtjA8RTKsE1kOx9v17viWc7yNCQqW2mVIdwiazZXR2Rburnj00YTUxNHN0aibsfAgCTN1QkjFyzx29b0L-M3oCIuqQLb_To9Y_DqiQeLxbJFlwsjPTMIsHjLx3OsIsGO7q_tviomWEHYeb3jwTI_ofajxjwp7KCUc37R1Qo_ld2jaVtG_Mn8B6j-vBRq4KVK-YBsZmftDtPErtC6LciHRDAR016gO9NQ1zZU9s-6kgKaCTEucVtIl6IJaMSW6MNsBAgttYmA2k6QkPcd21aFeNc2JsppEBUIuYbIYUEd0ro4c51gIR64wyqJx1HKhgTmNAJeM8RVhYiEqKVKKRA5DPqMxAmeQhAxF6tCZ6DMbTUav7BlkESkbN5Uu7U7GmmrNZW8UegHW611dbDYtyP_iHog7N4zvBhWVE3UtVeHYBsPzfhgAls2TSH8DK2wNzvqNhncMOtKVEDCRi6SV9q1wvNDGb0-U9CEgAXVZZ9LhGXGUKAlXAHsfTAevz8_P-v2fcTwd9F_79S_BBzwB6JZl_lXF9fOEeTD1L6hSYSe8sJRjflVkwbySg-MhLJ4kryrjJpd0f_uu1rCwbH6yZOVCnUplqzYcwz5Cc4WzJ7BqEri9Hnrd2HWUra_BjV4iK2DogyTps9sAU14lFREi7ihhZNBf-VQIIwChPI0UcsVtAVSJ8OiuvOC59PJVxN-vm13fPaDDNWoR3wBb40l8JTmNYbluz26MxLgo254yDI42wGCDBNuxBbNg6L_MNh82_wDAZROvfAoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows in a clean environment. A hit gives the click, the URL and the message that exposed the recipient.

---

## General Tuning Notes

1. **No IOC refresh available.** The source record has no indicators. Add sweeps only from a public report whose values you verify (sender domains, URLs, attachment hashes against `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo` and `UrlClickEvents`).
2. **Perception's detections.** Perception authored four detections (Allow override with failed authentication, delivered phish with URLs, with attachments, and click after exposure); all four are kept (Queries 1 to 4). One was flagged requires tuning and was re-tested; the attachment rule also produced a hit in the re-run. Perception's measurements are not repeated as tested claims. Two further proposals (a blocked Teams message and a blocked email-link click) were withheld by Perception for missing dependable data and are not rebuilt here.
3. **SecOps-mailbox policy.** Queries 2 and 3 carry an optional, empty `ExcludedOrgPolicies` list for simulation and test traffic delivered through an `OrgLevelPolicy = "SecOps Mailbox"` policy. Populate it only after verifying the policy is scoped to simulation or SecOps recipients. Query 1 intentionally keeps such messages when they also fail authentication.
4. **Deferred behaviors.** Not covered, because Defender email tables do not expose them: CAPTCHA and browser-screening gates, debugger evasion, landing-page content (sign-in and payment-card capture, T1056.003), QR-code content and mobile-device visibility, AiTM token capture (T1557), business email impersonation text, themed-domain registration and consumer-provider sender accounts (T1583.001, T1585.002), Teams chat, meeting and voice impersonation (T1566.003, T1566.004, T1684.001) and payment fraud (T1657). Use Threat Explorer, Teams audit data, Entra sign-in logs and proxy logs for those.
5. **Sensor coverage.** Query 1 was proven only with synthetic data for the failing-authentication condition; confirm in your environment that `AuthenticationDetails` carries failing values you expect. Live false-positive rates were not measured for any query.
6. **Custom detection readiness.** Queries 1 to 4 are `cd_ready: true` as scheduled (1H) rules. Restore the detection-form time predicate (`ingestion_time() > ago(<frequency>)` on the base table and a matching lookback on joined tables) when promoting, and run each for 14 to 30 days against real data before saving.

---

## References

- Microsoft Threat Intelligence catalog — Activity Profile: *Email threat landscape, November 2026* (public URL not supplied)
- MITRE ATT&CK — [Phishing: Spearphishing Link (T1566.002)](https://attack.mitre.org/techniques/T1566/002/)
- MITRE ATT&CK — [Phishing: Spearphishing Attachment (T1566.001)](https://attack.mitre.org/techniques/T1566/001/)
- MITRE ATT&CK — [Input Capture: Web Portal Capture (T1056.003)](https://attack.mitre.org/techniques/T1056/003/)
- MITRE ATT&CK — [Virtualization/Sandbox Evasion: User Activity Based Checks (T1497.002)](https://attack.mitre.org/techniques/T1497/002/)
- Companion files: [`queries/threat-intelligence/2026-07/email_threat_landscape_q2_2026.md`](../2026-07/email_threat_landscape_q2_2026.md), [`queries/identity/teams_threat_defense_program.md`](../../identity/teams_threat_defense_program.md)
