# Email Threat Landscape Q1 2026 — TTPs & IOCs

**Created:** 2026-05-01  
**Platform:** Both  
**Tables:** EmailEvents, EmailAttachmentInfo, EmailUrlInfo, UrlClickEvents, DeviceNetworkEvents  
**Keywords:** Tycoon2FA, Storm-1747, Kratos, Sneaky2FA, EvilTokens, RedVDS, AiTM, adversary-in-the-middle, QR code phishing, quishing, CAPTCHA-gated, SVG attachment, Base64 filename, HTML attachment, PhaaS, .ru TLD, .digital TLD, .business TLD, awstrack.me, keyword-stuffed sender, niovapahrm, hvishay, drilto, credential phishing  
**MITRE:** T1566.001, T1566.002, T1598.002, T1204.001, T1204.002, T1027.013, T1027, T1078, TA0001, TA0006  
**Domains:** email  
**Timeframe:** Last 30 days (configurable)

---

## Threat Overview

[Microsoft Threat Intelligence — Email threat landscape: Q1 2026 trends and insights (April 30, 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/30/email-threat-landscape-q1-2026-trends-and-insights/) reports approximately **8.3 billion email-based phishing threats** in Q1 2026, with several notable shifts in delivery technique. This file covers **new TTPs/IOCs not already addressed** in [`queries/email/email_threat_detection.md`](../../email/email_threat_detection.md).

**Headline shifts (Q1 2026):**

| Shift | Magnitude | Defender impact |
|---|---|---|
| **QR code phishing** (PDF/DOCX/body-embedded) | +146% over the quarter; body-embedded QRs +336% in March | Mobile QR scans bypass email Safe Links; rendered locally |
| **CAPTCHA-gated phishing** | +125% in March; SVG +49% Feb spike, PDF +356% in March | Visual decoy delays sandbox detection |
| **Tycoon2FA TLD pivot** | `.ru` rose to 41% of Tycoon2FA domains by end of March | New IOC TLD set after RedVDS + Tycoon2FA disruption |
| **Multi-PhaaS HTML campaign (March 17)** | 1.5M messages / 179k orgs / 43 countries | Keyword-stuffed sender usernames embedding URLs |
| **SVG CAPTCHA campaign (Feb 23–25)** | 1.2M messages / 53k orgs / 23 countries | Base64-encoded recipient email in SVG filename |

**Companion infrastructure:** Tycoon2FA (Storm-1747), Kratos (formerly Sneaky2FA), EvilTokens.

**Coverage delta vs existing files:**

- [`queries/email/email_threat_detection.md`](../../email/email_threat_detection.md) — covers general phishing, AiTM full chain, ZAP failure, BEC outbound, forwarding rules, Safe Links clicks, attachment summary
- [`queries/identity/aitm_threat_detection.md`](../../identity/aitm_threat_detection.md) — covers AiTM proxy detection (OfficeHome multi-country), anomalous token correlation
- **This file (NEW):** SVG CAPTCHA-gated campaign IOCs, QR code concealment vectors, Tycoon2FA TLD pivot, keyword-stuffed sender username detection, body-embedded image phishing proxy

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [SVG CAPTCHA Campaign IOC Hostnames (Feb 23–25)](#query-1-svg-captcha-campaign-ioc-hostnames-feb-2325) | Investigation | `DeviceNetworkEvents` + multi |
| 2 | [SVG Attachments with Base64-Encoded Recipient in Filename](#query-2-svg-attachments-with-base64-encoded-recipient-in-filename) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 3 | [All Inbound SVG Attachments — General CAPTCHA-Gated Hunt](#query-3-all-inbound-svg-attachments--general-captcha-gated-hunt) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 4 | [PDF/DOCX Phish Attachments — QR Code Concealment Vector](#query-4-pdfdocx-phish-attachments--qr-code-concealment-vector) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 5 | [Tycoon2FA Suspicious TLDs in Inbound Email URLs](#query-5-tycoon2fa-suspicious-tlds-in-inbound-email-urls) | Investigation | `EmailEvents` + `EmailUrlInfo` |
| 6 | [Keyword-Stuffed Sender Usernames (March 17 HTML Campaign)](#query-6-keyword-stuffed-sender-usernames-march-17-html-campaign) | Investigation | `EmailEvents` |
| 7 | [No-Attachment + URL Phish — Body-Embedded QR Proxy](#query-7-no-attachment--url-phish--body-embedded-qr-proxy) | Investigation | `EmailEvents` |
| 8 | [User Click-Through on Tycoon2FA-Style TLD URLs (Compromise Check)](#query-8-user-click-through-on-tycoon2fa-style-tld-urls-compromise-check) | Investigation | `UrlClickEvents` |


## IOC Reference

| Type | Value | Context |
|------|-------|---------|
| **Domain** | `niovapahrm[.]com` | Feb 23–25 SVG CAPTCHA campaign — host pattern `bouleversement.niovapahrm[.]com` |
| **Domain** | `hvishay[.]com` | Feb 23–25 SVG CAPTCHA campaign — host pattern `haematogenesis.hvishay[.]com` |
| **Domain** | `drilto[.]com` | Feb 23–25 SVG CAPTCHA campaign — host pattern `ubiquitarianism.drilto[.]com` |
| **TLD set (Tycoon2FA emerging)** | `.ru`, `.digital`, `.business`, `.contractors`, `.ceo`, `.company` | Replaces older `.sa.com`, `.es`, `.ru` (re-emerging dominant), `.dev` |
| **Filename pattern** | `*_<Base64-encoded recipient email>.svg` | Feb 23–25 SVG campaign signature |
| **Sender username pattern** | Excessively long (≥60 chars), embedded URLs (`awstrack.me`, `zoom`, `spectrumbusiness`), `Noreply-/`, `_-AAP`, listenerId | March 17 multi-PhaaS HTML campaign |
| **Subject themes** | "401K update", "credit hold", "received payment", "past due invoice", "voice message", "ACH/EFT/wire alert", "e-signature request" | Q1 2026 phishing themes |

---

---

## Query 1: SVG CAPTCHA Campaign IOC Hostnames (Feb 23–25)

Multi-table sweep for the three documented C2 hostnames from the February 23–25 SVG CAPTCHA campaign. Searches `EmailUrlInfo` (URLs in inbound email bodies/attachments), `UrlClickEvents` (Safe Links activations), and `DeviceNetworkEvents` (post-click connections from devices that opened the SVG locally in a browser).

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Q1 2026 SVG CAPTCHA Campaign IOC Domain — {{Source}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
recommendedActions: "Investigate the recipient mailbox for the originating SVG attachment. Quarantine related messages via Threat Explorer. Check recipient sign-in logs for AiTM activity in the 24h after click."
adaptation_notes: "AH-native. Uses Timestamp on all three tables (XDR-native). UrlClickEvents.ActionType field describes click outcome (ClickAllowed, ClickBlocked, ClickBlockedByTenantPolicy)."
-->
```kql
// Q1 2026 Email Threat Landscape: Feb 23-25 SVG CAPTCHA campaign IOC hostnames
let lookback = 30d;
let iocHosts = dynamic(["niovapahrm.com","hvishay.com","drilto.com"]);
union
  ( EmailUrlInfo
    | where Timestamp > ago(lookback)
    | where UrlDomain has_any (iocHosts)
    | extend Source = "EmailUrlInfo"
    | project Timestamp, Source, NetworkMessageId, Url, UrlDomain ),
  ( UrlClickEvents
    | where Timestamp > ago(lookback)
    | where Url has_any (iocHosts)
    | extend Source = "UrlClickEvents"
    | project Timestamp, Source, AccountUpn, Url, IPAddress, ActionType ),
  ( DeviceNetworkEvents
    | where Timestamp > ago(lookback)
    | where RemoteUrl has_any (iocHosts)
    | extend Source = "DeviceNetworkEvents"
    | project Timestamp, Source, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP )
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXU_bMBT9K1d5SqVQoPt4YNqkqsCoBFuh7V4omlz7tvFw7Mx2AlHX_77rJC1lYhJse5zUSq3v5znH93oVaZZhdBSNv3yEQX80GZz1YcCynMmlhuHnAZwZ54OPg_gU59B7NSt6B4evem86URJ9L9BWE7z3lGF_Hy4PoXfQewsnGZMKJqlF5uGcaeE4y_EImgR7vTewW47vlks35WZaoQdpeGjAwXsQFZ1LHl_PIi1NyXKW2qzLTTaLklmUltKlrNr-F1Yqb5q_N513M11QkJ5pgLhpb2rVUC9MOAH4AXcpWgSpl-g8OX71MsO4Ax-ALU18mHYe-1HwsaEsGlLmvjJdQbzpdOtJrKAWMDaF5Uj9z6JHdaONX27NN-QeJlTReeIiaWMS-IT-ztjbC3SOLXEoklA42aneSRpEdDJQkt-elKi9-2NML0LzS83n4Olzbgrtp7lukQxHfSEswQu20OOkynGL6hhLybEl4W-gXWFmPL4U4FPln4OyjaNLTAC19JJ5anRkDSegp1K1pm1Tm5_DEYSZsoXCY3TcyjxAo8m6KJSXe57NFYK7Q8xhYSz4FOlrEUEYXmTUHgoY9B4mCBbWZLUbzZ0tmK12pvfJCezCGJnlKcXu3lWIp1fnjtimz5wEFID1gM-NkOj2mfeMp6EB10l-uYoQj9kC4VzqWweMJC5ZABUcaS08pTDEOQHY4yEHcKM11hejRSPqAEeoaLOYHDVhDggDGmU4U6oKfTKYW3Pn0Ha6xChTaP1EehUW3WZH_XbhtaNVE_UaVqtG1vV6k-i_Nv9Sm4VFekQ0r4b6QurCo4uO3h4kkSTKbMnUGbFPR4fdg5b-MZZopa-I-wyFLLKNLgPmcWlsMDRTp2jd0MSRPZPe4gR5qiUVo3TXNzRnSI8DMSNQNLvH1ZFl2ChLylX3Tk4yl4QdAqtzc7-V11i5lLoe7RrhA9NduCRBmSZTSKBYED9rdriDUrLNy3hynytj0XZhkCIx-lDMkeB7xJUyS1dX7MvJRaMRQQ8shhZ6r1NgC-IJakUCnRRMDse4kIGCGtP1qj0Nu5UgTon6redQnEpUgtxW0XT0icwPOzpakwyu7xzS8-5tgeub9U8djYSXMAgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Tuning:**
- IOC list is **point-in-time** — these specific subdomains tied to the Feb 23–25 campaign. New campaigns will use new infrastructure.
- For broader hunting, replace `has_any (iocHosts)` with the suspicious-TLD pattern from Query 5.

---

## Query 2: SVG Attachments with Base64-Encoded Recipient in Filename

Detects the **Q1 2026 SVG CAPTCHA campaign filename signature**: each SVG file delivered to a target encodes the **recipient's email as Base64** in the filename (e.g., `401K_copy_<Recipient Name>_<Base64-encoded Email Address>_241.svg`). Two checks: (a) explicit match of the encoded recipient email against the filename, (b) generic Base64-suffix pattern (≥16 Base64 chars before `.svg`).

> **⚠️ Tool note:** This query trips Advanced Hunting's safety filter (`base64_encode_tostring` + recipient context). **Run via Sentinel Data Lake** (`mcp_sentinel-data_query_lake`), not `RunAdvancedHuntingQuery`.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Sentinel Data Lake only — Advanced Hunting safety filter blocks queries containing base64_encode_tostring on recipient PII. CD rules cannot use Data Lake; use Query 3 as CD-eligible alternative for general SVG inbound hunting."
-->
```kql
// Q1 2026 Email Threat Landscape: SVG attachments with Base64-encoded recipient in filename
// Run via Sentinel Data Lake (TimeGenerated). AH safety filter blocks this query shape.
let lookback = 30d;
EmailAttachmentInfo
| where TimeGenerated > ago(lookback)
| where FileName endswith ".svg"
| join kind=leftouter (
    EmailEvents
    | where TimeGenerated > ago(lookback)
    | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderIPv4, EmailDirection, Subject, DeliveryAction
  ) on NetworkMessageId
| extend RecipB64 = base64_encode_tostring(tostring(RecipientEmailAddress))
| extend FileNameNoExt = tostring(split(FileName, ".svg")[0])
| extend HasB64Recip = (FileNameNoExt has RecipB64 and strlen(RecipB64) > 6)
| extend LooksB64Suffix = (FileName matches regex @"[A-Za-z0-9+/=]{16,}\.svg$")
| where HasB64Recip or LooksB64Suffix
| project TimeGenerated, FileName, RecipientEmailAddress, SenderFromAddress, SenderIPv4, EmailDirection, Subject, DeliveryAction, HasB64Recip, LooksB64Suffix, NetworkMessageId
| order by TimeGenerated desc
| take 100
```

**Tuning:**
- `HasB64Recip = true` is **high-confidence** (per-recipient personalization is rarely benign).
- `LooksB64Suffix = true` alone catches generic Base64-suffixed SVGs — review delivery context before alerting.
- Exclude legitimate intra-org SVG senders if needed: `| where EmailDirection == "Inbound"`.

---

## Query 3: All Inbound SVG Attachments — General CAPTCHA-Gated Hunt

Sanity-check + general hunt for SVG attachments in inbound/intra-org mail. Q1 2026 saw **SVG +49% in February** as a CAPTCHA-gated phishing payload, then declining as PhaaS rotated to PDF/HTML — but SVG remains a niche evasion technique because it executes locally in the browser when opened.

<!-- cd-metadata
cd_ready: true
schedule: "12H"
category: "InitialAccess"
title: "Inbound SVG attachment delivered — possible CAPTCHA-gated phishing"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Review SVG content before user opens it. SVG is rarely a legitimate inbound business attachment. Check Threat Explorer for related messages and quarantine via ZAP."
adaptation_notes: "AH-native. Uses Timestamp. SVGs from Inbound mail are inherently suspicious; intra-org SVGs are usually benign (legit graphics in newsletters, Teams workflows). Default scope: Inbound only."
-->
```kql
// Q1 2026 Email Threat Landscape: All inbound SVG attachments (general CAPTCHA-gated hunt)
let lookback = 30d;
EmailAttachmentInfo
| where Timestamp > ago(lookback)
| where FileName endswith ".svg" or FileType has "svg"
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(lookback)
    | where EmailDirection == "Inbound"
  ) on NetworkMessageId
| project Timestamp, FileName, FileSize, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, DetectionMethods, NetworkMessageId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V72sbRxD9V4aDgk1k2RampQYXDsuyBVFQI9EPjULYuxvrJt7bvezuSVZd_-99u_oRY1II-Rx9OmZn3ryZNzN6yoxqOLvMcq1pbArbmYpmf91SHoIq64ZN8LToBmfnF3TLhp3SdJ1P59d3-cmtClzRXWdC1su-dOw2c34MwDo9pT_PaXA2-JVuGiWa5rVjFeitMpUvVcuXFNPJi3TqRbqj5atEy5SoRqLjhUmIX9mNzb1dmH9pXbNjQC7ZB7HmU5CGj47pD1JLe3Q-qI-_Oo1E8ztUTQw6awk1LbK-Xy0XGVmXXueblqlWqDxL9hj72YqhBzHVlRjQo6OFIfwSnZtVJL41fBeVl44JYSiOy-hNV1fIulMiZiY6JpjfcVhb9zBh79WSx1Wk1Dr7GVE0RwIfVNP2DrVtv2byD75mqJPdyNkmryoHgL1pPF1d9Og9l9IKCth29uDSFRG8R0PWsoK4eeLX24kZW-TjY9jynnCobQXLa6KYDddpHrIvnbTRFRMyU0bC5qSsuXygN7QXPEpM9xDh9Uig9btpORUTnDqxbkmRbv8waV6tU9ibi99_if4jLlyn3IYgo3o1Sm0tvoZA1KqNtqrqUajZUMWlFhPtiJnWSs3I2ZAigqXpcHR6N5-83a9D0YWU0DGImJjECAoiXikfhURjaiPYCyq4VJ3HSATiRy67wJ60LZXWm8gUualwdu0xVevIw7boR9VH55RmF-YSdFzR8Tf3BayTPiC5I9Za76XQ_D9F72F_KvIjitw7BoApN2MzERMDs8vfBme9DF1gt1L6znYOtvNB_2zX6BlDHjQXXW64kq7ZK3CNQpbWbZK2EkTpvCyxN3hvJDie7_kC78NH7BGXtmni6lbbZYQ9e88r4W2jSwsO0KtgKMbURfqROdQK_eQhnpxyjCoVaV4iZwMOh0tcdF4MCLxQuk_XaSR2J_zmsdXAdmkmAJSkaLa7jjBgfIHEygTg0EoU_Z1PY9uAhA4M-V5ioYn5h6edNZ4SFDLB8BT28eA8rkbCuoLn0_5t6sAXl2h7o1Lx37hd2TPU8Ln3jD-j4Dp-_vj8HyOK5yXoBgAA) — prefilled every 12 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(12h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Tuning:**
- `EmailDirection == "Inbound"` is the highest-signal filter — intra-org SVGs are common in marketing/newsletter automation.
- For organisations with legitimate SVG senders (design agencies, marketing platforms), allow-list via `| where SenderFromAddress !endswith "@<your-trusted-domain>.com"`.

---

## Query 4: PDF/DOCX Phish Attachments — QR Code Concealment Vector

QR codes embedded in PDF and DOCX attachments were the dominant Q1 2026 QR phishing delivery method (PDF: 65% → 70% across the quarter; DOC/DOCX +373% in March for CAPTCHA-gated payloads). Microsoft Defender for Office 365 image-scanning detects most QR codes — this query surfaces inbound PDFs/DOCXs that MDO already classified as Phish for triage and review.

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "InitialAccess"
title: "Inbound {{FileType}} attachment classified as Phish — QR code concealment likely"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Open the attachment in Threat Explorer's safe sandbox to confirm QR content. Block sender + similar attachments via ZAP. Notify recipient that mobile QR scans bypass email Safe Links."
adaptation_notes: "AH-native. ThreatTypes is a String column - use 'has' not '=='. Inbound-only filter to skip intra-org PDF newsletters."
-->
```kql
// Q1 2026 Email Threat Landscape: PDF/DOCX phish attachments (QR code concealment vector)
let lookback = 30d;
EmailAttachmentInfo
| where Timestamp > ago(lookback)
| where FileType in~ ("pdf","docx","docm","doc")
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(lookback)
    | where EmailDirection == "Inbound"
    | where ThreatTypes has "Phish"
  ) on NetworkMessageId
| project Timestamp, FileName, FileType, FileSize, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DetectionMethods, NetworkMessageId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-KwcBwWzUdZy4TbsMGeDZCWqgTtzGKIbVxUCLJ-tqkVRJyonqeb99R8p23K0Pe9vL_CDI5PHuu-_7jtokWihMLpPp6OZ0dDf8FaY5uRwG3os0V6i9g3l13jt7Ae_ew9BI5IdOURRhDz5g6o1NOsmXCm09w0fPqU5P4d0ZnPfOL-BaCSpgllsUHt4KLV0qSryEQ7UyVhNH1VpcJw110qM661inPdcx4RO4sc7MXP8BDzlaBNJLdJ6M_t2TwlYbfgaxNK1-3n6KuaECZ3UZgv-E1jwpZTZPOvNEmvRx_6L2L_MknvxsSMOKtLwirdHyMQ38i1iu1wF1s_BvcBzHxQQjstwcB8PVFcyTsV6YSst58m1oQ2EA7iAXrEkSdWrC2sCnb9E_GLuaoHNiiWMZgJfWfObkMGMYzgtVdmL_tyx558BE83ZPX_ntHrVEe2ONGkhpOdV-aTxdv-jAe0ypJG64keEQUi1CmQ6MsKA1G2EQGwr_fdPbBH1uJIf-HSVbx1YFjtCllsoQygbaOcABqgVKiZIZDZYBNhBE2xwb5iHw43MEaRRpwW7Zu4_zRH-xHiB30EBFKNDifJdw8fIk2Pvsx3N41TsBkVrjXEz2pRLWo_0p1Gus-qz_qn8SkEyETXPIjIXhYDobvhk8XwrPIEtRF0ZI1-7ChEImk3mmIIsExvi7LKMUoX_xEkhx_895HLRu4AWmHCjjPBz6302e5yYgThi4ymYi5S1qfBJocRFfgM1DNhndgSjYLLKGtBDOUUaMjS3TDHaA4S1x8cimxTXhQ5dlEAVaPyNfhNtg50LYbPYu2W6PSP9u5qdr4h_jW9AKi3pf5H-x_3OxM4tcQqf1WE9IVx5dcnn2utdJSDMPa1G8MZXltX63txPtHplQ8jUrplBSpfZqDpmOpbF1dA15EsUgZcyO9xV5izNMc01cjdN9_MTjjqlRKtAkm2uC15O7EnVU4shjTP7uw3H9WBbGov3BgRMZ8kPLhXkEb4LLMrKqYZGxa9-FXwqTrsA1SjwDR4oKYb-x0ZoE_DaYduHWeMpqZmZ3sTW8KrNg24ekQTMHi7pkctmh4Wt2HyC8Jb1ygUk-w6yw8BSaj9183OxWw9xwcxM-xXAPwWN5Q1hIjtzs96aWLcL3ZnOj8pnv3rTJlgVyA-eQP7PeVrj9tP0LKL94esEHAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Tuning:**
- For environments with mature MDO image-scanning, `DetectionMethods` may include explicit QR code references — refine with `| where DetectionMethods has "QR"` if available.
- Pair with mobile sign-in anomaly detection: a mailbox receives QR phish, then a sign-in anomaly fires from an unmanaged mobile device 5–60 minutes later — a strong QR-scan compromise pattern.

---

## Query 5: Tycoon2FA Suspicious TLDs in Inbound Email URLs

Surfaces inbound URLs in the **emerging Q1 2026 Tycoon2FA TLD set**. Following the early-March RedVDS + Tycoon2FA disruption, infrastructure pivoted heavily to `.ru` (41% of Tycoon2FA domains by end of March) and the gTLDs `.digital`, `.business`, `.contractors`, `.ceo`, `.company`.

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "InitialAccess"
title: "Inbound email URL using Tycoon2FA-style TLD: .{{tld}}"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Validate sender reputation and URL category. If URL leads to a sign-in page, check recipient's subsequent sign-in for AiTM markers (OfficeHome app, anomalous token, foreign country). Quarantine via Threat Explorer if confirmed."
adaptation_notes: "AH-native. UrlDomain is string - last token after '.' is the TLD. The TLD list reflects the Q1 2026 Tycoon2FA pivot and will need refresh as infrastructure rotates. Intra-org senders excluded by Inbound filter."
-->
```kql
// Q1 2026 Email Threat Landscape: Tycoon2FA suspicious TLDs in inbound email URLs
let lookback = 30d;
let suspiciousTlds = dynamic(["ru","digital","business","contractors","ceo","company"]);
EmailUrlInfo
| where Timestamp > ago(lookback)
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(lookback)
    | where EmailDirection == "Inbound"
    | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, SenderIPv4, Subject, ThreatTypes, DeliveryAction
  ) on NetworkMessageId
| extend tld = tolower(tostring(split(UrlDomain, ".")[-1]))
| where tld in (suspiciousTlds)
| summarize Count=count(), Recipients=dcount(RecipientEmailAddress), Senders=dcount(SenderFromAddress),
            SampleDomains=make_set(UrlDomain, 25), Threats=make_set(ThreatTypes, 5),
            Deliveries=make_set(DeliveryAction, 5), FirstSeen=min(Timestamp), LastSeen=max(Timestamp)
            by tld
| order by Count desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V227bRhD9lQGBoiRKK7ZzQaFCBYTIRgRYbRIpeTGNYEUOpYmWu-zsUjbr-t8zS1Gy7KRAP6B6EMjZuZw5s3N4HxlVYTSMFm1urTm_HMO8cTXlZBsHi6uJAzIwNUvbmAIuKkUaPn28clEa_dUgtwu88xL94gV8OIPz0_M3vc9izag8XClTuFzVOITHAu77AtQXwEOBzGj0R64LXTgYQdEKXsrj6yziJovSLCpoRV7p7nnZODLoXPeSW-NZ5d5y_462t1e1Mm0W3SS_ZaaD-4n11JQ2M__A7RoZBc8KnSdrvniqME7gd1ArG79cJ8HnqxXIGzLFiIxBhjgzIL8u1cUWjXc7w3_JduzXJZgQYx6cYTSCLOqpz6K9a832qzjAH-hvLW9m0q5a4bRI4SPmVJOU7_KMi4LlLIU5mgL5km31zDR9v30lz80y5Ev7kS3aGsVjgpq2Mt9xByXUTkAgPS8a2JAbIOnA60Lm4622t8ixt86z9B27WpOPheCJFVQmlZYGWZRcn5zdJMkj4SFaSI2fDrxzcE1VKaa_Ed4KE36Uh_84OerXjYqd8YcMJPt-D27fMZKkO3b3v7mqao07xG5UqQ1-cfiki_PXyZ6xI4cnFL5-nrXnlPAo4inPXRBcEjs_RzSjiky8kCvjvACSkyu1P1B3RwdPyyzbwKYsKDfSA7qcqQ7JZU3nDZcqR3fYt7BpgXe_Rtk95JWM7LDJjxsrawqCdgCXVst8g1MXoVi3JzPF-VqGUXyezOGXo6iCHDf1ri8yJQt4bnLfyLhr2lqPBaxRbUkLYAsDbiB-dfYT2PI4x24GoalwyeSsK5eACldOMKw6CRn0KpDCYK8B8nikAOENbWfrtn8g_CiN7BfkddC_6XMFgpBn9QjlxPlWY6BiCIP7e6H44WGf5H-W_53lklG-FCZvp2ZGpvHoouHZr6dpRMYjb5V-ZxsW28vBac_mHMOW-FaorLCgptrT_FZ5XFluu3GRJ6XHufAcPkYVecYF5mtDUk3SXd_IAqDgqMKyF7v9Env0WWkqJJFQHVQAGOvGq05w1W5WkPd1BjAtO4NGJV8foU-Bo5U5kVnWon8p5GvMN5Kil52fnajV0nUN-4NraRnGtJiByNhGZAjiP8uScnxnKwRV16kUlgHo8EH0doMySAlBiYZOr7hNBvChUayMF9JhS2r_fb24q7W4MlApvqYkFsYC61JfGJxgSYGorvPr-94a9EmImMlFX9q7g_O0uCQU0Y2G9_uz90yCue1VUmJ-KLDRgwzTjZ3c3Wgolw8fbh6-AbQSlE5YCAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `RecipientEmailAddress`, `ReportId`, `Timestamp`.**

**Tuning:**
- `.ru` is the **highest-confidence** indicator — legitimate inbound `.ru` business mail is rare in most non-Russian organisations. Tighten with `| where tld == "ru" and ThreatTypes has "Phish"` for high-precision alerting.
- `.business`, `.ceo`, `.company` — significant false-positive risk from legitimate businesses. Combine with `ThreatTypes has "Phish"` or `DeliveryAction != "Delivered"`.
- Add organisation's known-legitimate `.ru` partners to an exclusion list as needed.

---

## Query 6: Keyword-Stuffed Sender Usernames (March 17 HTML Campaign)

Detects the **March 17, 2026 multi-PhaaS HTML campaign** signature: sender local-parts (the part before `@`) are **excessively long** (60–250+ characters), keyword-stuffed with embedded URLs, AWS tracking IDs, Zoom links, and tokens like `awstrack.me`, `Noreply-/`, `_-AAP`, `listenerId`. Examples from the campaign include `eReceipt_Payment_Alert_Noreply-/m939k6d7.r.us-west-2.awstrack.me/L0/...` and `DocExchange_Noreply-m939k6d7.r.us_west_2.awstrack.me/...`.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Inbound email from keyword-stuffed sender username — possible PhaaS campaign"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Quarantine the message and similar messages from the same SenderIPv4 via Threat Explorer. The HTML attachment will be present and locally-rendering — block via Tenant Allow/Block List."
adaptation_notes: "AH-native. Sender local-part length + embedded URL/keyword markers. Intra-org and Inbound included (campaign was largely inbound but spoofed senders may appear intra-org). Tune SenderLocalLen threshold based on org's mail patterns."
-->
```kql
// Q1 2026 Email Threat Landscape: Keyword-stuffed sender usernames (March 17 HTML campaign)
let lookback = 30d;
let knownArtifactKeywords = dynamic(["awstrack.me","listenerId","externalClickUrl","Noreply-/","Noreply_","_-AAP","spectrumbusiness","zoom.nl","amazonaws"]);
EmailEvents
| where Timestamp > ago(lookback)
| where EmailDirection in ("Inbound","Intra-org")
| extend SenderLocal = tostring(split(SenderFromAddress, "@")[0])
| extend SenderLocalLen = strlen(SenderLocal)
| extend HasEmbeddedKeyword = SenderLocal has_any (knownArtifactKeywords)
| extend HasUrlChars = SenderLocal contains "/" or SenderLocal contains "?" or SenderLocal contains "=" or SenderLocal contains "%2F"
| where SenderLocalLen >= 60 or HasEmbeddedKeyword or HasUrlChars
| summarize Count=count(), Recipients=dcount(RecipientEmailAddress),
            SampleSenders=make_set(SenderFromAddress, 10), MaxLen=max(SenderLocalLen),
            Subjects=make_set(Subject, 10), Detections=make_set(DetectionMethods, 5),
            Deliveries=make_set(DeliveryAction, 5)
            by SenderIPv4
| order by Count desc
| take 50
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W7W7iRhR9lStLlYwK5mN3s9pUbJcGVkGFKrsQVWococG-4CnjsTszDjhp3r13xoZAmuQBquYHse_M_Trnzhk_eJKl6J17v2K5zVTcmplitcIYZihjVHCtUdkdGvwpU1EC3Y9wOZ9O4IKlOeNr2fCa3l8FqnKOO0Nx2m341oVep3cGo5RxAfNEITMwYTLWEcvxHPapdJ1KV6mK11JF-1ShFGhgI7OtHCjDVywydSwNfYhL8uaRfxN6bKuNYtEmSDH0mqEnuDYoUY1j90qV2lTiQvBoc62EM_6WKcxF2Wofvy3cy6I1GFy5J51jZFSRLgvNJWrtjPdZlgayisJSdp9Jyh96t42fQukwGN2hNDqUf8M2QYXA5Rq14ZlcGJ6i34DPwNaZ300aT3uc45ArykcbyQX80BvLZVbIqomxpBZbmVqHnnOzTck9b5MsYoIwMRkBQel8nQtu_Grxq8rSQRwrqr8JofeFAtx0bl8JMkFJcSiKQOkf2Y-3XzI9SpcYxxjXfJDLcSEJ0wsmS_Bf5O5ZKCLkImFKP4sRZdIwLjVVTBRBpl5b_fnN1f6bqz_0vobeEwnPcPjch7OO9X6h4cq6r92G0EWaMsXvES6INNOP7K_faMJ3jHjO7Uj048p4sDjWa24azVDC0d-MjoHAqiTdT9kGFxpf5LTboSxTtqOaad_OP23jX3GL5Z80ZcchK0sdaIimGsKjHQfbFE2SxZTzw_OwQxT8DhXHEzdnKwfO1zqd-izLGvLx1d17EhZVCByijhTPrQPJS5VYg0kQ9irRrOQmLYThrauEsdmpboCmH2YKRdpTa42wWLRypiiUb2PZR1jiio49fGkAo3-4iwhNqleUtF-uwT_rhEWv033X-9D5ESLimYaYuCCMNs8kbctNAliPCFx_nxBCg99n4FSJziOMh2T5g4QDBJcbeiZ5pNO6QRpDwTcIRxLWhIM2NcFpUROeFC2A0c5NhoYVDYFD5tA5l5EoYuqFJgwJxMUVK1Oas8VAoDKLQ9z007tPm7P4Y6CCQre2pE6tXnBUQnvSaQdB4KocZtFoR92TiB0CnPgvrP_i1J-cAyKU2bRzboS9cmo1I5zsPeGK37x9NYDD_z3kGRGzFAgV2_t29wn-H5n_0MisFNL3hYzKsZxyWRjU3vlZp-lxSUDeMXGZFYpM3aBTsz9DKzumJOpTjHmR7sfighlcZ6p0o8cNZ2IQWb5oPeVG4RyjRHJKRuFubkl9MMrS1LIfV4JFdu9bQRxKQ7e_g40-VzRbo-tS85QLpva2I3C1nd0nZYM7zvbfRaNdLggRFZABqyFkxrAosZjTUAhBMwY5Cbt9t2ncIBKAysWzk1GfiiWtbKrYKKlGGAiRbdu_OPOE2LdwUhTCZogrbiFwPd081NZ5mdtzOaXjuMx2h83j-CtHEdPOh_3aleJ0t5X1jUM-L95g3iPRpAeapN87p88mfLx9_AedIa9BcQoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `RecipientEmailAddress`, `ReportId`, `Timestamp`.**

**Tuning:**
- High-confidence: `HasEmbeddedKeyword == true` — these are PhaaS tooling artefacts and rarely appear in legitimate mail.
- `SenderLocalLen >= 60` alone has **moderate FP risk** — some legitimate transactional/notification systems use long local-parts. Combine with `HasEmbeddedKeyword` or `HasUrlChars` for precision.
- For high-volume organisations, raise the length threshold to 100 to focus on the campaign's most extreme samples.

---

## Query 7: No-Attachment + URL Phish — Body-Embedded QR Proxy

The Q1 2026 article reports **body-embedded QR codes surged 336% in March**. There is no native MDO `DetectionMethod` for "body-embedded QR" in `EmailEvents`, so this query uses a **structural proxy**: inbound emails classified as Phish where `AttachmentCount == 0` but `UrlCount > 0`, **filtered to URL-evaluation detection methods only** (`URL detonation`, `URL malicious reputation`, `URL detonation reputation`). This is the high-signal subset where MDO actually scanned/detonated the URL — the same code path that evaluates the link behind a body-embedded QR image. Without this filter, the broader `ThreatTypes has "Phish"` predicate also returns sender-identity detections (`Spoof DMARC`, `Spoof external domain`, `Impersonation brand`, generic `Advanced filter` ML hits) that have no URL-evaluation relevance and inflate volume by ~10–15×.

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "InitialAccess"
title: "Inbound zero-attachment URL-phish (URL detonated/known-bad) — possible body-embedded QR"
impactedAssets:
  - type: "mailbox"
    identifier: "recipientEmailAddress"
recommendedActions: "Render the email in Threat Explorer to confirm whether body contains an inline QR image. If so, notify the recipient that mobile QR scans bypass email Safe Links and check for any subsequent sign-in anomaly from a mobile device."
adaptation_notes: "AH-native. Structural proxy (no native QR detection method on EmailEvents). Filtered to URL-evaluation DetectionMethods only - excludes sender-identity (Spoof DMARC, Impersonation brand) and generic ML content detections that are not URL-evaluation events."
-->
```kql
// Q1 2026 Email Threat Landscape: No-attachment + URL phish (body-embedded QR proxy)
let lookback = 30d;
let urlDetectionMarkers = dynamic(["URL detonation","URL malicious reputation","URL detonation reputation"]);
EmailEvents
| where Timestamp > ago(lookback)
| where EmailDirection == "Inbound"
| where ThreatTypes has "Phish"
| where AttachmentCount == 0
| where UrlCount > 0
| where DetectionMethods has_any (urlDetectionMarkers)
| project Timestamp, NetworkMessageId, SenderFromAddress, SenderIPv4, RecipientEmailAddress,
          Subject, UrlCount, DeliveryAction, DetectionMethods, ThreatNames
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW7bOBD9lYGABWysnDhJUSxSpIBbp1gDcZom7ikKCoocWawpUktSTtRs_r1DSo7tNL3vYX3zcDjz-N6b0WOiWYXJaXJpRhPvGS8r1B7-hK_XF3BVSldC1hyPj97AByPa0XmVoxAo4Ms1XFnz0CZp8k-Dtl3gg6cqh4fw5QiOx8dv4bxiUsGitMg8XDAtHGc1ngI1Yi8b1bHRIA8tcKdFHVoMM63QQ2PVFD1yL42eM7tC6-AMREv4JR_cZkkoJNAbzUJKlqRdqGJKcmkaBxbrxu8fbvP3Tu-G7zIdH3C-JpQu0__CfYkWQeolupD0zcsKB0N4D2xpBiflcJsTL06l7bDC2RlkyUznptEiS7ZpHTWLtkYHJXOUFPneTdkq8pFu-1BqvD39alUXfr8b3ZKEvjQi1v7GdAuDVxiMqInl7xSFBb3IeVbVKVyivzd2NUfn2BJnIoUb1ALtJ2uqiRCW4pvQ7Gr9JoVr5LKWBDQ-fpOSaXj-3TR56JI-w04JqpJrMs8kQkp_gZ72HF2SRR05zTYKp-i4lXXIIr8tSnw2HLNecoVBSGO9g1_cxI0gql1jl_T_5OTtH6QmEBG8PKBGUV0H2kAwxBphPv38EhEUxpJOLytnSai045cUnAFPakIcDmgcNWbgvG24byxTnbNP6Vq0BWC464Ar5pwsJFUlQ3Tj93snQN74PROkUEjlKV2AN2GwRrhmqun8LTZPgao3htGKXLE_Bin8bma6k1cHZnhA4jCF1i-kV2Gb9HaHH2j3xj1g6od9pxqKw5U293qUMzHc7JvaEBU56fmS7U2v_53wH3VCYZEeq3k703OpG0-ze3r01zhNpCZIhONv01iKnRyMeylvkNaA9C3pWKGQTbXR-COZY2lsGy0lvWRqwjltFjqvpLe4QF5qSd2o3O0dbQjkpqrCXhLdUqF4ch33FKmAHbtBov67dP5QK2PDoSFT6ELaKtBMqTa6JgQ9k5o003RNSY3BP7KirXgAs4LUTckoXhZtrG83a5D-UfnK5FLFG_TxoyJ5W5OsPYobViBcSL0KxQXwEvkq2iosa9fkLrLowcmlHhFkpg2p0UJBO5gs1NcWuJYcA-2USxROsZCBqfj028c-Gr4yxMSc-ubm4Tl5Jj5JVIIyHzdnV5YeRyu52-CRvVc2e_JEarqJc0hfffIyPt09_QTxarFzSwgAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Tuning:**
- The default `urlDetectionMarkers` filter is the primary noise control — it isolates messages where MDO actually evaluated the URL (the same code path that fires on a URL hidden behind a QR image). Removing this filter inflates results by ~10–15×, dominated by sender-identity and generic ML detections that are unrelated to body-embedded URLs/QRs.
- **Focus on Delivered:** `| where DeliveryAction == "Delivered"` — these are the messages your users actually saw and are the highest-priority follow-up set.
- **High-confidence only:** `| where ConfidenceLevel has "\"Phish\":\"High\""` further narrows to the subset MDO is most certain about.
- Pair with mobile sign-in anomalies (`SigninLogs` with `DeviceDetail.operatingSystem` in iOS/Android) for the recipient within 60 minutes — strongest body-embedded-QR compromise indicator.
- Even with the URL-evaluation filter, some matches will be **standard link phishing** (a malicious URL inline in a normal phish message body), not QR-specific. Rendering the email in Threat Explorer is the only way to distinguish QR-image delivery from text-link delivery; both are worth triaging.

---

## Query 8: User Click-Through on Tycoon2FA-Style TLD URLs (Compromise Check)

Identifies users who **clicked through** Safe Links on URLs with the Q1 2026 Tycoon2FA emerging TLDs. Click-through after Safe Links warning is one of the strongest pre-compromise indicators — the user has bypassed protection and the AiTM proxy is harvesting credentials.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "User clicked through Tycoon2FA-style URL: {{AccountUpn}}"
impactedAssets:
  - type: "user"
    identifier: "accountUpn"
recommendedActions: "Treat as suspected AiTM compromise. Revoke refresh tokens for the user immediately. Force password reset and re-register MFA. Check OfficeActivity for inbox rules and SigninLogs for non-interactive token replay from foreign IPs."
adaptation_notes: "AH-native. ActionType values: ClickAllowed (user proceeded after warning), ClickBlocked, ClickBlockedByTenantPolicy. Filter to ClickAllowed for highest-value alerts. URL TLD extracted via parse_url."
-->
```kql
// Q1 2026 Email Threat Landscape: User click-through on Tycoon2FA-style TLD URLs
let lookback = 30d;
let suspiciousTlds = dynamic(["ru","digital","business","contractors","ceo","company"]);
UrlClickEvents
| where Timestamp > ago(lookback)
| extend Host = tolower(tostring(parse_url(Url).Host))
| extend tld = tolower(tostring(split(Host, ".")[-1]))
| where tld in (suspiciousTlds)
| where ActionType in~ ("ClickAllowed","UrlClickThrough")
| project Timestamp, AccountUpn, Url, Host, tld, IPAddress, ActionType, NetworkMessageId, Workload
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V227bOBD9lYGeZEB242DRBxe7gOE0qAGnt8jYhygoGGokz5oiVZKyI3i9375DWrHTosD-wL6J5NzOmTOjQ6JFg8ksWTu0sFAkt-N8Y01Xb8BoyHtpjL6-nY_vfa8Q8tUNrL-uHKQL07TWNOQQFhuU21GSJd87tH2Oz57jvXkDX6ZwfXX9Ft43ghRwVBQeVkKXTooWZxBTypjS_yql-yFloRV6cJ1rSZLpXK5KB79D2TMAkulDkdiuSLIiKakmL1T8fuocaXQuHqTR3grpjR3OaIb7phW6L5LH0btCr62KNLzfofac9W_Yb9AikK7ReTL6m6cG0xH8AaI26XQzCjYMGnUJH4zzXJQ3yuzRpp6Plh3TVliH3zqrUg4_mgSz0Ws_r8pfublWkU-DdQZFMimS0cN4-njyPFUVHElD-iMvrwzmMtSc921A8A-kRRLRzVVIVUb8L4iHvnOW4M7d_Qulh5zROi-aNuNY0nTar1udATtlcKqMa8hg-Xlelpapzl6lzOAj-r2x2zt-EDUu2fBPPiojStaL7RTeoJOW2uDBqlmWTDpVhA46VodjEOYkEWSSBpHciwphRXrrgl6iHPfkN_yOZ82dVQTYoK2ZzCAkNxkk_hJKVJ41-CrgXlgdjCnERjBVjMrtMLH9zAqO5UX6pEuSIigKiu76avpbNA-lw0Y4eOpb4RyXzvYeIy0gQrvZaE75Xbh_7kOyjbC7IC9OLS1GFoRyEyZJKLQ-J6_OU_ozHz9PDDMyg8Ph0q3j8SXO_2z_B9uVRd5iWvZLfUe68-iS2durLCHNpe-E-mA6y1fTydXA6D3u0JLvmc4GS-qaF6oXwmNtbHhYnHNwT3gS2KQhbzFHudHE-TjiwyPPAzLYhvcBlqcZ4vskj2uT4YURZ1SML4K58DKBr7gzWwSLXL7j1vBBO6iMvRBETSiPa1L9BG6NlQiBLR7Okv0cr9ZAFfNtsSYX-nR3O5-cdjt8qiqSGGraMdQYmPSTeYYwwS563lPNrVyZ-pRXGz2OnInghKeSOHyrBPtz3cEK2YcXRyQ-8OP7G6xI0wD94TDchlUyiP9suSxvCXnVJbNDsv78kZ8vek-O3DA3Zy3wn8jbDo-Px38BXQn8l-kGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

**Tuning:**
- `ActionType in~ ("ClickAllowed","UrlClickThrough")` is the high-value filter — anything else means Safe Links blocked the click.
- Pair with `EntraIdSignInEvents` for the same `AccountUpn` in the next 60 minutes; an OfficeHome sign-in from an Axios user-agent or unusual country = high-confidence AiTM compromise (cross-ref [`storm_2755_payroll_pirate.md`](./storm_2755_payroll_pirate.md) Queries 1 & 3).
- In tenants running Microsoft Attack Simulation Training (or any phishing-simulation platform), exclude the simulator's known click-source IP ranges before alerting to avoid false positives on training campaigns.

---

## References

- Microsoft Threat Intelligence — [Email threat landscape: Q1 2026 trends and insights (April 30, 2026)](https://www.microsoft.com/en-us/security/blog/2026/04/30/email-threat-landscape-q1-2026-trends-and-insights/)
- Microsoft Threat Intelligence — [Inside Tycoon2FA: how a leading AiTM phishing kit operated at scale (March 4, 2026)](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/)
- Microsoft On the Issues — [Microsoft disrupts cybercrime — RedVDS (January 14, 2026)](https://blogs.microsoft.com/on-the-issues/2026/01/14/microsoft-disrupts-cybercrime/)
- Microsoft On the Issues — [How a global coalition disrupted Tycoon (March 4, 2026)](https://blogs.microsoft.com/on-the-issues/2026/03/04/how-a-global-coalition-disrupted-tycoon/)
- Microsoft Defender Threat Analytics — Activity Profiles: Email threat landscape (Jan/Feb/March 2026), Tool Profile: Tycoon2FA, Actor Profile: Storm-1747, Technique Profile: QR code phishing
- Companion files: [`queries/email/email_threat_detection.md`](../../email/email_threat_detection.md), [`queries/identity/aitm_threat_detection.md`](../../identity/aitm_threat_detection.md), [`queries/threat-intelligence/2026-04/storm_2755_payroll_pirate.md`](./storm_2755_payroll_pirate.md)
