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
    | project Timestamp, ReportId = tostring(ReportId), Source, NetworkMessageId, Url, UrlDomain ),
  ( UrlClickEvents
    | where Timestamp > ago(lookback)
    | where Url has_any (iocHosts)
    | extend Source = "UrlClickEvents"
    | project Timestamp, ReportId = tostring(ReportId), Source, AccountUpn, Url, IPAddress, ActionType ),
  ( DeviceNetworkEvents
    | where Timestamp > ago(lookback)
    | where RemoteUrl has_any (iocHosts)
    | extend Source = "DeviceNetworkEvents"
    | project Timestamp, ReportId = tostring(ReportId), DeviceId, Source, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP )
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WyW7bMBD9lYFOMqA4ibscUrSA4SSNgaR1YruXOChocmyxoUiVpJQIrv-9Qy2OW6SHLscCMiCRs733OENvIs0yjE6i6af3MBpOZqOLIYxYljO51jD-OIIL43ywcRCf4xIGLxbF4Oj4xeBVL0qirwXaaoaPniIcHsL1MQyOBq_hLGNSwSy1yDxcMi0cZzmeQBPgYPAK9tPx_XRpl26hFXqQhocCHLwFUdG65PHtItLSlCxnqc363GSLKFlEaSldyqrdt7BSedN83vXeLHRBTnqhAeKmvLlVY70yYQXgGzykaBGkXqPzZPjZywzjHrwDtjbxcdr70Y6cTw1F0ZAy95npCuKu0p0lsYJawNQUliPVv4h-yBt1drk1X5B7mFFG54mLBG4wN9aPBXl5immprLhb6yVtyAQ-oH8w9v4KnWNrHIsk1JXsFddLGsC0MlKS35-VqL37Y8i_BfannP8A7pBzU2g_z3ULdDwZCmEJfdgLEGZVjjvQp1hKji1Hf4P8BjPj8XfxP5f-L0howgWNOzraBNQrxISWXjJPPhNrODFyLlW7tau-ex1PILSuLRSeouNW5oEDauCrQnl54NlSIbgHxBxWxoJPkX4WEYThRUY4UMBo8NSosLImq82ovW3BbLU3JJ5t9D5MkVmeku9-S0A8v7l0JAs9S1JaANZzZGmERHfIvGc8DQW4XvLTkYZ4ylYIl1LfO2B0FkoWQAVDmj7PHQWIcwJwwEMM4EZrrE9Qi0bUDo5Q0QAzOWrCHBAGNMpwplQV6mSwtObBoe31iVGm0PqZ9CrM024U_nKuti1aE_USNptG1u22C_Rfm3-pzcoi3VWaV2N9JXXh0UUnr4-SSBJltmTqgtinpeP-UUv_FEu00lfEfYZCFlmny4h5XBsbNpquUzSXqONoP5Pe4gx5qiUlo3C3d9RnSHcQMSNQNEPK1Z5lGD1rilXXTkYyl4QdAqtL87iT11i5lrpu7RrhE9N9uCZBmaatEECxIH7W3AUOSsm6C_jsMVfGou3DKEVi9CmZI8EPiCtl1q7OOJSzq0Yjgh5YDCUMXqbAVsQT1IoEOsmZDE5xJQMFNabbTbsahjBBnBP1O8uxOJeoBJltovnkA20_DfNoSzK4oXNI_yK8LXB7t_0OVSkA65cIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| project Timestamp, FileName, FileSize, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, DetectionMethods, NetworkMessageId, ReportId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V72sbRxD9V4aDgk1k2RampQYXDsuyBVFQI9EPjULYuxvrJt7bvezuSVZd_-99u_oRY1II-Rx9OmZn5r2ZNzN6yoxqOLvMcq1pbArbmYpmf91SHoIq64ZN8LToBmfnF3TLhp3SdJ1P59d3-cmtClzRXWdC1su-dOw2c34MyHV6Sn-e0-Bs8CvdNEo0zWvHKtBbZSpfqpYvKcLJCzj1Au5o-QpomYBqAB0vTMr4ld3Y3NuF-ZfWNTtGyiX7INZ8CtLw0TH9QWppj84H9fFXp5FofoeqiUFnLaGmRdb3q-UiI-vS63zTMtUKlWfJHmM_WzH0IKa6EgN6dLQwhF-ic7OKxLeG76Ly0jFlGIrjMnrT1RVQd0pEZKJjgvkdh7V1DxP2Xi15XEVKrbOfEUVzAPigmrZ3qG37NZN_8DVDnexGzjZ5VTkk2JvG09VFj95zKa2ggG1nDy5dEZP3aMhaVhA3T_x6OzFji3x8DFveEw61rWB5TTQCtNaFcYUpcZ3mIfvSSRuDMCszZSRsTsqaywd6Q3vpo9h0DzleDwdE2M3NqZjg1Il1S4rE-4eZ82qdwt5c_P5L9B9x4TrlNgRB1auhamvxNaSiVm20VWAbajZUcanFRDtiprVSM3I2pIhgaTocnd7NJ2_3i1F0IQE6BhETQYygIOKV8lFStKg2gg2hgkvVeQxHIH7ksgvsSdtSab2JTIFNhbNrj_laRx62RT-qPjqnNLswl6Djso6_uTlgnZQCyR2x1novheb_KXqf9qciP6LIvWMkMOVmbCZiYmB2-dvgrJehC-xWSt_ZzsF2Puif7Ro9Y8iD5qLLDVfSNXsFrlHI0rpN0laCKJ2XJTYI740Ex_M9X-T78BF7xKVtmrjE1XYtYc_e80p42-jSggP0KhiKMXWRfmQOtUI_eYgnpxyjSkWal8BswOFwk4vOiwGBF0r36TqNxO6Y3zy2GrldmgkkSlI0261HGHJ8gcTKBOShlSj6O5_GtiETOjDke4mFJuYfnnbWeFRQyATDU9jHg_O4GgnrCp5P-7epA1_cpO21SsV_44plz1DD594z_paC6_j54_N_Vilf9fIGAAA) — prefilled every 12 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(12h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| project Timestamp, FileName, FileType, FileSize, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DetectionMethods, NetworkMessageId, ReportId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_bNhD-KwcBwWzUdZy4TbsMGeDZCWqgTtzGKIbVxUCLJ-tqkVRJyonqeb99R8p23K0Pe9vL_CDI5PHuu-_7jtokWihMLpPp6OZ0dDf8FaY5uRwG3os0V6i9g3l13jt7Ae_ew9BI5IdOURRhDz5g6o1NOsmXCm09w0fPqU5P4d0ZnPfOL-BaCSpgllsUHt4KLV0qSryEQ7UyVhNH1VpcJw110qM661inPdcx4RO4sc7MXP8BDzlaBNJLdJ6M_t2TwlYbfgaxNK1-3n6KuaECZ3UZgv-E1jwpZTZPOvNEmvRx_6L2L_MknvxsSMOKtLwirdHyMQ38i1iu1wF1s_BvcBzHxQQjstwcB8PVFcyTsV6YSst58m1oQ2EA7iAXrEkSdWrC2sCnb9E_GLuaoHNiiWMZgJfWfObkMGMYzgtVdmL_tyx558BE83ZPX_ntHrVEe2ONGkhpOdV-aTxdv-jAe0ypJG64keEQUi1CmQ6MsKA1G2EQGwr_fdPbBH1uJIf-HWXIWRrrx5JNZKsCR-hSS2U4xFbaecEBqgVKiZK5DeYBthJEAx1b5yEw5XMEaRRpwb7Z-5DzRKexMiB3IEFFUNDifJdw8fIkGP3sx3N41TsBkVrjXEz2pRLWo_0p1GtM-6z_qn8SkEyETXPIjIXhYDobvhk8XwrPIEtRF0ZI1-7ChEImk3kmI4tUxvi7LKMUoX_xEkgxE895MLRu4AXOHCjjPBz6382g5yYgzhq4ymYi5S1qHBNocRFfgM3jNhndgSjYNrKGtBDOUUaMjc3TjHiA4S1x8cimxTXhQ5dlEAVaPyNfhHth50fYbPZ-2W6PSP9u5qcL4x-DXNAKi3pf5H-x_3OxM4tcQqf1WE9IVx5dcnn2utdJSDMPa1G8MZXltX63txPtHplQ8jUrplBSpfZqDpmOpbF1dA15EsUgZcyO9xV5izNMc01cjdN9_MTjjqlRKtAkmwuD15O7EnVU4shjTP7uE3L9WBbGov3BgRMZ8kPLhXkEb4LLMrKqYZGxa9-FXwqTrsA1SjwDR4oKYb-x0ZoE_DaYduHWeMpqZmZ3xTW8KrNg24ekQTMHi7pkctmh4bt2HyC8Jb1ygUk-w6yw8BSaj9183OxWw9xwcxM-xXAPwWN5Q1hIjtzs96aWLcI3aHO38pnv3rnJlgVyA-eQP7jeVrj9tP0Lrs0qMMsHAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
            Deliveries=make_set(DeliveryAction, 5), FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    arg_max(Timestamp, ReportId, RecipientEmailAddress)
    by tld
| order by Count desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VbW_bRgz-K4SAYRLmuEn6gsKDBxh1ghpIurZ2-yUKgrNE2axPdxrv5ETz8t_Hk2XHTltgP2D6IEg8vj4kn9tERpUYDaJZk1lrzi9HMK1dRRnZ2sHsauyADEzM3NYmh4tSkYYvn69c1Iv-qpGbGT54sX7xAj6dwfnp-ZtOZ7ZkVB6ulMldpiocwFMA930A6gLgPkBqNPoD1ZnOHQwhbyRfyuKbNOI6jXpplNOCvNLt97x2ZNC59iezxrPKvOXuH20nLytlmjS6TX5PTZvuF9YTU9jU_AP3S2SUfBboPFlz56nEOIE_QC1s_HKZBJ1vVlJekcmHZAwyxKkBeVpXF2s03m0F_8XboV7rYEyMWVCG4RDSqIM-jXaqFdtvogAf0N9bXl1LuWqBk7wHnzGjiiR862eU5yxnPZiiyZEv2ZbPRJOP61fyXc-Dv17XsllToWiMUdNa-jtqUwmxE5CUngcNaMgEiDvwOpf-eKvtPXLsrfMsdceu0uRjAXhsJSvTk5L6aZTcnJzdJskT4MFaQI2PG94quLosFdPfCO8ECT_MwjtODup1w3wr_CECya7evdp3iCS9Lbq7Z6rKSuM2Yzcs1QrvHB5Vcf462SF2oHAE4evnXjtMCQ8sjnFujeCS2PkpohmWZOKZjIzzkpCcXKndgXo4PNjGUby4OzoIEFWW_U-Ho5u_eRPwl5XmWqpGlzFVIR1Z7GnNhcrQ7Tc07GbolF-ibCvyQpq83_2nHZfFBqmvD5dWy0QEpdZCsW5OrhVnS8ko_zqewm8HVjk5rqstEmQKlnK5znwtA1LR2nrMYYlqTVoSttDnGuJXZ7-ALQ59bLsWigpjKWdtuARUGFLJYdGSTr_jjR70d6whnwecEf7QtrKWL_qCj9LIfkZeB8acPOcsCH4WT6mcON9oDFAMoL_ZCMSPjzsn_6P8c5QLRrlbTNZMzDWZ2qOLBmdvT3sRGY-8Vvq9rVlkL_unHZpTDHvlG4GyxJzqcgfzO-VxYblp20WelB5lgnO4vkryjDPMloYkmri7uZUFQMmjDPSQbzdS5NFXpSkXRwJ14A1grGqvWopW215B1sXpw6RoBRqV3FcCnwJHC3MivayEMXuQLTFbiYtuG391wm9z1xbs96qFZRjR7BqE-FZCXBD_WRSU4XtbIqhKFlsZaYAOV6i3K5RGigmKNbQMx03Sh0-1YmW8gA5rUrsb-eKh0qLKQIXomoJYEAuoS3xBcIwFBaDaym82nTQwmgBxLYM-tw975Ul-SSg0HQ02u7OPTJJz0_GL2PyQd6JHaaYbOZndaCDDh4-3j_8CdyoZAooIAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
            Deliveries=make_set(DeliveryAction, 5),
    arg_max(Timestamp, ReportId, RecipientEmailAddress)
    by SenderIPv4
| order by Count desc
| take 50
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W7W7iRhR9lStLlYwK5mN3s9pUbJcGVkGFKrsQVWococG-4CnjsTszDjhp3r13xoZAmuQBqvID2Xfmfp1z54wfPMlS9M69X7HcZipuzUyxWmEMM5QxKrjWqOwODf6UqSiB7ke4nE8ncMHSnPG1bHhN768CVTnHnaE47TZ860Kv0zuDUcq4gHmikBmYMBnriOV4DvtUuk6lq1TFa6mifapQCjSwkdlWDpThKxaZOpaGPsQlefPIvwk9ttVGsWgTpBh6zdATXBuUqMaxe6VKbSpxIXi0uVbCGX_LFOaibLWP3xbuZdEaDK7ck84xMqpIl4XmErV2xvssSwNZRWEpu88k5Q-928ZPoXQYjO5QGh3Kv2GboELgco3a8EwuDE_Rb8BnYOvM7yaNpz3OccgV5aON5AJ-6I3lMitk1cRYUoutTK1Dz7nZpuSet0kWMUGYmIyAoHS-zgU3frX4VWXpII4V1d-E0PtCAW46t68EmaCkOBRFoPSP7MfbL5kepUuMY4xrPsjluJCE6QWTJfgvcvcsFBFykTCln8WIMmkYl5oqJoogU6-t_vzmav_N1R96X0PviYRnOHzuw1nHer_QcGXd125D6CJNmeL3CBdEmulH9t9vNOE7RjzndiT6cWU8WBzrNTeNZijh6DejYyCwKkn3U7bBhcYXOe12KMuU7ahm2rfzT9v4V9xi-SdN2XHIylIHGqKphvBox8E2RZNkMeX88DzsEAW_Q8XxxM3ZyoHzPXJiar2wlc7pPGhDjVqU8kyZcXyE1wk6leOyrEkaX929JylShcAh6kjx3KYgQapK1WAShL2uNCuBSgtheOsqYWx2qjSg6Y-ZQpFa1eokLHqtnCkK5dtY9hGWuCKhgC8N6gBphiOqjDoUJe2Xa_DPOmHR63Tf9T50foSIJoPGntgjVDfPRHDLTQJYDxVcf58QpoPfZ-B0jE4wjIdk-YOkBgSXG3omQaXzvUEaXME3CEei14SDmjXBqVcTnjQwgNHOzZKGFY2NQ-bQOZeRKGLqhVBHAnFxxcqUsF8MBCqzOMRNP737tDmLPwYqKHRrS6y1esFRCe1Jpx0EgatymEWjHXVPsncIcOK_sP6LU39yDohQZtPOuRH2kqr1j3CyN4srfvP2ZQIO__eQZ0TMUiBUbO_b3Sf4f2T-QyOzUkhfJDIqx3LKZWFQe-dnnabHJQF5x8RlVigydYNOzf4MrVCZkqhPMeZFuh-LC2ZwnanSjR43nIlBZPmi9ZQbhXOMEskpGYW7uSX1wShLU8t-XEkc2b1vBXEoDX0vONhI4DRbo-tS85QLpva2I3C1nd0nZYM7zvZfUqNdLggRFZABqyFkxrAosZjTUAhBMwY5iaR9t2ncIBKAysWzk1GfiiWtbKrYKKlGGAiRbdu_OPOE2LdwUhTCZogrbiFwPd081NZ5mdtzOaXjuMx2h83j-CtHEdPOh_3aleJ0G5a1epPPi6ruPRJNeqDpsvDO6UMLH28f_wGTNhkdowoAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
          Subject, UrlCount, DeliveryAction, DetectionMethods, ThreatNames, ReportId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW7bOBD9lYGABWysnDhJUSxSpIBbp1gDcZom7ikKCoocWawpUktSTtRs_r1DSo7tNL3vYX3zcDjz-N6b0WOiWYXJaXJpRhPvGS8r1B7-hK_XF3BVSldC1hyPj97AByPa0XmVoxAo4Ms1XFnz0CZp8k-Dtl3gg6cqh4fw5QiOx8dv4bxiUsGitMg8XDAtHGc1ngI1Yi8b1bHRIA8tcKdFHVoMM63QQ2PVFD1yL42eM7tC6-AMREv4JR_cZkkoJNAbzUJKlqRdqGJKcmkaBxbrxu8fbvP3Tu-G7zIdH3C-JpQu0__CfYkWQeolupD0zcsKB0N4D2xpBiflcJsTL06l7bDC2RlkyUznptEiS7ZpHTWLtkYHJXOUFPneTdkq8pFu-1BqvD39alUXfr8b3ZKEvjQi1v7GdAuDVxiMqInl7xSFBb3IeVbVKVyivzd2NUfn2BJnIoUb1ALtJ2uqiRCW4pvQ7Gr9JoVr5LKWBDQ-fpOSaXj-3TR56JI-w04JqpJrMs8kQkp_gZ72HF2SRV3oURvrZ4I8ZxuFU3Tcyjrkk_MWJT5bj1kvucIgKV1w8IuvuBFEumvskv6fnLz9g3QFooSXB9Qy6uxAGwjWWCPMp59fYoPCWFLsZeUsCZV2nJOCM-BJV4hjAo2jxgyctw33jWWq8_gpXYsGAQx3HXDFnJOFpKpkjW4Qf-8JyBu_Z4cUCqk8pQvwJozYCNdMNZ3TxeYpUPUWMVqRP_YHIoXfTU938uroDA9IHKbQ-oX0KuyV3vjwA-3e4AdM_djvVENxuNLmXo9yJoabzVMboiInPV-yven1vxP-o04oLNJjNW9nei5149Elp0d_jdNEaoJEOP42jaXYycG4l_IGaSFI35KOFQrZVBuNP5I5lsa20VLSS6YmnNOOofNKeosL5KWW1I3K3d7RhkBuqipsKNGtF4on13FjkQrYsRsk6r9Q5w-1MjYcGjKFLqStAs2UaqNrQtAzqUkzTdeU1Bj8IyvajwcwK0jdlIziZdHG-nazEOkfla9MLlW8QZ9BKpK3Ncnao7hhBcKF1KtQXAAvka-ircLadk3uIosenFzqEUFm2pAaLRS0jclCfW2Ba8kx0E65ROEUCxmYik-_feyj4XtDTMypb24enpNn4pNEJSjzcXN2ZelxtJy7XR7Ze2XHJ0-kpps4h_T9Jy_j093TTyUtyGpVCAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
| project Timestamp, AccountUpn, Url, Host, tld, IPAddress, ActionType, NetworkMessageId, Workload, ReportId
| order by Timestamp desc
| take 200
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V227bOBD9lYGeZEB242DRBxe7gOE0qAGnt8jYhygoGGokz5oiVZKyI3i9375DWrHTosD-wL6J5NzOmTOjQ6JFg8ksWTu0sFAkt-N8Y01Xb8BoyHtpjL6-nY_vfa8Q8tUNrL-uHKQL07TWNOQQFhuU21GSJd87tH2Oz57jvXkDX6ZwfXX9Ft43ghRwVBQeVkKXTooWZxBTypjS_yql-yFloRV6cJ1rSZLpXK5KB79D2TMAkulDkdiuSLIiKakmL1T8fuocaXQuHqTR3grpjR3OaIb7phW6L5LH0btCr62KNLzfofac9W_Yb9AikK7ReTL6m6cG0xH8AaI26XQzCjYMGnUJH4zzXJQ3yuzRpp6Plh3TVliH3zqrUg4_mgSz0Ws_r8pfublWkU-DdQZFMimS0cN4-njyPFUVHElD-iMvrwzmMtSc921A8A-kRRLRzVVIVUb8L4iHvnOW4M7d_Qulh5zROi-aNuNY0nTar1udATtlcKqMa8hg-Xlelpapzl6lzOAj-r2x2zt-EDUu2fBPPioj-Osrtsb6ZcnKsZ3CG3TSUht8WT_LkumnitBBxzpxDMecxIJM1yCXe1EhrEhvXVBOFOae_Ibf8ay-s54AG7Q10xok5SaD2F9CicqzGl8F3AurgzGF2AimilG5MSYKgfnBsbwMAemSpAjagqK7vpr-Fs1D6bARDp76VjjHpbO9x0gQiNB4NppTfhfun_uQbCPsLgiNU0uLkQWh3IRJEgqtz8mr87z-zMfPs8OMzOBwuPTteHyJ8z_b_8F2ZZH3mZb9Ut-R7jy6ZPb2KktIc-k7oT6YzvLVdHI1MHqPO7Tke6azwZK65oXqhfBYGxseFucc3BOeCTZpyFvMUW40cT6O-PDI84AMtuHNgOVpmvg-yeMCZXhh2BkV44tgLrxMeKZ2Zotgkct33Bo-aAeVsReCqAnlcU2qn8CtsRIhsMVjWrKf4yUbqGK-LdbkQp_ubueT05aHT1VFEkNNO4YaA5N-Ms8QJthFz3uquZUrU5_yaqPHkTMRnPBUEodvlWB_rjtYIfvwConEB358f4MVaRqgPxyG27BUBvGfLZflLSEvvWR2SNafP_LzRe_JkRvm5qwF_id52-Hx8fgvytd93_MGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
