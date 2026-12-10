# Adobe Reader Zero-Day Exploitation & NTLM Leak Hunting Campaign

**Created:** 2026-04-09  
**Platform:** Both  
**Tables:** DeviceNetworkEvents, DeviceFileEvents, DeviceProcessEvents, DeviceCustomFileEvents, DeviceCustomScriptEvents, EmailAttachmentInfo  
**Keywords:** Adobe Reader, AcroRd32, Acrobat, PDF exploit, zero-day, CVE, RSS.addFeed, util.readFileIntoStream, NTLM leak, SMB, fingerprinting, sandbox escape, RCE, JavaScript obfuscation, CDC  
**MITRE:** T1203, T1059.007, T1005, T1082, T1041, T1071.001, T1187, T1566.001  
**Domains:** endpoint, email  
**Timeframe:** Last 30 days (configurable)

---

## Threat Overview

### EXPMON Zero-Day (April 7, 2026)

A highly sophisticated, **unpatched zero-day** fingerprinting exploit targeting Adobe Reader users was disclosed by EXPMON on April 7, 2026. The exploit:

1. Executes obfuscated JavaScript embedded in a PDF (object 9 → base64 decode from hidden form field "btn1" in object 7)
2. Calls the **privileged** `util.readFileIntoStream()` API to read local files (e.g., `ntdll.dll` for exact OS version)
3. Calls `RSS.addFeed()` to **exfiltrate** collected data (language, Reader version, OS version, local PDF path) to a remote C2 server
4. Receives and executes additional JavaScript from the C2 — enabling follow-up RCE/sandbox escape
5. Uses cryptography to decrypt payloads (evading network-level detection)

**No user interaction beyond opening the PDF is required.** Confirmed working on latest Adobe Reader (26.00121367). Campaign active since at least **November 2025** (4+ months).

### NTLM Credential Leak via `/Launch` Action (January 2025)

A separate but related vulnerability where PDF `/Launch` actions trigger outbound SMB connections, leaking NTLM hashes. Adobe considers this "by design" (intranet-only trust model). Foxit patched in v2024.4.

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Known C2 IP Address Connections (IOC Match)](#query-1-known-c2-ip-address-connections-ioc-match) | Investigation | `DeviceNetworkEvents` |
| 2 | [Known Malicious PDF File Hashes (IOC Match)](#query-2-known-malicious-pdf-file-hashes-ioc-match) | Investigation | `DeviceFileEvents` |
| 3 | [Adobe Reader Outbound Connections to Non-Standard Ports (Behavioral)](#query-3-adobe-reader-outbound-connections-to-non-standard-ports-behavioral) | Investigation | `DeviceNetworkEvents` |
| 4 | [Adobe Reader Connections to Non-Adobe Infrastructure (Behavioral)](#query-4-adobe-reader-connections-to-non-adobe-infrastructure-behavioral) | Investigation | `DeviceNetworkEvents` |
| 5 | [Adobe Reader Direct-IP Connections (No DNS — Behavioral)](#query-5-adobe-reader-direct-ip-connections-no-dns--behavioral) | Investigation | `DeviceNetworkEvents` |
| 6 | [PDF Reader NTLM Leak via SMB (Port 445)](#query-6-pdf-reader-ntlm-leak-via-smb-port-445) | Investigation | `DeviceNetworkEvents` |
| 7 | [Adobe Reader Spawning Suspicious Child Processes (Post-RCE)](#query-7-adobe-reader-spawning-suspicious-child-processes-post-rce) | Investigation | `DeviceProcessEvents` |
| 8 | [PDF File Delivery via Email then Opened (Kill Chain)](#query-8-pdf-file-delivery-via-email-then-opened-kill-chain) | Investigation | `DeviceFileEvents` + `EmailAttachmentInfo` |
| 9 | [PDF Open Followed by Outbound Network Connection (Behavioral Correl...](#query-9-pdf-open-followed-by-outbound-network-connection-behavioral-correlation) | Investigation | `DeviceFileEvents` + `DeviceNetworkEvents` |
| 10 | [Adobe Synchronizer User-Agent in Network Traffic](#query-10-adobe-synchronizer-user-agent-in-network-traffic) | Investigation | `DeviceNetworkEvents` |
| 11 | [Adobe Reader Network Connection Summary (Baseline Audit)](#query-11-adobe-reader-network-connection-summary-baseline-audit) | Dashboard | `DeviceNetworkEvents` |
| 12 | [CDC — Adobe Ecosystem File Activity Anomalies](#query-12-cdc--adobe-ecosystem-file-activity-anomalies) | Detection | `CRLogs` + `DeviceCustomFileEvents` |
| 13 | [CDC — AdobeCollabSync INetCache Downloads (RSS.addFeed Indicator)](#query-13-cdc--adobecollabsync-inetcache-downloads-rssaddfeed-indicator) | Investigation | `DeviceCustomFileEvents` |
| 14 | [CDC — Full Adobe Ecosystem Temp File Baseline](#query-14-cdc--full-adobe-ecosystem-temp-file-baseline) | Dashboard | `DeviceCustomFileEvents` |


## IOC Reference

| Type | Value | Context |
|------|-------|---------|
| **IP** | `169.40.2.68` (port 45191) | Original C2 server |
| **IP** | `188.214.34.20` (port 34123) | Variant C2 (found Apr 8, @greglesnewich) |
| **SHA256** | `65dca34b04416f9a113f09718cbe51e11fd58e7287b7863e37f393ed4d25dde7` | Original malicious PDF |
| **SHA256** | `54077a5b15638e354fa02318623775b7a1cc0e8c21e59bcbab333035369e377f` | Variant PDF (VT since 2025-11-28) |
| **User-Agent** | `Adobe Synchronizer` | RSS.addFeed() C2 callback identifier |
| **Processes** | `AcroRd32.exe`, `Acrobat.exe` | Adobe Reader executables |
| **Collab** | `adobecollabsync.exe` | RSS/collaboration sync — used by RSS.addFeed() |

> **Note:** IOC lists are point-in-time snapshots. New variants will use different infrastructure. The **behavioral queries** (3–11) detect the technique regardless of C2 infrastructure changes.

---

## References

- EXPMON blog post: [https://justhaifei1.blogspot.com/2026/04/expmon-detected-sophisticated-zero-day-adobe-reader.html](https://justhaifei1.blogspot.com/2026/04/expmon-detected-sophisticated-zero-day-adobe-reader.html)
- EXPMON public analysis: [https://pub.expmon.com/analysis/328131/](https://pub.expmon.com/analysis/328131/)
- VirusTotal (original): [https://www.virustotal.com/gui/file/65dca34b04416f9a113f09718cbe51e11fd58e7287b7863e37f393ed4d25dde7](https://www.virustotal.com/gui/file/65dca34b04416f9a113f09718cbe51e11fd58e7287b7863e37f393ed4d25dde7)
- NTLM leak article: [https://cybersecuritynews.com/zero-day-vulnerability-in-pdf-files-leaking-ntlm-data-in-adobe-foxit-reader/](https://cybersecuritynews.com/zero-day-vulnerability-in-pdf-files-leaking-ntlm-data-in-adobe-foxit-reader/)

---

## Baseline: Normal Adobe Reader Behavior

Understanding normal behavior is critical for tuning. Based on live environment analysis:

**Network (DeviceNetworkEvents):**
- Acrobat.exe connects to `cc-api-data.adobe.io`, `p13n.adobe.io`, `acroipm2.adobe.com`, `lcs-cops.adobe.io` on ports **80 and 443 only**
- OCSP checks to `ocsp.digicert.com` on port 80
- **No connections to raw IPs** — always DNS-resolved Adobe domains
- **No connections on non-standard ports** (45191, 34123, etc.)

**CDC File Activity (DeviceCustomFileEvents):**
- `adobecollabsync.exe` creates `etilqs_*` SQLite temp files in `collab_low\`
- IPC files in `GrowthSDK\Production\`
- Legitimate INetCache downloads: `purchasedetection[1].txt`, `killswitch-cs-fw[1].txt` (Adobe feature-flag/licensing)
- Crash logs in `CRLogs\crashlogs\`
- Licensing files in `acrobat_sbx\NGL\`

**AMSI (DeviceCustomScriptEvents):**
- Adobe Reader's JavaScript engine does **NOT** integrate with Windows AMSI
- Zero AMSI events from Acrobat/AcroRd32 processes — this is a known telemetry blind spot
- The obfuscated exploit JavaScript will NOT appear in AMSI captures

---

## Queries

### Query 1: Known C2 IP Address Connections (IOC Match)

**Purpose:** Direct IOC match — detect connections to the known C2 infrastructure from the EXPMON disclosure and variant sample. Highest confidence but lowest longevity (attackers rotate infra).

**Severity:** High  
**MITRE:** T1071.001, T1041

**Tuning Notes:**
- Add new IPs as variants are discovered (check EXPMON Twitter: @EXPMON_, VT community)
- Will NOT detect future variants using different infrastructure
- Query 3 (behavioral) is more durable

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Adobe Reader Zero-Day: Connection to known C2 {{RemoteIP}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Immediately isolate the device. Collect the PDF file that was open at the time. Check process tree for follow-up RCE activity. Revoke user credentials and rotate NTLM hashes if SMB was involved."
adaptation_notes: "Remove let block, inline the IP list. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: Connections to known Adobe Reader zero-day C2 IPs
// Source: EXPMON disclosure (Apr 7 2026) + variant (Apr 8 2026)
let C2_IPs = dynamic(["169.40.2.68", "188.214.34.20"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (C2_IPs)
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, Protocol,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, LocalIP, ActionType, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1Uf28aORD9KqP9C3RkAxxKc1StxEGioIYEJZxUXYgqxx6yPrw2tWeXbjm--413Ibmo6hcoEpKZ3_PeG3aJFTkmw-STdVsL4z5M5zBSymMIMHbWoiTtbIDW9HYMM0Eyayed5GuBvlrgN-LM01O4KiwN34STg3VdcaTcE8IdCoUevqN3J0pUTZ-wtJx77wovcQgXn-ez2xtQOkjjQuERWqONh3fQ7_bP2vAblMJrYakxnzfmpTVIXO0LV4MPoCreRsvWwzLpnf2RDrppPz07XyYdYMP5edrvDdLfB2m_u0we2--XdoKllniDtHV-fVGiJZ7pX9hmyO21fcYQt_lCOsdWGz6CeHatXtZ-jbnD3BEyZNpCqxmj9m68-4ehgAVnBhL5pgOHXox25yXt-Jo7T8f3X950YO4dOelMZ2mBP1OrSQviidghmZpLbQ6lfnCNXZ4Lq661xZ9lj6R0zFhT4NpJYeIoo5q6RbWpB9zwSFN1HHuqmHRfGJxgkF5vYiRTP9E-bhmlkUdpwLLod3sDUEjRLt8KgjI8iILp13blRSBfSIpcr7zL64AfZcDLvHAfGEqDKVzp54yBjR1WWqGVCE8FgXHbaDWOqSs1VdASREKu0QdgRAVh07ed8jrCoKeFJhPl_0amf0eZTkT1f0m_KpqH3-2ODO73zei73Su_-_2x-i-E1sojH72V1dTOtC0IQzI863YSbQl9KcwVnzGbemn3sPs9lui5Ki-ecf8jJGMu--x8NB-UOrKKYSbvDMfkmjwuUGZWczsu-JAset13XLbbYze_B73kkbWIkrPRKlSNbjk0mbJFsdLRVKCDM3GDiJKqqUmZTWMi0tE2n1zCiq-IfwiCrQjgNmhBNN548RyfoVzHW45HAzwYI-88fw1Dd1Js4G58AYLbR_RSVk_p1ghFYAlJjww0n50JNSUHPG8W1zPIRGA6QK_gfvZn3Vrb0pkSVQQ6ZlE1wZWOZ1sv9rA7WONx8p4zITM-75fgqbrUaBRH7pKXex2-PvdMUxiFgPx3zRrC_eP-P900CGv4BQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected Results:**
- 0 results = clean (no known C2 contact)
- Any match = **critical** — immediate incident response required

---

### Query 2: Known Malicious PDF File Hashes (IOC Match)

**Purpose:** Detect the original malicious PDF and known variant by SHA256. Catches file creation (download, email save, file copy) across endpoint telemetry.

**Severity:** High  
**MITRE:** T1566.001, T1203

**Tuning Notes:**
- Add hashes as new variants appear on VirusTotal or are published by researchers
- Only 5/64 VT detection at time of disclosure — AV may miss this

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Adobe Reader Zero-Day: Known malicious PDF {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Quarantine the PDF file immediately. Check if the file was opened (correlate with process events for AcroRd32.exe/Acrobat.exe). Investigate network connections from the device around the time of file creation."
adaptation_notes: "Remove let block, inline the hash list. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: Known malicious PDF samples from EXPMON disclosure
let MaliciousPDF_SHA256 = dynamic([
    "65dca34b04416f9a113f09718cbe51e11fd58e7287b7863e37f393ed4d25dde7",
    "54077a5b15638e354fa02318623775b7a1cc0e8c21e59bcbab333035369e377f"
]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (MaliciousPDF_SHA256)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessAccountName,
    FileOriginUrl, FileOriginReferrerUrl, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U4Y7iNhB-lVF-gUTZhBACW7USOm61qNrbvT0qVV1WJ8eeEHcdm9oGLqK8e8cJHL32HqD55cyMZ-b75hsfI81qjG6jX7Q5aHhgSnJpdg6eFndwJxXCPXMVOugtH9-R2_OqHw2iP3domxV-8XTz5gbud9rfQpei_iaFY_VW0fXSmhre__b08PgBhHRcGbezuNYK_bUoXfj86X4-yibwE4iGOpO897LWQN86mmSCs3RcxONxMilnLEnSMp7lyZQXmCWYJKXIppiPpnmRTycppnmZzlIUYzHKhMB8HQ0uqbJxnOcsK5Jskk4xzcYli0dpMp2M0jzPipwlnMc45aMEs1nBC1akaRqnWTqZUdq8XEdr_dr_ca0XuJccA0_v96i9W-u_4FChRZB6g85Loz97WWOvDz8D25heUvWvMWesUkPvOxy0gVtr_kDuYUVJnCcyB9DV_EBjG8CchxKrZkvn0EVnvTNKoH1ivhqca5yRL7X0knnq7ckajs5d7_zHNefc0Fhbb3c7BD9auZH6V6sG__h9xhKtRduan3FrrF-KS6NLQXqxO4ULdNzKbWiYVLNAH3D5CsG0SZj6l3SYFvDWSmrPrGTaQ9Gc4QzhXVBi0FWQKLfIQlroCQpXhlFxrJlUJL89YeuCzLbpA-PWOAeoxdZISulRYY3eNkPqkim0fiW9CgsxF6ZAQsOISvgdrflhwZrvi_x4vPB4OgG1cTxeZ3Q6XRL___GXFmmxNW-W-kHqnUcX3U7iQUSBaPdM3ZudJVMyjM-QPuEerfQN4ankprogpeZwY2wwd7JSJCaSFPlr6S2ukFdaUilK9hKtaAsnwzhOyL1KRnEavZJgkJu6pjZRdBqn0OjjjlniQWpseQsktdAkRQoSL6qGmKmQv4Es25DWfWAOzBY1CuhxQ0JVFAoH6auwXqExwHZ7oTSWVsqaZ5GOhvgFb8JPwXw494e0I_uw05twXaM_GPtGtGqNXYfdIxfKinb8wCxtkGgt4REAU347r8A51SUCF1jKwFSL8-V4toa9JtgPjFeE-WvwUtxJVIIij9HXHbu9Hk80MTd3Dul19naHp9fT38Vp9YvnBQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 3: Adobe Reader Outbound Connections to Non-Standard Ports (Behavioral)

**Purpose:** The zero-day C2 uses custom high ports (45191, 34123). Legitimate Adobe Reader only connects on ports 80/443. This behavioral detection catches current AND future variants regardless of C2 IP rotation.

**Severity:** High  
**MITRE:** T1071.001, T1041

**Tuning Notes:**
- Normal Adobe Reader connects to `*.adobe.io`, `*.adobe.com`, `ocsp.digicert.com` on ports 80/443 only
- Any non-80/443 connection from Adobe Reader is highly anomalous
- Verified against live baseline: 18 connections in 30d, all on ports 80/443 to Adobe domains

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Adobe Reader suspicious non-standard port connection to {{RemoteIP}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Investigate what PDF was open at the time. Capture the remote IP and port for threat intel analysis. Check for subsequent child processes or file creation indicating RCE."
adaptation_notes: "Remove let blocks, inline the process list and port list. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: Adobe Reader connecting to non-standard ports (C2 behavioral pattern)
// Baseline: normal Acrobat only connects on ports 80 and 443
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe"]);
let StandardPorts = dynamic([80, 443, 8080]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where ActionType == "ConnectionSuccess"
| where RemotePort !in (StandardPorts)
| where RemoteIPType != "Private"
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, Protocol,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, LocalIP, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V23IiNxD9ld55gqpZDDZJHFJOFQvrWqq8DmWTJ-NKCU3DKKuRJpIGL2HZb8_RDBc7jn8gPGmk7tN9Tl_YJkYUnAySYWYXTHcsMnb0WxUWtjIZjawxLIOyxlOwdGvN-_sgTCZcRlPrgqfWB87FWlkndDtJk78qdpsZfw2APDujT5UJA3qBLfeQZhURDRD9AbFsEEfntDiCUilCYGfacwO8D8KzVoYHcHQFXofS2YUIZI3eHKA9vvZYl10CNvX7F3OjOTSZNIlMnZXsPXu6omwDFZRsPcyTCHiXXZx3-CvPk5SaG4RoLh7bvzRIBxkaFZ5BXHbTGC9F7MtubT7mtZJ8y-HJui8f12yCn5tv9JSzY4IO7KPAfwRVcKtNv5JY2VYvb59sJkYFJaJk-6SvleZb1A3e36n1X6SeeQ_r-s02JdPVFficanpfyWg9T07Gd1zYwJEUvVOGWi9otv9tN5nWsO8i7NSptQjcgJXO_okYNAMnlLcoU9qrgKzTo3f6LN7h_LvTKYFHsNLqdG4IvzcFSF8_jWxRIOcbdMlb3kMp0d2hAbixUugmldgzk-yQ6iRDP7tK85i9dKqMiqGrZznT3-zs-0xsCK1axRaSlQ-2oFyt8kMX93_o_dxL6aLfO79od-iGV8iigEIvx-HNxj1DE3Voliv_fBoyDk3tSIog8zq0c2gpGt6OaVmFCsVZC6cEuowcr1A7DcpklzHZyZSgrIgAHbATml2YqaBfbQBf-VJJZSv_ekSPI4wsMMLb7aGcux0tHWTYbk_F3u0Ocf6_Mi4dY-8ZuZmYz8pUgX0y-LGbJspgc62F_mQrh6tep7uX4p7X7FTYQIfI9aDQCLRW1sXrfRcPTYZxDc5q2BQqOJ6xzI1COAA-JLNe9yfAdnt4xrnfSx7RsyzhzSbjrJl9mCYTs457ZhWVe8qxMafja3oSYFSyIXwHFCSuoA6NRFnzjzeuLm0kHPdoXf2ldXhyDJ9IUONF6I1XHp45yy-1ga8WvhYF3ZIrncWNsF-3eF1ifElGiFgCZTIl6_mku9HHKCjcoM6YlyqObk3gYbu_jRsHfD4L4Bo-Gk-ya8U6g-U2Oc7v4HTcoRx-iATwzxRcxbvH3T_AgQnU_AYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 4: Adobe Reader Connections to Non-Adobe Infrastructure (Behavioral)

**Purpose:** Detect Adobe Reader connecting to ANY non-Adobe domain. The exploit's `RSS.addFeed()` calls out to attacker-controlled servers. Legitimate Reader only talks to Adobe infrastructure.

**Severity:** Medium  
**MITRE:** T1071.001, T1082

**Tuning Notes:**
- Allowlist covers: `adobe.io`, `adobe.com`, `adobelogin.com`, `adobecc.com`, and certificate authorities (DigiCert, VeriSign, etc.)
- May need to add CDN domains if your org uses Adobe Document Cloud heavily
- `isnotempty(RemoteUrl)` filter excludes aggregated reports where URL is blank

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "CommandAndControl"
title: "Adobe Reader connection to non-Adobe domain {{RemoteUrl}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Check the resolved domain against threat intel. Investigate the PDF that was open. Look for data exfiltration patterns."
adaptation_notes: "Remove let blocks. Cannot use `not()` wrapper in CD — use `RemoteUrl !has` chain instead of `has_any` negation."
-->

```kql
// Hunt: Adobe Reader connecting to non-Adobe domains
// The zero-day RS.addFeed() calls out to attacker-controlled infrastructure
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe"]);
let KnownAdobeDomains = dynamic(["adobe.io", "adobe.com", "adobelogin.com", 
    "adobecc.com", "adobeexchange.com", "digicert.com", "verisign.com",
    "symantec.com", "amazontrust.com", "letsencrypt.org"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where ActionType in ("ConnectionSuccess", "ConnectionFound")
| where isnotempty(RemoteUrl)
| where not(RemoteUrl has_any (KnownAdobeDomains))
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, Protocol,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VS28TMRD-K9ZeSKR0SekBVARSaIiIKFXVhgNqKmTsya6J17PYs2m3Ifx2xtnNo7RF4koucebxzcw3jywTJwtIjpOBxm8gLkBq8OIEnQNFBl0QhOIM3UGjH7uZl4F8pajyIDrvIJcLg17abtJLflTg6wncEuM9fy4-VI6OxT1g1QK7LOK6La7GQhoXpo7dJjmIO_B4oGUtLi5TqfUIQHe6Qklrg8CKorMkkmoO_oAxyaO1oIW5l97UWaAmfhP-3KOCECCIN0LXXLhRnatpMlAeL_TRixRuYZr0RCP5JqkRXHdfN0gfHd64NdywSfc-jIya1GAD0fxSWOz9tJgZt5U5wZ9Wo9QfpnCrcumyPQRtMqPA006yAG-CyTaIG8BQF9IR7CMW8i6SVIU9b64ogFO-LilFn7V1DmHBUc6AbtDP3y_AETflp7jJgdvNbYMQp-IrmQK4IW-FzLBzlHd3NmNnyMjY4ZbtkbFwxjPG3r9E57Fu7HkP1kM3qctoLjrTZDeJl5WK5k3yO_EIK6enyR6GCQ4JipLqzgUU_Pzs7Z6alTu5yGX4Kl0tOg-a2137lB6_cyAx4YIDyaLsiZYiLqknGqDx-eZ1jp42b4bvCS6SUKFtu_MkO72HqhMsuJH61Dh4ynugFJdPm1xKjj7WmwzHmlfSVxaGEJQ3ZWSLF3MIFAv6y1oOzr48WM10vZZwW1o09CzwXv7TYgbwPK0hFaeQcQ2FpG1sdLYWJO18fWqamPf3OOU6pOXRnxiyD26V2o7CYydFLJfbbqxWYuaxYNGuhavVBvx_YGnmgW-wU_XYfTKuIgjJ8eGrfi8xfBD8QtoPWHmWHaX9tupLiFeEai65AG2qYkPHCQfP0EdFO4gDp0-aXNmmMORhAip3hiMy5FUyOey_PEz7_UNW8_vVi-Sa5w_44BTgNOhmt0MEzEHNBTFVHgLaBZfedktmcfWYoNyDJBHTtinP_SLenSzyEb3OhyP-Zv2NZD5LYN5PEedihl5oSZI7MDOWvFxPRclUg3chEsT3jIsdwszEVVpnc7VspfHqcHKfpMp55bbGYz0yYDVbLpPtYh3vnitmNwz4jvG_HvcCVter37ivchZVBwAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 5: Adobe Reader Direct-IP Connections (No DNS — Behavioral)

**Purpose:** The known C2 addresses are raw IPs (169.40.2.68:45191, 188.214.34.20:34123). Legitimate Adobe Reader always resolves domains via DNS — a direct-IP connection is a strong anomaly indicator even for unknown future variants.

**Severity:** High  
**MITRE:** T1071.001, T1041

**Tuning Notes:**
- Baseline shows normal Acrobat always has a populated `RemoteUrl` (e.g., `cc-api-data.adobe.io`)
- A connection with empty `RemoteUrl` to a public IP = direct IP connection without DNS
- Very low false positive rate based on 30d baseline

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Adobe Reader direct IP connection (no DNS) to {{RemoteIP}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "This is highly anomalous — Adobe Reader should never connect to raw IPs. Immediately investigate what PDF was open, capture the destination IP, isolate the device, and check for follow-up exploitation."
adaptation_notes: "Remove let block, use regex inline. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: Adobe Reader making direct-IP connections (no domain resolution)
// Normal behavior: always connects via DNS-resolved Adobe domains
// Exploit behavior: connects to raw IPs like 169.40.2.68:45191
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where ActionType in ("ConnectionSuccess", "ConnectionFound")
| where isempty(RemoteUrl) or RemoteUrl matches regex @"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
| where RemoteIPType != "Private"
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, Protocol,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVbW8iNxD-K9P9BNJmjwWay1FdVRouOqQ7hBL6KZtWjj2wLl57a3shiNLf3vEuC0S5U39AER-MPfPMM8-8sI80KzAaRWNhnhHukQm0MJEWub-azuHWaE1HabSDzszAZPYAWdXvpUP4FXO2kcYy1Y3i6K8K7W6BL56w3r2Dz5X2I3gFWrC11CsQJ2x-ia0NCFMwqcGiM6oK191ME9TM2IIpeD6GGwFTW7ZzrbuDjWSB11XtuEFxDNvAuRrj00upjPQXICdvb8CyLUznDpRcI6TXH5JhL-kn1zej4Y_phzTTCn2D2WQyt4ajc-jgI4gd6Sd55zGLxtyaezHoJ_iCWRRDc_PMfHPx1P0p0xPcSI4z9Ftj1582qD3x-xu2OVoEUgddyPsPLwvsdOFnYCvTSfPu2WaqpZfMk-mRxZ1UOKMSkvc_0PkWywvvca32YlcGc-hk0bm8DxUP5g3x8_WdqbTIogsM6bAo_a5zj4Xx-JtVXTAWTr-ozJ7npI3FFb7AL1n0e5aJfRoPDlmW_McxOodpAKfzmuwPH4nU3MoN89gYldb8SQxhQUo5z4oyhqO2pEV88m5Pc2N9fCYZA6njDTcqzjTQ57uyxm-fbk1RMC2-SI3f8x5zTrr5lktJ0aeiZTgVNC62UjhBx60sg8w0NIscYa3NVsNtH5gQtmkxRlq0_dl505sxpDc3ST8dJoNh0u-NBsO0P-gm8AVXRIlKga9n8Dg6x0lx7Yy0I9SONvvmlFLp6cV5a2iMmSZXtaM-EpIzTy2A1M6wpEOlmzyWla-I_YZZyajRE0qbKbR-Ib16s3KagPA6YNgKRKsbhnS_b4t6OMDSmoJuziU_HFr0_6GqS4u0fjXfTfVXqSuPLhpd9-JIao92w9RnU1m6SpPeUaMHQrXS70igXK7yVrpbymxlbLg-NvlYC9oFxE2RTSG9xQXyXEsKR4CP0SLtvSfYXkrPdB6m0RP1NnLyRi1QNAvH1YWgPOkb4lGCTaKmcq04rwR1uamUAB1otlJdLOoEpoQvaOSw1moT1uYqlGWbMw_zyR1smQNToo6Bs7IWzFMniGCoWS17WA6SChbcmrfQSzExE0ALjK9r1ZdGKbO9qkrA5i-kdg6i0-4mBSe4lGH66yQf98fbsLQo56-M57QlTsZTcSdRCbLcR6ddMDofD1QyN6YGpT9Rbys8PB3-BYW1jqqgBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 6: PDF Reader NTLM Leak via SMB (Port 445)

**Purpose:** Detect PDF readers initiating outbound SMB connections (port 445), which indicates NTLM credential leak via the `/Launch` action vulnerability. Covers both Adobe Reader and Foxit Reader.

**Severity:** High  
**MITRE:** T1187

**Tuning Notes:**
- Adobe considers intranet NTLM behavior "by design" — users can disable via "Automatically trust sites from Win OS security zones"
- Foxit patched in v2024.4 — detections from Foxit indicate an unpatched installation
- Any SMB connection from a PDF reader to a **public** IP is critical
- The shared query had a bug: `RemotePort == "445"` uses string comparison — RemotePort is `int`, must use `== 445`

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "PDF Reader NTLM leak: SMB connection to {{RemoteIP}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "NTLM hashes may have been leaked to the remote IP. Reset the affected user's password immediately. Check if the remote IP is attacker-controlled. Patch Foxit Reader if applicable. For Adobe Reader, disable 'Automatically trust sites from Win OS security zones'."
adaptation_notes: "Remove let block. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: PDF reader triggering outbound SMB connections (NTLM credential leak)
// Covers Adobe Reader AND Foxit Reader
// Fix from shared query: RemotePort is int, not string — use == 445 not == "445"
let PDFReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe", 
    "FoxitPDFReader.exe", "FoxitReader.exe", "FoxitPhantomPDF.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (PDFReaderProcesses)
| where RemotePort == 445
| where ActionType in ("ConnectionSuccess", "ConnectionFound", "ConnectionRequest")
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl, Protocol,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, LocalIP, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VbW8iNxD-KyN_CUhbEq7pi6hyEgdFh0RSlFD1QzaqjD2wbrz21vZyoRz32zv2spDc5e4HXD5txvP2PDPPsGOGl8gGbD6ewC1yiQ5uFrNrmCF_hI3icHf9Djpz6wJcXv7UZRn7t0a3XeBToKjzc3hfmzCAGO6a8ODUeo1OmTXYOixtbWRKIqwxKIKyxkMn1RAOJZqguAZN5bq5oXwju0HnYSjtEtuOhjdjmNgnFQ6G5DhRT7BytgRfcEoEqa8BeZQ2YGpYeVAmZGBsAB9SR3n95qJ_CbVHuLqKiNIjfeaM_slZbjSGiKYpNHdWoPfo4QrklqhSonOfs6Fw9lb--KaHT5izDBrLkoejwQD95Sw1fcx2ck_2V43zgptgS4ppHh66v-VmjBsl8AbDB-sef98QZz43H-FDgQ4J4hp9pPXvoErsdOEt8LXt9IvuyWdqFNEcyPWAaKI03tDkKfoTjfcLvM9inxHaUHZ6GqZxLrZVzAOdnI2OM76rRczUIDuZJ3EdPjfeIs3Oh5ylqpWz_5AdFoTGB15WGRzwU7_ZoZ3pPHvWWPv9p9MZEIZghdVZM4SvQs--fBrZsuRGzpTBr0UPhSAIoUkws4LrppWK2pjKttWpJKG4WuMYvXCqiihJLmMMEdlJLHFB2wLfUEvVyi8j4pUoKEoqwQPt5WtCSroNBcL5jNeG3HlKBJtaG3R8qbQK216rtKUNxUu5EQUv5NYjMFyjCwsV9GvHIhYdfNY2BAu7XTut_b7R6m53muV-3-b9blhaubjKRmyn5lqZmkqzwc8XGaMzhG7D9XtbOzL1excH5HdI2akOwS7UumgJGVHXa-uieXTsepgURS6lCg4XKAqjonDY4J4t-v1ff2EPtHQoaInRSJSNOumZJfgF9wVRUfItfW4QlogmEUG3k2YVmXBpWjCd9wiTp0MYjXy1IorJiY6mO_NQce_pDklQVEfSVFBHmgoUj6BWL_PEE8xD4OIR3Q80rOCs1ih7MOeBGH9OX4zlVaVpYkuNPXpzL_jOQCofn-BsWNOFpG0g8ekt_d7Unu67inNOO_YX3aI_7sCjqCO18J816M_ieCKPYTvGVdqnxM397mCNV4youuaiIPkfnadyolBL8tyxo7YHp889DdcP6WTSzyF1gvuH_f_7dd95VAcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 7: Adobe Reader Spawning Suspicious Child Processes (Post-RCE)

**Purpose:** If the zero-day's follow-up RCE/sandbox escape exploit succeeds, Adobe Reader would spawn child processes for reconnaissance, persistence, or lateral movement. This detects the post-exploitation phase.

**Severity:** High  
**MITRE:** T1203, T1059.007

**Tuning Notes:**
- Adobe Reader should NEVER spawn cmd.exe, powershell.exe, or LOLBins
- May see legitimate `AdobeARM.exe` (updater) — not in suspicious list
- If sandbox escape succeeds, the child process may come from `RdrCEF.exe` (renderer) or `AdobeCollabSync.exe`

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Adobe Reader spawned suspicious process {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Adobe Reader should never spawn these processes. Investigate the full process tree, capture the command line, and check for follow-up malicious activity. Isolate the device immediately."
adaptation_notes: "Remove let blocks. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: Adobe Reader spawning LOLBins or reconnaissance tools (post-RCE indicator)
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe", 
    "RdrCEF.exe", "adobecollabsync.exe"]);
let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", 
    "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", 
    "certutil.exe", "bitsadmin.exe", "msiexec.exe", "whoami.exe", "net.exe", 
    "net1.exe", "nltest.exe", "tasklist.exe", "systeminfo.exe", "ipconfig.exe", 
    "curl.exe", "wget.exe", "nslookup.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where FileName in~ (SuspiciousChildren)
| project Timestamp, DeviceName, FileName, ProcessCommandLine, FolderPath,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    AccountName, AccountDomain, SHA256, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V227jNhD9lYFeagOKY2exWzRFC7hOghjIbheJ3-KgoMmxNA1FqiRlRXXdb-_oYktZtz9QP4nD4ZkzlzPeR0ZkGF1Hc2U3CI8oFDp4ykVpyCTwVPicJNnCwyIlreCrsxK9Rw-jr9aHi8fF7TiKoz8KdNUK3wIjXV7CfWHCNbyD9EfIh18ffiHjwTpwKK0xgrwXRiIEazXj5h0ukFEkRbBuvDYaQ4vXwvU0fgJVcQokR8_raC6dfVQfrib4husohtayEeFkMMC_dfSo3OL2rncTNbS0WouNr4xsL17GP7aB-yo0RXBo3oeVmeqhclui8ylqPbCVPv2WQumlo7xnFslvDZlPg-iPDhO_c8PkXGGU1gNLBy3RhSLQgMCGghcqIzNEJ_6WvaFMLSfUnw2elY1Ns4GDDugHfIPwr5qGFl_5gBx1a3sb5dz0LSVnpAs3IFwmg-iR8dra1yIf9OUGdySxm4PbHZrg1-YvKFN0yJOTMDOy5rdAGY7G8DOIxI5m6bj3WRoKJAK7diB3pPELi4Ff_w2jfxu2wev3zucD0rjmzv6OMsCKSfggsjyGlnb9Mj5hxEdVLWyWCaMeyNS3VtexRUjjtkT_STg-vxoita_nUlpWZevfHW5sJsjE8HQ_v_r4KWap5taFpTrSXCqWtis03mA7m1xRFvhyCyFF-BOdvVCi-s7DlpVjy4siB9btJatZbewb8CORI-Bbri0F8IWUiMrH7xdDaQveK816ANnsmPwk7u3ZkoghZ3XxkGFz4HstAjqhIbM7zHgMJrBKyYPCwKX3DdNmo3Q0RJ0E5KnwOOHshGatrCjosx3YMEJm1q_Ajhjs98fSHw7AaPt939bD4Yj6_y3a1iEvfCOrpflMpuAtEF1_msYRGUbdCX1vC8em2WTaleIJd-goVFyHlJL0WKEFs0isq823vIqKplRxlFFwuEKZGuIwDPQcrWZX0w98tZpNP_4wmU6_j154MjnJjNkrVHNZv_VnPUybOpk6fFctTs1jX60Ja2dX74qEuTR5bwutT51mIlww7kgoXHstW2WBbkRaf8kU5WtT9b6jmdDdzAhmtuPUOZC3-hhENfMCxPQVCxd1VdeVG8GeN7ilWs9NPs_7zrqq8npEPwtut8GT81LdEWrFnvvoJNrr_vPAXfFzzpT_mYMr8PBy-AdS4ZAI8wcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 8: PDF File Delivery via Email then Opened (Kill Chain)

**Purpose:** Correlate PDF attachments received via email with subsequent file creation on endpoints — traces the initial access vector (T1566.001). Join on SHA256 hash to link email delivery to endpoint activity.

**Severity:** Medium  
**MITRE:** T1566.001

**Tuning Notes:**
- Join is on SHA256 — requires both tables to have non-empty hashes
- Time window: email delivery to file creation within same 30d window
- May produce false positives for legitimate PDF attachments — prioritize correlation with anomalous network activity from queries 3-5

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Cross-table join on SHA256 with email data — too complex for CD rule format, use as manual hunting query."
-->

```kql
// Hunt: PDF delivered via email → landed on endpoint (initial access chain)
EmailAttachmentInfo
| where Timestamp > ago(30d)
| where FileName endswith ".pdf"
| where isnotempty(SHA256)
| project EmailTimestamp = Timestamp, NetworkMessageId, SenderFromAddress, 
    RecipientEmailAddress, FileName, SHA256, FileSize
| join kind=inner (
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where FileName endswith ".pdf"
    | where ActionType == "FileCreated"
    | where InitiatingProcessFileName in~ ("outlook.exe", "olk.exe", "msedge.exe", "chrome.exe")
    | where isnotempty(SHA256)
    | project FileTimestamp = Timestamp, DeviceName, FileName, FolderPath, SHA256,
        InitiatingProcessFileName, InitiatingProcessAccountName
) on SHA256
| project EmailTimestamp, FileTimestamp, DeviceName, SenderFromAddress, 
    RecipientEmailAddress, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessAccountName
| order by EmailTimestamp desc
```

---

### Query 9: PDF Open Followed by Outbound Network Connection (Behavioral Correlation)

**Purpose:** Correlates PDF file activity by Adobe Reader with subsequent outbound network connections from the **same process instance** within 5 minutes. This is the core behavioral pattern of the zero-day: open PDF → JS executes → RSS.addFeed() calls C2.

**Severity:** Medium  
**MITRE:** T1203, T1041

**Tuning Notes:**
- Joins on `DeviceId`, `InitiatingProcessId`, and `InitiatingProcessCreationTime` to ensure same process instance
- 5-minute time window — exploit should callback within seconds, but using generous window for network delays
- Filters to public IPs only (`RemoteIPType != "Private"`)
- May require increasing the time window for slow network environments

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Inner join across DeviceFileEvents and DeviceNetworkEvents with process correlation — too complex for CD. Use as hunting query, deploy queries 3-5 as CD rules instead."
-->

```kql
// Hunt: PDF opened in Adobe Reader → outbound network connection from same process
// Core behavioral pattern: open PDF → JS executes → RSS.addFeed() callbacks
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where FileName endswith ".pdf"
| where ActionType in ("FileCreated", "FileModified")
| project PDFTime = Timestamp, DeviceId, DeviceName, FileName, FolderPath,
    InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where InitiatingProcessFileName in~ (AdobeReaderProcesses)
    | where ActionType == "ConnectionSuccess"
    | where RemoteIPType != "Private"
    | project NetTime = Timestamp, DeviceId, RemoteIP, RemotePort, RemoteUrl,
        InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime
) on DeviceId, InitiatingProcessId, InitiatingProcessCreationTime
| where NetTime between (PDFTime .. (PDFTime + 5m))
| project PDFTime, NetTime, DeviceName, FileName, FolderPath,
    RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName
| order by PDFTime desc
```

---

### Query 10: Adobe Synchronizer User-Agent in Network Traffic

**Purpose:** The zero-day's `RSS.addFeed()` C2 callback uses the "Adobe Synchronizer" string in its User-Agent header. EXPMON specifically recommends monitoring for this. Check both `RemoteUrl` and `AdditionalFields` for this signature.

**Severity:** High  
**MITRE:** T1071.001

**Tuning Notes:**
- The `AdditionalFields` column in DeviceNetworkEvents sometimes contains HTTP headers
- This is a high-signal detection — "Adobe Synchronizer" in web traffic is rare in enterprise environments
- May also appear in proxy/firewall logs outside of MDE telemetry — check your web proxy

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Adobe Synchronizer user-agent detected in network traffic on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "The 'Adobe Synchronizer' user-agent is used by the RSS.addFeed() API in the Adobe Reader zero-day exploit. Investigate the destination IP/URL, identify which PDF triggered this, and check for data exfiltration."
adaptation_notes: "Straightforward single-table query. Add Timestamp, ReportId, DeviceId."
-->

```kql
// Hunt: "Adobe Synchronizer" user-agent in network traffic
// EXPMON recommendation: monitor all HTTP/HTTPS traffic with this UA string
// RSS.addFeed() uses this UA for C2 callbacks
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "Adobe Synchronizer" 
    or AdditionalFields has "Adobe Synchronizer"
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl,
    InitiatingProcessFileName, InitiatingProcessCommandLine, 
    AdditionalFields, ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVV227bMAz9FcIvbYE0lz1sQB4GGEmDGmg7o3GAAU0xKBZjc7WlTJLTeln-fVRiJ73uB5aHwJbEQ_KcI3oTKFFiMAxCqRcI01qludGKfqOBmUVzHmaoHJCCG3SP2jxAYsRySWnQCX5VaOoEnxyH93pwWSk3hPk7SPMAKo8lWizVYLk91lxx-MX3-PrbDRhMdVmiksKRVkMoGcJpA6Io4DJJ4p7_m7aR8EguB5eThVkI1hlS2Q7tdjrtCikniPL0zGe3h1NLRht9gpQRFyJ9sHM1xjWl2DR4seYiefEPPOZokMvN0PpafjgqkcG-gsj06SA_O565xVI7nJkCcmE_omCugH-cPJSSPKAoJoSFtP8I8ilWRv_E1EHC6a0T5aoDTcGsXKfJHcXtU6yN6xwr6uzTRswiMaUqi41O0doJFQ3Am60RCyCUvCLFu_vw1yX7BCtOFMm2mEiyI0xV4BhtamjlT7MvkhyBO9HnUtQn9pUsz1RoJcKP2Ntr681Dzj63Zo5Coum2_rErTImdwbj10Uy29ZHH8AbwZujCKEdOvdDsoaOE3PpbidoYsJQp4SqDXe5XFGhcQq744AY9c71ExyKifMf-oBVsNkdNt9sW-n_icmmQB4pK60hdk6oc2mD4ud8JSDk0a1Fc6srw0qDbb8iZ4hoNuZqZySnLW85GwmGmjV9ujBwqOdLKGV3wmZKcwQTTXBGnY8C7IBn0vzBsfxDcs4XbNlGGqS_bNsyfvKXy5MVYs_5NwqLeUf9SnTCOPN1-Yw9zu2P6ICfg06rQ5Lp8G9d-3GTcxe649G9qNwwhinuz26sOkOSEtKx5-lCaQzyesJUoy3gUyR2znR3x6U4RzzYPU8EpllSw5TyUJ9xjuHqMS1LUNHq3aVaTeuUtfS3SnKfA4XAk9xIGw01wuPbD4-OW5bKhtcifBGcq3N5v_wInd3xAYQYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 11: Adobe Reader Network Connection Summary (Baseline Audit)

**Purpose:** Establish a baseline of all Adobe Reader network activity — domains contacted, ports used, connection counts. Use this to identify anomalies that deviate from the expected Adobe infrastructure pattern.

**Severity:** Informational  
**MITRE:** T1071.001

**Tuning Notes:**
- Run this first to understand your environment's normal Adobe Reader behavior
- Results should show ONLY Adobe domains (*.adobe.io, *.adobe.com) and OCSP responders on ports 80/443
- Anything outside this pattern warrants investigation

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline/statistical query with summarize and dcount — not suitable for CD."
-->

```kql
// Baseline: Adobe Reader network connection inventory
// Use this to establish normal behavior and identify anomalies
let AdobeReaderProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeReaderProcesses)
| where ActionType in ("ConnectionSuccess", "ConnectionFound")
| summarize 
    ConnectionCount = count(),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Devices = make_set(DeviceName, 10)
    by RemoteUrl, RemoteIP, RemotePort
| order by ConnectionCount desc
```

---

### Query 12: CDC — Adobe Ecosystem File Activity Anomalies

**Purpose:** Leverages DeviceCustomFileEvents (CDC) to detect Adobe processes writing files to **unexpected locations**. The zero-day may stage collected data or received payloads in temp directories before exfiltration. CDC captures low-level file I/O invisible to standard DeviceFileEvents.

**Severity:** Medium  
**MITRE:** T1005, T1074.001

**Tuning Notes:**
- Normal CDC baseline for Adobe: `collab_low\etilqs_*` (SQLite temp), `GrowthSDK\`, `acrobat_sbx\NGL\`, `CRLogs\`, `AdobeGCData\`
- Legitimate INetCache downloads: `purchasedetection[1].txt`, `killswitch-cs-fw[1].txt` (Adobe feature flags)
- The exploit's data staging would create files with non-standard names outside these paths
- **Requires CDC (Custom Data Collection) to be enabled** — if table doesn't resolve, skip gracefully

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline-aware anomaly detection with allowlist exclusions and summarize — not suitable for CD."
-->

```kql
// CDC Hunt: Adobe processes writing to unexpected locations
// Normal paths: collab_low, GrowthSDK, acrobat_sbx, CRLogs, AdobeGCData
// Suspicious: anything outside these paths (exploit data staging)
let AdobeProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe", 
    "adobecollabsync.exe", "RdrCEF.exe"]);
let NormalAdobePaths = dynamic(["collab_low", "GrowthSDK", "Adobe\\Acrobat", 
    "Adobe\\ARM", "AcroCEF", "Acrobat DC", "AdobeGCData", "acrobat_sbx", 
    "CRLogs", "AdobeGCClient"]);
DeviceCustomFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeProcesses)
| where not(FolderPath has_any (NormalAdobePaths))
| where FileName !startswith "etilqs_"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

**Tuning query — view anomalies summarized by folder pattern:**

```kql
// CDC: Summarized view — Adobe file activity outside normal paths
let AdobeProcesses = dynamic(["AcroRd32.exe", "Acrobat.exe", 
    "adobecollabsync.exe", "RdrCEF.exe"]);
let NormalAdobePaths = dynamic(["collab_low", "GrowthSDK", "Adobe\\Acrobat", 
    "Adobe\\ARM", "AcroCEF", "Acrobat DC", "AdobeGCData", "acrobat_sbx", 
    "CRLogs", "AdobeGCClient"]);
DeviceCustomFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (AdobeProcesses)
| where not(FolderPath has_any (NormalAdobePaths))
| where FileName !startswith "etilqs_"
| summarize 
    FileCount = count(),
    UniqueFiles = dcount(FileName),
    SampleFiles = make_set(FileName, 5),
    SamplePaths = make_set(FolderPath, 5)
    by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1d)
| order by FileCount desc
```

---

### Query 13: CDC — AdobeCollabSync INetCache Downloads (RSS.addFeed Indicator)

**Purpose:** Specifically monitors `adobecollabsync.exe` writing to the Windows INetCache directory, which is the mechanism used by `RSS.addFeed()`. While legitimate Adobe feature-flag downloads exist here, unusual filenames or high volume may indicate exploit C2 response data being cached.

**Severity:** Medium  
**MITRE:** T1041, T1071.001

**Tuning Notes:**
- Known legitimate files: `purchasedetection[1].txt` (113 bytes), `killswitch-cs-fw[1].txt` (4 bytes)
- Exploit-related files would have different names and likely larger sizes
- Monitor for new/unusual filenames and SHA256 changes over time
- Parent process is normally `ADNotificationManager.exe`

<!-- cd-metadata
cd_ready: true
schedule: "3H"
category: "CommandAndControl"
title: "AdobeCollabSync INetCache download: {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Compare the downloaded file to known legitimate Adobe feature-flag files. Unusual filenames or sizes indicate C2 response data from the RSS.addFeed() exploit channel."
adaptation_notes: "Single table, straightforward filter. Add Timestamp, ReportId, DeviceId."
-->

```kql
// CDC Hunt: AdobeCollabSync writing to INetCache (RSS.addFeed downloads)
// Legitimate baseline: purchasedetection[1].txt (113B), killswitch-cs-fw[1].txt (4B)
// Suspicious: unfamiliar filenames, large file sizes, new SHA256 values
DeviceCustomFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "adobecollabsync.exe"
| where FolderPath has "INetCache"
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, FileSize,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, InitiatingProcessParentFileName,
    ReportId, DeviceId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 13 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2V224aSRCGX6U0VyCNCWN7dyOkXYkMaxkpiazAKhfGWjXdNUwnfZjtA3iWkGdP9WAOkWPlBcINoru6Dl_9VWwzwzRmo6yclLCIl8PiGsbCLrG0SrHlrDUcpu8xlIzXCBO7Mcoy4aH3YTYbMCFuEAVMjZCcBev6WZ79F9G1c3wM5PTVK0h-b6MJo2duN04GaVYQ7FmE7_yKQ7j-wpCrt7iiF5oFhCXzqKTBETTR8Zp-CQzIg7TmvngYhMcAvaK4etPP4bNUym9k4PUF9xfV5nh__WbvdhZ9I7m00Y8gmoppqSRzUEmFiY3PQTG3wu4AvPw_nRjcwOx2fPnb77BmKqJfmAmuJccy-mD1DZn-vUYT6PwLbGp0CFQq-pTgv1QD9vrwF7CV7V3V_ZPN1FCBLFG5c5aj98nRe0oC_vwKi4wlgrwj6IngAB9xkZ1e31gl0N2xUAMRIfsj1r1V4-wnYgRziu8D000O-6RThBwOsfIzR_lTlfvbGRWfLwzQ58VM8-dXpdWaGfGW-vXS6zHnlkTygoM75ojlMcLexwdsrAtTcShiKkh8LiqcoOdONgk1SXDWIJcVyVOpFrQl19Z5-AHJcz0GUuJHaUh__kybQjrCZ12bE3DJa5C-s9RICjTSa4ikQ1i2cCbiXn8AH-skHXWSbzcKUCEL0eFFpdjqpHXAR-kDpI7mpMfoI1MnMYJ1UMtVDWurIulCs5aU1Y0f0stGWRmgvASHvrHGU9IsMFhiKoynKsSAMDGFLsxlUGnyXx73Q04j2G4P9Hc7sIZ-n5Sz2x08_iL_U_KVQ1qQhrdT806aGNBno-L1MM-kCehol9za6OjsajB8gjrDNRKflohqFDLqA-2SAq-ISVre-wkbG1FaE5xVZKNlcDgnQEZSRHJ5n82L4XVBV_T9RzEYDovsgUaGuqE1GoFi3C1Qv3fY0NB1kA98CHC3AqlLnw2d_QRrsvUD-OdHHLsteqL3jFrlrO5if9fOI-XUdIMq8aS9QGwmWMm0NLrk77dPp_O2Sfp-R_Bp9RyNp-JGohJkuc1ure-WDpmdBJ3tqB1-7D3Sf1hwEXcPu2_PXkCWKAcAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 14: CDC — Full Adobe Ecosystem Temp File Baseline

**Purpose:** Comprehensive baseline of ALL file creation by Adobe Reader ecosystem processes via CDC telemetry. Run periodically to detect new file patterns that could indicate exploit activity, payload drops, or data staging.

**Severity:** Informational  
**MITRE:** T1005, T1074.001

**Tuning Notes:**
- Use this to build and maintain an up-to-date baseline
- Alert on new folder paths or process names not previously seen
- CDC only captures `FileCreated` in this environment — no read/modify visibility

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Baseline statistical query with summarize and make_set — not suitable for CD."
-->

```kql
// CDC Baseline: Full Adobe ecosystem file creation inventory
DeviceCustomFileEvents
| where Timestamp > ago(7d)
| where FileName has_any ("acrobat", "acro", "pdf", "reader", "adobe")
    or FolderPath has_any ("Acrobat", "Adobe", "AcroRd")
    or InitiatingProcessFileName has_any ("Acrobat", "AcroRd32", 
        "adobecollabsync", "adobegcclient", "adobearm", "acrodist", "RdrCEF")
| summarize 
    EventCount = count(),
    UniqueFiles = dcount(FileName),
    Devices = dcount(DeviceName),
    SampleFiles = make_set(FileName, 10),
    SamplePaths = make_set(FolderPath, 5)
    by InitiatingProcessFileName, ActionType
| order by EventCount desc
```

---

## AMSI Telemetry Gap — Not Adobe-Specific

### Background

Windows AMSI (Antimalware Scan Interface) is an **opt-in API** — applications must voluntarily call it before executing script content. Per [Microsoft's official documentation](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal), only these Windows-native components integrate with AMSI:

- **PowerShell** (scripts, interactive use, dynamic code evaluation)
- **Windows Script Host** (`wscript.exe`, `cscript.exe`)
- **Microsoft JScript/VBScript** (the Microsoft engine, not third-party JS runtimes)
- **Office VBA macros** (triggered on high-risk Win32/COM API calls)
- **UAC** (EXE, COM, MSI, ActiveX installation)

### What's NOT Covered

Every third-party JavaScript engine is invisible to AMSI because they don't call the API:

| Engine | Used By | AMSI? |
|--------|---------|-------|
| Adobe's JS engine (SpiderMonkey-derived) | Adobe Reader PDF scripting | ❌ |
| V8 | Chrome, Edge, Node.js, Electron apps | ❌ |
| SpiderMonkey | Firefox | ❌ |
| JavaScriptCore | Safari | ❌ |
| Any embedded Lua/Python/Ruby | Game mods, automation tools | ❌ |

This is a **well-known architectural limitation** in the security community — not specific to Adobe Reader. Any non-Microsoft script host is effectively an AMSI bypass.

### Impact on This Hunting Campaign

- `DeviceCustomScriptEvents` returns **zero results** for `AcroRd32.exe` / `Acrobat.exe` — confirmed in live testing
- The zero-day's obfuscated JavaScript (base64 decode → `util.readFileIntoStream()` → `RSS.addFeed()`) executes entirely within Adobe's JS engine, **never touching AMSI**
- This is exactly the attack pattern AMSI was designed to defeat (intercept after de-obfuscation, before execution) — but only works if the application has opted in
- **Do not interpret zero AMSI results as evidence the exploit did not execute**

### Why Adobe Reader Is Particularly Concerning

While the AMSI gap is industry-wide, Adobe Reader is an outsized risk because:

1. **Privileged JS APIs** — `util.readFileIntoStream()` reads local files, `RSS.addFeed()` makes network calls. These are not sandboxed
2. **Top phishing delivery vector** — PDFs are among the most common malicious email attachments
3. **Massive enterprise footprint** — deployed on most corporate endpoints
4. **Adobe could fix this** — the AMSI API is open; Adobe could call it before executing PDF JavaScript (like Microsoft does for VBA macros). They haven't

### Compensating Controls

Since AMSI cannot see Adobe Reader JavaScript, rely on these detections instead:

| Detection Layer | Queries | What It Catches |
|----------------|---------|-----------------|
| **Network behavioral** | Q3, Q4, Q5, Q10 | C2 callbacks from `RSS.addFeed()` — non-standard ports, non-Adobe domains, direct IPs, user-agent string |
| **Process behavioral** | Q7 | Post-RCE child process spawning (LOLBins, recon tools) |
| **File behavioral (CDC)** | Q12, Q13 | Data staging, anomalous INetCache downloads from `adobecollabsync.exe` |
| **IOC match** | Q1, Q2 | Known C2 IPs and malicious PDF hashes |
| **Kill chain correlation** | Q8, Q9 | Email delivery → endpoint, PDF open → network connection |

---

## Investigation Workflow

### Triage Priority

Run queries in this order for efficient threat hunting:

| Priority | Query | Rationale |
|----------|-------|-----------|
| **1** | Query 1 (Known C2 IPs) | Fastest — direct IOC match |
| **2** | Query 2 (Known PDF hashes) | File-based IOC match |
| **3** | Query 5 (Direct-IP connections) | High-fidelity behavioral — Adobe Reader never uses raw IPs |
| **4** | Query 3 (Non-standard ports) | Behavioral — C2 uses custom ports |
| **5** | Query 10 (Adobe Synchronizer UA) | Network signature from EXPMON guidance |
| **6** | Query 6 (NTLM/SMB leak) | Related vulnerability — credential theft |
| **7** | Query 7 (Child processes) | Post-exploitation indicator |
| **8** | Query 4 (Non-Adobe domains) | Broader behavioral net — more tuning needed |
| **9** | Query 9 (PDF→Network correlation) | Deep behavioral correlation |
| **10** | Query 13 (CDC INetCache downloads) | CDC-powered RSS.addFeed indicator |
| **11** | Query 12 (CDC file anomalies) | CDC-powered staging detection |
| **12** | Query 8 (Email→Endpoint chain) | Initial access tracing |
| **13** | Query 11 (Network baseline) | Environment awareness |
| **14** | Query 14 (CDC file baseline) | Environment awareness |

### If a Match Is Found

1. **Immediately isolate the device** via Defender for Endpoint
2. **Capture the PDF file** — preserve for forensic analysis and sample sharing
3. **Check process tree** — did Adobe Reader spawn any child processes? (Query 7)
4. **Trace network connections** — what data was sent to the C2? (Query 9)
5. **Reset credentials** — if NTLM leak detected (Query 6), reset user password immediately
6. **Check for lateral movement** — did the attacker move beyond the initial endpoint?
7. **Report the sample** — submit to EXPMON ([pub.expmon.com](https://pub.expmon.com)) and your threat intel team

### Issues with the Shared KQL

The user-shared query had several issues corrected in this campaign:

| Issue | Shared Query | Fix |
|-------|-------------|-----|
| Type mismatch | `RemotePort == "445"` (string) | `RemotePort == 445` (int) |
| Missing time filter | No `Timestamp` filter | Added `Timestamp > ago(30d)` |
| Scope too narrow | Only covers NTLM/SMB scenario | Added 13 queries covering full attack chain |
| Join key | `InitiatingProcessUniqueId` (new column) | Verified column exists; also provided `InitiatingProcessId` + `InitiatingProcessCreationTime` alternative for older schemas |
| Missing CDC | No DeviceCustomFileEvents coverage | Added 3 CDC-specific queries (12-14) for low-level file telemetry |
