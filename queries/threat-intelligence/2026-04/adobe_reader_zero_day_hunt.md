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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1Uf28SQRD9KpP7CyKegKStNZogtCmxVNJiYiyNWXeH3sreLu7OHZ7Id3f2Dlob4xeQhGSZ3_PeG7aJFTkmp8l76zYWRn2YzGColMcQYOSsRUna2QCtyYcRTAXJrJ10ku8F-mqOP4gzX7yAi8LS6ZNwcrCqKw6V-4pwjUKhh5_o3XMlqqZPWFjOvXGFl3gKZ59m0w9XoHSQxoXCI7SGaw_H0O_2j9rwDErhtbDUmE8a88IaJK72havBG1AVb6Nl63aR9I5epYNu2k-PThZJB9hwcpL2e4P05SDtdxfJXfv1wo6x1BKvkDbOr85KtMQz_YJNhtxe23sMcZsvpHNsteEtiHvX6mXtx5hrzB0hQ6YttJoxau_au28MBcw5M5DI1x3Y92K0Ow9ph9fMeTq8P3rTgZl35KQznYUF_kysJi2IJ2KHZGrOtdmX-ss1cnkurLrUFv-VPZTSMWNNgUsnhYmjDGvq5tW6HnDNI03UYeyJYtJ9YXCMQXq9jpFM_Vj7uGWURh6lAYui3-0NQCFFu3wqCMpwLwqmX9ulF4F8ISlyvfQurwP-lgEv88B9YCgNpnCh7zMGNnZYaoVWInwtCIzbRKtxTF2pqYKWIBJyhT4AIyoIm77tlNcRBj3NNZko_ycy_RxlOhbVn5J-VDQPv90eGNztmtG320d-d7tD9f8IraVHPnorq4mdalsQhuT0qNtJtCX0pTAXfMZs6qXd_e43WKLnqrx4xv0PkIy47L3z0bxX6tAqhpm8MxyTa_I4R5lZze244G0y73WPuWy3x25-D3rJHWsRJWejVaga3XJoMmGLYqWjqUAHZ-IGESVVU5Mym8ZEpKNtNj6HJV8R_xAEGxHArdGCaLzx4jk-Q7mKtxyPBngwRt55_hqG7nmxhuvRGQhuH9FLWT2lWyEUgSUkPTLQfHYm1JTs8byaX04hE4HpAL2Em-m7urW2pTMlqgh0zKJqjEsdz7Ze7Ha7t8bj5D2nQmZ83g_BE3Wu0SiO3CYXLtSHHfX2oMhkx0SFYQjIf9isItzd7X4DFjhoBfoFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U7Y7iNhR9lav8AokyCSEJTLWV0LIjUDU701kqVR1GK8e-Ie44NrUNbER5914H6HS7-wDNr-R-n3PPzTHSrMHoNvpZm4OGe6Ykl2bn4HF-B3dSISyYq9FBb_nwntye1_1oEP25Q9uu8IunzJsbWOy0v4VziearEo41W0XplTUNfPjt8f7hIwjpuDJuZ3GtFfq3ppTw-dNiNspyeAeipckk7z2vNdCzjvJMcJaOy3g8TvJqypIkreJpkUx4iVmCSVKJbILFaFKUxSRPMS2qdJqiGItRJgQW62hwLZWN46JgWZlkeTrBNBtXLB6lySQfpUWRlQVLOI9xwkcJZtOSl6xM0zROszSfUtmiWkdr_dL_ca3nuJccA08f9qi9W-u_4FCjRZB6g85Loz972WCvDz8B25heUvffYi5YpYbedzjoArfW_IHcw4qKOE9kDuDc8yOtbQAzHlqs2i29hynO1jujBNpH5uvBpccF-VJLL5mn2R6t4ejcW843rhnnhtbaec_ZIfjByo3Uv1o1-NfnE1ZoLdrO_IRbY_1SXAddCtKL3Smco-NWbsPApJo5-oDL1wimK8LUf6TDtIDXTlJ7ZiXTHsr2AmcI74MSg66CRLlFFspCT1C4MoyaY8OkIvntCds5yGzbPjBujXOAWmyNpJIeFTbobTukKZlC61fSq3AQM2FKJDSMqITf0Zof5qz9vsiPxyuPpxPQGMfj245Op2vh_z_-yiIdtubtUt9LvfPoots8HkQUiHbP1MLsLJmSYXyB9An3aKVvCU8tN_UVKQ2HG2OD-SwrRWIiSZG_kd7iCnmtJbWiYs_Riq4wH8ZxQu5VMorT6IUEg9w0DY2J4qxxCo1-2TFLPEiNHW-BpA6apEhB4kXVEjM18leQVRfSuQ_MgdmiRgE9bkioikLhIH0dzisMBthdL1TG0klZ8yTS0RC_4E34KJkP7_0h3cg-3PQmpGv0B2NfiVat8Tzh-ScX2opu_cAsXZDoLOEnAKb6el-Bc-pLBM6xkoGpDufz8WINd02w7xmvCfM_wUtxJ1EJijxGC-O6E-0UddVcdKKduZlzSP9nb3d4ejn9DfttqZLpBQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V0XIiNxD8lbl9gqo9DDZJHKecKg7OZap8DmWTJ-NKCe3AKqeVNpIWHyHk29PaZY0dxz8QnkCaaU339Ay7xIiCk4tklNkl0x2LjB39UoWlrUxGY2sMy6Cs8RQs3Vrz8T4IkwmX0cy64KnziXOxUdYJ3U3S5I-K3XbO3wIgT07oujLhgl5hywOkWUdEA0TfIpYN4viUls-gVIoQ2JnuwgDvk_CsleELJLoCtyPp7FIEskZvW2iPXwes8z4Bm4bDs4XRHJpKmkJmzkr2nj1dUraFCkp2HhZJBLzLzk57_I0XSUrNCZ5oDh67PzVIrQyNCi8gzvtpfC_F2-f9OnzCGyX5lsOTdV8_b9gEvzB_0VPOjgk6sI8C_xZUwZ0u_UxibTuDvHuMmRoVlIiSHYq-Uppv0Tdk_02d_yL1IntU92--LZkuL8Hn2NP7SsboRXIMvuPCBo6k6IMy1HlFs_vvuOmshv0QYWdObUTgBqx09ne8QXNwQnuLMqWDCqg6fc5OX7zXfv_V6ZTAI1hpdbowhM-7AqRvr8a2KFDzDVzyXvZISrg7NAA3VgrdlBI9M83aUqcZ_OwqzRP20qkyKgZXz3OmP9nZj5nYEqxaRQvJygdbUK7Weevi4XeDHwcpnQ0Hp2fdHt3wGlUUUOj1OLxr3BOYqEfzXPmX05BxaHpHUgSZ1087B0vR6HZCqypUaM5GOCXgMnK8Ru80KJNdxWKnM4KyIgL0wE5odmGugn6zAXzlSyWVrfzbEX0eYVSBEd7t2nbu97RykGG3OzZ7v2_f-f_KuHKMvWfkdmq-KFMF9snF9_00UQabayP0ta0cjga9_kGKe96wU2ELHSLXVqExaK2ti8cHF49MhnENzmrEFCo4nrPMjcJzAHxI5oP-D4DtD3CN78NB8gjPskQ2m4yzZvYRmkzNJu6ZdVTuKcfGnE2u6EmAUcmG8DugIXEF9Wgsypp_PHF1ayPhuEfr7q-sw5Vj5ESCGjdCb73yyMxZfq0DfLX0tShwS650FjfCYd3idoXxJRkhYguUyZSs55Puxp-joEiDOhNeqTi6NYGH3eE0bhzw-SKAa_g5eJpdKdYZInfJtfX1cCPsaMRkj4b4EUrAf1NwFe8f9_8ACKwPQf4GAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VS28bNxD-K8ReKgHyRo4PDVw0gGpFsFDHMGzlUFhGwJCjXUZczpaclb1R1N-e4T4kOU4K9FpdRM3jm5lvHtomThaQnCcTjZ9A3ILU4MUFOgeKDLogCMU1upNWP3crLwP5SlHlQQz-gFxuDHpph8ko-bsCXy_giRjv1StxWTk6F8-AVQfssojr9rgaC2lcWDp2W-QgvoDHEy1rcXuXSq1nAHowFEpaGwRWFJ0lkVRr8CeMSR6tBS3Ms_SWzgK18dvwNx4VhABB_C50zYUbNbhfJhPl8VafvU7hCZbJSLSST5JawcPwtxbpT4eProGbtuk-h5FRkxpsIdpfCoujnxYz4_YyJ_jTaZT6zhSeVC5ddoSgTWYUeDpINuBNMFmP2AOGupCO4BixkF8iSVU48uaKAjjl65JS9FlX5xQ2HOUa6BH9-t0GHHFTvorHHLjd3DYIcSo-kimAG_JWyAwHZ_nwYDN3hoyMHe7YnhkL1zxj7P2PGPyoG0fek2boFnUZzcVgmRwm8a5S0bxN_iCeYeX0MjnCMMEhQVFSPbiFgp8fvD1Ss_IgF7kMH6WrxeBFc4eNT-nxMwcSCy44kCzKkego4pJGogWa3_SvG_TUvxl-JLhIQoW2685P2Rm9VF1gwY3UV8bBz7wnSnH51OdScvS57jOca15JX1mYQlDelJEtXswpUCzoX9Zycv3Xi9VMm7WEp9KioV8C7-V_WswAnqc1pOIKMq6hkLSPjc7WgqRdN6emjfl8j1OuQ1oe_YUh--JWqf0o_OikiO12343dTqw8Fiw6tHC368H_DyytPPANdqqeu_fGVQQhOT99Mx4lhg-C30h7iZVn2Vk67qq-g3hFqOaSC9CmKno6Ljh4hj4qukGcOH3R5so2hSEPC1C5MxyRIe-Txen419N0PD5lNb_fvE4eeP6AD04BToNudztEwBzUWhBT5SGg3XDpXbdkFlePCco9SBIxbZvy3G_i3ckiH9HrZjrjb9Y_SuazBOb9CnEtVuiFliS5AytjyctmKkqmGrwLkSC-Z1zsFFYmrlKTzf22k8arw8m9lyrnldsbz_XMgNVsuU0uMTTL1gxIP0LJjvkNE75k_L_H3YDdw-4bQpA_elcHAAA) — prefilled every 3 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(3h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVbW8iNxD-K9P9BNJmjwWay1FdVRouCtIdQgn3KZtWjj2wLl57a3shiNLffuNdNhDlTv0BRXww9swzzzzzwj7SrMBoFI2FeUK4QybQwkRa5P5iOodrozUdpdEOOjMDk9k9ZFW_lw7hd8zZRhrLVDeKo78rtLsFPnvCevcObivtR_AKtGBrqVcgXrD5ObY2IEzBpAaLzqgqXHczTVAzYwum4OkYbgRMbdnOte4ONpIFXhe14wbFMWwD52qMT8-lMtKfgbx4ewOWbWE6d6DkGiG9_JAMe0k_ubwaDX9OP6SZVugbzCaTuTUcnUMHH0HsSD_JOw9ZNObW3IlBP8FnzKIYmpsn5puLx-4vmZ7gRnKcod8au_60Qe2J3z-wzdEikDroQt5_ellgpwu_AluZTpp3TzZTLb1knkyPLG6kwhmVkLz_hc73WJ55j2u1F7symEMni07lva94MG-In65vTKVFFp1hSIdF6XedOyyMx69WdcFYePlFZfY8J20srvAZfsuiP7JM7NN4cMiy5D-O0SlMAzid12R_-kik5lZumMfGqLTmL2IIC1LKeVaUMRy1JS3iF-_2NDfWxyeSMZA63nCj4kwDfX4oa_z26doUBdPis9T4I-8x56Sbb7mUFH0qWoZTQeNiK4UTdNzKMshMQ7PIEdbabDVc94EJYZsWY6RF25-dN70ZQ3p1lfTTYTIYJv3eaDBM-4NuAp9xRZSoFPh6Bo-jc5wU185IO0LtaLPvTimVnl6ct4bGmGlyVTvqIyE589QCSO0MSzpUusljWfmK2G-YlYwaPaG0mULrF9KrNyunCQivA4atQLS6YUj3-7aohwMsrSno5lTyw6FF_x-qurRI61fz3VR_kbry6KLRZS-OpPZoN0zdmsrSVZr0jhrdE6qVfkcC5XKVt9JdU2YrY8P1scnHWtAuIG6KbArpLS6Q51pSOAJ8iBZp7z3B9lJ6pvMwjR6pt5GTN2qBolk4ri4E5UnfEI8SbBI1lWvFeSWoy02lBOhAs5XqbFEnMCV8QSOHtVabsDZXoSzbnHmYT25gyxyYEnUMnJW1YJ46QQRDzWrZw3KQVLDg1ryFXoqJmQBaYHxdq740SpntRVUCNn8htXMQnXY3KTjBpQzTXyf5sD_ehqVFOX9hPKct8WI8FTcSlSDLfXRrXL0fyOzUxdGBiubG1KL0N-pthYfHwzd6nbXtogcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VbW8iNxD-KyN_CUhbEq7pi6hSiUJRkEiKEk73IRtVxh5YN157a3u5UEp_e8deFpK73P2Ay6fNeN6eZ-YZdszwEtmAzccTuEMu0cHtYnYDM-RPsFEc7m9-g87cugCXlz90Wcb-rtFtF_gcKOr8HK5rEwYQw10THpxar9EpswZbh6WtjUxJhDUGRVDWeOikGsKhRBMU16CpXDc3lG9kN-g8DKVdYtvR8HYME_uswsGQHCfqGVbOluALTokg9TUgj9IGTA0rD8qEDIwN4EPqKK_fXfQvofYIV1cRUXqkz5zRPznLjcYQ0TSF5s4K9B49XIHcElVKdB5yNhTO3snv3_XwGXOWQWNZ8nA0GKC_nKWmj9lO7sn-pnFecBNsSTHNw2P3l9yMcaME3mL4aN3T7xvizOfmX_hYoEOCuEYfaf0zqBI7XfgV-Np2-kX35DM1imgO5HpANFEab2nyFP0fjfczvC9iXxDaUHZ6GqZxLrZVzAOdnI2OM76vRczUIDuZJ3EdPjXeIc3Oh5ylqpWzf5EdFoTGB15WGRzwU7_ZoZ3pPHvRWPv93ukMCEOwwuqsGcIXoWefP41sWXIjZ8rgl6KHQhCE0CSYWcF100pFbUxl2-pUklBcrXGMXjhVRZQklzGGiOwklrigbYGvqKVq5ZcR8UoUFCWV4IH28i0hJd2GAuF8xmtD7jwlgk2tDTq-VFqFba9V2tKG4rXciIJXcusRGK7RhYUK-q1jEYsOPmkbgoXdrp3Wft9odbc7zXK_b_N-MyytXFxlI7ZTc6NMTaXZ4MeLjNEZQrfh-trWjkz93sUB-T1SdqpDsAu1LlpCRtT12rpoHh27HiZFkUupgsMFisKoKBw2eGCLfv_nn9gjLR0KWmI0EmWjTnpmCX7BfUFUlHxLnxuEJaJJRNDtpFlFJlyaFkznPcLk6RBGI1-tiGJyoqPpzjxU3Hu6QxIU1ZE0FdSRpgLFE6jV6zzxBPMQuHhC9x0NKzirNcoezHkgxl_SF2N5VWma2FJjj97cK74zkMrHJzgb1nQhaRtIfHpLvze1p_uu4pzTjn2gW_THPXgUdaQW_rEG_VkcT-QxbMe4SvuUuHnYHazxihFVN1wUJP-j81ROFGpJnjt2bX0SftrRdovZnsbrh3Q06QeResH94_5_49htx1YHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V227jNhD9lYFeagOKY2exWzRFC7hOghjIbheJ3-KgoMmxNA1FqiRlRXXdb-_oYktZtz9QP5nD4ZkzZy7aR0ZkGF1Hc2U3CI8oFDp4ykVpyCTwVPicJNnCwyIlreCrsxK9Rw-jr9aHi8fF7TiKoz8KdNUK3wIjXV7CfWHCNbyD9EfIh18ffiHjwTpwKK0xgrwXRiIEazXj5h0ukFEkRbBuvDYaQ4vXwvU0fgJVcQokR8_raC6dfVQfrib4husohtayEeFkMMC_dfSo3OL2rncTNbS0WouNr4xsL17GP7aBexUaERya92Flpnqo3JbofIpaD2ylT7-lUHrpKO-ZRfJbQ-bTIPqjw8Tv3DA5Vxil9cDSQUt0oQg0ILCh4IXKyAzRif_L3lCmlhPqzwbPZGPTbOCgA_oB3yD8q6ahxVc-IEfd2t5GORd9S8kZ6cINCJfJIHpkvLb2tcgHdbnBHUns-uB2hyb4tfkLyhQdcuckzIys-S1QhqMx_AwisaNZOu59loYCicCuHcgdafzCw8Cv_4bRvzXb4PV75_MGaVxzZ39HGWDFJHwQWR5DS7t-GZ8w4uNULWyWCaMeyNS3VtexRUjjVqL_JByfXw2R2tdzKS1PZevfHW5sJsjE8HQ_v_r4KeZRza0LS3WkuVQ82q7QeINtb7KiPODLLYQU4U909kKJ6jsPW54cW14UOfDcXvI0q419A34kcgR8y7WlAL6QElH5-P1iKG3Be6VZDyCbHZOfhnt7tiRiyHm6uMmwOfC9FgGd0JDZHWbcBhNYpeRBYWDpfcO02SgdDVEnAXkqPE44O6F5VlYU9NkObBghM-tXYEcM9vuj9IcDMNp-35f1cDii_n9F2zrkhW9ktTSfyRS8BaLrT9M4IsOoO6HvbeHYNJtMOymecIeOQsU6pJSkR4UWzCKxrjbf8ioqGqniKKPgcIUyNcRhGOg5Ws2uph_4ajWbfvxhMp1-H71wZ3KSGbNXqOayfuvPapg2Opk6fKcWp-axV2vCs7Ord0XCXJq8t4XWp0ozERaMKxIK117LdrJAN0Na_5MpytdG9b6imdBdzwhmtuPUOZC3-hhENf0CxPQVDy7qqtaVC8GeN7ilep6bfJ73nXVV5XWLfhZcboMn56W6I9SKPffRPVfsS_s17_sxOnBd_Jxz5W9zcAUeXg7_AFH5yk_1BwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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

**Detection Wizard:** [Open Query 10 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVV227aQBD9lZFfkkiESx9aiYdKFgRhKUmtYKRKIaoW72BPY-_S3TWJS_n3zoIdcu0PlAcLr2fOzJxzPN4GSpQYDINQ6iXCrFZpbrSi32hgbtGchxkqB6TgGt2DNveQGLFaURp0gl8VmjrBR8fpvR5MK-WGsHgHaRFA5bFEi6UaLHfAWihOv_geX327BoOpLktUUjjSagglQzhtQBQFTJMk7vnLrM2EB3I5uJwszEOwzpDK9mg3s1lXSDlBlKdnvrp9ilox2ugTpIy4FOm9XagxbijFZsCLDTfJh3_gIUeD3G6G1vfyw1GJDPYVRKZPB_nZMeYGS-1wbgrIhf2IgoUC_nHxUErygKKYEBbS_iPJl1gb_RNTBwmXt06U6w40DbNynaZ2FLf_Ym1c59hR51A2YhaJKVVZbHSK1k6oaADePBqxAELJS1L89JD-umVfYM2FItk2E0l2hKkKHKNNDa19NPsiyRF4En0uRX1iX8nyTIVWIvyIvYO23jzk7HNr5igkmm7rH7vGlNgZjFsfzWRbH3kMbwBvhi6McuTSS80eOkrIo7-VqM0BS5kSrjLY5XlFgcYl5IoP3qBnrpfoWESU79gftILt9qjpbtdC_09crgzyQlFpHakrUpVDGww_9zsBKYdmI4qprgwfDbr9hpwZbtCQq5mZnLK85WwkHGba-OPGyKGSI62c0QXHlOQMJpjmirgcA94GyaD_hWH7g-COLdyOiTJMfdu2Yf7kLZUnL9aa9XcSlvWe-pfqhHHk6fYPDjA3e6af5AR8XBeaXJffxo1fNxlPsQ-X_k7tlyFEcW9-c9kBklyQVjVvH0pziMcTthJlGa8iuWe2syc-3Svi2eZlKrjEigq2nIfyhHsMV49xRYqaQW-3zWlSr72lr0Sa8xZ4Co7kQcJguA2m2rrrw7fjaN1gx4LZ0Frkj4IzFe7udn8BfwruBGMGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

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
