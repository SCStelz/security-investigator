# RemoteAxiom (Hazel Sandstorm) — OneDrive Updater DLL Side-Loading and Cloudflare Workers C2 Hunts

**Created:** 2026-12-09  
**Source date:** 2026-12-03  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceNetworkEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceFileCertificateInfo, DeviceEvents, AlertInfo, AlertEvidence  
**Keywords:** RemoteAxiom, Hazel Sandstorm, APT34, OilRig, OneDriveStandaloneUpdater.exe, DLL side-loading, cldapi.dll, Moklam.dll, Cloudflare Workers, workers.dev, serverless C2, in-process PowerShell, PowerShellCommand, C# .NET backdoor, Costura.Fody, XOR Base64 C2, polling cadence, ingress tool transfer, SensitiveFileRead, FileOriginUrl, Olkahama  
**MITRE:** T1574.001, T1036.005, T1583.007, T1071.001, T1059.001, T1105, T1005, T1041, T1001.003, T1132.001  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Tool Profile: RemoteAxiom* (Defender TI tool profile; catalog entry created 2026-12-03, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the profile's own hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

**RemoteAxiom** is a C#/.NET remote-access backdoor that Microsoft attributes to **Hazel Sandstorm**, an Iranian intelligence-linked actor umbrella, observed since July 2026 against Middle Eastern telecommunications, hospitality and government organizations. It is assessed to side-load through the legitimate Microsoft-signed `OneDriveStandaloneUpdater.exe`, masquerading as `cldapi.dll` or shipping as `Moklam.dll`, and then runs inside the trusted updater process. The backdoor executes PowerShell in-process (no child `powershell.exe`), uploads operator-selected local files, writes downloaded bytes to operator-chosen paths, and talks HTTPS to three hard-coded **Cloudflare Workers** (`*.workers.dev`) hosts with XOR/Base64-wrapped control messages and a roughly 310–350 second jittered polling loop. Initial delivery has not been observed and DLL side-loading is assessed rather than confirmed.

Because the profile gives only two hashes, three domains and two filenames (plus one implant string marker usable only in memory), durable coverage here is **behavioral**: trusted-signed hosts loading untrusted DLLs from user-writable paths, a non-browser process polling `workers.dev` on a fixed cadence, executable payloads written with a `workers.dev` origin, sensitive-file reads followed by `workers.dev` contact, and PowerShell runtime activity inside non-interpreter applications — plus a retrospective indicator sweep and a pivot on the Microsoft alerts the source names.

### TTP Summary

| Capability | TTP |
|---|---|
| Resource development | Hard-coded Cloudflare Workers subdomains used as C2 (T1583.007) — Query 1 |
| Detection pivot | Microsoft alerts named in the source (Hazel Sandstorm actor activity, suspicious DLL load) — Query 2 |
| Execution / stealth | `OneDriveStandaloneUpdater.exe` side-loads `cldapi.dll` / `Moklam.dll` outside Windows system folders (T1574.001, T1036.005) — Query 3 |
| Execution / stealth | Untrusted DLL loaded from a user-writable path by a trusted-signed process (T1574.001) — Query 4 |
| Command and control | Trusted-host DLL activation followed by `workers.dev` contact from the same process (T1574.001, T1071.001) — Query 5 |
| Command and control | Non-browser process polls the same `workers.dev` host at ~5-minute cadence (T1071.001) — Query 6 |
| Command and control | Executable/script payload created with a `workers.dev` origin by a non-browser process (T1105) — Query 7 |
| Collection / exfiltration | Monitored sensitive-file read plus same-process `workers.dev` contact (T1005, T1041) — Query 8 |
| Execution | PowerShell runtime activity hosted by a trusted non-interpreter application (T1059.001) — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Filename-only indicators** | `cldapi.dll` is a legitimate Windows DLL and `Moklam.dll` is only a filename; Queries 1 and 3 exclude Windows system folders and Query 3 adds signer/trust context. Always corroborate with hash, path, signer or the loading process. |
| **In-process PowerShell leaves no child process** | RemoteAxiom runs PowerShell inside the updater, so `DeviceProcessEvents` shows no `powershell.exe`. Query 9 keys on `DeviceEvents` `PowerShellCommand` records whose initiating process is not a standard interpreter. |
| **DLL trust needs certificate records** | Queries 4, 5 and 9 join `DeviceFileCertificateInfo` records that must exist within 6 hours before the event. Certificate records are not emitted for every module, so a clean result is partial coverage, not proof. |
| **Image-load telemetry is not exhaustive** | `DeviceImageLoadEvents` does not necessarily record every module load; a clean result for Queries 3 to 5 does not prove no side-load occurred. |
| **Legitimate `workers.dev` use** | Developers and SaaS products use Cloudflare Workers. Queries 6 to 8 exclude browsers and document where to add approved client hashes; confirm the process and folder before escalating. |
| **Source attribution inconsistency** | The source consistently attributes RemoteAxiom to Hazel Sandstorm, but one recommendation sentence names Obsidian Sandstorm. Treat attribution as Hazel Sandstorm and verify before reusing it externally. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published RemoteAxiom indicator sweep](#query-1-published-remoteaxiom-indicator-sweep) | Investigation | `DeviceFileEvents` + multi |
| 2 | [Microsoft alerts named in the RemoteAxiom profile](#query-2-microsoft-alerts-named-in-the-remoteaxiom-profile) | Detection | `AlertInfo` |
| 3 | [OneDrive updater side-loads a RemoteAxiom DLL name or an untrusted DLL](#query-3-onedrive-updater-side-loads-a-remoteaxiom-dll-name-or-an-untrusted-dll) | Investigation | `DeviceFileCertificateInfo` + `DeviceImageLoadEvents` |
| 4 | [Untrusted DLL loaded from a user-writable path by a trusted-signed ...](#query-4-untrusted-dll-loaded-from-a-user-writable-path-by-a-trusted-signed-process) | Investigation | `DeviceFileCertificateInfo` + `DeviceImageLoadEvents` |
| 5 | [Untrusted DLL activation followed by serverless contact from the sa...](#query-5-untrusted-dll-activation-followed-by-serverless-contact-from-the-same-process) | Investigation | `DeviceFileCertificateInfo` + `DeviceImageLoadEvents` |
| 6 | [Non-browser process polling a workers.dev host at a five-minute cad...](#query-6-non-browser-process-polling-a-workersdev-host-at-a-five-minute-cadence) | Investigation | `DeviceNetworkEvents` |
| 7 | [Executable or script payload created from a workers.dev origin](#query-7-executable-or-script-payload-created-from-a-workersdev-origin) | Investigation | `DeviceFileEvents` + `DeviceNetworkEvents` |
| 8 | [Sensitive-file read with same-process workers.dev contact](#query-8-sensitive-file-read-with-same-process-workersdev-contact) | Investigation | `DeviceEvents` + `DeviceNetworkEvents` |
| 9 | [PowerShell runtime activity hosted by a trusted non-interpreter app...](#query-9-powershell-runtime-activity-hosted-by-a-trusted-non-interpreter-application) | Investigation | `DeviceEvents` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Tool Profile: RemoteAxiom*, transcribed from the Perception Threat Intelligence report for the catalog record (Indicators section); the original public source was not supplied, so values were not re-checked against a public page. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to the Sentinel Data Lake for more than 30 days.

| Type | Value | Context |
|---|---|---|
| Domain | `shop[.]aliceyoung666[.]workers[.]dev` | Hard-coded Cloudflare Workers C2 host |
| Domain | `alt-phoneshop[.]john1899cage[.]workers[.]dev` | Hard-coded Cloudflare Workers C2 host |
| Domain | `fancy-frog-7d1d[.]kamara1919[.]workers[.]dev` | Hard-coded Cloudflare Workers C2 host |
| SHA-256 | `F40B09853D3DB1337F7F0EF23908AE5EBA6A37490C28041C3FB49DA7CD8036AE` | RemoteAxiom `cldapi.dll` variant |
| SHA-256 | `13A5FAA350E7166ABB74AC6D3ECCFE47DDC57F9F92DAF779E446A0081A87D876` | RemoteAxiom `Moklam.dll` variant |
| File name | `cldapi.dll` | Masquerades as the legitimate Microsoft Cloud API DLL (legitimate system copies exist; require path, signer or hash corroboration) |
| File name | `Moklam.dll` | Alternate RemoteAxiom filename (validate hash and loading context) |
| String marker | `Olkahama` | Literal suffix in the implant's victim-identification session token; useful for memory or decoded C2 analysis only, not a telemetry hunt |

Behavioral pivots that are **not** indicators: the product-like URL path template used for login/polling/upload/download, the XOR/Base64 control-message encoding, and the legitimate `OneDriveStandaloneUpdater.exe` host process (no malicious executable hash is supplied).

---

## Query 1: Published RemoteAxiom indicator sweep

**Purpose:** Retrospective sweep for the three RemoteAxiom Cloudflare Workers C2 hosts and the two published DLL hashes, plus the `Moklam.dll` filename and `cldapi.dll` outside the Windows system folders, across network, file and image-load telemetry. A clean result is the expected outcome; any hit is a published RemoteAxiom indicator.  
**Severity:** High  
**MITRE:** T1583.007, T1574.001, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "RemoteAxiom indicator observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A published RemoteAxiom C2 host, DLL hash or masquerading DLL name was observed. Isolate the device, preserve the DLL and process memory, review OneDriveStandaloneUpdater.exe image loads and outbound workers.dev traffic (Queries 3 to 8), and scope the indicators fleet-wide."
adaptation_notes: "Multi-table union, so scheduled 1H rather than NRT. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the match logic was proven with a synthetic datatable positive/negative for each indicator type. The filename-only branches (Moklam.dll, cldapi.dll outside system folders) are contextual and can match benign files; hash and domain matches are high confidence."
-->

```kql
let C2Domains = dynamic(["shop.aliceyoung666.workers.dev", "alt-phoneshop.john1899cage.workers.dev", "fancy-frog-7d1d.kamara1919.workers.dev"]);
let FileHashes = dynamic(["13a5faa350e7166abb74ac6d3eccfe47ddc57f9f92daf779e446a0081a87d876", "f40b09853d3db1337f7f0ef23908ae5eba6a37490c28041c3fb49da7cd8036ae"]);
let SystemFolder = @"(?i)^[a-z]:\\windows\\(system32|syswow64|winsxs)\\";
union isfuzzy=true
    (DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where RemoteUrl has_any (C2Domains)
    | extend Source = "Network", Indicator = RemoteUrl),
    (DeviceFileEvents
    | where Timestamp > ago(30d)
    | where SHA256 in~ (FileHashes) or FileName =~ "moklam.dll" or (FileName =~ "cldapi.dll" and not(FolderPath matches regex SystemFolder))
    | extend Source = "File", Indicator = iff(SHA256 in~ (FileHashes), SHA256, FileName)),
    (DeviceImageLoadEvents
    | where Timestamp > ago(30d)
    | where SHA256 in~ (FileHashes) or FileName =~ "moklam.dll" or (FileName =~ "cldapi.dll" and not(FolderPath matches regex SystemFolder))
    | extend Source = "Image load", Indicator = iff(SHA256 in~ (FileHashes), SHA256, FileName))
| project Timestamp, ReportId, DeviceId, DeviceName, Source, ActionType, Indicator, FolderPath, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WW2_bNhT-K4SebEAxpMiW7BTZZiQLEiBpsyZFH-KsoMkjiw1FaiTlSy797TuUHOWytC_d0zADARidC8_5vsOPvAsULSHYC87ruRS2AE4-QqkdTNdCl0QoLhh12hC7AqiCMPirBrO5hLXDGAmOHOwe6pIKZck-4RtMJljvahbYQlcDKgWDja7VIk3TwUqbGzB2wGE5C0IyC6h0O1WhFTTOX3Wh4vFkwugC_umbU8U2O7nRi52Mx3xwQ0tqaDyJJy99r_vvZsrXdSQkHFNs6FVhcUJHOaXJKIIsTlM6n2dDylKeAGM5DDPO2SjLJ_lkl9M8yyYwHKY0isYxHWd8nKXbcobRPJqMRwlP-DxOkizP8gjy3WQSjSmMYE5TmmTDScR2x9EwZkk-H044zRgfR0lK4VmhFxvroDzSkoPBUn-bBb1fRf_PK7pze703w98KSdAr65c92zgnu_e4WOlVOrxHq13bvrfOAkxZK6EVETavb283-87UMFMEf71DWCIb78F5vH5fgnK2tdyTVQEGkOsFWIfRX5woodcnvxC60L246L_0a-fjk5GkoPYLVRvS64agc8UBAcXJha4NA2xrFmx39viddFO1_5StH74o1PP3M1VeHE93Rym6fyO9p1noE9zU__sep57sf8O6Sn0jaTngUs4Cb-29NDPJaSW2ZootKe16LVvn1BWkpI75ITOwgPULMvs_AMPv8RoJkee971QdbtsJu9r7r-A6KfHYnGrK_7uYNS0SiT3-JHIzdU8qo78Cc-QSAbGOllWIk1hp4054SLaQdisfFm5LCcmUeSgvNxU8qwLzd_35z8IJ6hD3c6MZWPu4-VumH8VNGUP5dD4UtdfUEg7BMiMqXwIq8EdwRtsKOxFLaDWa5IiJKwD_DMALNT-Quua5pEj151Y0Ub5Joa2zDU1N1EqTqrsLDk9P_SlHJENSydo2Lmcd-yTHvvwF0oQ_0U507azg0Lh_bvWLtNqF5fl-MR9lWLolqtWFsMnV5BGe6B1PNHEgocQeNwMyxfxAFQ6NraVDhWuSw9o3j5XijkyX8I54QSpE40CfdfLmrTZAUKkE4y6Fk9Dg-dbdp-cWzNJvosjd3dNMPDw8xv_Pyr_MSm4AXxp455-oM6FqBzbYS6MwEMohFVQe42HET_Eg2jJwAUswwm0Q_kIsikdiDqiDhTb-84EuS2xkqviBVkiQRJ9SOAOXwAolcDtMeBVcxqNxMoiiDM24zoa4jps13ty4HgXXeBIB2ypRoIC3coChwfQ7jW3ZDDvevGSW1PqnFOV42BtDQ9iK2m7aBuTEaon1N5DyZuqQb0Tam5uPPs5zU7VqQUrc1WxCZGMpYEU-KDg0OIIXDp2oxJfWp4pjQjOANbSENnrazhlyNUex4eTZg4o4Q_NcMNL7A4sVqNkJcZqMUVd9iGW6aivpyLMklwBuZ4WD5onE2whZOYRceG1rgLq62371Goq4nVFWCAWd8wk_EiA5et4Fj1KMbt3yAcfATq0FfIP6B87D9cPfKHp-OccKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is a published RemoteAxiom indicator; isolate the device and scope the indicator fleet-wide.

---

## Query 2: Microsoft alerts named in the RemoteAxiom profile

**Purpose:** Surfaces Defender alerts whose titles match the detections the source profile lists for this activity ("Hazel Sandstorm Actor Activity Detected", "Suspicious DLL loaded", "An executable file loaded an unexpected DLL file") together with the affected devices. The latter two can fire on unrelated activity, so treat them as leads and corroborate with Queries 3 to 8. A clean result means none of those alerts fired.  
**Severity:** Medium  
**MITRE:** T1574.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Alert pivot over AlertInfo/AlertEvidence, not a detection candidate (alerts are already first-party detections and the output has no device entity columns in the required shape). Executed in Advanced Hunting; the title match was proven with a synthetic datatable positive/negative. Alert titles can change as Microsoft renames detections; refresh from the current profile."
-->

```kql
let AlertTitles = dynamic(["Hazel Sandstorm Actor Activity Detected", "Suspicious DLL loaded", "An executable file loaded an unexpected DLL file"]);
AlertInfo
| where Timestamp > ago(30d)
| where Title has_any (AlertTitles)
| join kind=leftouter (AlertEvidence | where Timestamp > ago(30d) | where EntityType == "Machine" | summarize Devices = make_set(DeviceName, 10) by AlertId) on AlertId
| project Timestamp, AlertId, Title, Severity, Category, ServiceSource, DetectionSource, Devices
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit is a Microsoft alert named in the profile; open the alert and pivot to Queries 3 to 8 on the same device.

---

## Query 3: OneDrive updater side-loads a RemoteAxiom DLL name or an untrusted DLL

**Purpose:** Detects the assessed RemoteAxiom delivery mechanism: `cldapi.dll` or `Moklam.dll` loaded from outside the Windows system folders, or any DLL loaded by `OneDriveStandaloneUpdater.exe` from outside the Windows folder that lacks a trusted Microsoft signature. A legitimate host signature does not establish that the loaded DLL is legitimate. A clean result is the expected outcome.  
**Severity:** High  
**MITRE:** T1574.001, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Suspicious DLL loaded by the OneDrive updater on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A RemoteAxiom-style DLL was loaded by, or in the manner of, the OneDrive standalone updater. Validate the DLL hash, signer and folder, check Query 1 for published hashes and Queries 5 to 7 for workers.dev contact from the same process, and isolate the device if the DLL is untrusted."
adaptation_notes: "Join with DeviceFileCertificateInfo, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Source query from the Microsoft profile, adapted to resolve certificate data per SHA1 before joining. Executed in Advanced Hunting and the predicate logic was proven with a synthetic datatable positive/negative. The updater branch depends on the sensor recording the updater's image loads; that coverage is not guaranteed."
-->

```kql
let SystemFolder = @"(?i)^[a-z]:\\windows\\(system32|syswow64|winsxs)\\";
let WindowsFolder = @"(?i)^[a-z]:\\windows\\";
let Certs = DeviceFileCertificateInfo
    | where Timestamp > ago(30d)
    | where isnotempty(SHA1)
    | summarize arg_max(Timestamp, IsSigned, IsTrusted, Signer) by SHA1;
DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where ActionType == "ImageLoaded"
| where (FileName in~ ("cldapi.dll", "moklam.dll") and not(FolderPath matches regex SystemFolder))
    or (InitiatingProcessFileName =~ "OneDriveStandaloneUpdater.exe" and not(FolderPath matches regex WindowsFolder))
| join kind=leftouter Certs on SHA1
| where FileName in~ ("cldapi.dll", "moklam.dll") or not(Signer has "Microsoft" and IsTrusted == true)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, IsSigned, IsTrusted, Signer, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW8bNxD9K4M9ScBasJrYAVy4rRDFiAC7SSO1PVhuwOyOtIy55JbkWlJs57f3za60lpMmTW89VCeK88GZeY-Pe5tYVXJykryyPPb6hqmuchXZU9A5Hxin8kCK3nDpIo_W2pU0Pj8nCSLnSVmqbfR1iJyLIUmTP2v2mxmvI5IajjTdwFieOZMj6Sn9NE96P-r-H5fq4MPVyRy_lba5WwVZ9kLj_OS7OyxWbnX89A7WsA59sc6T7-dWUv7eRnxbzi7qOfsY4D3mG53xmTYsO3qhM_Q7sQs3t4TfHa0K9kzaLjlE7ezbqEvu9ekHUkvXGxb9T_yCxWjKKm5605ejYWcNdVkqrz8wKb98W6p1b4Y8IaqySmkSpnppOZfVrB1fSs2W79O7DUkmlN2WOinVks-BxIsbtjHM7beUuPMZZeIw21RMp6c0T7pknM-TB7eezONnQVXbj9SbJ5nJVaUHuTHzJEVc6a6NKtv_feCeE9rutRC8VrGgUsWs4ECel7x-hHp_OxPwpTexOmoVUflr7zIOoTv39CNO2bFwGnGCMs7yry0dB7zmefLP5z6iRr-Zw3unLV1j_9TwIrpayN1ywdlm0A9T-HdDQD9SSwsbFSrA40Jn3gW3iNtiO3hl-rgo3JRUefees0h7jHjDlfNxAhpsQe9WUlDalYZV13valP9VNmHrSxP_O9Ne6s-MoyxzuOwSimvua8NjDpnXlRAMl33MET0FigUoHwIi0PW-cORsAK3fUMlZoawO5Qk9TFjGedHNl0xDUVp4BAIzUaMm8xZgapWCFk3FIW3FaNOI0zYU1-irdPpy7jYptlQko7JrUcCdyHUAQyCXVsXa84BGZHiJcYGLTIULe0bKHcgJnpAg_c7oULSJ5cBtpVK0Dns5JGNmGOrqOdQmilX8eV1hxIhA1ZkreQAglAGXZzoaUfFpHSqdaVeHTyYh0Z9JPPh_e_tAsvv7Xbr_gf0PALvwjLfUZpuJvdAWshWSk-PDNNEWfd4o89LVHlvDweEWtSkDBB03gKzQy2IH5nOcu3Retl-sOasbVNOk1NHzDIBZjWOQ6DKZDY-ePR0cHg5hng0PnxxjfZRc4bIziirZoqf2PYF7MtrnwEGIG8NNwysIYYdUgx_0V5oslRWhdIv0MR1DB-KOmQP6TRkty8ZTskJeIUqh1VpR1hbLlCD-2TX9Il8dNMSup6pu0MD5EgSQxF0cNNZHFB09a_xWzl-DYoOcbyhzNioockMdOTPIM1C1ypc2GXRwZldR3lwa0ouuPgDZfQkJenipAcWYF1p0tJnY5e12V15jDPBCZYW23DlP8jPNJofnbbJ7BJrrt13eA_swwu3Dp5U8JfdX938BdqKVp78JAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is either a RemoteAxiom-named DLL outside the Windows system folders or a non-Microsoft-signed DLL loaded by the OneDrive updater; validate the DLL hash and signer.

---

## Query 4: Untrusted DLL loaded from a user-writable path by a trusted-signed process

**Purpose:** Generic side-loading hunt matching RemoteAxiom's trust-abuse pattern: an unsigned or untrusted DLL loaded from a user or temp path (`Users`, `ProgramData`, `Temp`) by a process whose own image is trusted-signed. Module and loader trust are taken from `DeviceFileCertificateInfo` records within 6 hours before the load. Neither persistence nor side-loading is proven by a hit.  
**Severity:** Low  
**MITRE:** T1574.001, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Untrusted DLL loaded into a trusted process on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "An untrusted DLL was loaded from a user-writable path into a trusted-signed process. Validate the DLL hash and signer, review how the DLL reached the path (browser download, archive extraction, script write), and check Queries 5 and 7 for workers.dev contact from the same process."
adaptation_notes: "Two certificate joins, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time() with a certificate lookback. Executed in Advanced Hunting and the logic (untrusted module, trusted loader, 6h certificate freshness, system-folder exclusion) was proven with a synthetic datatable positive/negative. Coverage depends on certificate records being emitted for the module; false-positive rate against real activity was not measured, and legitimate installers and per-user applications that load unsigned DLLs may match."
-->

```kql
let CertificateMaxAge = 6h;
let WritablePathTerms = dynamic(["Users", "ProgramData", "Temp"]);
let Loads = DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where ActionType == "ImageLoaded"
| where FileName endswith ".dll"
| where FolderPath has_any (WritablePathTerms)
| where not (FolderPath has_any ("Windows", "System32", "SysWOW64"))
| where isnotempty(DeviceId) and isnotempty(SHA1) and isnotempty(InitiatingProcessSHA1)
| extend ModuleHash = tolower(SHA1), LoaderHash = tolower(InitiatingProcessSHA1);
let Certificates = DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| where isnotempty(DeviceId) and isnotempty(SHA1)
| project DeviceId, CertificateHash = tolower(SHA1), CertificateTime = Timestamp, IsSigned, IsTrusted;
let ModuleVerdicts = Loads
| join kind=inner (Certificates | project DeviceId, ModuleHash = CertificateHash, ModuleCertificateTime = CertificateTime, ModuleIsSigned = IsSigned, ModuleIsTrusted = IsTrusted) on DeviceId, ModuleHash
| where ModuleCertificateTime between (Timestamp - CertificateMaxAge .. Timestamp)
| summarize arg_max(ModuleCertificateTime, *) by DeviceId, Timestamp, ReportId
| where ModuleIsSigned == false or ModuleIsTrusted == false;
ModuleVerdicts
| join kind=inner (Certificates | project DeviceId, LoaderHash = CertificateHash, LoaderCertificateTime = CertificateTime, LoaderIsTrusted = IsTrusted) on DeviceId, LoaderHash
| where LoaderCertificateTime between (Timestamp - CertificateMaxAge .. Timestamp)
| summarize arg_max(LoaderCertificateTime, *) by DeviceId, Timestamp, ReportId
| where LoaderIsTrusted == true
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessUniqueId, InitiatingProcessAccountName, InitiatingProcessCommandLine, ModuleIsSigned, ModuleIsTrusted, ModuleCertificateTime, LoaderIsTrusted, LoaderCertificateTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X32_bNhD-Vw56mT0oRry2KZAhA4ykXQwkXdY4zUMcBIx0tthIpEfSVrws__s-SrIl2wqaDgP2sifL5PH43X33i0-BEhkHh8GVcmZuHcd0cnZGqRYxPidGZyRobtns5UY6cZ8yzYRL6H6J9erEnpVTBemZ0RFbG4TBH3M2yxE_OihO2dExGycnMhKOz8XjYMp0RAfJz2PlN68rxRfQO2KTWWzGS8CSUedmHFzhcjsOQhoHF0ZPjchOhBPlwoiz2Ti47VaazoDanz7hhYx4mIkp-6UPC1bOjtVflCdsmKSasnVSqzsnM-506RcSU93pJ91aZhB5gdFyBqhHuGmtjONxUIt9lCl_ggOJVWxzCceMg16cphsyOo3ZeOsoEfZOqCV1dmxuXK20o07boXFwLVWs88obl0s4P3vz0_rf9W_XB2_HQbehS1pog5PcslM5Je6SUHFz4_J00N9ZHCrppHBw1UXJaiHlFYNVGEvnOp6nfCpsAoc7neqcTakqLHhgs7XXrrFirhEgNYHeuY2NoZro7yPx1db7I4jerxy5VfDEYRNUu50NgRFAQMD_WCeyWUhDe1mkhf8alYlSGVu67gubWEbOm1vErcfwVUtFDyD5SCrFhjobfmnDuEHDFuDV7i7MrZWV4AoyJGr0q63KhmKv-u6SVq1YagraEdyzy5kVddb-or2WItHr1Q4tOLLzLBNG_skkzPQuE4-dVv0h_dj1FaqG1uDlM8-0ccN4G2Nt_BFNRGqZtNk1vtoDk5ss_jP2NhJlh71y9xXslYKvoai-sDa__Zp_j6JW_d9J0Y6FR775cDNvW86HDfXll6_V4bpqh43aHJJPaiTrdpmqhXe2vN6dxWPDougdsvXMlZLojq0nB1Gk58q9cNmxhmNVfCbVTr7uJOkLmb8TKS_EGDq4wekTtpGRM28M-vivjJiWEVkZ856fDwCNEuClTLgo8f8-c4ayOniUOvvBltPBnrjH9OBnBsdGHaL60lxV8wLya_6NqcPL-EJdDh2dYhYIqTEHIG6w3S3nkWoAQcxon765IunbNsr91qjSq_xTNIPiVlNKIGiZnHhA4BcoXmxEZDjSBtOGb_pI-wNK9NxYpM1EexUJF3p79IkhAPUzIJeAoCLf4c2mGwEQ2DGmlHYk0vXAgUhx50i69MX5TCqn6zlsbT9S_umpDvjn55Wy_xn9bxmdGEbyq2g5VOdSzdEWgsOD_TAAj2wWIj31NwaH_d5-RdglL0CRW_o5WucrGo8BeaqNXz3hCSvLHxbCelLDIJPO8IijpKgzUHYTjPrv3r_t7e_3sT3q7785wPe74BZJDouzDNMcx-W8C_FgoLY4zIX99ntgMxK3XgQ9-iJSGQN14UavNPE9z3NVSJoQ3l9IzuHzfC2DQhol0OL_l9FybzD9wvUYgpWHFIJdBOqC_VRqRGFDSGWMkwfImNL8LdATPdDveJZItOJ3xdp7ArGUa_MAInsxLyjSykFJaaa_1frRfmUEvId3BMiAz6WvzoW_bp6qVf9WgPvOhc8cXgsP44-S0xiST8GqGxW8VZ_PYN8OrGW8lXxLe759_hsQIQWOlA0AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a small, explainable set. Each hit is a trusted process loading an untrusted DLL from a user-writable path; validate the DLL and its provenance.

---

## Query 5: Untrusted DLL activation followed by serverless contact from the same process

**Purpose:** Sequence hunt for RemoteAxiom's behavior inside a trusted host: the Query 4 condition (untrusted DLL in a trusted-signed process from a user-writable path) followed within 15 minutes by an HTTPS connection to a `*.workers.dev` host from the same process (matched on `InitiatingProcessUniqueId`, falling back to PID plus creation time). A hit shows activation and contact in one process but does not prove the DLL issued the request.  
**Severity:** Medium  
**MITRE:** T1574.001, T1071.001, T1583.007

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Trusted process loaded an untrusted DLL then contacted workers.dev on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A trusted-signed process loaded an untrusted DLL and then contacted a Cloudflare Workers host. Compare the host against the published RemoteAxiom domains (Query 1), validate the DLL and the contacted host, and isolate the device if either is unexplained."
adaptation_notes: "Joins across image-load, certificate and network tables, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the process-key matching (unique id, PID fallback), 15-minute window and workers.dev host filter were proven with a synthetic datatable positive/negative. Inherits the certificate-record and image-load coverage limits of Query 4."
-->

```kql
let SequenceWindow = 15m;
let CertificateMaxAge = 6h;
let WritablePathTerms = dynamic(["Users", "ProgramData", "Temp"]);
let ServerlessSuffix = ".workers.dev";
let Loads = DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where ActionType == "ImageLoaded"
| where FileName endswith ".dll"
| where FolderPath has_any (WritablePathTerms)
| where not (FolderPath has_any ("Windows", "System32", "SysWOW64"))
| where isnotempty(DeviceId) and isnotempty(SHA1) and isnotempty(InitiatingProcessSHA1)
| extend ModuleHash = tolower(SHA1), LoaderHash = tolower(InitiatingProcessSHA1);
let Certificates = DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| where isnotempty(DeviceId) and isnotempty(SHA1)
| project DeviceId, CertificateHash = tolower(SHA1), CertificateTime = Timestamp, IsSigned, IsTrusted;
let ModuleVerdicts = Loads
| join kind=inner (Certificates | project DeviceId, ModuleHash = CertificateHash, ModuleCertificateTime = CertificateTime, ModuleIsSigned = IsSigned, ModuleIsTrusted = IsTrusted) on DeviceId, ModuleHash
| where ModuleCertificateTime between (Timestamp - CertificateMaxAge .. Timestamp)
| summarize arg_max(ModuleCertificateTime, *) by DeviceId, Timestamp, ReportId
| where ModuleIsSigned == false or ModuleIsTrusted == false;
let QualifiedLoads = ModuleVerdicts
| join kind=inner (Certificates | project DeviceId, LoaderHash = CertificateHash, LoaderCertificateTime = CertificateTime, LoaderIsTrusted = IsTrusted) on DeviceId, LoaderHash
| where LoaderCertificateTime between (Timestamp - CertificateMaxAge .. Timestamp)
| summarize arg_max(LoaderCertificateTime, *) by DeviceId, Timestamp, ReportId
| where LoaderIsTrusted == true
| project DeviceId, LoadTime = Timestamp, LoadReportId = ReportId, ModuleFileName = FileName, ModuleFolderPath = FolderPath, ModuleSHA1 = SHA1, ModuleIsSigned, ModuleIsTrusted, LoaderIsTrusted, ModuleCertificateTime, LoaderCertificateTime, LoadUniqueId = InitiatingProcessUniqueId, LoadPID = InitiatingProcessId, LoadCreationTime = InitiatingProcessCreationTime;
let Connections = DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess"
| where RemotePort == 443 and isnotempty(DeviceId) and isnotempty(RemoteUrl)
| extend Host = trim_end(@"\.", tolower(tostring(parse_url(iff(RemoteUrl startswith "https://" or RemoteUrl startswith "http://", RemoteUrl, strcat("https://", RemoteUrl))).Host)))
| where Host endswith ServerlessSuffix;
let UniqueMatches = Connections
| where isnotempty(InitiatingProcessUniqueId)
| join kind=inner (QualifiedLoads | where isnotempty(LoadUniqueId)) on DeviceId, $left.InitiatingProcessUniqueId == $right.LoadUniqueId;
let FallbackMatches = Connections
| where InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime)
| join kind=inner (QualifiedLoads | where LoadPID > 0 and isnotnull(LoadCreationTime)) on DeviceId, $left.InitiatingProcessId == $right.LoadPID, $left.InitiatingProcessCreationTime == $right.LoadCreationTime
| where isempty(InitiatingProcessUniqueId) or isempty(LoadUniqueId);
union UniqueMatches, FallbackMatches
| where Timestamp between (LoadTime .. LoadTime + SequenceWindow)
| summarize arg_max(LoadTime, *) by DeviceId, Timestamp, ReportId, Host
| project Timestamp, ReportId, DeviceId, DeviceName, Host, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, LoadTime, ModuleFileName, ModuleFolderPath, ModuleSHA1, ModuleIsSigned, ModuleIsTrusted, LoaderIsTrusted, ModuleCertificateTime, LoaderCertificateTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YbW_bNhD-K4QwYPLmuvGatEOGDDOSFTGQdGntLB_qImDEs8WWIj2ScuJl-e-707stOU2H7sOAfbLMOx3v7rlX3QeaJxAcBpfa29R5EOzk7IzxyMsV99JoNjdKmVs8v1kzB3YFVoFzLDLaIxebW5MwHwNzKIctrYmQGvSDP1Kw6ynceZStwLMJ4ImO4EpqYW7ZERseJD_NNJGOwXo5lxH3cM7vRgtA6su4IF5Z6fmNggvu4ynYxCFRrFFpGYXvZ8ElquRmQZ_NggtrFpYnJ9zz_GAKyXIWfOgVkiaV8pN0Ppd3KGgWDG6N_YQiBgJWs6DgPDNc0D0nsJIRjBO-ADr6dQXau5n-i93GYIFJvQBHPrr2MoGwx35mfGHCYdyreUYRMUzXSzSK7quEgZgFNdtrqeANORC0cLfSx6SaUGqDxygBlvzAYu6uuV6zsOWdxtXaeBZ2vTQLchAKv03WCHvy4ofq39VvVy_3Z0GvIUs6lIbu9OuwcIroMa5FkzA5HQ1bh2MtvcRA0ouLPDQyLhKMoYHGsnMjUgWn3MXocG8o1Gwuqp_hAHaL1i2xHUo1gOTcBmGs5-bLQHyy9fQKpsBHwMQoOftNpbrtbDBMUQlkoB_nebLss7GbyIUGQU_TPEULY3PX_Q5WyMiTuVnckg4fjdTsE4J8JLUGy8INv3TpuAHDlsIlta3m1knJWKqMHLX2JamwIaMVzz2GdaZLlxqCbg1uwN8CaBZW_mLPOsrJYFA7NMPIpUnCrfwTGLeL64TfhZ3y--y7HpW9WrUGLu9gaawfi20da-OP2JwrB8zYtvEFrUDybcoV3guirDyb0P4zSDeypwVpTn0CpDnjU3CrL6x90n3N18OtU_4X4tayEBPUptCdzMTcTlI6LQUjpXwsY7kq70dVpa9IdYE-apT4kkwVAgn0s51drZRqYbUjcXeAnx9faomNOrOiVWlLWs55MT7pYirJxxayAaJwVouvSS-rt8HQzhpmXbzfYKhgi_4avbcWP0kjUqHZXd9BgqX8AmEj5v39F9sFfmflz9-8tKrZ1k6N81TorUyu8X_4C941G1CLLWu_Rw6LZoRLbh1cp1aFcj6vpTEMLevLYSD2fukOnz-fBVROHmHKePo1Rx9ZLEIcNmU06L1eb0DK9prtPtO-GkW2B6cCrTwazrmP4qzZNtDrbJ07w6nXWd-2amKHwGa49rZq0TcK5n6w80rC-BsrF7EfNKUUlr3mSt3w6NNnbOsIfQzDvTo-dKpU-Gjgf5HpZdK179jOtyd6o-UHlL6TeTOfN15rkprQfw53CuWSawNMxCHVtHxsxFh_G5j6rrqPVK2lKtTYRarn77f2kEe6ypMbST9Ll2a36GSqZRSFLWsC9OpGtuaP44t-oyL126FWt5EWaRRFJtV-B_XYoLFanEndRa0rfGddfzQo6t643fbava7Z3v7tvobLqEXmE3CRlUvSFlfSMgxYjK7CHbesqaM7aZJvHYZRzFeS4lM7KTAyWLkex4jYYbbxvqUVl-3TKixktiuH6cYWjWldvffM5VNhsSHnezNnKe6vz26LLY4t0TW9euOm6osyhgcskTqlOQ9jkWt2Op1eTOjaoiZhT0FRzVU207J7N2dhkmWPoBLxSADgfKrwnFG-0QVUeZYqxc2_wJxR5-0N2IjF0jMX40LZ_G5AFar8SIBGGF1rcJN6JgyaQysqHq4g0zJzmXMpqkZ_LUHk_ADx4wohnUqv6EtFOaaV0lS2TZNfNr2PMnSpATmz4R1U7_6-TsOHh_KO_4Pkvxskc5vDtR7r89wTweHLvX4gtccBhqtTk1o8Gg72CrAngGON9GtEOgEh06SMgmOsHAtjiVCUy5EWOAJ4axTyJNJbmEIUZ25Ake-D6fDg1f5gb2-I5Olw79Wwej748QU-vwo-YBWCCKXhWAUiH03x1WC0C_tdYU0u2wptzo6VScVccWyFVznAGbgDHFySJZ2SrzK4-YJjtPrsYJneKOkI5UZco9MTYqExhEKXPlCg96RAp1QIFEo0dIizRpaPJUaVvCLLMSbnDDBMgdo9mgN3S4VXgCDYcK5HDE5gLrUsnPL-vjil2R19dM4jDHGomMfitQQlkPM-KNsqslWPDwi6GzkHPjikTe7hw8PfDz7w3OgUAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a trusted process that loaded an untrusted DLL and then reached a `workers.dev` host; compare the host with Query 1 and validate the DLL.

---

## Query 6: Non-browser process polling a workers.dev host at a five-minute cadence

**Purpose:** Detects RemoteAxiom's beaconing shape: within one hour, at least six intervals between successful HTTPS connections from the same non-browser process to the same `*.workers.dev` host, with a median interval of 300–360 seconds and at least 80% of intervals in that range (RemoteAxiom polls every five minutes plus 10–50 seconds of jitter). The cadence is a heuristic, not proof of tasking or of HTTPS content.  
**Severity:** Medium  
**MITRE:** T1071.001, T1583.007

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Periodic workers.dev polling by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A non-browser process is polling a Cloudflare Workers host on a fixed cadence. Check the host against the published RemoteAxiom domains (Query 1), identify the process, folder and signer, and look for DLL side-loading (Queries 3 to 5). Add legitimate automation to the approved-client list after validation."
adaptation_notes: "Single table with sequence logic (sort/serialize/prev), so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Based on the Microsoft profile's polling query, with a per-hour observation bucket and an interval-share threshold. Executed in Advanced Hunting and the interval logic was proven with a synthetic series (a 320-second series matches; 60-second, browser, too-few-intervals and non-workers.dev series do not). Legitimate scripted clients can look similar; fill the approved-client hash list after review. False-positive rate against real activity was not measured."
-->

```kql
let ObservationWindow = 1h;
let MinimumIntervals = 6;
let MinimumIntervalSeconds = 300.0;
let MaximumIntervalSeconds = 360.0;
let MinimumIntervalShare = 0.80;
let ServerlessSuffix = ".workers.dev";
let BrowserProcessNames = dynamic(["msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"]);
let ApprovedClientSHA1 = dynamic([]); // PLACEHOLDER: verified authorized periodic client hashes; empty excludes nothing.
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess"
| where RemotePort == 443 and isnotempty(DeviceId) and isnotempty(RemoteUrl) and isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (BrowserProcessNames)
| where tolower(InitiatingProcessSHA1) !in (ApprovedClientSHA1)
| where isnotempty(InitiatingProcessUniqueId) or (InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime))
| extend ProcessKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), strcat("pidtime:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)))
| extend Host = trim_end(@"\.", tolower(tostring(parse_url(iff(RemoteUrl startswith "https://" or RemoteUrl startswith "http://", RemoteUrl, strcat("https://", RemoteUrl))).Host)))
| where Host endswith ServerlessSuffix
| extend ObservationBucket = bin(Timestamp, ObservationWindow)
| summarize arg_max(Timestamp, ReportId, DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime) by DeviceId, ProcessKey, Host, ObservationBucket, ConnectionTime = Timestamp
| sort by DeviceId asc, ProcessKey asc, Host asc, ObservationBucket asc, Timestamp asc
| serialize
| extend IntervalSeconds = iff(DeviceId == prev(DeviceId) and ProcessKey == prev(ProcessKey) and Host == prev(Host) and ObservationBucket == prev(ObservationBucket), (Timestamp - prev(Timestamp)) / 1s, real(null))
| where IntervalSeconds > 0
| summarize IntervalCount = count(), InRangeCount = countif(IntervalSeconds between (MinimumIntervalSeconds .. MaximumIntervalSeconds)), MedianIntervalSeconds = percentile(IntervalSeconds, 50), arg_max(Timestamp, ReportId, DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime) by DeviceId, ProcessKey, Host, ObservationBucket
| extend InRangeShare = todouble(InRangeCount) / todouble(IntervalCount)
| where IntervalCount >= MinimumIntervals
| where MedianIntervalSeconds between (MinimumIntervalSeconds .. MaximumIntervalSeconds)
| where InRangeShare >= MinimumIntervalShare
| project Timestamp, ReportId, DeviceId, DeviceName, Host, RemoteUrl, RemoteIP, ProcessKey, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, ObservationBucket, IntervalCount, MedianIntervalSeconds, InRangeShare
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YbW_bNhD-K5yAYTagOPbStEWKFnOdFgmWtFnioh_qImCkk8VGIj2SSuxl2W_fc5Jsy29dsW8FChiwxHt4vJeHR54eAi1zCo6Cd0bv3Vhz78iKiTUROScmJsuUHgsp7o29Jes6Md2J1DgvJH4iUXe0lytdeBKRjElHFITBnwXZ2ZCmHloz8uL9DXTeSa-M_qh0bO7FS9FLX4w0C8-VVnmRn2rPmMxB9nS76Ioio2MGHHS7ne4cJKc7QE8boDVNqbQESLfzfI64goBsBqeviiRRU0hHQafh9Sioka-rGF1UIXqH4PFq8QxhVFHr0yjIHcVj6tCURkEILVFqTd54T5SlxEyXA4qmk8zYBsRMyMrl642Vd7X0c7s2oz9Bku4oHmSKtL866feaVgAm9vfFxVl_8Obk_dnxm8sjAf9UoigWsvCpseovPGIdZWIViahUI1LpUnIvBOUTPxM0jbIihn_a-BQ86Iz0Md2piN6R59C8ucMcN9J_i_uUEFFAyHGar73KqdUWr4Qcm1YvbS8x_YgBw9kECeAYD4zWVI5dFRFHdBQswZeUG08XxnoGP3lyIKSOhXKwp7SwVZlzGrfXBdXMDzbbkJxq5RXIqMd1Ct-qjDiNDSN3YsRPSv8jWls40JjtTWbuyW6uxFlqswrR2kxfQ8HXrP2gFfYXe2ys2BSfxgh6d-mzLrJsEzWwVG7HIdLULhfGbiXMqeW_0wxsUknS-iZTQuG8jaRvjYJCxUdM2m8CT1TMRCkneBQVC_g2l9q8Cf4DtepS06cTLlcvBebl13hv_QaGjTqVtipRC60TaR1dFzZrse8LDsFiab27Vz6FIan3E3e0vz8KOAVfAZWYcIloeL7U0ZDD7A4bW5tfcaG0HmZXitfLVMPNRpV9XUS3xD7fKN3igMC0fBJuFuJyHVfkueRyIKQdX-dy2pxySRPsvtM4FPXOB9dXXKoeTy_C3Ztmi6gfRabQfod0YGCRjs-Upq8waYto6-AKM8TNTMyLRtige1gGOtyMYiiWFYo1IKqL8JTR4-LUUCqki5qKq_cyi-XTZprK4YVOfi31ojLLDFlppHjzkGOaLlZGiZxYulsris0tXQOWQxWk2iG1sGRgObyFUTVmQ4IdumSN2KtQi4F2W-yLngsFMpG1uCS1V4rtqleoX6u0nAMGTBk4XVKn1eZUX0ocOSvjKmmtK7zBaUWEorvjQtHp7LhFtLHGOcVK6s3I4-SMULlB8fX1QnHYxcQfm2mTQCtcLnM3v4p5E5vipgzmMqdMm4agwYIt9KlY8Orlxo1yCd2ey_9Pj6YRDW82bSjHGY1D_wtqifgKKdbpUYVyK0maEf8eCLO1vK7kb8d-C1cCjBbDFhkdk4usmrAuNBrH5BFYV0enP1Um_4VzK6GAWxiXygkdCT5Fcf8ymtDGFDbkPiYjifrncOlXiy5kTgpXXUqTIhMnw-HFFYrM_DRwIsHFXviUhOOrod7SQHmzlHfWe6iwtAZtVF76vFhdmIRbnFHxa7d3gDYGZ0HFRC7KC3ufd39m4NJkuOVTiC0HSrQagSj7OCcIV4dZ2bOJqmdDg5cVTvTqpQ6XK0HxF-Whud0Rw3TR3OFOCXNTKqzCPR_HFi6H7Cvg-HnpbjnUuBXhbREubHffQc5kRtYPlc-427yYNx7NoMzbTZSVh4edhH58RPoAWG6Sx8e5-h-c-L44kVhCNdHR7FSfV8sHR0-7YTD34AT5wFCv060TfMUGKz9DdjlCRT7P_EB6GhvLgrqA9XWMq5u3JgMmV97SkKK0LF9Q-SkY9rrPoLjbg3jYO3x-gOdnwWcUFzic5zikKK66VcCD_tZcquY3kkFmijjJ-Aj4WKW1-lQCtvKnkin67TpmHTFIKboteVB9TRlLpfHPAxMcdwpteNzkrYhNzhDR-oO_rogebhgq5gtIMqtmVRaFIjFZDAuZF06NNTGf8ZwZcwuZFcdnZxDEtJcZGbPhpUaFxB8wNQ-R3X4MPI2x_3JElb8XYHEOxJy7su5e9-rPBrAXPiTImUDSVFyCOb9soJ8dU6J4N5eR_PRQj_I3AAT2XEbYfbQAn8ZvFWUxkA_B_EQs93L9-Ah2uL5z5IMjbwt6_Pz4LzN_3AbEEgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a non-browser process reaching a `workers.dev` host on a ~5-minute cadence; identify the process, compare the host with Query 1 and review image loads on the device.

---

## Query 7: Executable or script payload created from a workers.dev origin

**Purpose:** Detects RemoteAxiom's ingress-tool-transfer capability (job type 2 writes bytes from C2 to an operator-chosen path): an executable or script file (`.exe`, `.dll`, `.ps1`, `.js`, `.vbs`, `.bat`, `.cmd`, `.scr`, `.msi`, `.msp`) created in a user-writable folder with a `*.workers.dev` `FileOriginUrl`, by the same non-browser process (unique id, or PID plus creation time) that contacted that host within the previous 10 minutes. It covers only the origin-attributed executable/script subset, not arbitrary bytes or later execution.  
**Severity:** Medium  
**MITRE:** T1105

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Payload file created from a workers.dev origin on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A non-browser process wrote an executable or script file with a Cloudflare Workers origin. Preserve and hash the file, check it against Query 1, review image loads and process creation for the file, and isolate the device if the file is untrusted."
adaptation_notes: "Joins file and network tables, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the logic (payload extension, user-writable folder, workers.dev origin, 10-minute contact window, process-key and PID fallback matching) was proven with a synthetic datatable positive/negative. FileOriginUrl is populated for only a small share of file-creation events, so this query is a partial-coverage signal; a clean result does not prove no payload was written."
-->

```kql
let DownloadWindow = 10m;
let ServerlessSuffix = ".workers.dev";
let WritablePathTerms = dynamic(["Users", "ProgramData", "Temp"]);
let PayloadExtensions = dynamic([".exe", ".dll", ".ps1", ".js", ".vbs", ".bat", ".cmd", ".scr", ".msi", ".msp"]);
let BrowserProcessNames = dynamic(["msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"]);
let ApprovedDownloaderSHA1 = dynamic([]); // PLACEHOLDER: verified authorized downloader hashes; empty excludes nothing.
let Files = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where isnotempty(DeviceId) and isnotempty(FileOriginUrl)
| where FolderPath has_any (WritablePathTerms)
| where not (FolderPath has_any ("Windows", "System32", "SysWOW64"))
| extend Extension = tolower(extract(@"(\.[^.\\/]+)$", 1, FileName))
| where Extension in~ (PayloadExtensions)
| extend OriginHost = trim_end(@"\.", tolower(tostring(parse_url(iff(FileOriginUrl startswith "https://" or FileOriginUrl startswith "http://", FileOriginUrl, strcat("https://", FileOriginUrl))).Host)))
| where OriginHost endswith ServerlessSuffix;
let Contacts = DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess"
| where RemotePort == 443 and isnotempty(DeviceId) and isnotempty(RemoteUrl) and isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (BrowserProcessNames)
| where tolower(InitiatingProcessSHA1) !in (ApprovedDownloaderSHA1)
| extend ContactHost = trim_end(@"\.", tolower(tostring(parse_url(iff(RemoteUrl startswith "https://" or RemoteUrl startswith "http://", RemoteUrl, strcat("https://", RemoteUrl))).Host)))
| where ContactHost endswith ServerlessSuffix
| project DeviceId, ContactHost, ContactTime = Timestamp, ContactRemoteIP = RemoteIP, ContactRemoteUrl = RemoteUrl, ContactUniqueId = InitiatingProcessUniqueId, ContactPID = InitiatingProcessId, ContactCreationTime = InitiatingProcessCreationTime;
let UniqueMatches = Files
| where isnotempty(InitiatingProcessUniqueId)
| join kind=inner (Contacts | where isnotempty(ContactUniqueId)) on DeviceId, $left.OriginHost == $right.ContactHost, $left.InitiatingProcessUniqueId == $right.ContactUniqueId;
let FallbackMatches = Files
| where InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime)
| join kind=inner (Contacts | where ContactPID > 0 and isnotnull(ContactCreationTime)) on DeviceId, $left.OriginHost == $right.ContactHost, $left.InitiatingProcessId == $right.ContactPID, $left.InitiatingProcessCreationTime == $right.ContactCreationTime
| where isempty(InitiatingProcessUniqueId) or isempty(ContactUniqueId);
union UniqueMatches, FallbackMatches
| where Timestamp between (ContactTime .. ContactTime + DownloadWindow)
| summarize arg_max(ContactTime, *) by DeviceId, Timestamp, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, FileOriginUrl, OriginHost, Extension, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, ContactTime, ContactRemoteUrl, ContactRemoteIP
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YX3PbNgz_Kpyud5NWRYnbrg_pZTcvTi6-6x-vSS8PUZajJchmIpEaRcX2suyzD5BkibHldLfrwx6WB4USQAAEfgABPziSZ-AcOidLiErDpykwpVkRaZEblvNVqnjMIg3cQMwSrTLG2ULpO9BFEMM9MouZkI7v_F6CXl3A0qCwFAwbqYWkzZdCxmrBjtjgIHsXSiKdg74HnUJRnJdJIpZIDJ3Akho6DeelFpVNE27mF6CzAlnjFZosIvcqdL4UuCF0fNw-0WqmeTbihtcfLiDLQ-faayRN6qOcLA3IQii5ISmAJdT7gjhNm1VeDJrVbaMluJ-uV1NumlWUxc0K3dasskK0K9uMX7RaoNFobYTH_4i-3zAkKyCeQWdONEefW--J0JCoZfdBwDJPlbZYVA6ad69Tze8bamvGMM-1uod4HSTQ52fDgW0JsrL9fTZ5Pzw-Ofv0fnTy-ZBh0EQiEAe8NHMM_B-4jFsJbM6LORTvGDrerBgso7SM8XhSmbmQs6DWfCrS6sgjuBcR0NvJPUhThPJPtpiDBoa8UBgM0Y0RGbge-4nxmXIHc6_jGUbEcLHKgR0ReEjOcQ3S0LFEFai8Mset9Y1jj3EZ2wTa-qkC8RedWipOVYqHIuDRwW64XDF3C44WPwpkbt-m0KlToAHO-apAza9ftW-Xny7fvgkdr5IFhM-YtTBFTxmVqgVoF0maR8b9OXTcMAyufgtC_Nu_fum9IFkDv_ItQcqzzOokCfkXc7fSwNZau-FMFYbUapHd4FfSh-pIxdoSgxwaw-TmXBdwU-rUFUny1JOsMFybYiHQFaEzNyYvDvf3Q4eqy1cYKz7_KZePbDrixrVlbfB4nheQ8Z59futMeJhazWb9aZLiWEmDDu7Q-REMFaVvAVCULaH6dl5GlPo2TD9DhmicKG2I-c2b15sY3QneeiedfZMylsIIbtDWpta04Oj07uRh31Vg6SlW1u41GrakUCnxSARz--uMjbnG6f8adK0HngPcM0wNkFqOHUDrHN0HMvsQO1FG7OiNW4QBWwfUt7e2LxcIK3QG_UN7s7wl1FaMJ0hcLzdodMYj-zQN9YsUeEGPYyRuxWtNa5kn41Efn8VR1VoCeG3pFqtNb7Kr1vKBm2heXQDVRdBbqncaWHn8ViGw7rCiHglMKc3cNm17RG2c3vMYFsLO-S9SSExgl70j9gLf5iZ4Epeab6dd29vWlObspzxNpzy623n6Hl9jVTnoklqWaeo-6-Z_6BwrxNsKeqL7jV3W5yy0ZSf_U6Bt7rSpNpS-hiOqCWuuTYhgyEpJ9-UTwPqbMezUtWnKpnhfAMjW65XRQfAkrV9uNMZV2Ioyyzj1U4zr2U3Gl7YEn_3gsenKioFVGD5DjtfGOLaLSw_Zt3Y3dxsnyeuC71vtjs-oRm_dv13I_a6p8HffIT2kYRSpUpod1GOFTpDxeyH7qF2R6q1LzwLnSWHdLphb5RWnGV2mMIJ6DEIpONOMwAAlUs00XAqVfV9QL6BR255RKt3D_kwWCaZdxHM-FanANti9VVNmqA94xRbYPmL2T1f0rGap41d4v2ESsqpnN0rvRXNVIIRyDIR3SBToG8wSdDJzqan3GQ0s-MRhBZ-3iFQaUvCJAwo-cTjBJ27DJw4l1TP32okOywVnJV7ye4umt2VJhQRW3WGc2WPZJiQQlGYOrKCOQSq5N637BQIihYC5ZRU0JtAEtJ1qTp6WRa2cUoz6Jw9lcMOiOgRoUvU6p9JCJqCBpCPXiFqFewcHLBOyRA8GGCaegsaompRG2Ka3rZ3z1ZGVytrDQ5cMj49ref_H_T8f90QDKpDRaiw_1F-dw7cHviOkwa6Lp2eq1PhpEBw0MT0HGl7NCgOaQSzKbB3sY3THTGkiNAVoKGOqB1qlyJMJo-EConl1IhR55VwMBgc_OtdYIyDCHdjvQVy3-0h2hr0eWWjEzvNRbfx-nKoyTlKOF8tlHYEGrwGbIOKop6wubRq2Kw_RZp_hlRTdMWFwEuFCog9_pZ9jaCgkB8KCiYzPgFF-FNX-tWVtTBK0p5NX9wUqRe9UX-MqT5hIWh4kMyzmusRxNqaY4JCEDh5BIqgWV964emi-0iCEzvnAIwwstMzj-FRAGiPng7O-oKqUa5aPGNFiWBRgnEPUBI_Xj38DOpSpK7ESAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an executable or script written to a user-writable folder from a `workers.dev` origin by a non-browser process; preserve the file and review what executed it.

---

## Query 8: Sensitive-file read with same-process workers.dev contact

**Purpose:** Detects RemoteAxiom's collection-then-exfiltration pattern (job type 1 reads an operator-named local file and uploads it): a Defender `SensitiveFileRead` event by a non-browser process together with a successful HTTPS connection to a `*.workers.dev` host from the same process (unique id, or PID plus creation time) within 15 minutes before or after. Neither order proves an upload; the closest contact to each read is reported.  
**Severity:** Medium  
**MITRE:** T1005, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Exfiltration"
title: "Sensitive file read with workers.dev contact by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A non-browser process read a monitored sensitive file and contacted a Cloudflare Workers host. Identify the process and the file, compare the host with Query 1, review outbound upload volume if a proxy is available, and isolate the device if the process is unexplained."
adaptation_notes: "Joins device and network tables, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the matching logic (browser exclusion, unique-id and PID fallback matching, plus/minus 15-minute window, workers.dev host filter) was proven with a synthetic datatable positive/negative. Depends on the SensitiveFileRead action being generated, which requires monitored sensitivity-labelled files on the device; coverage is partial."
-->

```kql
let CorrelationWindow = 15m;
let ServerlessSuffix = ".workers.dev";
let BrowserProcessNames = dynamic(["msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"]);
let ApprovedReaderSHA1 = dynamic([]); // PLACEHOLDER: verified authorized readers; empty excludes nothing.
let Reads = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "SensitiveFileRead"
| where isnotempty(DeviceId) and isnotempty(FolderPath) and isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (BrowserProcessNames)
| where tolower(InitiatingProcessSHA1) !in (ApprovedReaderSHA1)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, InitiatingProcessSHA1, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime;
let Contacts = DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess"
| where RemotePort == 443 and isnotempty(DeviceId) and isnotempty(RemoteUrl) and isnotempty(InitiatingProcessFileName)
| where InitiatingProcessFileName !in~ (BrowserProcessNames)
| where tolower(InitiatingProcessSHA1) !in (ApprovedReaderSHA1)
| extend Host = trim_end(@"\.", tolower(tostring(parse_url(iff(RemoteUrl startswith "https://" or RemoteUrl startswith "http://", RemoteUrl, strcat("https://", RemoteUrl))).Host)))
| where Host endswith ServerlessSuffix
| project DeviceId, ContactTime = Timestamp, Host, RemoteUrl, RemoteIP, ContactUniqueId = InitiatingProcessUniqueId, ContactPid = InitiatingProcessId, ContactCreationTime = InitiatingProcessCreationTime;
let UniqueMatches = Reads
| where isnotempty(InitiatingProcessUniqueId)
| join kind=inner (Contacts | where isnotempty(ContactUniqueId)) on DeviceId, $left.InitiatingProcessUniqueId == $right.ContactUniqueId;
let FallbackMatches = Reads
| where InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime)
| join kind=inner (Contacts | where ContactPid > 0 and isnotnull(ContactCreationTime)) on DeviceId, $left.InitiatingProcessId == $right.ContactPid, $left.InitiatingProcessCreationTime == $right.ContactCreationTime
| where isempty(InitiatingProcessUniqueId) or isempty(ContactUniqueId);
union UniqueMatches, FallbackMatches
| where ContactTime between ((Timestamp - CorrelationWindow) .. (Timestamp + CorrelationWindow))
| extend ContactDeltaSeconds = (ContactTime - Timestamp) / 1s
| extend AbsoluteDeltaSeconds = abs(ContactDeltaSeconds)
| summarize arg_min(AbsoluteDeltaSeconds, *) by DeviceId, Timestamp, ReportId
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, InitiatingProcessSHA1, InitiatingProcessFileName, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, ContactTime, ContactDeltaSeconds, Host, RemoteUrl, RemoteIP
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YUW_bNhD-KzehwKRNdmKs3UOKDvOSFDHQdl6dog91EdDSyWZLiR5JOfay7LfvjpJjxpGzPuylQJ8sice7433fHe98E1WixOgkmmBlpZMr7BVSIRgUOVxLtwBL672l0RlaC9fafEZj-zmuINOVE5mL0ujPGs3mEteO9Ch0cKqNQSWc1NV7WeX6Gl7A4Fn5fFrx6gTNCo0idZO6KOSaFqdRP9A8jVrJ34y-tmjGjfE35Igl4XxDLsss_jCNSov5HPu4xmmUkpZsYXQZvBfSYKHXuw8S10ulTSCil2jE7nVmxKpd_Zi0bgyXdPwV5m8pJmgmF8NB6AWJwdERjF8NT88vfn91dv72BOh8spCYg6jdQhv5Fz0av9s-ByyXbgO4zlSd04Eq7RaymvcbW2yDD3mGK5nh-QorZ6fV33C9QINAcmg5rFdOlhgn8AuIuY4Hi2QnM8xY4HKzRHjBkb0D9iXhyuqnUaDQknnvUNxYHOUJiCoPF15qRY6PhVs8WBpVpJlwruYtRmyDcQr8OSgD38nqH4g7QA52O630NZqHlhiGhFVA_BAfr4A-fsLMwSWFyjpRLlOK7lIbN8pT2J52-8R2U9i6Rk93h06BNabQ6UF6-HgdS8Ms03XlDqye6rKk-L6SVdfqu0pSmrHDD5Y6P54S3zwR6PQtj0-bhN3R6w06Trv_g2Wku0L_bVJnbD9k2VssiTFjCj0LP3360z6PDnKv2fnOqK-LelQKkdy90JZODM7I8ore418pKNM-F5qtbkcShjTHS2EsXtVGxbIodscGIq5x1hfiabRwbmlPjo6mEWgDjwh5mXQnkZKIyYSLQx3BepIkfXaWfnfn996T243i_aodZtgumVqKMeno4EHmsbJ7DjWPo_Hdni3Bad8j5G-Fx7JTLpAI-d8l2pEfjZXXwmULf9H4WtxZKw866MP3SRM1PtPF90JSUhiI7xKvQ9Xe6ZMEdBUE9InCwvUP2uN8emLkfOH6e4raM70USs1E9vngqTpiSPl-vEu3qlYqfjR8X3joALqHBjpQ-8JQdAWBbByUv0-M_Z3hagj9f-HOCbmV2oeUoKgr0nmfYOk-NjtzYRbNqEYjUqmJ77IJeg87rAT6fQhEfuwQCUtTa-IMlRMTpFbOdx1xaLm3y98EjmBgg-3DmdWqdri3X8xs3KHZG7Y1XW_cCoEw86tSVnGXkhR-SGC2CWDvuL6_3e4hTe9V3bQL2UfKL3XvplYEgc2MXLJK6uHP0CFnbiM0XEtdfm-p31equeJ7boFVD9c0KTjj_YClcA4N0fSTnoHjtmDgO15LeQ6-x3ba9HjWyEHpTCjwYwYXgZo6chaULjkBQYgVxDCqIA8aV0BuVJgdgrrmqjdrrm_YDidOz5E8M83cIohxvhMpagUXl5fjCU8sbZNCsiQQDh2w4OuuoPkBSIefeu4Ux7WHB7iqUJ6PR2ewVDVFpEUBuE9KvFkqgoNnQOwmXltK3oKGDd4jCgpPH96g9B5qkzeOr9BHqInBc286U9oSpbfzFbuKIls0I5m09Ms0x7xP2AmFhnB36t4IB3sjXMfUxlG8uTlI79tbrr03N7v0ub3dmvvGla-TK4VBcqzKNqPqdWMzOvn5OI1kReZWQl3o2tCnQf-4BXqCPMe6DaFMUMi63DLgVDica8ML5wGwtFxKZ_ASs4UPAmn7EF0Ojo-f0RL9Ph1EH6neUFEqS8Ytb6YIEouGnSj5YwgoNfGUgpODvU9xpkR7dB624VTpOi-UoDi-b-DyUPVhlBMbZLHxQdtq5938zqpS0lMueSN_8fh6ZvzBf20A3QSGMgGvQdduRlV-y0RY0Q1G6MuCrJPe9YajLlZCKjFjrU2Xo-kebjTnPqFYPvSE9tQV_zUh6HrwYLG7bkP8lpyiPkYfbtqvPHVRyF4T0CR-JzzKX0pUOUneRNsL0Cdo-3hLUNuhteiiE2dqvP14-y-sKcaf_hEAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a non-browser process that read a monitored sensitive file and contacted a `workers.dev` host in the same window; identify the process and review outbound volume.

---

## Query 9: PowerShell runtime activity hosted by a trusted non-interpreter application

**Purpose:** RemoteAxiom executes PowerShell in-process inside the trusted updater, so no `powershell.exe` child exists. This hunt finds Defender `PowerShellCommand` events whose initiating process is **not** a standard interpreter (`powershell.exe`, `pwsh.exe`, `powershell_ise.exe`, `sqlps.exe`, `wscript.exe`, `cscript.exe`, `cmd.exe`) but whose image is trusted-signed (certificate record within 6 hours before the event). Known management agents that legitimately host the PowerShell runtime are excluded; review any new hosting application.  
**Severity:** Low  
**MITRE:** T1059.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "PowerShell runtime hosted by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A trusted-signed application that is not a standard interpreter ran PowerShell commands in-process. Review the command text, the host application and its loaded modules (Queries 3 to 5), and whether the application is an approved automation host; add approved hosts to the exclusion lists after validation."
adaptation_notes: "Join with DeviceFileCertificateInfo, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the logic (interpreter exclusion, management-agent exclusion, approved-hash exclusion, trusted-host certificate freshness, process-key requirement) was proven with a synthetic datatable positive/negative. Management agents that legitimately host the PowerShell runtime (monitoring host, Microsoft Entra Connect sync and Connect Health agent) are excluded by name; extend the lists for your estate. Certificate records are not emitted for every host binary, so coverage is partial; false-positive rate against real activity was not measured."
-->

```kql
let CertificateMaxAge = 6h;
let StandardInterpreterNames = dynamic(["powershell.exe", "pwsh.exe", "powershell_ise.exe", "sqlps.exe", "wscript.exe", "cscript.exe", "cmd.exe"]);
let ApprovedAutomationSHA1 = dynamic([]); // PLACEHOLDER: verified authorized hosting applications; empty excludes nothing.
let ExcludedProcessNames = dynamic(["monitoringhost.exe", "miiserver.exe", "microsoft.identity.health.agentv15.service.exe"]); // Known management agents that host the PowerShell runtime; review before changing.
let RuntimeEvents = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "PowerShellCommand"
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessFileName) and isnotempty(InitiatingProcessSHA1)
| where InitiatingProcessFileName !in~ (StandardInterpreterNames)
| where not (InitiatingProcessFileName in~ (ExcludedProcessNames))
| where tolower(InitiatingProcessSHA1) !in (ApprovedAutomationSHA1)
| where isnotempty(InitiatingProcessUniqueId) or (InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime))
| extend HostSHA1 = tolower(InitiatingProcessSHA1)
| extend ProcessKey = iff(isnotempty(InitiatingProcessUniqueId), strcat("uid:", InitiatingProcessUniqueId), strcat("pidtime:", tostring(InitiatingProcessId), ":", tostring(InitiatingProcessCreationTime)))
| extend PowerShellCommandText = tostring(parse_json(AdditionalFields).Command)
| project Timestamp, ReportId, DeviceId, DeviceName, HostSHA1, ProcessKey, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, PowerShellCommandText;
let HostCertificates = DeviceFileCertificateInfo
| where Timestamp > ago(30d + CertificateMaxAge)
| where isnotempty(DeviceId) and isnotempty(SHA1)
| project DeviceId, HostSHA1 = tolower(SHA1), HostCertificateTime = Timestamp, HostIsTrusted = IsTrusted, HostSigner = Signer, HostIssuer = Issuer;
RuntimeEvents
| join kind=inner HostCertificates on DeviceId, HostSHA1
| where HostCertificateTime between ((Timestamp - CertificateMaxAge) .. Timestamp)
| summarize arg_max(HostCertificateTime, *) by DeviceId, Timestamp, ReportId
| where HostIsTrusted == true
| project Timestamp, ReportId, DeviceId, DeviceName, HostSHA1, ProcessKey, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessAccountName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessId, InitiatingProcessCreationTime, PowerShellCommandText, HostCertificateTime, HostIsTrusted, HostSigner, HostIssuer
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X32_bNhD-V256sjfFdVC0wBx4gJGmiNF2yxLvqSkCVjxb7CRSJSk7nuf97bujZEuO5bZ720NfBIo8Hr_77gePm0iLHKNRdGNWaO9SzDKwpfYqRxCJV0vl15Aa51HCxzUI8LYMP9roM6U92sIifUEURaYS4ZXRURx9LtGuZ_joSXOGHi7RejXndXwnHicLhDG8TC_uNS_eeaGlsHLaqPuVQDmSkWuCp5Le-_uoYICOAQ7wEe-jGGhu5dLW317iQTls5t3nrHDN78olVhW-mUiOJnJZ_Xzo1xAnRWHNEuWk9CYPRt5dT87bAEkUnj2Dm7eTy6vr396-urodwRItGU1kidKnxqq_aMhcKr1o8-UuAPOCeMbHJCslGa6NT0loUB1-VU3LG2sSdK6Dm9xo5ekAvWD1jSG5IiIswWhPJdY4M_cDJZH87NeDFEXm04FY0P_y_MWAt6gE9xSwXW-0WWnIhSapnOQgSDvwqfDBJhohHAfRBVhcKlzBR5wbi5CkQi8a024rqatlUDaGV8gnV7_3-m9YpUibSB4dM_XAwr0-_ELHm9552m9kJgkLzNYFhdaY7GygXJqccMv7qKXQEcOB81514lT2gWTaC1OiVAn2Vc37a5Uhc_91SY6NFrSTmuAHpf-B3qn4b6mgs-A0IghqusKk39LhTcacnIDLWKDXHef9TuaO9PyhFeU9U2lsB9qpJL8NG_J0mWXHUpcWw7kz8nSFnqoI0p5rCrI66b5sSWtPPf0G17RLzee9b4Ifg_OWUrN3H5VKjjhvvkm4UJLjM2zwhJbzsYuGPufhV6QOaTiw6Wlgc5kNpNS6CmEdPnxyRvcmUirWIrLXCjPp-oN6T1BIrv6EiQc-w3mRFzHcYmGsn8oYdnmxG3E4xXsnxC1q49MB3rVkMon2Rvi0Y3GSJIYqwomtNfa3SuMXPNKx1DnZZjjuZrUu_mx06wJr6hSb2VqY6rlpMmXPal2tng8l_HR8Efb_W1XaR_jOeY2fOhIkSMdPDWBkJNRyOwtM3ay-2sewH9da1ULTFT-GarCTd2WYrAbE1UExZ4yfDNWUP5WWY6VZwRGRRnfgbwjpwv0R_QqRSlWvIfisg1YYDBoLA2OuJMfyJQzCLh5y8djr0B_Dj31udBpYHdlxiLBF3JjbI_yeW9-QW51R-SQS29HXDjpqMG2Z4SusGjduOUfRLeaUJJNHZXIqlZiUHGCthkTps6JCR0NHzU_oWHbtbFlIwkCnOEOXLRw2m9S1qEySVuW8o7BKlYOUuIQ5xbYjJ86pMFN8HxkKWDU2K-qQ-Jbe0QR7JKHXo7ba1T0AtHvq3iGMGHb9bgzHvS5B3_W5MbR63BiSg5-qt6UgL_0OV07NHEOpyThzzLiEXtJ4h9q4xBC8leLOFF5Sz1dat-vqmMlgan9AvhEZ7Zspn514VzTPic3mZHhvt1wdNpsmQ7bbne7vjv9_On5ukcqETtZT_U5p9kM0ejmMo2DaUmTXvDUanQ-GtSPvkJ9Ifs2vRLPaufeSjl0Yy7NXwZ_VmzJX3uIMkzQUI9LzPpqdD1_8PBgOz6MPVBIIaJ6zQ2T1GCCRaPLUtta7q3q8fNkTVuh2LCWVe10rqAZU2MMLh7mo18GHCscz4W3UPjRc6BQamRGEFHIjqZQ56P1OhU3R4Dnd3vCCbm0WpFuGlNigqa2EQBMwUXfr_L6s2_Vw3gUIKZtVnnKsNXiLXwmOJTMOahBzNpOco2RQwH6s3oUU3SFwA5HvN_Usv7CI13eCUkPjXngqqw4zGm2i3fVGYvvhlqLATZxDH434jtx-2P4Lfn1c1XsQAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a small set of approved hosting applications. A hit is a trusted non-interpreter application running PowerShell in-process; review the command text and the host's loaded modules.

---

## General Tuning Notes

1. **IOC refresh.** The profile publishes only three domains, two hashes and two filenames. Query 1 is retrospective; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for more than 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Trust data is sparse.** Queries 4, 5 and 9 depend on `DeviceFileCertificateInfo` records within 6 hours of the event; not every module or host binary has one, so these hunts have partial coverage. Query 3 resolves certificate data per SHA1 without a time bound and is less affected.
4. **Approved-client placeholders.** Queries 6 to 9 contain empty `Approved…SHA1` lists. Populate them with verified, authorized hashes (for example a sanctioned Cloudflare Workers client or automation host) only after review; empty lists exclude nothing.
5. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; those that return no rows were additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. The false-positive rate against real activity was not measured.
6. **CD-readiness summary.** Eight of nine queries are `cd_ready: true`, all scheduled at `1H` because each uses a join, union or sequence logic (Query 2 is an alert pivot and is `cd_ready: false`).
7. **Deferred behaviors (candidates for a later extension).** The `Olkahama` session-token marker and the XOR/Base64 control-message and product-like URL-path patterns are only observable in process memory, decoded or TLS-inspected traffic, or proxy logs with URL paths (not endpoint telemetry); DNS and proxy log hunts for the three C2 hosts if those sources are onboarded; and the profile's secondary delivery leads (Microsoft 365 malicious file/URL and removed-after-delivery email alerts), since initial delivery is unconfirmed.

---

## References

- Microsoft Threat Intelligence — *Tool Profile: RemoteAxiom* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1574.001 DLL](https://attack.mitre.org/techniques/T1574/001/), [T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/), [T1583.007 Serverless](https://attack.mitre.org/techniques/T1583/007/), [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1005 Data from Local System](https://attack.mitre.org/techniques/T1005/), [T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/)
- Companion files: [`queries/threat-intelligence/2026-02/infostealer_hunting_campaign.md`](../2026-02/infostealer_hunting_campaign.md) (DLL side-loading patterns)
