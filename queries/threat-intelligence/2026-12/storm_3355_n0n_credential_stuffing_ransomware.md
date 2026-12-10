# Storm-3355 (n0n Group) — Credential Stuffing and n0n Ransomware Hunts

**Created:** 2026-12-09  
**Source date:** 2026-12-04  
**Platform:** Microsoft Defender XDR  
**Tables:** IdentityLogonEvents, EntraIdSignInEvents, DeviceFileEvents, DeviceProcessEvents, DeviceEvents, AlertInfo, AlertEvidence  
**Keywords:** Storm-3355, n0n group, n0n ransomware, .n0n, credential stuffing, password spray, password rejection fan-out, ErrorCode 50126, WrongPassword, LogonFailed, valid accounts, mass file rename, suffix appending, AES-256-CBC encryptor, double extortion, leak site, OpenCode, AsrRansomwareAudited, AsrRansomwareBlocked, ransomware behavior detected  
**MITRE:** T1110.004, T1078, T1486  
**Domains:** identity, endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Storm-3355* (Defender TI actor profile; catalog entry created 2026-12-04, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Storm-3355**, also called the **n0n group**, is a financially motivated ransomware and data-extortion operator active since September 2026 that develops **n0n ransomware** and runs its own leak-site and negotiation infrastructure. The profile reports more than 200 claimed victims globally (North America and the United States most affected) and cites public reporting that initial access comes from weak or stolen valid-account credentials and credential stuffing. The analyzed Windows encryptor is C++ code that recursively overwrites files with AES-256-CBC ciphertext and appends the `.n0n` extension; the group also reportedly used the OpenCode AI coding agent for tool development. Leak-site claims are actor claims and are not independently verified.

The profile publishes three SHA-256 hashes and the `.n0n` extension but no network indicators or hunting queries, so coverage here is **behavioral**: credential-rejection fan-out across many accounts at low retry density (domain and cloud), successful access that follows such a fan-out from the same source, the Defender ransomware verdict, and process-attributed mass renames that append a new suffix — plus a retrospective hash/extension sweep and a pivot on the Microsoft alerts the source names.

### TTP Summary

| Capability | TTP |
|---|---|
| Indicators | Published SHA-256 hashes and the `.n0n` extension (T1486) — Query 1 |
| Detection pivot | Microsoft ransomware and n0n alerts named in the source (T1486) — Query 2 |
| Credential access | Low-retry credential-rejection fan-out against domain controllers (Kerberos / NTLM / LDAP) (T1110.004) — Query 3 |
| Credential access | Low-retry invalid-credential (50126) fan-out in Microsoft Entra sign-ins (T1110.004) — Query 4 |
| Initial access | Successful domain logon after a completed credential-rejection fan-out from the same source (T1078, T1110.004) — Query 5 |
| Initial access | Successful Entra sign-in after a completed invalid-credential fan-out from the same source (T1078, T1110.004) — Query 6 |
| Impact | Defender ransomware verdict (audited or blocked) on a device (T1486) — Query 7 |
| Impact | Process-attributed mass file renames that append a new suffix (T1486) — Query 8 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Credential stuffing is a hypothesis, not a fact** | The source gives no tools, attempt counts or targeted services. Queries 3 to 6 use suggested engineering thresholds (10 or more accounts, 20 or more failures, at most 3 attempts per account in 10 minutes from one source); tune to your baseline. |
| **Shared egress and stale clients** | Corporate NAT, VPN egress, misconfigured service accounts and password-expiry storms produce legitimate fan-out. Use the `AuthorizedSourceIPs` list for approved test or egress sources after review. |
| **Success after fan-out is an association** | Queries 5 and 6 associate a later success with the same account, source, application and destination; this is not proof the successful session belongs to the attacker. |
| **Resource tenant is not the user's home tenant** | Query 4 and Query 6 group by `ResourceTenantId`; do not read it as the account's home directory. |
| **Ransomware ASR verdicts need ASR audit or block mode** | Query 7 only sees `AsrRansomwareAudited` / `AsrRansomwareBlocked` where the advanced ransomware protection ASR rule is enabled in audit or block mode; a clean result is not evidence of no encryption. |
| **Suffix-appending renames are not unique to ransomware** | Query 8 matches any process renaming many files across several directories and original types with one appended suffix (for example archive, backup or sync tools); it does not inspect ciphertext. |
| **Leak-site claims** | The profile's victim claims are unverified; do not treat a claim as confirmation of compromise. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published Storm-3355 hash and .n0n extension sweep](#query-1-published-storm-3355-hash-and-n0n-extension-sweep) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 2 | [Microsoft alerts named in the Storm-3355 profile](#query-2-microsoft-alerts-named-in-the-storm-3355-profile) | Detection | `AlertInfo` |
| 3 | [Low-retry domain credential-rejection fan-out](#query-3-low-retry-domain-credential-rejection-fan-out) | Investigation | `IdentityLogonEvents` |
| 4 | [Low-retry cloud invalid-credential fan-out](#query-4-low-retry-cloud-invalid-credential-fan-out) | Investigation | `EntraIdSignInEvents` |
| 5 | [Successful domain logon after a completed credential-rejection fan-out](#query-5-successful-domain-logon-after-a-completed-credential-rejection-fan-out) | Investigation | `IdentityLogonEvents` |
| 6 | [Successful Entra sign-in after a completed invalid-credential fan-out](#query-6-successful-entra-sign-in-after-a-completed-invalid-credential-fan-out) | Investigation | `EntraIdSignInEvents` |
| 7 | [Defender ransomware verdict on a device](#query-7-defender-ransomware-verdict-on-a-device) | Investigation | `DeviceEvents` |
| 8 | [Process-attributed mass file renames that append a new suffix](#query-8-process-attributed-mass-file-renames-that-append-a-new-suffix) | Investigation | `DeviceFileEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence *Actor Profile: Storm-3355*, transcribed from the Perception Threat Intelligence report for the catalog record (Indicators section); the original public source was not supplied, so values were not re-checked against a public page. The profile lists no domains, IP addresses or URLs. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to the Sentinel Data Lake for more than 30 days.

| Type | Value | Context |
|---|---|---|
| SHA-256 | `340172627CDF40927784956BE784BD2B3F5D1584CB79CF31064F387BBE9ACB28` | Structured Storm-3355 indicator; specific file/component role not established |
| SHA-256 | `886B3608D05069D314FA6300404DE6627F96B13A95C5633F6C91DFC2A545AC87` | Structured Storm-3355 indicator; specific file/component role not established |
| SHA-256 | `D1FD3A8AC4ADA74B8CCBCDF5134797ACFF401B7FB50E16549B337781DFE1A486` | Structured Storm-3355 indicator; specific file/component role not established |
| File extension | `.n0n` | Extension appended to files by the analyzed Windows encryptor; behavioral pivot, not a unique hash or standalone proof of compromise |

Behavioral pivots that are **not** indicators: the Defender detection names the source lists (`Ransom:Linux/N0n`, `Behavior:Win64/n0nNote`, and the alert titles in Query 2), the OpenCode AI coding agent, and the leak-site and negotiation infrastructure (no addresses supplied).

---

## Query 1: Published Storm-3355 hash and .n0n extension sweep

**Purpose:** Retrospective sweep for the three published SHA-256 hashes (as the file, as the launched process, or as the initiating process of a file event) and for any file created or renamed with the `.n0n` extension. A clean result is the expected outcome; a hash hit is a published Storm-3355 indicator, and a `.n0n` hit is a strong ransomware-impact signal.  
**Severity:** High  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Storm-3355 hash or .n0n file observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A published Storm-3355 hash or a .n0n file was observed. Isolate the device, preserve the file and process memory, check Queries 7 and 8 for encryption behavior on the same device, review preceding sign-ins for the account (Queries 3 to 6), and scope the indicators fleet-wide."
adaptation_notes: "Multi-table union, so scheduled 1H rather than NRT. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the match logic was proven with a synthetic datatable positive/negative for each branch. The .n0n branch is contextual (extension only); hash matches are high confidence."
-->

```kql
let FileHashes = dynamic(["340172627cdf40927784956be784bd2b3f5d1584cb79cf31064f387bbe9acb28", "886b3608d05069d314fa6300404de6627f96b13a95c5633f6c91dfc2a545ac87", "d1fd3a8ac4ada74b8ccbcdf5134797acff401b7fb50e16549b337781dfe1a486"]);
union isfuzzy=true
    (DeviceFileEvents
    | where Timestamp > ago(30d)
    | where SHA256 in~ (FileHashes) or InitiatingProcessSHA256 in~ (FileHashes) or FileName endswith ".n0n"
    | extend Source = "File", Indicator = case(SHA256 in~ (FileHashes), SHA256, InitiatingProcessSHA256 in~ (FileHashes), InitiatingProcessSHA256, FileName)),
    (DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where SHA256 in~ (FileHashes) or InitiatingProcessSHA256 in~ (FileHashes)
    | extend Source = "Process", Indicator = iff(SHA256 in~ (FileHashes), SHA256, InitiatingProcessSHA256))
| project Timestamp, ReportId, DeviceId, DeviceName, Source, ActionType, Indicator, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W227bRhD9lQGfJIAySPEqBykg1A2shxRurDfLKJa7Q3FbcsnuLq0ojvvtnSV1sZM4KPrQvlSAQHJ2di7nzB7y0VOsQe_Su-mLWpoKBdzaVjezKEoSqJipgCkBFypQgB8tKiNbBWaH2Hm-90ePer8mOwWo0cI7WeM17UEDb0HsKbTkk7uNF8VBmM3TecZFGQeLeZbl8SJJC6RrIeZFVCYiTPKYF9mCl1EYpHEZ5VlR4ILxYp5vPB82Xp6nRZQGuQiSIF2IKIxLlkZBEAexwJSil4u0CCO2SHiSRlGZ8kUoSj5nSZwwnmdjFBGWImI54zETLIuLnPOCykrCKM4WGeMlVRgWWVkkAYZpEi-KKKJ6KRKGLM7TjXc_fbNRvXJASFP2nz7t31rd40YB_SZX-CA5OiR-ekBlzWj-DLsKNYJUWzSWtv5qZYOTKfwAbNtOwmr60u_2ejlPUnL_EyZnVKfQalgpaSWzFOlGtxyN-Y6ve_yZCAZUwuykrQgAx-XGO6YbSCXS215zJNY2ntvjoFopITmjYSArZwYnr-TxD8X6f7uyVz39U8HTqf8Cz4Pbfwzp66Ad9n2JmyzLfwzblNJ9hk63vyG3sKbejGVN58MH7FptV8KHEZvznUPOP5Tlw5I7VNb7Dp8VdYaY7tpaoL5htvpGEWe3r5aWnLe9sm6VRED3NV6h4Vp2Lh9JwQe0ujUdlS0fcBQLKAkPWyH9NSJ0Z7W5Xs4cPNUoGxNmBreSsvtweKhZr7hz7sb8vuPssCZPxR1XoS2BDQEA3bhMBwVz-Znaj3aukVmKRzaNTgAFDIfDBXwpdRewBF4jU-Ro-trSiR-88KNrz4XoLW8bfEMpB7Ws5ODDnrd4FlR5psEVxcZspz2GcKNGNFOmbXZM40w2HSP2jdwqVl8Q2qxGbdfS1k60v5Rq6mcIODTZFgb1gytRwePjeUCeno5h_mft32Kt1EjvSsX3K_Veqt6i8S7TwPekssQRq6_pyJIpvAgO1NwSCFraPfFSyW11ZOxHAmDbamdeDTlooZFW4xp5pSTloCh33jqkF5V3T2cTqc2GtArFqAa07C2_3eVxgtizGdoRX8c5uoCVaWsqYIBSDPPkE304LJ_4HyA6ktpgQ9X6QHPAf4df6HNB0rhkg08-sEug6P0wglBgxR4k2ejeRTPuxXXMo-mKO5eOo3Bz48CdSWVOM8pGVYLJMU0EtoV0OpJmeNvhYfYObNLWGtHOdlKgI4mmjhC_wnKYzgGru8eD1akoQfee8UoqPDmvxDuJtSDPR--6NaMkXnrnw-Y9EclmaQzSN5L7Sni6f_oL90858XQJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is a published Storm-3355 hash or a `.n0n` file; isolate the device and scope the indicator fleet-wide.

---

## Query 2: Microsoft alerts named in the Storm-3355 profile

**Purpose:** Surfaces Defender alerts whose titles match the detections the source profile recommends reviewing for this actor (ransomware-linked threat actor, ransomware behavior in the file system, human-operated activity, possible data exfiltration, suspicious-file lateral movement, and any alert naming `n0n`) together with the affected devices. Several of these titles also fire for unrelated threats, so treat them as leads and corroborate with the other queries. A clean result means none of those alerts fired.  
**Severity:** Medium  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Alert pivot over AlertInfo/AlertEvidence, not a detection candidate (alerts are already first-party detections). Executed in Advanced Hunting; the title match was proven with a synthetic datatable positive/negative. Alert titles can change as Microsoft renames detections; refresh from the current profile."
-->

```kql
let AlertTitles = dynamic(["Ransomware-linked threat actor detected", "Ransomware behavior detected in the file system", "Potential human-operated malicious activity", "Possible data exfiltration", "Possible lateral movement involving suspicious file"]);
AlertInfo
| where Timestamp > ago(30d)
| where Title has_any (AlertTitles) or Title has "n0n"
| join kind=leftouter (AlertEvidence | where Timestamp > ago(30d) | where EntityType == "Machine" | summarize Devices = make_set(DeviceName, 10) by AlertId) on AlertId
| project Timestamp, AlertId, Title, Severity, Category, ServiceSource, DetectionSource, Devices
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit is a Microsoft alert named in the profile; open the alert, review the device timeline and pivot to Queries 1, 7 and 8 on the same device.

---

## Query 3: Low-retry domain credential-rejection fan-out

**Purpose:** Detects stuffing-like behavior against domain authentication: within 10 minutes, one source IP produces `LogonFailed` / `WrongPassword` events over Kerberos, NTLM or LDAP against the same destination for at least 10 distinct accounts and 20 failures, with no account attempted more than 3 times. A hit is an indicator of stuffing or spraying, not proof of a stolen credential corpus.  
**Severity:** Low  
**MITRE:** T1110.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Credential-rejection fan-out from {{SourceIP}} against domain authentication"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "A single source rejected credentials for many accounts at low retry density. Confirm whether the source is an approved test or shared egress, identify the affected accounts and check Query 5 for a successful logon from the same source. If unexpected, block the source, review the affected accounts for successful access and require password resets or MFA re-registration where warranted."
adaptation_notes: "Row-level join logic with windowed aggregation, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the threshold logic was proven with a synthetic datatable (a qualifying fan-out matches; high-retry, too-few-accounts and too-few-failures cases do not). Thresholds (10 accounts, 20 failures, at most 3 attempts per account, 10 minutes) are suggested starting points per the source, not observed actor counts; tune to your baseline and populate AuthorizedSourceIPs only after review. False-positive rate against real activity was not measured."
-->

```kql
let Window = 10m;
let MinAccounts = 10;
let MinFailures = 20;
let MaxAttemptsPerAccount = 3;
let AuthorizedSourceIPs = dynamic([]); // PLACEHOLDER - narrowly approved authentication-test sources only
let Failures = materialize(
    IdentityLogonEvents
    | where Timestamp > ago(30d)
    | where ActionType =~ "LogonFailed" and FailureReason =~ "WrongPassword"
    | where Protocol in~ ("Kerberos", "Ntlm", "Ldap")
    | where isnotempty(DestinationDeviceName) or isnotempty(DestinationIPAddress)
    | extend AccountKey = tolower(trim(@"\s+", AccountUpn)),
        SourceIP = tolower(trim(@"\s+", IPAddress)), ApplicationKey = tolower(Application),
        ProtocolKey = tolower(Protocol), DestinationNameKey = tolower(DestinationDeviceName),
        DestinationIPKey = tolower(DestinationIPAddress)
    | where isnotempty(AccountKey) and isnotempty(SourceIP) and SourceIP !in~ (AuthorizedSourceIPs)
    | summarize arg_max(Timestamp, *) by ReportId, AccountKey, SourceIP, ApplicationKey,
        ProtocolKey, DestinationNameKey, DestinationIPKey
    | project Timestamp, ReportId, AccountUpn, AccountKey, SourceIP, ApplicationKey,
        ProtocolKey, DestinationNameKey, DestinationIPKey, Application, Protocol,
        DestinationDeviceName, DestinationIPAddress, ActionType, FailureReason
);
let PerAccount =
    Failures
    | project SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime = Timestamp
    | distinct SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime
    | join kind=inner (Failures) on SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey
    | where Timestamp >= AnchorTime and Timestamp <= AnchorTime + Window
    | summarize AccountAttempts = count(), arg_max(Timestamp, *) by SourceIP, ApplicationKey,
        ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime, AccountKey;
PerAccount
| summarize Accounts = count(), Failures = sum(AccountAttempts),
    PeakAccountAttempts = max(AccountAttempts), arg_max(Timestamp, *) by SourceIP,
    ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime
| where Accounts >= MinAccounts and Failures >= MinFailures and PeakAccountAttempts <= MaxAttemptsPerAccount
| summarize arg_max(Timestamp, *) by SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey
| project Timestamp, ReportId, AccountUpn, SourceIP, Application, Protocol,
    DestinationDeviceName, DestinationIPAddress, ActionType, FailureReason,
    Accounts, Failures, PeakAccountAttempts, AnchorTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XTXPbNhD9K1uepIZ2pKTtwakz1djJRBPZVRNlcogyGZhcSohJgAVBy6zr_PY-8EukJWeaTDLTQz0-iMBiP95bLHZvPCUS9o68md4cGLamoFAnQioKDIesrBQx1j9yYKVWFAl1oHPr-d6fOZtiwdcWZ2O29FaqUG_omMaj5MlSuaUzqSZBoHNls3J9u_xcyDg37JYftcviemItJ6nN5mzqgxB4XO9PcrvWRv7F4Wudm4Cnc3c8LOC_DAbv3g-f0MOHNJ9NTp69-H12-uwVHZASxuhNXJBIU6OvOCQBLS6qQLh4DixnlrJSX0ZaxUVlq-NfIiwbgADDg6Ui_E1LWGwx0yutnl3hI6s2_qbNmg2TVCuohfoPViY8GNJTEis9GK-HfblJiemiSJmOP9HSKxU60xwuPRIqbPx4xSID-KXQW6PVai6ybKMNxPoa50ZbHegYLnyiwdJ7yeaCjc6Wno-j5zZOql-zUKRL7447MlO6xL8YnDr_VQnRKV_JgM-RJEPS5h6h6XwShsAra1UiMRgB1DS-5AJQWh3rDZuBNTIZ_Abfl9kD508t9CZVw6FfKXB_Dc2fObm1O4SaNI1rXvv2Ohtd_Q1YfeFmFQo7Abr4-3L7Ieqo78Fz79ld5HbI2GI4LJOis9VAVG20gP1Q0r_nwrRGsjxJhNsjYVYfEnE9WCBVMyuS1Kcfh3RR0CtOtbHT0O-Q6Lc27sK9H9d9GPo7yDRO4Yq6OkMdV3acQJJ8f4d6uvz2_H5yt-zfUVQT63fuud-_0Us1rItbt-JVVpoSdBece-P9qjBVgBRxeCM7W9gbk6F08t_PZmPno8Zzc4n341gqxYYGTeyoOOpbGu9fsTZeenrcRcJdpe3er729B_U7t3uPavqaJwx4lt8D1JF7r9h3yt3W3e5NQaJtk2yp9rje87nzAkJwcCe6ps7NWVzuBu5i3TnwL1CodH7jFNs-tnWQILvbmHSe2Wav_XR7-0JETuztVvqwfjntX5PRX1A299rdKW_fprQ1ZNYwbxPK34dolzL0liaPGfYCI1OnHh3mKVuEmFFm8yhCf3UQy0umC16LK4muRKzQsaKTq1vXfpN3RBtp11gejyiRKrfOCa247vvQRDgIw9y1gJ0WjB5Sr9ciLls9QhtpqGmsfDpfzM5cYzQ7ncxbP2CeMsBG4RY1ipyjlmLgY50vbXkV3Vx8NEKT3UDlHCelGwkcL_GCc4lGTtu1UPSYXJeZHdKE1tKiO4Aa9H-hix4WddSC5tzMUiMK_Pah1rq4sY9_ASEdc7frRy0waZ4dgg8Rs7ELaWM3KJx8Zi6gyOiEbm6aTLu9_Tw1je7_yf7vkB0ZxmyngmKqzioAvaNfRr4nFQahKxG_AJBYGh-OavJeAyuDecgNgnrTUHqCuWmlTdHLGFx7lA2IJNIaXnCwVhLGoO6dtxiPx6PD0egn7z0qAAc6STBBcFiVGIh4E8oQTNxyWaUf8NnGkZXAJ0IVHaBBAybTerhllcHXQzrRKpImca8DCDQVi5XeCtV2ZCxnRIfmWsAO8aoqfbI0GRXlSRFFlSs9eoM1B5f0h5uU6ecqJfA-lBhEeQyvVi5T3JVpc6hy4ZCmEeWKr9NSq08XsYamrY8-wrmSvLnHuDPVMSTKX6VLjlyJbEqbREcw7BLd0NnzCb5wqVfIVVOlcfV2bjBGC9Afuvyoht9TRpLJmpl3N_WqewhA1JuMTSs5DZ9LjkOI3Xhv5ueOx_ZN8m6RV9kkgwvekTU5376__QdXVoZZkhAAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a short list of known scanners and misconfigured clients. A hit is a source that failed password checks for many accounts at low retry density; identify the source and check Query 5.

---

## Query 4: Low-retry cloud invalid-credential fan-out

**Purpose:** Cloud counterpart of Query 3: within 10 minutes, one source IP produces Microsoft Entra sign-in failures with `ErrorCode` 50126 (invalid username or password) against the same application and resource tenant for at least 10 distinct accounts and 20 failures, with no account attempted more than 3 times. No later success is required. A hit does not prove credential stuffing.  
**Severity:** Low  
**MITRE:** T1110.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Invalid-credential fan-out from {{SourceIP}} against Microsoft Entra sign-in"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "A single source failed sign-in with invalid credentials for many accounts at low retry density. Confirm whether the source is an approved test, shared egress or a stale client, identify the affected accounts and check Query 6 for a successful sign-in from the same source. If unexpected, block the source in Conditional Access, review the affected accounts for successful sign-ins and require password resets or MFA re-registration where warranted."
adaptation_notes: "Windowed aggregation over a large table, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the threshold logic was proven with a synthetic datatable (a qualifying fan-out matches; high-retry, too-few-accounts and too-few-failures cases do not). Thresholds are suggested starting points; tune to your baseline and populate AuthorizedSourceIPs only after review. False-positive rate against real activity was not measured."
-->

```kql
let Window = 10m;
let MinAccounts = 10;
let MinFailures = 20;
let MaxAttemptsPerAccount = 3;
let AuthorizedSourceIPs = dynamic([]); // PLACEHOLDER - explicitly approved authentication-test sources only
let Failures = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode == 50126
    | where isnotempty(IPAddress) and isnotempty(ApplicationId) and isnotempty(ResourceTenantId) and isnotempty(ReportId)
    | extend AccountKey = tolower(trim(@"\s+", AccountUpn)),
        SourceIP = tolower(trim(@"\s+", IPAddress)), AppKey = tolower(ApplicationId),
        TenantKey = tolower(ResourceTenantId),
        NativeKey = iff(isnotempty(RequestId), strcat("request:", tolower(RequestId)), strcat("event:", ReportId))
    | where isnotempty(AccountKey) and isnotempty(SourceIP) and SourceIP !in~ (AuthorizedSourceIPs)
    | summarize arg_max(Timestamp, *) by NativeKey, AccountKey, SourceIP, AppKey, TenantKey
    | project Timestamp, ReportId, RequestId, AccountUpn, AccountObjectId, AccountKey,
        SourceIP, AppKey, TenantKey, Application, ApplicationId, ResourceTenantId, ErrorCode
);
let PerAccount =
    Failures
    | project SourceIP, AppKey, TenantKey, AnchorTime = Timestamp
    | distinct SourceIP, AppKey, TenantKey, AnchorTime
    | join kind=inner (Failures) on SourceIP, AppKey, TenantKey
    | where Timestamp >= AnchorTime and Timestamp <= AnchorTime + Window
    | summarize AccountAttempts = count(), arg_max(Timestamp, *) by SourceIP, AppKey, TenantKey, AnchorTime, AccountKey;
PerAccount
| summarize Accounts = count(), Failures = sum(AccountAttempts),
    PeakAccountAttempts = max(AccountAttempts), arg_max(Timestamp, *) by SourceIP, AppKey, TenantKey, AnchorTime
| where Accounts >= MinAccounts and Failures >= MinFailures and PeakAccountAttempts <= MaxAttemptsPerAccount
| summarize arg_max(Timestamp, *) by SourceIP, AppKey, TenantKey
| project Timestamp, ReportId, RequestId, AccountUpn, AccountObjectId, SourceIP,
    Application, ApplicationId, ResourceTenantId, ErrorCode,
    Accounts, Failures, PeakAccountAttempts, AnchorTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XS3PbNhD-K1ueqIZSJLv1Qakz1fgx0dR21FieHixPBiZBCTEJsABomXXd395dgi9ZcsaT9tBDdRKBxT6-7wOwePQkS7k39s7Uuq-51QWEicojEPKeJSLqh5pHXFrBEoiZ7KvceoH3e851MecPFhcm3MJvQkZqDYcwGqbvFpKGzoWchKHKpTXleDt8ykSSa07De80we5hYy9PMmhnX1UI02K_mJ7ldKS3-4NGlynXIpzNaHhWYvAj965veO3j7FmZnk6OTDx_Pjk8-QR_4Q5aIUNikAJZlWt3zCBj6oWpCZoWSfcuNBVN6NKBkUrhonQxTZrnG4jG0v5CAvxNpNZtGl2Ipp_LkHr0ZN_EnrFdcc0RuiW7R_WcrUu734D2wpfJHq96m3YnWSh-piMPhIfw4HO0dPPNjpCohKfzpbBJFmJDpAZNRd2aSUZFlNdNoa_YTd8XNuWTS7jTIlKaJOjRyytGkYuAXXiAGViVqzbVvtUj9nxfeYmHeLLygNrrKZK8XOAf0qxn6ysq2nh66ybLNOJs1dTy7MjaNt0rs2F-gj3vu7EUc-xuFo4ZNaQ_GaozmLzztBseUYuu_NuxacuK9tGsQ7L3IXgvmFv41Vm6iQe47If8Cf4fomyAmT1NGc8D08nPKHvw5is1YlmYBfN-D26KtPujQGTRBauCDFtbaOW6WLzy00HFZl0n_KkC6Amj-f7yllZ1JirCtjR3By6Ga940PF3WT5qDdPgvZq06J7tHhYtY7-XllX89Dhog7FY-6aTCoXUQCN7d8vY963RclJNzhQXkopOQa_Dq3Hp48r2HF6arJB94fdjMl_bRzP23MvakO6G3xVHDVZy_WW377qPUXdfXKursKQH5abhZyRwYboTvnLxr6z5Ksd_iMs7vt_CnlrQX_uBjK2eHf5Ivwd-84wr_J2801nzS3K1tkaefFt4nQt-ROHv6VXdzEcJh_4xatV1dgtQwHu3DpAo_Nhs4TfsxNqEVGobDlOCo7lHIN1xnTFlQMv1JPAvtjWAu7wq02GkIqZG4piJK8uubx6iFgopxu_HMRamVUbN2lDgbv9D4ujWviyFXnni4vafCr1ghywzV1T6A0ZMyYtdJ0wy6ZkNhWYKMBhmZZC1OpBF3hBLYECmJcziwknOEqzLo5YFhXW3vDJq3A5SVVbYHLS-SwwUkVatSumIR9oPbDDOBCQUJdDEoqxKoN3j9AN53Azm4AE1gJC5HCavFWgrJPgk7TZ2wex9jSDJAJlnBt59hRUcM4fbFBhFirFB4fa-08PTWgvIB47ft_mv8LNMdlHyTDYirPHbTe-GAYeIJ4QEw-YF04NBoMK9ousR3Swhb0GlDrmswjzGapNI0eNYEmZW5okgqr8agIV1LQSeSNr735aDQaDobDH7wb3PU8VGmKvSiPJiGBiibeBLmTy6RhmaBCNGpCS7xq2triTIl9ymTRwRqZwBeLe_GgncH0B3CkZCx0Skc98qoduS6UIH7ahwS9HLAfXDGMAnxJvSzpA8VlsXh8QwmMHYAoU4iL0hOLYzxV6RXSZTxc8fCukvWBU0lNYZwnrVhpTzVic0kNYBpDLvGhU_oN4DZR6KubtaSaIkEAIssO_QDLvhd8_UJSlMJ2AqYSdSmoZh-QyrktSz8_neAXviGXKGzt9oG7MtdMa9wBKEPknfCwxTFHsYmK1uvHanReZHSyXOGGayyn0angSYRmj97V7IJE0NxX3hOK0kwMpuCNrc75083T3zigSc_RDgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a short list of known scanners and stale clients. A hit is a source that failed sign-in for many accounts at low retry density; identify the source and check Query 6.

---

## Query 5: Successful domain logon after a completed credential-rejection fan-out

**Purpose:** Escalation of Query 3: for each qualifying fan-out seed (10 or more accounts, 20 or more failures, at most 3 attempts per account in 10 minutes), reports a `LogonSuccess` for one of the same accounts from the same source, application, protocol and destination within 10 minutes after the last failure. The association is not session attribution, but it is the point where a stuffing attempt may have succeeded.  
**Severity:** Medium  
**MITRE:** T1078, T1110.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Domain logon succeeded for {{AccountUpn}} after credential-rejection fan-out from {{SourceIP}}"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "A source that rejected credentials for many accounts then succeeded for one of them. Treat the account as potentially compromised: review the logon, reset the password, revoke active sessions and tickets, and review activity on the destination and for lateral movement from the account since the success."
adaptation_notes: "Sequence logic over several windowed joins, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the logic was proven with a synthetic datatable (a success within 10 minutes of a qualifying fan-out matches; a late success, a non-member account and a non-qualifying seed do not). Same thresholds and approved-source placeholder as Query 3. False-positive rate against real activity was not measured."
-->

```kql
let Window = 10m;
let SequenceWindow = 10m;
let MinAccounts = 10;
let MinFailures = 20;
let MaxAttemptsPerAccount = 3;
let AuthorizedSourceIPs = dynamic([]); // PLACEHOLDER - approved authentication-test sources only
let Records = materialize(
    IdentityLogonEvents
    | where Timestamp > ago(30d)
    | where ActionType in~ ("LogonFailed", "LogonSuccess")
    | where Protocol in~ ("Kerberos", "Ntlm", "Ldap")
    | where isnotempty(DestinationDeviceName) or isnotempty(DestinationIPAddress)
    | extend AccountKey = tolower(trim(@"\s+", AccountUpn)),
        SourceIP = tolower(trim(@"\s+", IPAddress)), ApplicationKey = tolower(Application),
        ProtocolKey = tolower(Protocol), DestinationNameKey = tolower(DestinationDeviceName),
        DestinationIPKey = tolower(DestinationIPAddress)
    | where isnotempty(AccountKey) and isnotempty(SourceIP) and SourceIP !in~ (AuthorizedSourceIPs)
    | summarize arg_max(Timestamp, *) by ReportId, AccountKey, SourceIP, ApplicationKey,
        ProtocolKey, DestinationNameKey, DestinationIPKey
    | project Timestamp, ReportId, AccountUpn, AccountKey, SourceIP, ApplicationKey,
        ProtocolKey, DestinationNameKey, DestinationIPKey, Application, Protocol,
        DestinationDeviceName, DestinationIPAddress, ActionType, FailureReason
);
let Failures = materialize(Records | where ActionType =~ "LogonFailed" and FailureReason =~ "WrongPassword");
let PerAccount = materialize(
    Failures
    | project SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime = Timestamp
    | distinct SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime
    | join kind=inner (Failures) on SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey
    | where Timestamp >= AnchorTime and Timestamp <= AnchorTime + Window
    | summarize AccountAttempts = count(), LastAccountFailure = max(Timestamp) by SourceIP,
        ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime, AccountKey
);
let QualifiedSeeds =
    PerAccount
    | summarize Accounts = count(), Failures = sum(AccountAttempts),
        PeakAccountAttempts = max(AccountAttempts), SeedEnd = max(LastAccountFailure) by SourceIP,
        ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime
    | where Accounts >= MinAccounts and Failures >= MinFailures and PeakAccountAttempts <= MaxAttemptsPerAccount;
let Members =
    QualifiedSeeds
    | join kind=inner (PerAccount) on SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey, AnchorTime
    | project SourceIP, ApplicationKey, ProtocolKey, DestinationNameKey, DestinationIPKey,
        AccountKey, SeedStart = AnchorTime, SeedEnd, Accounts, Failures, PeakAccountAttempts, LastAccountFailure;
Members
| join kind=inner (Records | where ActionType =~ "LogonSuccess") on SourceIP, ApplicationKey,
    ProtocolKey, DestinationNameKey, DestinationIPKey, AccountKey
| where Timestamp > SeedEnd and Timestamp <= SeedEnd + SequenceWindow
| summarize arg_max(SeedEnd, *) by ReportId, AccountKey, SourceIP, ApplicationKey,
    ProtocolKey, DestinationNameKey, DestinationIPKey
| project Timestamp, ReportId, AccountUpn, SourceIP, Application, Protocol,
    DestinationDeviceName, DestinationIPAddress, ActionType, SeedStart, SeedEnd,
    LastAccountFailure, Accounts, Failures, PeakAccountAttempts
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YbXPTRhD-K1d9kosSbOi0ndAw9ZAweAjUTZzhA2aYQ1rHR6Q7cXdyUF3z27srnd4shaEpdKYzzRfQvezLs8_u7XrrSZ6Ad-RdZGEIxqyymEUq4UKyWF0pyfjKgmachSpJY7AQsVBDBNIKHh9oeA-hFXhsxeWByqwXeB8y0PkCPloUihfYKyEjdcOO2WScPFpKWroAPCRDGNh6IeQ0DFUmrSnWm-WnXMSZBlp-UC_zj1NrIUmtmYN2F_HAQ7c_zexaafEHRBcq0yHM5nQ9ytFnEfqv34wesfv32fxs-uT02W9nJ6fn7IDxNNVqg35yvEx-hpw8PLBgLDOFGMOUjPNSxTmESkckNuGIFKKC6vylZPg3K3Cy-RkhebrBD1Nu_Mlu1qCBCXmFUlH6WysS8EfsMeNXyp-sR91z0wLkRZ7SlU_MX3qFSIIEoqUXMLfggrj09u7PtbIqVHF1-znod6CVKa--tHHihEQ87V0WRqoC49w_IWtlgccJbEQIL5E8I6b0LYdm82kUYcxMLRJ5ATJiLlTPIUfgrIrVDWjfapH4vy695dLcI3vcoctUjkZBKYD-qlB-5majd4Ri0jR2Qezqa2205VdgdQ9Xqyiw5SD53z03DFFLfAeeW-_2kesFo8FwxDhi2tqqICo3asC-K8I_kBS1EpMlCac9xvXV24R_9BdITGN5kgbs-xF7lyPhU6XtLApaQQxqHftwD-M6hGHQQ6YyCvORygxrmdIzAkny7Q3qyArq-8PBbaK_J8gFNmhldcBcdTsHbpRcypErYK2i1y4vVdEZqA_Hn9hedSg40JFfHnqllbyac2NuUBZmvVPZKaT9mlZZtB-cW_G-E8wyRIpSvNGGOuyVykjQ-W-ns9LzXuEreI1v1LGQEh9Bv_IdK578msq7KV77yx4ft5GgMDZ7v3T27rlntp_HLpbVM4l4Ft8-1rEzbqzbdp4VEW_lfJHwtaMNzb8q3O28bZj_e4asWwksUgD0vJbKG3Le6mnHxVb-4EF_D4xO1Qd-3ceK0OhdYmTSKUaj3O_D-K_Att8hOOeRM-0eqpX71V79SXtDbiO1BhurqumCBJuHOiTdQN2aO42Yr509Q6B8i6rUimP7nUGvLyzXVC3bnHYcqcltGjIGQ6gPpSMC7sBeygFIv-gVaFrCz8Lu0usO2Ldyd6CC1bnSq17Vxr29cYDE9NuQGs5_0ITcoS7_jeZjUHmvSbhzg1DzrKFWKbFPmy_mHE5rOosBlYdapKQLZ7ZTE_K4sISpFWY3TnPs4RFbYZMPPFyzD0W-5zi6VEMfM2gQ8ydjGgQShQTgtf4HzeKqNoVbXMFp6iH-z9WclIZM13YgzVFWImSGMxeWW13gjfWKtRldWKQkkJU4qDHDk0YxW2mVNMvl2BbQbNdEJq2GIqJm1ASA3Qi77tjghmASFyPalSeHbIEr2ECpUJQ3hWHYgyMextAneqfFu6xUh_8yYekIyUkxma1LF86MzVYrQtThge9KztZ8g5aTszhvR4cYLB6DtgthYxrYT9pTen2sQGW7bYi52znrPze2l3BttxWHd7tK2__c-I9wY6XLKprP5IvSMu_ox3HgoSjQGx4_QzdxaXI4dpG9gA229jbHsCYQiSypQv4Ee_4rpWljJgURZlqAivuJsBoWEK6lQGUo7rW3mIx_-hm3FpPJZHw4Hv_gvcGqgi9TkuCgD1FZw_CoN3VQo48Y5JKDnZ-TyrAlXOZNrOgnmD12N3FNEGUNKIxQqxjCkTA4BxcS47z43QrjLQxER6h0I-CmDBbRhfhjoLyfukmI1jbqmgRaQSiXASvbJSvCayDu0oeTVpxDIOl9JUFtutAxsjmmOYrHSO0NIC624WBltsGJBkpWlhymoJY_H50Axl84GF9v3So9C4jqpQFdn5xFTwXEER7bepfzlwR6XQi8HZLBTA366x1ZncHuze4vElJiTf4TAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a successful domain logon for an account that was part of a qualifying fan-out from the same source; treat the account as potentially compromised.

---

## Query 6: Successful Entra sign-in after a completed invalid-credential fan-out

**Purpose:** Cloud counterpart of Query 5: for each qualifying 50126 fan-out seed (same thresholds as Query 4), reports a successful Microsoft Entra sign-in (`ErrorCode` 0) for one of the same accounts from the same source, application and resource tenant within 10 minutes after the last failure. The success lookup is restricted to the source IPs of qualifying seeds so the query stays within Advanced Hunting limits over 30 days. The association is not session attribution.  
**Severity:** Medium  
**MITRE:** T1078, T1110.004

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Entra sign-in succeeded for {{AccountUpn}} after invalid-credential fan-out from {{SourceIP}}"
impactedAssets:
  - type: user
    identifier: accountUpn
recommendedActions: "A source that failed sign-in with invalid credentials for many accounts then signed in successfully as one of them. Treat the account as potentially compromised: confirm with the user, revoke sessions and refresh tokens, reset the password, review MFA methods and review mailbox, SharePoint/OneDrive and Graph activity since the sign-in."
adaptation_notes: "Sequence logic over several windowed joins, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). The success lookup is pre-filtered to the IPs of qualifying fan-out seeds (a restructuring of the source rule that preserves its logic) because the unfiltered form exceeded Advanced Hunting execution limits over 30 days. Executed in Advanced Hunting and the logic was proven with a synthetic datatable (a success within 10 minutes of a qualifying fan-out matches; a late success, a non-member account and a non-qualifying seed do not). Same thresholds and approved-source placeholder as Query 4. False-positive rate against real activity was not measured."
-->

```kql
let Window = 10m;
let SequenceWindow = 10m;
let MinAccounts = 10;
let MinFailures = 20;
let MaxAttemptsPerAccount = 3;
let AuthorizedSourceIPs = dynamic([]); // PLACEHOLDER - approved authentication-test sources only
let Failures = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode == 50126
    | where isnotempty(IPAddress) and isnotempty(ApplicationId) and isnotempty(ResourceTenantId) and isnotempty(ReportId)
    | extend AccountKey = tolower(trim(@"\s+", AccountUpn)),
        SourceIP = tolower(trim(@"\s+", IPAddress)), AppKey = tolower(ApplicationId),
        TenantKey = tolower(ResourceTenantId),
        NativeKey = iff(isnotempty(RequestId), strcat("request:", tolower(RequestId)), strcat("event:", ReportId))
    | where isnotempty(AccountKey) and isnotempty(SourceIP) and SourceIP !in~ (AuthorizedSourceIPs)
    | summarize arg_max(Timestamp, *) by NativeKey, AccountKey, SourceIP, AppKey, TenantKey, ErrorCode
    | project Timestamp, ReportId, RequestId, NativeKey, AccountUpn, AccountObjectId, AccountKey,
        SourceIP, AppKey, TenantKey, Application, ApplicationId, ResourceTenantId, ErrorCode
);
let PerAccount = materialize(
    Failures
    | project SourceIP, AppKey, TenantKey, AnchorTime = Timestamp
    | distinct SourceIP, AppKey, TenantKey, AnchorTime
    | join kind=inner (Failures) on SourceIP, AppKey, TenantKey
    | where Timestamp >= AnchorTime and Timestamp <= AnchorTime + Window
    | summarize AccountAttempts = count(), LastAccountFailure = max(Timestamp) by SourceIP,
        AppKey, TenantKey, AnchorTime, AccountKey
);
let QualifiedSeeds =
    PerAccount
    | summarize Accounts = count(), Failures = sum(AccountAttempts),
        PeakAccountAttempts = max(AccountAttempts), SeedEnd = max(LastAccountFailure) by SourceIP,
        AppKey, TenantKey, AnchorTime
    | where Accounts >= MinAccounts and Failures >= MinFailures and PeakAccountAttempts <= MaxAttemptsPerAccount;
let Members =
    QualifiedSeeds
    | join kind=inner (PerAccount) on SourceIP, AppKey, TenantKey, AnchorTime
    | project SourceIP, AppKey, TenantKey, AccountKey, SeedStart = AnchorTime, SeedEnd,
        LastAccountFailure, Accounts, Failures, PeakAccountAttempts;
let SeedIPs = toscalar(Members | summarize make_set(SourceIP));
let Successes =
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode == 0
    | where IPAddress in~ (SeedIPs)
    | where isnotempty(IPAddress) and isnotempty(ApplicationId) and isnotempty(ResourceTenantId) and isnotempty(ReportId)
    | extend AccountKey = tolower(trim(@"\s+", AccountUpn)),
        SourceIP = tolower(trim(@"\s+", IPAddress)), AppKey = tolower(ApplicationId),
        TenantKey = tolower(ResourceTenantId),
        NativeKey = iff(isnotempty(RequestId), strcat("request:", tolower(RequestId)), strcat("event:", ReportId))
    | where isnotempty(AccountKey) and isnotempty(SourceIP) and SourceIP !in~ (AuthorizedSourceIPs)
    | summarize arg_max(Timestamp, *) by NativeKey, AccountKey, SourceIP, AppKey, TenantKey, ErrorCode
    | project Timestamp, ReportId, RequestId, NativeKey, AccountUpn, AccountObjectId, AccountKey,
        SourceIP, AppKey, TenantKey, Application, ApplicationId, ResourceTenantId, ErrorCode;
Members
| join kind=inner (Successes) on SourceIP, AppKey, TenantKey, AccountKey
| where Timestamp > SeedEnd and Timestamp <= SeedEnd + SequenceWindow
| summarize arg_max(SeedEnd, *) by NativeKey, AccountKey, SourceIP, AppKey, TenantKey
| project Timestamp, ReportId, RequestId, AccountUpn, AccountObjectId, SourceIP,
    Application, ApplicationId, ResourceTenantId, ErrorCode, SeedStart, SeedEnd,
    LastAccountFailure, Accounts, Failures, PeakAccountAttempts
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1YbXPbNgz-K5w-yauT2n3bzl168yVp61vTeo17-1D3eowEx2wkUiWpJJrn_fYBlKgX28ly3fZll3yKCRAEHjwEQK0CyVMIRsFpHkVgzCJP2LG0mjMjzuWekIwvLGjGWaTSLAELMRPykici3os0xCCt4AlbcLmnchv0g6856GIG1xZtojr7TchYXbEDNhykz-eSlk4BlWQEO0QnQo6jSOXSGrfeLL_kIsk10PKjeplfj62FNLNmCrraiAqPK_k4t0ulxe8Qn6pcRzCZ0va4wJBFFH781HvOHj5k0zfjw-PX794cHb9ne4xnmVaXGCXHzRRdxK1Qcs-Cscw4M4YpmRTlES23Uo5AIRh4XjiXDP8ckJP4FJGcyONLtGZKwR_sagkaEMlzNIvmP1uRQthjLxg_V-Fw2evqHWut9KGKgR0csKeD4aNnG3aMVA6HIpxMx3GMDpke4zJuS8ZZllTRTOIt6Xsog5uB5NLuVMiUJoE_GnMMqFLB_gsUiIFViboCHVot0vDneTCfmwfzoO-VPmSy1-uXBujPp-WWnU08PTSTZd1zujG1LJdhdJW3Qmzpv0Ubl1Dqi8Ui7ASOdDVOnxmr8bRwHuhycUQuNva9YlsTKO9Or0awd2P2GjC38PdYlYIaue-E_JOFO5heH2LyNOUkY1yff075dThDshnL06zPvu-xs6KJvt9KZ78-xAPfb2DtN5z05-C9-QKRZS3rPmL6r8Kmv-MwpEX9_7szMkJ6LU-2GbPTpRYbOj9KB7rJ7wTQqwpGp4ps32d_2Tcjvt0pGWFqCBS0WWPjTcQC77-8uw2_74vC0nyBBfRASIn1OfS-9bA43WasS73aH_bioO0pUayR_dSRPahq-ja_Kux8TcZ43e8Qr8Mbbmwlrjx1CLe46IhYO95k_FY42ixp0vhrjllbCLwMADG6URprknuj5x2XW6UdFcON4NrFYwr8Yjt2im5rEyOXjhHdUr4NyzfB0E1qHQzmtN1QKal1UKWs_kmyXWFg6nd2Wd-BIT0DXUPcBf5GrjZm_o6tu4K8261rlzF05tRyTZe6TZ0qFS2Qt9NRWzINIfq7kKpnG4jLMcMqE_GE69Bj1OZbyi_gswHbVHXP3WoOgxrT_2aIGHRldZdlrp1UUfTup4z7KeN-yvh3pgy831UlmMsdNbG-93coia2Wt6OR1y1mq4l7wYONJxiZ2c6fL4_fnD0ye9d03ZqjjXb4jQloNYLN2v8P6j4-eXWewBGYSIuM3MCH72Gi8ricJEBn1HnUApsjvozZ0xFbKM2AR0v21bXLAgt4-ajzz2hm0DsWGnyZM7vEk5cqwTmGm8rGE7z52qGIi5i5-uV-IiKtjFrYjTd82NT-Qc-drySQT_jEZe4Y7oeEhVZps1yC2adXsUfZ0UpXMDPrcGZXwi7xnOGApULmlgYK99mADCUILkbmMNxnMzJdeswSpS7yDMsP2cOSHNHXBavK40v71EvRzxZSxs10ptRyXxuwCvLCeB_G8SVHZsfsNcZDGxKRCgwMH_WaPR6wGHVLN7gxKhJlUOgD1kA0boyL0aI7ZzmJ9jHDPAFtZ8Im9KWkC62LBWI8j2BdrRoir9cVCDd_LynRXq08wddrf9g9n_7PfFrosv4WE3lSxheMng36gaD8Illeo7O4NNwfVHQ4xf6uhS2QCynEIk89Tw7xkXquNAkmUhC3xg4LlKOXGutgtJSCymww-hjMhoMffkTRbDgcDvYHgyfBJyxfEKk0xSEL4nFEHqJqMPaA2SUv0UYEfPoJGc9q1rDaOCakXBZN-ukbmtvnvhu2uJUUxL-GNiliqAHPojRU20kjw8nEWccN9AkS6SQMxCP8IRdCp6UztCk3oInHl-oCPPCmYteCSI9UuABpSAdHb7cnw5xdKR27fQKu2MnLMUsBx5zYb3XLKQJwpq6xbyy5hik2b_vwnYQjjS3R6b3SPFui39gjMU0YsXTYgceMsk5x2OIIFoIy5XD-uKpWZ0VGteUDxlBrTuKXAvCiBqNV8GH6lrJSF5dgjWwxYxwYbDCyOof1p_VfAvWU0cwVAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a successful Entra sign-in for an account that was part of a qualifying fan-out from the same source; treat the account as potentially compromised.

---

## Query 7: Defender ransomware verdict on a device

**Purpose:** Surfaces the Defender advanced ransomware protection verdict `AsrRansomwareAudited` or `AsrRansomwareBlocked` on any device, excluding explicitly approved ransomware-test devices. Audit or block does not prove completed encryption, and the verdict requires the ransomware ASR rule to be enabled in audit or block mode.  
**Severity:** High  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Defender ransomware verdict ({{ActionType}}) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Microsoft Defender assessed ransomware-like activity on this device. Isolate the device, review the initiating process, file and folder in the alert, check Queries 1 and 8 for n0n artifacts and mass renames, and review preceding sign-ins for the device's users (Queries 3 to 6). Verify backup integrity before any recovery."
adaptation_notes: "Single-table row-level filter; scheduled 1H because the approved-device placeholder uses a let statement and a comment, which NRT does not allow (remove them to make it NRT-eligible). Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the predicate was proven with a synthetic datatable positive/negative. Populate AuthorizedTestDeviceIds only with explicitly approved ransomware-test devices. Fires only where the advanced ransomware protection ASR rule is in audit or block mode."
-->

```kql
let AuthorizedTestDeviceIds = dynamic([]); // PLACEHOLDER - explicitly approved ransomware-test device IDs only
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("AsrRansomwareAudited", "AsrRansomwareBlocked")
| where isnotempty(DeviceId) and DeviceId !in~ (AuthorizedTestDeviceIds)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessCreationTime, InitiatingProcessAccountUpn, FileName, FolderPath, SHA1
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VYW_bNhD9Kzd9mQ0obowNQdGhA7Q4QQykXZZ4_RIHA0OerVskUiVPTjXP--07MpbttCmGAfs4f7Etnt67e--RXGdW1Zi9ySa4QGvQg1c2uPpReYQVekOawVlQYHBFGrM8-9ii72b4ieWtChmKlkvn6Q80Mww8SWVTE-AtmE7ASQ9u74Y_wKtXcHVZnJ5d_Hw5ObuGI8BPTUWauOpANY13KzQH5EcsYFtSmE6CNFF1c_sEf7ZCy2Fu_4THEqVRskupJmd_Y6pxMIQfQS3dYFwO9zWFjgWzronlf8FgnhXBX-_4itYQo5lnOXy28lPl9ENcOQCjYB1j3XA36AcegrIG-n_wTSL5ijYJSUb-HUXdmbQcWNVNDtfYOM9Tk-9w-l_vxaX8YIZ8bkE-U0tMimX-K-80hnBO1bb2i6VTV9fS4iXZl1aF6iuQpx5VoqUXYQutXWv518bmsGc_d5WE6UpxmcPNRTGW3Pi2wgkG7amJcJKem9YvlGAAlwi7ACqzUlY_C0PUijENvwvlS-6B8_CSdynBttvGKZfo6UresMt_EcIwgsQSOe4jLBgnrUsOIL0H2tWN7AcBQKt9l4bMUyjieH3bHj-25LczH0xY3FxDVAjYwT0KhLqvBIqk8eestTM4EjlVhZ5n0vk_7d7Ber3PzWYzjGKs1_tYbTY92v_u_GfuLCKSMHVT-45sK51mb06O84wso1-p6sK1Xh6NR8db7W9QeiDuRPiSlmVvyaliXDofH0_rRmmWhZrY4wx1aUk4BOU2m42_f32S3ckmQxm0jlaZJ9NlOXtH2rvgFnxgYwiyd5_LWdEDglDQSvqIpnBJYavvCKbBVdJMUqZ3yss3PqZHtDsXouDxYMhhIcdBkniRToMoVyxNg-WgSxTBfpHbhETwcSp8LaUe7LHo6pkkfhzS81r6FbZ4V4Un17bUjQyMKSuBlvaIbEgI-ya_DdAG9AEGPdN30cST4Qg-yP9FB_dKP7QNRGeW0QExWCAwRTLKKb500VK5cmRVFEyjJmVv19uncWtFoZUu5XjdFU_NOWFlpHKdXbjA7_u7tt972UYiEQpxQm5T9i1u7jZ_A4-PW6qTBwAA) — prefilled every 1 h rule (adapted: NRT not eligible (let statement); scheduled hourly instead; time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a Defender ransomware verdict; isolate the device and review the initiating process.

---

## Query 8: Process-attributed mass file renames that append a new suffix

**Purpose:** Detects the n0n encryptor's footprint without relying on the `.n0n` literal: within 10 minutes, one process (matched by `InitiatingProcessUniqueId`) renames at least 50 files across at least 3 directories and 3 original file types by appending the same new suffix to the previous file name. It does not inspect ciphertext and also matches any bulk suffix-appending tool, so identify the process before escalating.  
**Severity:** Low  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Mass suffix-appending file renames by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A process appended the same suffix to many files across several directories and file types, which is typical of ransomware encryption. Identify the process and its signer, check whether the suffix is .n0n or a known backup or archive tool, check Queries 1 and 7 on the same device, and isolate the device if the process is unexplained."
adaptation_notes: "Windowed aggregation with a self-join, so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the threshold logic was proven with a synthetic datatable (a qualifying burst matches; too-few-files, single-directory and single-type bursts and a non-suffix rename do not). Thresholds (50 files, 3 directories, 3 original types, 10 minutes) are engineering starting points, not observed actor counts; legitimate bulk tools that append a suffix (archive, backup, sync) can match and may need exclusions. False-positive rate against real activity was not measured."
-->

```kql
// Ransomware-like suffix-appending footprint; does not inspect ciphertext.
// Defaults are engineering starting points, not observed actor counts or tenant baselines.
let Window = 10m;
let MinFiles = 50;
let MinDirectories = 3;
let MinOriginalTypes = 3;
let Renames = materialize(
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType =~ "FileRenamed"
    | where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
    | where isnotempty(PreviousFileName) and isnotempty(PreviousFolderPath) and isnotempty(FileName)
    | where FileName startswith strcat(PreviousFileName, ".")
    | extend AppendedSuffix = tolower(substring(FileName, strlen(PreviousFileName) + 1)),
        OriginalType = tolower(extract(@"\.([^.]+)$", 1, PreviousFileName)),
        ProcessKey = InitiatingProcessUniqueId,
        OriginalPath = tolower(strcat(PreviousFolderPath, "\\", PreviousFileName)),
        OriginalDirectory = tolower(PreviousFolderPath)
    | where AppendedSuffix matches regex @"^[^.\\/:]+$" and isnotempty(OriginalType)
    | project Timestamp, ReportId, DeviceId, DeviceName, ActionType, ProcessKey,
        AppendedSuffix, OriginalType, OriginalPath, OriginalDirectory,
        PreviousFileName, PreviousFolderPath, FileName, FolderPath,
        InitiatingProcessFileName, InitiatingProcessCommandLine,
        InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessAccountUpn
);
Renames
| project DeviceId, ProcessKey, AppendedSuffix, AnchorTime = Timestamp
| distinct DeviceId, ProcessKey, AppendedSuffix, AnchorTime
| join kind=inner (Renames) on DeviceId, ProcessKey, AppendedSuffix
| where Timestamp >= AnchorTime and Timestamp <= AnchorTime + Window
| summarize Files = dcount(OriginalPath), Directories = dcount(OriginalDirectory),
    OriginalTypes = dcount(OriginalType), FirstObserved = min(Timestamp),
    LastObserved = max(Timestamp), arg_max(Timestamp, *) by DeviceId, ProcessKey, AppendedSuffix, AnchorTime
| where Files >= MinFiles and Directories >= MinDirectories and OriginalTypes >= MinOriginalTypes
| summarize arg_max(Timestamp, *) by DeviceId, ProcessKey, AppendedSuffix
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, ProcessKey, AppendedSuffix,
    Files, Directories, OriginalTypes, FirstObserved, LastObserved, AnchorTime,
    PreviousFileName, PreviousFolderPath, FileName, FolderPath,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessAccountUpn
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1Y224bNxD9FWJRoFK9USykTQunDmrELWI0tyYO-hA5AbU7khivyC3Jtayq6rf3DPcu2WkR96VA9bQmh2eG5wyHQ28iLZcUHUWvrEnIuXvSe6umhadULKVzYqYyEpbYygm_kF7IPCedCik0rYQrZjN1HcXRbwXZ9Tlde2Ddvy9eS-3MciUt3cvUJVV298q1Ss_FzBifW6X9I5EaQGvjhdIup8SLROULsh5go4kG2CnNZJF5JwAnSM-VJrIM4ry0nj9yAyQXBxQzdWSvEL9MvLEiMQWmBL48dqG9mEpHGSAcwDPy4lelU7MSx2J8uHxUDj1X-ifs22Hwm8N27FRZYkwVZh60Ey-tQlAyO1_nvanXFW_H4NIjZJmp32kw0QK_U7pSCbGbH68IEZajf4gVtk6gYk7OK6M_eLWkwVA8FnJuBuPFsG93krAR-xXHf4pJxHil13QS7UA6sEPL3K8Hpe-zdCgklOxMnGnllWRKq3x4qxWUheWtWK8swEzh2PML-N3DbAxMlpJ9Jf1iz6RZ2_dSD5c6u5XyC3zaRPo9rzH2PppEDQByh5P0JOQbpW9C-kEHbzKzIjtwxRRI2OegRcBARvqGDR2I8XAYl9D868rdwYRPi5wb_ADmJ6PBu_eji4PhF5MoFuNY7KF2ASuyf6Y14G7V4IYImM3urnbIaRhneib8i_4mkhq4TvV1B_0GIXeSsc82cj5ZIPstzelagJX3oISDuH90cQBedrOgS2uDnFvzkWvCOY4B0mCZxzhVubEefIg6j-uvUsf2TMQdZjub7McZ9_SMe9zG-4T0ZNtNwpuYb2c7oy3Intyt_d7UE7NcgrRnqF6fQmBC9tdakoEXdSP0SRIK5dtcT_QQ5asqXRPdStCy3WF1j8wTnSyMZS9InUY1xkkVKpr-DCBe_BEVXlyiVB8rrcmKQRXgUBj9jwAZpEzTJijx-LgbLqdjO_d9b-6guiYYxRVQwaKSi_qSSAN3g27mDJGTvetix6bJp_r07d4hO_bhUHAyWedf1jcc7hWlB03MNdQz2beR110b3KLzD72xWHw1FNP1Z-nSVmrHdDY3J5PZJaCc646wRX_TpU1vrM_3nSLvpvLdq8kuLSXzYe895fvVxe0oGPe06nJbAd65xNytvPzLpQV9oi0yOiWXWJXzEnSLp-RBFjeXJPShRoOX2HUO9r50bZco-PI3hcdlkq2548Op5wUjXpEpNFcyOwpGKBPjQz4X6GFBt9HEqnMcYlDeSClnzO2dTtPtotfNCPKgBwxtMEYSa1xn4gFqWj-hH6DRLOUuO2cfEhv-2s6Xw3bc1bT9M67YMJxX2pZrOYqROPOfapCDU5k509y2Uq_FtMgu91tub0yGLscIlaLhVLN15bMkZ0ozw-21S2QWeBlBLZnBzbnyGT8RnvN7YL-R7z4QsNHN5taU225Zts2mPV7bbe3k_5z4r-TEzBJI0cn6TD8vGY2OHh7GERRBFZPZU1NYDI1Hh5W0b-gKbx-_hq5oJGvBn-BFNMf9h9GzZY6-GRNL5S2dU7IIvAPkXXQ-_vq7h9EFCgclKE-h5JYlGdPRSROqrMpxS2VL45L331PLcUjQY1eqVp8YN5tKFuhP-W8FAoSZCds8a-uURCDQ4ybyQneLHHZqjoYlFlAiueT7Eka2DLOMEC5CyuKJKsWlNiuNN2pyWeRhxCYLdUWVUCXGL3hrc8Tj4OPbOu_DrtNwtuKqtzaQjcJkOS7UrBcjXBearvNMouanrC5vxK_x4lZ8GALL7zbVKN9goQ4gJE2N8Vn6k6IsheUmemqcf1H-R6E95dEW2eFOnCMfHXlb0PZi-xeM1aXKeRAAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a small set of explainable bulk-rename tools. A hit is a process that appended one suffix to many files across directories and types; identify the process and check for the `.n0n` suffix.

---

## General Tuning Notes

1. **IOC refresh.** The profile publishes only three hashes and the `.n0n` extension. Query 1 is retrospective; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for more than 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Thresholds are suggestions.** The credential fan-out (10 accounts, 20 failures, at most 3 attempts per account, 10 minutes) and mass-rename (50 files, 3 directories, 3 types, 10 minutes) thresholds follow the source's suggested starting point and Perception's engineering defaults. Measure your own baseline of per-source distinct-account counts and bulk-rename tools before enabling alerting. The fan-out queries anchor a 10-minute window on every failure, so the tail of a longer, spaced-out high-retry burst can also satisfy the thresholds; treat `MaxAttemptsPerAccount` as a heuristic rather than a hard filter.
4. **Approved-source placeholders.** Queries 3 to 7 contain empty `Authorized…` lists. Populate them only with explicitly approved test sources, shared egress addresses or ransomware-test devices after review; empty lists exclude nothing.
5. **Query 6 restructuring.** The success lookup is pre-filtered to the IPs of qualifying seeds so a 30-day run stays within Advanced Hunting execution limits; the logic matches the source rule.
6. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; those that return no rows were additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. The false-positive rate against real activity was not measured.
7. **CD-readiness summary.** Seven of eight queries are `cd_ready: true`, all scheduled at `1H` (Query 7 can become NRT if its approved-device placeholder `let` and comment are removed); Query 2 is an alert pivot and is `cd_ready: false`.
8. **Deferred behaviors (candidates for a later extension).** Unapproved OpenCode AI coding agent execution and LLM API activity on sensitive systems, unapproved Tor or VPN client and torrent traffic, recovery inhibition (the source says it "might include" it without an observed procedure; see the Sentinel Backup Deletion and Microsoft Security Services Tampering content it references), cloud and storage exfiltration (the source names no method), and DNS or proxy hunts if the source later publishes infrastructure indicators.

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Storm-3355* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1110.004 Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- Companion files: [`queries/threat-intelligence/2026-09/storm_2570_ransomware_affiliate_tradecraft.md`](../2026-09/storm_2570_ransomware_affiliate_tradecraft.md), [`queries/threat-intelligence/2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md`](./storm_2838_clickfix_modelorat_ransomware_affiliate.md)
