# Nightshade Sleet (Diamond Sleet sub-cluster) — Credential Theft and Ransomware Precursor Hunts

**Created:** 2026-12-31  
**Source date:** 2026-12-24 (catalog_created; low confidence)  
**Platform:** Microsoft Defender XDR  
**Tables:** EmailEvents, EmailAttachmentInfo, DeviceProcessEvents, DeviceFileEvents, DeviceEvents, AlertEvidence, AlertInfo  
**Keywords:** Nightshade Sleet, Diamond Sleet, North Korea, GlassElevator, ChomeElevator, LoudEarplugs, NightSpire, Gunra, Conti, job-themed phishing, fake LinkedIn recruiter, WhatsApp, malicious GitHub repository, PNG loader, hidden LNK, ZIP attachment, Dropbox, PowerShell, DPAPI, Chromium App-Bound Encryption, browser credential theft, remote desktop, RMM, SSH, Defender tampering, shadow copy deletion, ransomware  
**MITRE:** T1566.001, T1204.002, T1059.001, T1105, T1555.003, T1005, T1560.001, T1685, T1490, T1486  
**Domains:** endpoint, email  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Actor Profile: Nightshade Sleet* (Defender TI catalog entry; source date basis: catalog entry created 2026-12-24, low confidence because the profile carries no publication date and no public article URL was supplied). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

**Nightshade Sleet** is a North Korean state actor that Microsoft assesses to be a **Diamond Sleet sub-cluster**. It conducts opportunistic credential and data theft for intelligence collection and revenue generation, and some intrusions progress to **NightSpire** or **Gunra** ransomware as an affiliate. Targeting spans manufacturing, food and agriculture, consumer retail, education, transportation and IT across Asia, Europe and the Americas.

The profile describes compromised-account access, job-themed phishing (fake LinkedIn personas, WhatsApp contact and ZIP attachments with hidden LNK files), malicious GitHub repositories delivered as ZIP archives with a PNG loader, PowerShell payload downloads from Dropbox, a custom loader that masquerades as a Windows application, SSH and remote-desktop/RMM access, **GlassElevator** Chromium browser-data theft (a modified open-source tool that bypasses App-Bound Encryption), the shared **LoudEarplugs** in-memory backdoor, and ransomware deployment with antivirus disabling and shadow-copy deletion. The profile supplies **no concrete indicators and no source hunting queries**, so coverage here is **behavioral**, plus a sweep for the published Microsoft detection names.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Malware-classified ZIP attachments delivered to mailboxes, the job-themed lure (T1566.001) — Query 1 |
| Execution | Shortcut (LNK) files that launch encoded or download-and-run PowerShell from Explorer (T1204.002, T1059.001) — Query 2 |
| Execution | PowerShell remote retrieval combined with `IEX` / `Start-Process` (T1059.001) — Query 3 |
| Command and control | Script-written payloads from Dropbox or GitHub that execute shortly afterwards (T1105) — Query 4 |
| Credential access | Non-browser process reads a Chromium `Login Data` store and then uses DPAPI (T1555.003) — Query 5 |
| Collection | Non-browser process reads a browser profile and then stages an archive (T1005, T1560.001) — Query 6 |
| Defense impairment | PowerShell `Set-MpPreference` commands that turn Defender protections off (T1685) — Query 7 |
| Impact | Explicit shadow-copy deletion (T1490) — Query 8 |
| Impact | Attack surface reduction ransomware audit or block events (T1486) — Query 9 |
| Detection names | Published Microsoft detection and alert names for the actor and its malware families — Query 10 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **No indicators in the source** | There are no hashes, domains or addresses to match. Query 10 sweeps Microsoft detection names only; detection-name matches are strong, absence of a match proves nothing. |
| **Generic behaviors, not actor-unique** | Queries 2 to 9 describe commodity tradecraft (PowerShell cradles, LNK launches, Defender tampering, shadow-copy deletion). Treat hits as leads and correlate several queries on the same device and account before attributing to the actor. |
| **Browser credential-store reads depend on sensor coverage** | Queries 5 and 6 rely on the `SensitiveFileRead` action reporting reads of Chromium profile files by non-browser processes, and Query 5 also on `DpapiAccessed`. Confirm both action types cover browser profile paths on your devices before trusting a zero. |
| **Name-based browser allow-listing is evadable** | Queries 5 and 6 treat `chrome.exe`, `msedge.exe`, `brave.exe` and `avastbrowser.exe` as the legitimate readers. A renamed binary bypasses that; review reader hash, path and signer. |
| **Backup, migration and password-manager tools read browser stores** | Use the empty `Approved*` lists at the top of Queries 5 and 6 to add verified tool hashes after review. Excluding a tool hides activity by that tool. |
| **`FileOriginUrl` is sparsely populated** | Query 4 needs the Mark-of-the-Web origin URL on the written file. Payloads written without it are not matched; correlate with Query 3 and network telemetry. |
| **LNK target command lines are not always recorded** | Query 2 needs `ShellLinkCommandLine` in `ShellLinkCreateFileEvent`; events without it never match. |
| **Perception's volume-only ransomware rule is noisy** | The extension-change mass-rename candidate was not kept (see General Tuning Notes); Query 9 uses the sensor's own ransomware classification instead. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Malware-classified ZIP attachment delivered to a mailbox](#query-1-malware-classified-zip-attachment-delivered-to-a-mailbox) | Investigation | `EmailAttachmentInfo` + `EmailEvents` |
| 2 | [Suspicious shortcut target followed by PowerShell launched from Exp...](#query-2-suspicious-shortcut-target-followed-by-powershell-launched-from-explorer) | Investigation | `DeviceEvents` + multi |
| 3 | [PowerShell remote retrieval combined with in-memory or process exec...](#query-3-powershell-remote-retrieval-combined-with-in-memory-or-process-execution) | Investigation | `DeviceProcessEvents` |
| 4 | [Script-written payload from Dropbox or GitHub executed shortly afte...](#query-4-script-written-payload-from-dropbox-or-github-executed-shortly-afterwards) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |
| 5 | [Non-browser process reads a Chromium credential store and then uses...](#query-5-non-browser-process-reads-a-chromium-credential-store-and-then-uses-dpapi) | Investigation | `DeviceEvents` |
| 6 | [Non-browser process reads a browser profile and then stages an archive](#query-6-non-browser-process-reads-a-browser-profile-and-then-stages-an-archive) | Investigation | `DeviceEvents` + `DeviceFileEvents` |
| 7 | [PowerShell command that disables Defender protections](#query-7-powershell-command-that-disables-defender-protections) | Investigation | `DeviceProcessEvents` |
| 8 | [Explicit shadow-copy deletion](#query-8-explicit-shadow-copy-deletion) | Investigation | `DeviceProcessEvents` |
| 9 | [Attack surface reduction ransomware audit or block event](#query-9-attack-surface-reduction-ransomware-audit-or-block-event) | Investigation | `DeviceEvents` |
| 10 | [Published detection names for Nightshade Sleet malware and actor al...](#query-10-published-detection-names-for-nightshade-sleet-malware-and-actor-alerts) | Detection | `AlertInfo` |


## IOC Reference

> The source profile lists **no concrete indicators** (no hashes, domains, URLs, addresses or filenames), so there are no indicator-match queries. The table lists the Microsoft detection names that the profile publishes for the actor and its malware families; they are used by Query 10. Detection names are not indicators of compromise and cannot be matched by hash or network address.

| Type | Value | Context |
|---|---|---|
| Antivirus detection | `Trojan:Win64/GlassElevator` | GlassElevator Chromium browser-data theft malware |
| Antivirus detection | `Trojan:Win64/LoudEarplugs` | LoudEarplugs in-memory backdoor (shared with Diamond Sleet) |
| Antivirus detection | `Ransom:Win64/NightSpire` | NightSpire ransomware |
| Antivirus detection | `Ransom:Win64/NightSpireCrypt` | NightSpire ransomware (encryption component) |
| Antivirus detection | `Ransom:Win64/Gunra` | Gunra ransomware |
| Antivirus detection | `Ransom:Win64/GunraCrypt` | Gunra ransomware (encryption component) |
| Alert title | `Suspicious activity linked to a North Korean state-sponsored threat actor has been detected` | Defender for Endpoint alert named in the profile; can also arise from unrelated activity |
| Alert title | `Diamond Sleet Actor activity detected` | Defender for Endpoint alert named in the profile; can also arise from unrelated activity |

Behavioral artifacts that are **not** indicators: hidden LNK files inside job-themed ZIP archives, a PNG file used as a loader, PowerShell downloads from Dropbox, unnamed RMM or remote-desktop tools, SSH sessions and Windows-application-masquerading loaders.

---

## Query 1: Malware-classified ZIP attachment delivered to a mailbox

**Purpose:** Detects inbound, delivered email that Microsoft Defender for Office 365 classified as malware and that carries a ZIP attachment, the delivery format of the job-themed phishing lure with a hidden LNK payload. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1566.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Malware-classified ZIP attachment delivered to {{RecipientEmailAddress}}"
impactedAssets:
  - type: mailbox
    identifier: recipientEmailAddress
recommendedActions: "A malware-classified message with a ZIP attachment was delivered. Review the sender, subject and attachment hashes, check whether the recipient opened or extracted the archive (look for LNK files and PowerShell launched from Explorer, Queries 2 and 3), and purge the message from other mailboxes."
adaptation_notes: "Join of EmailEvents and EmailAttachmentInfo on NetworkMessageId and recipient, scheduled 1H because of the join and let statement. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Zero-result query: proven with a synthetic datatable (positive: inbound delivered malware message with a ZIP; negatives: non-malware threat type, non-ZIP attachment, outbound direction, non-delivered action). The ApprovedAttachmentHashes list is intentionally empty; add verified benign archive hashes only after review. False-positive rate against real mail flow was not measured."
-->

```kql
let ApprovedAttachmentHashes = dynamic([]); // optional: independently verified benign archive SHA256 hashes
let Archives = EmailAttachmentInfo
| where Timestamp > ago(30d)
| where FileName endswith ".zip"
| where SHA256 !in~ (ApprovedAttachmentHashes)
| where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
| extend RecipientKey = tolower(RecipientEmailAddress)
| project NetworkMessageId, RecipientKey, AttachmentName = FileName, AttachmentSHA256 = SHA256;
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection == "Inbound" and DeliveryAction == "Delivered"
| where ThreatTypes has "Malware"
| where isnotempty(NetworkMessageId) and isnotempty(RecipientEmailAddress)
| extend RecipientKey = tolower(RecipientEmailAddress)
| join kind=inner (Archives) on NetworkMessageId, RecipientKey
| summarize AttachmentNames = make_set(AttachmentName, 100), AttachmentHashes = make_set(AttachmentSHA256, 100), arg_max(Timestamp, ReportId, SenderFromAddress, Subject) by NetworkMessageId, RecipientEmailAddress = RecipientKey
| project Timestamp, ReportId, NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, AttachmentNames, AttachmentHashes
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVWXU8jNxT9K7fzlEjZbNgVPLDKSlEBEW2hbMnTEoScmTsZg8ee2h7CkNLf3mMnA7MpRW1f-tCXRJr7de65x9deJ1qUnBwmZ0KthOV3qRLOyVxyRt-mFyS8F2lRsvaUsZL3bGHwhgSVQqqFeUgGya8122bGDx5pFHuaVJU195xNnmNPhSvY0ZiyBuVk2ru67n-i9-_JVF4aLdQhSZ1xxfjRXjWEOhsMC9ZyqUnYtEBxujydfNg_oCLmm-tYbWMK2Y8DppeqU52buf6NVgVQo8CSXah242XJvT59JrE0vb2i_-JzIhWfgw8CELeSvqB5MnyU1Tx58dlC-EHq36n3V612ckqnjeey8k3vnP3K2Lszdk4seZr1Seis6_ALp7KSyLLpJMssXGMusAtM9OzwhRs07I0yK7ZvxAHeLaeedksPvks1oJcGYv_jZyq6pm3r4y0Hn-Y61ju-h839M6Zj4JG0wAZHGo_B9FQvTK2zeRJpOdrIrZl0PI5aCXYHMissCz9rKmgAwoDbVstdp_92CrdGarqDxMdSa7bQzVa0fUJrb88mxLu6LIWVj7wzpyD6UtzxjWPf-940oL3RqN-d3vMhfCViM9A2RtjlTSkeejOMz3lRVgFRZawP2C7DIbUn1pTbDvGpXgSR9WnRvNVMlxbA2G2yleqrVf9m2rfg7Yrc_ZkcLDNbKz5il1oZVxNW2hF7RDvIOspz0FmEHEqTL4SnM5la40zuIdw8YqDcWPo5z2XK9PFgnzqbFSotNxqN2osJUmGtxHzEzt4dwMxtzSYkLeFt8vj51ize4b9EzqqQrsDRI1UjbVxeggqZYaPST-dfqBKNMiIb0gRIWGgCObXyED49sjVkzcoNQYBQbP1MevUvboX1-tWpPD21ef_XzOaWcVXqtJnqM6lrD70dHowGidSe7b1Qp6a2-LQ3HG3ZuuRwD_oGVAGHrMuWxh-F56WxwTDV0kuhJmkKomEvpbc847TQEsWQ7iqZ7e0fHAxHo73kGvrm1JRloDHbbFa4JJOWtO6gy81ZaxvemfsKTD-Pa4jTeC95FZlzcUYDLK147OIcOoGbu3tAacHpXdjOiLEx0LbawbOANRBgyti4VqQ-yAse7TOgp4y5iyoI_Oe4qlwscxH28GXBSpEStUaJjHKsAjp-qJSxAdVXPFaCGD7EgI9h2-G_qi06DSXarmOYidi2Lx2OQwQ8TARKlIH4SN_Vevs13EHx0LQvo83naXYiWWXwXLe2Cyux0Jvt-UDMq-cmeYI43MRhVyeH3tb8dP30B6AwLl6xCQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a delivered, malware-classified message with a ZIP; the attachment names and hashes identify the archive.

---

## Query 2: Suspicious shortcut target followed by PowerShell launched from Explorer

**Purpose:** Detects a shortcut (LNK) file whose target is a PowerShell command with an encoded payload or a download-and-run pattern, followed within 15 minutes by Explorer launching PowerShell with the same command line for the same account on the same device (a user double-clicking the hidden LNK from the job-themed ZIP). A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1204.002, T1059.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Shortcut-launched PowerShell command on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A shortcut with a suspicious PowerShell target was created and then launched from Explorer. Decode any encoded command, trace the LNK back to its source (email attachment, archive extraction or download), and review follow-on network connections and file writes from the same process."
adaptation_notes: "Join of DeviceEvents (ShellLinkCreateFileEvent) and DeviceProcessEvents, scheduled 1H because of the join. Hunting form uses Timestamp > ago(30d). Depends on the ShellLinkCommandLine field in AdditionalFields being populated; events without it never match. Zero-result query: proven with a synthetic datatable (positives: encoded-command LNK launched in window, download-and-run LNK launched in window; negatives: benign target, launch outside the 15-minute window, launch by a parent other than Explorer). The ApprovedLaunchAccounts list is intentionally empty. False-positive rate against real activity was not measured."
-->

```kql
let LaunchWindow = 15m;
let ApprovedLaunchAccounts = dynamic([]); // optional: account SIDs of approved launcher automation
let Links = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ShellLinkCreateFileEvent"
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessAccountSid)
| extend TargetCommand = tolower(trim(@"\s+", tostring(parse_json(AdditionalFields).ShellLinkCommandLine)))
| where TargetCommand has_any ("powershell", "pwsh")
| where TargetCommand matches regex @"(?i)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[a-z0-9+/=]{20,}"
    or (TargetCommand has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "Invoke-RestMethod") and TargetCommand has_any ("IEX", "Invoke-Expression", "Start-Process"))
| project DeviceId, TargetCommand, ActorSid = InitiatingProcessAccountSid, LinkTime = Timestamp, LinkFileName = FileName, LinkFolderPath = FolderPath;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe") and InitiatingProcessFileName =~ "explorer.exe"
| where isnotempty(DeviceId) and isnotempty(AccountSid) and isnotempty(ProcessUniqueId)
| where AccountSid !in~ (ApprovedLaunchAccounts)
| extend TargetCommand = tolower(trim(@"\s+", ProcessCommandLine)), ActorSid = AccountSid
| join kind=inner (Links) on DeviceId, TargetCommand, ActorSid
| where Timestamp between (LinkTime .. LinkTime + LaunchWindow)
| summarize arg_max(Timestamp, ReportId, DeviceName, ProcessCommandLine, FileName, AccountSid, LinkTime, LinkFileName, LinkFolderPath) by DeviceId, ProcessUniqueId
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessUniqueId, FileName, ProcessCommandLine, AccountSid, LinkTime, LinkFileName, LinkFolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-Kzd9klHbtYu1QFNkndGkmLG2CGoPHRYHASNdbCYSqZGUHTdNf_seipIlt0mHDsM-LUhs8ni81-fumNtIiZyjg2hW2kImUpeW7Eobl5SOnDBLdnSps0xvOKWLLZ1gYWYrzjLKRKmSFciXRud0fFNk2rCJ-tGfJZvtnG8cxGa4_6Zi_CBVqjd0SOOn-YuF8geTojB6zWlgmCSJLpWzYEm3sEom8elZ7wU9fky6cFIrkR2QCEw0mx5Z0pckahGNNYZE6XQuPH9Q8kaqay_ziNcy4eM1Q8VCfaINmJmkWrL1zOdO5hz36CcSSx2PV72WZ5J4hvm2YDo8pEVUue_FvjIsHL-WWRC7iDpyrdKO88Jt46B4mvZIqLR7MFXSSViqlidGJ2xtHYGZTCvtiCDjxrzKwiud5_7-ITnts2FiZ2Qe_wylC_toEfVBtyCpZVwIY_n8ymoVT9JUhtC9lpyltjdsjQ8CseRer-PtvrqVsOdCbSleRIXXav11rw37jV0togdvIgfIhyXDS74h2Bm_lL1B_PKAP7HCb-L_dPWRhk-uv5ptmuwWul3lneXeWuxt1P4OEUWYTsXg42jw_NHjw7PbJ6P-nc8Y4Ucbih_0-0hvVKZFOquiG3xvaD73gTJVa33Ngw988Z5RANbtkd-D8JbdSqeIWIWDB9VNj3_fu4rCMsCGx3NFnqEq3aBGDKRVCUARXHHiqMFaf19-32NYGwAL-PkG7PpVtcxRCeDzX9aJvAhU7-o7UZ00y_pAZymbE-FW_mi3QY0Ha2ot_0bl1aJC3aXdettZJ9XnfbAO-YZbwIZdSMFXgWhd_Ax2rjtauPJ9pd2p5C-Pal2_KQmYTNM9b5tL9EPlxv398Z_0hiZw3ZrfA0Wr20u_0lLRNRr2oVQKPTWummiPtPp7hHX6QQMgumC3YVZBTgWv4bCF2qO9CVG5Z0tINfIjE5Sc5-Im7qDxPRcYUN6EYEyA4tcu9jtAvQ_j-7j-Esw9P-5ab79IW7fovmHaA0Y2UroW3mf_91uN8WvKjI_YJkZWUxND-Igd7LQk2tEev3n3a48uIQXJ0pabWS89V2fI192TNhLlLRTVTZUKsfX9z3dOQWndDQfgHJhS4dQ5NqrfPh38fWBq_JRyqUqHuYDoNm-GenijELuqK5VuxWR9STaGZAgMxJr2pHkSAJw7WlrFnGJBpYX8VJcXGQ-STCbXXovnW8k0BSQRh_CA8bQrfTHAdw6D_5ie9IY0oSRjuI0OXGZVdD6y0WT0xg4RapGxcXPpsuoFVcd2sHsY3RNHGHl72yLi7q6R8n_G_pOMXRo_nVWynaq3wa3o4NmoH0kF99ci-0WXBqTxcFTnZcZrNtJt_VtWb5psvcL8WWrjqcc3jPT4tPWjXDrDc05WVX1Dzmk0Hz8Z_TgcjZ7geD4ePX2O9Tg6Q5myDxCaOKdhzIE9mrT5DvlDJ9y9yzuRrnO_EZaSMAyrMYNIqAfe5UP0IQ8E8s-MBhNJ07ydEQi-D6iP7oVIrjFKSAKBFgHxeeFcyIyAEpGsYLXrozMDAGv2owi3vQceWw2yMF68RQZp5U2NqgFYFEaBNtdQjckS_K4YA7ARaQBtl90KGUVojD570ItUHPGlVLIO2eltTfWvBETwrfCw5B3zNA0v3-jgNmp6clVg9fIOubcTaxn_rThT8t3Z3V99Eeo8FA0AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an LNK created with a suspicious PowerShell target and launched from Explorer; `LinkFileName` and `LinkFolderPath` show where the shortcut landed.

---

## Query 3: PowerShell remote retrieval combined with in-memory or process execution

**Purpose:** Detects PowerShell command lines that retrieve content from an HTTP(S) URL (`DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `Invoke-RestMethod`) **and** execute it (`IEX`, `Invoke-Expression`, `Start-Process`), the PowerShell-from-Dropbox payload download pattern. A clean result is zero rows outside administration and developer tooling.  
**Severity:** Medium  
**MITRE:** T1059.001, T1204.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "PowerShell remote retrieval and execution on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "PowerShell downloaded remote content and executed it. Review the URL, the parent process and the account, retrieve the downloaded payload and check whether the destination is a file-hosting service such as Dropbox. Pivot to Query 4 for the written payload and to the device timeline for follow-on activity."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positives: IEX plus DownloadString with a URL, Invoke-WebRequest plus Start-Process; negatives: download without execution, execution without a URL, cmd.exe host). Management scripts and developer tooling can match; add their account SIDs to ApprovedScriptAccounts only after review. False-positive rate against real activity was not measured."
-->

```kql
let ApprovedScriptAccounts = dynamic([]); // optional: account SIDs of approved deployment scripts
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "Invoke-RestMethod")
| where ProcessCommandLine has_any ("IEX", "Invoke-Expression", "Start-Process")
| where ProcessCommandLine matches regex @"(?i)https?://"
| where isnotempty(DeviceId)
| where AccountSid !in~ (ApprovedScriptAccounts)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, ProcessUniqueId, AccountSid, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW8bNxD8K9t7koCTLAVpgapwUyFyEQFx4FoKWsAyAvq40rG5I68kT9JVVX57hvdhSW2AoA99K2DA5-VyuJwZ7voQaZFzNInuzI7tIuUsI8u58Yxf3ireiowSkz8pzZJ2yqek9CBHhq3IWCqsSdg54j0npVdGR3H0R8m2WvLeAzZjT9MCWVuWi8Sqwk-TxJTaO7omWeFwlfQeHvs_0NUVmSIgiGxCokmixXzmyKxJtBAkuchMlTPWXA3nVnrGW5XwXVPJzRZrCP5Fu5Qto9oNuwD7wauce336kcTG9MZp_5QzTULCsiqYrq9pFbVQry0Lz3IVnTJ_Vhm_A2GA_US9VVQE1lxgbQgGVlGM3cXOpc1fZ0d0kCbPhZZvwSalwn0QugowM7PTmRFyAcb1poHpYuHIJjLXW_ORB7_y0z2DY-cvwvcI3LJPjfwXB89vfrsAudkXFtlgowkvvLB-0GJ8DTcXPknZwTgb3tNPq6j3SvVT7wv3anJ1dU6jchoOywtf9Rrx5vJCjlr8hZL0Tc3zlw1U78DC75x4WkJc50VexHTPhbF-LmPqsLuvoFz8rGH8hTs8x95rBYrD1lM1Mc218kp4aNSmnbD-sXSGijdhy4xn3Fg2vJJJNGOPwh2dPbyk2UIZ9jjyqfDdI2SsaR9cv7YmJ6HpzXJ511v06f39W-pd-gfXPfNOKO1vvnkOnTzTp3Bw84qhj6cerPGcd7JFTBeW6Mcok8_uMAj1DWbWFE9mT4WoQhkk23oQ8J6tHtKUkoxxDcCWmYch6E-2hqzZ4b2X3inJJGSutHLeikBZXaAEFZkp2JI3BjRthuBWZGz9Uvnsa33sdMWAh5_D4WSM47GD-l-n_0antQ3X0kk117dKo34XTb4bxZECYxb6vDGlRWg8HLVCLIBila-gQs5SlXmn0Gv05Q0mEBZuzgZPrrzlJSdp_XgB9RAtx6Nvvx-ORmMsL8cvRi_x_SJ6xIPkoCJrybJp_-7SPB0VmDmtjzplzwSQUGCIhrNVvKsJhsoN04WwIbcbj2FPCLdzLT75JUTPzuqUCBvQTJOPoScixzaJYZTphmZIIWgN4wxSE6IbcmARZiZXJikJR626Q7pTW-OhBP0SJjO9pLVp8HZgF3e6OBVpzVE1Vhiaweb1lrXJMrMbBI1B2RbKBFlxT3zNeK1CC6yJfDi00TBTweutSNKmDzbhORzPmUTmIeqadP3U2s8jTOGmzjH-hfC25OPj8TM6K2oSqQgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a PowerShell command that both fetches from a URL and runs the result.

---

## Query 4: Script-written payload from Dropbox or GitHub executed shortly afterwards

**Purpose:** Detects a file written under a user profile by PowerShell, a script host or Python whose origin URL is Dropbox or GitHub content hosting, followed within 10 minutes by execution of the same file (same device, hash and path). This is the Dropbox payload download and malicious-repository delivery chain. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1105

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Payload from public service executed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A script wrote a file from Dropbox or GitHub content hosting and the file then executed. Review the origin URL and the writing process, retrieve the payload by hash, and check the repository or share that served it. Legitimate developer workflows can match; confirm the user's intent."
adaptation_notes: "Join of DeviceFileEvents and DeviceProcessEvents, scheduled 1H because of the join. Hunting form uses Timestamp > ago(30d). Requires FileOriginUrl on the written file; payloads written without an origin URL are not matched. Zero-result query: proven with a synthetic datatable (positive: PowerShell-written file from a Dropbox content host executed within the window; negatives: non-matching origin host, browser as writer, execution outside the window, path outside the user profile). Developer workflows that clone or download from GitHub can match; add verified payload SHA1 hashes to ApprovedPayloadHashes after review. False-positive rate against real activity was not measured."
-->

```kql
let ExecutionWindow = 10m;
let ApprovedPayloadHashes = dynamic([]); // optional: verified deployment payload SHA1 hashes
let Transfers = DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "python.exe", "python3.exe")
| where FolderPath matches regex @"(?i)^[a-z]:\\Users\\"
| where isnotempty(DeviceId) and isnotempty(SHA1) and isnotempty(FileName)
| where SHA1 !in~ (ApprovedPayloadHashes)
| extend OriginHost = tolower(tostring(parse_url(FileOriginUrl).Host))
| where OriginHost in~ ("dropbox.com", "dropboxusercontent.com", "github.com", "githubusercontent.com")
    or OriginHost endswith ".dropbox.com" or OriginHost endswith ".dropboxusercontent.com"
    or OriginHost endswith ".github.com" or OriginHost endswith ".githubusercontent.com"
| extend PayloadHash = tolower(SHA1), PayloadPath = tolower(iff(FolderPath endswith strcat("\\", FileName), FolderPath, strcat(trim_end(@"\\+", FolderPath), "\\", FileName)))
| project DeviceId, PayloadHash, PayloadPath, TransferTime = Timestamp, FileOriginUrl, Writer = InitiatingProcessFileName;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where isnotempty(DeviceId) and isnotempty(SHA1) and isnotempty(FileName) and isnotempty(ProcessUniqueId)
| extend PayloadHash = tolower(SHA1), PayloadPath = tolower(iff(FolderPath endswith strcat("\\", FileName), FolderPath, strcat(trim_end(@"\\+", FolderPath), "\\", FileName)))
| join kind=inner (Transfers) on DeviceId, PayloadHash, PayloadPath
| where Timestamp between (TransferTime .. TransferTime + ExecutionWindow)
| summarize arg_max(Timestamp, ReportId, DeviceName, TransferTime, FileOriginUrl, Writer, ProcessCommandLine) by DeviceId, ProcessUniqueId, PayloadHash, PayloadPath
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessUniqueId, PayloadHash, PayloadPath, TransferTime, FileOriginUrl, Writer, ProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XXW_bNhT9K3d6mYyqboxhe0iRrUbSLgHaLmgc9CHOAka6tthKpEZSUdQs--07pCxbcdKm2MfDgBkGLJGX9-sc3nt9EylRcrQbnaRGVu5pY6RzrKgSbaFFRgujSzowurrU16QN_SzdYX1JfM1p7Tgjm2vjipbEwrFphMlslES_1WzaGV876C3Y0csgLbV6L1WmG9qjyU75fK783rSqjL7i7LgzeChszhYSWQvHZBqfnY-e07NnpCuvQBS7dMVGLiRsZ1wVui1ZubW7J4fTCeVBR6d-ZoSyCzZe5QFfyZRfyYJfXuEQJH6nJmfDJNWSrdd_4WTJ8Yh-JLHU8SQfbWSmqReYtRXT3h7NI69n37BAFubRRuxISSeFg8Zjo1O21su9RY5h5A-K51GlG7iTc1GMkcV5lEBX1dh889bYgMVmId1eqFqXa7X9_l23MPD5lS4yNsfC5VQKl_rMGl7yNb2YR_FPcvTrmXj66Xx3js-phVf-YRiMtEo7LivXxl3yjrIRCZUNN3zK7y32QQ98CdB8E5LwIOZBFJxhaPrFyKVUh9o6wOZ04VMWO7wa5DWuhLF8UZsimOlkT00xGvsDo4HJgZpV8rOOyeNUl13mVgs1ok-1gnG32VtKl9eX2-_3RGGQ8MHlGNhDFLaBPI6N7xh9XO6egcf0D_18VOwB7eu0D_AY5D0AnPSbgUybTblYxAOWre0BqlQ4ZLyjVEJrRiQDVia9HIAtL3A4ftGdeBKOrOVGPv33NHVQg0ofOHXUEzQZhnHH7WRdDWa45QjC_1gnyqpTumZSQu9RBtlA5LPXGeWrs7ha_ydKykrVA1Xl71_E7Y2VrVMlUa2h7b9Ogw9aKvqI_rInlQJ08bryj0irr2DHJtlrWtAlu4bRDeM7xBmP7xLpyXaDCw7ZuiyFkZ-YhFlelOI6HtDtHVfom96dzjEfyF16foaScHlFEg31KnstFbC9bIcB3kX2yxH3t-cLvm17-dX6_3JAGCFMXfABd30PecUgccAOjloStIAe6geVWoEcWPR1zUcTNpGPY8_LE99mE-x2iij3NREV8jj0S8CtLePdu0Sn717jfjww66yqZTiMW53QQhee9Rl5iuPkZIdKqTAOWW-Yey6QXpDLmaxv_sGtODxmIZdJGFPCraw8tcGpHObx9Wd6L_q5BqRS4cHLl6KQqdS1fWoAlZVOmxZaC4nJqKU0F1KNaUppwUKh39u6cF7vJzaajG7sGPkVBRs3k67ws9_xcNir6kuoJ6TTu7mZ9BDQzc2GB7e3vZb_Yfr3YFoYxiVTaXuk3nS-R7s_7CSRRKzmShSHujZYmox3VmCcsB-PXesnb930EO2jnyxhHqurazZV2T4SZnQBmVI6wzNO83Cloe8smk0mO99H57iIjCkBM3bGWdeusB1Ne6Qag37SY_2Z_wpbwITc-OSFM3hQa46NUXuuJDdhe4B3f8KTyWuouoqRIGvoGIg47PYgANw8lCJ_DDNv-jFsD0CAbzYXxh8TLjAdLJFuTK8ZQ5LEqBzg50JXYGujzccFkmkpBVBhjn7ug1pIUwbNntPfghPdUIV84gcQHPBC-ukhpOzsZrXquz0y-EakeVfpuuWj7JXkAv-edm-ivuyG27R6vAXmdmot4z-VMzXfnt_-CfuXq-m7DQAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a file fetched by a script from Dropbox or GitHub and executed within 10 minutes; `FileOriginUrl` shows the source.

---

## Query 5: Non-browser process reads a Chromium credential store and then uses DPAPI

**Purpose:** Detects a process other than the browser itself reading a Chromium `Login Data` file (Chrome, Edge, Brave, Avast Secure Browser) and then accessing DPAPI within five minutes, the GlassElevator pattern of decrypting browser-stored credentials. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1555.003

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CredentialAccess"
title: "Browser credential store read followed by DPAPI access on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A non-browser process read a browser credential store and then used DPAPI. Identify the process by path, signer and hash, isolate the device if it is not an approved migration or security tool, and reset credentials saved in the affected browser profiles."
adaptation_notes: "Join of two DeviceEvents action types (SensitiveFileRead and DpapiAccessed) keyed on device and initiating process, scheduled 1H. Hunting form uses Timestamp > ago(30d). Zero-result query: proven with a synthetic datatable (positive: non-browser reader plus DPAPI within five minutes; negatives: the browser itself, DPAPI outside the window, a different file name); the live sensor path for browser credential-store reads was not exercised, so coverage must be confirmed on your devices. Browser migration, backup and password-manager tools can match; add verified reader SHA1 hashes to ApprovedReaderHashes after review (excluding a tool hides activity by that tool). False-positive rate against real activity was not measured."
-->

```kql
let SequenceWindow = 5m;
let ApprovedReaderHashes = dynamic([]); // optional: verified browser migration or security-tool SHA1 hashes
let Reads = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "SensitiveFileRead"
| where FileName =~ "Login Data"
| where FolderPath has_all ("User", "Data") and FolderPath has_any ("Chrome", "Edge", "Brave", "Avast")
| where InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "brave.exe", "avastbrowser.exe")
| where InitiatingProcessSHA1 !in~ (ApprovedReaderHashes)
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| project DeviceId, ActorKey = InitiatingProcessUniqueId, ReadTime = Timestamp, StorePath = FolderPath;
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "DpapiAccessed"
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| extend ActorKey = InitiatingProcessUniqueId
| join kind=inner (Reads) on DeviceId, ActorKey
| where Timestamp between (ReadTime .. ReadTime + SequenceWindow)
| summarize arg_max(Timestamp, ReportId, DeviceName, ReadTime, StorePath, InitiatingProcessFileName, InitiatingProcessAccountSid) by DeviceId, ActorKey
| project Timestamp, ReportId, DeviceId, DeviceName, ActorKey, ReadTime, StorePath, InitiatingProcessFileName, InitiatingProcessAccountSid
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bNhD-Kzc92ZjiJhiyhxQe4MXpYmwtgtjFHuIgoKWTzY4iNZKyo7rub98dZVlqEgcD1sc9WSaP3919d_yO20iLHKOL6IPRJwtrNg4tFNYk6BxYFKkDAZcra3JZ5pBYTFF7KRQ4byyC0Cn4FWooHToY34xuJlEc_V2irWb46AlXoYcp0opO8E-pU7OBIZznb-ead0YF-Vpjekue0F4LtyKYIaQVRSWT3t19_y28eQOm8NJooS5gjVZmElNoYs3l0greBWPBYVJa6asTb4yC6fXoDFYBs_Z2G_IZwhjXMsGrNaVCO19gs0LKReolOkZ68DLHXh9-AbE0vbNVv7UZJWwwqwqE4RDm0RS1k16u8Z1UyPDzqDXmtQ_ELgy_kukfZik1jIUX39gYRYnfCL_iSB-EUtCbRx8ps3kU06navh-IfmqrK7YNxcHa-ipd7r9-tWK9_xythfOE0TqdaIqZSNPLm7rSh0h_kPorgyYBdICPe4zcIUG3_xcM3_4V7GJfkXr1NW-hLrWnl-rfOSqdNh7zwle9umaTtKais_EM_qOW1G5kyTgE_wkTD83xmEto7O9YUR8cPRqHVplJrh3wj_MiL2KYctOHAgw71aBe_n4dNS5EIUcJR4PfdNN_54IuJJL9vyGAzT8Z6te_6MoOpdZ003rh-vSBrtpzNts4D3TBAv0GSRt6BzIHg5bYH5_IQgjRlXkurPxMymKXD7l47HXYv8XCWM9ea__csW2lOtWJj3f4C1tEtim1n0ric1Edya3po1fCeRpYc_y7hkjqakuFY3SJlUEVSWPH6Ck2VupGuQ2JsiVlFprl-SCW0jtUWdB1Au8qe6tOkFEc0KtlJQaWlBiCnFBKfM-pbqSySGsBtN8OARHalpHDJICN9CtCzUgfSad16dHFIZ7flHDuSuFaEB9QCO_RkoBnkGJiq4Izb2I-CYMm7YweN4ARJAopN4uuVJ5uAHxGa4BPDIghodD6mfSKB9s-zOezi1mAzChlNjxPqn3QdRLc5dttW87drsH9n_rXqM9sfamriX5fu40ufj6NI6nJz1qoa1NaWjobnO7pnCKPdF8RlzmmxEfD86XwuDSWNy4PAdTCSCa59BZnmKyCYBHiXTQ7Oz8_H5ye_hTd0yXBxOQ5yR2mtcKSSTQCfeSVQ_VYHOuT7hsnrekdwCTYZFXgtEGiHirC3XZyyYrJJ_n9ERNNRlE-wToNTQUyo55g_ki9yRLEfhS-_KIBftHEAZGYp7dMpyjgBJ-TdcOJLKOO7LyQCJb7KpSHT_hqjJlkiQms3G33qzyDiKT3IqHOwYPxJH0nUaVkuY0aoQuNv__cUXHdiKYVvfa8LXF3v_sH16o4jlUKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a non-browser process that read a Chromium credential store and then called DPAPI.

---

## Query 6: Non-browser process reads a browser profile and then stages an archive

**Purpose:** Detects a process other than the browser reading files in a Chromium browser profile and, within 10 minutes, creating a ZIP, 7z or RAR archive outside the profile, the browser-data collection and staging step before exfiltration. A clean result is zero rows.  
**Severity:** Low  
**MITRE:** T1005, T1560.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Collection"
title: "Browser profile read followed by archive staging on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A non-browser process read browser profile data and then created an archive. Review the process, the archive path and the source paths, and check for outbound transfer of the archive. If the process is not an approved backup or migration tool, isolate the device and reset credentials stored in the affected profiles."
adaptation_notes: "Join of DeviceEvents (SensitiveFileRead) and DeviceFileEvents (FileCreated) keyed on device and initiating process, scheduled 1H. Hunting form uses Timestamp > ago(30d). Zero-result query: proven with a synthetic datatable (positive: collector reads a profile file and creates an archive outside the profile within the window; negatives: the browser itself, archive created inside the profile, archive created outside the window); the live sensor path for browser profile reads was not exercised, so coverage must be confirmed on your devices. Backup and sync tools can match; add verified collector SHA1 hashes to ApprovedCollectorHashes after review (excluding a tool hides activity by that tool). False-positive rate against real activity was not measured."
-->

```kql
let StagingWindow = 10m;
let ApprovedCollectorHashes = dynamic([]); // optional: verified backup or migration tool SHA1 hashes
let Reads = DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "SensitiveFileRead"
| where FolderPath has_all ("User", "Data") and FolderPath has_any ("Chrome", "Edge", "Brave", "Avast")
| where InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "brave.exe", "avastbrowser.exe")
| where isnotempty(InitiatingProcessFileName) and isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId) and isnotempty(FolderPath) and isnotempty(FileName)
| where InitiatingProcessSHA1 !in~ (ApprovedCollectorHashes)
| extend ActorKey = InitiatingProcessUniqueId, SourcePath = tolower(iff(FolderPath endswith strcat("\\", FileName), FolderPath, strcat(trim_end(@"\\+", FolderPath), "\\", FileName)))
| project DeviceId, ActorKey, SourcePath, ReadTime = Timestamp;
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".zip" or FileName endswith ".7z" or FileName endswith ".rar"
| where not (FolderPath has_all ("User", "Data") and FolderPath has_any ("Chrome", "Edge", "Brave", "Avast"))
| where isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId) and isnotempty(FolderPath)
| extend ActorKey = InitiatingProcessUniqueId, StagingPath = tolower(iff(FolderPath endswith strcat("\\", FileName), FolderPath, strcat(trim_end(@"\\+", FolderPath), "\\", FileName)))
| join kind=inner (Reads) on DeviceId, ActorKey
| where Timestamp between (ReadTime .. ReadTime + StagingWindow)
| where SourcePath != StagingPath
| summarize SourcePaths = make_set(SourcePath, 20), arg_max(Timestamp, ReportId, DeviceName, ReadTime, StagingPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountSid) by DeviceId, ActorKey
| project Timestamp, ReportId, DeviceId, DeviceName, ActorKey, ReadTime, SourcePaths, StagingPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountSid
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W72_bNhD9V6765KCqaw9oC6TwMDdp0WBrUTQuBqwuAkY62Wwk0iNpO06W_e17R1mWWjsFBhTFPixfIpPHx7t3P_huE6MqTo6Tt9Y8unR27dnRwtmMvSfHKvekqLNe6JJJmZzCnA35oGYMC0PKZXO94iRN_lyy20z4OgC05EDnsNFm9rs2uV3TiIaD6vnUyM54AcAV5ye2LDkL1r1Wfg64EeUbeKWz3sdPR8_p8WOyi6CtUeUxrdjpQnNOlyq7Wi7IOqr0zCnZp2BtSeevx0OaR6T6mvcxihGd8kpn_HLFJmDnL1rP2THBNfZy-iLointH9DOpme0N50etzTgTg8lmwTQa0TQ5Z-N1QLivwIbAT5PW-JUtc3bvVJiLFxeqLKk3TT6Av2mS4vCpCmqaHEUSv7Y1G7E9mTtbcW39Mp9tv144tdp-jlfKB2C0l54Z-AMSzOxdnTvx7C0ySw-0-VtAswja5-stRuUZ0O3vS4Fvfyq5Ypv3erVzm_bGBq4WYdO79-I6wI5lTf9ZvrexB_HBaBTRAcuWrv2t5tpvcBIro-bjntKLp1G6DPCxLP_KG1TOvR6mdG6XLuOYwRHqr7Rrdj1dFB1fCWh-rfHhg8tUQDKm8geed16nnVJIG7vgdHWBw71f6hMP45GWA8nTHtJRjAHRfUZc1JCe7sLpupzG3pig7uG8_EM_Vwt0Z31MML9HuwjOCWZJ4C8bpSnRHT_TpH-jF9NEuvrg7rObb2w65brwKA3q_cBmPNwf37fq_3151sP3P1efn602dIUnYaSNwcvSi0P6iDDE90u2JXZXo3TJYc14gXq7Cu7322p--OWr00lNp18fjLr0iIlfVpVy-qZrJi9Hpa74wnPodVvnpwECVG52Uanr3s4xaamFdUH8ryORqNtG-yIl6f1z-8DWiYV3Jv9Nm0O74yyzSxPONQrocnMPi81Y-Ia7Xzvezo1OCC07PyAeaAq3LPmUfeZ0FAJQFqccEIiIk0asWCgSB1kCMYKvnWYRDQNUEuHiMb5wIra0XlaHdE1K0gkwGw4gLMwyMELMZHgJiKI_zt6l9OxGhtD78ftG9pBdBq9zjjdv0dKuG49yDBrK6tdGpIr0uK-Zw3-Wgi4s6pOvcTbUeqZPY8pKRkCO_bIMGAp0w86SYPZBiyrZhYkOpQi4F18FI4FTgRvR8rmURONrcy28uL1tU3131yD-z_Qe04VjTFSTbc7Mm9rX5PjpIE20CexWqnyNjsDSsD_YcnjOolTDRkSwXTfMnuANnFknqyc7D7FZ6eB4wtk8Dm4AfUwmw8HgCbYmwydPB_3BYJh8Qh9whqbByOW8fmRhmozx1B3W7nu0R2526j2r3-SOfJcRutK8btgVpJrdhv6FTM4tAvk4B-IazGQ1m3N2hapzkqdLNDAMnTK-gBO26CL16azoXiOUy5MtzmzF2b0aP4WxLeF7BMhjCcfrkT0IfsSVQ7VoVXpkHLnOpRrj3UUBzvF7S0jMrZiGzSkXWmZQ5PTj7XZVRAwofqPgs-Gd8Vn-SnOZw_I2acZmbJXt5x0qw489nEmOg1vy3ae7fwAiJ-WuaQ0AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a non-browser process that read browser profile data and created an archive within 10 minutes.

---

## Query 7: PowerShell command that disables Defender protections

**Purpose:** Detects PowerShell `Set-MpPreference` commands that explicitly disable real-time monitoring, behavior monitoring, IOAV protection or script scanning, the antivirus disabling capability of NightSpire before or during encryption. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1685

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "Defender protection disabled via PowerShell on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "PowerShell turned off a Defender protection. Confirm whether an administrator made the change, review the account and parent process, and look for ransomware precursors on the same device (shadow-copy deletion in Query 8, ASR ransomware events in Query 9). Re-enable protection and isolate the device if the change is unexplained."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positives: -DisableRealtimeMonitoring $true, -DisableIOAVProtection:$true; negatives: the same switch set to $false, an exclusion-path command, a non-PowerShell host). Only command-line disabling is covered; Tamper Protection events and exclusion changes are not. Protection-maintenance accounts can be added to ApprovedProtectionAccounts after review. False-positive rate against real activity was not measured."
-->

```kql
let ApprovedProtectionAccounts = dynamic([]); // optional: verified protection-maintenance account SIDs
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has "Set-MpPreference"
| where ProcessCommandLine matches regex @"(?i)-(DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableScriptScanning)(?:\s+|:\s*)\$?true\b"
| where AccountSid !in~ (ApprovedProtectionAccounts)
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine, ProcessId, ProcessCreationTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu2VUXPbNgzHvwqm24O9ym7zsF6XXZZ5cXvzXdNlsW8vUW5Hk7CFjSI1kpKjOtlnHyhLtrJm32AvlkxCAPH7g8A-MaLA5Dy5sTt0yxy1BmmLQhgFIRcBFHmx1uhhjhs0Ch2UzgaUgazxSZr8VaFrVvgQ2IfGALOS92tUN0ermZS2MsHDBaiGo5Ec3d2Pv4fXr8GW0UDoc6jR0YZQDbxPCkEmoBFGIoiDE1gu5j4zc6xJIoeQ6P37Gtl7Zh5hl6NDILNFHx38HqjA0Rh-ALG1o7N8fLKZtRFWTYlwcQFZ0rm6cigCqiw5WX4gjZ8YEbv9G0ZZUkZOPnKa4gNmScpflzufH_4NQvQuDzA_kkHIhWfrJYbJdXnjmKdDzm0Y7YWPChFkzvwdbvEBfsyS0SWNJ6P5QZdbFDqmeW0NBes498du5yfMRU3Wfbmz-GX220mefnUpHZVhKYUxbDseXZ5nmX_1GH-_GWfZ15fBVZhl6-FxO2mXpOCrls9_qz8gQ97wblGGZnQQcqHaXf70D_4IVpyPD6IoU7jF0rqwUCn0lv1b1CQdHCA9KpW-QPG4Fh0MxY5VwOG4kF2lcY6-pcCrXM5zjDl4GFyNf2vX3xV_uCz4UGqSFHTT3xuWTehJVAiKoxAprDtxni1GXQb1D7x9OA4_DqqkHIbvgglUk6t8F4Q3QIpSrElTaMBu4BNt87AsiWGvcWP5wb5UFcMAH9s1bYpTmIHUKAwf0lc6sDDwGZ0FZ3d-ykiERhdWnA62NL64_32SCmoSQ0y8td-fdHp66p39D_gZ4I1D7p9GNgtzTaYK6JPzt2_SJPY9Vwv9s60cL51N33T8lhgbZWgYXoGKqqIHe8V9a2td0wvl8X0tfMScJgUFhyuUuSGOxv7uktXZ23ffJvdc9RgBR2HVrOvpz2ZBqJxhfe1mA-KlETCFK2s25Ip4t5mdY3ggVEGGfHAiRAWEwharzAW35pRh1IS7A-murcdxUwpWPETf8Xam7Zq29k9gvuCE8bbYsQkboGQs1vlYZ9GLj_1ZteUGI58LZXcTaUuuEeSRFJUmA7_GQQXvuGcsb4fusB0fJ4vvxlNuOxOeO7G6BtUSz0PeaibdRu0C0maQXFS4MrFKeXahihqzdxaM0TGSDvDdvluNA4h5XwuZs_nReKE-EGrFlvuk73utsN3rE1eIn3mPPHRjV366f_oHJ9NySMgHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a PowerShell command that disables a Defender protection.

---

## Query 8: Explicit shadow-copy deletion

**Purpose:** Detects `vssadmin delete shadows`, `wmic shadowcopy delete` and PowerShell removal of `Win32_ShadowCopy` objects, the shadow-copy deletion that NightSpire performs to prevent recovery. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1490

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "Shadow copy deletion by {{FileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "Volume shadow copies were deleted. Treat as a ransomware precursor unless backup maintenance explains it: review the account and parent process, check for Defender tampering (Query 7) and mass file changes (Query 9), and isolate the device if the activity is unexplained."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positives: vssadmin delete shadows, wmic shadowcopy delete, Remove-WmiObject on Win32_ShadowCopy, .Delete() on Win32_ShadowCopy; negatives: vssadmin list shadows, an unrelated wmic command, Win32_ShadowCopy read without deletion). Backup and recovery maintenance can match; add verified account SIDs to ApprovedRecoveryAccounts after review. False-positive rate against real activity was not measured."
-->

```kql
let ApprovedRecoveryAccounts = dynamic([]); // optional: verified recovery-maintenance account SIDs
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("vssadmin.exe", "wmic.exe", "powershell.exe", "pwsh.exe")
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
    or (FileName =~ "wmic.exe" and ProcessCommandLine has_all ("shadowcopy", "delete"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Win32_ShadowCopy"
        and (ProcessCommandLine has_any ("Remove-WmiObject", "Remove-CimInstance") or ProcessCommandLine matches regex @"(?i)\.delete\s*\("))
| where AccountSid !in~ (ApprovedRecoveryAccounts)
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, AccountSid, FileName, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V33PjNBD-VxY_OYyba4GBuTIFOu3dkJm7A5oM91B3Oqq8icVZkpHkpCbk_nY--UcSOj3gmbzE0q6-XX377WqbGKE5OU9ePdaVkiqQL0VhNyfS1i0VXHFQ1iRZ8nvDrl3wY4AvNumyrp1dc3HDEn-uvZTSNiZ4uqCiBaaS6e3d5Ft68YJsHTFEdU5wVEvFBbnh1IkWygQ2wkgm0UPQfHbtc3PNayX5Z2cle_9qzcDOzZ-0KdkxKbNiH1Hvg9KcTug7EiubnpWTg8-ljA6Ltma6uKA8GaCuHIvARZ4cPF-rit-BBsB-pDRP1t6LQisz5UfOkwxnN7jPYVXbDTtfclUd7W182a-OUkj3yBcf6SkuCVPQmJTVGss3yjCVwt-LqoqJdPwPAfq6eOAjAOFn3VP8Q5b_AbvHi2Xu8cdYz8IPxPzLxf8hKhzfK_PlF_fzLuxVF7YPFH_xYPqpfE0bY9-whmRO3mv108NvLEMffdi9UnpmfIgyinkg92fAtAiyZA_xrfiRfsiT9Hs1yfPpcPPcf57naU_AQUOdJOeqoM86Dj4l-6MzyhsbWNehTXsNz4rOioMxb1pAsUhV1xndcG1dmBUZjZ7jV2Q9Owqf7UWaPXO1_V4EONZ5bAAVz8yMCgprsxrMIxxa2zUVX7OXTnWNiga_Bh8SvTwKth8EPMwGn1FUGh0UNNq7-keNzKNGQDSKIyqyS3pafLJdEQEVSn525sAgAr1TqzLMawVea3ZL67SnYMElx4mwnyNTuiRZsTDY8U0VUAT6g50lh3SnuKOo2IWFClWcdX0a9PdwDy1ttyMrux1ha7s9FGO3G1H-71QtHWPYG9nOzFtlmsA-Of_6NEvioHbI8UfbOGydTU8HQuYc53powYbmQjV6ZOoKg3ZlXTTMdC1kgEGr4HjBsjQKUYBzmyzOvnp5mtxBiEhRazYFF_3whjn51VaNHu8da6bQwpvYaD2TxZQWUeqEISPICeOt3ohIAuCQKWZBYyoonh6E_NDUdPzkMF49LD2pcA4-1oo3HcvjUxSrVAMMn3XfNxlhhsgPBH7RqsuYrKPYzaDArCj9Jb6T9E0_C7VA2CU0hUMiPlmj_eUk6xyUtxVI6mIWndZILYcMglqD1Fiexgx54rKgENnAgOAqNnXH0u122I3PHUh7K2QJ973zrHituCrguU3GUdOJd_jcobz-0nvG8x5cw7u73V9PEMCeGggAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an explicit shadow-copy deletion command.

---

## Query 9: Attack surface reduction ransomware audit or block event

**Purpose:** Detects the Microsoft Defender attack surface reduction ransomware rule firing in audit or block mode (`AsrRansomwareAudited`, `AsrRansomwareBlocked`), the sensor's own classification of ransomware-like file activity such as NightSpire or Gunra encryption. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1486

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Impact"
title: "ASR ransomware event from {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "The attack surface reduction ransomware rule flagged a process. Isolate the device if the initiating process is unknown, review the files and folders it touched, check for shadow-copy deletion (Query 8) and Defender tampering (Query 7), and preserve the initiating binary by hash."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positives: audited and blocked ransomware actions; negative: an unrelated ASR action). Requires the ASR ransomware rule to be enabled in audit or block mode; without it the action types are never emitted. Trusted initiating binaries can be added to ApprovedSensorHashes after review. False-positive rate against real activity was not measured."
-->

```kql
let ApprovedSensorHashes = dynamic([]); // optional: verified benign initiating-process SHA1 hashes
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType in ("AsrRansomwareAudited", "AsrRansomwareBlocked")
| where isnotempty(DeviceId)
| where InitiatingProcessSHA1 !in~ (ApprovedSensorHashes)
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessUniqueId, InitiatingProcessAccountSid, InitiatingProcessSHA1, FileName, FolderPath
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VUW_TQAz-KyYvtFI2NgkBGgIpbIxVYgjW8rRN6HbnNGbJXbhzWkIpvx3frd2qrUj7AbxEydmx_X2f7VtkVjWYHWQFs9LXEDpfKo3g0XSayVnwygbXzJVHUJ0hBufhqnbiizO0nOXZjw59P8GfLGFqZCja1rsZmjHKn_5EhQoDvAHTSyrSg_PL4Wt49gxcG-Or-gBm6KkkNHCFlqYWyBKTYrLTHYmkMQQYnxT7UKVQF_YIZ6TxfUwvX79hXqFUJ-4YYshvTA0OhvAW1NQN9qvhnU-RME36NrrD4CIrgj-7BVhEfGgushzuWd5FwNGyEYuCdYxNy_3gpqCR2bCObjF8voGQEDwh-wcG2whKv8rxd9QMEwEQWDVtDmfYOs8jk8M6yfrtkwiXbyDKH-Y8pnrl9sB06JpGWfOR7DbrV0uiasz1wFRo7TrLY9pmjCBzuEt77GqD_rPiSvrEdzUeYdCekvLSLUfIAjcAVwinpL0LrmSBV6KV30A9oidjUCjJSw1R0nst2jiDwvcWkYW5LQIP81RLSMI8DeDmFnStQpD-1CrlduVG-p2armN6qUFJaTPiXsrVFagAn2ha8bglKVLq-dBZrwCt9n1CvwuFREYlYDB0NUs7wS_0Drybh11hS9XoeUJcp-kcn22CTpMHpXcNLBb_VH25BKl3sbhrl-VyHfi_Do_VofQoo2B1P7KnZDvGkB282Mszsox-puoT13k52t_dW1E7xrjPuBdeGzTUNWvODxXj1PloGDWt1CmGhtjjBHWVBk7inGeT_eevXmSXMi-oZUijBOZmysWcTYSWx-tRq-lU9qqC1R7dhVFwtdSR6DWpMYDK9HW3ddfekYvOXlthP5csM8J58ow8B5DtAWWab3FkYCd8Rz3lKcWVwnWolHHzHe3aXnLJ1RBrHHyJ1wW8GqYAtz0Wtx2m7lk5vJQeiB6t6CJE4_0ar8gqcbvq07UQlZKZENolYvJKdJ0vVqdxQQp7p0pXsvFunUfmmLA24rnI1vs1zcPqdSk6hyIElLuNfYfLy-VfLh6KozIHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is an ASR ransomware rule event; the initiating process and folder show what triggered it.

---

## Query 10: Published detection names for Nightshade Sleet malware and actor alerts

**Purpose:** Sweeps Defender alert evidence for the antivirus detection names published for GlassElevator, LoudEarplugs, NightSpire and Gunra, and alert titles for the actor-linked Defender for Endpoint alerts. A clean result means none of those detections fired in the window; it does not mean the actor is absent.  
**Severity:** High  
**MITRE:** T1486, T1555.003

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Investigation sweep over AlertEvidence and AlertInfo (union of two tables); not a deployable rule because it re-alerts on existing alerts. Hunting form uses Timestamp > ago(30d). Zero-result query: proven with a synthetic datatable (positives: a family name in ThreatFamily, a family detection name inside AdditionalFields, an actor alert title; negatives: an unrelated family, an unrelated alert title). The detection names come from the profile's malware section, not from an indicator list. The actor alert titles can also arise from unrelated activity, so review the underlying evidence before attributing."
-->

```kql
let FamilyNames = dynamic(["Trojan:Win64/GlassElevator","Trojan:Win64/LoudEarplugs","Ransom:Win64/NightSpire","Ransom:Win64/NightSpireCrypt","Ransom:Win64/Gunra","Ransom:Win64/GunraCrypt"]);
let ActorAlertTitles = dynamic(["Suspicious activity linked to a North Korean state-sponsored threat actor has been detected","Diamond Sleet Actor activity detected"]);
union
(AlertEvidence | where Timestamp > ago(30d) | where ThreatFamily has_any ("GlassElevator","LoudEarplugs","NightSpire","Gunra") or AdditionalFields has_any (FamilyNames) | project Timestamp, AlertId, Title, EntityType, ThreatFamily, DeviceName, FileName, SHA1),
(AlertInfo | where Timestamp > ago(30d) | where Title in~ (ActorAlertTitles) or Title has_any ("GlassElevator","LoudEarplugs","NightSpire","Gunra") | project Timestamp, AlertId, Title, EntityType = "AlertInfo", ThreatFamily = "", DeviceName = "", FileName = "", SHA1 = "")
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is an alert whose evidence names one of the actor's malware families or whose title is one of the actor-linked alerts; open the alert and investigate the device and account.

---

## General Tuning Notes

1. **No indicators to refresh.** The source supplies no concrete indicators. Re-run Query 10 after new alert titles or detection names are published, and add indicators here only if a later version of the source lists them.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored its source rules with `ingestion_time() > ago(1h)` (or a slightly longer window for joins) and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Behavioral rules are generic.** Queries 2 to 9 are not unique to Nightshade Sleet. Correlate on the same device and account: ZIP delivery (Query 1) → LNK-launched PowerShell (Query 2) → remote retrieval (Queries 3 and 4) → browser credential theft (Queries 5 and 6) → Defender tampering (Query 7) → shadow-copy deletion (Query 8) → ransomware events (Query 9).
4. **Optional empty lists.** The `Approved*` lists at the top of Queries 1 to 9 ship empty. Populate them with verified benign hashes or account SIDs only after review; every entry hides activity by the excluded tool or account.
5. **Sensor-dependent paths.** Queries 5 and 6 (browser profile reads, DPAPI access) and Query 9 (ASR ransomware rule) depend on telemetry that is only emitted when the corresponding sensor feature or rule is enabled. They were proven with synthetic datatables; confirm live coverage on your devices before relying on a zero result.
6. **Thresholds and logic versus Perception.** Queries 1 to 9 follow Perception's detection logic. The time predicate was changed to a 30-day hunting window, the order of rows was added, and the empty `Approved*` placeholders were kept as optional lists. No flagged re-test was required (none of the candidates were marked as requiring tuning or carried measured hits).
7. **CD-readiness summary.** Queries 1 to 9 are `cd_ready: true`, scheduled `1H` because each uses a `let` statement, a join or both (none is NRT). Query 10 is `cd_ready: false` (alert-on-alert sweep). Predicate logic for every query was proven with a synthetic datatable positive/negative; false-positive rates against real activity were not measured.
8. **Deferred behaviors (candidates for a later extension).** Perception's extension-change mass-rename rule (low severity, volume based and noisy against installers and updaters; Query 9 uses the sensor classification instead), anomalous successful sign-ins and new-device access for compromised accounts, SSH and unapproved RMM or remote-desktop tool use (the source names no product), the Windows-application-masquerading loader and PNG loader (no filenames, paths or hashes supplied), and LinkedIn or WhatsApp lure contact (not observable in endpoint telemetry).

---

## References

- Microsoft Threat Intelligence — *Actor Profile: Nightshade Sleet* (Defender TI catalog; public URL and publication date not supplied with the source record)
- MITRE ATT&CK — [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/), [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1555.003 Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/), [T1005 Data from Local System](https://attack.mitre.org/techniques/T1005/), [T1560.001 Archive via Utility](https://attack.mitre.org/techniques/T1560/001/), [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/), [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- Companion files: [`queries/threat-intelligence/2026-12/onyx_sleet_apt45_intrusion_tradecraft.md`](onyx_sleet_apt45_intrusion_tradecraft.md), [`queries/threat-intelligence/2026-12/obsidian_sandstorm_github_requireobject_backdoor.md`](obsidian_sandstorm_github_requireobject_backdoor.md), [`queries/threat-intelligence/2026-02/infostealer_hunting_campaign.md`](../2026-02/infostealer_hunting_campaign.md)
