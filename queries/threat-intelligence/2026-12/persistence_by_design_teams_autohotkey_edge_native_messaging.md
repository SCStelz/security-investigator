# Persistence by Design — Teams Lure, Renamed AutoHotkey, Edge Extension and Python Native Messaging Backdoor — Threat Hunts

**Created:** 2026-12-09  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceEvents  
**Keywords:** Persistence by Design, Teams impersonation, IT support lure, renamed AutoHotkey, AutoHotkey 2.0.26, same-base-name script, tar.exe passphrase, password-protected archive, Edge unpacked extension, load-extension, user-data-dir, custom browser profile, headless Edge, Native Messaging, native_host.py, chrome.nativeMessaging, Python backdoor, CloudFront C2, WinRM lateral movement, ScreenConnect, Level RMM, GetScreen, headless QEMU, hostfwd, SSH port forward, takeown, icacls, rclone, Startup shortcut, logon scheduled task, TrustProtectExtension, WorkspacesNavigation  
**MITRE:** T1566.003, T1204.002, T1036.003, T1059.010, T1140, T1053.005, T1547.001, T1176.001, T1564.003, T1559, T1059.003, T1059.006, T1021.006, T1564.006, T1090.001, T1102  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Persistence by Design: Inside a Campaign Spanning Edge, Python, Virtualization, and Remote Management* (Defender TI Activity Profile, catalog version 5, activated 2026-12-07). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and re-tested in Advanced Hunting.

---

## Threat Overview

Microsoft Defender Experts investigated an **unattributed human-operated campaign** that begins with **Microsoft Teams messages impersonating technical-support or engineering staff** and a link to an attacker-controlled S3 download. The user runs what looks like an update; it is actually **AutoHotkey 2.0.26 renamed with an update-like prefix** (`kb`/`set` followed by many digits), which automatically loads an adjacent same-base-name `.ahk` script. The script downloads a **password-protected archive** from a second S3 bucket, extracts it with native `tar.exe --passphrase` into a **custom Edge profile** (`WorkspacesNavigation`), and installs an **unpacked Edge extension** plus a **Python Native Messaging host** (`native_host.py`) under `TrustProtectExtension`.

Persistence is a **user-logon scheduled task and a Startup-folder shortcut** that both launch Edge (headless, custom `--user-data-dir`) with `--load-extension` pointing at the unpacked extension. At sign-in the extension invokes the Native Messaging host through a batch file and `cmd.exe`, giving a **host-level Python backdoor** reachable from the browser. The Python host performs Active Directory discovery, talks to **CloudFront-hosted C2**, and in one incident used **WinRM (5985)** to push **ScreenConnect**. Operators also deployed **Level and GetScreen**, created local administrator accounts, ran remote `takeown`/`icacls` on file-server content, and exfiltrated business data with **rclone** to S3-backed storage. One incident used an **RMM-spawned PowerShell** script to download a **renamed, headless QEMU VM** with **host port 2222 forwarded to guest SSH 22**. No ransomware deployment was observed; the source cites a separate association between related activity and Payouts King ransomware.

The published indicators are sparse (two cloud-hosted domains and a handful of path/file artifacts, **no hashes or IPs**), so the durable coverage here is **behavioral**.

### TTP Summary

| Capability | TTP |
|---|---|
| Initial access | Teams support impersonation with an attacker-controlled S3 download link (T1566.003) — **no Defender XDR hunting table for Teams chat content; see Tuning Notes** |
| Execution | User launches renamed AutoHotkey; matching `.ahk` auto-loads (T1204.002, T1036.003, T1059.010) — Query 1 |
| Defense evasion | `tar.exe --passphrase` extraction into an Edge/Chrome `User Data` path (T1140) — Query 2 |
| Persistence | Startup-folder shortcut written by AutoHotkey (T1547.001) — Query 3 |
| Persistence | Logon scheduled task launching a browser with `--load-extension` (T1053.005, T1176.001) — Query 4 |
| Persistence / stealth | Unpacked extension loaded from a custom profile inside the browser data directory (T1176.001, T1564.003) — Query 5 |
| Execution | Browser extension → `cmd.exe` batch → `python -u` Native Messaging host (T1059.003, T1059.006, T1559) — Query 6 |
| Lateral movement | Python-originated WinRM (5985/5986) fan-out (T1021.006) — Query 7 |
| Stealth / C2 | Renamed headless QEMU VM with host-to-guest TCP port forward (T1564.006, T1090.001, T1036.003) — Query 8 |
| C2 / indicators | CloudFront C2 (T1102), S3 staging, campaign directory and file names — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Renamed AutoHotkey is only visible through version-info metadata** | The filename is a pattern (`kb`/`set` + digits), not a fixed value. Queries 1–3 and 8 key on `ProcessVersionInfoProductName` / `OriginalFileName`, which Defender populates for only a subset of process events. A process without version info is invisible to these queries; treat zero rows as *no evidence*, not proof of absence. |
| **`TaskContent` format differs between sources** | The source's task-hunting logic assumes **XML**. In the test tenant, `DeviceEvents` `ScheduledTaskCreated` carries `TaskContent` as a **JSON document** (`Triggers.LogonTrigger`, `Actions.Exec.Command/Arguments`), so an XML-regex version never matches and silently returns 0. Query 4 parses JSON; run `DeviceEvents \| where ActionType == "ScheduledTaskCreated" \| take 1` and check the shape in your tenant first. |
| **Startup-folder `.lnk` telemetry may be absent** | `FileCreated` events for Startup shortcuts can be missing entirely. In the test tenant there were **no** Startup `.lnk` events from any initiator in 30 days, so Query 3's logic was verified synthetically but its sensor path was not proven live. Confirm your tenant emits them (`DeviceFileEvents \| where FolderPath has "Startup" and FileName endswith ".lnk"`) before treating 0 as clean. |
| **`--user-data-dir` and `--load-extension` have legitimate uses** | Test automation, kiosk and developer workflows set both flags. Query 5 only fires when the extension is loaded **from inside the browser's own `User Data` tree** while the profile is a **custom sub-directory** (not the default root); developer unpacked extensions living elsewhere do not match. |
| **CloudFront and S3 are shared infrastructure** | Never block the provider domains. Match only the two published hostnames (Query 9) and correlate with the process chain; do not infer domain fronting from CDN hosting alone. |
| **Generic names are not indicators** | `python.exe`, `cmd.exe`, `tar.exe`, `takeown.exe`, `icacls.exe`, `rclone`, ScreenConnect, Level and GetScreen are legitimate tools. Detections here rely on **ancestry, command-line shape and path**, not binary names. |
| **Directory and file artifacts need behavioral context** | `WorkspacesNavigation`, `TrustProtectExtension` and `native_host.py` are relative names the source supplies without full paths or hashes; they are useful sweep strings, not blocklist entries. |
| **Incident branches are not one chain** | The source states not every branch occurred in every incident. Do not require the Teams, QEMU, RMM and rclone stages to co-occur. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Renamed AutoHotkey launched interactively from Downloads](#query-1-renamed-autohotkey-launched-interactively-from-downloads) | Investigation | `DeviceProcessEvents` |
| 2 | [AutoHotkey-initiated `tar.exe` extraction with a passphrase into br...](#query-2-autohotkey-initiated-tarexe-extraction-with-a-passphrase-into-browser-storage) | Investigation | `DeviceProcessEvents` |
| 3 | [AutoHotkey writes a Startup-folder shortcut](#query-3-autohotkey-writes-a-startup-folder-shortcut) | Investigation | `DeviceFileEvents` |
| 4 | [Logon scheduled task that launches a browser with an extension and ...](#query-4-logon-scheduled-task-that-launches-a-browser-with-an-extension-and-custom-profile) | Detection | `DeviceEvents` |
| 5 | [Browser launched with an unpacked extension from a custom profile i...](#query-5-browser-launched-with-an-unpacked-extension-from-a-custom-profile-inside-user-data) | Investigation | `DeviceProcessEvents` |
| 6 | [Browser extension batch launcher starts a Python Native Messaging host](#query-6-browser-extension-batch-launcher-starts-a-python-native-messaging-host) | Investigation | `DeviceProcessEvents` |
| 7 | [Python-originated WinRM fan-out to internal hosts](#query-7-python-originated-winrm-fan-out-to-internal-hosts) | Investigation | `DeviceNetworkEvents` |
| 8 | [Renamed headless QEMU with TCP host forwarding](#query-8-renamed-headless-qemu-with-tcp-host-forwarding) | Investigation | `DeviceProcessEvents` |
| 9 | [Published indicator sweep — staging and C2 hosts, campaign director...](#query-9-published-indicator-sweep--staging-and-c2-hosts-campaign-directories-and-host-file) | Investigation | `DeviceEvents` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence activity profile. **There are no hashes, IP addresses, sender addresses, task names, or exfiltration endpoints.** Indicators rot; operators rotate buckets and CDN hostnames, so the behavioral hunts (Queries 1–8) are the durable coverage. Domains are defanged below; Query 9 uses the plain forms. Indicators were transcribed from the Perception Threat Intelligence report of the catalog record; the original article URL was not supplied, so they were not re-checked against the public page.

| Type | Value | Context |
|---|---|---|
| Domain | `prod555333[.]s3[.]us-east-1[.]amazonaws[.]com` | S3 bucket hosting the password-protected payload archive |
| Domain | `d1ot9yvv796rzf[.]cloudfront[.]net` | CloudFront-hosted C2 contacted by the Python activity |
| Directory name | `WorkspacesNavigation` | Custom Edge user-data directory holding the payload |
| Directory name | `TrustProtectExtension` | Folder beneath the profile holding extension, batch launcher, Python and support files |
| Relative path | `TrustProtectExtension\extension` | Unpacked malicious extension, passed to `--load-extension` |
| Filename | `native_host.py` | Python Native Messaging host |
| Named pipe | `chrome.nativeMessaging.in` / `chrome.nativeMessaging.out` | Native-host stdin/stdout channels (needs pipe telemetry such as Sysmon; interpret with process-chain context) |

---

## Query 1: Renamed AutoHotkey launched interactively from Downloads

**Purpose:** Detects the initial execution step: an AutoHotkey interpreter (identified by version-info metadata) running under a **non-AutoHotkey filename** from a Downloads folder, started by the user from Explorer. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1204.002, T1036.003, T1059.010

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Execution"
title: "Renamed AutoHotkey launched from Downloads on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A process whose version info identifies AutoHotkey ran under a non-AutoHotkey filename from a Downloads folder, launched from Explorer. Confirm whether the user intentionally ran an AutoHotkey tool. If not, check for a preceding external Teams contact or download link, and look for the adjacent same-base-name .ahk script, a follow-on tar.exe extraction (Query 2), and logon persistence (Queries 3-5)."
adaptation_notes: "Single table, row-level, NRT eligible. Depends on version-info metadata being populated. Allow-list sanctioned AutoHotkey-based tools by FileName or signer if they are launched from Downloads in your environment."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where ProcessVersionInfoProductName =~ "AutoHotkey" or ProcessVersionInfoOriginalFileName startswith "AutoHotkey"
| where not (FileName startswith "AutoHotkey")
| where FolderPath has "Downloads" and InitiatingProcessFileName =~ "explorer.exe"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, ProcessVersionInfoProductName, ProcessVersionInfoOriginalFileName, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVTW8TMRD9K6M9tdImSltAolIPUT_USHwTcaEcXO9sY-q1l7E3aQjht_O8m2RbBBRx5bZrz8ebN88zq8ypirPj7B2nj4LGTfSXPt7ykqxqnJ7hzLjIonQ0c7ZLKsVXdOYXznpVhCzPvjQsyynfRYQ547nR_Ea85hDO5-xiuHLfaDFjYRojhHfTZc10ckJX2cbsVFhFLq6y3nJz84ElwGPiSo-TotHxFUDSyXc490CvMvLyC5fXYm6MU_bCWG79QlQSw8LE2U_-fWLnI-097rDfe1x4W7C8UbCZqQC7HTXApVxBE2eiUdG4mw3EXfi2Dr6rrReWId9xh6QW_5l1pKmpGAiqOqd3XHuJkyKnjuD-KwXKaRsyvwcn31Jy6qsKQF4Yx_mfmc3_gsX89wVBC9JYPuOgxdSp160iIooJFGcMISVPSyhVN-keDHN9DJru666VWy3wE9ozBTRkSgMZXi9p3uEaGACjiqMqVFT7JI1zgEONQ-2k0EU3uBewBL6k7k66qhcvlS1bedfoLkXC2QSEaY3Pt92hMWnLACocGhvJBPrK4kn8IgxRuLIscWqifewxPXw-BA5Wq76V6_U21n_JYimMaeL0cuJeGtdEDtnxKM_aWubKXvpGupOWoveMSkxcgh-wbZpqy90p5smNl3RxviUJd5WJwlPWM2eQBYE-ZtODw9GT4Wh0iOvpwejoGb6Puu-nz4ejg1H2CaJmjSfEoKXoRhhcs3F6p0n9mAM-8JZUaknd8R3ut0RQ-D-T-1BAPaOn3pVGqjSNQLr0zCfSXEKrrO1yPxRI9N4OaVKmmZcTQutbJEvYoBoNPiEFDHUWBKApqyqQ9i5iD6RxW2wAkjXuNm8HnfW-i5AgqOKz0shPAVUNrlXgQVvfUM1uqVM2vFJ11i8G4A3aSSMwpWx3DY723qbNQof72_g3OKwTzxC809wZJJKPBk_3k35SwXF5xmX7RtpGfVxtTtPeQd9eKj3DJNwZT4oLwxaL7HiVXfrQzsHdImt_1hBgGIfAWHBRGl5_Wv8AO_mAQDcHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. Any row is a renamed AutoHotkey interpreter run from Downloads and deserves triage.

---

## Query 2: AutoHotkey-initiated `tar.exe` extraction with a passphrase into browser storage

**Purpose:** Detects the loader script extracting the password-protected archive: `tar.exe` started by an AutoHotkey process with `--passphrase`, extracting into an Edge or Chrome `User Data` path. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1140, T1059.010

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "DefenseEvasion"
title: "AutoHotkey-driven protected archive extraction into browser storage on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "tar.exe was launched by AutoHotkey with a passphrase to extract into a browser User Data directory. Identify the extracted files (extension, Native Messaging host, Python runtime), the initiating script, and the download that preceded it. Look for logon persistence (Queries 3-5) and the browser-to-Python chain (Query 6)."
adaptation_notes: "Single table, row-level, NRT eligible. Very low expected noise because the AutoHotkey + passphrase + browser User Data combination is specific."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FileName =~ "tar.exe"
| where InitiatingProcessVersionInfoProductName =~ "AutoHotkey"
| where ProcessCommandLine has_all ("passphrase", "User", "Data")
| where ProcessCommandLine matches regex @"(?i)(?:^|\s)--passphrase(?:=|\s)\S+"
| where ProcessCommandLine matches regex @"(?i)(?:^|\s)-(?:[a-z]*x[a-z]*)(?:\s|$)|(?:^|\s)--extract(?:\s|$)"
| where ProcessCommandLine matches regex @"(?i)\\(?:Edge|Chrome)\\User Data\\"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessVersionInfoProductName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1V32_bNhD-Vw7EHuxNNhxsLdAAQRskKWKgCfrD3UuUFax0trhKpEdSdhTb_dv7kVIsYwnWoo_zS5Tj8bu77747boSWFYtjcVp7c2n8F25GSiuvpOecvLRjvmPiO29l5pXRtFa-IElL6dyysNIxKe0NfbZm7diS88bKBYtE_FOzbWa4CfBzXqmM31qTsXMXK9bepXpL64It02kEnjVLppMTSkXndmY55JAKkjqn16rka2RKJ1_h0uWVih5l2iat9KK7_ydbB9ypnhtY8jrz_f2-2EOIh8CmqhDyjdJMhXSfZFnSIBV9xalIgPER5bZf59LLVAz_E6iSPivYkeUF39GrVAxequHg5fFf2zR1w9GoR4fxJBrT9MNv30nvO6j4upGj-9tf79o_4QgH21-G24PQXXP3Zz8TM8UPABf5grdnhTUVR1PgiCI94Rdxl9b8zZmnmarYeVktE3rPS2P9NE-o1Un_FTqW7HufPJFO8rjxvfsPauIJx4MIkLKtSz5nl1m1DFKNgvYowpEvmEoj86D8eLwfFb2Ih6Gva2PzEeoOVzBU0maFWvHxfrpAgw0HnxtInXptBq5CMu3MHWokOQwT5w8XA_lkLLX805575OCLMZ1SVjLcLLu69KQc3bM1FOZ2jBplydbPlC__tQxyi1w1PUr_cCc8tQEI9s2mb-Nu9xDk_87k3DJ2n86aqb5SuvbsxPEkEQBnu5Llpalta4lsfOAVW-UbUFFxrurqgaYzbL-FsU3kaM7a8cVKBvXCoVLe8oyzQiuEAtqNmB0d_THB0exo8uzFeHI0EbcQLmcQMuuc83bLwvVhedJaOiplrTHNkbEDuh4veRDTEdWxtO93z06uEA_db8Y0zbHj1byJnesuIsoco-loAAPqQToJXWPqIKYrNEcuQg8K4zwGvfEFBGRroGCXJBFH7ae0k0gSn4ZwlJu1DurBP9Kj25wxaiblx_TGmC80RzdLswDkMqwAh_gZ0-Ad3iiFjH4fPRvusbrCRt6MujSyQirdejf0fBiaHMrzDRoTk4rE3mw6a3jKwPOVhDrj_mjN0_y14jKH50Zcosrr9uHtR0TsoBJ36hzjzfS25t3t7huVa0DkoAcAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit shows the exact extraction command, including the target profile path.

---

## Query 3: AutoHotkey writes a Startup-folder shortcut

**Purpose:** Detects Startup-folder persistence: a `.lnk` created in the user's Startup folder by an AutoHotkey process. The shortcut re-runs the extension-loading browser command at every sign-in. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001, T1176.001

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Persistence"
title: "AutoHotkey created a Startup shortcut on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "AutoHotkey wrote a shortcut into the Startup folder. Resolve the shortcut target; the campaign points it at a browser with --load-extension and a custom --user-data-dir. Compare with logon scheduled tasks (Query 4) and review the extension and Native Messaging files."
adaptation_notes: "Single table, row-level, NRT eligible. Verify the tenant emits Startup .lnk FileCreated events (see Hunt Pitfalls); logic was validated with synthetic data."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated" and FileName endswith ".lnk" and FolderPath has "Startup"
| where replace_string(FolderPath, "/", "\\") matches regex @"(?i)\\Start Menu\\Programs\\Startup(?:\\|$)"
| where InitiatingProcessVersionInfoProductName has "AutoHotkey" or InitiatingProcessVersionInfoOriginalFileName startswith "AutoHotkey"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVbU_bMBD-K6do0lqp6ajEhtQJsQqGqLQyNqJ9oWgyzjXxSOzMvrR0pf99Z4cmBaT9gfVLk3u_5567bCItSozG0aQmc2HoHtewsorQgYBrEpbqKl6YIkULLjeWZE3RIPpdo10n-EDseYZLJfFcFfh5iZrcXD_CKkeLMJGkjE7WFcLxMcwjb3NqURCm8wiETsFLLrkAQJ26laKcrYaFvt-pQ-IrwfJcONY9VTSPuiQWq0JI_OnIKp31OpcB27-bR_5v7n9RH0pBMufWLGb4AJ_mUe9E9b0uxIUZ6tq_XVmTWVG6VlNXvZOxf3t809_PPdWKlCDOyy4SnfuB1nHLU70wLElrSaG7pvgOYm7P2H96f7UqU1oULUDO17GDaD-Sr6ay5hdKgkSVyIZlNYDvWPG0pukAmvl0Tz7coEV-APuIvSqpM3ulOjVlyUP6ojQyI2xd4Bk6aVXlhx54QVyTe8miyjfpCLXEMXPMTxtkQwpQGihHqB3at60jPDnerZkTsMfTqqljCAn77MjJs41trV0IxARF7SGNCyNSLh3urFlxdJBN8SAIcMlcBqcyHSs9hAnIAjmRRVcXBMrBH7QGvN-Q-xQFWkoUFS-WZtdCuzVdRUbDZtNhv93uwvwPeC0s8rHQcj3VM6VrPizR-GAQKU1ol6K4MLVtJAGRax9c0ZrhKDFVdbmD6pT7zYz1iqsOENaWiiwmKHOtOA-HuomS0fvDo-HBwYjVyWh09CE83zJH0bfBpwbT5jS5l4fPEDLGLTZcpQnAPId2yNvlTLHEoGut2SZD-hiEkpdQMERQGQ7iQJGHTrR4hkWOA8xxi3q4eQJk7ciUrPVzjVNBIk4VJ-WFqwRfneBbmIwdHJ-zlDcv5eTu3kHvmz_McNgPoSxzDlfPJxsUl7zHXP2M2SAyP-YFr3kYFx9whv8MF8qve0DoZvMk9YecAZsJmTc734in6bnCImXLTXRhXLh47WchvGx53m7iHPLngmyN29vtX7HXcm14BgAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment.

---

## Query 4: Logon scheduled task that launches a browser with an extension and custom profile

**Purpose:** Detects the logon scheduled task that starts Edge or Chrome with both `--load-extension` and `--user-data-dir`. Parses the task definition as JSON, the format `DeviceEvents` exposes in `AdditionalFields.TaskContent` in the test tenant. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1053.005, T1176.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Logon task loads a browser extension from a custom profile on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A scheduled task with a logon trigger starts a browser with --load-extension and --user-data-dir. Retrieve the extension folder and profile, check for a Native Messaging host (native_host.py) and a batch launcher, and identify the creator process. Pair with Queries 3, 5 and 6."
adaptation_notes: "Scheduled hourly, not NRT: the JSON task parse uses tostring() on a dynamic column and mv-expand, which NRT mode does not accept. TaskContent is JSON in the validation tenant; if your tenant exposes XML, rewrite the task predicates against LogonTrigger/Exec/Command/Arguments XML nodes. Multiple Exec actions are expanded."
-->

```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "ScheduledTaskCreated"
| extend Detail = parse_json(AdditionalFields)
| extend TaskName = tostring(Detail.TaskName), Task = parse_json(tostring(Detail.TaskContent))
| where isnotnull(Task.Triggers.LogonTrigger)
| extend Execs = iff(gettype(Task.Actions.Exec) == "array", Task.Actions.Exec, pack_array(Task.Actions.Exec))
| mv-expand Exec = Execs
| extend BrowserCommand = tostring(Exec.Command), BrowserArguments = tostring(Exec.Arguments)
| where BrowserCommand matches regex @"(?i)(?:^|[\\/])(?:chrome|msedge)\.exe""?\s*$"
| where BrowserArguments matches regex @"(?i)(?:^|\s)--load-extension(?:=|\s+)" and BrowserArguments matches regex @"(?i)(?:^|\s)--user-data-dir(?:=|\s+)"
| project Timestamp, ReportId, DeviceId, DeviceName, TaskName, BrowserCommand, BrowserArguments
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwOhB6uVVRuLpECANHWdFJuiSbcb31ZpwJXGMjcS6ZJUYtfxf-8jJduKdxdo7_VBsMg3b4ZvPqhNpETN0Vn0my61IpsvuGgqLsgJ-0huIRxVolFYtiToo9HPlg09S7cgoYhXjpWVMBSqoLyxTte0NHouK46S6K-GzXoGEPgv-UnmfPXEytlMvdDzgg2TVCVbB4IHJ2sexPQjiVIPxov4gJnkHjBbL5nOzymL7nYxzhDi1LBwXGSRx4dwCrpkJ2RF57QUxvLDJ6vVYFIU0tOI6hfJVWHjHt7z3EIFWDhtnUFQg5Yj3W3FSUC95vwSeKoVOF3ci19apZ1qqmrgAenMyLJkY9OgePfWD-dqxbmFJzmfD0p2DgdvLVshbOoBcauFMEass6iN7hUgQaT540MAfME8OKyfhrxais4nXAbXvVB-bvM91XXtUT19PDLt1iFOB5yYsql9hj-D7nd6whyx18KFMjNc8op-yqLBhYwHF2d_vnzI8Pv-3r_kC6NrfqktFyXHWZbyipH86CLL7LfftGXwiv0Q0tf5YRsPh5UWxXBf0dg49xvfxVkUqvs_8zVADwvhxLCQpk_nY0STfOLc0Qxlb52olwm956U27rpIqO2Vwz9fgcm-TJMj4T5XH61n0CCXbHMjlz7roQEdHFr0NFP11WZHLAagK6hL2tA0yN32-0eNx7FMQZqjs6b0zjdJ6ypQFzyXKvQfCUu_3v1-m4TNuTZQkfqzAaW31N5YKjpu2n6H-f3AD_nwUEK5lCaUV4y5ZNg2FSCW_majycuTQhRRsXEz6arDwAvh-SP1x9vhdHMcHxuvJxthY7M5pGa73XH_r_iR4nPDuARUvr5WN1I1MI3OTkdJJMFonkT1VjcGS-N01Cl4x09spFtDvpoL2dQ7aacY86U2fuMdpqe0iCD3l0wtneEZ5wsl4QpkH6LZeHTyJh2NTrA9G49_OMX_cXSPruAcPYPJxkU3DUE3OU5Le7t1KXPtgN6l6egO_HfJec9gwcGCfL3i0lUBIm_SVVZCiCR_9FmCp1vhJIxu2FpRYpLSAiOVBiosP_iXdLmOgz3C8tNod1ebJKzKAmmT83Xwm_ubErxwlYPRl4zsTvEH7mmJAniT0EkwPPW587ZufbkvJC_tplv1tzGkuxH5Qireg6-Ltmyis030FvHdtt8Wh1aJtsi9nVjL-CZwpuHt_fYfj05KxoMIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit exposes the task name, the extension path and the profile directory.

---

## Query 5: Browser launched with an unpacked extension from a custom profile inside `User Data`

**Purpose:** Detects the persistence/activation command itself: Edge or Chrome started with `--load-extension` pointing inside the browser's own `User Data` tree and a **custom** `--user-data-dir` sub-profile. This is the shape produced by the scheduled task, the Startup shortcut, and the headless launch. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1176.001, T1564.003

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Persistence"
title: "Browser loads an unpacked extension from a custom profile on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A browser was launched with an unpacked extension stored inside its User Data directory under a custom profile. Inspect the extension manifest and Native Messaging registrations, the parent process, and any headless flag. Check Queries 3, 4 and 6 for the same device."
adaptation_notes: "Single table, row-level, NRT eligible. Legitimate developer and test-automation use of --load-extension is excluded by requiring the extension to live under the browser User Data tree and the profile to be a custom sub-directory. A broader variant (headless plus --load-extension from any absolute path) exists but is noisier."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and (FileName in~ ("msedge.exe", "chrome.exe") or ProcessVersionInfoOriginalFileName in~ ("msedge.exe", "chrome.exe"))
| where ProcessCommandLine has_all ("load-extension", "user-data-dir")
| extend ExtensionPath = extract(@"(?i)--load-extension(?:=|\s+)""?([^""]+?)(?:""(?:\s|$)|\s+--|$)", 1, ProcessCommandLine), ProfilePath = extract(@"(?i)--user-data-dir(?:=|\s+)""?([^""]+?)(?:""(?:\s|$)|\s+--|$)", 1, ProcessCommandLine)
| where replace_string(ExtensionPath, "/", "\\") matches regex @"(?i)\\(?:Microsoft\\Edge|Google\\Chrome)\\User Data\\"
| where isnotempty(ProfilePath) and not (replace_string(ProfilePath, "/", "\\") matches regex @"(?i)\\(?:Microsoft\\Edge|Google\\Chrome)\\User Data\\?$")
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, ExtensionPath, ProfilePath, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WYW_bNhD9KwehwGxUdmO0S4EAgZcl6RpgybLV25coKxjqZHGRSI2k7HiO-9v3KMlRbHTAChT7NH8xRR7vju_dPXIdaVFydBR9b83SsaVC1FrmnNJS-ZyEplpXQt5jgh88a6eMpsyakgTJ2nkMKmsyVTApLKZMvwYvZ8KLKI7-rNmuZtiIAGe8UJKvrZHs3PmCtXeJfqRlzpbpRHo4nq0qpuNjSqLO7NSy8JwmERJJafAOYa6QLkJ9okESlY7TOY_5gZMoxi6ZI7Hue0jGUufmN7Yh7wudmZ-smistii9yNewT3SZmyhIp_ag0Uy7cR1EUwUthRDp6wqn1VAOPUQo8RqmycBZ8NSYpnW8trwWwPg7TVkg_-C6JBlM1HI12_Q2mR8ePSeJeDpMoiaaDm9_D_-3L6RArYRj-Evf4YthYjUYYhRwm8WfSHjaTgbh_Cr6T-NeN3eNpuSqE5I_OW6Xngx1EAnqvWhCT8AOnpfAoTodtc36gLtWwhvCXSlrjTObD9znYfPzBmHnB4fO0obOxfKrP1mefinLaeC4rvxo8Q2bYlB5WaLCX6zOj_yDT6YuudtBuf7D0NFMlOy_KKqZfuDLWX6QxtU3Wj0KJx7Qt9s9xEdMe5jvHutDKK-Fx3G7n1hWa29YFn7GTVlWheZsW98jMkc-ZqtBzDp4lv0JZqYUIRiTbyKS84yI7onD60KntsQkHsn4rPvv1T5VROuSylZoQ567VrW8cmaXuxYe8ZW6oe9KpvYomV9-NOu0a0yxXDhXQuHS5gA5hKa0lcrlbtbNBFXHklLxw93Ez9yGkW1fYAfxl7eMmYljJWaQF8Or0dEwnJAuGnFp2deFDqL_YGgrZjwGmKNj6mfLFjhbj-O6LNBgL63VP_Wazdf0_UV-JqMwybjUtVxf6Uunas4uODuII52W7EMV7U9t2poH9Ay_YKr8C5iWnqi63fJziXpsbGxauewKwWioAMmOZa4U4cHUTzSaTt4fjg4MJlmeTbw_fYPw6ukUHcmAJNwmn7QUK8-hkizQthftX1zlAt5jouALhz9gB_qgUJIqNKSb3K24MiXBV0KMAZu8TtaMy6FOD8xVKasF0CZjFPJQFRBEntk2luZahSlg8CYLbIDMtP0Kven6yQszHKD-W9_Qz3hUK4vo6pjeN5SFlqM2G_XCpp00HBLrgE_CfcaaCkjUI3ay72fDcAGCXQuYQwifji_Sd4iKF5Tp6b5y_ah9IfVdFG_DtTpxjvGu8rXlzu_kbL7Fs0EgJAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment.

---

## Query 6: Browser extension batch launcher starts a Python Native Messaging host

**Purpose:** Detects the extension-to-host bridge: `cmd.exe` started by Edge or Chrome with a `chrome-extension://<id>/` argument and a `.bat`/`.cmd` launcher, followed within two minutes by `python -u` (the Native Messaging stdio mode) as a child of that `cmd.exe`. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1059.003, T1059.006, T1559

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Browser Native Messaging batch launches Python on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A browser-spawned command shell launched a batch file and then a Python process in unbuffered mode, the Native Messaging pattern used by the campaign backdoor. Identify the extension ID, the batch file and the Python script, review the Python process's network and WinRM activity (Query 7), and check extension persistence (Queries 3-5)."
adaptation_notes: "Self-join on process unique IDs, so not NRT; schedule hourly. Legitimate Native Messaging hosts (password managers, vendor browser integrations) usually run native executables rather than a batch file launching python -u; allow-list any that do."
-->

```kql
let Bridges = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and FileName =~ "cmd.exe"
| where InitiatingProcessVersionInfoOriginalFileName in~ ("msedge.exe", "chrome.exe") or InitiatingProcessFileName in~ ("msedge.exe", "chrome.exe")
| where ProcessCommandLine matches regex @"(?i)chrome-extension://[a-p]{32}/"
| where ProcessCommandLine matches regex @"(?i)\.(?:bat|cmd)(?:[""\s]|$)"
| where isnotempty(DeviceId) and isnotempty(ProcessUniqueId)
| project DeviceId, BridgeKey = ProcessUniqueId, BridgeTime = Timestamp, BridgeCommand = ProcessCommandLine;
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated" and (FileName in~ ("python.exe", "pythonw.exe") or ProcessVersionInfoProductName =~ "Python")
| where ProcessCommandLine matches regex @"(?:^|\s)-u(?:\s|$)"
| extend BridgeKey = InitiatingProcessUniqueId
| join kind=inner (Bridges) on DeviceId, BridgeKey
| where Timestamp >= BridgeTime and Timestamp <= BridgeTime + 2m
| summarize arg_max(Timestamp, ReportId, DeviceName, ProcessCommandLine, BridgeTime, BridgeCommand) by DeviceId, BridgeKey
| project Timestamp, ReportId, DeviceId, DeviceName, ProcessCommandLine, BridgeTime, BridgeCommand
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-KwdhwGTMdpIW6VCvTpcmKWpsybrO2z7EWcFIZ5uNRGokZcd13N--h3qxlDgr9gLs0wADlnS8O97zPHfkOlAi5WAQvDJ6adkQ3zpWVmpF18JFc0pErqI5DNYJ4ywJertyc5gvhJMLpnO2VsykmtFcWxd0g99zNqsxwiBowo5eGRnP2NKQTnkhI35rdASfswUrZyfqjpaIzoQIbB3yvncy5bBDRyRmOjyYd5o1x5FfMF5lTMMhTYIq1Ilh4TieBCRUTK9lwheoiYafsCRK4z7f8iRoooyUdBKbV7PK_xc2vuCRmuofjEQtItkGkeoThZMgtYwiykhdH3ZudFq9d0ib3aB_K0KzuboknaYo5nupmFLPAwA0PONb-nYShC9lp3Tvbdka7O1dil52tX76ZLPXrvavBpxM-uHLATi_A2QdPF4iSjCZ2Ku7LzrtgNIq7TjN3CosCR3FnQL4lqFK-rOSUAPs3jsz-gNHjmqnbqWM73gFbTzwqI1j6Ykk_wf9pVn9vSqncWzV981E_TdKCx9ynBWd0XBcvi9bMtlVHL7EeeQaxZbt9Q9EMfjtDnR1ejke8bClrdBIfA_tHbXWuPv1H7RUdCNVPJRKofHDqoNRgHqMvWafW5roaNgm0IPV2F7cs31FT1IfweYozsiPWG1m71NxG7ZIf8eZNs5nLfN7tLqPwNKWzQOpdOh69We7r6X5mYz_KjemoskTPmUbGZl5ZWE2nrJDTktuzs3Q7Tnd83OUrgv_AVXzq5y-HPsizmDwWjopRgAtpZtjKj8yEF7I-GjPw5mn6ICCBUF9tPheH2G3k71LU50keonoPhbId0tNqVS5g8CQsJQx9XIK_WZ3Br91sYSDjhmDwBZ7kUlMeorahKtL6NMxRQkLBc3aPHGYF_SRjSZ_8PQBkUjYuLF0Sfs42kl271Sy9WGE33rd8LPZ1PH-x_yzmE8No-9VtBqp8zJ5MHi23w2kcmwWInmjc4NPB_39Cs-feMFGuhXATDmWeVoDfYLBONPGG85uOcoLxLtBKp3hMUfzYsAg1GUwPtg_fN7f338Kc_38rHg-PHweXKFXOELfYGZxXM5huAXHoKeQRM9mYqkAXFSdAXbOSVIj6-EuJTLFcC7wB36qubZkZeNiZFOurvPpFIMrLoDs0qNIZ8IBC6y2pRT8oggzQsiZvyNFN7HWpk-jGHzL6eq-tmh0Wobd3VO9oVKfXTC0kLxsW6qtfmlJMeRhbgrXX6V6d04CwCzAA4U_-vsWfd3pFlZAEN208mf-pLF4i7hcKqGvp73Djmff79itTnkq_XlQ4Hy5rr76sw-wnwsIS_F28Sh-LTmJsXIdvEHTXJS3x6b1gg3UY4-tZVwAncl5c7X5A-LhPItlCgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment. A hit shows both the bridge command (extension ID and batch path) and the Python command line.

---

## Query 7: Python-originated WinRM fan-out to internal hosts

**Purpose:** Detects the lateral-movement step where the Python backdoor connects to **WinRM (5985/5986) on two or more internal hosts** within ten minutes. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1021.006

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "LateralMovement"
title: "Python connects to multiple internal WinRM endpoints from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Python process opened WinRM connections to several internal hosts. Identify the script and its ancestry (Query 6), the accounts used, and review each target for new remote-access tools (ScreenConnect, Level, GetScreen), new local administrator accounts and remote takeown/icacls activity."
adaptation_notes: "Aggregating query (summarize), schedule hourly. Python-based automation such as Ansible-over-WinRM can match; allow-list known automation hosts by DeviceName or script path. MinTargets and the ten-minute window are tunable."
-->

```kql
let MinTargets = 2;
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType == "ConnectionSuccess" and RemotePort in (5985, 5986)
| where InitiatingProcessFileName matches regex @"(?i)^python(?:w|[0-9.]*)?\.exe$" or InitiatingProcessVersionInfoOriginalFileName =~ "python.exe"
| where ipv4_is_private(RemoteIP) and isnotempty(DeviceId) and isnotempty(InitiatingProcessUniqueId)
| summarize Targets = make_set(RemoteIP, 1024), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessCommandLine) by DeviceId, InitiatingProcessUniqueId, Window = bin(Timestamp, 10m)
| where array_length(Targets) >= MinTargets
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessUniqueId, InitiatingProcessCommandLine, Targets, Window
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVXW8bNxD8K4tDH07FWZGDxGhcqK5hN40Ay3VitX2wXIHmrSTWR_JC8iRfFOW3d3inr8BF-twXASKXuzOzs3urxAjNyWlyU4e5NUfWqZkyInBOfyrzYUhTgcMqULCkTGBnREFz64NPsuRjxa4e8VPA-4IDDZUZCTfj4KlPL38cm0teKMnXHJbWPf6yYBP82Hym5ZwdI92MfVDWTILSnHboJxIzmx7PO_uYcxkDRnXJ1O_TOLmwxnBzdltJyd6PExImpw-sbeAb6wLSUvr6zQ-vM8LvyUGugVFBiYCyN87Gt29VwddgT1oEOWdPjmf8RD-Pk_RMdf4qG0XSs9Pl57ve0Zvu_feds_G4y0_8Hapa9zzhH-w8oA3M1P7W6ljsavS_AH6bMqYYJwdClItXE-UnpVMLKJ-2ZAY3nYaa8gb_dBnqtJVzkD-7eIbkd6PQHETGKr7SWjj1iWnfHS0eeeI57IpldNx7-aqTEUImWjylIzTFB6HLDOqWUHaQZ7RpKAhlz-lfWNQx-ZUy3KGHmrZw_yV0iy-LLsvtEogelDmsedzTB70Tzol6UrCZhXm6YQHD9A8sF4NLZ_-GPegb2P-TxR7atwhmWy23DDAOrir4kr10qowOxVBccgAcT2HOVKC1ThRH2i5YYxLIBy439OJ9O4D0IORjbuEu2Vrdx8lrR7Gx9YvG1YRIDFV0obbNLB2OJi1VmGMOAhvSylSBfZfOSRYsDEzuqwJj4ukTO0vOLn0X4EXBLoxUKPbL4CsIGo9UWRyUakGxyUuLM09TZzWtVntx1-tt3v-tKlPHMIOR9cAM2yfJ6UkvS5rMC1G8s5XD0XG3t2F6ywt2KtSgqTlXld5KcAGiM-vixVXLebihjAitguMRy3njPSS8S0YYR6TtnST3cBZLWA9Sc95uRIQk51txytadZEs2u70td5uy0cpHXFDia0m6NMiBQE3rRuy2Se1ygV7CIG1wNaXv46KnE2yHGCaktFXseOUZYxLDHZrOS2Ih5xSawaApumBw5poFcySadQ0otvCU3krHbDbbPKMroCsy-pVDe4FC8WlhJZCKHN1SACICUu6Kt2VjblR8ZLs0L5QUEtkFaC_Qg9jAyC7UlzxVcZgb4e5Wm9P4WYGOQ4DGRO-CB_lbxUWOyFXyDipdtx_Iva-TNQzgzz3WZ3IaXMXr-_U_ilEyh0gHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment.

---

## Query 8: Renamed headless QEMU with TCP host forwarding

**Purpose:** Detects the covert-VM branch: a process whose version info says QEMU but whose **filename is not `qemu-system-*`**, started headless (`-nographic` or `-display none`) with a `hostfwd=tcp:` host-to-guest port forward (the campaign used host 2222 to guest 22). A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1564.006, T1090.001, T1036.003

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "DefenseEvasion"
title: "Renamed headless QEMU with port forwarding on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A renamed QEMU binary started headless with a host-to-guest TCP forward. Identify the parent (the campaign used RMM-spawned PowerShell), the disk image and its download source, and the forwarded host port; check host firewall exposure and isolate the device if unsanctioned."
adaptation_notes: "Single table, row-level, NRT eligible. Developer and lab virtualization normally keeps the qemu-system-* filename; allow-list sanctioned renamed deployments by FolderPath."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where ProcessVersionInfoProductName has "QEMU" or ProcessVersionInfoOriginalFileName startswith "qemu-system-"
| where FileName !startswith "qemu-system-"
| where ProcessCommandLine has "hostfwd"
| where ProcessCommandLine matches regex @"(?i)(?:^|\s)-(?:nographic(?:\s|$)|display(?:=|\s+)none(?:\s|$))"
| extend HostPort = toint(extract(@"(?i)hostfwd=tcp:[^,:\s]*:(\d+)-[^,:\s]*:\d+", 1, ProcessCommandLine)), GuestPort = toint(extract(@"(?i)hostfwd=tcp:[^,:\s]*:\d+-[^,:\s]*:(\d+)", 1, ProcessCommandLine))
| where HostPort between (1 .. 65535) and GuestPort between (1 .. 65535)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, HostPort, GuestPort, InitiatingProcessFileName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-KzdiH6xVMuxkCTAPRhek6WqgbrPU65coBRjybHGVSJWkrGqO_3uPkvyCzViGfZ4_nch743PP3XnDNC-QTdgdBkFChlzm6Bz8djP_HWrlM1hc30JmnIelsTW3UukVi9mXCm2zwK-ejF_hWgm8tUaQ5c0atXepfoI6Q4twJbwyetGUCNMppKxXu7bIPcqUHTT7m49oHVnM9NLQiayEf0epQcYdWYe0UgbGntB-b9VKaZ6_Vjm2Js5z6137iJR9waJKXOM8Fslx1L32d_9KfZe-KQqu5Vuld5kFiJa1fEa34F5k6MDiCr_CLykbvFTR4OXk01OauighSZuV5WWmBMl09vR99CSVK3Pe0ME0qL2ItNG4v466kFQK1BLeUBq3xnqYgjdK-wGdWy78oI_Vpzn1opzcf4qDj4cfJoM0lS-i5HAQvlMWwzg-8YooiuHXCv9LoOA3-Wvcfwh0AHP_sEf0NaKGwRiGQ7i8uDi_iIAMjlI6pRI8ldb8gcLDQhWkyosyhjssyWImY-hYfJACKeI9PU6lF--TOsIjhplWXnFPfdKb7HxQ29gqx1fohFVlaIu2eTyl5MBnCMKs0frk4xweLdcimwAPOQcfhIJxCOuO7qCI7-B40zfqY-V7hSXFCq0MyoE2Ho55HHcdcdzmg2TPt9BUSU81CAyLuv7ncFzK9iPxJlmFB0MAbzcYYNC-gWDlaqWhciFQGBxn9COSQGdydhYN4QpEjlxTH7gq9yHZP9EasKZ2Q4KJ54TDQvn8mdl0HJ7wBkJmszmUb7vd-fof82cxX1qkoa5FM9NzpSuPjk1GMaPWRrvm-RtT2e6kBfQDEizKN4Qm1UZVxQ7paxrrK2ObFuYlaoc3ax7wI4VCeYsLFJlWFIq83bPF-OLyx-FodEnXi_HopxHJ404-vyT5nD1Q16CgrqPxhrJbJ2TKrughHTG6ctDot83f0T7C8wBh2Gk9gkOYSdpYatm0dCg5efWnYL2bzxNX8lqTfGtqtB8yzHMahUGVavgZVMFX2I4iReSSpta54RIcISdoWISLoNsH3lUqlPNnoK0gPvd7VlmseZ7TSC-Nq2zv0pmcoO2itQwHtYRKOyJtgARlKGJ4iW8IeBWGUAvU_aY_DTuYcJtzkdHw2ivP5GuFuSTNDQvz7F33j-DQRWxLLHBXziEte28r3D5svwHUgFP7OQgAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


**Expected results:** 0 rows in a clean environment.

---

## Query 9: Published indicator sweep — staging and C2 hosts, campaign directories and host file

**Purpose:** Direct sweep for the two published hostnames (S3 payload bucket, CloudFront C2) across `DeviceNetworkEvents` and `DeviceEvents`, plus the campaign directory and file names (`TrustProtectExtension`, `WorkspacesNavigation`, `native_host.py`) in process command lines and file paths. A zero-row result is the desired clean outcome; indicators rotate, so this complements the behavioral queries.  
**Severity:** High  
**MITRE:** T1105, T1102, T1176.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Multi-table union of rotating IOCs and relative names; high value as an ad-hoc sweep but not a durable detection. Prefer the behavioral queries for deployment and refresh the indicator lists from current Microsoft Threat Intelligence before reuse."
-->

```kql
let Domains = dynamic(["prod555333.s3.us-east-1.amazonaws.com", "d1ot9yvv796rzf.cloudfront.net"]);
let PathIocs = dynamic(["TrustProtectExtension", "WorkspacesNavigation", "native_host.py"]);
let Net = union DeviceNetworkEvents, DeviceEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (Domains)
| project Timestamp, DeviceName, Surface = "network", Indicator = RemoteUrl, ProcessName = InitiatingProcessFileName, CommandLine = InitiatingProcessCommandLine;
let Proc = DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any (PathIocs) or InitiatingProcessCommandLine has_any (PathIocs)
| project Timestamp, DeviceName, Surface = "process", Indicator = FolderPath, ProcessName = FileName, CommandLine = ProcessCommandLine;
let Files = DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any ("TrustProtectExtension", "WorkspacesNavigation") or FileName =~ "native_host.py"
| project Timestamp, DeviceName, Surface = "file", Indicator = strcat(FolderPath, "\\", FileName), ProcessName = InitiatingProcessFileName, CommandLine = InitiatingProcessCommandLine;
union Net, Proc, Files
| order by Timestamp desc
| take 100
```

**Expected results:** 0 rows in a clean environment. Any hit is a high-confidence lead; pivot to Queries 1–8 for the same device.

---

## General Tuning Notes

1. **IOC refresh.** Only two hostnames and a few relative names are published. Refresh Query 9 from current Microsoft Threat Intelligence and consider a TI indicator table sweep over a longer window in Sentinel Data Lake (30-day AH cap).
2. **Version-info dependence.** Queries 1, 2, 3 and 8 depend on `ProcessVersionInfo*` / `InitiatingProcessVersionInfo*` metadata. Expect blind spots for processes with missing version info.
3. **Telemetry gaps.** The Teams impersonation lure (T1566.003) has no Defender XDR Advanced Hunting table for Teams chat content; use Teams audit data in Purview or Sentinel (`OfficeActivity` / `CloudAppEvents`) if collected. Named-pipe indicators need Sysmon pipe events. The file-server `takeown`/`icacls` ACL changes, local administrator creation, RMM tool deployment and rclone exfiltration branches are **not** covered here; the Perception package proposes detections for them, and they can be added as follow-up queries.
4. **Source rule versus hunt.** Perception's detection proposals use `ingestion_time() > ago(1h)` and an `ExcludedDevices` placeholder for scheduled custom detections. The queries above use a 30-day `Timestamp` window for hunting; restore the detection-style time predicate when promoting them to custom detections.
5. **CD readiness summary.** Queries 1–3, 5 and 8 are single-table and NRT-eligible; Queries 4, 6 and 7 are hourly (dynamic-column parsing, join, aggregation); Query 9 is not suitable for deployment. Each `cd_ready: true` query carries a prefilled **Detection Wizard** link (generated by `query_file_wizard_links.py`, no tenant ID embedded) in custom-detection form: NRT rules have the hunting time filter removed, hourly rules use `ingestion_time() > ago(1h)`. All `cd_ready: true` queries returned zero live rows in the test tenant and matched only the intended rows against synthetic positive/negative data. False-positive rates against production workloads with real usage of these tools were not measured.

---

## References

- Microsoft Threat Intelligence — *Persistence by Design: Inside a Campaign Spanning Edge, Python, Virtualization, and Remote Management* (Defender TI Activity Profile)
- MITRE ATT&CK — [T1176.001 Browser Extensions](https://attack.mitre.org/techniques/T1176/001/), [T1059.010 AutoHotKey & AutoIT](https://attack.mitre.org/techniques/T1059/010/), [T1564.006 Run Virtual Instance](https://attack.mitre.org/techniques/T1564/006/), [T1021.006 Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/)
- Companion files: [`queries/threat-intelligence/2026-09/counterfeit_installers_fake_download_sites.md`](../2026-09/counterfeit_installers_fake_download_sites.md)
