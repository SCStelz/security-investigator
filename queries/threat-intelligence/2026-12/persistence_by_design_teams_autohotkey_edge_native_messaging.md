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

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVTW_bOBD9KwOdEkA2nKQt0AA5GPlADWx3267RS9IDS41iJhSpDik7ruv97X2ULCsp2max170R5Hy8efM4s8mcqjg7zT5wOhQ0baJ_4-M9r8mqxukF7oyLLEpHs2S7plJ8RRd-5axXRcjy7EvDsp7zQ0SYC14aze_Eaw7hcskuhhv3jVYLFqYpQng3X9dMZ2d0k-3MzoVV5OImGyx3Lx9ZAjxmrvS4KRod_wRIOvsHzgPQm4y8_MTlLzG3xil7ZSy3fiEqiWFl4uIH_yGx85EOnnc4HDyuvC1Y3inYLFSA3Z4a4FKuoJkz0aho3O0O4j58Wwc_1NYLy5gfuENSi79jHWluKgaCqs7pA9de4qzIqSN4OKVAOfUh80dw8p6Sc19VAPKHcZz_ntn8X7CY_7ogaEEayxcctJg69bpVREQxgeKCIaTkaQml6ia9g2GuT0HTY921cqsFfkIHpoCGTGkgw89rWna4RgbAqOKoChXVIUnjHOBQ41A7KXTRjR4FLIEvqbuTrhrES2XLVt41ukuRcDYBYVrjy747NCVtGUCFQ2MjmUBfWTyJX4UxCleWJc5NtM99pqffh8DBZjO0crvtY_0vWSyFMU2cXs_cW-OayCE7neRZW8tS2Te-ke6mpehvRiUmrsEP2DZN1XN3jnly6yU9XPYk4a0yUXjOeuEMsiDQdTY_Op68GE8mx3ieH01OXuF80p1fvh5PjibZJ4iaNb4Qg5aiG2Fwzabpnyb1Yw74wD2p1JK65zs8bomg8P9M7lMBDYyee1caqdI0AukyMJ9IcwmtsrbL_VQg0Xs7plmZZl5OCK3vkSxhg2o0-IQUMNRZEIDmrKpA2ruIPZDGbbEDSNa4-7wddNb7LkKCoIo7pZGfAqoafVaBR219Y7W4p07Z8ErVWb8agTdoJ43AlLLdNbg6eJ82Cx0f9vFvcVknniF4p7kzSCSfjF4eJv2kguP6gsv2j7SNut7sbtPeQd_eKr3AJNwbz4orwxaL7HST9cN1v8hw3EJ-YRoCY71FaXj7afsdNulrLjUHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1VUW_bNhD-KwdiD_YmGw62DliAoA2SFDXQFNvq7iXKClY6W1wl0iMpO6rt_fZ-pGTJWIK16OP8EuV4_O7uu--OO6FlxeJcXNbevDL-IzcTpZVX0nNOXtopPzDxg7cy88po2ipfkKS1dG5dWOmYlPaGPlizdWzJeWPlikUi_q7ZNgvcBPg1b1TGv1qTsXM3G9bepXpP24It02UEXjRrposLSkXndmU55JAKkjqnl6rkN8iULv6BS5dXKgaUeZu00qvu_h9sHXDnemlgyevMD_eHYk8hjoFNVSHka6WZCuney7KkUSqGilORAOMdym2_rqWXqRj_J1AlfVawI8srfqAXqRg9V-PR8_M_92nqxpPJgA7jRTSm6dsfvpDeF1DxdScnn-6_f2j_hCMc7L8b709Cd83tz74lZoofAG7yFe-vCmsqjqbAEUV6wi_irq35izNPC1Wx87JaJ_Q7r4318zyhVifDV-hY0vc-eSKd5HHjB_ev1MQTjicRIGVbl3zNLrNqHaQaBe1RhCNfMJVG5kH58bgfFb2Kh6GvW2PzCeoOVzBU0maF2vB5P12gwYaDDw2kToM2A1chmXbmTjWSnIaJ84eLgXwyllr-qeceOfhiSpeUlQw3y64uPSlHn9gaCnM7RY2yZOsXypf_Wga5Ra6aHqV_uhOe2gAE-243tPFwOAb5vzO5tIzdp7Nmrm-Vrj07cT5LBMDZbmT5ytS2tUQ23vKGrfINqKg4V3V1pOkK229lbBM5WrJ2fLORQb1wqJS3vOCs0AqhgHYnFmdnP81wtDibPftlOjubiXsIlzMImXXOebtl4XpcnrSVjkpZa0xzZOyErsdLHsR0RHUs9f0e2MkV4qH7zZTmOXa8Wjaxc91FRFliNB2NYEA9SCehN5g6iOkWzZGr0IPCOI9Bb3wBAdkaKNglScRR_ZR2Ekni0xCOcrPVQT34R3p0mzNGzaT8lF4b85GW6GZpVoBchxXgED9jGv2GN0ohox8nz8Y9VlfYxJtJl0ZWSKVb74Z-Hocmh_J8g8bEpCKxd7vOGp4y8Hwroc64P1rzPH-puMzhuRPHRde_jfg8QCPu0jnGi-ltzYf7w2ft06N5ngcAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVbU_bMBD-K6do0lqp6ajEhtQJsQqGqLQyNqJ9oWgyzjXxSOzMvrR0pf99Z4cmBaT9gfVLk3u_5567bCItSozG0aQmc2HoHtewsorQgYBrEpbqKl6YIkULLjeWZE3RIPpdo10n-EDseYZLJfFcFfh5iZrcXD_CKkeLMJGkjE7WFcLxMcwjb3NqURCm8wiETsFLLrkAQJ26laKcrYaFvt-pQ-IrwfJcONY9VTSPuiQWq0JI_OnIKp31OpcB27-bR_5v7n9RH0pBMufWLGb4AJ_mUe9E9b0uxIUZ6tq_XVmTWVG6VlNXvZOxf3t809_PPdWKlCDOyy4SnfuB1nHLU70wLElrSaG7pvgOYm7P2H96f7UqU1oULUDO17GDaD-Sr6ay5hdKgkSVyIZlNYDvWPG0pukAmvl0Tz7coEV-APuIvSqpM3ulOjVlyUP6ojQyI2xd4Bk6aVXlhx54QVyTe8miyjfpCLXEMXPMTxtkQwpQGihHqB3at60jPDnerZkTsMfTqqljCAn77MjJs41trV0IxARF7SGNCyNSLh3urFlxdJBN8SAIcMlcBqcyHSs9hAnIAjmRRVcXBMrBH7QGvN-Q-xQFWkoUFS-WZtdCuzVdRUbDZtNhv93uwvwPeC0s8rHQcj3VM6VrPizR-GAQKU1ol6K4MLVtJAGRax9c0ZrhKDFVdbmD6pT7zYz1iqsOENaWiiwmKHOtOA-HuomS0fvDo-HBwYjVyWh09CE83zJH0bfBpwbT5jS5l4fPEDLGLTZcpQnAPId2yNvlTLHEoGut2SZD-hiEkpdQMERQGQ7iQJGHTrR4hkWOA8xxi3q4eQJk7ciUrPVzjVNBIk4VJ-WFqwRfneBbmIwdHJ-zlDcv5eTu3kHvmz_McNgPoSxzDlfPJxsUl7zHXP2M2SAyP-YFr3kYFx9whv8MF8qve0DoZvMk9YecAZsJmTc734in6bnCImXLTbS7Ne1ngR-3PG03cQ75Y0G2xu3t9i-mUv_gdgYAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwOhB6uVVRuLpECANHWTFE2xSbcb31ZpwJXGMjcS6ZKUY9fxf-8jJduKdxdo7_VBkDgzb4ZvvryJlKg5Oove6lIrsvmci6bigpywT-TmwlElGoVjS4I-Gv1s2dCzdHMSinjlWFkJQ6EKyhvrdE0Lo2ey4iiJ_mrYrKdQAv4VL2XO10tWzmbqhZ7nbJikKtk6ADw6WfMgph9JlHownscHnUnuFabrBdP5OWXR_S7GKUK8NCwcF1nk9UM4BV2xE7Kic1oIY_nxk9VqMCkK6WFE9YvkqrBxT9_j3IEFWDhtnUFQgxYj3YniJGi9xvyS8qVWwHRxL35plXaqqaqBV0inRpYlG5sGxruvfjjXK84tPMnZbFCyc7h4a9kSYVOvELdcCGPEOova6F4pJIg0f3oMCl8wDw7r5ZBXC9H5hMvguhfKz22-L3Vde60eP14z7c5BTqc4MWVT-wx_prqX9Ig5Qq-FC2VmuOQV_ZRFgwsZDy7O_nz5kOH3_YP_yOdG1_xSWy5KjrMs5RUj-dFFltlvv2nL4BX6IaSv48M2Hg4rLYrhvqIhOPeC7-IsCtX9n_EaaA8L4cSwkKYP52NEk3zi3NEUZW-dqBcJveeFNu6mSKjtlcObr8BkX6bJEXGfs4_WM2iQK7a5kQuf9dCADg4tepqp-mqzIxYDpWuwS9rQZaC77fePGo9jmgI1R3dN6Z1vktZVgC54JlXoPxKWfrv__S4Jwpk2YJH6swGlt9DeWCo6btp-h3l5wAd9eCihXEoTyivGXDJsmwoqlv5mo8nTk4IUUbFxU-mqw8AL4fkr9cfb4XYzXB-C15ONINhsDqnZbnfY_zN-xPjMMJaAytc36laqBqbR2ekoiSQQzVJUv-rG4GicjjoG73nJRro16Ku5kE29o_YSY77UxgveYXpKiwhyv2Rq6QxPOZ8rCVcA-xBNx6OTN-lodALxdDz-4RTv4-gBXcE5egaTjYtuGgJucpyWdrt1KXPtgN6l6WgH_rvkvGeg4GKBvl5x6aoAkDfpKishRJI_-SzB051wEka3bK0oMUlpjpFKAxWOH_1HuljHwR5h-Wm029UmCaeyQNrkbB385n5TAheuciD6kpHdLf7AnpYogDcJnQTDU587b-vWV_tC8tRuulO_jUHdrcjnUvFe-aZoyyY620S7Ibbf_XjdIvN2Yi3jH4EzDW8ftv8AoEg9J4EIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W72_bNhD9Vw5Cgdmo7MZolwEBAi9L0i3A0mWrty9RVjDUyeIikSpJ2fEc72_fo37YsdEBK1Ds0_zFFO94d3zv-Mh1pEXJ0Un0nTVLx5YKUWuZc0pL5XMSmmpdCfmACX70rJ0ymjJrShIka-cxqKzJVMGkYEyZfg1RLoQXURx9rNmuZliIBBe8UJJvrJHs3OWCtXeJfqJlzpbpTHoEnq0qptNTSqLO7dyy8JwmEQpJafAWad6hXKT6iwZJVDpO5zzmR06iGKtkjsK67yEZS12Y39iGuq90Zn6yaq60KD4r1HBXaF-YKUuU9KPSTLlwH0RRhCiFEeloi1MbqQYeoxR4jFJlESzEalxSuuw9bwSwPg3TVkg_-DaJBlM1HI324w2mJ6dPSeJeDpMoiaaD29_D_93L6RCWMAx_iXt6MWy8RiOMQg2T-BNlD5vJQNw_Jd8r_Mvm3uFpuSqE5A_OW6Xngz1EAnqvWhCT8AOnpfBoTodlc36krtRgQ_prJa1xJvPh-xJsPn1vzLzg8Hne0Nl4bvuzjbkrRTltPJeVXw2eITNsWg8WGhzU-szpP6h0-qLrHRy3P1h6mqmSnRdlFdMvXBnrr9KY2kO2G4UWj6lv9k9xEdMB5nvbutLKK-Gx3W5lHwqH29YFX7CTVlXh8DZH3KMyRz5nqsKZc4gs-RXaSi1EcCLZZiblHRfZCYXdh5PabpuwIet78Tnsf6qM0qGWXmpCnvtWt75yZJZ6Jz7kLXND3VanDjqaXH0_6rRrTLNcOXRAE9LlAjoEU1pL1HK_ameDKmLLKXnhHuJm7n0ot66wAvjL2sdNxmDJWaQF8Or0dExnJAuGnFp2deFDqj_ZGgrVjwGmKNj6mfLFnhZj--6zNBiG9XpH_WbTh_6fqC9EVGYZt5qWqyt9rXTt2UUnR3GE_bJdiOIHU9t2poH9PS_YKr8C5iWnqi57Ps5xr82NDYabHQGwlgqAzFjmWiEPQt1Gs8nkm-Px0dEE5tnk6-M3GL-O7nACObCEm4TT9gKFe3TWI01L4f7VdQ7QLSY6rkD4M3aAPzoFhWJhisnDjhtDIlwV9CiAuYuJ3lEZ9KnB-R1aasF0DZjFPLQFRBE7tk2nuZahSlg8CULYIDMtP0KvdvxkhZiP0X4sH-hnvCsUxPV1TG8az2PK0JsN--FST5sTEOhCTMB_wZkKStYgdLvuZsNzA4BdC5lDCLfOV-lbxUUKz3XU6-n2_YLhBmy7M-cYrxpva97cbf4GxNZ9yEYJAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WbW_bNhD-KwdhwCRMfkmDdKhXp0vjFDW2dF3nbR-irGDEs81GIjWSsq067m_fUS-WEmfFXoB9GmDAlI53x3vuuYfaepKl6I28l1qtDWrAjUVphJJww2y8hITlMl6SwVimrQEGbwu7JPMbZsUK4RKNYQshF7BUxnqh93uOuphRGAqaoIWXWvAFGhjDBFcixrdaxeRzsUJpTSTvYE3RESgCGkt531uRoh_AKbCF8o-WQbvnLHYbZkWGMB5D5NWhzjUyizzygEkOr0SCb6gmGH-iLXHK-7jByGujTKWwgg4vF7X_L6hdwVM5Vz9oQbWwZB9EyE_gR15qkIqoIoUu7FKrtH4OQOnDoH8rQnu4piSVplTM90IipK4PBKDGBW7g28jzX4igcu_tuzUaDK5YL7veHj_ZDbrV_tWAUdT3X4yo53cEWUDLK4riRZG5vvsi6AYURiqLaWYLv2rolAcl8B1DnfRnKYgNZHfemVYfMLbQOIU1M77DgrjxwKMxzoRrJLg_4l-aNe_rclrHTn3fRPK_YZr_sMdZORltj6vndYcmh4yjNzyPbcvYarz-ASlGv91Ru4JeTkta7NtWcoTfQ_uArQ3ubv8HJSTcCsnHQkoafL-eYCpAPta99pz7NsHpuNtAB1Zre37P9hU8SV0Ek1NxWnyk3XrxPmUbv9P0d5gpbV3WKr9DK3wEli5tHlAlgJviz07fUPMzGf9VblJFnSc4QRNrkTlmkTZO0FJOA3aJrej2rOo5HYWb0n8EtX5V6ovcFXFBBsel81ICYC3sklT5EUF4LvjpwMGZpzQBZRcY9GnEB30Ku1f2EOYqSdSaortY1Hy7VpAKmVsiGCWsaAy9HHx32APhN5YLclAcSQhMeRaRcFBzqo3ZpoQ-nEGcIJPEWZMnlvQCPqJW4C6ePkHEEtR2JmzSvY4Okt27lUxzGdFvu237s9s18f7H_LOYzzXS3Mu4mMrLKrk3ejoMPSEt6hVLXqtc06uj_rDG8ydcoRa2IDBT5CJPG6DPSRgXSjvDxQbjvEQ89FJhNc4wXpYCQ6GuvNnR8ORZfzg8JnOzflquT06eedc0KxjT3JBmIa90mNy8M2pPSYmeydhaEnBxfQeYJSZJg6yDu6LInMS5xJ_wk-1nS1YNLkk25PImn89JuHgJZAiPIp0xS1jQblNRwW2KSSOYWLhvpPiWK6X7MOXUbzEv7nMLppMq7OGZmgNV_AypQyuB666lPuqXBiQSPfRt6fqrkO8ugREwK-oD-D-67y34OghLK0EQ33byZ-6mMfQUY7VVEL-OeyeB6747sS0mOBfuPihxvtrWb93dR7BfMiKWxP3mKX8lMOG0c-s1ylgOVr3cEXfMmTFIn39W57i73v0BWZBCiGMKAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCtVVXW8bNxD8K4tDH07FWZGDxGhcqK5hN60AK3VjtX2wXIHmrXSsj-SV5Em-KM5vz_BOX4GL9LkvgkQud2dmZ1frxAjNyWly3YTCmiPr1EIZETinP5V5P6a5wGEdKFhSJrAzoqTC-uCTLPmnZtdM-DHgfcmBxspMhFtw8DSkl99PzSUvleR3HFbWPfy0ZBP81HykVcGOkW7BPihrZkFpTnv0A4mFTY-L3j7mXMaASVMxDYc0TS6sMdye3dRSsvfThITJ6T1rG_jauoC0lL5-893rjPB5cpBrZFRQIqDstbPx7VtV8juwJy2CLNiT4wU_0o_TJD1Tvb-qVpH07HT18XZw9KZ_923vbDrt8yN_g6rWPU_4BzsPaCMzt792Opa7GsNPgN-ljCmmyYEQ1fLVTPlZ5dQSyqcdmdF1r6WmvMEvXYUm7eQc5c8uniH53Sg0B5Gxiq-1Fk59YNp3R4sHnnkOu2IZHQ9evuplhJCZFo_pBE3xQegqg7oVlB3lGW0aCkLZc_oXFnVMfqUM9-i-oS3cfwnd4suiy3K7AqJ7ZQ5rHg_0Qe-Ec6KZlWwWoUg3LGCY4YHlYnDl7N-wB30F-3-y2EP7GsFsq-WWAcbB1SVfspdOVdGhGIpLDoDjKRRMJVrrRHmk7ZI1JoF84GpDL953A0j3Qj7kFu6SndV9nLxuFFtbv2hdTYjEUEUXatvO0uFo0kqFAnMQ2JBWpg7s-3ROsmRhYHJflxgTTx_YWXJ25fsAL0p2YaJCuV8GX0DQeKSq8qBUB4pNXlmceZo7q2m93ov79LTN-79VZe4YZjCyGZlx9yQ5PRlkSZt5KcpfbO1wdNwfbJje8JKdCg1oas5VrbcSXIDowrp4cdVxHm8oI0Kr4HjCsmi9h4S3yQTjiLSDk-QOzmIJ60FqzruNiJDkfCtO1bmTbMVmt7flblO2WvmIC0p8KUmfRjkQqHnTit01qVsu0EsYpA2uofS3uOjpBNshhgkpbR07XnvGmMRwh6bziljIgkI7GDRHFwzOXLtgjkS7rgHFlp7SG-mYzWabZ3QFdGVGP3PoLlAoPi2tBFKRo1sKQERAyl3xrmzMjYoPbFfmhZJCIrsA7SV6EBsY2YXmkucqDnMr3O16cxr_VqDjGKAx0bvgUf5WcZkjcp1sd0br2s3XJ7Tfn3ssz-Q0uJqf7p4-A25Ut55GBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.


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

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VbW_bNhD-KzdhH6xVMuxkCVAPRhek6Wpg3tLU65coBRjybHGlSJWkrGqO__uOkvyCzViKfp4-nch743PP3W0izQqMJtEdBkFAjkwodA7e3cz_gFr6HBbXt5Ab52FpbM2skHoVJdHnCm2zwC-ejF_jWnK8tYaT5c0atXeZfoI6R4twxb00etGUCNMpZFGvdm2ReRRZdNDsbz6gdWQx00tDJ6Li_jdKDXLmyDqklUVg7Ant361cSc3UG6mwNXGeWe_aR2TRZyyq1DXOY5EeR91rf_dV6rv0TVEwLX6VepdZgGhZi2d0C-Z5jg4srvAL_JxFg1cyHryafHzKMhenJGmzsqzMJSeZzp6-j5-EdKViDR1Mg9qLWBuN--u4C0mlQC3gLaVxa6yHKXgjtR_QuWXcD_pYfZpTz8vJ_cck-Hj4YTLIMvEiTg8H4T-LEhgnJ14Rxwn8UuG3BAp-03_G_Y9ABzD3D3tEXyNqGIxhOITLi4vzixjI4CilUyrBU2nNn8g9LGRBqqwoE7jDkixmIoGOxQcpkCLZ0-NUesk-qSM8Ephp6SXz1Ce9yc4HtY2tFL5Gx60sQ1u0zeMpJQc-R-BmjdanH-bwaJnm-QRYyDn4IBSMQ1h3dAdJfAfHmr5RHyvfKywpVmhlkA608XDM46TriOM2H6R7voWmSnuqQWBY3PU_g-NStj-pN-kqPBgCeLvBAIP2DQQrkysNlQuBwuA4o49IAp3J2Vk8hCvgCpmmPnCV8iHZv9AasKZ2Q4KJKcJhIb16ZjYdhye8gZDZbA7l2253vv7H_FnMlxZpqGvezPRc6sqjiyajJKLWRrtm6q2pbHfSAvoeCRbpG0KTaiOrYof0NY31lbFNC_MStcObNQv4kUIhvcUF8lxLCkXe7qPF-OLyx-FodEnXi_Ho5YjkcSefX5J8Hj1Q1yCnrqPxhqJbJ2QaXdFDOmJ05aDRb5t_o32E5wHCsNN6BIcwE7Sx5LJp6VAy8upPwXo3n6euZLUm-dbUaN_nqBSNwqBKNfwEsmArbEeRJHIJU2tlmABHyHEaFuEi6PaBd5UK5fwJaCvwT_2elRZrphSN9NK4yvYunVEEbRetZTjIJVTaEWkDJChCEcNLfEPAyzCEWqDuN_1p2MGE25zxnIbXXnkm3khUgjQ30W4G7pc6iVvigLtyDmnVe1vh9mH7N56GrB03CAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.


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
