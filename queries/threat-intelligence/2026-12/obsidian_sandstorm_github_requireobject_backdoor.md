# Obsidian Sandstorm — Spoofed GitHub Repositories and the requireObject.js JavaScript Backdoor Hunts

**Created:** 2026-12-09  
**Source date:** 2026-12-04  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceNetworkEvents, DeviceProcessEvents, DeviceFileEvents, DeviceEvents, AlertInfo, AlertEvidence  
**Keywords:** Obsidian Sandstorm, requireObject.js, spoofed GitHub repository, fake coding challenge, recruitment lure, JavaScript dropper, cross-platform backdoor, Node.js, node.exe, Axios, koffi, Azure Web Apps relay, azurewebsites.net, azurewebsites.com, Cloudflare C2, com.requireObject.daily, LaunchAgent, launchctl, Microsoft\Network masquerade, package.json, Base64 obfuscation, Spotify-Challenges, hiring-themed C2  
**MITRE:** T1204.002, T1059.007, T1036.005, T1543.001, T1090.002, T1071.001, T1041, T1583.001, T1583.006, T1608.001  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Obsidian Sandstorm leverages GitHub to host malicious JavaScript backdoor* (Defender TI catalog activity profile for the Microsoft Threat Intelligence article; catalog entry created 2026-12-04, which is the source date used here). Public article URL not supplied with the source record. Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the profile's own hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

Since July 2026, Microsoft has observed the Iranian state actor **Obsidian Sandstorm** running a large GitHub-hosted malware campaign that delivers a heavily obfuscated JavaScript dropper and a persistent cross-platform backdoor to developers and technically inclined users. The actor generated more than 120 spoofed repositories themed on well-known brands, coding challenges and hiring workflows; victims who clone and run the code with **Node.js** execute `requireObject.js`, which decodes Base64-obfuscated code, picks an OS-specific drop location (`%APPDATA%\Microsoft\Network\requireObject.js` on Windows, `~/Documents/requireObject.js` elsewhere), adds a `package.json` so the payload looks like a legitimate Node application, and on macOS installs and immediately loads a `com.requireObject.daily` LaunchAgent. The backdoor (using the Axios HTTP library and the `koffi` native-call library) reports username, hostname, IP address and OS to command and control, relaying through themed Azure Web Apps (`*.azurewebsites.net` / `*.azurewebsites.com`) to primary Cloudflare-hosted domains, and sends task output over the same channel.

The profile publishes C2 domains, a repository URL, filenames and paths but no hashes, so coverage here is **behavioral and path-based**: Node.js running `requireObject.js` or scripts from the masquerade path, Node.js connections to Azure App Service relays from campaign script locations, script and `package.json` drops under `%APPDATA%\Microsoft\Network`, interpreter-originated relay traffic from user paths, and macOS LaunchAgent persistence — plus a retrospective indicator sweep, a pivot on the Microsoft alerts the source names and a broader Node.js user-path execution hunt.

### TTP Summary

| Capability | TTP |
|---|---|
| Indicators | Published C2 domains, repository URL, `requireObject.js`, LaunchAgent name (T1583.001, T1583.006, T1608.001) — Query 1 |
| Detection pivot | Microsoft alerts named in the source (Obsidian Sandstorm activity, suspicious Node.js behavior, launchctl, obfuscation, exfiltration) — Query 2 |
| Execution | Node.js executing `requireObject.js` or scripts from `%APPDATA%\Microsoft\Network\` (T1204.002, T1059.007) — Query 3 |
| Stealth | JavaScript or `package.json` written under `%APPDATA%\Microsoft\Network\` (T1036.005) — Query 4 |
| Command and control | Node.js connecting to Azure App Service relays from campaign script locations (T1090.002, T1071.001) — Query 5 |
| Command and control | Interpreter-originated, repeated connections to cloud-relay hosts from user paths (T1071.001, T1090.002, T1041) — Query 6 |
| Execution | Node.js running a script from a user-writable location (broad developer-tool hunt) (T1204.002, T1059.007, T1036.005) — Query 7 |
| Persistence | Non-management process writes a LaunchAgent plist, followed by `launchctl` activation (T1543.001) — Query 8 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Node.js is legitimate and common** | Developer tools, build systems and AI coding assistants bundle and run Node.js with scripts under user profiles. Queries 3 to 5 key on campaign-specific names and paths; Query 7 is the broad hunt and is not a detection candidate without an approved-tooling baseline. |
| **`requireObject.js` is only a filename** | The filename and the `Microsoft\Network` drop path are campaign-consistent but easy to change; the profile says the actor continues to update the code. Corroborate with the C2 relay and persistence artifacts. |
| **Azure and Cloudflare relays are shared infrastructure** | Query 6 matches generic cloud-relay markers (`azurewebsites`, `workers`, `trycloudflare`, `herokuapp` and others) from a Node-family interpreter with at least three connections per hour; legitimate developer projects will match. Query 5 and Query 1 use the published names. |
| **Defanged and case-variant indicators** | The profile lists some hosts with an initial capital (for example `Electronformhelper`) and defangs them with `[.]`; the queries use lowercase refanged values because `has` and `has_any` are case-insensitive. |
| **macOS coverage depends on the macOS sensor** | Query 8 needs `DeviceFileEvents` and `DeviceProcessEvents` from Microsoft Defender for Endpoint on macOS; the query is `cd_ready: false` and its predicate was proven with synthetic data only. |
| **The source query has a typo path** | The source command-line filter includes `/Documnets/` (a misspelling) alongside `/Documents/`; it is preserved in Query 5 because it appears in the source, and may be an actor or source typo. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Published Obsidian Sandstorm indicator sweep](#query-1-published-obsidian-sandstorm-indicator-sweep) | Investigation | `DeviceEvents` + multi |
| 2 | [Microsoft alerts named in the Obsidian Sandstorm profile](#query-2-microsoft-alerts-named-in-the-obsidian-sandstorm-profile) | Detection | `AlertInfo` |
| 3 | [Node.js executes requireObject.js or a script from the Microsoft\Ne...](#query-3-nodejs-executes-requireobjectjs-or-a-script-from-the-microsoftnetwork-masquerade-path) | Investigation | `DeviceProcessEvents` |
| 4 | [JavaScript or package.json written under the Microsoft\Network masq...](#query-4-javascript-or-packagejson-written-under-the-microsoftnetwork-masquerade-path) | Investigation | `DeviceFileEvents` |
| 5 | [Node.js connects to Azure App Service from campaign script locations](#query-5-nodejs-connects-to-azure-app-service-from-campaign-script-locations) | Investigation | `DeviceNetworkEvents` |
| 6 | [Interpreter-originated repeated connections to cloud-relay hosts fr...](#query-6-interpreter-originated-repeated-connections-to-cloud-relay-hosts-from-user-paths) | Investigation | `DeviceNetworkEvents` |
| 7 | [Node.js executes a script from a user-writable location](#query-7-nodejs-executes-a-script-from-a-user-writable-location) | Investigation | `DeviceProcessEvents` |
| 8 | [LaunchAgent plist write followed by launchctl activation (macOS)](#query-8-launchagent-plist-write-followed-by-launchctl-activation-macos) | Investigation | `DeviceFileEvents` + `DeviceProcessEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence profile for *Obsidian Sandstorm leverages GitHub to host malicious JavaScript backdoor*, transcribed from the Perception Threat Intelligence report for the catalog record (Indicators section); the original public source was not supplied, so values were not re-checked against a public page. The profile lists no file hashes or IP addresses. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to the Sentinel Data Lake for more than 30 days.

| Type | Value | Context |
|---|---|---|
| Domain | `Electronformhelper[.]azurewebsites[.]net` | C2 infrastructure / Azure Web Apps relay |
| Domain | `Formhelper[.]azurewebsites[.]com` | C2 infrastructure / Azure Web Apps relay |
| Domain | `Fasterhiringdecision[.]azurewebsites[.]com` | C2 infrastructure / Azure Web Apps relay |
| Domain | `Thehiringprocess[.]azurewebsites[.]com` | C2 infrastructure / Azure Web Apps relay |
| Domain | `Hireflowrecruitment[.]azurewebsites[.]com` | C2 infrastructure / Azure Web Apps relay |
| Domain | `GamebarAppinformation[.]azurewebsites[.]net` | C2 infrastructure / Azure Web Apps relay |
| Domain | `GamebarApp[.]azurewebsites[.]net` | C2 infrastructure / Azure Web Apps relay |
| Domain | `com-validation-userjm82d7fi1[.]org` | Primary C2 infrastructure hosted on Cloudflare |
| Domain | `sahi-finance[.]com` | Primary C2 infrastructure hosted on Cloudflare |
| Domain | `possiblefinance-apply[.]com` | Primary C2 infrastructure hosted on Cloudflare |
| Domain | `accounts-loginprofile[.]com-validation-userjm82d7fi1[.]org` | Account sign-in impersonation subdomain and game/job-hiring-themed C2 URL |
| URL | `hxxps://github[.]com/Spotify-Challenges/RankChallenge-ad-UeaTP6` | Observed GitHub repository used to stage malware |
| URL | `hxxps://github[.]com/Spotify-Challenges/RankChallenge-ad-UeaTP6/blob/main/middleware/requireObject.js` | Observed GitHub-hosted JavaScript payload path |
| File name | `requireObject.js` | Consistent cross-platform JavaScript dropper/backdoor filename |
| File path | `%APPDATA%\Microsoft\Network\requireObject.js` | Windows payload drop location used to blend into Microsoft-named directories |
| File path | `~/Documents/requireObject.js` | Linux/macOS payload drop location |
| File path | `~/Library/LaunchAgents/com.requireObject.daily` | macOS LaunchAgent persistence artifact |
| File name | `package.json` | Node.js application manifest added so the payload appears legitimate (low specificity; require the drop path) |

Behavioral pivots that are **not** indicators: the Axios and `koffi` Node.js dependencies, the Defender alert titles in Query 2, and the brand and hiring themes of the repositories.

---

## Query 1: Published Obsidian Sandstorm indicator sweep

**Purpose:** Retrospective sweep for the published C2 and relay domains and the staging repository (in network telemetry and in network-protection or SmartScreen events), `requireObject.js` and the `com.requireObject.daily` LaunchAgent name (in file events), the repository as a file origin URL, and `requireObject.js` or the LaunchAgent name on a process command line. A clean result is the expected outcome; any hit is a published Obsidian Sandstorm indicator.  
**Severity:** High  
**MITRE:** T1583.001, T1583.006, T1608.001, T1543.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Obsidian Sandstorm indicator observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A published Obsidian Sandstorm C2 domain, repository, filename or LaunchAgent name was observed. Isolate the device, check Queries 3 to 8 for Node.js execution, relay traffic and persistence on the same device, review how the repository was obtained, and scope the indicators fleet-wide."
adaptation_notes: "Multi-table union, so scheduled 1H rather than NRT. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Extended from the Microsoft profile's C2 query with file, process and repository-origin branches. Executed in Advanced Hunting and the match logic was proven with a synthetic datatable positive/negative for each branch. The requireObject.js and LaunchAgent branches are contextual (name only); domain and repository matches are higher confidence."
-->

```kql
let C2Domains = dynamic(["electronformhelper.azurewebsites.net", "formhelper.azurewebsites.com", "fasterhiringdecision.azurewebsites.com", "thehiringprocess.azurewebsites.com", "hireflowrecruitment.azurewebsites.com", "gamebarappinformation.azurewebsites.net", "gamebarapp.azurewebsites.net", "com-validation-userjm82d7fi1.org", "sahi-finance.com", "possiblefinance-apply.com", "accounts-loginprofile.com-validation-userjm82d7fi1.org"]);
let RepoMarker = "Spotify-Challenges/RankChallenge-ad-UeaTP6";
let PersistenceName = "com.requireObject.daily";
union isfuzzy=true
    (DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where RemoteUrl has_any (C2Domains) or RemoteUrl has RepoMarker
    | extend Source = "Network", Indicator = RemoteUrl),
    (DeviceEvents
    | where Timestamp > ago(30d)
    | where ActionType in ("ExploitGuardNetworkProtectionBlocked", "ExploitGuardNetworkProtectionAudited", "SmartScreenUrlWarning")
    | where RemoteUrl has_any (C2Domains)
    | extend Source = "Network protection", Indicator = RemoteUrl),
    (DeviceFileEvents
    | where Timestamp > ago(30d)
    | where FileName =~ "requireObject.js" or FileName has PersistenceName or FileOriginUrl has RepoMarker
    | extend Source = "File", Indicator = iff(FileOriginUrl has RepoMarker, FileOriginUrl, FileName)),
    (DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where ProcessCommandLine has "requireObject.js" or ProcessCommandLine has PersistenceName
    | extend Source = "Process", Indicator = ProcessCommandLine)
| project Timestamp, ReportId, DeviceId, DeviceName, Source, ActionType, Indicator, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1X308jNxD-V6x9SqRNClxLEScqpeGuhwRHSoL6QNDJsWezA157z_YSFo7-7R3vbrIhKFxPvFXNSzbrz_Pjm88zzmOkeQbRYTQqZgpdCpKdzxxK5JqNuZbOG5sx1BIFp0fmFgB5FEdfC7DlBO49bVXg2XDv2GQctWNHTJZkE0XnahqBAuGt0QlZSUHlYPv8obCwAHLiwfU1-GkUs2m0FSFM1iC482BTtKjnEgQ6NHob1qdQA3NrBDi3DUcgSJRZWBC2QJ-B9tugc-Jpxi3Pc6zS4f6l_1U2LXgbguz27rhCWdnpFQ7sTXawJ39NcLdv7LxGOZ5iL0HNtYA2lNw4hzMFzUKP3KiyXeZCmEJ711NmjpoYSFBVu7_j8Lr7fqpDMS8gN2fc3oKlak6jcW48JmVvmHKlQM_B_XTB9e3qZ4_L3iXwyWh_GjUWRmAdUrkous9ERWWGAuhb-FoQ5eezG9JFX3JUZbWn0BQTQ5cUDw_lkbcFTDWjT-cY7pBsgF8Ye_vhjurj6pVvbJGCBZImxRMy-uIxg06X_cb43HR20-5z3AVkxsOlVSzl7gvXJeusNNtlpOxngDUKlmZI66AlG5vCijqhJqpA-snqgBy1hrrxsyTeEv1ABNCkzMMW1plGH-5zZdD_UXArmzhGltxWuN-VEbcgazW8ihwUkmTZIMcZt34sLICm6P_iVlN40-hHiPwuWSxf-f63vH0k9b6Fu7C_FuHfFMdzBd64aRSKv8KE2m-Kt1k_t0jH6UcEEnZtZolJ0nnNWvzcV7wKrbtBy6jubG9hpjExNFlGrf4UdZ3_NpK2wDfo2k5Hs3-TkZdmKcxvQSjBO5tQCs7zLI8rlqw_kTGrKWifguO48RWvnZY1Ty2T9GSUBDviPg0A9Eg9Uc-bQFrYi6VB3VnDKs1AWyg4Bics5sEfTcILoGHn8qDvO6hnJaNZwWgcsXw1YId7jBJlFhQvmWzGZngTYJQqVX5Oq9TlkeKm80VHXjfHx9NEzchLWW1oF3rtuQqlWjvKDCqFdGO2WdWVzy2dmZ3yQot0MKf9LFwTqkjCMGlthu1roZIceI0wlYLZ5cVp3GS74byh5YUPSoCzZmyHyIIomCJV9NmACQV0MbHgCuVpXFQW4D4QTryawhMe3rPQlFKsAHyN99cuNn2qJ1dg_QS9CvehV29BZkbT8y641OzxsZXg09PSzP-6-O_oIgkxUnsrT_QZ6oKucdHh_k4coab7KF2pPlHboVe7_Z2m-GOiwaIvqfIpztOlJobcw5zYoNdNsxtoOTSatKEIk6G3MAGRaiR3ZPAqmuz-cvCuv7OzS8vL5_3qeX_noH3_c425ppYEgRnquyDrJkhmosHruZLsarHFaxWLq2rpZvy9KMaCCro8BH124oyi3CrWZXUYYiZSELfsT_qbgODYO-YNO6g0_9lICHWGexBFCDFuFO8tTxIUlSrydqaEwlcHIPhdWrf0DQuWmsWm0urIPKUDslaYEyavY1tV1bFEAfjeAikW4pDyonIdhws1NqxdPTZvwxghEs-4SMnmCnwiPyIoScjH6JNx9Uw4jNpeED2RQtzAOaD_SOFG-3T99A_Jg0qzbg0AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is a published Obsidian Sandstorm indicator; isolate the device and scope the indicator fleet-wide.

---

## Query 2: Microsoft alerts named in the Obsidian Sandstorm profile

**Purpose:** Surfaces Defender alerts whose titles match the detections the source profile recommends reviewing for this campaign (Obsidian Sandstorm activity, suspicious Node.js process behavior or script execution, command-line process communicating with a malicious endpoint, suspicious `launchctl` activity, suspicious script launched, suspicious obfuscation, possible content exfiltration) together with the affected devices. Several titles also fire for unrelated threats, so treat them as leads and corroborate with the other queries. A clean result means none of those alerts fired.  
**Severity:** Medium  
**MITRE:** T1059.007, T1543.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Alert pivot over AlertInfo/AlertEvidence, not a detection candidate (alerts are already first-party detections). Executed in Advanced Hunting; the title match was proven with a synthetic datatable positive/negative. Several titles are generic and can fire for unrelated activity. Alert titles can change as Microsoft renames detections; refresh from the current profile."
-->

```kql
let AlertTitles = dynamic(["Obsidian Sandstorm activity", "Suspicious Node.js process behavior", "Suspicious Node.js script execution", "Command-line process communicating with malicious network endpoint", "Suspicious launchctl tool activity", "Suspicious script launched", "Suspicious file or information obfuscation detected", "Possible content exfiltration"]);
AlertInfo
| where Timestamp > ago(30d)
| where Title has_any (AlertTitles)
| join kind=leftouter (AlertEvidence | where Timestamp > ago(30d) | where EntityType == "Machine" | summarize Devices = make_set(DeviceName, 10) by AlertId) on AlertId
| project Timestamp, AlertId, Title, Severity, Category, ServiceSource, DetectionSource, Devices
| order by Timestamp desc
```

**Expected results:** 0 rows in a clean environment. A hit is a Microsoft alert named in the profile; open the alert and pivot to Queries 1 and 3 to 8 on the same device.

---

## Query 3: Node.js executes requireObject.js or a script from the Microsoft\Network masquerade path

**Purpose:** Detects execution of the JavaScript payload on Windows, macOS and Linux: any process whose command line contains `requireObject.js`, or `node` / `node.exe` running with a command line that references `\AppData\Roaming\Microsoft\Network\` (the Windows masquerade drop location). A clean result is the expected outcome.  
**Severity:** High  
**MITRE:** T1204.002, T1059.007, T1036.005

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Execution"
title: "Node.js executed the Obsidian Sandstorm payload on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Node.js ran requireObject.js or a script from the Microsoft\\Network masquerade path. Isolate the device, preserve the script and the package.json beside it, review outbound connections to Azure App Service and Cloudflare hosts (Queries 1, 5 and 6) and persistence (Query 8), and trace how the repository was obtained."
adaptation_notes: "Single table, row-level filter eligible for NRT (schedule 0). Source hunting query from the Microsoft profile with a ProcessCreated filter and ReportId added. Hunting form uses Timestamp > ago(30d); the detection form drops the time filter for NRT. Executed in Advanced Hunting and the predicate was proven with a synthetic datatable positive/negative. The requireObject.js filename is the actor's consistent name but is trivially changed."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where ProcessCommandLine has "requireObject.js"
    or (FileName in~ ("node.exe", "node")
        and ProcessCommandLine has @"\AppData\Roaming\Microsoft\Network\")
| project Timestamp, ReportId, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VTW8bNxD9K4M92cBCldM6bQ0EqGAniIrabiMBPWRzoMiRl8kuuSFnJSuK-tv7uJQgt06ABMgxuojLj5k37z0Ot4VTLRcXxY03PHobie9Z98KRAr_vbeDbxVvWklZ8IEVRB9sJLYNvSWqma6uDj34pVXXDsvbhHbUqvu85KMPUKamLskifmznfC_Jc8cpq_jN4zTE-X7GTWLmPtK45ME20WO_mm47p2TOqiv22y8BK2FTFcedhxbetcuYP65hqFXHk_7DTIcIP6E9e2IZvUC5Z9w-dVIVLNaPgqigpf1XFad6efgj8uTy_IWw16borJaqqXnnVWndXVY_ZqKoh5Efqgk-IaG5bjqLarqRX3PkgU1NSJuU4SiBLsKF97yR_HLCXn4BU0tRZsUoAYr963P5o6cFBaBP6hq84ywruB4UEQA9OwBz55aD172qlZln_Tm0arwxh8W_rjF_HErrr29lAGkL39xcYblLZKSdU85FJ59TUJB61d6Kse-y0MomV1KAf6CARhd451EBrKzV8-J9IUitBlCWM4ZCNvlQaOkll7Qt46FsTfEeN1yqVfzqiCemGlUOO2DdCNg588H0HwAwWegEeHoFO1XCQuZXmE3fKDKduF9Eai2Az4I_iQ_uQze326IDd7hDwu0DfTKBlKgYoNlN3DRbQ6YqLcVlYJxxWqnnp-5BnBuJnvOJgZQPWa3tXH_S4RDu68yFNPz-IgLXWSuA569pZ5ECY18X87Mn4p9F4_ATL87Px-a8Y_5zHPz7F-Lx4gzvIiS12hk3ugPGBecJQ1lf24s924xFNo28AfzhhBq-VMAFHlJ8n92GTeOmzU_qduktQ4KUFw7zon1IC08ryOlG7QJcyyS2OM3oST5MPfWroXUczREaWIeBl43uzbBSW4Dd4-OQvgLOwxFlJ58OWp6fDX8ch2ijJL3nThn45LTOqoHQ6vx7wBXTRaHGPNrRGZ_aL5Fk2SWs8LtDuipc29cCB1tfb_Wx6ZMDytdJ1boR5empeWG4Mdm6Ll0B4k1_H46UsdjBLnMTIeM0k9Lx7s_sXozI0kEUHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is Node.js running the campaign payload or a script from the masquerade path; isolate the device and preserve the script.

---

## Query 4: JavaScript or package.json written under the Microsoft\Network masquerade path

**Purpose:** Detects the dropper's Windows file writes: a `.js` file or `package.json` created, modified or renamed under `\AppData\Roaming\Microsoft\Network` (the legitimate Microsoft folder the payload blends into), including the `requireObject.js` payload and the manifest that makes it look like a Node.js application. Legitimate content in that folder is network-profile data, not scripts. A clean result is the expected outcome.  
**Severity:** Medium  
**MITRE:** T1036.005, T1204.002

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "DefenseEvasion"
title: "Script written under Microsoft\\Network by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A JavaScript file or package.json was written under the Microsoft\\Network folder in a user profile. Identify the writing process, preserve the file, check Query 3 for Node.js execution of it, and review how the repository or script reached the device."
adaptation_notes: "Single table, row-level filter eligible for NRT (schedule 0). Path-based hunt derived from the profile's drop location and the masquerading technique; not a Perception proposal. Hunting form uses Timestamp > ago(30d); the detection form drops the time filter for NRT. Executed in Advanced Hunting and the predicate was proven with a synthetic datatable positive/negative. Path match is by substring on the folder path, so a legitimate application that writes scripts there would also match."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath contains @"\AppData\Roaming\Microsoft\Network"
| where FileName endswith ".js" or FileName =~ "package.json"
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW4bNxD9lcFemgCsICdtDgYCRLBrWEXspLaAHLI50OSsxWiX3JBcyQtV_fY-ciWvUqdBrgV6Wu5w-Djz3iO5LaxsuDgtfpdreau8aSM5T61UK3nPk8_BWdp4EyNb6qxmT3HJdGWUd8FVsSyvOW6cX1Ejw5eOvdSMxXFZiCL99gt-iEA_57VRfGFq_m3NNobS_kmbJXummYrG2UXfMhlLz8oiJZ15lpF1WQgaAldOm8ocR244FY7A8xHrwtWo8D22J-VslMYGelMWZTlr23MZZVneONkYe1-WTztA3giEDa4BT2x12BjglQW4KIvEzePk678QPmZqgGi9-8wq0sI0HKJsWkE33Dof51rQQMQ4SkDiiATxCC-O2hF0ezk7ETS3JhoZ0cF77xSHMCY_nTpa_WTyzDWNtPqtsd9aOlPKdTYmYOjou5rPOWRvoMqsZkSDIVtBe9e27H8K9MFY7TaBKtSUPcPhlCSBmSH0T1upQWRBzV7clOEHWfde-zHl6FkqpOZ7tNEAcrQnVZmEXGgr-9pJTXd1EhVmi-65wEfVnQZwzvH8pTOe390lAVPhh0XgKieANFNBVfzIiL8VAylS7dyKarNi9HvtdGqQZNvWRslE2YTejsUlZ-IIJLdnkH2JJpAd2vkZBsqEaTQuyLpIA_lhQjNSNUuLQkNXx7QoVcUPLepNBHZRuYYnUE3W7OPCxDod7v3B_vogHxE5UnnX03b7rzbb7QjCbbejd3e7w17_W-S_ZpEq9cJW9XN7ZWwHMYrTqSjQNvu1rC9d54dI1veW1wzFeogL9k3XHIQ_Q8n3zvdZ9YptwB0vQ7KBKBoTPS9YLa3BVkD7WCxOpi9fTabTXzG9OHkx_QXjF8Un3DOMwhowz3q4D5FezOjoYfqmRzYyfP-FGk1w4NFCgy5gtKdxQnMNvk3V57UJLcndDuYXGDCy15xn0wJBaslqRX-kJ45eAtg_isoPrLpUPrkKwotsDI8Dwxtaus3eRK0LJoK01M4gHYISqIOJdD5gSaRUV-xBrEmHMpPycbuPpgcDHF1hHS7yx-S5vjBca2Rui0sXhnv88Abnnx1UDrMQGG9z9B3vPu3-BlTIlK0JCAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a script or manifest written to the Microsoft\Network folder; identify the writer and check Query 3.

---

## Query 5: Node.js connects to Azure App Service from campaign script locations

**Purpose:** Detects the backdoor's relay traffic: `node` / `node.exe` connecting to a `*.azurewebsites.net` or `*.azurewebsites.com` host where the process command line references `requireObject`, the Microsoft\Network masquerade path, or a `Documents` folder (including the source's misspelled `/Documnets/`). Results are summarized per device and command line. A clean result is the expected outcome.  
**Severity:** High  
**MITRE:** T1090.002, T1071.001, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Node.js contacted an Azure App Service relay from a campaign path on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Node.js running a script from a campaign location connected to an Azure App Service host. Compare the host with the published relay names (Query 1), identify the script and its parent, isolate the device if the script is requireObject.js or unexplained, and review the account's other activity."
adaptation_notes: "Aggregation (summarize), so scheduled 1H. Source hunting query from the Microsoft profile, extended with arg_max to return Timestamp and ReportId for the detection form. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the predicate was proven with a synthetic datatable positive/negative. The /Documents/ marker can match legitimate developer projects stored in a Documents folder; confirm the script and host before escalating."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("node.exe", "node")
| where RemoteUrl has "azurewebsites.net" or RemoteUrl has "azurewebsites.com"
| where InitiatingProcessCommandLine has_any ("requireObject",
    @"\AppData\Roaming\Microsoft\Network\", "/Documents/", "/Documnets/")
| summarize ConnectionCount = count(), FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp), RemoteUrls = make_set(RemoteUrl, 20),
    arg_max(Timestamp, ReportId, InitiatingProcessAccountName)
    by DeviceId, DeviceName, InitiatingProcessCommandLine
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessCommandLine, InitiatingProcessAccountName, ConnectionCount, FirstSeen, LastSeen, RemoteUrls
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW8bNxD9K4O9VAIWshQULWogRQWrRgzEbhsrp2xgULuzWsZcckNybSuq-tv7ZldfsQIXvfVQXyyRM8M37z0OtU6sqjk5T25cwaNPgXJnLecxUHQ0_dJ6pmnT0C37B50zld7VlKu6UXppKeReN5GMy1XUzoYkTT637FdzfoooOWPJueH46Pz9rw9sY8jsn_RYMapqu-QgWXdR1zwY0s-klm4wqYaHmCuro0Zpu_zdu5xDuNSGb4AX2X_RIEusgOYnzpKU-m9ZcpT_jmsX-b03VKmAACX9PPIi6MhhZDlmCTn_D2G5q7PkBUwXrq6VLd5qy5J_p-xKoHn-3GrPvy0-gU3gyyzh7xeUykDoTEWVZe-cqlEoy6517l1wZcyyLV1Z1vd0NnN5Wwt1Z8cLwC4LXa-hBQCvvzBd9NqB1AvX2kivoSb-D4YpXWof4i2zxSLOHMxBeogQcrhF9lYd9tXT8f6Bn9Bt3vNd4DjYr6b0aryrovzy7qt0yW6cj1dFekrdNO_wiaLDPn-xot41Er_1D3bTF2kXEhrvhGj65sH_vuTLYNPnTB_xm-6ZPCYON8O3hmfcXxnkdfcj9jetYlqo_L5wzn8XyLNRK4pelaXOz0lcTWe0s_ruggKYXFFFoxNXi6dHJyamyoW4NbGc2PRtoV7XNRkxsOcS-xYb9JWB0y7l1KawQ5Arr4CxUbFK5WxFe9NS6UzBngba5qYtOtAoFFzrc0avtQ6hYWO4oCNjD0egLrQG-Qpo9wYvqEGtotOQBPMx9hFNKTesLJBLLumeWX5q0AByXRsRzyNooQz7ONfRPJt8UXWRqHE6-npZugGoDiNQmiZnab0-WGuz2R3xv97_Db1LaQ5trq7stbYtGErOfxinibYR6irzBviwNBmNt8Ld8gN7HVdQrdLLaqfnhYq8dF6Wt8NiagvMguidQUyto-c555XVOA4FPyTzyfin8Wg8foVtfP4RR4wn_efvJ8lHjAWWptgWXEzz_hU9WNK31gqHavfUPrff7unduQRti0m-5V-xwwiDC5lbR_QG0TBw5492YXSoUKE3pPwuCDT4Qx50muAZ0AUU1uWqV7THI2JoyCY1ZQzq4Aw46kK2uunyOEE_M5p0CQu1FrIZBVkxpKWoRzI_dpmqH7xwj8NX2A00PUAbEVYQxdWMSy3juiPvw3q7Ol81cr2vVV6h7j74qrjUbApErpM3YOCm__1zuL7JBsYI04BHLjmPvuXNx83fSDjjpicJAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is Node.js reaching an Azure App Service host from a campaign script location; compare the host with Query 1 and identify the script.

---

## Query 6: Interpreter-originated repeated connections to cloud-relay hosts from user paths

**Purpose:** Broader relay hunt: a Node-family process (`node`, `nodejs`, `npm`, `npx`) running a JavaScript file from a user path makes at least three connection events within an hour to the same URL containing a cloud-relay marker (`azurewebsites`, `workers`, `trycloudflare`, `appspot`, `herokuapp`, `onrender`, `vercel`, `netlify`, `pages`). Perception's rule estimated the volume rather than measuring it. A hit is a lead, not proof of C2.  
**Severity:** Medium  
**MITRE:** T1071.001, T1090.002, T1041

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Repeated cloud-relay connections by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Node-family process ran a script from a user path and repeatedly contacted a cloud-relay host. Identify the script and host, compare with the published relay names (Query 1) and the payload locations (Queries 3 and 4), and review whether the project is an approved developer application."
adaptation_notes: "Aggregation (summarize with arg_max), so scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Executed in Advanced Hunting and the logic (interpreter, script and user-path conditions, relay marker, three-connection threshold, hourly bucket) was proven with a synthetic datatable positive/negative. Developer applications that call cloud-hosted APIs will match; add approved project paths or hosts after review. False-positive rate against real activity was not measured."
-->

```kql
let MinConnectionCount = 3;
let ScriptInterpreterProcessNames = dynamic(["node", "node.exe", "nodejs", "nodejs.exe", "npm", "npm.exe", "npx", "npx.exe"]);
let UserPathMarkers = dynamic(["/Users/", "\\Users\\", "/tmp/", "\\AppData\\", "Downloads", "Desktop", "Documents"]);
let CloudRelayUrlMarkers = dynamic(["azurewebsites", "workers", "trycloudflare", "appspot", "herokuapp", "onrender", "vercel", "netlify", "pages"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("ConnectionSuccess", "ConnectionRequest", "ConnectionAttempt", "ConnectionFound", "HttpConnectionInspected", "SslConnectionInspected")
| where isnotempty(RemoteUrl)
| extend InitiatingProcessName = tolower(InitiatingProcessFileName)
| where InitiatingProcessName in (ScriptInterpreterProcessNames)
| where InitiatingProcessCommandLine has_any (".js", ".mjs", ".cjs", "node", "npm", "npx")
| where InitiatingProcessCommandLine has_any (UserPathMarkers) or InitiatingProcessFolderPath has_any (UserPathMarkers)
| where RemoteUrl has_any (CloudRelayUrlMarkers)
| summarize
    ConnectionCount = count(),
    DistinctRemotePorts = dcount(RemotePort),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    RemoteIPs = make_set(RemoteIP, 10),
    Actions = make_set(ActionType, 10),
    arg_max(Timestamp, ReportId, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessAccountName, InitiatingProcessAccountUpn)
    by DeviceId, TimeBucket = bin(Timestamp, 1h), InitiatingProcessCommandLine, RemoteUrl
| where ConnectionCount >= MinConnectionCount
| project
    Timestamp,
    ReportId,
    DeviceId,
    DeviceName,
    RemoteUrl,
    RemoteIP,
    RemotePort,
    ConnectionCount,
    DistinctRemotePorts,
    FirstSeen,
    LastSeen,
    RemoteIPs,
    Actions,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    InitiatingProcessCreationTime,
    InitiatingProcessAccountName,
    InitiatingProcessAccountUpn
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1XbW_bNhD-Kwd9mQ2obtwWG5ahBdxkQTw0QZaXT00QMNI5YiORGknZUTPvt--OlCz5LdvXAQuChOQ9vNeH5OklUqLA6DCaKoemNEh_32gjH6USDlMwWKIfJFopTJzUyoLTkOS6St8YzEUNmbbOwszoAiqLBkrhMhvF0R8Vmvoanx2pz9HBmVRHKy1HulIOPsL7X24VC68SI0vX8-LC6AStPSf3LOHSmhyVyeDrbaR0irdRDGE0wufe7Jvtj3uyslgN-qvPq0FYvRs2_txQJBcUyJkwT2g2PHjLUvs27L2lHz_nQVh664qyJ52U5bFwopMf64XKtUgbZ4_RPjldtrKkKlA523PmiLN9ycm-MflOj8T3yuACH6x02GhdaI8LE2dqX7JZLkwTvChLW2oXJhka_VTRUphqZVClaMJsjibBvMkUulzO6jApxSO2fh7jXCZ4jo7t_jr3Eag_YUGaEaQiIJf93skCB0P4BOJRD8bZsMNMPC-u65Lhf8HgNurYclUlTIZgtVu-ROKYdZvLE-ewKLeWT4hyaVg8da7sBFNlSxphI7yy-U5Zz1dplfY26sElFjSkungxsZ0SB1MlnRSOwu7RmCrmdK4XaAZb8hOZI2N6NnbrkAoGr56V1zQc6aIQKv0iFUIm7L1QNed51J6aUbEaJf2TtHWGntey8e_sbJyoIWizvfNE52mA7d_YGV7lvgPvOip-h63IJyO_460C-tm-iRL-PxjGQX4sia8qccHEhTbOn7gA6hZb-Ik01l0hKgIVUg2uiebWiaJsAV9EJxfP2_KgcnphPeAJ7y22dqYXMYwPWuCkuYR7sO7k9IHCPN6vmYrJSEk-T9MYmtNKhImhs9LFFXe5jWEvW-PXChi_yosdUvZre4uh94ejkzvNTRJfkT3ONNKbUg1DTh7qJnK2xSo_V8kTcvUf-kWjNGbDf_J_laCOj5uk-vRxx6PH8NLob7QUnOrMtlRoqtQwsXW4P_UB95nDhVpn0trU13Qn8_fzfZPaG0zeJO46P5vZfursk3f82YPoF2EPZJWs1-m0B9Pn1OsQIhb1OabKkZ5wfymTaup2Pht63KkTavojQh6CgHO6Sd_M6MXOayYA64EBX68xhHaF_pcF_3kegqmUInu07TcxF-HGhxklLzRaomu1_D1gQTjIkUoDLjOIvX4N0D_GsJAuo9dDKGrYKsNNnMsQLD8qN5dfeIMTsrHZb-8Kf4nCYK3FiKFpL2JYay1iaNqKGFYtRQxtOxFDaCUoxtBGxOBbiOEILljg8_eDBc4ocMNQ-N6T_ZzrnNoiMBQwOeMyCqOgcCvDDks3gglk0tHDTN5THlLOqeM06xnQ79G7EVVK5GjctXQ5d7yXq9a2F2y_zaXL4uVlL4GXSwqLAN15XC5bE_-z4b_Ahpnh9lEl9VTRLV1RHNHhjwdxJLmxmov8lBJDS-PRQVPWK8qdka6mmhaYyqpo631Ejj1qw4LmdpqolO5ZZ3ROmEI6g9eYZEpyvxodfo2uxwc_keKDMYlp_PMBjd-F8YdxdEeXCiakifOUNjcqKZ_sZI2h6AXYhhSbfCBnVl9xeR0Ky_3sRl35I24E05TIQZUIZAgaWQFLY9pblFRVzx2PKKuHXNrMfyeyEuU_1ga_84cfjId-q8eJmj93INeJCGfLYySB33vQB3ptg6NziQt-TZvCYvtU-loq5pPRczKYUi1yXRKIlnIZ9HJVOQBXH-NM8sn1efv60qxyi0RpPBMJcR9X4Gl6IjFPCfkSnVKk5-GTuDvZ0ZJYYSeWmq3o0JkKl3fLvwHkIZoSOg8AAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows or a small set of approved developer applications. A hit is a Node-family process repeatedly contacting a cloud-relay host from a user path; identify the script and host.

---

## Query 7: Node.js executes a script from a user-writable location

**Purpose:** Broad hunt for the dropper's execution pattern: `node` / `nodejs` process creation whose command line contains a `.js`, `.mjs` or `.cjs` script and references a user-writable location (`/Users/`, `\Users\`, `/tmp/`, `\Temp\`, `\AppData\`, `Downloads`, `Desktop`, `Documents`) in the command line or the interpreter path. This catches payload locations the campaign may change to, but also all legitimate developer tooling, so it is an investigation hunt rather than a detection candidate.  
**Severity:** Low  
**MITRE:** T1204.002, T1059.007, T1036.005

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Broad execution hunt; Perception rated the rule ready to deploy with an empty KnownBenignCommandLineMarkers placeholder, but Node.js running scripts from user paths is routine for developer tools, package managers, build systems and AI coding assistants that bundle their own Node runtime, so it is not deployable without an approved-tooling baseline. Executed in Advanced Hunting and the predicate was proven with a synthetic datatable positive/negative. Use Query 3 and Query 5 for high-fidelity detection and use this query to review unfamiliar script locations; populate KnownBenignCommandLineMarkers after baselining."
-->

```kql
let ScriptInterpreterProcessNames = dynamic(["node", "node.exe", "nodejs", "nodejs.exe"]);
let ScriptFileExtensions = dynamic([".js", ".mjs", ".cjs"]);
let UserWritablePathMarkers = dynamic(["/Users/", "\\Users\\", "/tmp/", "\\Temp\\", "\\AppData\\", "Downloads", "Desktop", "Documents"]);
let KnownBenignCommandLineMarkers = dynamic([]); // PLACEHOLDER: verified benign developer-tool command-line markers; empty excludes nothing.
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType =~ "ProcessCreated"
| extend ProcessName = tolower(FileName)
| where ProcessName in (ScriptInterpreterProcessNames)
| where ProcessCommandLine has_any (ScriptFileExtensions)
| where ProcessCommandLine has_any (UserWritablePathMarkers) or FolderPath has_any (UserWritablePathMarkers)
| where array_length(KnownBenignCommandLineMarkers) == 0 or not(ProcessCommandLine has_any (KnownBenignCommandLineMarkers))
| project
    Timestamp,
    ReportId,
    DeviceId,
    DeviceName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    ProcessCreationTime,
    AccountName,
    AccountUpn,
    InitiatingProcessFileName,
    InitiatingProcessFolderPath,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    InitiatingProcessCreationTime,
    InitiatingProcessAccountName,
    InitiatingProcessAccountUpn
| order by Timestamp desc
```

**Expected results:** A set of legitimate developer-tool executions in most environments. Review unfamiliar script paths, scripts under `\Microsoft\Network\`, and scripts that Query 5 or Query 6 also flag.

---

## Query 8: LaunchAgent plist write followed by launchctl activation (macOS)

**Purpose:** Detects the macOS persistence sequence: a `.plist` created, modified or renamed under a `LaunchAgents` folder, followed within three hours on the same device by `launchctl` with `load`, `bootstrap`, `enable`, `kickstart` or `start` in its command line, excluding known management tools (Jamf, Installomator, Munki, MDM clients, Intune agent, Company Portal). The campaign writes `com.requireObject.daily` and loads it immediately. The two events are associated by device and time only.  
**Severity:** Low  
**MITRE:** T1543.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Perception rated this rule as requiring tuning. Joins file and process events on DeviceId only, so any LaunchAgent write and any non-management launchctl activity on the same device within three hours match; legitimate installers and developer tools do the same. Executed in Advanced Hunting and the sequence logic was proven with a synthetic datatable positive/negative; the live telemetry baseline could not confirm macOS LaunchAgent or launchctl events, so the sensor path could not be proven live and the query is not marked cd_ready. Tighten with the plist name or a node initiating process before promoting."
-->

```kql
let SequenceWindow = 3h;
let KnownManagementProcessNames = dynamic(["jamf", "jamfhelper", "installomator", "managed software center", "munki", "mdmclient", "intunemdmagent", "companyportal"]);
let LaunchAgentWrites =
    DeviceFileEvents
    | where Timestamp > ago(30d)
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | where FolderPath has "LaunchAgents" or PreviousFolderPath has "LaunchAgents"
    | where FileName endswith ".plist" or PreviousFileName endswith ".plist"
    | where not(tolower(InitiatingProcessFileName) in (KnownManagementProcessNames))
    | project
        FileTimestamp = Timestamp,
        FileReportId = ReportId,
        DeviceId,
        FileDeviceName = DeviceName,
        LaunchAgentPath = FolderPath,
        LaunchAgentFileName = FileName,
        PreviousLaunchAgentPath = PreviousFolderPath,
        PreviousLaunchAgentFileName = PreviousFileName,
        FileActionType = ActionType,
        FileInitiatingProcessFileName = InitiatingProcessFileName,
        FileInitiatingProcessFolderPath = InitiatingProcessFolderPath,
        FileInitiatingProcessCommandLine = InitiatingProcessCommandLine,
        FileInitiatingProcessId = InitiatingProcessId,
        FileInitiatingProcessCreationTime = InitiatingProcessCreationTime,
        FileInitiatingProcessAccountName = InitiatingProcessAccountName,
        FileInitiatingProcessAccountUpn = InitiatingProcessAccountUpn;
let LaunchctlLoads =
    DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where ActionType =~ "ProcessCreated"
    | where FileName =~ "launchctl" or FolderPath endswith "/launchctl"
    | where ProcessCommandLine has_any ("load", "bootstrap", "enable", "kickstart", "start")
    | where not(tolower(InitiatingProcessFileName) in (KnownManagementProcessNames))
    | project
        ProcessTimestamp = Timestamp,
        ProcessReportId = ReportId,
        DeviceId,
        ProcessDeviceName = DeviceName,
        LaunchctlFileName = FileName,
        LaunchctlFolderPath = FolderPath,
        LaunchctlCommandLine = ProcessCommandLine,
        LaunchctlProcessId = ProcessId,
        LaunchctlProcessCreationTime = ProcessCreationTime,
        LaunchctlAccountName = AccountName,
        LaunchctlAccountUpn = AccountUpn,
        LaunchctlInitiatingProcessFileName = InitiatingProcessFileName,
        LaunchctlInitiatingProcessCommandLine = InitiatingProcessCommandLine,
        LaunchctlInitiatingProcessId = InitiatingProcessId,
        LaunchctlInitiatingProcessCreationTime = InitiatingProcessCreationTime;
LaunchAgentWrites
| join kind=inner LaunchctlLoads on DeviceId
| where ProcessTimestamp between (FileTimestamp .. FileTimestamp + SequenceWindow)
| extend Timestamp = ProcessTimestamp
| extend ReportId = ProcessReportId
| extend DeviceName = coalesce(ProcessDeviceName, FileDeviceName)
| extend SequenceMinutes = datetime_diff("minute", ProcessTimestamp, FileTimestamp)
| project
    Timestamp,
    ReportId,
    DeviceId,
    DeviceName,
    LaunchAgentPath,
    LaunchAgentFileName,
    PreviousLaunchAgentPath,
    PreviousLaunchAgentFileName,
    FileActionType,
    FileTimestamp,
    FileReportId,
    FileInitiatingProcessFileName,
    FileInitiatingProcessFolderPath,
    FileInitiatingProcessCommandLine,
    FileInitiatingProcessId,
    FileInitiatingProcessCreationTime,
    FileInitiatingProcessAccountName,
    FileInitiatingProcessAccountUpn,
    ProcessTimestamp,
    ProcessReportId,
    LaunchctlFileName,
    LaunchctlFolderPath,
    LaunchctlCommandLine,
    LaunchctlProcessId,
    LaunchctlProcessCreationTime,
    LaunchctlAccountName,
    LaunchctlAccountUpn,
    LaunchctlInitiatingProcessFileName,
    LaunchctlInitiatingProcessCommandLine,
    LaunchctlInitiatingProcessId,
    LaunchctlInitiatingProcessCreationTime,
    SequenceMinutes
| order by Timestamp desc
```

**Expected results:** 0 rows or a small set of explainable installer activity. A hit is a LaunchAgent plist write followed by `launchctl` activation on a macOS device; check the plist name for `com.requireObject.daily`.

---

## General Tuning Notes

1. **IOC refresh.** The profile publishes C2 domains, a repository, filenames and paths but no hashes. Query 1 is retrospective; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for more than 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` (or `3h` for Query 8) and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Node.js baselining.** Query 7 and, to a lesser extent, Query 6 flag legitimate developer tooling. Before promoting either, baseline approved developer tools, package managers and AI coding assistants that bundle a Node runtime, and populate the `KnownBenignCommandLineMarkers` list (or add path exclusions) after review.
4. **Perception's volume figures were estimated, not measured.** All four Perception proposals reported estimated rather than measured hit volumes; none of those figures is repeated here. Treat every threshold as unproven until you baseline it.
5. **Zero-result queries are proven, not assumed.** Every query was executed in Advanced Hunting; those that return no rows were additionally proven with a synthetic `datatable` containing rows that must match and rows that must not. The false-positive rate against real activity was not measured.
6. **CD-readiness summary.** Five of eight queries are `cd_ready: true` (Queries 3 and 4 are NRT-eligible with schedule `0`; Queries 1, 5 and 6 are scheduled at `1H`). Queries 2, 7 and 8 are `cd_ready: false` (alert pivot, broad hunt and macOS sequence respectively).
7. **Deferred behaviors (candidates for a later extension).** Perception's interpreter-created JavaScript file rule (Node.js writing `.js`, `.mjs` or `.cjs` files in user-writable paths; very high volume from normal package installs), Node.js loading the `koffi` native-call library, Base64-heavy JavaScript content and runtime decoding (needs script-content inspection), unusually named Azure App Service hosts with hiring/game/form-helper themes beyond the published names, and GitHub repository creation or clone activity (needs GitHub audit logs or proxy logs).

---

## References

- Microsoft Threat Intelligence — *Obsidian Sandstorm leverages GitHub to host malicious JavaScript backdoor* (Defender TI catalog; public URL not supplied with the source record)
- MITRE ATT&CK — [T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/), [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/), [T1036.005 Match Legitimate Resource Name or Location](https://attack.mitre.org/techniques/T1036/005/), [T1543.001 Launch Agent](https://attack.mitre.org/techniques/T1543/001/), [T1090.002 External Proxy](https://attack.mitre.org/techniques/T1090/002/), [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/), [T1583.006 Web Services](https://attack.mitre.org/techniques/T1583/006/)
- Companion files: [`queries/threat-intelligence/2026-03/npm_supply_chain_attack.md`](../2026-03/npm_supply_chain_attack.md)
