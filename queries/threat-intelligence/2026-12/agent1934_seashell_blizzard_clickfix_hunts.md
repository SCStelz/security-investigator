# Agent1934 / Seashell Blizzard — ClickFix, SteamRock VBScript and PeterPoll Python Backdoor Hunts

**Created:** 2026-12-31  
**Source date:** 2026-12-21 (catalog_created; low confidence)  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceRegistryEvents, DeviceProcessEvents, DeviceNetworkEvents  
**Keywords:** Seashell Blizzard, Agent1934, UAC-0145, ClickFix, fake CAPTCHA, compromised WordPress, PolyEther, SMARTAXE, Ethereum smart contract, eth_call, SteamRock, GHETTOVIBE, PeterPoll, Sync.vbs, wold.vbs, Btivises, python314.pyc, VBScript, Startup folder, Run key, msiexec, Python bytecode, Cloudflare Workers, GRU, Sandworm, APT44, Ukraine  
**MITRE:** T1189, T1204.004, T1059.001, T1059.005, T1059.006, T1547.001, T1218.007, T1105, T1102.001, T1071.001, T1583.001, T1584.001  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** Microsoft Threat Intelligence — *Activity Profile: Seashell Blizzard continues its Agent1934 (ClickFix) malware-delivery campaign* (Defender TI catalog entry created 2026-12-21, source date basis `catalog_created`, low confidence; campaign tracked since January 2026; public URL not supplied). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the source's own hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

Since January 2026 the Russian GRU-linked actor **Seashell Blizzard** (also reported as Sandworm, APT44, VOODOO BEAR; the campaign is tracked by CERT-UA as UAC-0145) has used **Agent1934** to deliver malware to Ukrainian targets through fake CAPTCHA prompts injected into compromised WordPress sites. Visitors are told to copy and run a PowerShell command (**ClickFix**). The **PolyEther / SMARTAXE** component resolves delivery infrastructure from hardcoded **Ethereum smart contracts**.

In **Agent1934v2** the PowerShell command drops a **SteamRock** VBScript into the Startup folder; later VBScript stages (`Sync.vbs`, `wold.vbs`) persist through HKCU Run keys, download a bundled Python 3.14 ZIP and launch the **PeterPoll** backdoor bytecode (`python314.pyc`) with a hidden window. **Agent1934v3** moves delivery to Cloudflare Workers and uses PowerShell to download a malicious **MSI** (run with `msiexec`) and its next-stage ZIP. PeterPoll supports remote command execution; completed v3 PeterPoll command-and-control is not confirmed. The source stresses that ordinary visits to compromised sites are not infection; correlate execution, persistence and download evidence.

### TTP Summary

| Capability | TTP |
|---|---|
| Execution | ClickFix PowerShell downloader writes a VBScript into the Startup folder (T1204.004, T1059.001, T1547.001) — Query 1 |
| Persistence | A script host writes a VBScript into Startup that points to a user-profile VBScript (T1547.001, T1059.005) — Query 2 |
| Persistence | HKCU Run or RunOnce value pointing at a user-profile VBScript, including the `Sync` and `Btivises` values (T1547.001) — Query 3 |
| Defense evasion | PowerShell downloader launches `msiexec` on a user-profile MSI (T1218.007, T1059.001) — Query 4 |
| Execution | VBScript launches Python bytecode (`python314.pyc`) from the user profile (T1059.005, T1059.006) — Query 5 |
| Command and control | Connections to actor and Cloudflare Workers infrastructure, and script-host connections to the compromised delivery sites (T1071.001, T1105, T1102.001, T1583.001, T1584.001) — Query 6 |
| Malware | Published file hashes, file names, deployment folder and Run-key value names (T1105, T1547.001) — Query 7 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **Visiting a compromised site is not infection** | Query 6 matches the compromised sites only for script hosts, installers and Python; browser traffic to them is not matched. Actor-controlled domains match for any process. |
| **Startup-folder file events depend on sensor coverage** | Queries 1 and 2 depend on file creation in `Start Menu\Programs\Startup` being reported with the writing process and command line; confirm coverage on your devices before trusting a zero. |
| **Run-key paths include a SID segment** | Per-user Run keys appear as `HKEY_CURRENT_USER\<SID>\Software\...` or `HKEY_USERS\<SID>\...`. Query 3 anchors on the key tail (`\Software\...\Run`) so the SID segment does not break the match. |
| **Legitimate scripts and installers match the generic rules** | VBScript logon scripts, MSI installers launched by PowerShell and Python bytecode run by script hosts all occur in managed estates. The detection form keeps empty-by-default exclusions out of the predicate; review matches in context. |
| **Hash and file-name sweeps rot** | Operators rebuild payloads, and the source marks several names (for example `python-3.14.5-embed-amd64.zip`) as legitimate artifacts; that archive name is intentionally not swept. |
| **Ethereum `eth_call` resolver traffic is invisible to endpoint telemetry** | RPC request bodies need proxy or network inspection; Query 6 relies on the resolved delivery and C2 domains instead. |
| **Shared-service parent domains** | Cloudflare Workers hostnames are matched by their full actor-specific labels, never by the shared parent domain. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [PowerShell downloader writes a VBScript into the Startup folder](#query-1-powershell-downloader-writes-a-vbscript-into-the-startup-folder) | Investigation | `DeviceFileEvents` |
| 2 | [Script host writes a VBScript into the Startup folder from a user-p...](#query-2-script-host-writes-a-vbscript-into-the-startup-folder-from-a-user-profile-script) | Investigation | `DeviceFileEvents` |
| 3 | [Run or RunOnce value that launches a user-profile VBScript](#query-3-run-or-runonce-value-that-launches-a-user-profile-vbscript) | Investigation | `DeviceRegistryEvents` |
| 4 | [PowerShell downloader launches msiexec on a user-profile MSI](#query-4-powershell-downloader-launches-msiexec-on-a-user-profile-msi) | Investigation | `DeviceProcessEvents` |
| 5 | [VBScript launches Python bytecode from the user profile](#query-5-vbscript-launches-python-bytecode-from-the-user-profile) | Investigation | `DeviceProcessEvents` |
| 6 | [Communication with Agent1934 infrastructure](#query-6-communication-with-agent1934-infrastructure) | Investigation | `DeviceNetworkEvents` |
| 7 | [Published Agent1934 file hashes, artifact names and deployment folder](#query-7-published-agent1934-file-hashes-artifact-names-and-deployment-folder) | Investigation | `DeviceFileEvents` + multi |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence activity profile, transcribed from the Perception Threat Intelligence report's Indicators section; the original public article was not supplied, so values were not re-checked against a public page. Values are defanged below; Queries 6 and 7 use plain forms. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| Domain | `aurora-edge-cdn[.]com` | v2 ClickFix domain |
| Domain | `tiny-glade-1536[.]areshttps[.]workers[.]dev` | v3 ClickFix domain |
| Domain | `theoriesged[.]net` | v2 SteamRock.E2 download |
| Domain | `ospartizanskidom[.]edu[.]rs` | Compromised WordPress site; v2 PeterPoll download |
| Domain | `young-glade-84b7[.]blowwwx[.]workers[.]dev` | v3 ClickFix delivery and C2 infrastructure |
| Domain | `green-feather-99ac[.]blowwwx[.]workers[.]dev` | v3 MSI HTTP HEAD request |
| Domain | `crystal-edge-cdn[.]com` | v2 PeterPoll C2 domain |
| Domain | `broken-art-8e37[.]areshttps[.]workers[.]dev` | v3 ClickFix delivery and C2 infrastructure |
| Domain | `raspy-star-928d[.]mh2lj[.]workers[.]dev` | v3 PeterPoll C2 endpoint host |
| Domain | `monitor[.]corp-relay-01[.]com` | v2 ClickFix; actor-established |
| Domain | `dawn-brook-a112[.]areshttps[.]workers[.]dev` | v3 ClickFix delivery and C2 infrastructure |
| Domain | `networksmanager[.]net` | v3 PeterPoll C2 host |
| Domain | `share[.]data-sync-gw[.]com` | v2 SteamRock.E2 download |
| Domain | `event-bus-gw[.]net` | v2 SteamRock.E1 download |
| Domain | `async[.]corp-relay-02[.]com` | v2 SteamRock.E1 download |
| Domain | `assets-static-cdn[.]com` | v2 ClickFix domain |
| Domain | `send[.]media-static-cdn[.]com` | v2 SteamRock.E1 download; actor-established |
| Domain | `polished-firefly-a1d3[.]blowwwx[.]workers[.]dev` | v3 MSI HTTP HEAD request |
| Domain | `receive[.]receive-sync-gw[.]com` | v2 SteamRock.E2 download |
| Domain | `mayger[.]ua` | Compromised Ukrainian delivery infrastructure |
| Domain | `draft[.]crystal-edge-cdn[.]com` | v2 PeterPoll C2 |
| Domain | `static[.]crystal-edge-cdn[.]com` | PeterPoll endpoint host |
| IPv4 | `193[.]243[.]147[.]34` | Associated with v2 PeterPoll C2 |
| URL | `hxxps://async[.]corp-relay-02[.]com` | v2 delivery |
| URL | `hxxps://event-bus-gw[.]net` | v2 delivery |
| URL | `hxxps://mayger[.]ua/wp-content/uploads/2024/04/` | v3 PeterPoll ZIP download |
| URL | `hxxps://ospartizanskidom[.]edu[.]rs/wp-content/uploads/2021/10/` | v2 ZIP download from a compromised WordPress site |
| URL | `hxxps://networksmanager[.]net/poll` | v3 PeterPoll C2 endpoint; completed v3 C2 unconfirmed |
| URL | `hxxps://raspy-star-928d[.]mh2lj[.]workers[.]dev/poll` | PeterPoll endpoint |
| URL | `hxxps://static[.]crystal-edge-cdn[.]com/poll` | PeterPoll endpoint |
| URL | `hxxps://send[.]media-static-cdn[.]com` | Actor-established delivery and C2 URL |
| URL pattern | `hxxps://monitor[.]corp-relay-01[.]com/captcha/?subid=<compromised-domain>` | ClickFix retrieval pattern; the placeholder is not an observed value |
| SHA-256 | `DC9A4953211B0C7EA50D7AC07D84D17C3CE5A048C2B24B4B5C09A1ED002E0637` | v3 PeterPoll backdoor |
| SHA-256 | `951FC0D7E2AF0A92E89124C7FE8F09A6214965C30C13F4485EE83F4FBB90E917` | v3 PeterPoll ZIP |
| SHA-256 | `92DD4CB1144E97A27942EB85FFE7CD7B1053971694DC1A788A6DCBCBD47871BD` | v3 MSI downloader |
| SHA-256 | `495752017B677A357EB746C362E4EDB01F34841E72D59D8584EA0A3FB91691DE` | v2 SteamRock.E1 |
| SHA-256 | `A80648591543212EF3BF3536D331793A284AB60B3704EC58FE786CC534A515E2` | v2 SteamRock.E2 / `Sync.vbs` |
| SHA-256 | `2118B1B7D91CF3F8DAE213E3E6217AE5CD4CA3AB07FC75065030C8E3A9B52E70` | v2 PeterPoll bytecode |
| SHA-256 | `B2E04A96976FCBD8745D4747D2379296D6ABBC6F485F49FC94F72CA9413F2629` | v2 SteamRock.E3 / `wold.vbs` |
| SHA-256 | `CB2BC34D58801752A783A980893AF05C087F69D65C89B4FEEF97BC6321EE4CA9` | v2 PeterPoll ZIP |
| SHA-256 | `7CB3E796C623B792DABC8F88BAD8046592A37A5278B2B17CF89DF511F9FEB524` | v3 MSI downloader; assessed current package |
| SHA-256 | `24ad42ecf7f887240517961f784304edd193bb445c514e2e5a1203515813770e` | SteamRock first-stage example |
| SHA-256 | `54929a1bf35f0baf790ab04b7037be53a5269a9852b5a41072ec1fac065892ab` | SteamRock first-stage example |
| SHA-256 | `7105edb44e6c08ecf570cee63373723438e869948f59f0bb331a5d23951503bf` | v3 `python314.pyc`; distinct from the PeterPoll backdoor hash above |
| Ethereum contract | `0x585A35B8373d61Fe2c395133cf344B79d9A865C7` | PolyEther resolver; all three variations (not queryable in endpoint telemetry) |
| Ethereum contract | `0x9FA10303a3cc14105F0D55870a8Ab7cEC6B3CBeD` | PolyEther resolver; all three variations (not queryable in endpoint telemetry) |
| Ethereum contract | `0x9b560A33207f220CB403d63Cdae422bBFF3124D9` | PeterPoll C2 smart contract (not queryable in endpoint telemetry) |
| File name | `wsgd.vbs`, `sagg.vbs`, `Qflsb.vbs`, `wlod.vbs`, `xdox.vbs`, `vsog.vbs`, `wlog.vbs` | SteamRock first-stage examples (first example hash) |
| File name | `Qocvh.vbs`, `Qucxt.vbs`, `Qjzuh.vbs` | SteamRock first-stage examples (second example hash) |
| File name | `Sync.vbs` | SteamRock.E2 |
| File name | `wold.vbs` | SteamRock.E3 launcher |
| File name | `Btivises.zip` | v2 Python/PeterPoll delivery archive |
| File name | `python314.pyc` | PeterPoll bytecode |
| File name | `python-3.14.5-embed-amd64.zip` | Observed archive name; the name alone is not proof of malicious content (not swept) |
| File path | `C:\Users\<user>\AppData\Local\Temp\Sync.vbs` | Observed SteamRock.E2 location (source user placeholder retained) |
| File path | `%LOCALAPPDATA%\Btivises\python\wold.vbs` | v2 E3 launcher |
| File path | `%LOCALAPPDATA%\Btivises\python\python.exe` | Bundled interpreter in the malicious deployment directory; the interpreter itself is legitimate |
| File path | `%LOCALAPPDATA%\Btivises\python\python314.pyc` | v2 PeterPoll bytecode location |
| Registry value | `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run\Sync` | v2 Run persistence for E2 |
| Registry value | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Btivises` | v2 Run persistence for the next VBS stage |

Paths and file-name patterns require corroboration; they are not suitable as unconditional global block rules.

---

## Query 1: PowerShell downloader writes a VBScript into the Startup folder

**Purpose:** Detects PowerShell whose command line contains a URL and a download method (`DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `iwr`, `curl`, `wget`, `Start-BitsTransfer`) creating a `.vbs` file in the Startup folder, the ClickFix step that installs the SteamRock first-stage VBScript. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1204.004, T1059.001, T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "PowerShell downloader wrote {{FileName}} to Startup on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "PowerShell with a download command wrote a VBScript into the Startup folder. Review the initiating command line (the pasted ClickFix command), retrieve the script and hash it, check for the Run-key stages and Python backdoor launch (Queries 3 and 5), and isolate the device if the script is not an approved logon script."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positive: PowerShell with a URL and iwr creating a VBS in Startup; negatives: a file created outside Startup, a rename instead of a create, a command line without a URL, cmd.exe as the writer, a non-VBS extension); the Startup-folder file-creation sensor path was not exercised live, so coverage must be confirmed on your devices. False-positive rate against real activity was not measured."
-->

```kql
let PowerShellHosts = dynamic(["powershell.exe", "pwsh.exe"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".vbs"
| where InitiatingProcessFileName in~ (PowerShellHosts)
| where FolderPath has_all ("Start", "Menu", "Programs", "Startup")
| where FolderPath matches regex @"(?i)\\start menu\\programs\\startup(?:\\|$)"
| where InitiatingProcessCommandLine has_any ("http", "https")
| where InitiatingProcessCommandLine has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "iwr", "curl", "wget", "Start-BitsTransfer")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW8jNRD-K6MVDxtpGyXQcqKoHL2GikhXFJIAD011cr2TrMmuvdjepCEXfjufd7NJepSCxCt5qdczHo-_75uZbiMtCo4uo5FZs51knOeUmrXOjUjZ0toqz44E_fxuIq0qPSntDfmMaeKF9VVJc5PDM0qi3yq2myk_eUTL2dMx4vfGeUdXlG5wmZLx_Swqg9EFY5efeBYlhL21y5qvh87XMz3glZJ8q3L-bsXau5n-SOuMLSOHBTuvjP7gVcFxh74hsTBxP-scfa5lcJhuSqarKwQPcW4sC8_pLDq6he0fgACxTt1a-Qyu3dWjO_UZauWV8Lh1ZI1k5w6HlP6D4k_eeZLDbQ3NSCBqJtwHAWzjWVQD17z4jnXVrBB5YUXhmq89trPo5WCF8DIDLZYX_ETfzqL4rerM8HPhHBUhKn5lG7O1VGX89jJ8ffys8-oDb0xRCJ2-V5qbzPUmZJ55XzYJhpV7lt6_jTHYi2viLXybaO1ewLXZGeqVWfLZL_w4ZujK7fFSa9ssZGXzZrVesD8B7eyd8m5qhXZzts8SVE4bz0XpN3GjrGFaW4HSryw9TSEloFSUCY25NNYP04Raz3YVWE8OoklOSEn-XibJq-C8YL2W0lTah7OoK1vlPGBXlx8kjeoasEfG7qTC8EbjmGQTlvIAujTaC6VD9f40fk9hXxxqGyLxmUkpfs4H3nnCRUjtEx4SAgcJBfwTCtgn9FfcOyRDpSEebgzVRHNEQ7W80DiSeu8mV3J5q57IeS6xI0KjARt57vZnWBRjI5eIZJ0_g2nBh6bUpWuSOQuNinBVjrOOfmdryJq16wJCkbP1U-Xz1zod1EHbbUvabkdodG2uRsN0lMBu1wb9n5j_RMzchuy13Az1ndIVZk10-WUviTBl2K4EOmplsdXv9vZ4T3jFmEkbgF1wqqqiJeIGnX1hbDCMMFkU8tUylE-hvOUpy0yrAFR0eR9N-5_3zru93jnM037v4ius-_X64vxNvX5A2XEgDWOB02aWuOfaqYfFCW8txY2Q_nlidtFmVorXtUkdWsBzqcTBWAo8Jj1SsffoJEAV4gAidYxGiLWc0G8zUpAAxkSgxtjaY1zpsyVvqCbJ1Z6jDdSm6VHIZWrglotKy4ziHzHMFXy-qL0ucFf4q5zJgXMdLK2rgdT89HLwiy4LXxIlGusKaedmgQsae6Acoxz8DXhev7mG9X673w3jGijfCZnh9QfnIUTPeQrPbdR25Lra9ssdBOOunWP86-FtxbuH3Z99f3LS2AgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a downloaded or generated VBScript placed in Startup by PowerShell.

---

## Query 2: Script host writes a VBScript into the Startup folder from a user-profile script

**Purpose:** Detects `wscript.exe` or `cscript.exe` whose command line names a `.vbs` file under the user profile (or `%USERPROFILE%` / `%APPDATA%`) creating a `.vbs` file in the Startup folder, the SteamRock stage that copies itself into Startup. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001, T1059.005

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Script host wrote {{FileName}} to Startup on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A script host running a user-profile VBScript wrote another VBScript into the Startup folder. Retrieve both scripts, check where the first script came from (Queries 1, 4 and 6), review its Run-key and Python launch follow-on (Queries 3 and 5), and isolate the device if the scripts are not approved."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positive: wscript running a user-profile VBS and creating a VBS in Startup; negatives: a command line without a user-profile path, PowerShell as the writer, a file created outside Startup); the Startup-folder file-creation sensor path was not exercised live, so coverage must be confirmed on your devices. Legitimate logon-script deployment can match. False-positive rate against real activity was not measured."
-->

```kql
let ScriptHosts = dynamic(["wscript.exe", "cscript.exe"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType == "FileCreated"
| where FileName endswith ".vbs"
| where InitiatingProcessFileName in~ (ScriptHosts)
| where FolderPath has_all ("Start", "Menu", "Programs", "Startup")
| where FolderPath matches regex @"(?i)\\start menu\\programs\\startup(?:\\|$)"
| where InitiatingProcessCommandLine has "vbs"
| where InitiatingProcessCommandLine matches regex @'(?i)(?:[a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.vbs(?:["\s]|$)'
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V247bNhD9lYFQI3KhdW00m6BbbFN3L4iBbOt63b5YbsBIY4uNRKokZa_jdb69h5J8SbtNfqB-MTWcOTM8c9sGShQcXAT3iZGlo0xbR2sjHVsS9PtPrVgqp8llTPdOGFeVtNB5yoYWRhfQqyybs9LohcyZbG0SRMFfFZvNlB8c4HN21GC9hgdLl5Ru4Fkm4SwO1o1Jjx84DiKKg-RUMO9-H6trXsmEb4F_s2LlbKweaZ2xYYS2ZOukVm-dLDjs0g8kljocZN2jzjDxCtNNyXR5CXyPc2VYOE7j4KjmxT-DDmKV2rV0GVR7q3f2VGekpJPCwevY6IStPRhJ9ZHCkzee-L-t2RoLIGbCvhV5TmEc1Fw2D75jVTUnoC6NKGzz1dIdB0-DFcIlGTJleMkP9GMchK9kN8bPejsqPCp-5R5zf1OV4asL__X4Vfezj7vSRSFU-kYq9pEjoi_RcWrxj_Ce-ejgeCbOPsxr975u6qgeO_7YVlCnkYiyTIUT9Vd39ge8xiaO1fzrOPZJ8UBeZud4xLOTerBKOy5KtwmbohmlNXkA_5MTR1NUCUgoyogmXGrjRmlEe839ySc0OtRDdMJ59N8VEH2WjSduh0miK-W8LdrFVDlfc1P5qFY0zTU7RGzppD9IGzrpDrxZW6akcUO5Z903tG9eTxLVHVkp36u-fT3LtG_UEFid3-5vJuPJL7ejNzcd-oY6w_H4ejgddrqU-AZBsJ9ASfXEGIhaGYtiopP3BHqXDJlwiKyUiEY6y_miGSOtbY-GlOQsFMrDVjlmjKUPbDQZvbY98CFyNm4qXf7v8YQE03a75323oyMsaYWrYxZ3uz3U_9weuV0YxnRWyWak7qSqMO2Dixf9KAAIm5XIX-vKQDTo9Vvy7nnF2AobMFdwKqtiz-oVhuhSG38xRjNL6wDry7mQzvCUk0xJuALYLJgOzp-_7PX7A1xPB_3z73A-D-YoffYsY-py2oxqqAfDdpM0STeVUg1hnyybw4ZqikKg9zEFvri4euh9ZyQeRe9g0XqyEWFegeRmknizhTRw3gaS-DFfr7zwV-w2T_4goufky-NFNwLZK8lrnxCaVOrsPW_qq_HGZajKXFQqyXwAuV6fQXAA-bZWOweC_5dW5yC1dp_WdUxyUX-1UZJAcHgoYUIaveLUZxRLEem55oX0U6ZmcLZtpX7xgdA7kWQo4oPyKL2VnKfQ3Ab7AVh3RnvcoR7s0FrGAnem4t189zcGkZ4DLwgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a VBScript copied into Startup by a script host running a user-profile VBScript.

---

## Query 3: Run or RunOnce value that launches a user-profile VBScript

**Purpose:** Detects `wscript.exe`, `cscript.exe` or PowerShell setting a Run or RunOnce registry value whose data points at a `.vbs` file under the user profile, either through `wscript`/`cscript` or directly, the persistence used by the `Sync` (`Sync.vbs` in Temp) and `Btivises` stages. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1547.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "VBScript Run key {{RegistryValueName}} set on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A script interpreter created a Run or RunOnce value that launches a user-profile VBScript. Retrieve the referenced script, compare the value name with the published Sync and Btivises names, and look for the Python backdoor launch (Query 5). Remove the value and isolate the device if the script is not approved."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. The key match anchors on the key tail so the per-user SID segment of HKCU and HKEY_USERS paths does not break it. Zero-result query: proven with a synthetic datatable (positives: Sync-style value launching a Temp VBS through wscript, Btivises-style RunOnce value pointing directly at a profile VBS; negatives: a non-VBS value, a VBS outside the user profile, a Policies Run key, a non-interpreter writer). Logon-script automation can match. False-positive rate against real activity was not measured."
-->

```kql
let InterpreterWriters = dynamic(["wscript.exe", "cscript.exe", "powershell.exe", "pwsh.exe"]);
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryValueSet"
| where InitiatingProcessFileName in~ (InterpreterWriters)
| where RegistryKey has_any ("Run", "RunOnce")
| where RegistryKey matches regex @"(?i)\\software\\(?:wow6432node\\)?microsoft\\windows\\currentversion\\run(?:once)?$"
| where RegistryValueData has "vbs"
| where RegistryValueData matches regex @'(?i)(?:[a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.vbs(?:["\s]|$)'
| where RegistryValueData has_any ("wscript", "cscript") or RegistryValueData matches regex @'(?i)^\s*"?([a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.vbs(?:["\s]|$)'
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WXW_bNhT9KxdCi8qF6iVb2wEZsixtVsxY22WN0T1EbsFQ1xYXidRIyoqaeL99h_ponKTd1oe9zQ8ydUnej3MPD3UZaVFytBe9qTUZS_j7RUumtShqJp8LT4WotczZkaDasX1UWbNUBdPbZyfSqspHSfRHzbad84WHo4I9zbRnW1nG8zer8HS0T1mLUErGp2nUuG7nlC84jRJKI3nbUJkGu3Iuii1b4_L-bTH5LtVHvFaS3_BKOW_bH9esvUv1FTU5WyalV-y8Mvq9VyXHE_qexMrEu_nkes2hDAvmbcW0v48Ao6-3ofgT9ml0vXamlVfCw-2xNZKdewEMXgM7RPqT4rsVb8UZ_f7MLeXCvRe6pTgNkPeFDaCn0Wf2lMJ3DbC84gv6IY3iAzVJ8XNm6RthOYzjg73GNE8ff_O1NllnmRwAbmvCovDaKJ2ZxoWhrK0FXGukCQCCxdYaDgyymBzc2677BiZHwotQAXJen7m_X3Yr6QchZ4Q4FY8-LPZCyECmLpur-2E40Op-bxFVlcFL9zY5fYdQqU1TvXiYplOEDo6CzS2u7k0e_EO2I94D624wDph3tP9X6b9DwIdpdBD_t0Uop43nsvJt3HN8lnXEgPPfWXqag9DOi7JKkHdlrJ9lCY0rx1GgZrLNouRmkTfnP9adfJ7on5h6bspS6Oyl0p-aPZTS1NqHvdAIWxd8xD3qIB2U4ginRXpHW2qQ0JYShMYcBx04CTpAjn1wDhm6pVV2KGIQrSY3jikAT5VREAWCiAkKiFMnXLXO2ELbuNMzGnqWECvYwoQ19Sof0_pqyChEzJRFxgWwDLurcHyc55ADPGV01nb2k1ZLisOzi6k0zdHNCQEpeubVWjnwCg2EQE3pkGTBQqMIVxcevacPbA1ZnNQpUBMFWz9XvggaPSpuB8A5hOHy8k5PN5sAFBmNyWsmbDajr_9b8KUtWFrG_aZlO9OvlK49u2jv6U4SqSD5qPcnU1uYdqc7A8QnDGFVvgW-JWeqLkfsnwvPK2PDxPF14pgtlbc8Z5lrhVBwdhrNd588_na6s7MbLXB2WOKkMUDL-jsLS6JDGlBR13cPScsIkt3t0Bdc6FPIgrcKVXRYWl5CleAjGwKCIaascO10073j8BVBDbrXt6U-KxRu76xvxA3Uw0qXdLbCmHNamp4Ix63PwdozIc8zA1ufJcW_hm8LejIJWZVmvR00-FDOFKi4s2Yd30ktu7cRHYQ0YF-FMtechY7i6kN7jnipgmR1aJ5eDtbwNQBwXwmZQ9U-Lp5lLxQXGVZeRqPUdudnGG7AB3focECiPW9r3iw2fwF1CWPcWwkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a Run or RunOnce value that launches a user-profile VBScript.

---

## Query 4: PowerShell downloader launches msiexec on a user-profile MSI

**Purpose:** Detects `msiexec.exe` started by PowerShell with `/i` or `/package` on an `.msi` under the user profile, where the PowerShell command line contains a URL and a download method, the Agent1934v3 step that downloads and installs the malicious MSI. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1218.007, T1059.001

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "PowerShell download then msiexec install on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "PowerShell downloaded a package and ran msiexec on it from the user profile. Retrieve the MSI and check its hash against the published indicators (Query 7), review the download URL (Query 6) and look for the Python bytecode launch (Query 5). Isolate the device if the installer is not approved."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positive: msiexec /i on a user-profile MSI launched by PowerShell with a download command; negatives: an MSI outside the user profile, a PowerShell command line without a URL, cmd.exe as the parent). Software-deployment scripts that download and install packages can match. False-positive rate against real activity was not measured."
-->

```kql
let PowerShellParents = dynamic(["powershell.exe", "pwsh.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName =~ "msiexec.exe"
| where InitiatingProcessFileName in~ (PowerShellParents)
| where ProcessCommandLine has "msi"
| where ProcessCommandLine matches regex @'(?i)(?:^|\s)/(?:i|package)\s+"?(?:[a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.msi(?:["\s]|$)'
| where InitiatingProcessCommandLine has_any ("http", "https")
| where InitiatingProcessCommandLine has_any ("DownloadString", "DownloadFile", "Invoke-WebRequest", "iwr", "curl", "wget", "Start-BitsTransfer")
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bNhD-KwdhRa1NceJ2bdcMWZY1HWagGbLEwx4it2Cos8WFIjXyZMdN0t--O0l2vDUpsPf56XS8O5LfffzON4lTFSb7yalfYjgv0Voo_NJZrwoMYFXjdIkRqmjwGjV4BwqaiGGnDn5mLMLJ-TjJkr8aDKsJXhOXskhwX-5UBXQU4QCKFe9l9OAiT2pZjrI85LJ5kgH7lrHsvqbp97k7xoXReBq8xhjfLqRG7m5hWWJAMG6OkYx3H8hUOEjhB1BzPxiV6X3MkZaAyapGODjg-n2pNwEVYZEn95E_8z1-ZRjg4BPH9VftjnIfNHaGjCLeuS-0yTLuEww-u_DWSdY7-6pSrnhnHEKpYrfV9hYPxFWKWvwDzvEafnw6ODTp4HD__W2ex3SXLXNbK32l5piy55s8OWTfhdr5ON3P-SedimLcPhGz79mTzqPqulCk2q_04j2fJA957qZf5_mQTyaFxBent1-lT78AxL_u9UG5FQzypCSqu86KFfMk_e81jnsqnlPg2K7a2if4d56xW_gr3PkDL8-QiRipc5tl6AzdBNtZyzn2i-ekAu38ZChOgnJxhuEfBzTRecKqptWgI-K4aFcZwT9RE0yYdpFUVWdwhrUPNC4yWEeuLWFHtmFX9kB_Nz5J2iaoMNdIzqO0y74I4gOrR1r7xpHk8oMNjcVjjDqYWjbjZ3uMxDfbPHXhP0RBCQu4XG29aFgaKmHXgA-w27OvFQYHwhtonEgHldgKBfSky3pkxb9VS3dnBiud196RMi6yxvx-9g7ErzZyBBVS6RknqXA05zc2ev3828VzPiTW7FS0CY1tKhciZW1sEypljTa-iSJYQzgCbZEPHDA2lrjd8BGDh-CXccjoKIuBJobsI9IoJd1GFPuNBIObm_vW392tK_0P9GNAz4K8WKdXY3diXEMYk_2Xe1liHGFYKPuLbwK7RsO9HspzXGAwtGIcKyxMU60xfsOqPvdBFt4yqk0LdpZUhgJOUJfOiDQk-xfJZPRs9N1wb-8VL09Gey9esz1KpvwmUEBCRrXohkd8ZDAKWut-CACsINsT0hDMgq8-68yQtYKFjG_QLjE-bTYLvL7ipCjKV_Igk85QG1I3l9bwnBSMC6MV-RBh8JsMW3iVZozqwuCyDd10Txrah7xM2w2s91cw8x1VTlfcXMdEYxL6AvsRv854kQ5hHL1lMLuqLZvBzNqvvtF8I-4jCyTwCAl-gYW0knnCfTnGmRHlacG7uOm9MoUZyxOlS6bfJnjMIo624MibZC2e7QPpzTsmQjyKEflvBYUG76Z3fwMq9rf0sQgAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is `msiexec` installing a user-profile MSI that PowerShell just downloaded.

---

## Query 5: VBScript launches Python bytecode from the user profile

**Purpose:** Detects `python.exe`, `pythonw.exe` or `python3.exe` started by `wscript.exe` or `cscript.exe` with a `.pyc` file under the user profile on its command line, where the script host's command line names a user-profile `.vbs`, the `wold.vbs` launch of the PeterPoll bytecode (`python314.pyc`). A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1059.005, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "VBScript launched Python bytecode on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceId
recommendedActions: "A user-profile VBScript launched Python with a bytecode file. Retrieve the .pyc and the launcher script, hash them (compare with Query 7), review outbound connections from the Python process (Query 6) and the Run-key persistence (Query 3). Isolate the device if the activity is not an approved application."
adaptation_notes: "Single table with a let list, scheduled 1H. Hunting form uses Timestamp > ago(30d); the detection form uses ingestion_time(). Perception's logic was kept unchanged and no flagged re-test was required. Zero-result query: proven with a synthetic datatable (positive: wscript running a user-profile VBS that starts python with a user-profile .pyc; negatives: Explorer as the parent, a .py instead of a .pyc, a VBS outside the user profile). Python launched from non-script-host parents is not covered. False-positive rate against real activity was not measured."
-->

```kql
let PythonHosts = dynamic(["python.exe", "pythonw.exe", "python3.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where FileName in~ (PythonHosts)
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe")
| where ProcessCommandLine has "pyc" and InitiatingProcessCommandLine has "vbs"
| where ProcessCommandLine matches regex @'(?i)(?:[a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.pyc(?:["\s]|$)'
| where InitiatingProcessCommandLine matches regex @'(?i)(?:[a-z]:\\users\\|%userprofile%\\|%appdata%\\)[^"\r\n]*\.vbs(?:["\s]|$)'
| where isnotempty(DeviceId)
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, AccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W32_bNhD-Vw7CikiDYjjommIZsi5rWtTAOnitsRfLGxjpHHGTSI2k7KiO-7fvo37EypL0ZcCe5ifqeLw7ft_dR-8CJUoOzoJff_yYGlk5KkSt0pwtzRuXa0VXjeNUZ0xro0tyOVNt2VBl9FoWHMTBXzWbZsE3DlEKdv25d9o6S-eUNUgg03CZBFW7MeEbToKYhu_tPw3PO8Mq-i5Rl7yRKc-NTtnaNxtWzibqlrY5Gyaprtk6qdXvTpYcRvQ9iWsdnuTRweci9Q6LpmI6P0eKPtRrw8JxlgQHz7e4zc_AAmE_Uzi6xCjaTEknhUPiPs79Q0mwtS2IhyulY8Mo0lCHLkuhsp-kYsqFbTFIk4Bge5jsofPmyo6v8IhfKVxLpuFrvqEfjsJXMgpfnS3F8afVWYKfJ9P6xe0zv-xpfdZZRFVlwon2K1r-hlyJSRK1-jpJJijUB_I2u7r9Kjr6Akz_TUVA46mKpFXacVm5Juxaapa1ZCD4H5w6WqCBrBNlFdMHrrRxsyymwXNYeaLjuz7BShcZm7lwefwI9Hc2H2Dcdr4fpT__ZDfFX0QwRlOnulbOu2L-TF3wJXd9htiYwkvGyGL6DgMX02jYSBsajRrh4gbDgEmnUf96r1H30la6nAR53skTQrXC7R8IAkEyJHKnXcFUtBV3LHjfLiLlmKyj-17klcgihQ93PITzrMbtyS3g9l-9QpFet-Y5LmvmuigOShX2tzv5xlcbTeiC0oKFQs_ZunDoBvrERpPRWzsBgqJg4xbSFY8JYfZACLHe7Q4tsd8PIf5n4d-wsDaMp0SlzUy9l6p2bIOz02kcSIXQG1G807WB6WQy7eH-yBs20jXAuuRM1uXAw2to-7U2fuPNDad1S0gclNIZXnCaK4lECLUMFifTF99OptMX2B7Wp8EKQ8UeFAa4WfeEwD24uA_Kk53Sk3R4OeE9gbA4I1Fyi1dLoMfcf_TnTU9L7NU99zslhSijEqYn_hf_1NLLKAaGG8lb0rW7ghRkoFAp7go9PNR9OVUnIRR2x0-ju8QfanX8JzdUQXGldQCfB6_nIGxmdQEoW9es7XeSHd0CqTaA3pMIZUVAgjIbvQEIWBQybXXO04o3G46XvJZe01ogl7ve6t9l4PpepDla7855lr2VXGTw3AWDCLcD1S_3aAp7YS3jL4czNe9X-78BDIBONMgIAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a VBScript starting Python with a bytecode file from the user profile.

---

## Query 6: Communication with Agent1934 infrastructure

**Purpose:** Finds connections to the published actor-controlled and Cloudflare Workers domains from any process, and connections to the two compromised delivery sites only from script hosts, installers and Python (ordinary browsing of those sites is not matched). Adapted from the source's own hunting query. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1071.001, T1105, T1102.001, T1583.001, T1584.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Indicator sweep (domain list match) rather than a behavioral rule; use a threat-intelligence indicator feed for continuous matching. Hunting form uses Timestamp > ago(30d) as the first filter and adds ReportId to the projection; the source query's logic is otherwise unchanged. Zero-result query: proven with a synthetic datatable (positives: a browser connecting to an actor domain, a script host connecting to a compromised site; negatives: a browser connecting to a compromised site, a script host connecting to an unrelated host). Domains come from the Perception Threat Intelligence report's Indicators section and were not re-checked against the public article. Domains rotate; refresh from current threat intelligence."
-->

```kql
let actorDomains = dynamic(["monitor.corp-relay-01.com", "assets-static-cdn.com", "aurora-edge-cdn.com",
     "async.corp-relay-02.com", "send.media-static-cdn.com", "event-bus-gw.net", "theoriesged.net",
     "receive.receive-sync-gw.com", "share.data-sync-gw.com", "crystal-edge-cdn.com", "networksmanager.net",
     "broken-art-8e37.areshttps.workers.dev", "dawn-brook-a112.areshttps.workers.dev",
     "young-glade-84b7.blowwwx.workers.dev", "tiny-glade-1536.areshttps.workers.dev",
     "green-feather-99ac.blowwwx.workers.dev", "polished-firefly-a1d3.blowwwx.workers.dev",
     "raspy-star-928d.mh2lj.workers.dev"]);
let compromisedSites = dynamic(["ospartizanskidom.edu.rs", "mayger.ua"]);
let scriptHosts = dynamic(["powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "python.exe", "pythonw.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has_any (actorDomains)
     or (RemoteUrl has_any (compromisedSites) and InitiatingProcessFileName in~ (scriptHosts))
| project Timestamp, ReportId, DeviceId, DeviceName, RemoteUrl, RemoteIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is a connection to actor infrastructure, or a script host or installer fetching from a compromised delivery site; review the initiating command line and the follow-on file and registry activity.

---

## Query 7: Published Agent1934 file hashes, artifact names and deployment folder

**Purpose:** Retrospective sweep for the published SHA-256 hashes (as file hashes and as initiating-process hashes), the SteamRock and PeterPoll file names (`Sync.vbs`, `wold.vbs`, `Btivises.zip`, `python314.pyc` and the first-stage examples), the `Btivises` deployment folder, and Run-key values named `Btivises` or pointing at `Sync.vbs` or `wold.vbs`. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1105, T1547.001

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Indicator sweep over three tables (union), not a deployable rule; use a threat-intelligence indicator feed for continuous matching. Hunting form uses Timestamp > ago(30d). Zero-result query: proven with a synthetic datatable (positives: an upper-case listed hash on a file, an artifact name, a file in the Btivises folder, an initiating-process hash, a Btivises registry value; negatives: unrelated files, hashes and registry values). Hashes are matched case-insensitively and come from the Perception Threat Intelligence report's Indicators section; they were not re-checked against the public article. File names are corroboration, not proof, and the Python embeddable ZIP name is intentionally not swept. Indicators rotate; refresh from current threat intelligence."
-->

```kql
let FileHashes = dynamic(["dc9a4953211b0c7ea50d7ac07d84d17c3ce5a048c2b24b4b5c09a1ed002e0637","951fc0d7e2af0a92e89124c7fe8f09a6214965c30c13f4485ee83f4fbb90e917","92dd4cb1144e97a27942eb85ffe7cd7b1053971694dc1a788a6dcbcbd47871bd","495752017b677a357eb746c362e4edb01f34841e72d59d8584ea0a3fb91691de","a80648591543212ef3bf3536d331793a284ab60b3704ec58fe786cc534a515e2","2118b1b7d91cf3f8dae213e3e6217ae5cd4ca3ab07fc75065030c8e3a9b52e70","b2e04a96976fcbd8745d4747d2379296d6abbc6f485f49fc94f72ca9413f2629","cb2bc34d58801752a783a980893af05c087f69d65c89b4feef97bc6321ee4ca9","7cb3e796c623b792dabc8f88bad8046592a37a5278b2b17cf89df511f9feb524","24ad42ecf7f887240517961f784304edd193bb445c514e2e5a1203515813770e","54929a1bf35f0baf790ab04b7037be53a5269a9852b5a41072ec1fac065892ab","7105edb44e6c08ecf570cee63373723438e869948f59f0bb331a5d23951503bf"]);
let ArtifactNames = dynamic(["Sync.vbs","wold.vbs","Btivises.zip","python314.pyc","wsgd.vbs","sagg.vbs","Qflsb.vbs","wlod.vbs","xdox.vbs","vsog.vbs","wlog.vbs","Qocvh.vbs","Qucxt.vbs","Qjzuh.vbs"]);
union
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (FileHashes) or FileName in~ (ArtifactNames) or FolderPath has "Btivises"
 | project Timestamp, ReportId = tostring(ReportId), Source = "DeviceFileEvents", DeviceId, DeviceName, Artifact = FileName, Detail = FolderPath),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (FileHashes) or InitiatingProcessSHA256 in~ (FileHashes) or FileName in~ (ArtifactNames) or ProcessCommandLine has_any ("Btivises", "Sync.vbs", "wold.vbs", "python314.pyc")
 | project Timestamp, ReportId = tostring(ReportId), Source = "DeviceProcessEvents", DeviceId, DeviceName, Artifact = FileName, Detail = ProcessCommandLine),
(DeviceRegistryEvents
 | where Timestamp > ago(30d)
 | where RegistryValueName =~ "Btivises" or RegistryValueData has_any ("Btivises", "Sync.vbs", "wold.vbs")
 | project Timestamp, ReportId = tostring(ReportId), Source = "DeviceRegistryEvents", DeviceId, DeviceName, Artifact = RegistryValueName, Detail = RegistryValueData)
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is a published hash, artifact name, deployment-folder file or Run value; confirm with the file's hash and execution chain before escalating.

---

## General Tuning Notes

1. **IOC refresh.** The published domains, hashes and file names rotate and the source marks some lists as observations rather than complete. Queries 6 and 7 are retrospective; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend the sweep to Sentinel Data Lake for lookbacks beyond 30 days. The Ethereum contract addresses cannot be queried in endpoint telemetry; match them in proxy or network inspection that records RPC request bodies.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` as the hunting time filter. Perception authored its source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Behavioral rules are generic.** Queries 1 to 5 describe VBScript, Run-key, Startup-folder, MSI and Python-bytecode behavior that is not unique to this actor. Correlate on the same device and account: ClickFix PowerShell (Queries 1 and 4) → Startup or Run persistence (Queries 2 and 3) → Python bytecode launch (Query 5) → actor connections (Query 6).
4. **Thresholds and logic versus Perception.** Queries 1 to 5 follow Perception's detection logic; only the time predicate, the row order and the comment on the exclusion-free form changed. Query 6 is the source's own query with `ReportId` added to the projection; Query 7 is built from the source's published hashes, names and paths.
5. **Sensor-dependent paths.** Startup-folder file creation (Queries 1 and 2) and the per-user Run-key paths (Query 3) depend on telemetry that must be confirmed on your devices; they were proven with synthetic datatables.
6. **CD-readiness summary.** Queries 1 to 5 are `cd_ready: true`, scheduled `1H` because each uses a `let` statement (none is NRT). Queries 6 and 7 are `cd_ready: false` (indicator sweeps). Predicate logic for every query was proven with a synthetic datatable positive/negative; false-positive rates against real activity were not measured.
7. **Deferred behaviors (candidates for a later extension).** Perception's installer-ancestry rule that links `msiexec` through one intermediary to Python bytecode, its origin-matched script-host payload-transfer join (network connection plus file creation with a matching origin URL), and its downloader-to-Run-key ordering join. All three are multi-branch process-ancestry correlations that add heavy joins for behaviors Queries 1 to 7 already cover in simpler single-event form. Also not covered: the ClickFix `RunMRU` command record, hidden-window launcher content (needs AMSI or collected script content), Base64/XOR bytecode analysis, and WordPress-side integrity checks.

---

## References

- Microsoft Threat Intelligence — *Activity Profile: Seashell Blizzard continues its Agent1934 (ClickFix) malware-delivery campaign* (Defender TI catalog; public URL and publication date not supplied with the source record)
- MITRE ATT&CK — [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/), [T1204.004 Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/), [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1059.005 Visual Basic](https://attack.mitre.org/techniques/T1059/005/), [T1059.006 Python](https://attack.mitre.org/techniques/T1059/006/), [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/), [T1218.007 Msiexec](https://attack.mitre.org/techniques/T1218/007/), [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1102.001 Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/), [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/)
- Companion files: [`queries/threat-intelligence/2026-12/storm_2838_clickfix_modelorat_ransomware_affiliate.md`](storm_2838_clickfix_modelorat_ransomware_affiliate.md), [`queries/threat-intelligence/2026-09/teams_helpdesk_impersonation_nodejs_implant.md`](../2026-09/teams_helpdesk_impersonation_nodejs_implant.md), [`queries/threat-intelligence/2026-09/counterfeit_installers_fake_download_sites.md`](../2026-09/counterfeit_installers_fake_download_sites.md)
