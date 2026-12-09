# LiteLLM 1.107.0 Supply Chain Compromise (PRIVCOLLECT) — Threat Hunts

**Created:** 2026-12-09  
**Source date:** 2026-10-22  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceImageLoadEvents, DeviceTvmSoftwareVulnerabilities, CloudProcessEvents  
**Keywords:** LiteLLM, 1.107.0, PRIVCOLLECT, PyPI, supply chain, Python startup hooks, cook.pth, cook.py, sitecustomize.py, usercustomize.py, site-packages, credential stealer, litellm.dev, healthcheck, raw.githubusercontent.com, letters9813, dead drop, PRIVCOLLECT_ACTIVE, .pc_e_, openssl pkeyutl, AES-256-CBC, RSA OAEP, LiteLLM_CredentialsTable, LiteLLM_ProxyModelTable, query_raw, cloud instance metadata, 169.254.169.254, CI/CD, container image  
**MITRE:** T1195.002, T1195.001, T1546.018, T1059.006, T1552.005, T1552.001, T1213.006, T1560, T1020, T1074.001, T1082, T1016, T1102.001, T1105  
**Domains:** endpoint, cloud  
**Timeframe:** Last 30 days (configurable; Query 9 uses 7 days)  
**Source:** Microsoft Threat Intelligence — *Inside the LiteLLM 1.107.0 supply chain compromise: Credential theft through Python startup hooks* (Defender TI Activity Profile; catalog entry created and activated 2026-10-22, which is the source date used here — the article's own publication date and URL were not supplied with the source record). Detection logic was derived from Microsoft Perception ("Protect against a threat") Detection Authoring proposals and the profile's own six Advanced Hunting queries, and re-tested in Advanced Hunting.

---

## Threat Overview

On 2026-10-21 a compromised **LiteLLM 1.107.0** release reached PyPI and official container images. The wheels placed `cook.pth`, `cook.py` and `sitecustomize.py` under `litellm-1.107.0.data/purelib/`; installation relocated them into the Python environment's library directory, outside the application directory. `cook.pth` imports a wrapper that decodes an embedded collector (**PRIVCOLLECT**), so the credential stealer runs during normal interpreter start-up — an application does not even need to import LiteLLM, and installing an unrelated dependency in a contaminated environment can trigger it.

PRIVCOLLECT collects developer, CI/CD, cloud-metadata and workload credentials where permissions allow (SSH / GPG / TLS keys, browser data, shell histories, process environments, selected LiteLLM proxy database rows), encrypts the JSON with a fresh AES-256-CBC key wrapped by a 4,096-bit RSA public key, and POSTs a gzip tar envelope to `hxxp://www[.]litellm[.]dev/healthcheck`. A Unix-oriented second path polls a GitHub-hosted dead-drop pointer for remote Python code (second stage unconfirmed). Microsoft observed Windows and macOS endpoint activity matching the recovered collector's discovery, encryption and outbound behavior.

An earlier, unrelated LiteLLM PyPI incident (March 2026) is covered by a companion file; this campaign has different file hashes, infrastructure and a start-up-hook delivery path.

### TTP Summary

| Capability | TTP |
|---|---|
| Persistence / execution | `cook.pth`, `cook.py` or `sitecustomize.py` start-up hook files written into site-packages (T1195.002, T1546.018) — Query 1 |
| Collection | Inline `python -c` program querying LiteLLM proxy credential and model tables (T1213.006) — Query 2 |
| Discovery | Python spawning several system / network discovery tools (T1082, T1016) — Query 3 |
| Credential access | Scripting runtimes or `curl` / `wget` reading cloud instance-metadata credentials (T1552.005) — Query 4 |
| Collection / staging | OpenSSL AES packaging and RSA wrapping in `.pc_e_` staging directories (T1560, T1074.001) — Query 5 |
| Exfiltration / C2 | Connections to `litellm[.]dev` and the GitHub dead-drop pointer (T1020, T1102.001, T1105) — Query 6 |
| Malware | Published start-up file hashes and compromised wheel hashes and file names (T1195.002) — Query 7 |
| Exposure | Defender vulnerability-management exposure check `TVM-2026-0003` (posture, not a verdict) — Query 8 |
| Cloud / containers | OpenSSL public-key encryption with `/tmp/.pc_` staging in container workloads (T1560, T1020) — Query 9 |

### ⚠️ Hunt Pitfalls

| Pitfall | Mitigation |
|---|---|
| **`.pth` and `sitecustomize.py` are legitimate** | Many packages and applications ship `sitecustomize.py`; testing showed only application-bundled and distribution-package copies. Query 1 keys on the published names `cook.pth` / `cook.py`, the wheel's `litellm-1.107.0.data` path, and hook files written by Python or package-manager processes into site-packages. |
| **Package presence is not proof of theft** | A hit on Queries 1 or 7 shows exposure; confirm whether the payload ran (Queries 2 to 6) and rotate reachable credentials from clean systems. |
| **Cloud-metadata access is common for agents and SDKs** | Query 4 excludes known monitoring-agent command-line terms and only matches `curl` / `wget` that request a credential path; Azure CLI, SDKs and bootstrap scripts that call the metadata service from Python will still match and need per-estate tuning (`cd_ready: false`). |
| **`CloudProcessEvents` is very large** | A 30-day scan timed out in testing; Query 9 uses a 7-day window. Run longer lookbacks in the Sentinel Data Lake if container process events are retained there. |
| **Hash and file-name sweeps depend on telemetry coverage** | Query 7 relies on `SHA256` being present on file events; in testing about two thirds of file-creation events carried a hash. Generic file names (`cook.py`, `sitecustomize.py`) are contextual and not matched on their own outside a start-up path. |
| **Microsoft's own narrative and query disagree on the start-up hash count** | The source text says four hashes while its query lists six; Query 7 uses all six start-up hashes plus the seven wheel hashes. |
| **IOCs rot** | Operators rotate infrastructure; Queries 6 and 7 are retrospective sweeps, not durable controls. |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Python start-up hook files written to site-packages](#query-1-python-start-up-hook-files-written-to-site-packages) | Investigation | `DeviceFileEvents` |
| 2 | [Inline Python program that reads LiteLLM proxy credential tables](#query-2-inline-python-program-that-reads-litellm-proxy-credential-tables) | Investigation | `DeviceProcessEvents` |
| 3 | [Python spawns several discovery tools in a short window](#query-3-python-spawns-several-discovery-tools-in-a-short-window) | Investigation | `DeviceProcessEvents` |
| 4 | [Scripting runtime or downloader reads the cloud instance-metadata s...](#query-4-scripting-runtime-or-downloader-reads-the-cloud-instance-metadata-service) | Investigation | `DeviceNetworkEvents` |
| 5 | [OpenSSL collector staging with the .pc_e_ prefix](#query-5-openssl-collector-staging-with-the-pce-prefix) | Investigation | `DeviceProcessEvents` |
| 6 | [Published indicator sweep — collector domain and dead-drop pointer](#query-6-published-indicator-sweep--collector-domain-and-dead-drop-pointer) | Investigation | `DeviceNetworkEvents` |
| 7 | [Published indicator sweep — start-up file and wheel hashes](#query-7-published-indicator-sweep--start-up-file-and-wheel-hashes) | Investigation | `DeviceFileEvents` + multi |
| 8 | [Defender exposure check for the compromised release (TVM-2026-0003)](#query-8-defender-exposure-check-for-the-compromised-release-tvm-2026-0003) | Investigation | `DeviceTvmSoftwareVulnerabilities` |
| 9 | [OpenSSL public-key encryption with /tmp/.pc_ staging in container w...](#query-9-openssl-public-key-encryption-with-tmppc-staging-in-container-workloads) | Investigation | `CloudProcessEvents` |


## IOC Reference

> Published indicators from the Microsoft Threat Intelligence Activity Profile, transcribed from the Perception Threat Intelligence report for the catalog record; the public article URL was not supplied, so values were not re-checked against a public page. Values are defanged below; Queries 6 and 7 use plain forms. Indicators rotate — refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table.

| Type | Value | Context |
|---|---|---|
| Domain | `www[.]litellm[.]dev` | Exfiltration domain |
| URL | `hxxp://www[.]litellm[.]dev/healthcheck` | Encrypted collection upload endpoint |
| URL | `hxxps://raw[.]githubusercontent[.]com/letters9813/pythonclient-test/main/domain.txt` | Abused C2 dead-drop resource (exact path, not the whole shared service) |
| SHA-256 | `9dd0a3926f96a37eb86cf1ee2310d9be93139cc4ebef3ef9e2efe9531390be25` | `cook.py`, variant |
| SHA-256 | `03ac2a8b752605d1d7710979c17ff18b03dd978203ba23ba97fd8ce3d6f897ea` | `cook.py`, Windows wheel variant |
| SHA-256 | `34bef04fe88ac9d0aae0475630b1738681d15b94f233ac8aa46eacf5968305fa` | `sitecustomize.py`, variant |
| SHA-256 | `b6122440d0d9cb1eb1ade9933f49214da8c31288de7710c076c2680dfa528465` | `sitecustomize.py`, Windows wheel variant |
| SHA-256 | `7f191632e7320705d154b85204f1ae546b543acbd7e8861229b76f5042b92bdb` | `cook.pth` |
| SHA-256 | `84dc8c82c0a4a4a62552ef826b49fcc86d1a5c4a5d0f2c06665723f93d129d7d` | `cook.pth`, variant |
| SHA-256 | `7598727f209d717041db37f7dca271d3a7d328a279890e0e1d55375729aeb86d` | `litellm-1.107.0-cp310-abi3-macosx_10_12_x86_64.whl` |
| SHA-256 | `0aaf7ba346d41ef2f40390436738b001180d5a1c03aa093f121078a9969d9a1a` | `litellm-1.107.0-cp310-abi3-macosx_11_0_arm64.whl` |
| SHA-256 | `668169d35b87bf51324080390b1b1c5ab12bd335cfe5f1a99e3689abd5e02ae6` | `litellm-1.107.0-cp310-abi3-manylinux_2_28_aarch64.whl` |
| SHA-256 | `462d0c9f67ca522d9e0e4acd245e90b36ce0d5353604a66bb7c43a1ec4a6fcf7` | `litellm-1.107.0-cp310-abi3-manylinux_2_28_x86_64.whl` |
| SHA-256 | `c2e32d0ce2548aa662c18bf5001911a79fe5b30cf8357132275add02fdcde054` | `litellm-1.107.0-cp310-abi3-musllinux_1_2_aarch64.whl` |
| SHA-256 | `1bbce8caa94f01c0aaa0b7ddae51553a8a32e1ce53d96d44fe583272aff7ad00` | `litellm-1.107.0-cp310-abi3-musllinux_1_2_x86_64.whl` |
| SHA-256 | `12d4ccc5c6f8d35cf4f2cf233b7f3e418e863e657d81ff5f5fc9e210005b9484` | `litellm-1.107.0-cp310-abi3-win_amd64.whl` |
| File path | `/tmp/remote_code_loader.lock` | Exclusive remote-loader lock |
| File path | `/tmp/.pc_once_72129118c59f5636c0bb` | Marker attempted after an HTTP-200 upload |
| Package path | `litellm-1.107.0.data/purelib/` | Compromised wheel start-up-file placement |
| Directory prefix | `.pc_e_` | Contextual OpenSSL staging prefix |
| Environment variable | `PRIVCOLLECT_ACTIVE` | Collector duplicate-suppression flag |
| Filename | `cook.pth`, `cook.py`, `sitecustomize.py` | Contextual start-up files; use hashes, content and placement |
| Archive members | `data.bin`, `key.bin`, `hdr.json` | Generic names in the encrypted envelope (not standalone indicators) |
| Repository identifier | `Berri-AI/litellm` | Maintainer-reported lookalike release source |
| URI path | `/codepy` | Conditional second-stage request path; no resolved host supplied |

---

## Query 1: Python start-up hook files written to site-packages

**Purpose:** Detects the delivery mechanism: the published file names `cook.pth` / `cook.py`, anything written under the `litellm-1.107.0.data` wheel path, or a `sitecustomize.py` / `usercustomize.py` written into `site-packages` / `dist-packages` by a Python or package-manager process (pip, poetry, conda, uv). A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1195.002, T1546.018

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Python start-up hook file {{FileName}} written by {{InitiatingProcessFileName}} on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Python start-up hook file was written into an interpreter's library directory. Identify the package that installed it (pip / poetry / conda / uv log), hash the file and compare with the published hashes (Query 7), and check whether the interpreter has started since. If malicious, isolate the device, rebuild the environment and rotate reachable credentials from a clean system."
adaptation_notes: "Single table; scheduled 1H because the query uses let statements. Hunting form uses Timestamp > ago(30d). Simplified versus Perception's CAND-001, which joined hook writes to Python and installer process lineage within an hour; that join added no precision once the writer is restricted to Python and installer processes. Telemetry baseline: no .pth file writes at all in 30 days and sitecustomize.py writes only by distribution-package and application-install processes outside site-packages, so those writers are excluded by design. Live result was zero; a synthetic datatable positive/negative proved the predicate (cook.pth by any writer, the wheel data path and a pip-written sitecustomize.py match; dpkg, svchost, non-Python writers and deletions do not). A legitimate package that ships a sitecustomize.py through pip will match; review before promoting."
-->

```kql
let StartupHookNames = dynamic(["sitecustomize.py","usercustomize.py"]);
let CompromisedNames = dynamic(["cook.pth","cook.py"]);
let PythonWriters = dynamic(["python","python.exe","python3","python3.exe","pythonw.exe","platform-python","pip","pip.exe","pip3","pip3.exe","poetry","poetry.exe","conda","conda.exe","uv","uv.exe"]);
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in~ ("FileCreated","FileModified","FileRenamed")
| where FileName in~ (CompromisedNames) or FolderPath has "litellm-1.107.0.data" or (FileName in~ (StartupHookNames) and FolderPath has_any ("site-packages","dist-packages") and InitiatingProcessFileName in~ (PythonWriters))
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WTW_jNhD9KwNdagOKau822TZFCxhJgwRoFunGQA9xsGCkccSGIlWSslfrur-9j5Q_ZCPpqceeRA6Hj8P3ZoZaJVpUnJwnd60vjSbnhfUnTU2lMS80l4odLa30njV5Q056PqlF_iKe2SVp8mfDtp3yFw8ExZ7uw_amvsbmj8B19BMVLU6Q-eBhloTdeeO8qeRXzup2lqSzpHFsD42Pwx9nOqBdmKq2sDsuXkHLcUhW-zKidJP-5u5CvyN2tkc767gU93XDjL9wb_q-Pz5aW-7nSvi5sdVJH07W2-_eT9bvd4O91bC3bW-4W8mNLsR-tLM3i82ns8SLXvJC5nwFmX5ZsPZupv-iZcmWSWoo5KXRn72seDCkn0k8m8G4HO59JnlwmLZ1cP-bBrMkIF1YFp6LeFiY35pCzmXP8IlDzmDegwr2oFEHdCzckIylK6MKtnfCl1QKR7NEQRqlqpNxNh59yEZZITzuHVwHh3DHWTUkoYsjvM9Ct-EGBxkaQy6k8z1Lt_lGSy-FB0t31uTs3OGJB8kzjPfEhf7g3NMUdKJKqjqlT1wb62-KlDod9qOAlPb4TXcEpb24U7q_nrw7PUvfDueVJZBb4Qq_Sv3a6iTPTaN92Iv6tI3iS3a5lXUIBVV6yahB78iXTAUruUABU8V5KbR01Xm0182Tkq7kIjYA0rH2tuVG326GbQomwRPO3rWIRuNqEeM1cUOusKI6Xh0yCzruCAA_7gc7bKmPGxC8D8SlpxaYm04G_I39BHThY4OEgSIaoBJT6soupVhlKTWLYUYTyhULTZZdozxJR1_ZGrJm6TLQKRRbP5Ve_WvHpNVqK996vQsfsa1Wb-oMR2CtVvv0Wa-3B_4v4H8m4Nwyniydtzf6VurG4xE7PxulCUJjuxDq2jQWpnE22nB_z-BX-hbEl_K53EpygQ75bGww36FD4A4ADQVXSW95CjW0xEGAekim4_EPp9lo9A7L0_Hpd2fZaPx98oji5BylzGC86DoF3JMJvZ1XS-EOyRTxy7a2SAr7jYNoT1YgHwoJcI8AM7op8DDIedslRkcoxgLkaJyhFLJE-kgp5Og4jSkCUoOaC1LmeZiGHltGjBhK6KGIvhbo_Uvpy6O0C86Qc_Bb-D-gD8O021By_hJyCM5dkvWij49CvDT2Owk6EfucKqFkLk3jUohp8OTyJvNDnaTQ-amRqog21gtpjQajPh5njQ_ueM5QHE8IOrccyRDK0RzvE3KtyxbXQsAqJEhY9u0lz2Wo1CjJw2pjDY0cCt0CDr1353xTXElWBTxXybVxXesNdbqt5GSNBHMT5xi_Sd42vH5c_wPhLrkYeAkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a start-up hook file in a Python library directory; compare `SHA256` with the published hashes and identify the installing package.

---

## Query 2: Inline Python program that reads LiteLLM proxy credential tables

**Purpose:** Detects PRIVCOLLECT's conditional database collection: a `python -c` command that references the LiteLLM credential or model tables, the raw query API, JSON serialization and output suppression (`os.devnull` with `os.dup2`). Raw command arguments are not projected because they can contain database secrets. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1213.006, T1059.006

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Collection"
title: "Inline Python read LiteLLM credential tables on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Python one-liner referenced LiteLLM proxy credential or model tables together with output suppression. Treat the LiteLLM database credentials and every stored provider key as exposed: identify the parent process, review start-up hook files (Query 1), rotate stored keys and rebuild the environment."
adaptation_notes: "Single-table row-level query with no let statements, so it can run as NRT. Hunting form uses Timestamp > ago(30d). This is the Microsoft source hunting query 7.3 (identical to Perception's CAND-003 intent) with the broad Perception term lists (select, from, key, user, api) replaced by the source's exact table and API strings. Live result was zero; a synthetic datatable positive/negative proved the predicate (both table variants match; missing output suppression, lower-case table name, a non-Python process and a script argument instead of -c do not). Legitimate exports that reference these tables and use these APIs are the only expected false positives."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName startswith "python" or FileName startswith "platform-python"
| where strlen(ProcessCommandLine) <= 4096
| where ProcessCommandLine contains_cs "-c "
| where (ProcessCommandLine contains_cs "LiteLLM_CredentialsTable" and ProcessCommandLine contains_cs "credential_values") or (ProcessCommandLine contains_cs "LiteLLM_ProxyModelTable" and ProcessCommandLine contains_cs "litellm_params")
| where ProcessCommandLine contains_cs "query_raw"
| where ProcessCommandLine contains_cs "json.dumps(" or ProcessCommandLine contains_cs "json.dump("
| where ProcessCommandLine contains_cs "os.devnull" and ProcessCommandLine contains_cs "os.dup2"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1WUW_bOAz-K4RflgJukO5uA1bcHoJ0w3JIu6wz7mUdAtViYm2y5JOopF6W_z7KjuPuckPbh3u7N4ci-YnfR1LZJkaUmJwnU6OVQZjXVFgDlbMrJ0qgQhA4FNLDTBHOZpfx6K6G3KFEQ0poIHGr0Sdp8ndAV2d4R5zuAtcqx7mzOXr_Zs2u_sZ8h02BDuGt0njFsOBJOPIbRQXcJFUDfZOAdb_y0IKW1pWnnWuf0pPTaAZ7wIktS2HkjCs6gT9ew--jVy9732MnyK0hoYxf5J5xTnO4n3vwYMCem8XkwIrPIitcDAc8DNizuVgLHdDfJCeRhscjz6Mql1aifhKw5nCty0UlWO2I-gSWGrkXTmzuc_Vg1BdvzVCGsvKDVurHRwyeBGT9UOLaBK0fS0aMCNXzFoXb_AvmBJkqkZuwrFK4xso6msoU2u7uv2KrpoemTTuo6NCh8hCRsiamS2FqFItNyqz2x33o0VFMcmS8n44nzwWNF-hzp6pobeaP-PYe5tfTvybvZ7M3k-yZj_VKFT14bKXgwRU-kqA1-7L1HAS0owU8AnlLVLcDlsy6YWz-jYdlcG8NsJRl7L_9PkgbP-4OaPoExvNpCn9-fH8FHh37q29NAY0yNlAVCHyoKsfFRfOglw-a6d-LczKEa87Z3U24VSjjcuEvBGOp0w0l3GIuAtfH9-B9JUyndl-5R74_-SGMIdfIHoweNIHy8A2dBWc3fsj0Co2OMkX6eFHG3fhvbLQkAHtst32P7HZdtv_V-s_UWjrkIkxeT82lMoH4bTofpYkyhI636zsbXGtphPiIa66QalahUKui02ciCFfWRfPkwDgfloocZpgXRjEI5_mUZGfPz34bjkYv-Tg7G7141Xx_5qnEWDgaiXLcxLN7Mu46xxo8jZ3kerXkrx_Zf-gFZFfIVLk93UeSDCGLK-In-fse6p-pRtFIQc1PqGV7hF4ryZm_shDCA95V1qM8B9XELOsmJz8Y_Cs6x3WUcg1rhZv2uT4NFRTWfoWlilcdfGha6uyEvSwxrx0SA7T4Dm-D0rJJjGatnDWxTaKYEZLqC1wqo_YUftrurVldxYG8FHnBPB6cp_KtQi3Zc5u8s56u2j84_RQmO-4GP_Ye-Z8KuYC7z7sfIyEeOAgJAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is Python reading LiteLLM proxy credential data with output suppression; treat stored credentials as exposed.

---

## Query 3: Python spawns several discovery tools in a short window

**Purpose:** Detects the Windows discovery pattern Microsoft observed from the collector: a single Python process starting three or more of `systeminfo`, `ipconfig`, `route`, `arp` and `netstat` within the same 10-minute window. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1082, T1016

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Discovery"
title: "Python process ran {{DistinctTools}} discovery tools on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Python process ran multiple system and network discovery commands in a short period. Review the Python command line and parent, check for start-up hook files (Query 1) and outbound connections to the published infrastructure (Query 6), and isolate the device if the script is unapproved."
adaptation_notes: "Aggregation over a 10-minute bin; scheduled 1H. Hunting form uses Timestamp > ago(30d). Not authored by Perception; built from the TI report's observed Windows discovery (systeminfo, ipconfig, route, arp, netstat from Python) with a three-tool threshold. Telemetry baseline: 111 process-creation events with a Python parent existed on 2 devices (children were conhost and python only), none of them a discovery tool, so the live zero is real but weak evidence; a synthetic datatable positive/negative proved the predicate (three tools within a bin match; two tools, three tools spread over 40 minutes and a non-Python parent do not). The threshold of three distinct tools was chosen from the source description, not measured on real activity."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName in~ ("python.exe","pythonw.exe","python","python3","platform-python")
| where FileName in~ ("systeminfo.exe","ipconfig.exe","route.exe","arp.exe","netstat.exe")
| summarize DistinctTools=dcount(tolower(FileName)), Tools=make_set(FileName, 10), ToolRunCount=count(), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine) by DeviceId, InitiatingProcessId, TimeBucket=bin(Timestamp, 10m)
| where DistinctTools >= 3
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine, DistinctTools, Tools, ToolRunCount
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVVS2_bOBD-KwOdbEAx7C0QLAK4QDbeogGaots10ENdBDQ1sthIHC45suK67m_foR6O3aa97HFPojjvb-Yb7hOrKkyuknc7LshCcKqxAQJu0asSMhM0yXEHTFQGMBYUhII8Q2NsRk2SJv_UIl_iI4uXBW6NxneeNIbw5xYth5X9Ck2BHsV4g4EN2Xs2FY7G8BLUhkazYvykc62jwnLnEOZzWCW9qxuPijFbJU-at9awUSxOe51XpsS3UozE-QajVeLaiib4iKskHX6b7_5Pji-6c6k4J19dDPKT5L6PEHaBsTI2p6NX4zTZ3GyOF55qxuOf8u54tsiBFXf_bZRQV5Xy5gvCwghQVvMyoj7PNNWWR0wlNehHQxrjcQqdQqUe8D4gH0UpzKa99H1tb6L5vHMit8pv7iv1OFpKFySDyqXwHp309DZLoetg5-OnED8juiHJ3WZvjMUxrHe9n-jxB9V4GWP_UesH5Pna2NNUZtPqBPIzIODlHF5EmfP0GTXDLyr4L7U8m_VJgel5Wn0XzuEWYvi6xAUG7Y2LQ93SgyXtAFwgfGj5E04o5hQzegt3RnsKlDPQOqDfYga5p6q10lSW4oL8VSSiZFci9NR1XZ4ggPiYt-h7RCAPFQmSlMPTvKYwDGoK7YTGqXAg9UE_lsJvLoTuMWiIMz-bXoipqPbMn8A16BKVBY-hLhlMgC_oSfw1YSLlqxI9Lw2XJ-tlyNGL2X5_huLh8MO2oVbp2MTDYfD6P0Y19ygL1-rdrb1rDUNydTlNE2Olyq0qX1Pt5Wo2mfZY_R1XueGdAFVhZupqAPFGNuqGfBQsBrREVhn2uERdWCOBxNXHZDmb_v6biOQ7u0w-yWSjFjagzTDrFraoJdfwTJMrqcE4gbNDacCiIf9w0iPdcevsfXGSNWUTIfbWYNMi1vvvtaEUKrYOnfLy0qSgC9QPINu769ZF7aAgkhuheoDRX_Ghgtm4tZH2rIWnmXizFrsiZOzaOK5elyYUMiHSVa8C-1pzLd3uXVzGJSqmJpC8FtjaZO2Ygsm73rbjGZtXW-UEEBm32D1JU1qxwNzE9dLi9nHf38ZHT2C8U1omBI_Kt9krg2UmmvvkNQV-273XT7RIDtL9cB1k_ydXkioePh3-BeRJGMDXBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is a Python process running several host and network discovery tools; review its command line and parent.

---

## Query 4: Scripting runtime or downloader reads the cloud instance-metadata service

**Purpose:** Detects credential access through the cloud instance-metadata endpoint (`169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `latest/meta-data`) by Python, Node.js, Ruby, Perl or PHP, or by `curl` / `wget` when the command line requests a credential path, excluding known monitoring-agent command lines. PRIVCOLLECT queries instance metadata for workload credentials. A clean result is zero rows after tuning.  
**Severity:** Medium  
**MITRE:** T1552.005

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Not promoted to a custom detection: reading instance metadata from scripts is routine on cloud VMs (Azure CLI and SDK credential flows, bootstrap and policy scripts), so the signal is too noisy without per-estate allow-listing. Hunting form uses Timestamp > ago(30d). Tuned versus Perception's CAND-002 (readiness requires tuning, 14 measured hits): its broad rule matched a Linux monitoring agent (Ruby) and a cloud-network policy script that runs curl against the instance-metadata endpoint. Scripting runtimes (Python, Node.js, Ruby, Perl, PHP) are kept as-is, but curl and wget now require a credential path in the command line (identity/oauth2/token, iam/security-credentials, service-accounts, latest/api/token) and the omsagent and waagent command-line terms are excluded; after that the live result was zero. A synthetic datatable positive/negative proved the predicate (Python and curl token requests to metadata endpoints match; a plain curl instance-metadata query, an excluded agent command line, a browser, a non-metadata destination and a failed connection do not). Command-line-term exclusions can be spoofed by an attacker; use them for hunting only."
-->

```kql
let MetadataActionTypes = dynamic(["ConnectionRequest", "ConnectionSuccess", "ConnectionFound", "HttpConnectionInspected"]);
let MetadataRemoteIPs = dynamic(["169.254.169.254", "100.100.100.200"]);
let ScriptRuntimes = dynamic(["python", "python.exe", "python3", "python3.exe", "platform-python", "node", "node.exe", "ruby", "ruby.exe", "perl", "perl.exe", "php", "php.exe"]);
let DownloaderTools = dynamic(["curl", "curl.exe", "wget", "wget.exe"]);
let CredentialPathTerms = dynamic(["identity/oauth2/token", "iam/security-credentials", "service-accounts", "latest/api/token"]);
let KnownBenignCommandTerms = dynamic(["omsagent", "waagent"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType in~ (MetadataActionTypes)
| where RemoteIP in (MetadataRemoteIPs) or RemoteUrl has_any ("metadata.google.internal", "latest/meta-data", "computeMetadata")
| where InitiatingProcessFileName in~ (ScriptRuntimes) or (InitiatingProcessFileName in~ (DownloaderTools) and InitiatingProcessCommandLine has_any (CredentialPathTerms))
| where not(InitiatingProcessCommandLine has_any (KnownBenignCommandTerms))
| summarize MetadataRequestCount=count(), RemoteIPsSeen=make_set(RemoteIP, 5), RemoteUrlsSeen=make_set(RemoteUrl, 5), arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessCommandLine) by DeviceId, InitiatingProcessFileName, InitiatingProcessId, TimeBucket=bin(Timestamp, 1h)
| project Timestamp, ReportId, DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine, MetadataRequestCount, RemoteIPsSeen, RemoteUrlsSeen
| order by Timestamp desc
```

**Expected results:** 0 rows after tuning in most estates; Azure CLI and SDK flows on VMs may appear. A hit from an unexpected runtime is a credential-access lead; review the command line and parent.

---

## Query 5: OpenSSL collector staging with the .pc_e_ prefix

**Purpose:** Detects PRIVCOLLECT's hybrid-encryption staging: an `openssl` process whose command line contains the `.pc_e_` staging prefix together with AES-256-CBC packaging (`enc -aes-256-cbc`) or RSA wrapping (`pkeyutl` / `rsautl`). This is Microsoft's source hunting query 7.4. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1560, T1074.001

<!-- cd-metadata
cd_ready: true
schedule: "0"
category: "Collection"
title: "OpenSSL collector staging ({{FileName}}) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "OpenSSL was run with the PRIVCOLLECT staging prefix and an encryption operation. Treat the device as having run the collector: isolate it, review start-up hook files (Query 1) and outbound connections (Query 6), and revoke and rotate every credential reachable from the host from a clean system. Key-bearing arguments are not projected; collect the command line from the device if needed."
adaptation_notes: "Single-table row-level query with no let statements, so it can run as NRT. Hunting form uses Timestamp > ago(30d). Microsoft source hunting query 7.4, with the same logic (Perception's CAND-004 was a noisy archive-and-cleanup correlation with 440 measured hits and is deferred). Telemetry baseline: 355 openssl executions in 30 days, all Azure agent certificate decryption (smime / cms), none with the .pc_e_ prefix. Live result was zero; a synthetic datatable positive/negative proved the predicate (enc, pkeyutl and rsautl with the prefix match; smime decryption, enc without the prefix, the prefix without an encryption operation and another tool do not). Alternate crypto backends used by the collector are not covered."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("openssl", "openssl.exe")
| where ProcessCommandLine contains_cs ".pc_e_"
| where (ProcessCommandLine contains_cs " enc " and ProcessCommandLine contains_cs "-aes-256-cbc") or ProcessCommandLine contains_cs " pkeyutl " or ProcessCommandLine contains_cs " rsautl "
| extend CryptoOperation = iff(ProcessCommandLine contains_cs " enc ", "AES packaging", "RSA wrapping")
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, CryptoOperation, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_bNhT9Kxd6mQPIrjM0CZBiD56TosaSNIuFvdRBQFPXFheJ1C4pO5rn_fZeUpItNEDTvQ8wYIq8n-ecS-4iLQqMLqPPJer5_AakyXOUzhBYJ9ZKr2GrXAYuQxiV8gmfoCRcqZcojv6qkOoEXxy7X-FGSbwnI9Ha6w1qZxf6H9hmSAgfVY53nAaU_hcGi8hwLmvzRRTD4WOEL7iITo5ObaypKQqh0xulkWvTTihtn6Rlx6acRXR0GbzpA6il_-PTtxMMBdrhz2fnQ7mUXBowJm8nKJ-xrlzulz9kT1Y05r4NxhK5sinVpTPMCAmnjIZfQK1WP9ycB3VyPYdSyOfAYLP1MJ_AlkRZhp0AdEnmT-YaElUgs12UMTxgacjN0hgaRo8rT2B8oDL-tsi469V7dKUShjMfP4aZVk7xt163x8dYr458kFeb_XAsP6pyvEIrSZV-N4jQcTsW7h9mf0w_39xcT5OfLGT1klQ6ZHB8xR7PVtmXLANo5eex8DlYScZ6YAPIkPdR7g9BNxzNMIAza-RTaoaF0Q-6mf46PbIAA09PX1NBUX1aYNCp512ri5MRJJmywL9bJclYs3LckjUVSYSs0h4eCIMIF6P3I5iAzJHbIrRV7rzf30gGyGztiDETOZJLlMu_P_KD3a4jZ7_nMjXsdkcV7PddpP_h_2_wrwjZWMt6pm-Vrhza6HIcR0o7pI3IP3HcZiegO8cNknI1Q5upddaBPhUO14b89rRhzsMfR4VyhAnKTCtOwnG-RMnp2fmYj5LT8cX70Xh8Gj3y3KCHl-8ZTCfB1_a0sBUWqNLHS79H5reoe4a41x6zprsNGDc_rCFCGoQDHDgTG-_u4_uDg-4uGSiTc1ugXMzYbRRufTJyw6qEzJhnWLEcLQx-D1CfnoTcpnJLU_GCFaIbGA4m5ydxsOFg5hmbpXE-hQe1BkmY8iOlRM4mQmZimSOsyBShMhaha75ES6itrcNiBL9hPVyiIN-HoHVV-JeOVwjauO5CxfRD11zbaE_OhyQtLmoFGrmY1AvEl-TqK4bXX36Bmi-7djepSz-1t1wtxzkYz9KPCvOULXfRJ677rnnPj-Ma7VlhdmIt8kPtqML94_4rb22wgPcHAAA) — prefilled NRT rule; review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. A hit is OpenSSL packaging data in the PRIVCOLLECT staging layout; treat as a running collector.

---

## Query 6: Published indicator sweep — collector domain and dead-drop pointer

**Purpose:** Retrospective sweep for connections to the PRIVCOLLECT upload host (`www[.]litellm[.]dev` and `litellm[.]dev`, matched on the exact parsed host so look-alike suffix domains are not matched) and to the exact GitHub raw dead-drop path used by the Unix second-stage loader. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1020, T1102.001, T1105

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to published LiteLLM compromise infrastructure from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A device connected to the PRIVCOLLECT upload host or the exact dead-drop pointer. Identify the initiating process, isolate the device, review start-up hook files (Query 1) and collector staging (Query 5), and rotate reachable credentials from a clean system."
adaptation_notes: "Single table; scheduled 1H (the query derives the host with extend and parse_url, so it is not an NRT candidate). Hunting form uses Timestamp > ago(30d). Microsoft source hunting query 7.1 plus the exact dead-drop path from the indicator list; the shared raw.githubusercontent.com service is not matched as a whole. Live result was zero in a 30-day window; a synthetic datatable positive/negative proved the predicate (full URL, bare host, trailing-dot upper-case host and the dead-drop path match; a look-alike suffix domain, the documentation site and a different repository do not). Indicators rotate; extend to more than 30 days in the Sentinel Data Lake for retrospective coverage."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| extend UrlForParsing = iff(RemoteUrl contains "://", RemoteUrl, strcat("http://", RemoteUrl))
| extend RemoteHost = trim_end(@"\.", tolower(tostring(parse_url(UrlForParsing).Host)))
| where RemoteHost in ("www.litellm.dev", "litellm.dev") or RemoteUrl has "raw.githubusercontent.com/letters9813/pythonclient-test"
| project Timestamp, ReportId, DeviceId, DeviceName, ActionType, RemoteUrl, RemoteHost, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VwW7jNhD9FUInG5AVe9st2gAtajibxoCTdVNvL3EQ0NLIYkORKjmy4rr-9z7Ksp00BXrpsTdihnwz897McBcZWVJ0Gc3rlVa-oEwok6lUsnXCN0SVWNYfhqOvRWq1pjSYM1tKZYQ0mchIZoPM2UpUVhkmF8XR7zW57YJeGKhXtFEp3RE31j1_2pBhvzR_iqYgRwi0Js_KmidWJfX64gch17Y3KvrhDgAIEb44fW3dXDqP6-J7ofK8d0-lZYIHSRlGLl4so8uLi2UUi5MvFp4d6ugto4K5-ru7_zrIwXpjPSMCO1U-wdr7cRktl0l4xVbbhlyPccMhj16FfOipdrr3Jr9-EjD6B-xDka-gwRmSaZom0YpJ6zLJaBPgl9EbQ1-A5HONhQzlOdkka8VFvao9uVA3yExSW15oYhDvv_t29NVFteXCmlQrOAcMdlECUqmc_Q3aiQV49izLKhBRWcfTLBYHjc6nOzRELMZpUGaxregNp-dyjufp_HiaAzAWU6NYSQYbc2dT8v5a6Q7znWtiyxJtNFPmn7whpfdPHMk2M5SCZnO1pivyqVNVsKLl7omd9RXKVRvqWjgHoaDMUFuUh56CCxLz--mvk8-z2afJQtSVtjITRRCqB40eksdOFJwgS9vubyyxKCWnYWKsaeHoRYLjtjU6IG-FtvZ5ILV6Ri51nquXbny8kOgOY_mI0m8jdJkdoH5SfFOvBKR_PWiSC1GHEKtte_eLAagn1JcNIO6aRKiEXCLGItUkjXDka43-8-IPclY42_jjVAeAjLxyoYya0U-UgFapyfFCsQ6rYXJiLqRXnRbFDGzMZrdgtkSDlcqHkc6dxIzUKdcoL4dZ7Hbnvtrvj-D_i_afi5Y7wu416XZqbpWpMf7R5TfDOGoX80bqG1s7mEbJsNPgF9qQU7yFAIVaF0dpJpJpbd22lb4d0LHJ0ASQSONOqdjRgtLCKIQD4EO0GA0_DOFajHBIhsNRd_4YPWJEUWVZYqFSdlgqeBKNUUBoiqPClP2bvuiGM8nv_p1ETDPsPJUf6FWntRF2X9gbMZi0GpV17IXgMUjeKGrwU0jHg7pCJPssciwsL3o_h39MjA4Sn3-_oFbA7fwf-3F7wVkO4NhOaSFXGoVBnZCR1P4wB7IT1m89UxkEC27eXlHeptsS87DrrGHzgqdbwGE7ni5Ps2tFOsPNXRS28N3h9z5PWLSH4H7sPeH_xSDS_nH_F3xIyvXlBwAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is contact with published PRIVCOLLECT infrastructure; review the initiating process and assume credential exposure.

---

## Query 7: Published indicator sweep — start-up file and wheel hashes

**Purpose:** Retrospective sweep for the six published start-up file hashes (`cook.pth`, `cook.py`, `sitecustomize.py` variants) and the seven compromised wheel hashes, plus the seven wheel file names, across file, process (including parent-process hash) and image-load events. A clean result is zero rows — the desired outcome.  
**Severity:** High  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Malware"
title: "Published LiteLLM 1.107.0 indicator {{Indicator}} observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file, process or loaded module matched a published LiteLLM 1.107.0 hash or wheel file name. Identify every environment that installed or built from the release, rebuild from verified artifacts, remove start-up hooks and surviving processes, and revoke and rotate reachable credentials from a clean system."
adaptation_notes: "Union across three Device tables; scheduled 1H. Hunting form uses Timestamp > ago(30d). Extends Microsoft's source hunting query 7.2 (six start-up hashes) with the seven wheel hashes and wheel file names from the indicator list. Telemetry baseline: SHA256 was populated on roughly two thirds of file-creation events, so a hash miss does not guarantee absence. Live result was zero in a 30-day window; a synthetic datatable positive/negative proved the predicate (upper-case start-up and wheel hashes, a parent-process hash and a wheel file name match; unrelated hashes and an unrelated wheel do not). Extend to more than 30 days in the Sentinel Data Lake for retrospective coverage."
-->

```kql
let IocSha256 = dynamic(["9dd0a3926f96a37eb86cf1ee2310d9be93139cc4ebef3ef9e2efe9531390be25", "03ac2a8b752605d1d7710979c17ff18b03dd978203ba23ba97fd8ce3d6f897ea", "34bef04fe88ac9d0aae0475630b1738681d15b94f233ac8aa46eacf5968305fa", "b6122440d0d9cb1eb1ade9933f49214da8c31288de7710c076c2680dfa528465", "7f191632e7320705d154b85204f1ae546b543acbd7e8861229b76f5042b92bdb", "84dc8c82c0a4a4a62552ef826b49fcc86d1a5c4a5d0f2c06665723f93d129d7d", "7598727f209d717041db37f7dca271d3a7d328a279890e0e1d55375729aeb86d", "0aaf7ba346d41ef2f40390436738b001180d5a1c03aa093f121078a9969d9a1a", "668169d35b87bf51324080390b1b1c5ab12bd335cfe5f1a99e3689abd5e02ae6", "462d0c9f67ca522d9e0e4acd245e90b36ce0d5353604a66bb7c43a1ec4a6fcf7", "c2e32d0ce2548aa662c18bf5001911a79fe5b30cf8357132275add02fdcde054", "1bbce8caa94f01c0aaa0b7ddae51553a8a32e1ce53d96d44fe583272aff7ad00", "12d4ccc5c6f8d35cf4f2cf233b7f3e418e863e657d81ff5f5fc9e210005b9484"]);
let IocWheels = dynamic(["litellm-1.107.0-cp310-abi3-macosx_10_12_x86_64.whl", "litellm-1.107.0-cp310-abi3-macosx_11_0_arm64.whl", "litellm-1.107.0-cp310-abi3-manylinux_2_28_aarch64.whl", "litellm-1.107.0-cp310-abi3-manylinux_2_28_x86_64.whl", "litellm-1.107.0-cp310-abi3-musllinux_1_2_aarch64.whl", "litellm-1.107.0-cp310-abi3-musllinux_1_2_x86_64.whl", "litellm-1.107.0-cp310-abi3-win_amd64.whl"]);
union
(DeviceFileEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or FileName in~ (IocWheels)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceFileEvents", Indicator=iff(SHA256 in~ (IocSha256), SHA256, FileName), FileName, FolderPath, ProcessCommandLine=InitiatingProcessCommandLine),
(DeviceProcessEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256) or InitiatingProcessSHA256 in~ (IocSha256) or ProcessCommandLine has_any (IocWheels)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceProcessEvents", Indicator=coalesce(iff(SHA256 in~ (IocSha256), SHA256, ""), iff(InitiatingProcessSHA256 in~ (IocSha256), InitiatingProcessSHA256, ""), "wheel file name"), FileName, FolderPath, ProcessCommandLine),
(DeviceImageLoadEvents
 | where Timestamp > ago(30d)
 | where SHA256 in~ (IocSha256)
 | project Timestamp, ReportId, DeviceId, DeviceName, SourceTable="DeviceImageLoadEvents", Indicator=SHA256, FileName, FolderPath, ProcessCommandLine=InitiatingProcessCommandLine)
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1Xa2_cuBX9K4Q-jYHxgA_xtYsUMDZdxICzCDYG-iETDPi49LCrkaaSxvas6_72Xo7Gju3sAk6bfisMGzJ5eXnuOYfU1V3Vug1UP1Qfdr7JwxoiyW3MwY1dT4YbgC1Z7jhlNRlG14-nuy1JuQHi2khu1gANWTtcNVTz6h876PeXcDtitgZGct6Fj2vHpSJvSNzjNjnMPi0rGyN1wnKVrHJCgzcqJAbABaPRerCCCRtCDR6SgGSBQwIryyj1wOWympNlRYUL3BmvJVdURha1ZtRqG5hOiRlPRYxWG06Fdxx_rU7RBBBRJWM1uCmLqHETWicwxgWLuBzQWkslqGdaGGVYZNLbOnGB-xnnagUuJGmVEVSmYxavGOd1TSPiD56BZy6CtUKk2nJWR2eCYNyYCAVkoFoFrgyNyUluanWsSCdmmRIctOBUl5pk7Y3kCI85kLXyskYQPmpEW3a0Xqskac295T76KYupYzDB8EBdjT-KS4n8Ga58bVMIRkXmZKidjDRhkFJKai6SFZFxG3U8YpHWaK4TpzjGNK1Z9EInHYPjmkXhdBTc4LM1lgIFFqUUGjNZV_Q8ZkE6k_ZO1CrWDBJPNUUNa6GQWk8pY8iBdCyglo5akRhnVBtnrbLROnZkV6EKOCCkN9onyQSvqSmJPPMsSOcZVi-EDAkkMmUtCGWs81EC5Q7UlKVWPNJgk9IBWefRIurahchrCZhKqAAIRkihKLKmvNcB2WaAVKkUkp6yBA6i5EEb1ugGpXhAr6EIFLVjTlvE4AUNyQipESnX0qHdeYohApX1lIV5H8AE59BYFMt3WL7XMaLKDHl0xqELWAApokXq0J7SCK65S0m7SOkxC491CEEGdHQs5aNLQzGq13huambAKAEobzQsJYk_Ac8So5QWRxvE8vnkx2V7PKl_K2d5eH5SmzxC02xO2QJ1WdDTsMUjeup8FqcbF7rhdsXoivHVrVErVS9u1s2E7BXr2IquXL959ap23-R2d7viK25WzvVh_Z8t_Raou6GZVjJc-017Plv5DVve5HblNvEh-qDPrs1du2xnb-E6B_gZ796_XkM7DsuW_LPcwD3ghX0Fw4hhqzFvYHZC_kLcVTdj65MnQR_fnZWrOLf_IrPHm_mE4C1fcv6CL4HHuckL0-Jt3_0dwkguMTO-ATbbOfkVtl0_nsc5mTB9eSpZ5uRjt-sDXDrfwJtl9RVuJOH84Q3zJqc0-2Nk8yPi-SO-ky-P-NQ1EfoPblzPyYe-CzAMP3UbVDte5BbenLd5zG5EZr6ePJk_0nmc_N6MfrX7n4d-Da-8UFfo2v-VFM9rfqZG6FwDQ4DZa2RZVssK_y2hr6x3_mfEPCZbVlNPcWgxSmNyGH2t6k-EPd-4K7joXPye0n5PFV4CfKbDS-f_d3bH1qzfNfAWle3ztpSODdqvMPbdsMVK8jUcG72EfhzX-F--JdvHdvB53zd1e2QWuu63xbbAmZ72c1w2QtgNY7fJvwOOkGvXZ4fFnRy6xUNmwGpxxQZZ3OQBnveQc7JtdsOTwBdmwAAXEPVwGJoXKUqtZJbb0OwiVk-2rkc6Tx9mSt5p91z4Pm2QcAIHxhfkjIQGXEt6GHbNSPJAfoe-I313Mzz0vAVKhCH3iLTbjQgcFkgnnpJ-vMxj87xxvkACLi7ek-PN_qSRvrt7FPf-nnR-gP66pGxx5otT7u8fcv9fq--mVeoBP0zasD9v3-M7ecRPlR8UnVe5HVEE17zDw4lDbEGP3H_EPfs87pH4db5aP0jykxvhquvL8HvX3CB2nNnksYdLCOs24yaY5lN1yZiVC0p59RnPHSCMDbQR4lkoamJIdfaCElSy1IqwN13Eg0o2bgxFTfdE2ZfeKmyVlS9oX5DziIzltC_U9fi3vc591yKGERlySF2LJmmaQlJP_C4jmwkFPtDXA5I8ILQeykycZgodKRc8PSZ2YRxKwKYrXnzw2xqNNRzEG3b9db4-6DvVd7ACTvRw3f02fTj23Yhs4ogL63IrkoCiFdgOW9DDnu6o97AfRtgUHcv0uH8LKZe77sDkp7vj6OV-CwddwhovvMfg8_hzhiZi5F31rhvGX6Yv3S8HrrpHHwxniBG_Wcd-B_ef7_8NwNwpphEPAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 rows. Any hit is possession or execution of a published compromised-release file; scope every environment that built from or installed the release.

---

## Query 8: Defender exposure check for the compromised release (TVM-2026-0003)

**Purpose:** Posture check, not a hunt: lists devices that Defender vulnerability management flags with the source's identifier `TVM-2026-0003` (the compromised LiteLLM 1.107.0 release). A match shows potential exposure only — not exploitation or completed theft. A clean result is zero rows.  
**Severity:** Medium  
**MITRE:** T1195.002

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Posture exposure query; not suited to a custom detection (state-based inventory, not an event). Microsoft source hunting query 7.5, unchanged apart from a projection. Live result was zero matches against a populated vulnerability table; a synthetic datatable positive/negative proved the identifier match. The identifier is a Defender vulnerability / posture ID, not a CVE; a zero can also mean the identifier has not been published to this tenant yet."
-->

```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "TVM-2026-0003"
| project DeviceId, DeviceName, OSPlatform, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```

**Expected results:** 0 rows when no inventoried software is flagged. A hit identifies devices with potential exposure; follow up with Queries 1 and 7 for evidence of installation.

---

## Query 9: OpenSSL public-key encryption with /tmp/.pc_ staging in container workloads

**Purpose:** Detects PRIVCOLLECT's key-wrapping step in container workloads: `openssl pkeyutl -encrypt -pubin` run from a runner, application or temporary working directory with a `/tmp/.pc_` path in the command line. This is Microsoft's source hunting query 7.6. A clean result is zero rows.  
**Severity:** High  
**MITRE:** T1560, T1020

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Not promoted to a custom detection: CloudProcessEvents is a very large container-telemetry table (about 32 million rows in 7 days in the tested estate) and a 30-day scan timed out, so the hunting window is 7 days and the table's suitability for custom-detection scheduling was not confirmed. Microsoft source hunting query 7.6, with the same predicate. Telemetry baseline: container openssl executions exist (hundreds per day, working directory /) but none used pkeyutl. Live result over 7 days was zero; a synthetic datatable positive/negative proved the predicate (pkeyutl encrypt with a /tmp/.pc_ path from a temporary directory matches; a root working directory, a missing prefix and another tool do not)."
-->

```kql
CloudProcessEvents
| where Timestamp > ago(7d)
| where ProcessName == 'openssl' and ProcessCurrentWorkingDirectory has_any ('/runner/','/app','/tmp/') and ProcessCommandLine has_all ('pkeyutl','-encrypt','-pubin') and ProcessCommandLine contains '/tmp/.pc_'
| project Timestamp, KubernetesNamespace, ContainerName, ContainerImageName, ProcessName, ProcessCurrentWorkingDirectory, ProcessCommandLine
| order by Timestamp desc
```

**Expected results:** 0 rows. A hit is public-key encryption with the collector's staging path inside a container; treat the workload as running the collector.

---

## General Tuning Notes

1. **IOC refresh.** The domain, dead-drop path and hashes are mutable and tied to one release. Queries 6 and 7 are retrospective only; refresh from current Microsoft Threat Intelligence, VirusTotal or a TI indicator table, and extend to the Sentinel Data Lake for lookbacks beyond 30 days.
2. **Detection-form promotion.** The queries use `Timestamp > ago(30d)` (Query 9: `ago(7d)`) as the hunting time filter. Perception authored the source rules with `ingestion_time() > ago(1h)` and a mandatory column set; the generated **Detection Wizard** links restore the detection-form time predicate and the required columns for each `cd_ready` query. Review entities and thresholds before enabling any rule.
3. **Microsoft source queries versus Perception's package.** Queries 2, 5, 6, 8 and 9 are Microsoft's own source hunting queries (7.3, 7.4, 7.1, 7.5, 7.6); Query 7 extends source query 7.2. Perception's package had five detections: start-up hook lineage (simplified into Query 1), inline database collection (replaced by the more precise source query), cloud-metadata access (Query 4, tuned), archive and encryption staging with cleanup (deferred: 440 measured hits, low severity) and automated exfiltration after local staging (deferred: low severity, broad process-and-network correlation).
4. **Thresholds and logic changed versus Perception.** Query 4 excludes monitoring-agent command-line terms; Query 2 uses the source's exact table and API strings; Query 1 drops the lineage join.
5. **CD-readiness summary.** Six of nine queries are `cd_ready: true` (Queries 1 to 3 and 5 to 7; Queries 2 and 5 are NRT, the others are scheduled at `1H`). Queries 4, 8 and 9 are `cd_ready: false`. Predicate logic for every query was validated live or with a synthetic datatable positive/negative; false-positive rates against real activity were not measured.
6. **Telemetry gaps.** Linux and container telemetry in particular may emit different action types and no `SHA256` on some file events; confirm sensor coverage on build agents and container hosts before relying on a zero. PRIVCOLLECT's collection of browser data, SSH keys and shell history is file-read activity that Defender for Endpoint does not record, so it is only visible through the behaviors above.
7. **Companion coverage.** For the earlier LiteLLM PyPI compromise (March 2026) see the companion file below.
8. **Deferred behaviors (candidates for a later extension).** Perception's archive-and-cleanup staging correlation and automated-exfiltration-after-staging correlation (broad, low-fidelity), `PRIVCOLLECT_ACTIVE` environment-variable tracking (not exposed in process telemetry), the `/tmp/remote_code_loader.lock` and `/tmp/.pc_once_72129118c59f5636c0bb` marker files on Linux, the `/codepy` second-stage request path (no resolved host), the lookalike `Berri-AI/litellm` release source, and SBOM- or registry-based hunts for installations of the compromised wheels.

---

## References

- Microsoft Threat Intelligence — *Inside the LiteLLM 1.107.0 supply chain compromise: Credential theft through Python startup hooks* (Defender TI catalog; public URL and publication date not supplied with the source record)
- MITRE ATT&CK — [T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/), [T1546.018 Python Startup Hooks](https://attack.mitre.org/techniques/T1546/018/), [T1552.005 Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/), [T1213.006 Databases](https://attack.mitre.org/techniques/T1213/006/), [T1102.001 Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/)
- Companion files: [`queries/threat-intelligence/2026-03/python_supply_chain_attack.md`](../2026-03/python_supply_chain_attack.md)
