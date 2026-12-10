# AsyncAPI npm Supply Chain Compromise — Import-Time Payload (Miasma) — Threat Hunts

**Created:** 2026-07-16  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceFileEvents, DeviceNetworkEvents, DeviceProcessEvents, DeviceRegistryEvents  
**Keywords:** AsyncAPI, asyncapi/specs, asyncapi/generator, npm, supply chain, import-time execution, require-time, module load, ignore-scripts bypass, Miasma, M-RED-TEAM, miasma-monitor, sync.js, NodeJS masquerade directory, IPFS, IPFS CID, ipfs.io, detached node process, windowsHide, GitHub Actions, pull_request_target, pwn request, OIDC trusted publishing, npm-oidc-no-reply, provenance, credential harvesting, HKCU Run key, systemd user unit, second-stage payload, C2, decentralized fallback, Nostr, libp2p, BitTorrent DHT  
**MITRE:** T1195.002, T1059.007, T1027, T1140, T1105, T1036.005, T1547.001, T1543.002, T1546.004, T1071.001, T1573, T1552.001, T1552.005, T1074  
**Domains:** endpoint  
**Timeframe:** Last 30 days (configurable)  
**Source:** [Unpacking the AsyncAPI npm supply chain compromise and import-time payload delivery (2026-07-15)](https://www.microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery/)

---

## Threat Overview

On July 14, 2026, Microsoft Threat Intelligence identified a coordinated supply chain compromise of the **@asyncapi** npm organization. Five package versions across four package names (`@asyncapi/specs` 6.11.2-alpha.1 and 6.11.2, `@asyncapi/generator@3.3.1`, `@asyncapi/generator-components@0.7.1`, `@asyncapi/generator-helpers@1.1.1`) were republished within ~90 minutes, each carrying the same injected loader. The compromise originated from a GitHub Actions **pwn request** (`pull_request_target` in a docs-preview workflow) that exposed the `asyncapi-bot` PAT and allowed unauthorized pushes, which the project's legitimate **OIDC trusted-publishing** release workflows then distributed — producing poisoned packages with *valid* provenance attestations under the automated identity `npm-oidc-no-reply@github.com`.

Unlike the common `postinstall`-hook pattern, this campaign executes at **module-load (import/require) time**, so `npm install --ignore-scripts` does **not** neutralize it. On import, the injected loader spawns a hidden, detached `node` child that fetches a second stage (`sync.js`) from **IPFS** and writes it to an OS-specific "NodeJS" masquerade directory. `sync.js` (~8.2 MB) decrypts through three static-key crypto layers into the **Miasma** modular runtime (M-RED-TEAM v6.4, campaign `miasma-train-p1`) with active C2 (`85.137.53.71` ports 8080/8081/8091), platform persistence (Windows HKCU Run value `miasma-monitor`, Linux `miasma-monitor.service`, macOS shell-RC injection), and decentralized fallback channels (Nostr, Ethereum, BitTorrent DHT, libp2p, IPFS). Credential-harvesting, propagation, AI-poisoning, metamorphic, and evasion modules are implemented but disabled in the analyzed build.

### TTP Summary
| Capability | TTP |
|---|---|
| Poisoned npm packages distributed via trusted OIDC publishing | Supply Chain Compromise: Compromise Software Dependencies (T1195.002) |
| Injected loader runs at import/require time (no lifecycle hook) | JavaScript execution (T1059.007) |
| Heavily obfuscated loader; layered static-key decryption + `eval()` | Obfuscated Files/Info (T1027), Deobfuscate/Decode (T1140) |
| Hidden detached `node` child fetches second stage from IPFS | Ingress Tool Transfer (T1105) |
| `sync.js` written to OS-specific "NodeJS" masquerade directory | Masquerading: Match Legitimate Name/Location (T1036.005) |
| Windows HKCU Run value `miasma-monitor` persistence | Boot/Logon Autostart: Registry Run Keys (T1547.001) |
| Linux `miasma-monitor.service` systemd user unit | Create/Modify System Process: systemd Service (T1543.002) |
| macOS shell-RC injection (`.zshrc`/`.bashrc`/`.bash_profile`) | Event Triggered Execution: Unix Shell Config Mod (T1546.004) |
| Miasma C2 over IP:port + encrypted channels + P2P fallback | App-layer C2 (T1071.001), Encrypted Channel (T1573) |
| Credential harvest of env vars / secret files (disabled in build) | Credentials in Files (T1552.001), Cloud Instance Metadata / creds (T1552.005) |
| Staged local drop of encrypted second-stage bundle | Data Staged: Local Data Staging (T1074.001) |

### ⚠️ Hunt Pitfalls
| Pitfall | Mitigation |
|---|---|
| `node`/`node.exe` and dependency resolution are ubiquitous on developer & CI hosts | Anchor on campaign artifacts (`sync.js` under a `NodeJS` dir, the IPFS CID, `.miasma`, `miasma-monitor`) or pair a behavioral hit with a network/persistence hit; treat generic node activity alone as low-signal |
| `--ignore-scripts` gives false assurance | This payload triggers on **import**, not install — do not treat an install-time scanner or `--ignore-scripts` as coverage; hunt import-time execution and the dropped artifacts |
| Published IOCs (hashes, C2 IP, IPFS CID) rot after disclosure | Treat direct-match sweeps as point-in-time; refresh from current Microsoft TI / VirusTotal and re-run in Sentinel Data Lake (>30d) for retrospective coverage beyond the 30-day AH window |
| Bare `ipfs.io` traffic is legitimate (docs/gateways) | Anchor the network hunt on the **specific IPFS CID**; a bare `ipfs.io` filter alone produces benign hits (documentation/gateway browsing) and should be a hunting signal only, not an alert |
| Obfuscator `_0x` variable prefixes are generic | The exact loader variable name is sample-specific and obfuscators reuse `_0x`; combine `node -e` obfuscated-loader hunting with the masquerade dir / IPFS CID rather than alerting on `_0x` alone |
| Second-stage `sync.js` SHA rotates as the actor rebuilds | Pair the hash sweep with the behavioral drop (filename `sync.js` in a `NodeJS` masquerade path) so detection survives payload rebuilds |
| `node.lock` is a generic filename | Scope the runtime-artifact hunt to the `.miasma` path, not `node.lock` alone |

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [Poisoned @asyncapi tarball / injected-file / sync.js hash sweep](#query-1-poisoned-asyncapi-tarball--injected-file--syncjs-hash-sweep) | Investigation | `DeviceFileEvents` |
| 2 | [Poisoned @asyncapi package version present in npm/Yarn caches](#query-2-poisoned-asyncapi-package-version-present-in-npmyarn-caches) | Investigation | `DeviceFileEvents` |
| 3 | [sync.js dropped under a "NodeJS" masquerade directory](#query-3-syncjs-dropped-under-a-nodejs-masquerade-directory) | Investigation | `DeviceFileEvents` |
| 4 | [IPFS second-stage retrieval (specific CID)](#query-4-ipfs-second-stage-retrieval-specific-cid) | Investigation | `DeviceNetworkEvents` |
| 5 | [Miasma C2 — 85.137.53.71 on ports 8080/8081/8091](#query-5-miasma-c2--851375371-on-ports-808080818091) | Investigation | `DeviceNetworkEvents` |
| 6 | [Detached node child spawned from a NodeJS masquerade directory](#query-6-detached-node-child-spawned-from-a-nodejs-masquerade-directory) | Investigation | `DeviceProcessEvents` |
| 7 | [Obfuscated `node -e` import-time loader (hunt heuristic)](#query-7-obfuscated-node--e-import-time-loader-hunt-heuristic) | Investigation | `DeviceProcessEvents` |
| 8 | [Windows HKCU Run-key persistence (`miasma-monitor`)](#query-8-windows-hkcu-run-key-persistence-miasma-monitor) | Investigation | `DeviceRegistryEvents` |
| 9 | [Miasma runtime / cross-platform persistence artifacts on disk](#query-9-miasma-runtime--cross-platform-persistence-artifacts-on-disk) | Investigation | `DeviceFileEvents` |


## IOC Reference

> All indicators below are transcribed verbatim from the article's *Indicators of compromise* section. **IOCs rot** — operators rotate infrastructure and rebuild payloads after disclosure. Refresh from current Microsoft TI before relying on direct-match hunts, and run IOC sweeps in Sentinel Data Lake (>30d) for retrospective coverage beyond the 30-day Advanced Hunting window.

**Poisoned package tarballs (SHA-256)**

| Package | Version | Injected file | Tarball SHA-256 |
|---|---|---|---|
| `@asyncapi/specs` | 6.11.2-alpha.1 | `index.js` | `d425e4583cc6185d41e95c45eda00550045a5d1919b9a012236a4520d009dbd7` |
| `@asyncapi/specs` | 6.11.2 | `index.js` | `9b2e65db653ca8575c9b10eefb9a80c6006404812c2ec212bf5675e3c690233b` |
| `@asyncapi/generator` | 3.3.1 | `lib/templates/config/validator.js` | `bfaeb987faa6de2b5a5eb63b1233d055215b09b0349a9394f2175fd7cdf385e4` |
| `@asyncapi/generator-components` | 0.7.1 | `lib/utils/ErrorHandling.js` | `082d733db0687dcd768104972b065d4b58cb1e6043688c6c20fa3702337f36ab` |
| `@asyncapi/generator-helpers` | 1.1.1 | `src/utils.js` | `34014776d3d3ff11bc4439b02fd7ac0f02a887eb3a052eeafff236e2f6db8ad1` |

**Injected-file / second-stage SHA-256**

| Indicator | Description |
|---|---|
| `b9993a8ad0518849416798cf29668256ccb96598fc4423501ccab5312812653a` | `@asyncapi/generator` `lib/templates/config/validator.js` (injected) |
| `b270bdf8e2274ea1af0a6eed74d8f10e5fe61012d6cc226a43cc7cc7fd9f6292` | `@asyncapi/generator-components` `lib/utils/ErrorHandling.js` (injected) |
| `8351d251cf0b5a0bd82242deaa0a14e3e1394418d55c0f4259dac4303b79fc0c` | `@asyncapi/specs` `index.js` (alpha AND stable — identical) |
| `6e78713b75bd34828d49896176627f7face7aa9036cd874f2e02d9f23a9a9c71` | `@asyncapi/generator-helpers` `src/utils.js` (injected) |
| `24b9ee242f21a73b55f7bb3297eafb33c60840907386b542ed79fc6b72365168` | Wrapper `sync.js` (generator-family IPFS object) |

**Network / delivery indicators**

| Indicator | Type | Description |
|---|---|---|
| `85.137.53.71:8080` | IP:port | Central C2 |
| `85.137.53.71:8081` | IP:port | Upload service |
| `85.137.53.71:8091` | IP:port | Management configuration |
| `Qmet4fhsAaWMBUxNDfREHwgiyDeSWy4YSYs9wiKUW5jGyf` | IPFS CID | `specs` second-stage object |
| `QmQobZSp1wRPrpSEQ56qnyq7ecZh5Bg5k1fnjt4SUwwHb9` | IPFS CID | `generator-family` second-stage object (narrative; not in IOC table) |
| `hxxps://ipfs[.]io/ipfs/Qmet4fhsAaWMBUxNDfREHwgiyDeSWy4YSYs9wiKUW5jGyf` | IPFS URL | Second-stage retrieval |
| `npm-oidc-no-reply@github.com` | Publisher identity | OIDC trusted-publishing actor used for poisoned releases |
| `rentry.co/elzotebo999` | URL | First-stage MDX retrieval in the pwn-request PR (narrative; not in IOC table) |
| `/api/v1/beacon`, `/api/v1/file-result`, `/api/v1/file-content/<cid>` | HTTP paths | Miasma C2 request paths |
| `_miasma._tcp` | mDNS service | Local discovery |

**Host / persistence artifacts**

| Indicator | Type | Description |
|---|---|---|
| `%LOCALAPPDATA%\NodeJS\sync.js` | File path | Windows second-stage drop |
| `~/.local/share/NodeJS/sync.js` | File path | Linux second-stage drop |
| `~/Library/Application Support/NodeJS/sync.js` | File path | macOS second-stage drop |
| `~/.config/NodeJS/sync.js` | File path | Fallback drop |
| `~/.config/.miasma/run/node.lock` | File path | Runtime lock file |
| `miasma-monitor` | Registry value (HKCU Run) | Windows persistence value name |
| `miasma-monitor.service` | systemd user unit | Linux persistence |
| `M-RED-TEAM v6.4` / `miasma-train-p1` / `miasma-test-org` | Runtime identifiers | Recovered from `sync.js` |

---

## Query 1: Poisoned @asyncapi tarball / injected-file / sync.js hash sweep

**Purpose:** Direct SHA-256 sweep for the five poisoned tarballs, the four injected source files, and the `sync.js` wrapper across endpoint file telemetry (incl. npm/Yarn caches). A clean estate returns 0; any hit identifies a host that pulled or stored a compromised artifact.  
**Severity:** High  
**MITRE:** T1195.002, T1105
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "AsyncAPI-compromise file hash observed on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A published AsyncAPI-compromise artifact (poisoned tarball, injected source file, or sync.js) was written on this host. Identify the initiating process and folder (npm/Yarn cache vs. runtime drop), purge npm/Yarn caches, remove the affected versions, hunt for the detached node spawn (Query 6) and IPFS retrieval (Query 4), and rotate credentials accessible from the host. IOCs rot — confirm against current Microsoft TI."
adaptation_notes: "Row-level hash match; already CD-shaped. sync.js SHA rotates as the actor rebuilds — pair with Query 3 (behavioral drop) for durable coverage."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 in (
    "d425e4583cc6185d41e95c45eda00550045a5d1919b9a012236a4520d009dbd7",
    "9b2e65db653ca8575c9b10eefb9a80c6006404812c2ec212bf5675e3c690233b",
    "bfaeb987faa6de2b5a5eb63b1233d055215b09b0349a9394f2175fd7cdf385e4",
    "082d733db0687dcd768104972b065d4b58cb1e6043688c6c20fa3702337f36ab",
    "34014776d3d3ff11bc4439b02fd7ac0f02a887eb3a052eeafff236e2f6db8ad1",
    "b9993a8ad0518849416798cf29668256ccb96598fc4423501ccab5312812653a",
    "b270bdf8e2274ea1af0a6eed74d8f10e5fe61012d6cc226a43cc7cc7fd9f6292",
    "8351d251cf0b5a0bd82242deaa0a14e3e1394418d55c0f4259dac4303b79fc0c",
    "6e78713b75bd34828d49896176627f7face7aa9036cd874f2e02d9f23a9a9c71",
    "24b9ee242f21a73b55f7bb3297eafb33c60840907386b542ed79fc6b72365168")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 1 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W224bNxD9FUJPNqAoJHd5S4GiRlIjAprWbfxSxEHBy9BisNpVScqu4PrfO5QsW03zCRX0sEsOZ86cMzPch9lo1zB7M7uaUplGCOQHW3ajt5tEqs3ODgN5TdL4BXyF8CqmAfC9WSy-FLKyZUXKPcBmNp_9uYW8u4a_Knp7B3fJwyVa_3gHYy0349_kfgUZ0NUtlJqm8Y-a1nB2Tr4n9nY6Y6vzF5uP7y-4kGhKzm5Ggr-bWei5gF7oznvJtAg9AyN8LyBYSoWgtBdWBGaYccZSxnknbS84DZSa4IK6mc2ProzjIEVwUnTeaqGEN45RgIgnNfWSUtnTXjPuOXjOuItCKgGdl4byrnMnrly04IxW0VoZgDvEAE52jqFdQFicCUeNo11vrOlMHzlTIgblQ-w05nPiimoeFJ5yVGoVfFBSM9obxXEB03VCe8dA0r6TWnvpOY22Uw2QipjrKaqup6xXSoYudDEy5nzfd4iCY2TraaTcaq3AdZYKDmBjjEgX8CiD0zaw0wSNMZ3FRSqY1r3pmVRG-8iNlBo18t4ZKYyOGIJ3gjLvrRMd40gf8mtPXXFFXYgaOFc9WGYjtRIgqD7oiPyLCJKhcgGdco7qodQK_zGYKLnhJ650J1jggvlIkXL0qjnveQBrqWU9dMCQ657pIASmi5VjgvV9RzunTPTUn7iSoLRiuCFc6HrNdeiNNpIpKbmKKKwHZa2hnfRBKxQQKEdAvLOoqFenXPHeGQAEgipb1TkhonKu40Yhxa7D-qG6p4aqTksneo6pIxrpFJIvmNQ3s30LbPLUmo1cY3uUatebOTl008_YqHNyOQ0B8pWtK3zG_jqsHjrmCcpyTDXZip12lScPpbzY_Wfr7bRe2zH8lEY4xlmGOfkNNlOuy4BtnbcDvIPic9q0tm3NnXIDiDFftTbd9z-JUyZ1BSSmOyCb4zB5GiFlftibtvl5lpCCb74dGAD3EcTe5jha7rPdbCAT6_NUCoExoNOx7s1JhQHWUPOOnKXRDwsybtavf7d5JN76FZTzBbkgfgA7ksZhBZKhbvNYCP0OI-3IKlWSAk6mFBMUYslqKhXj20o222FAdJhOqVPGJ0v8tEZV1qm0t4xnrK8LpMYOkOt1qkMboBcN-cXV8tWL9QHsfkhOrkC-a35H8vDwIujj49HP_xx_k-OYAS-W0e-W44c0biuU2RtJ5zPEiYTa4T1miEtsQZ94_Ah3kFPdIYmrdLs60vsWEd5OuS0fmmC48K0BcH-daoZr8KsxYSh09ml2zZgRC0o5buMzFbPP2AmAINfIEoQL33QqTXZMxg2prBD3t0rgmAs5-1qw-Tdlmu9ZOQh0Tu5tUynVCmOrnLpKZU_jgiwPzO72gqbntm7jo6W11zruZwU5-7dy5K4sSN6O7f4lIU-b8znmkG_ha4XnqOh6wlJrIfCWOGBFdkvLfU5W21YrTzUZoLZDgYxTwArb2Hu8vX9tnwREnu_RLK8uP7YayQlQt-Nmf36oyzzta8hjNbTE7IAp7AVKDosxIpv7ME_J__K2tBPkZsvxrsPiGWPKa_ySsGnEIvPbnNEL-ZBaZU8Rp-myFVPzXHfvIO4J2wv46eFp9Xq3aW38AbPAYfhsvAyXCYaAlg-z43x8_sDBx0csxXJRCuBnT81bePz8-A97JyIhVAkAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment (post-disclosure hashes). Any match warrants immediate triage.

---

## Query 2: Poisoned @asyncapi package version present in npm/Yarn caches

**Purpose:** Hash-independent fallback that finds the specific compromised package/version tarball filenames in dependency caches — useful when the actor rebuilds `sync.js` (rotating hashes) but the pinned poisoned *versions* remain the exposure. A clean, up-to-date estate returns 0.  
**Severity:** High  
**MITRE:** T1195.002
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "Poisoned @asyncapi package version in cache on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A pinned poisoned @asyncapi version tarball was observed in an npm/Yarn cache. Purge npm/Yarn caches, rebuild from a known-good baseline (specs 6.11.1, generator 3.3.0, generator-components 0.7.0, generator-helpers 1.1.0), and review dependency trees/lockfiles for transitive references."
adaptation_notes: "Version-pinned filename match; low FP. Broaden or narrow the cache-path anchors to match local package-manager layout. Retire once fixed versions are fully rolled out."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any ("asyncapi", ".npm", "yarn", "node_modules")
| where FileName has_any (
    "specs-6.11.2.tgz", "specs-6.11.2-alpha.1.tgz",
    "generator-3.3.1.tgz", "generator-components-0.7.1.tgz", "generator-helpers-1.1.1.tgz")
| project Timestamp, DeviceName, FolderPath, FileName, SHA256,
    InitiatingProcessFileName, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VXW_bNhT9Kxd6cgBJkdI1Q_NQzFgWxA8dgtUvQ10ENHVtsaFIjqScup7_-w5tyXGzAdsPmB9ihvf73MPjXWZEx9lN9mBVsIYb-kmErZHCKXJCPok104Z9UNaQ8xzYRFKGjOsufxfekBSy5ZDl2R89--2cv0bkuuWNknynNP-yQUBYmD_puWXPCF1ziEj2GFXHkwt6T2JtJ3V78eJzZ3XD_kHElloRHoXZ0mSRjV0tspwWWYkGjqctujiejG34sbNNrzkssvOEaORXTHmWzhA-iyw4lqG4Luu6vCrj-tsx0fltIbRrRVkP1jFwzYa9iNYXb8o3J-t3Bmk7B0AxflGVP_6zT8vaAdyiLuvR4dC38_YLy0hzgBSi6FxOR0zTGPkZQvlpuJw-3k-v3l4PLc6MikpE4P3greQQXvyOmWZNTr-xsz7OGqzPA7VbDtIrl9aDJd6L0BbKNOwYf7D2ldB6CUpQbAX-gyngyJTgUislKU3sbacCWDRw53LkThR-iXiEaU6MC4lFY265HXhEi_6qqn-gPvCq12l95lBCSKBFnpe90qiaqFB-CTTxNh5mTJtF-AUt-3gIcMokLruR1EMbATk6oY5J-auzofdc0pSkZmFy6l0RbdGICCtwx5fn2HvEVSVAEpp9nKuo_-ODUcP7IJx3u5cN7vdjsv8h_xfIV56hLGh3Zj4o00dozc11lWfKRPYboe9t73FVl9WA6EdGYRW3gLNV63YE-mdkXlufro9PQ09lehawdyp6nrNsjUIpJPuUzev63duyqq6yz3gaDJS7hFozlWlTcMmmf5v3hQavF_AsAtllQL9wAxLitX6W9NB78OaVquYj_LTCjknQk7HPplhb29BSBNbKME0OakUHtapzOmkLJWGqzi7OBImSIH1nG4SIkgxVFzlabFB8o_j5nDHAicOltvIpcSrQCmWiFyYA0E1a3ApyawBr2hwKYQ23DNaqAbVPu-F2vnXpCX3AmJjh5Dxr7hSDbdnNLhtV6vRzguMeew_TEBg_MtH3vP-8_wt16lnbwAYAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected once fixed versions are pinned. A hit means a build/dev host still resolved a compromised version.

---

## Query 3: sync.js dropped under a "NodeJS" masquerade directory

**Purpose:** Behavioral detection of the second-stage drop — a file named `sync.js` written into an OS-specific `NodeJS` masquerade directory (`%LOCALAPPDATA%\NodeJS`, `~/.local/share/NodeJS`, `~/Library/Application Support/NodeJS`, `~/.config/NodeJS`). Survives payload rebuilds because it keys on filename + location, not hash.  
**Severity:** High  
**MITRE:** T1036.005, T1105, T1074.001
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "sync.js written to NodeJS masquerade directory on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A file named sync.js was written into a NodeJS masquerade directory consistent with the AsyncAPI/Miasma second stage. Isolate the host, capture the file, hunt for the detached node spawn (Query 6), IPFS retrieval (Query 4), C2 (Query 5), and persistence (Query 8/9), and rotate credentials from the host."
adaptation_notes: "Filename+path behavioral anchor; hash-independent. Legitimate software rarely writes sync.js into these exact user-profile NodeJS paths, so FP rate is low; confirm no in-house tool uses this layout before promoting."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileName =~ "sync.js"
| where FolderPath contains_cs "NodeJS"
| project Timestamp, DeviceName, FolderPath, FileName, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 3 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V32_aMBD-V06WKlEt5UfXsg1pkzJoNSbassFbqSrXPoi7xM5sBxox-rfvDATQVvVpj8tLkrvL3Xffd74smeYZsg5zpRb1RwfSmjxHCYWWaIHDhF0biV9HEwYZdz8LtFwiSGVReGNLFrFgK8f45ClLD-dK4KVK8WKO2ruJ_gWLBC2C0jN0Xhl971WGtWP4BHxmaq3keB8TvrsmOPDxmepuEU3YQYBJCdWQ-wSE0Z4r7e6FO8AYQnNrHgkcjKmO8zzLI9jACqmjgxzRrmAEoy_x6Xk7mmigq6-VV9wT5KE1Ap3bx_3l6pos41oOlMaqTl9G8B1zY31fEj-2SLGHTliVh_6Jpc-Y8Lkylqcg0RNWMoOZgk8QHFJn8oSAz3AtBkyK02brjKSYEgoIckmo1FpY5T1qYtcb4BpuRicuR6GmSsCGkxdVg9rR4KYbD-LhsBeP46PJZBMcwXOjnhrB04ZLuMXG3jxQD5bbshHneaoEX0MeFXno8iCqTuCnara1HNcpxM7VHB3kvEwNl2DxoVCpdPCAgheOBsPDDywdUL7QYOgP3kAAEWpEoI2HhLukTlTyFK0fK58eTmzFATHwWsuUf7ncD8JqVeX7r80_0WZqkXrRouzrK6ULj4512s2IUfto5zz9YgpLpla9ueV9hHMkikoiPVGzpJKjyz3OwmbpsIsnFMVal4hlylsco0i0ojKU6JaNW8237XqzeU7ucau1vTffnZGtxe7o5JFeWYa0yWS8FpI-Y_GLWvE_9XpVImLSKUfBHhaKllEYjjjkiof9xpXiLuPbYYH1sNSh70xKja0jE-N8BILnvrAbS0AUQVJQvqmxaxMNHxcJQdSEA1zOFxpq38KqhfYx7aHh5Yj08lYhcVt5zsjTPa3ezumNVhPkaDdoBVau940PW6c1PuASFiW1o3jqYGpNtgMapA0OX_ZwqsL2W9N4u9xax2UeDuMVgaUVuAvuy0uFNEqss2TVVtz9H-hxRYPhYueQ_hreFri6W_0G0mi-dosGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. A hit is a high-confidence second-stage-drop indicator.

---

## Query 4: IPFS second-stage retrieval (specific CID)

**Purpose:** Outbound retrieval of the second stage from IPFS keyed on the **specific published CID**. Anchoring on the CID (not bare `ipfs.io`) keeps this high-fidelity; the article's bare-gateway pattern is retained only as a hunting signal.  
**Severity:** High  
**MITRE:** T1105, T1071.001
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "IPFS retrieval of AsyncAPI second-stage CID from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Device retrieved the published AsyncAPI second-stage IPFS CID. Isolate, identify the initiating process (expect a detached node child), and hunt for the sync.js drop (Query 3), C2 (Query 5), and persistence (Query 8/9). Consider blocking public IPFS gateways at the perimeter if IPFS is not required for business."
adaptation_notes: "CID-specific match is high fidelity and CD-ready. Do NOT promote a bare ipfs.io filter — benign public IPFS gateway/documentation browsing generates FPs; keep that as a hunt-only signal."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteUrl has "Qmet4fhsAaWMBUxNDfREHwgiyDeSWy4YSYs9wiKUW5jGyf"
    or RemoteUrl has "QmQobZSp1wRPrpSEQ56qnyq7ecZh5Bg5k1fnjt4SUwwHb9"
| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVU727TMBB_lVO-0EpdaWFlbEhIpd1YBINubTUBQ8h1LsltiZ3Zzrqo67tzTpuWCd6Afkrtu_Pvz92tAiVyDE6CcHI2BYtSq-jAOpEgGHSG8EFk0LIFSopJwigct4NOcF-iqWb46DhxjA8k8Qu6pTZ3pw-onL1RT7BM0SCQStA60uqXoxxbbXgPItGtftrex1xhrh3OTQapsHATXOboDuPUDsX1xYf545dxfHV6vkyoGuP0ujr8Nv1mj5f0aX49uP1YxTfBjQL-afOPQpd68X1a9JdXE1NMTy8Hb-5VdX-E8ns6-JAM7vqxunWH0_lyeb449oWeoDD6FqWDGcNlGfKiA1uCLFNn_0TzGU6ar4k2rrPBEipyJByTnxgt0dozyrYF_roa6TwXKvpMCpunwsjXLLheGLHYpsxwjFYaKrySLPnX0i10qaI_LNIxuBS3BsLGwNjoHGpf77DCCLTaxDRmFuUiI5vyDdvahaGSqTaMrAnkU2gp7WAhvJVFbLuk21wMC8sBZCGlJD2IKcKMXPWuThLGkczwha2zDhLhcCkqKIRzaBRwEoMWzNbjySpgpwSkpfKSgKVEiazLpEWGxs3IZbvefMZ1aCslh5Pwecd6wDXp1Wpv2nrdlPvvRIwN8qQqWYXqglTp0AYnb3qdgBSXYcLnujR81O_2tgpN8QENo2B5PKpGuBG_n2jjj7ftOlTRSCtndMYxOTmDM5SpIn6OC_4IZv1-b8BXs37viMv3-sFPbmTWNc9RRRgNpXfB7tZHYwIT8vz3ov7b6NqPWu_Q6ozRdYD1Y_pxVefTbsr8QPsxgxY-Fn6wBUQsnfS1lY4QZEpZ1O4Ak6oVhJg3Se0wP9y9tRAZXUDr0m88eM2Bo1fNv8E2rUBjyToWGpurty-P211giSzjMrDItLyr0XhicoN_6ypb5zakWXpefRxO8SaCffad410kw4A9tEVp2Xdrvb-eseO1GNd8az1_rLans6rwo3PBVDl-FxxGZ4RZxJGroNk2Oxf4c83dYYfWIq92Z0pc_1z_BpEvg4wjBgAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected. A hit is a high-confidence second-stage fetch. (A broader `RemoteUrl has "ipfs.io"` sweep is useful for hunting but is noisy — treat bare-gateway hits as leads, not alerts.)

---

## Query 5: Miasma C2 — 85.137.53.71 on ports 8080/8081/8091

**Purpose:** Direct network IOC sweep for the Miasma C2/upload/management endpoints. Mirrors the article's remediation guidance to block these ports.  
**Severity:** High  
**MITRE:** T1071.001, T1573
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "CommandAndControl"
title: "Connection to Miasma C2 (85.137.53.71) from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Device contacted the published Miasma C2 infrastructure. Isolate, identify the initiating process, hunt the full chain (Queries 1/3/4/6/8/9), and rotate credentials accessible from the host. IOCs rot — confirm against current Microsoft TI and block 85.137.53.71:8080/8081/8091 at the perimeter."
adaptation_notes: "Row-level IP:port match; CD-ready. Refresh the IP as infrastructure rotates. Ports are informative but the IP alone is sufficient to alert."
-->

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP == "85.137.53.71"
| where RemotePort in (8080, 8081, 8091)
| project Timestamp, DeviceName, RemoteIP, RemotePort, RemoteUrl,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCs1U227bMAz9FcIvSwDDjpu2SQt0QJGumIF17bbsqSkGVaZjrbLkUXK6IMu_j3Ku235geRAcmzw8PIfUKjKixugyulPC1QImJzBrTwbZKYzPkmw4Ss6GySgDa6Cx5B2MB-NBykfGx0UWxdGPFmk5xZ-eMW5woSR-RP9q6eXdAo13M_MLXiskBGXm6Lyy5ptXNfb68BbE3Payqn-I-Yy19Zg_wNUVzKJjBrPo76gH5sOg0AuU4kAsC-dF1uE1ZL-j9DDlWs6Luolhy47bjfeF4iOw3fNX0vHMAP9yo7wSnpk_kJXo3K3SW4B_Pk1sXQtTfFAGd6XyIkAG3fKClaJW4w06SaoJMgS9FAWOZiMY5PcTcK-IDZSWwFcIe1PSttFWFCmXEHOsWVlAUzRWscQJhxFZcl2KIK-kxjcOiOOKwJHNm7eqEEYieAvP2sqXEOtwY2rC5IRG8lPldZiFiTWGiYVEjj9MRu_YkT6UZGtYrQ66rtc7pP-2z5KQJ9bIZW7ulGk9uujyfBBHXABpIfR72xK_ypLBtpMvuEBSfsltVGpe7RqcCI9zS8tOrc75a1Owbp6s5phaecIpysooLseAj9E0G4wYdhCWZpqdjYbRE88ESs7mFrG47gR3-zUCyWhCeiy6fpv2WStX8b-DH8qUJJynVvqWMIHcWc28YlAFK6fKZZep9qMatiLMagxVy8qGj2WrNchKhEX6xKus0EGWDtPT9Dwdpxf9GLg1IOsZFyRhByy0AyEDknrWuJmDAFZZ55NgrwsZu4uE-ygV1bztXMV5kC1RMPZOSbLOlrykeVdlY9jxjF3-ed2A2JBumGeNbFhwNBDyyxssuz47BR9X27fTZdPdbUJWvJf74Ly4VagLjlxFu1Xd686Pa54Hd-0c8qXG6uL6af0bH-K8XCgFAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 expected (post-disclosure infrastructure). A hit is a high-confidence compromise indicator.

---

## Query 6: Detached node child spawned from a NodeJS masquerade directory

**Purpose:** Behavioral detection of Stage 1 — a `node` process (child of `node`) referencing `sync.js`, the IPFS CID, a `NodeJS` masquerade path, or `.miasma`. Catches the hidden detached child (`spawn('node', ..., {detached:true, windowsHide:true})`) even when hashes rotate.  
**Severity:** High  
**MITRE:** T1059.007, T1105, T1036.005
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Execution"
title: "Detached node child referencing AsyncAPI/Miasma artifact on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A node process referenced a campaign artifact (sync.js in a NodeJS dir, the IPFS CID, or .miasma). Isolate the host, capture the sync.js file, and hunt for the IPFS retrieval (Query 4), C2 (Query 5), and persistence (Query 8/9)."
adaptation_notes: "Artifact-anchored process hunt; low FP because it requires the campaign strings, not generic node activity. Add the masquerade-path condition if node-spawns-node is common in local CI."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("node", "node.exe") or InitiatingProcessFileName in~ ("node", "node.exe")
| where ProcessCommandLine has_any (
    "sync.js",
    "Qmet4fhsAaWMBUxNDfREHwgiyDeSWy4YSYs9wiKUW5jGyf",
    "QmQobZSp1wRPrpSEQ56qnyq7ecZh5Bg5k1fnjt4SUwwHb9",
    ".miasma", "miasma-monitor")
    or (ProcessCommandLine has_cs "NodeJS" and ProcessCommandLine has "sync.js")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 6 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1VbU_bSBD-KyN_qS353KSX0MKHSoHA4euBAg5C0FTV1h7Hy9m7ZneNsXLpb--sXwh9QeoPuHyJd3Zen2dmduMIVqBz4MzRsDjDBIRMEOKM5wnoktWCRKmSBTA4p5u_IyiYvq9QMVJLuMLYSNU4vmNlzRIfTevsgce4UDJGrY8fUBi9Ev9BnaFC4GKN2nApPhteoOvBe2Br6Y4zb6dzwnM8p8RI-Su4K8cmtXJ86L4CfKSTB1JBKLjhzJDPPtpvWe4C9VZHsiiYSP7hAiFj-jMTDRkLoN_K0Y2IgztNXgbJRYFmkmZ6xq7PDq8ez-fp5fFpvebNHKPrZnIT3ej9mn-4up7e_dWk3xleyC-3UTmuLxeqjI4vpnv3orl_i_FtNj1cT_8dp-LOTKKruj79sv_MMCg40wXrKum-_ygkFS9VW4_VIjjcF-qJNZl1_K0coJsXCn9ebYtSqeQdUQxLokobVpQ-dORajH2YxbGshOkOA_T0JfME1YKZzP9FoL6oF6nzf756bt0nECY-XGIplQkTaj9V5ThHHSte2t6iJjzEjD1wqVgOCRoqgsQgU4gMWyOMYVW9GY0n1Ndtx5ddIHC71ic9K_ZAYUp9ImLKBXpofDAZQrg4ieAonPu_nIyyrZ0Y6YkL4IgZmi_d2mY8SVDYtLqZ62K67by5r2zgVz4EQeDDZtA5MKqi2msuElnrU55gK9l6HiANmG1nYRm0IZQ0zGBAqLAclVlyk7804s_Lm9n6Zovw9VmbMjBleMqIfMJts9nRvt0Onv8H_EfAU4WUkYibUJxxURnUzsHeyHe4MKgeWH4qK0WicTDqIYzImeKmIfwyvs4GZCl5XNvFeuAcP2JctRD7NPlG4RLjTHAKQ44-OsvxaLofjEZv6Xo5pkP7P_pzj2RT5xNNBsY0PSgSTGYtJ2TmzL4nYQCdoGEQ05gzvha7BnB7Imip7sCn5f8jMTv4vQBCLXOqosNfauOT49JUqpMMHlMaer_dSBktEkjJxZNPhUZxJNTAvbCvC0w8H47eDKep1xmWqDTXxqY_XL17ve9ZOujlIWznmHK7UdrSP2566bIp7VScEdu0Vp6Uw-SEY56Q5sYZNs3Tk0afWyJTz7RGeujahvi0_QaTmxL3RQcAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. Any match warrants immediate triage.

---

## Query 7: Obfuscated `node -e` import-time loader (hunt heuristic)

**Purpose:** Hunting heuristic for an inline `node -e` invocation carrying an obfuscated loader (article observed `node -e "const _0x..."`). Obfuscator `_0x` prefixes are generic, so this is a **hunt-only** heuristic to be corroborated, not a standalone alert.  
**Severity:** Medium  
**MITRE:** T1059.007, T1027
<!-- cd-metadata
cd_ready: false
schedule: "1H"
category: "Execution"
title: "Obfuscated inline node -e loader on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "Review the inline node -e command line for an obfuscated loader and correlate with the campaign chain (Queries 3/4/5/6). Confirm whether the host resolved a poisoned @asyncapi version."
adaptation_notes: "NOT CD-ready. The `_0x` obfuscator prefix is generic (minified/obfuscated tooling reuses it) and the exact variable name is sample-specific — expect FPs. Promote only after pairing with a masquerade-dir, IPFS-CID, or C2 hit, or narrowing to the confirmed loader signature. Hunt-only."
-->

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("node", "node.exe")
| where ProcessCommandLine has "-e"
| where ProcessCommandLine has_cs "const _0x"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessFolderPath, DeviceId, ReportId
| sort by Timestamp desc
```

**Expected results:** 0 in this environment during testing. In estates with heavy obfuscated-JS tooling this can be noisy — corroborate every hit with another query in this campaign before escalating.

---

## Query 8: Windows HKCU Run-key persistence (`miasma-monitor`)

**Purpose:** Detects the Miasma Windows persistence — an HKCU `...\CurrentVersion\Run` value named `miasma-monitor`, or a Run value whose data references `sync.js`/`NodeJS`. High fidelity on the named value.  
**Severity:** High  
**MITRE:** T1547.001
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Miasma Run-key persistence (miasma-monitor) on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Run-key persistence value consistent with Miasma was set. Isolate the host, remove the persistence, capture sync.js and the NodeJS masquerade directory, and hunt the full chain (Queries 1/3/4/5/6/9). Rotate credentials accessible from the host."
adaptation_notes: "Named value `miasma-monitor` is high fidelity and CD-ready. The sync.js/NodeJS data-based branch is broader; keep it but expect it to be the tunable part if a local tool legitimately references a NodeJS path in a Run value."
-->

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has @"\CurrentVersion\Run"
| where RegistryValueName =~ "miasma-monitor"
    or RegistryValueData has_cs "sync.js"
    or RegistryValueData has_cs "NodeJS"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName,
    RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 8 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCt1UTW_bMAz9K4ROCeA6ydYPrMCGFcmKZl2Lrs26Q10UmsTE6mzJk-RkRpb99lF23KRIDz0vp4B-Ih_fI7lkmufIjtl3paVZODg7H36D61Lv_cQKCrROOY9aIHRyxV3O93KjlTe2yyL2q0RbTfC3p_cjnCuB1zgjvK0-zVF7l-g_sEjRIig9Q-eV0Q9e5djpwgfgM9MZpN0N5kQEwKQqAhw6CWuT3fKsxBv0CYtgEz3HamiRe5QJ28qy9RlS7uBjwpJkWFpLhG5DO0YnCfVH4Z03daFL0gPe_6VKzxsOD4B-xj7Hj7jnodKDcPTGVVrEj-514Esj8fNNw6Sw5hGFhwnp4zzPiwgaSQOfaEucaLvFaJd71FTeKRvBmPpQ3JMXV9YIdO5UZev0O5-GJs-5ll-UxpbIWIZqhbF-LMl8W2Y4QiesKgK1egQ8deDApwgXtXbQTtX2ICXlm_5gH7huZi2O4xcNgnlgDmE8JTy3Igq6ctiAFqlxCDKIa3FKllIdB2sveo3MMZypWQpTJTFTvgKja6JN_jpNTF3xDK2fKJ-FnVg38ZptCOmWy41jq1Wb7P_TaGqRNl-LaqwvlC49OnZ82I-Y0h4toc5MaSk0iPtrCW5wjpbyUf8p5W-VGdLyzowN4atN7_Q1V97iBEWqFRWiVHdsMjjYP4r7_QG7p9FDQeOJWqJs9oIg7ORFn5reBUHqiIeF8mmr_ILug0Mfw9iZjMjUzZJMPiKJcjNvAlvpIhC88CWdjLVu5JCsQY1-kHMXjiKXpLQimmQE7WgApSUVD8hpmWUgUh5u3FfCKnJh0Hvb2-8d9A5777oxXBsfyAiLkhgrnlEZEZZS_cjovTX5E9FgR8D4aoRTFZa4FuNuuY6GgxEGmYuUNvkJPJanCjNJyCVrl_vphtPfFZnpThxpw469LXF1v_oHE0g5OikGAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. A hit on the named value is a high-confidence persistence indicator.

---

## Query 9: Miasma runtime / cross-platform persistence artifacts on disk

**Purpose:** Sweeps for Miasma runtime and persistence artifacts on disk — the `.miasma` runtime path / lock file, the Linux `miasma-monitor.service` unit, and `sync.js` in an OS-specific NodeJS masquerade path. Complements the Windows Run-key hunt with Linux/macOS coverage.  
**Severity:** High  
**MITRE:** T1543.002, T1036.005, T1074.001
<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "Persistence"
title: "Miasma runtime/persistence artifact on disk on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: deviceName
recommendedActions: "A Miasma runtime/persistence artifact was written (.miasma runtime path, miasma-monitor.service, or sync.js in a NodeJS masquerade dir). Isolate the host, remove persistence, capture artifacts, and hunt the full chain (Queries 1/3/4/5/6/8). Rotate credentials from the host."
adaptation_notes: "Scoped to the `.miasma` path and the named systemd unit for fidelity — `node.lock` alone is generic and deliberately excluded as a standalone anchor. CD-ready."
-->

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_cs ".miasma"
    or FileName =~ "miasma-monitor.service"
    or (FileName =~ "sync.js" and (
        FolderPath has ".local/share/NodeJS"
        or FolderPath has "Application Support/NodeJS"
        or FolderPath has ".config/NodeJS"
        or FolderPath contains_cs @"\NodeJS\"))
| project Timestamp, DeviceName, FolderPath, FileName, SHA256,
    InitiatingProcessFileName, InitiatingProcessCommandLine, DeviceId, ReportId
| sort by Timestamp desc
```

**Detection Wizard:** [Open Query 9 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V7U7bMBR9lav8aqU0aaHtJqRNq2CITuNjtNJ-EIQs56YxJHZmO5So655910m_gG7jAZY_cXw_fc7xzcKTLEfvyDsXzOQMdCmtyBFC4FoZ0ykyZhOlcyhQG2EsSo7AtBUJ49aAkhAL8-D53o8SdTXFJ0u5TvBRcDwVGX5-RGlNJH_CPEWNIOQMjRVK3rkqrTZ8BDZTrV7a3vqcqixGfcVsCikzd9xA5AV53V7kRRLoURpc9gtqHT78Intj7uRKCqt0YFC7DnbcW8_9TSV5cG8iD5iModW4ued5cVc5U5xloUmZxvBCxfhlsk677uRlyKgoMsGZOyZMyqJQ2r4xMuBKJmL2T29ys0zIGpxP5BatAqLIa9dIFlrdI7cwJZSNZXnhQ0OKg8DfSeVvgPRhcjY6GAz9puiYkBR0Bjm70oqjMVu_V6ZjleeE41chcV1nHPtwje7o45jUocsMT9BwLQoHC2lkMkcsDJC24IX0HCN_VRtE5UG31webIqyEsQkuHDwhEGkPkFDHfu1FnZVPsF8kUNKnX1ddqYJUSp9wOemYArlIBIcGX8iZcTpncVMoADp5kWHuRF4X-i5krOYGrkvZecAKUmoL5oJ6qlsIc8YvJ0TfIyWZYUDIsAy1nQqbvb6E4T4UNiDQe7HYkrpcrpP9x3kfzolGSil5NZbn5GLReEfDru8Jaak_lp2pUtNWL-iuYJwgBQtbEYapmKVrdI-ZxZnSbvtqCx5Zc2E1TpGnUlAhSnXjTXuD_mHQ7R6QedrrHg5pPWjW7_q07nm3dDWQ0_VBGWM84o40CvVG8BYpzGlozKlH2obWPob8P3Dhu3myy8Ie4GOh2wGMjaI_ANagp8oQgRpzgnVXOT5wVthS70io4blmxUUmZZYBT2lkQesb5RdooBcehv1wEA7D91TnWllXhmuMiWTBMpKsVvmmrqPQGWx1golwA6gG6max2p1WRX2BGE9pCm2cx_GpwCwmz4W3HkybHxQtlyQAMzIG6bdldYnL2-VvPqd97xIHAAA) — prefilled every 1 h rule (adapted: time window ago(30d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

**Expected results:** 0 in an unaffected environment. A hit indicates Miasma runtime staging or cross-platform persistence.

---

## General Tuning Notes

1. **IOC refresh.** The tarball/injected-file/`sync.js` hashes (Queries 1/3), the IPFS CIDs (Queries 4/6), and the C2 IP (Query 5) are point-in-time. Operators rotate infrastructure and rebuild payloads after disclosure — refresh from current Microsoft TI / VirusTotal and re-run direct-match sweeps in Sentinel Data Lake (>30d) for retrospective coverage beyond the 30-day Advanced Hunting window.
2. **Prefer behavioral over hash where possible.** Queries 3 (sync.js in NodeJS dir), 6 (detached node child), 8 (`miasma-monitor` Run value), and 9 (`.miasma` artifacts) key on filenames, paths, and named artifacts rather than hashes, so they survive payload rebuilds. Pair a behavioral hit with a hash/network hit to raise confidence.
3. **`--ignore-scripts` is not coverage.** This campaign executes at import/require time, not via a lifecycle hook. Do not treat install-time scanners or `--ignore-scripts` as mitigation; hunt the import-time execution and dropped artifacts.
4. **IPFS anchoring.** Anchor the network hunt on the specific IPFS CID (Query 4). A bare `ipfs.io` filter is legitimate-traffic-heavy (documentation/gateway browsing) and should be a hunting lead only — never a standalone alert.
5. **Obfuscated-loader heuristic (Query 7) is hunt-only.** The `_0x` obfuscator prefix is generic; corroborate any hit with a masquerade-dir, IPFS-CID, or C2 hit before escalating. Left `cd_ready: false` deliberately.
6. **Generic filenames.** `node.lock` is generic and deliberately scoped to the `.miasma` path in Query 9. `sync.js` is only meaningful inside a NodeJS masquerade dir — never alert on `sync.js` alone.
7. **CD-readiness summary.** Queries 1, 2, 3, 4, 5, 6, 8, 9 are `cd_ready: true` (high-fidelity IOC or campaign-specific behavioral anchors); Query 7 is `cd_ready: false` (generic obfuscator heuristic, hunt-only). Add `DeviceId`/`ReportId` are already projected for custom-detection entity mapping.
8. **Telemetry gaps.** macOS shell-RC persistence (`.zshrc`/`.bashrc`/`.bash_profile` injection) and the decentralized fallback channels (Nostr, Ethereum, BitTorrent DHT, libp2p) are not reliably captured by the endpoint tables here — treat their absence as a coverage limitation, not an all-clear.

---

## References

- Microsoft Threat Intelligence — [Unpacking the AsyncAPI npm supply chain compromise and import-time payload delivery](https://www.microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery/)
- MITRE ATT&CK — [T1195.002 Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/002/)
- MITRE ATT&CK — [T1036.005 Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- MITRE ATT&CK — [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- Companion files: [`queries/threat-intelligence/2026-06/mastra_npm_supply_chain.md`](../2026-06/mastra_npm_supply_chain.md), [`queries/threat-intelligence/2026-05/npm_dependency_confusion.md`](../2026-05/npm_dependency_confusion.md), [`queries/threat-intelligence/2026-03/npm_supply_chain_attack.md`](../2026-03/npm_supply_chain_attack.md)
