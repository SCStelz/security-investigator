# DNS Hijacking via SOHO Router Compromise — Detection Queries

**Created:** 2026-04-08  
**Platform:** Microsoft Defender XDR  
**Tables:** DeviceNetworkInfo, DeviceNetworkEvents, DeviceRegistryEvents, DeviceProcessEvents, EntraIdSignInEvents, CloudAppEvents  
**Keywords:** DNS hijacking, SOHO router, DNS settings modification, DHCP poisoning, adversary-in-the-middle, AiTM, Forest Blizzard, Storm-2754, dnsmasq, DNS resolver, DnsAddresses, DHCP DNS  
**MITRE:** T1584.002, T1557, T1040, TA0042, TA0006, TA0009  
**Domains:** endpoint, identity  
**Timeframe:** Last 7-30 days (configurable)

---

## Context

Based on [Microsoft Threat Intelligence blog (2026-04-07)](https://www.microsoft.com/en-us/security/blog/2026/04/07/soho-router-compromise-leads-to-dns-hijacking-and-adversary-in-the-middle-attacks/): Forest Blizzard (Russian military intelligence) and its sub-group Storm-2754 have been compromising vulnerable SOHO devices at scale since August 2025, modifying their DNS settings to redirect DNS traffic through actor-controlled infrastructure. Compromised routers push malicious DNS resolvers to connected Windows endpoints via DHCP, enabling passive DNS collection and selective TLS AiTM attacks against high-value targets (Microsoft Outlook on the web, government servers).

**Attack chain:**
1. SOHO router compromised → DNS settings modified (dnsmasq on port 53)
2. Connected endpoints receive malicious DNS via DHCP lease renewal
3. Actor passively collects DNS queries for reconnaissance
4. Selective AiTM against priority targets (spoofed TLS certificates for Microsoft 365 domains)

**Key detection surfaces in MDE telemetry:**
- `DeviceNetworkInfo.DnsAddresses` — Periodic snapshots of each device's configured DNS servers (the PRIMARY detection surface for DHCP-driven DNS hijacking)
- `DeviceNetworkEvents` — Port 53 outbound connections to unusual external resolvers
- `DeviceRegistryEvents` — DNS-related registry modifications (limited coverage for DHCP-driven changes)
- `DeviceProcessEvents` — Command-line DNS modification via netsh/PowerShell/wmic
- `EntraIdSignInEvents` — Post-compromise risky sign-ins from stolen credentials

---

## Quick Reference — Query Index

| # | Query | Use Case | Key Table |
|---|-------|----------|-----------|
| 1 | [DNS Configuration Drift — Baseline vs Recent](#query-1-dns-configuration-drift--baseline-vs-recent) | Dashboard | `DeviceNetworkInfo` |
| 2 | [Non-Corporate External DNS Resolver Detection](#query-2-non-corporate-external-dns-resolver-detection) | Detection | `DeviceNetworkInfo` |
| 3 | [DNS Server Change Timeline per Device](#query-3-dns-server-change-timeline-per-device) | Investigation | `DeviceNetworkInfo` |
| 4 | [Suspicious DNS (Port 53) Traffic to Non-Standard Resolvers](#query-4-suspicious-dns-port-53-traffic-to-non-standard-resolvers) | Investigation | `DeviceNetworkEvents` |
| 5 | [DNS-Modifying Process Detection](#query-5-dns-modifying-process-detection) | Detection | `DeviceProcessEvents` |
| 6 | [Fleet DNS Anomaly — Rare DNS Servers](#query-6-fleet-dns-anomaly--rare-dns-servers) | Detection | `DeviceNetworkInfo` |
| 7 | [DHCP-Assigned External DNS — The SOHO Router TTP](#query-7-dhcp-assigned-external-dns--the-soho-router-ttp) | Investigation | `DeviceNetworkInfo` |
| 8 | [Post-Compromise AiTM — High-Risk Sign-Ins](#query-8-post-compromise-aitm--high-risk-sign-ins) | Investigation | `EntraIdSignInEvents` |
| 9 | [Post-Compromise Mailbox Access — Search and MailItemsAccessed](#query-9-post-compromise-mailbox-access--search-and-mailitemsaccessed) | Investigation | `CloudAppEvents` |
| — | [How to Build Your Organizational DNS Baseline](#how-to-build-your-organizational-dns-baseline) | Dashboard | `DeviceNetworkInfo` |


## Queries

### Query 1: DNS Configuration Drift — Baseline vs Recent

**Purpose:** Detect devices whose DNS servers changed by comparing a 30-7d baseline against the most recent 7 days. This is the signature of a SOHO router compromise where the router's DHCP settings are modified to push actor-controlled DNS.  
**Severity:** Medium  
**MITRE:** T1584.002, T1557  
**Tuning Notes:** WSL2 NAT adapters (`172.x.x.1` pattern on virtual adapters) and VPN transitions (office ↔ home) will produce expected drift. Add `where not(NetworkAdapterName has "WSL")` and corporate-specific VPN adapter whitelists to reduce noise. Home workers changing Wi-Fi networks will show gateway DNS changes — correlate with the non-RFC1918 external DNS detections (Query 2/7) for higher-confidence findings.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Uses let blocks and join — complex baseline query not suitable for CD. Use as a hunting query."
-->

```kql
// DNS Configuration Drift — Baseline vs Recent per Device
// Detects devices whose DNS servers changed recently compared to their own 30d baseline
let BaselineWindow = DeviceNetworkInfo
    | where Timestamp between (ago(30d) .. ago(7d))
    | where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
    | mv-expand DnsAddress = parse_json(DnsAddresses)
    | extend DnsServer = tostring(DnsAddress)
    | where isnotempty(DnsServer) and DnsServer !startswith "fec0" and DnsServer != "::1"
    | summarize BaselineDnsServers = make_set(DnsServer) by DeviceId, DeviceName;
let RecentWindow = DeviceNetworkInfo
    | where Timestamp > ago(7d)
    | where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
    | mv-expand DnsAddress = parse_json(DnsAddresses)
    | extend DnsServer = tostring(DnsAddress)
    | where isnotempty(DnsServer) and DnsServer !startswith "fec0" and DnsServer != "::1"
    | summarize RecentDnsServers = make_set(DnsServer), LastSeen = max(Timestamp) by DeviceId, DeviceName;
RecentWindow
| join kind=inner BaselineWindow on DeviceId
| mv-expand RecentDns = RecentDnsServers
| extend RecentDnsStr = tostring(RecentDns)
| where not(set_has_element(BaselineDnsServers, RecentDnsStr))
| project LastSeen, DeviceName, NewDnsServer = RecentDnsStr, BaselineDnsServers, RecentDnsServers
| order by LastSeen desc
```

---

### Query 2: Non-Corporate External DNS Resolver Detection

**Purpose:** Flag devices configured with DNS servers that are external (non-RFC1918), not Azure Wire Server, and not well-known public DNS providers. In the Forest Blizzard campaign, compromised SOHO routers push actor-controlled external DNS IPs that don't match any well-known provider.  
**Severity:** High  
**MITRE:** T1584.002  
**Tuning Notes:** Add your organization's legitimate ISP DNS ranges and any corporate external resolvers to the exclusion list. IPv6 ISP DNS (e.g., `2001:558:feed::*` for Comcast, `2600:*` for various ISPs) should be evaluated per-environment. The query excludes well-known public DNS by IP — add public DoH/DoT provider IPs if relevant.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "Non-Corporate External DNS Resolver on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: DeviceName
recommendedActions: "Verify the external DNS resolver IP is a legitimate ISP or corporate DNS. If unknown, check whether the device is connected through a SOHO router that may have been compromised. Reset DNS settings and investigate the router."
adaptation_notes: "Single table, mv-expand + summarize arg_max produces row-level output per device+DNS pair. Add DeviceId and ReportId in project."
-->

```kql
// Non-Corporate External DNS Resolver Detection
// Flag devices using DNS servers outside corporate/well-known ranges
DeviceNetworkInfo
| where Timestamp > ago(7d)
| where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
| mv-expand DnsAddress = parse_json(DnsAddresses)
| extend DnsServer = tostring(DnsAddress)
| where isnotempty(DnsServer)
    and DnsServer !startswith "127." 
    and DnsServer != "::1" 
    and DnsServer !startswith "fec0"
// Exclude well-known public DNS providers
| where DnsServer !in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", 
    "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2")
// Exclude Azure Wire Server
| where DnsServer != "168.63.129.16"
// Flag non-RFC1918 (external) DNS servers — not internal, not well-known, not Azure
| where not(
    DnsServer startswith "10." or 
    DnsServer matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or 
    DnsServer startswith "192.168.")
// Exclude IPv6 link-local (router advertisements)
| where not(DnsServer startswith "fe80")
| summarize 
    arg_max(Timestamp, NetworkAdapterName, IPv4Dhcp),
    DeviceCount = dcount(DeviceName)
    by DeviceName, DeviceId, DnsServer
| project Timestamp, DeviceName, DeviceId, DnsServer, DhcpServer = IPv4Dhcp, 
    NetworkAdapterName, DeviceCount
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 2 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W23LjNgz9FVQvlWdsRdK6uc2k0zROJn7YbGbttg9RmmEkWOJGIrUk5di5_HtBXWI540y3741GjkgBIHBwAOHZEaxA59i5kmJ0JlUpFTMI5yuDSrAcJlcz-Ipa5ktUMEGDseFSOEPne4VqPceVId29PfhP6pEgjYucpZDgkseoodJcpLW0RkWyGmRlNE8Q4s7o3iPm-ehByEcBiokUdSQmtfoVmkepHqZiISPxAo8ZKgRuJexhd4YX6A7gV2CpdMNxNugJaSENFqVZuxOhT5NEodaoB8BEAq3Z04SVFM3MMFNpODmByPmjjBxrpFiOcFVa2Y02nEDJlMa7b1qKbatWhQDDRn5WB0riRmqjyN2e8IcuNkr0GuiPbRn6SRumjH7kJiMXg_DAixzYKWhDOD4OPnq9ZWeBsW-DpYSdr-K8ooz08lBW9zmP67yVSi4pX0pvXO_Z5ALcyDn06ityhtAsxt64WQRefXULn652ceTVV72ovaX34yMvCMLubuRC_9DbP_DCMLT3uz3f3s3e2COBznizIOnBVoSnTxW5_xennyaAnTFZGIN9OuGTF4Tk0X6LU01sQfXw9eIsOAoOwcW2HAZbDI-q0A_GJGmIrI3AsF5tAG7WtTsbF2jLbaDYOLOde9-mXip4L1UwE2dUbQpTXMFvkfN3cBBGkecGN_ujo9uX8Ma3_z7d-MHtgPZ3W9k-64jAJBDeQzi9Xu5DzsXDKJcxNQJXUUGTMkvIhOEaCxSmz3Mb1QdnLPDQr-2_gK6Kgin-hB11VXpXsJU7pxonnaIcvivbK-puQ-vNeJLF5WDYBlP3jTNZCUMFmMT2wW2bCSm09XW_hs3esH2eJsMNFtYlIv43amvQc-FftOiRfHmr_865juC7Aug5TL1XVTlOUMeKl3U3Pna2mmksxYKnxJkEagT7pDMZM4QaQsdJcHtUHfQI1-f_sO4R29zcWfweTAWdgXAhqY8Z-D3nT09MJRATMIynxOhYFiReEAUSmH25_AINMzTZ0xmw2Eg1ogiMknlOItj_lEyv2wgSKX42DZ_JtfWWW60vHgHFciLbnJv8R79wUsDz8yZ9r6-dkf_h_gG4FwppLBDxeio-c0HHaOc4GI_9oVM3uCXLL2WlaDMce34L7AwpYG7WhGrG06zD-4xylEpltye4QKHxfMl0M3oU3CicY5wJTseRuRtnHvxySDb90Lml8kAKmvpLgslpPW-QiPMnnbJY12Btxai61E-v6VsLDHJMOY0MliPT2bVtgG8jiFUgyBdQibY9UzuNH2wHI7uqNt6wwpoiVAU1BgLVZAR6StD1M9AgW7A1ZGyJcI8o-snyLCnRtGwyhgYEXdOCi6UdbFLrjz2wsWbhp45KQBJcXPA27Jvndne-Lm0NfGZxxgW-CU-TC455QpLPziXNIVfNMLipAOeVkqdPaX6hQc-oCl9vX_8BCFof-jQKAAA) — prefilled every 24 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

---

### Query 3: DNS Server Change Timeline per Device

**Purpose:** Track DNS configuration changes over time for each device — creates a chronological timeline of every DNS server change. Essential for incident response: shows exactly when a device's DNS was modified (e.g., when DHCP lease from compromised router took effect).  
**Severity:** Informational  
**MITRE:** T1584.002  
**Tuning Notes:** The `serialize` + `prev()` pattern detects any change in the full DNS config string. Filter out known adapter cycling (WSL, VPN reconnects) by adding adapter-name exclusions. Reduce time granularity from `1h` bins to `4h` or `1d` for longer lookbacks.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Uses serialize + prev() window function — not supported in custom detections. Hunting/IR query only."
-->

```kql
// DNS Server Change Timeline — Chronological DNS config changes per device
DeviceNetworkInfo
| where Timestamp > ago(14d)
| where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
| summarize arg_max(Timestamp, DnsAddresses, NetworkAdapterName, IPv4Dhcp) 
    by DeviceId, DeviceName, bin(Timestamp, 1h)
| extend DnsConfig = tostring(DnsAddresses)
| order by DeviceName asc, Timestamp asc
| serialize
| extend PrevDnsConfig = prev(DnsConfig), PrevDevice = prev(DeviceName)
| where DeviceName == PrevDevice and DnsConfig != PrevDnsConfig
| where isnotempty(PrevDnsConfig)
| project Timestamp, DeviceName, NewDns = DnsConfig, PreviousDns = PrevDnsConfig, 
    NetworkAdapterName, DhcpServer = IPv4Dhcp
| order by DeviceName asc, Timestamp asc
```

---

### Query 4: Suspicious DNS (Port 53) Traffic to Non-Standard Resolvers

**Purpose:** Detect devices sending DNS queries (port 53) to external IPs that are not well-known public DNS resolvers or internal infrastructure. Forest Blizzard's actor-controlled DNS servers listen on port 53 using dnsmasq.  
**Severity:** Medium  
**MITRE:** T1584.002, T1071.004  
**Tuning Notes:** DCs running `dns.exe` legitimately query root nameservers (192.48.79.30, 199.19.56.1, etc.) — exclude root hints or restrict to non-`dns.exe` processes. ISP DNS resolvers on remote worker devices will appear — add known ISP ranges or correlate with `DeviceNetworkInfo` to identify which DNS was DHCP-assigned vs manually configured.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "CommandAndControl"
title: "DNS Traffic to Uncommon External Resolver {{RemoteIP}} from {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: DeviceName
recommendedActions: "Investigate the external DNS resolver IP. Check if this is a known ISP resolver or a potentially actor-controlled DNS server. Correlate with DeviceNetworkInfo to determine if this was DHCP-assigned from a SOHO router."
adaptation_notes: "Remove summarize, convert to row-level output with DeviceId and ReportId. May need to inline well-known IP list."
-->

```kql
// Suspicious DNS (Port 53) to Non-Standard Resolvers
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemotePort == 53
| where ActionType in ("ConnectionSuccess", "ConnectionFound")
// Exclude well-known public DNS
| where RemoteIP !in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", 
    "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2")
// Exclude Azure Wire Server and loopback
| where RemoteIP != "168.63.129.16" and RemoteIP !startswith "127."
// Exclude internal DNS and root nameservers (DCs query root hints legitimately)
| where not(RemoteIP startswith "10." or 
    RemoteIP matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or 
    RemoteIP startswith "192.168.")
// Exclude DNS server processes querying root hints
| where InitiatingProcessFileName != "dns.exe"
| summarize 
    ConnectionCount = count(),
    DeviceCount = dcount(DeviceName),
    Devices = make_set(DeviceName, 20),
    Processes = make_set(InitiatingProcessFileName, 10),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by RemoteIP
| order by DeviceCount desc, ConnectionCount desc
```

**Detection Wizard:** [Open Query 4 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCuVWbU_jOBD-K3P5skUq2SR0eZM4HdeCqHTLVtuu7gPlViaZthaJ3bUdSoH-93ucNG1BcH_gCKF4Zjwvzzwe9zlQouDgNBiWdi5TqUtLveshtQbaOPpysEcjIyYTmZLTdK3V_tAJlQmT0Xe2On9gY4N28Ktksxzxo4Ojz5_pQ18f-hirHj_IlK_ZLbS5v3hg5SB8ocWMDZNUU7ZOavXTyYJbe_Q7ialuJZ3Z3tboOxfacRXr7Azhtprz1O8dLefeE7XGQVcrxZVwWKYpWzsO2rQrvtSlysYBvKOci8c0LzOmBef5_r3SC0Xz8i4HJqjubfz-gH6rgxyH1VO79v92wk69iMPqaRYRnvXiJKyeaqEIP9B3TsI4Tpq3tkui4_DwKEySxL9vZJF_a1knhEHjvF4kb8s6fyqR_d8Sf4Zs0A1CdyjXen4n0vv36jvzaR0i2kEYJ8jucBxUe7YW1gnj7EK6mTdNjsJx8CqmVI6NEnnFD7_VaO3IU9FWKVhq9bqWKl7Vuhm2WMp5KkEB4Thf7rReadfaBH8dO0Jo0mYN58YILtIZWzI85Uf6Yxz8Ex8l43HYim8O909uX5KbyH8c3ETx7R7k7zp5HekEQAOUt_D6CuuiaG60JxuvCwOrd2rbVtNXqFE4qAf1hkuZ8zWwqZHPlA35kT2iL2TLohBGPvE6ty2Fu6AwTgKl_rO116719TFrdFmtXJ89RHhtZmFSiHv-aXnXqE1J1BgONiXtmH5YQJvizc5LaawbMiu_U6rWCCcbgBbzxuAvsdWLxx19rb5bbhqBCWTKnHtsUyPnvnjMoR47AEHZuhLLKvOA-3Z49CVkrfnOYML0qinZH1hyM-FI1Mx6_9yDOevZ5Ymx4bNUE4O8TZk6nKqQLjXsHP2Zy6cnTLxPlkTqtNlPtXJG5zlnOwQBv6V1qFgjUp0aldZnjZ4Xwv4KUanI2biRdLmf2n7vzoD-oVJdFNh90RTTTFh6fm7QWq1oYnQBybalq1Xj-f8B4sQw8lfpsq--SlU6tsFp3OlE7aBK4kHkV7rE1XaadMJojcyQ4V26JWApOJNl0UDWxTiaauMVXcCPcXausm6dG2wK6QyPOJ0piZjweROM4i_HcBwlUI_i6Ah3QNQJbkFj9g0EypzVlxbMg7568LffFGGAKW9B3kUQiIfUnXF6T3ICM2kJv4JqyPvDwdYSUAtAA4xwSvN8-V9owqc2hnMfuxp0r-7pvppo3_YMNDE4xLyJvRC4-6-6g31hrZwq-Kw4J2j47eobph4gN74RPge37PFE-plR1XvzvJb6CxvlfxUpBiRvjPvZpeQ8g-VzcKWtu66_wGzJHKzQRnuOqYTvI2ARr25X_wJ5goD86AgAAA) — prefilled every 24 h rule (adapted: time window ago(14d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `DeviceName`, `Timestamp`.**

---

### Query 5: DNS-Modifying Process Detection

**Purpose:** Detect command-line execution of tools that modify DNS settings (netsh, PowerShell Set-DnsClientServerAddress, wmic, reg.exe). While the Forest Blizzard campaign modifies DNS via DHCP (router-level), an attacker with endpoint access could also force DNS changes via these tools.  
**Severity:** High  
**MITRE:** T1584.002, T1112  
**Tuning Notes:** Low noise in managed environments — DNS changes via CLI are unusual. Legitimate IT scripts (e.g., VPN connection scripts) may trigger this. Add process parent whitelists for known management tools. The `ipconfig /flushdns` pattern is excluded (cache flush, not a DNS server change).

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "DefenseEvasion"
title: "DNS Settings Modified via Command Line on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: DeviceName
recommendedActions: "Review the command that modified DNS settings. Determine if this was a legitimate IT action or an attempt to redirect DNS traffic to an attacker-controlled server."
adaptation_notes: "Row-level output, single table. Remove flushdns exclusion comment, add DeviceId and ReportId."
-->

```kql
// DNS-Modifying Process Detection — CLI tools changing DNS settings
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("netsh.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "reg.exe")
| where ProcessCommandLine has_any ("DnsClientServerAddress", "DhcpNameServer", 
    "NameServer", "dnsservers")
    and ProcessCommandLine has_any ("set", "add", "change", "new")
// Exclude DNS cache flush (benign)
| where not(ProcessCommandLine has "flushdns")
| project Timestamp, DeviceName, DeviceId, FileName, ProcessCommandLine, 
    InitiatingProcessFileName, InitiatingProcessCommandLine, 
    AccountName = InitiatingProcessAccountName, ReportId
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 5 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1V3W7aMBR-lSNfUSlQqLppqrRJHbQqUqmqgrSLUlWefSDeHDuzHShl7Nl37ITCVqTuAcYVcc7f9-OTNTO8QHbGBjfj9shKNVspM4dbZwV6DwMMKIKyhmXsR4VuNcGnQNHHx_BGAkyrk27vFPrXQwjWag8i52YeYykTPIZA__3UDHChBDb5Fws0gQ5_wjJHh0Ah6GO5x6AKbB3BJ-Bz2-rlR7uYS6XxhkBQ8C9oTZnB4PMOPuGUZTBlpV2i8zlqvXe23I8Qhdw9LAsldk8O5_XDXr9m1L4tCm7ktTIIOfeP3Kxi94Hxfa0IxRjdAt25lI6C62qDXJRx0vpVOjNAvyn765RJ43169Kl1DKJeb7QmTutsLmWDLFLeQDG4TLVIuosnoSuJSQjBRY4w05XPofUVjZqbPazGhtbhplQxJdGkDTuls99Ie5iQUj7wosyg1jaC2_4fyuxFsOwAni0lQ6OC4tEiTcwu6dWrA-nnQtjKhGSLj68z9l5ncIeldWEoyeKu0jhAL5wqk-npWiQ_g6hbtHVET4YQVfK4nTXeDjkPUKTb8Ie9oZXcSEijC8fRhTDG0D7skgyi-zJoXHfUgS85wabq5HJLEQE-a_X8zJ0k3YqSk1h1V4U-9V0oDoOr_i20nK0CurbGBeqjjNwDPAQuvqODpQo5oJGlVSYAF-niEiFaAtfewsw60Zgj-censjSExxpuh6jiGl2YqKCb5RFh1ZBH9UAyZTXaQLINMbZe7zyx2Wzr_Of8nzifOaQlbMRqaEbKUC_Pzt53M0YlCRLXV7ZydNTrdBtexzSJU2FFpOZqnm_p7vOAc-tWiesZGo8XC-7rLV-o4HCCIjeKelG1ezbpvftw2ul2T-j1pNfrnbAHuioY9SFEKM_TwqdQdkfa4jJx16i3p1K0xL5OnfSxcEWUV5GoufKwpMXCQeOcLmxBU8JwQmTVuruGUCzKQJyQYlK5aJRYNDg-mykRz_dobwtrgrNaU-t6n0YayQLECSFXcS-kye_XzelkVUZDj2gr0lwvwUN5qVBLilyzK-vT5kjsbb3MNiSDP6etTZ_H4CrcPGx-A28w93pcBwAA) — prefilled every 1 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(1h)); review the entities and alert text, then click Save. Nothing is deployed until you do.

---

### Query 6: Fleet DNS Anomaly — Rare DNS Servers

**Purpose:** Identify DNS servers that are used by very few devices in the fleet (≤2). In a SOHO DNS hijacking scenario, a compromised router only affects devices on that network segment — producing a DNS server seen by just 1-2 devices while the rest of the fleet uses corporate DNS.  
**Severity:** Medium  
**MITRE:** T1584.002  
**Tuning Notes:** Adjust the `DeviceCount <= 2` threshold based on fleet size. Larger fleets can increase to `<= 3`. Remote/home workers will have unique gateway DNS — correlate rare DNS servers with RFC1918 gateway addresses (192.168.x.1, 10.0.x.1) to identify home network DNS. The highest-priority findings are rare DNS servers that are ALSO external (non-RFC1918).

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Statistical fleet-wide aggregation — requires dcount across all devices. Hunting query only."
-->

```kql
// Fleet DNS Anomaly — Rare DNS Servers (used by ≤2 devices)
DeviceNetworkInfo
| where Timestamp > ago(7d)
| where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
| mv-expand DnsAddress = parse_json(DnsAddresses)
| extend DnsServer = tostring(DnsAddress)
| where isnotempty(DnsServer) and DnsServer != "::1" and DnsServer !startswith "fec0" 
    and DnsServer !startswith "127."
| summarize DeviceCount = dcount(DeviceName), 
    Devices = make_set(DeviceName, 20),
    Adapters = make_set(NetworkAdapterName, 10)
    by DnsServer
// Rare = used by very few devices
| where DeviceCount <= 2
// Exclude well-known public DNS
| where DnsServer !in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", 
    "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2", 
    "168.63.129.16")
// Flag external vs internal
| extend IsExternal = not(
    DnsServer startswith "10." or 
    DnsServer matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or 
    DnsServer startswith "192.168.")
| order by IsExternal desc, DeviceCount asc
```

---

### Query 7: DHCP-Assigned External DNS — The SOHO Router TTP

**Purpose:** The highest-fidelity query for the Forest Blizzard TTP. Specifically detects DHCP-configured interfaces where the DHCP server assigned non-well-known external DNS resolvers. This is exactly what happens when a compromised SOHO router serves malicious DNS to connected endpoints.  
**Severity:** High  
**MITRE:** T1584.002, T1557  
**Tuning Notes:** This query requires the DHCP field (`IPv4Dhcp`) to be populated — only works for DHCP-configured IPv4 adapters. ISP DNS resolvers assigned by home ISP routers will appear (legitimate). Add known ISP DNS ranges per geography to reduce noise. The combination of DHCP server = typical home gateway (192.168.1.1) + unknown external DNS = strongest indicator.

<!-- cd-metadata
cd_ready: true
schedule: "24H"
category: "DefenseEvasion"
title: "DHCP-Assigned External DNS Resolver on {{DeviceName}}"
impactedAssets:
  - type: device
    identifier: DeviceName
recommendedActions: "A DHCP server assigned a non-standard external DNS resolver to this device. Verify the DHCP server (likely a home/SOHO router) has not been compromised. Check the DNS resolver IP for threat intel. Reset DNS settings and investigate the router firmware."
adaptation_notes: "Single table, mv-expand + summarize arg_max produces row-level per device+DNS pair. Add DeviceId and ReportId."
-->

```kql
// DHCP-Assigned External DNS — The SOHO Router Compromise TTP
// Highest-fidelity query: detects DHCP-configured devices receiving unknown external DNS
DeviceNetworkInfo
| where Timestamp > ago(7d)
| where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
| where isnotempty(IPv4Dhcp) // Only DHCP-configured interfaces
| mv-expand DnsAddress = parse_json(DnsAddresses)
| extend DnsServer = tostring(DnsAddress)
| where isnotempty(DnsServer) and DnsServer != "::1" and DnsServer !startswith "fec0" 
    and DnsServer !startswith "127."
// Flag external (non-RFC1918, non-Azure) DNS
| where not(
    DnsServer startswith "10." or 
    DnsServer matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or 
    DnsServer startswith "192.168." or
    DnsServer == "168.63.129.16")
// Exclude well-known public DNS providers
| where DnsServer !in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", 
    "149.112.112.112", "208.67.222.222", "208.67.220.220", "4.2.2.1", "4.2.2.2")
// Exclude IPv6 link-local
| where not(DnsServer startswith "fe80")
| summarize 
    arg_max(Timestamp, NetworkAdapterName, IPv4Dhcp),
    Occurrences = count()
    by DeviceName, DeviceId, DnsServer
| project Timestamp, DeviceName, DeviceId, DnsServer, DhcpServer = IPv4Dhcp, 
    NetworkAdapterName, Occurrences
| order by Timestamp desc
```

**Detection Wizard:** [Open Query 7 in the Detection Wizard](https://security.microsoft.com/v2/custom_detection#customDetectionRule=H4sIAAAAAAACCu1W23KjOBD9lV6e7CqbAOPJrSpb642Tih8mScXefQmZlAKN0QQkVhK-5PLv0wITE48zs_u-pigjdHS6-7S6xbMjWI7OsTO6OL3uD7XmM4ExnC0NKsEyGF1OICwDzx_ANEWYXF1cwY0saRam02un5_xTolpNcWmIY28P_jvNqcwLJXOu0TKGgkgu-CxFbfoJjzHjZgWVkWOI0WBkdG0kkiLhs1KRmRjnPEINCiPkcy5mUIpHIRcCsOVAKEYV7hLNQqrHsUhkKF5gkaJCoEVkkUtxb3iOnS78DmwmO8Eg7bZAWkiDeWFWnZHQwzhWqDXqLjARw5p2GLOCbE4MM6WGkxMInb-K0NlJMr6eD0ZpVHSBgr4S2eqHyLggroRRcJYgn_dxWVhjG_NwAgVTGu-_aSneu2WXWAFq_ATVnOQ-ASO1URRvC_xhjPWiOsANx282quNjP3S2J7RhyugFNykhEow8goQC6PczoB8cuFYiUuE8Y7NN1jpCiv7N-al_5B_2wA6GT6RLt05n4zI53KmNbAy85_eIHqSCbVTOTJRWG2eGS_gjdL76B0EYuh3_dr9_dPcS3Hr279Ot59916f1ulve2jgLX3z-sodvIajvY2f1Prh8cETB0ulXcZ8soK2OEBWZZv967RfmQ8agqHSqQOdWC0pugW1pyAZ3QOXSrK3R6UA8G7qAe-G51NQOPrvXgyK2ualC5SvMDcssPmrvGBR65fOAGQWDvrXeevet3A5cADXk9CLYjpE2_DxkXj_1MRix7n8YPRE3w0Kt4XkCXec4Uf8JmX6nZfc6WnSmVLa3Ji95WJV5Sf-vBW6n16mVXUVQqhcK2jROIZClMp1tPPVAZ1o2iWlk_j-PeRnLrB6XkGzUjaNn9xSp6JAfeyrDxqJF-l9ctL6nVqjLDEepI8cJ2Kmq4tpemO5slJLRRDU2fSypwA39m_OmJqdj2WBcmBUY84SQ_9ZyPuuqm96wTZOksCHQdA2vavC3M1sZtN10qLS0zQmuXOj_X1F9onkWGDC9SZiBlRYGiMiGAUSaa0yCuTwlVnxKVSU0FSyXBJXVWy20k4YUg7wlNba6Q5LN2SSqWoTJTbrJfHG03a-9ACnh-3iTw9bUh-V_wfyV4opBkENFqLL5wQQzaOfYHA6_nVFHNWXYhS0Uvg4HrraWdILlJApKuVtNG8VNmcCaVfT3ChFzFsznTVv-ek3OjcIpRKjiZI7pbZ-p_PiROL6Bpev584NxRqSDFlZOHGA8jmzuCOsPdYrJKTqphEdt87RTTRm6smvWnhgt_k-fJ6ocMdTL-iKQ0g1TmuNcStEvCa9vj4AFJ-JbsLpymGD3WXG2b4-v1plJIebM6Zq7dsWgqHP0bOsZ1dbRyMbffLzPSriJaZzHhKl8whTZFKAyJTZJywdeS3D6v305Xha2ULyxKucA38Dg-55jFhHx2Luiz4XL9rfhWJ84rJVhTbSF9_xlV4uvd63fsjI8CUwoAAA) — prefilled every 24 h rule (adapted: time window ago(7d) -> ingestion_time() > ago(24h)); review the entities and alert text, then click Save. Nothing is deployed until you do. **Before saving, add to the query's final projection: `ReportId`.**

---

### Query 8: Post-Compromise AiTM — High-Risk Sign-Ins

**Purpose:** Hunt for post-compromise activity after DNS hijacking enables AiTM. Forest Blizzard steals credentials via TLS AiTM then accesses cloud resources as a legitimate user. This query (adapted from the Microsoft blog) surfaces high-risk sign-ins that may indicate stolen credential use.  
**Severity:** High  
**MITRE:** T1557, T1078  
**Tuning Notes:** `RiskLevelDuringSignIn == 100` is the highest risk. ErrorCode 0 = successful sign-in, 50140 = "This occurred due to 'Keep me signed in' interrupt" (token refresh). Correlate with the DNS hijacking queries above — if a device had its DNS modified AND the user has high-risk sign-ins, prioritize investigation.

> **Note:** The Microsoft blog used `AADSignInEventsBeta` which is deprecated (Dec 2025). This query uses `EntraIdSignInEvents` (the replacement table). Ensure correct casing: capital `I` in `SignIn`.

<!-- cd-metadata
cd_ready: true
schedule: "1H"
category: "InitialAccess"
title: "High-Risk Sign-In by {{AccountDisplayName}} from {{IPAddress}}"
impactedAssets:
  - type: user
    identifier: AccountDisplayName
recommendedActions: "Investigate the high-risk sign-in. Check if the user's device had DNS settings modified (SOHO router compromise). Verify the sign-in location and device. If credentials were stolen via AiTM, force password reset and revoke sessions."
adaptation_notes: "Single table, row-level output. Replace Timestamp column reference with proper AH format. Add ReportId."
-->

```kql
// Post-Compromise AiTM — High-Risk Sign-Ins (from Microsoft blog, adapted)
// Surfaces successful sign-ins with highest risk level (potential stolen credentials)
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where RiskLevelDuringSignIn == 100
| where ErrorCode == 0 or ErrorCode == 50140
| project Timestamp, Application, LogonType, AccountDisplayName, UserAgent, IPAddress, 
    ReportId
| order by Timestamp desc
```

---

### Query 9: Post-Compromise Mailbox Access — Search and MailItemsAccessed

**Purpose:** Detect post-compromise activity where an attacker (using stolen credentials from AiTM) searches mailboxes or accesses sensitive email items. Forest Blizzard targets Outlook on the web specifically.  
**Severity:** High  
**MITRE:** T1114.002, T1557  
**Tuning Notes:** Scope to specific suspicious user accounts (fill in `AccountObjectId`). Without scoping, this returns all search/mail access events across the organization. Cross-reference with Query 8 results to identify users with risky sign-ins.

<!-- cd-metadata
cd_ready: false
adaptation_notes: "Requires user-specific AccountObjectId scoping — not suitable as a fleet-wide CD without customization."
-->

```kql
// Post-Compromise Mailbox Access — Search and MailItemsAccessed
// Detect attacker searching/reading email after AiTM credential theft
CloudAppEvents
| where Timestamp > ago(14d)
// Uncomment and fill in suspicious account IDs from Query 8 results:
// | where AccountObjectId in ("<suspicious-user-objectid>")
| where ActionType has_any ("Search", "MailItemsAccessed")
| summarize 
    ActionCount = count(),
    Applications = make_set(Application, 10),
    IPs = make_set(IPAddress, 20)
    by AccountObjectId, AccountDisplayName, ActionType
| order by ActionCount desc
```

---

## DNS Server Baseline Reference

### How to Build Your Organizational DNS Baseline

Run this query to catalog all DNS servers in use across the fleet. Save the results and use them to customize the allowlists in the detection queries above.

```kql
// DNS Server Baseline — Catalog all DNS servers in use across the fleet
DeviceNetworkInfo
| where Timestamp > ago(30d)
| where isnotempty(DnsAddresses) and NetworkAdapterStatus == "Up"
| mv-expand DnsAddress = parse_json(DnsAddresses)
| extend DnsServer = tostring(DnsAddress)
| where isnotempty(DnsServer) and DnsServer != "::1" and DnsServer !startswith "fec0"
    and DnsServer !startswith "127."
| summarize 
    DeviceCount = dcount(DeviceName),
    Devices = make_set(DeviceName, 50),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Adapters = make_set(NetworkAdapterName, 20)
    by DnsServer
| extend IsExternal = not(
    DnsServer startswith "10." or 
    DnsServer matches regex @"^172\.(1[6-9]|2[0-9]|3[01])\." or 
    DnsServer startswith "192.168." or
    DnsServer == "168.63.129.16")
| order by DeviceCount desc
```

### Common Legitimate DNS Patterns to Exclude

| DNS Server | Purpose | Notes |
|------------|---------|-------|
| `10.x.x.x`, `172.16-31.x.x`, `192.168.x.x` | Corporate/internal DNS | Add your org's specific IPs to allowlists |
| `168.63.129.16` | Azure Wire Server | Standard for Azure VMs — always exclude |
| `8.8.8.8`, `8.8.4.4` | Google Public DNS | Well-known, generally safe |
| `1.1.1.1`, `1.0.0.1` | Cloudflare DNS | Well-known, generally safe |
| `9.9.9.9`, `149.112.112.112` | Quad9 DNS | Threat-blocking resolver |
| `208.67.222.222`, `208.67.220.220` | OpenDNS (Cisco) | Well-known, generally safe |
| `4.2.2.1`, `4.2.2.2` | Level3/CenturyLink DNS | Legacy but common |
| `127.0.0.1`, `::1` | Loopback | DCs point to themselves |
| `172.x.x.1` (WSL adapters) | WSL2 NAT gateway | Hyper-V virtual networking |
| `fe80::*` | IPv6 link-local | Router advertisements |
| `fec0:0:0:ffff::*` | IPv6 site-local | Legacy, VPN fallback |

---

## Investigation Playbook

When any of the queries above return results:

1. **Triage** — Identify which devices show DNS anomalies
2. **Correlate** — Check if the same devices have high-risk sign-ins (Query 8)
3. **Enrich** — Run the suspicious DNS server IPs through threat intelligence (`enrich_ips.py`)
4. **Verify** — Check `DeviceNetworkInfo` DHCP server field to identify the upstream router
5. **Scope** — Determine if multiple devices share the same DHCP server (indicating router compromise vs single device)
6. **Remediate** — Reset DNS settings, investigate/replace compromised SOHO router, force password reset for affected users, revoke sessions
