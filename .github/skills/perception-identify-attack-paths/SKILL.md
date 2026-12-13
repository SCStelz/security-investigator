---
name: perception-identify-attack-paths
description: 'Find, read, verify and (only after an explicit cost confirmation) start a Microsoft Perception "Identify attack paths" run (Recon Agent, run-reconnaissance playbook) for an Azure subscription via the Perception MCP. Reuses an existing finished session, runs a free Recon-agent access pre-flight and a starting-point shortlist from the Exposure Graph, handles the portal-only selection pause, validates the report (a "succeeded" run with denied access is a coverage failure, not an all-clear), checks High and Medium claims against live data, and compares with the exposure view. Tags Perception output [perception: session ...] until re-checked. Requires the Perception MCP; stops politely if it is not configured. Trigger keywords: "perception attack paths", "identify attack paths", "perception recon", "recon agent", "run reconnaissance", "perception reconnaissance report", "attack paths in subscription".'
threat_pulse_domains: [perception]
drill_down_prompt: 'Find or read the Perception Identify attack paths (Recon Agent) run for subscription {entity} and verify its findings'
---

# Perception — Identify Attack Paths

## Purpose

Use Microsoft Perception's **Recon Agent** to map attack paths in an Azure subscription: from a starting resource (a VM, an automation account, a container app, a web app) to what an attacker would reach **after** compromising it. It **complements** `exposure-investigation`: Recon ranks the blast radius (identities, RBAC, secrets); the exposure skill ranks likelihood (CVEs, reachability). Together they answer both questions.

**Read first:** [`.github/skills/perception-shared/REFERENCE.md`](../perception-shared/REFERENCE.md), especially **§11 (Recon Agent reports)**, plus §1 (preconditions, cost, allow-list), §3 (session lookup), §4 (polling), §5 (validation), §6 (evidence), §7 (output) and §9 (links). This skill applies those rules; it does not repeat them. The queries it uses are in [`queries/cloud/perception_recon_verification.md`](../../../queries/cloud/perception_recon_verification.md).

**Entity:** an Azure subscription ID. If none is given, use `subscription_id` from `config.json` and say so. For one managed identity use `perception-assess-identity-risk` instead.

**Not this skill:** a threat article (`perception-protect-against-threat`), an incident (`perception-investigate-attack`), a single user-assigned managed identity (`perception-assess-identity-risk`).

---

## Workflow

### Phase 0 — Preconditions
**🔴 MCP GATE — before reading the session index, saved reports, `reports/`, or Mission Control findings.** Check that `perception-mcp-*` tools are available (use the tool search tool; they are deferred). **If they are not: your reply MUST begin with the setup guidance in REFERENCE §1.1**, and nothing else is run, written or recommended (offline mode: you may *offer* a saved result labeled "saved result, not re-validated — Perception MCP unavailable" `[asserted]`; write no report, finding or index entry). Then **state the tenant**: the Perception MCP, the Sentinel/Defender MCP and the Azure MCP can each answer as a different tenant than `config.json`; say which one this answer comes from.

### Phase 1 — Subscription and scope
Resolve the subscription (name and ID). Ask what the user cares about only if it changes the starting-point shortlist (for example "internet-exposed" vs "identities"); the portal will ask again.

### Phase 2 — Agent access pre-flight (free, read-only)
Run **Query 1** of the verification file for the subscription. Report one line:
- all four roles held → *"Recon Agent has Reader, Key Vault Reader, Log Analytics Reader and Security Reader on this subscription (graph snapshot)."*
- roles missing → *"The Recon Agent shows no / partial access here (missing: …). Earlier runs on subscriptions like this finish as `succeeded` but report `authorization_denied` and establish nothing. Ask a Security Admin to run the Recon permission script for this subscription first."* A strong warning, **not a block** (the graph can lag).
- `AgentFound = false` → say the check could not run.

### Phase 3 — Lookup before running
REFERENCE §3 plus §11: `session_cache.py search --playbook run-reconnaissance <subscription id>`; match **tags** `playbookId=run-reconnaissance` and `input:subscription=<id>` (never the localized title); **include `running` and `waitingForInput` sessions**; state the scan depth reached (REFERENCE §3.5: the list has a recency horizon of about 7 days since a session's last update, so also check `temp/perception_sessions.json` and any session ID in saved reports or Mission Control findings, and read those by ID). Show candidates (status, createdAt, initiator, size of report). Rank: finished and validated > finished but coverage-failed > waiting. Offer reuse; a waiting session is reported with its question (Phase 6) instead of starting another. A second run for a subscription that already has a waiting or recent one needs an extra warning.

### Phase 4 — Starting-point shortlist (optional, free)
When the user will start a run, help them answer the portal prompt well: a run analyzes only the starts selected, and Microsoft says cost rises with the number of starts. Run **Query 5** (resources ranked by the reach of the identity they can use) and **Query 6** (internet-facing or high-exposure devices), show the top rows, and note the known gap (resource types without a resource → identity edge, such as Automation accounts: add them by hand). This is a suggestion, never a selection.

### Phase 5 — Start (only if nothing reusable, or the user wants a fresh run)
Confirm with REFERENCE §1.3. The confirmation must say: playbook *Identify attack paths* for subscription `<name/id>`; est. Perception cost **$87.50–$325.00** per report (not a quote; a 7-start run was reported by its owner at ≈ $170 USD, so state that cost grows with the number of starts and recommend **a few chosen starts (about 1–3), never "analyse all"**, and tell the user to confirm the actual price in the Defender cost page afterwards); about **18–35 minutes** of compute; outbound HTTPS probes to public endpoints; runs under the Recon Agent's own identity; **read-only**; and **it pauses about 20 seconds after starting for a selection that only the Defender portal can answer — the run cannot finish without it, and abandoned waiting sessions have been seen for days (whether they are billed is unknown).** Include the Phase 2 result. Wait for a yes.

```
perception-mcp-start_session
  playbookId: <GUID of run-reconnaissance from list_playbooks>
  inputs: [{"key":"subscription","type":"azureSubscriptionId","values":["<subscription id>"]}]
```
Record `{kind:"recon", key:"<subscription id>", sessionId, playbook, startedAt}` in `temp/perception_sessions.json`.

### Phase 6 — Poll and the selection pause
REFERENCE §4 / §11.2. Poll `get_session` every 5–9 minutes, one short line per check. On `waitingForInput`: read the question from `get_agent_run_messages` (newest first), **show it verbatim** with the session link, tell the user to answer in the Defender portal, and **stop polling**. They re-invoke the skill to pull the result. Never promise to answer it yourself (no tool does).

### Phase 7 — Validate
REFERENCE §5 and §11.5: `get_session_summary` + `list_outputs`; require `reconnaissance_report.md`. Apply the Recon failure language and the size tiers (< 5 KB inspect, 5–200 KB normal, > 200 KB large: parse Summary, Scope, Findings table and the number of follow-up batches only). Classify **complete / partial / failed**. A `succeeded` run with denied access is **partial or failed, never "no attack paths"**; quote the sentence and offer the Phase 2 fix.

### Phase 8 — Present
Read `reconnaissance_report.md` (`read_output`; large output is saved to a temp file: parse it with PowerShell/Python). Present:
- **Scope:** the `Question:`, **"N of M starts analysed"**, run time, and *"as of <collection time>"*.
- **Counts by impact** (High / Medium / Low / Undetermined) and a table of paths: start, impact, supported outcome, key limits.
- **Translate the Internet-exposure column** (REFERENCE §11.4): never write "internet-reachable" for `Public endpoint, not tested`.
- Carry Perception's limits: truncation (N of M), "not tested", "Not collected", and that **every path assumes the start is already compromised**.
- Embed at most 2 diagrams, verbatim (REFERENCE §7.1); link the rest.
- Tag claims `[perception: session <id8>]`. Say that evidence files and cost are not available through the MCP (§11.7).
Save to `reports/perception/recon/<sub8>_<yyyymmdd>/report.md` plus the verbatim `reconnaissance_report.md` (create the folder). The report opens with the **session line** (REFERENCE §9) and passes `session_cache.py check-links <report.md> --fix` (exit 0) before you present it.

### Phase 9 — Verify (read-only, automatic)
For each **High and Medium** path, verify what can be verified (REFERENCE §11.6): role assignments and scope from the report's own assignment IDs (Query 3, or Azure Resource Graph for this tenant), the resources that can use the identity (Query 4), VM start exposure against effective NSG rules, and ingress/public-access/secret-name facts for container and web apps. Report "N of M re-confirmed" and what was not. **Drift since the run:** note role or NSG changes made after the run time. Tag `[verified: …]` or leave `[perception: session <id8>]`.

### Phase 10 — Compare with the exposure view
If an `exposure-investigation` report or Mission Control finding exists for the same tenant, show **deltas only**: what Recon found that exposure missed (typically identities and secrets), and what exposure found that Recon rated low (typically a host with known CVEs). Do not pick a winner; flag disagreements for a human. Offer follow-ups by routing: an identity → `app-registration-posture` or `perception-assess-identity-risk` (user-assigned only); a host → `computer-investigation` / `exposure-investigation`.

### Phase 11 — Record
If launched from Mission Control, post a finding tagged `[perception: session <id8>]`: counts, N of M starts, the verified High lead (if any), caveats (partial coverage, truncation, staleness), reused vs fresh. Include the follow-up recommendations from Phase 10. **Severity is grounded (REFERENCE §11.8):** a Perception "High" path is untested and assumes compromise, so the finding is `info`/`low` for Perception-only content, at most `medium` when verification shows the access is still live and broad, and never `high` when the access was already narrowed.

---

## Guardrails
- Never auto-start a session; always confirm with cost, runtime and the portal-only pause. Refuse `red-web-pentest`, `find-fix-web-app-security-risks` and any non-allow-listed playbook outright (REFERENCE §1.4); never start the Conditional Access playbooks.
- Never state or imply subscription-wide coverage from a run scoped to selected starts.
- A finished session is not necessarily a useful one: validate the content.
- Never emit state-changing commands. Remediation is portal paths only (REFERENCE §8), for example *Azure portal → Subscriptions → Access control (IAM)*.
- Never read secret values; secret **names** only.
- Never write Perception output to tracked files; reports hold real IDs and live under gitignored `reports/perception/`.
- Tenant-context memory accelerates interpretation but never replaces collection; mark memory-sourced facts `[asserted]`.
