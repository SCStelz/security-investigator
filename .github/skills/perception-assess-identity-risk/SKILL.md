---
name: perception-assess-identity-risk
description: 'Assess one user-assigned managed identity with Microsoft Perception ("Assess identity risks", Recon Agent, assess-identity-risk playbook) via the Perception MCP. Picks the identity from a free Exposure Graph shortlist when none is given, checks the Recon Agent can read the subscription before any paid run, reuses an existing session or (only after explicit cost confirmation) starts one, validates the report (a "Low" verdict from a run whose access was denied is a coverage failure, not an all-clear), and cross-checks the identity''s roles, scope and the resources that can use it against the Exposure Graph. Tags Perception output [perception: session ...] until re-checked. Requires the Perception MCP; stops politely if it is not configured. Trigger keywords: "perception identity risk", "assess identity risks", "perception managed identity", "assess this managed identity with perception", "perception assess identity".'
threat_pulse_domains: [perception]
drill_down_prompt: 'Assess identity risks with Perception for the user-assigned managed identity {entity} (reuse an existing session or start one after confirmation) and verify the result'
---

# Perception — Assess Identity Risks

## Purpose

Use Microsoft Perception's **Recon Agent** to assess **one user-assigned managed identity**: what an attacker who holds its token could reach in the subscription (Azure roles, Entra relationships, secrets). It is the same agent and the same report format as *Identify attack paths*, with the starting point already chosen, so it needs no portal selection.

**Read first:** [`.github/skills/perception-shared/REFERENCE.md`](../perception-shared/REFERENCE.md), especially **§11 (Recon Agent reports)**; plus §1 (preconditions, cost, allow-list), §2 (inputs), §3 (lookup), §4 (polling), §5 (validation), §6 (evidence), §7 (output) and §9 (links). Queries: [`queries/cloud/perception_recon_verification.md`](../../../queries/cloud/perception_recon_verification.md). This skill applies those rules and only adds what is specific to one identity.

**Entity:** the ARM ID or name of a **user-assigned** managed identity, plus its subscription. **System-assigned identities are not accepted** by the playbook (their ARM ID is the owner resource's, for example an automation account): route those to `perception-identify-attack-paths`, where the owner resource is a selectable start.

**Not this skill:** a whole subscription (`perception-identify-attack-paths`), a human user (`identity-posture`, `user-investigation`), an app registration or service principal (`app-registration-posture`).

---

## Workflow

### Phase 0 — Preconditions
**🔴 MCP GATE — before reading the session index, saved reports, `reports/`, or Mission Control findings.** Check that `perception-mcp-*` tools are available (tool search; they are deferred). **If not, your reply MUST begin with the setup guidance in REFERENCE §1.1**; run, write and recommend nothing else (offline mode may *offer* a saved result labeled "saved result, not re-validated — Perception MCP unavailable" `[asserted]`, with no report, finding or index entry). Then **state the tenant** each tool answers as (Perception MCP, Sentinel/Defender MCP and Azure MCP can differ from `config.json`).

### Phase 1 — Resolve the identity
- Given an ARM ID or a name: resolve it with **Query 3's** node lookup (the identity's `alternativeNames` holds the ARM ID). Confirm it contains `userAssignedIdentities`; otherwise stop and route to `perception-identify-attack-paths`, saying why.
- Given nothing: run **Query 2** (top 10 user-assigned identities by reach, with attached-resource counts) and offer the rows. A high-reach identity with **no** attached resource (a deployment or pipeline identity) is as interesting as an attached one. **Never pick one yourself and never loop over several: every run is paid.**
- Subscription = the one in the identity's ARM ID.

### Phase 2 — Agent access pre-flight (free)
Run **Query 1** for that subscription (REFERENCE §11.1). If the Recon Agent lacks any of the four roles, say that earlier identity runs on such subscriptions finished as `succeeded` with **"Low"** and a report stating access was denied and the blast radius "could not be established", then strongly recommend fixing access before a paid run. Warning, not a block.

### Phase 3 — Lookup before running
`session_cache.py search --playbook assess-identity-risk <subscription id>`; match **tags** `playbookId=assess-identity-risk`, `input:subscription=<id>` and `input:identity=<ARM id>` (case-insensitive; never the localized title); include `running` sessions; state the scan depth (the list has a recency horizon of about 7 days since a session's last update, REFERENCE §3.5, so also check `temp/perception_sessions.json` and session IDs in saved reports or findings, and read those by ID). Rank validated > coverage-failed > running. Offer reuse; show candidates with status, createdAt, initiator and report size.

### Phase 4 — Start (only if nothing reusable, or the user wants a fresh run)
Confirm with REFERENCE §1.3: playbook *Assess identity risks*; the subscription and identity; est. Perception cost **$87.50–$325.00** (the Recon-report estimate; a one-identity run may cost less, which Microsoft does not publish; not a quote); **2–20 minutes**; runs under the Recon Agent's identity; **read-only**; **no portal prompt expected** (observed: 2.5, 7.5 and 19 minutes); the Phase 2 result; that a coverage-failed run is probably still billable; and that the actual price is only visible in the Defender cost page afterwards. Wait for a yes.

```
perception-mcp-start_session
  playbookId: <GUID of assess-identity-risk from list_playbooks>
  inputs: [{"key":"subscription","type":"azureSubscriptionId","values":["<subscription id>"]},
           {"key":"identity","type":"azureIdentityId","values":["<ARM id of the user-assigned identity>"]}]
```
`identity` is scoped by `subscription` (REFERENCE §2). Record `{kind:"identity-risk", key:"<ARM id>", sessionId, playbook, startedAt}` in `temp/perception_sessions.json`.

### Phase 5 — Poll
REFERENCE §4: `get_session` every 2–3 minutes (runs are short). If it unexpectedly goes `waitingForInput`, show the question verbatim with the session link and stop polling (no tool answers it).

### Phase 6 — Validate
REFERENCE §5 and §11.5: require `reconnaissance_report.md` (these reports are small, 2–4 KB, so read them in full). Failure language includes `authorization_denied`, `AuthorizationFailed`, *could not be established*, *Not collected*. Classify **complete / partial / failed**. **A "Low" impact with denied Azure RBAC or resource collection is *partial*: say the blast radius was not established, and never present it as safe.**

### Phase 7 — Present
- The `Question:` and the identity; the impact verdict per path; the starting assumption (**the identity is already compromised**); the limits column; Internet exposure as the report states it, translated per REFERENCE §11.4 (`None found` vs `Not collected` are different).
- Say plainly what Perception could and could not see (Entra relationships vs Azure RBAC).
- Tag `[perception: session <id8>]`; note that evidence files and cost are not available through the MCP.
Save to `reports/perception/identity-risk/<identity-name>_<yyyymmdd>/report.md` plus the verbatim `reconnaissance_report.md`. The report opens with the **session line** (REFERENCE §9) and passes `session_cache.py check-links <report.md> --fix` (exit 0).

### Phase 8 — Graph cross-check (read-only, automatic)
This is where the skill adds value, especially when Perception was coverage-limited:
1. **Outbound — Query 3:** roles and **scope level** the identity holds, from **both** edge shapes (Azure roles and Entra roles). `subscription` or `managementGroup` scope with a control role is the headline. No rows means the graph holds no role edge: compare with the report. The graph is a lagging snapshot: check saved reports and Mission Control findings for newer live verification of the same identity first (REFERENCE §11.6), and say "graph snapshot, not live" when nothing newer exists.
2. **Inbound — Query 4:** which resources can authenticate as it, and for devices the Defender exposure view (`IsInternetFacing`, `ExposureLevel`). This is the side Perception does not model, because it assumes the identity is already compromised. The edge is missing for some resource types, so an unattached identity may still be in use.
3. If Perception was coverage-limited, state that the graph is the only evidence for the blast radius, show it, and tag it `[verified: ExposureGraph, <date>]` (snapshot, not live).
Report "N of M re-confirmed" and what was not.

### Phase 9 — Record
If launched from Mission Control, post a finding tagged `[perception: session <id8>]` with: the identity, impact, whether coverage was complete, the graph cross-check result, and whether the session was reused or fresh. **Severity is grounded (REFERENCE §11.8):** `info`/`low` for Perception-only content, at most `medium` when the graph or live Azure shows broad access still in place, never `high` on an untested path alone. Recommend (do not run) follow-ups: `app-registration-posture` for credential or role review, `perception-identify-attack-paths` when attached resources should be assessed as starts.

---

## Guardrails
- Never auto-start a session and never run it for several identities in a loop; confirm each with cost and runtime. Allow-list only (REFERENCE §1.4): refuse web pen-test playbooks and never start the Conditional Access playbooks.
- Reject system-assigned identities for this playbook (route them to `perception-identify-attack-paths`).
- A finished session is not necessarily a useful one: validate the content.
- Never emit state-changing commands; remediation is portal paths only (for example *Azure portal → the subscription → Access control (IAM) → Role assignments*), per REFERENCE §8.
- Never write Perception output to tracked files; reports hold real IDs and live under gitignored `reports/perception/`.
- Tenant-context memory accelerates interpretation but never replaces collection; mark memory-sourced facts `[asserted]`.
