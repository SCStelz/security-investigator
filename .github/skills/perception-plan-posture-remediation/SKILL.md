---
name: perception-plan-posture-remediation
description: 'Read, validate, track over time and (only after an explicit cost confirmation) start a Microsoft Perception "Plan for posture remediation" run (Posture Prioritization Agent, prioritize-posture playbook, no input) via the Perception MCP. Reuses a recent run (many people run it), applies a freshness gate tuned for a weekly cadence, parses the ranked risks (normally 10), keeps a local history ledger so a trend view (new, still present, candidate resolved) survives the short MCP session list, re-tests each theme against this repo''s own data, and warns about duplicate runs. Perception rankings are not stable run to run, so no single run is treated as the priority list. Requires the Perception MCP; stops politely if it is not configured. Trigger keywords: "perception posture", "plan for posture remediation", "posture remediation plan", "perception top actions", "posture prioritization", "what should we fix first perception", "perception posture trend".'
threat_pulse_domains: [perception]
drill_down_prompt: 'Find the latest Perception Plan for posture remediation run, validate it, show the trend across recent runs and re-test its themes against our own data'
---

# Perception — Plan for Posture Remediation

## Purpose

Use Microsoft Perception's **Posture Prioritization Agent** to answer "what should we fix first?" across MDE, MDC and AI-workload exposure data, then check that answer against this repo's own data and track how it changes over weeks. It **complements** `exposure-investigation` (CVEs, reachability), `ai-agent-posture` and the other posture skills; it never replaces them. Perception's output is a ranking; the value this skill adds is **verification and trend**, because a single run is not stable (REFERENCE §12.2).

**Read first:** [`.github/skills/perception-shared/REFERENCE.md`](../perception-shared/REFERENCE.md), especially **§12 (Posture Prioritization reports)**, plus §1 (preconditions, cost, allow-list), §3 (lookup, no-input playbooks), §4 (polling), §5 (validation), §6 (evidence), §7 (output) and §9 (links). Theme re-test queries: [`queries/cloud/perception_posture_verification.md`](../../../queries/cloud/perception_posture_verification.md). Parsing, ledger and trend: `python .github/skills/perception-plan-posture-remediation/posture_helper.py` (`parse`, `ingest`, `trend`).

**Entity:** none. The playbook takes no input. An optional focus word (for example "storage", "AI agents") only filters what is shown.

**Not this skill:** a threat article (`perception-protect-against-threat`, which includes its own threat-driven posture report), an incident, an Azure subscription (`perception-identify-attack-paths`), a managed identity (`perception-assess-identity-risk`). The Identity Risk Reduction playbooks (*Close identity attack paths*, *Reduce credential phishing risk*) deploy Conditional Access and are never started here (REFERENCE §2).

---

## Workflow

### Phase 0 — Preconditions
**🔴 MCP GATE — before reading the history ledger, saved reports, `reports/`, or Mission Control findings.** Check that `perception-mcp-*` tools are available (tool search; they are deferred). **If not, your reply MUST begin with the setup guidance in REFERENCE §1.1** and nothing else is run, written or recommended (offline mode: you may *offer* the saved ledger/report labeled "saved result, not re-validated — Perception MCP unavailable" `[asserted]`; do not write a report, ledger entry or finding). Then **state the tenant** each tool answers as (the Perception MCP and the Sentinel/Defender MCP can differ from `config.json`).

### Phase 1 — Lookup (no entity: playbook, status, age)
REFERENCE §3 "No-input playbooks" and §12.3. Sources in order: the history ledger `reports/perception/posture/history.jsonl` (survives the MCP list horizon), the local session cache (`session_cache.py search --playbook prioritize-posture`), then `list_sessions` (about 7 days since last update; state the horizon). Match **tags only** (`playbookId=prioritize-posture`; titles are localized). **Include other people's runs and `running` sessions.** Show the 5 most recent usable ones: date, initiator (as given by the MCP), status, age. Flag **duplicates** (two runs within a few hours) and anything `running`.

**🔴 Horizon hand-off (REFERENCE §12.3, mandatory).** `list_sessions` sees only about 7 days, so state the horizon explicitly and, whenever there is no usable completed run in the ledger, cache or list (or only one, when the user wants a trend), give the user this hand-off **before any cost or new-run suggestion**: open the [Perception sessions page](https://security.microsoft.com/perception/sessions?tid=<tenant_id>) (REFERENCE §9, `tid` from `config.json`), filter to **Plan for posture remediation** with status **Completed**, and paste the session IDs or links back. Say you can read any session by ID, ingest it into the ledger and compare it. Accept pasted IDs without further questions and go straight to Phase 5 and 7 for them. Never conclude "no run exists" from the list alone, and say when a run is still `running` that it can be ingested once finished.

### Phase 2 — Freshness gate and the decision
- **Under about 24 hours** → use that run.
- **1 to 7 days** → "recent": show it, **offer reuse as the default**.
- **Over 7 days or none** → "stale": say how old and suggest a new run (Phase 3), still only after confirmation. If none was found at all, the horizon hand-off in Phase 1 comes first: a run older than 7 days may exist, so ask for session IDs from the portal before suggesting a paid run.
State the age in plain words. Never silently pick.

### Phase 3 — Start (only if the user asks for a new run, or none exists)
Confirm with REFERENCE §1.3 and §12.3: playbook *Plan for posture remediation*; est. Perception cost **$55.00 to $99.64** per report (portal snapshot 2026-11-19, not a quote; weekly is roughly $240 to $430 a month; actual cost is only visible in the Defender cost page); about **20 to 45 minutes**; runs under the agent's own identity; **read-only**; covers MDE, MDC and AI-workload exposure data only; **no input to choose**. **Duplicate warning:** if a run exists within a few hours, say so and recommend reusing it (two paid runs were once started 11 seconds apart). Wait for a yes.
```
perception-mcp-start_session
  playbookId: <GUID of prioritize-posture from list_playbooks>
  inputs: []
```
Record `{kind:"posture", key:"posture", sessionId, playbook, startedAt}` in `temp/perception_sessions.json`.

### Phase 4 — Poll
REFERENCE §4: `get_session` every 5 to 9 minutes, one short line per check. If it goes `waitingForInput`, show the question and the session link and stop polling (no tool answers it).

### Phase 5 — Validate
REFERENCE §5 and §12.1: `get_session_summary` and `list_outputs`; require `prioritization_response.md`. Run `posture_helper.py parse` on it: it must contain ranked risks (**normally 10**, but an older or shorter report can list fewer, for example 7) and the Coverage section. A `failed` session or a missing report or Coverage section is **partial or failed** (say why). **Fewer than 10 risks is not a failure:** it is a complete report in an older or shorter format; say "this report ranks N risks" and keep using it. Compare it with a 10-risk report by **theme**, not by rank, and treat a theme missing from the shorter one as weak evidence of absence. Read `summary.md` for the short executive read (free).

### Phase 6 — Present
Executive summary, then the ranked-risk table (normally 10 rows) (rank, risk, assets, likelihood, impact) condensed. Always say: *"N ranked starting cohorts (normally ten), not a complete repair list"*; *"based on MDE, MDC and AI-workload exposure data only (no Entra, email or Purview posture)"*; the report date; and that *this ranking is one sample* (REFERENCE §12.2). Tag claims `[perception: session <id8>]`. Do not paste the recommendation links; link the session (REFERENCE §9).

### Phase 7 — Trend from the ledger (free)
`posture_helper.py ingest <report> --session <id>` for every run you read (it skips duplicates, accepts 1 to 10 risks with a note when it is not 10, and refuses only a report with no risks or no Coverage section; themes are re-derived from titles on every read), then `posture_helper.py trend`. Backfill older runs the user names by session ID (`get_session`, `read_output` work beyond the list horizon). Present by mode (REFERENCE §12.4): 1 run → "one sample"; 2 to 3 → new / still present / not seen this time; 4 or more → recurrence ("N of M runs"), rank spread, first seen, weeks persisting. **An item missing from one run is not fixed:** call it *candidate resolved* only after 2 consecutive absences, and say it needs a repo check (Phase 8). Say how many runs the view covers and the span.

### Phase 8 — Verify against this repo's data (read-only, automatic)
Per REFERENCE §12.5, re-test the themes this repo can see and report "N of M themes re-confirmed" with the delta, never a winner:
- **AI-agent owners** → verification file Query 3 (creator risk) and `ai-agent-posture`.
- **VM management exposure** → Query 1 and, for detail, `exposure-investigation`.
- **Sensitive storage** → Query 2 (and `allowSharedKeyAccess` in Azure for the shared-key part).
- **Internet-facing devices** → `queries/cloud/perception_recon_verification.md` Query 6.
- Everything else stays `[perception: session <id8>]` unless another skill covers it. For a *candidate resolved* theme, run the matching check to confirm the condition is gone.
Remember: the Exposure Graph lags live Azure; label results "graph snapshot" unless re-verified (REFERENCE §11.6), and check saved reports and the Mission Control ledger (`.mission-control/findings.json` **and** `.mission-control/tenants/<tenant_id>/findings.json`) for newer evidence first. **Counts will differ from Perception's** (an agent creator is not the owner; "reachable" is Perception's definition): explain the delta.

### Phase 9 — Save and record
Save `reports/perception/posture/<yyyymmdd>/report.md` and the verbatim `prioritization_response.md` (create the folder). The report opens with the **session line** (REFERENCE §9) and passes `session_cache.py check-links <report.md> --fix` (exit 0). If launched from Mission Control, post a finding tagged `[perception: session <id8>]` with the **grounded severity of REFERENCE §12.6** (`info`/`low` for Perception-only content, at most `medium` when the repo's own re-test shows the condition live and broad, never `high` on Perception's ranking alone; counts, cost and "no new run" are `info`/`clean`). Recommend follow-ups by routing: AI agents → `ai-agent-posture`, devices → `exposure-investigation`, identities → `app-registration-posture` or `perception-assess-identity-risk`. Remediation is portal paths only (REFERENCE §8).

---

## Guardrails
- Never auto-start a session; always confirm with cost, runtime and the duplicate warning. Allow-list only (REFERENCE §1.4): refuse web pen-test playbooks and never start the Conditional Access playbooks.
- Never treat one run as "the" priority list, and never call an item fixed because one run omitted it.
- Never state tenant-wide coverage: the report covers MDE, MDC and AI-workload exposure data.
- A finished session is not necessarily a useful one: validate the report (ranked risks, Coverage section).
- Never emit state-changing commands; never write Perception output or the ledger to tracked files (`reports/` is gitignored; the ledger holds parsed fields only).
- Tenant-context memory accelerates interpretation but never replaces collection; mark memory-sourced facts `[asserted]`.
