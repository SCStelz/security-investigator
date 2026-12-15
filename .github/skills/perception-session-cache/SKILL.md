---
name: perception-session-cache
description: 'Refresh and validate the local Microsoft Perception session cache through the Perception MCP, read-only and free (no Perception charge, starts nothing). Reads the session list into temp/perception_session_cache.json (the MCP cannot search sessions), then validates the newest finished session per input (incident, alert, article, subscription, identity, posture) by checking its output files, so the Mission Control Perception tab can list only the best, fully completed sessions instead of the portal''s pile of duplicates, in-progress and failed runs. Two modes: refresh (ingest new sessions, then validate up to 25 candidates) and validate (next batch of 25, no list refresh). Use for "refresh the Perception cache", "update perception sessions", "validate perception sessions", "what has Perception completed", or when the Mission Control Perception tab says to Refresh or Validate. Requires the Perception MCP; stops politely if it is not configured. Trigger keywords: "refresh perception cache", "update perception session cache", "validate perception sessions", "perception cache status", "sync perception sessions".'
threat_pulse_domains: [perception]
drill_down_prompt: 'Refresh the Perception session cache and validate the newest finished session per input'
---

# Perception — Session Cache (refresh and validate)

## Purpose

The Defender portal's Perception sessions board fills up with duplicates (several people running the same article or incident), in-progress runs, failed runs and stopped runs. This skill keeps a **clean local picture** of what Perception has actually finished, so the Mission Control **Perception** tab can show one card per input: the best, newest, fully completed session. It is the data feeder for that tab and a free helper for every other `perception-*` skill (they all read the same cache, REFERENCE §3.7).

**Read-only and free.** It only calls `list_sessions`, `list_outputs`, `list_agent_runs` and `get_session_summary` (and `read_output` for a small Recon report). It **never** calls `start_session` or `stop_session`, so there is **no Perception charge**.

**Read first:** [`.github/skills/perception-shared/REFERENCE.md`](../perception-shared/REFERENCE.md) (§3.7 cache, §5 validation, §11.5 Recon size tiers). Helper: [`session_cache.py`](../perception-shared/session_cache.py).

**Entity:** none. Optional words choose the mode: *refresh* (default), *validate*, or *status*. A playbook (`uniqueName`, for example `triage-security-copilot`) narrows the validation batch with `--playbook`; the Perception tab's buttons map onto these modes: **⟳ Sync** = mode refresh (fetch, then validate 25); the **"N awaiting validation · Validate next 25"** chip = mode validate; the per-playbook **⟳ Sync** sends `playbook: <uniqueName>` and a limit of **50** instead of the default 25 (the session list itself cannot be filtered by playbook, so the list refresh is the same incremental one).

---

## Workflow

### Phase 0 — Preconditions
**🔴 MCP GATE.** Check that `perception-mcp-*` tools are available (use the tool search tool; they are deferred). **If they are not: your reply MUST begin with the setup guidance in REFERENCE §1.1 and stop.** Offline, you may only run the read-only helper commands `coverage` and `best` and label the output *"saved cache, not refreshed — Perception MCP unavailable"*; do not ingest, validate, write or post a finding. Then state the active tenant (`tenant_id` from `config.json`, REFERENCE §1.2).

### Phase 1 — Refresh the session list (mode: refresh; skip in mode: validate)
Follow REFERENCE §3.7 exactly:
1. `list_sessions(pageSize=100)` → `python .github/skills/perception-shared/session_cache.py ingest <saved page file>`.
2. Output **`CONTINUE`** → request the next page passing the printed `continuationToken` **unchanged**, then `ingest <file> --continue`. Output **`STOP`** → done. Cap at **10 pages**. An incremental refresh is usually one page.
3. Never read raw pages into chat (30-100 KB each); the tool saves them to a file, pass that path to the helper. If a result comes back inline, save it under `temp/` (gitignored) with the `create` tool first.

Record the depth the helper prints (`covers back to …`, `last refresh …`): the answer must quote it, because the MCP list reaches back only about 7 days since a session's last update, so older runs can exist (REFERENCE §3.5).

### Phase 2 — Validate a batch (both modes)
1. `session_cache.py need-validate --limit 25 [--playbook a,b]` prints the **newest succeeded, not-yet-validated session per input**. An input that already has a complete session is skipped **unless** a succeeded, unvalidated run is **newer** than its best complete one: that run is queued once as a **challenger** (printed with a trailing `newer-run`) and wins the card if it ranks higher, so a re-run input (an article run several times) does not keep a stale card. The first line splits the count: `N input(s) need validation: X with no validated session yet, Y with a run newer than the best validated one`. Active-testing playbooks (`red-web-pentest`, `find-fix-web-app-security-risks`, `threat-informed-posture-hardening`) are never validated.
2. For every printed session, **in parallel, in groups of about 8 sessions**: `list_outputs(sessionId)` and `get_session_summary(sessionId)` (Recon sessions have no summary: a NotFound is expected, skip it), plus `list_agent_runs(sessionId)` **only when the other two look inconsistent** (no expected report, or a summary that says a specialist failed or was blocked). `list_agent_runs` is by far the bulkiest result and, for a session whose files are all present and whose summary is clean, adds nothing the files do not already show: omit `agentRuns` and the helper infers the finished agents from the output files (it prints `[agents inferred from output files]`). These results are small except `list_agent_runs` and usually come back **inline**, not as saved files.
3. Write **one** batch file with the `create` tool (`temp/perception_validate_batch.json`, gitignored): a JSON array with one item per session: `{"session": "<full id>", "outputs": <the list_outputs result, verbatim>, "agentRuns": [{"name": "<agent.displayName>", "status": "<status>", "failure": "<failureInfo.message if any>"}] (optional, see step 2), "summary": "<the get_session_summary text, whole, up to 2,500 characters>"}`. Copy values exactly; add nothing. **Triage and Investigate attack sessions** (`triage-security-copilot`, `investigate-incident`) also need Perception's verdict: `read_output` the main report (`triage_report.md`, or `report.md`) and pass it as `"reportText"` (small reports: paste the text) or `"reportFile"` (large reports: the path of the file the tool saved the result to; investigation reports are 25-55 KB, so use the file). The helper parses the classification, and for investigations the determination, confidence and the start of the Summary (`**Incident Classification:**`, `**Incident Determination:**`, `**Confidence:**`), and stores it as `verdict`; the Perception tab shows a badge and the verdict filter pills use it. These sessions are re-queued by `need-validate` until a session of the same input has a verdict (even when a skill already indexed them or they were validated before verdicts existed). A session whose report cannot be parsed or that has no report file is marked `verdictChecked` and not offered again, and the queue then walks down to the next-newest session of that input (an older run can have the report a newer one lacks). If the file exists but you did not pass its text or file, the session stays queued, so always pass one of them. **Recon sessions** (`run-reconnaissance`, `assess-identity-risk`) have no `summary.md`, so their card description is the report's own `## Summary` paragraph: pass `reconnaissance_report.md` as `reportText` / `reportFile` (it is also scanned for coverage failures such as `authorization_denied`, "did not recognize the requested subscription" or "produced 0 records", which make the session *partial*; a 500 KB report is fine as a `reportFile`). **Posture plans** (`prioritize-posture`) use the `get_session_summary` text, which you already pass as `"summary"`. These inputs are re-queued until a description is stored (`summary`) or the source was read and had none (`summaryChecked`); the queue walks down to older sessions of the same input, and the tab shows the newest description it has for the input. Then run **one** `session_cache.py validate-many temp/perception_validate_batch.json`. For a Recon session (`run-reconnaissance`, `assess-identity-risk`) whose `reconnaissance_report.md` is **under 200 KB** (REFERENCE §11.5), `read_output` it too (the tool saves large reads to a file) and run the single-session form instead: `validate <session> <outputs file> --agent-runs <file> --report-file <report file>`; over 200 KB, use `validate-many` and say the content scan was skipped.
4. The helper decides **deterministically** (REFERENCE §5, §11, §12): required report files per playbook, a lone `summary.md` or `*_audit_logs.md` = **failed**, tiny reports, failure language in the summary and Recon coverage markers (`authorization_denied`, *could not be established*, …) = **partial**, otherwise **complete**. It also flags a **thin** session (an expected report that exists but is far too small to hold analysis: recon or TI or posture < 3 KB, detection report < 10 KB, in Protect / Detect / Recon sessions): thin never changes complete/partial/failed, it is noted in `qualityNote` and only loses a **ranking tie** (so a newer run whose recon step stopped does not replace a fuller older run). You pass it the MCP data; **you do not judge quality yourself**.
5. Stop the batch on a throttling or authorization error, report it, and do not retry in a loop.
6. Optional, mode: refresh only: `need-summary --ti-only --limit 12`, `get_session_summary` for those in parallel, one `set-many` file, so topic search in `perception-extract-threat-intel` stays warm (validated TI sessions already store their summary).

### Phase 3 — Report (one line, plus the numbers)
Finish with a single line the Mission Control tab and the user can read at a glance, for example:

> Perception cache: +12 new sessions (covers back to <date>, refreshed just now); validated 25 of 308 inputs: 18 complete, 4 partial, 3 failed; 283 inputs still awaiting validation (of which 9 have a run newer than the card shown). Open the Mission Control **Perception** tab to browse them.

Rules: quote the depth (`covers back to …`); say **"validated" means the expected report files exist and no run-level failure marker was found, not that the analysis is right** (REFERENCE §6: Perception output stays `[asserted]`); never write "no sessions exist", only "none in the sessions seen back to <date>"; if candidates remain, say how many, how many are **newer runs than the card shown** (the second number in `need-validate`'s first line, re-read it after validating) and that **Validate** in the tab (or running this skill again in validate mode) does the next 25; mention any session the helper flagged **thin**. `session_cache.py best` lists what the tab will show.

**If launched from Mission Control**, post one finding via `record_finding`: `info` severity (counts and cache depth are facts, `info`/`clean` per REFERENCE §11.8), title like *Perception cache refreshed*, the one-line result as summary, metrics for new / complete / partial / failed / still awaiting, **no recommended follow-ups**.

---

## Helper commands

| Command | Purpose |
|---|---|
| `ingest <page.json>… [--continue] [--depth-days N]` | add a saved `list_sessions` page to the cache |
| `need-validate [--limit 25] [--playbook a,b]` | newest unvalidated succeeded session per input, plus one "challenger" (a run newer than the input's best complete session) |
| `validate-many <batch.json>` | validate a whole batch from one file of MCP results (the normal path); items take `reportText` or `reportFile` for the verdict; `agentRuns` is optional (agents are inferred from the output files) |
| `validate <session> <list_outputs.json> [--agent-runs F] [--summary-file F] [--report-file F]` | single session from saved files (Recon with a report scan) |
| `best [--playbook a,b] [--partial]` | the deduplicated best session per input (what the tab shows) |
| `need-summary`, `set-many`, `coverage`, `search`, `show` | unchanged, see REFERENCE §3.7 |

Rank rule shared with the tab: quality (complete over partial), then agents completed against the playbook's expected agents, then fewer **thin** reports, then (a read verdict), then newest. A session a Perception skill already used and indexed in `temp/perception_sessions.json` counts as validated (complete, or partial when its index entry says so). Everything this skill writes is gitignored (`temp/`); never copy session IDs or initiator IDs into tracked files.
