---
name: threat-intel-campaign
description: 'Turn a published threat-intelligence article into a tested threat-hunting campaign. Reads a platform-agnostic RSS/Atom feed (feed_url is a parameter — nothing vendor-specific is hardcoded), triages articles from a recent window, applies a huntability relevance gate to decide whether an article warrants a campaign, then writes/tests/tunes KQL hunts and publishes them as a campaign file under queries/threat-intelligence/YYYY-MM/. Also supports a single-article mode (pass an article URL directly) and a Perception mode (pass a finished Microsoft Perception "Protect against a threat" session, or let the skill pick recent candidates; the Threat Intelligence and Detection Authoring reports replace the article and the hunts are re-tested in Advanced Hunting). Side-effect-free: it writes campaign files and regenerates the manifest/TOCs but performs NO git writes (no commits, branches, pushes, PRs or tags) — branch/PR orchestration belongs to the calling automation; read-only git (show, ls-tree, branch --list, log) is allowed. Trigger keywords: "threat intel campaign", "ingest threat intelligence", "TI feed", "write hunts from this article", "threat intelligence blog", "build a hunting campaign".'
---

# Threat Intelligence Campaign Authoring — Instructions

## Purpose

This skill converts published threat-intelligence reporting into **tested, tuned, publish-ready threat-hunting campaigns** that land in `queries/threat-intelligence/YYYY-MM/`. It exists to be driven either:

- **Interactively** — a human gives one article URL ("read this article and write/test/tune hunts"), or
- **Unattended** — a scheduled automation passes a feed URL and the skill triages everything published in a recent window.

It does the *authoring* (parse → triage → relevance gate → write → test → tune → publish files → regenerate manifest/TOCs). It deliberately does **NOT** create branches, commits, tags or pull requests. That orchestration — and the per-article PR isolation — belongs to the calling workflow. This keeps the skill reusable and free of git write side effects when a human runs it. Read-only git is fine.

**What this skill produces:**

| Output | Description |
|--------|-------------|
| Campaign file(s) | `queries/threat-intelligence/YYYY-MM/<slug>.md` in the standard campaign format |
| Regenerated artifacts | `.github/manifests/discovery-manifest.yaml` + per-file Quick Reference TOCs |
| **Structured result** | A JSON array (one entry per article) the calling automation consumes to drive per-article PRs |
| Human summary | A readable per-article decision log |
| **In-chat hunt findings summary** | A per-article report of what the test runs actually surfaced — real hits, false positives to tune, and follow-up actions. Emitted to chat/run output only; **never written to a tracked file**. This is where concrete findings live, keeping the committed campaign file PII-free. |

---

## 📑 TABLE OF CONTENTS

1. **[Critical Workflow Rules](#-critical-workflow-rules---read-first-)**
2. **[Prerequisites](#prerequisites)**
3. **[Inputs / Parameters](#inputs--parameters)**
4. **[Invocation Modes](#invocation-modes)** — A single article, B feed, C Perception session
5. **[Execution Workflow](#execution-workflow)** — Phase 0–6
5b. **[Mode C — Perception Session Input](#mode-c--perception-session-input)**
6. **[The Relevance Gate (Huntability Rubric)](#the-relevance-gate--huntability-rubric)**
7. **[Writing / Testing / Tuning Queries](#writing--testing--tuning-queries)**
8. **[Campaign File Format](#campaign-file-format)**
9. **[Structured Output Contract](#structured-output-contract)**
10. **[In-Chat Hunt Findings Summary](#in-chat-hunt-findings-summary)**
11. **[Known Pitfalls](#known-pitfalls)**
12. **[Quality Checklist](#quality-checklist)**

---

## ⚠️ CRITICAL WORKFLOW RULES - READ FIRST ⚠️

1. **No git writes.** This skill NEVER commits, pushes, creates or switches branches, tags, opens PRs (`git commit`, `git push`, `git checkout -b`, `git tag`, `gh pr create`, ...) or otherwise changes the repository's git state. It writes files and regenerates the manifest/TOCs only. Publishing (branch + commit + PR per article) is the calling automation's job. **Read-only git is allowed** (`git show`, `git ls-tree`, `git branch --list`, `git log`, `git diff --name-only`), and `dedup_check.py --include-branches` (read-only) is explicitly permitted and **recommended for the weekly automation**, so campaigns already built on unmerged earlier branches are not rebuilt. If a human is running this interactively, leave the files in the working tree for them to review.

2. **`feed_url` is a parameter — nothing vendor-specific is hardcoded.** The skill handles any RSS 2.0 or Atom feed. The Microsoft Threat Intelligence feed is just one value a caller may pass; do not assume it.

3. **Advanced Hunting (≤30d) is the primary test/tune engine.** Write and validate every query against `RunAdvancedHuntingQuery` within a 30-day window. Fall back to the Sentinel Data Lake (`query_lake`, >30d) **only** when you need additional supporting evidence that AH's 30-day cap cannot provide (e.g., confirming a rare IOC's longer-term absence/presence). Follow the Tool Selection Rule and timestamp-adaptation guidance in `copilot-instructions.md`.

4. **⛔ Evidence-based "tested" claims only.** A query may be described as *tested* in the campaign file **only if it was actually executed**. If a query could not be run (table absent, AH safety filter, telemetry gap), say so explicitly and mark `cd_ready: false` with honest `adaptation_notes`. Never imply validation that did not happen. Follow the Evidence-Based Analysis rule in `copilot-instructions.md`.

5. **⛔ Committed output is PII-free — but published IOCs are NOT PII.** Test/tune runs against the live tenant, but campaign files are version-controlled. NEVER paste real *tenant* entities (your UPNs, hostnames, IPs, workspace/tenant GUIDs, app names) into a campaign file. **The article's published IOCs (hashes, domains, URLs, certs, filenames) are the opposite — they are public, shareable, and MUST be included verbatim** in the IOC Reference table and the IOC-sweep queries (this is how the committed companion files do it). Do not placeholder or omit a published IOC. Concrete *tenant findings* from test runs belong in the [In-Chat Hunt Findings Summary](#in-chat-hunt-findings-summary), not the file. Perform a PII sanity-check before finalizing each file.

6. **⛔ Every IOC must trace to the article. Never invent one.** Copy IOCs from the article's "Indicators of compromise" table (and any inline-cited indicators) exactly. Before finalizing, re-open the article's IOC section and confirm each hash/domain/URL/filename in your file appears there character-for-character. Hallucinated or mis-transcribed IOCs are a critical evidence-integrity failure — they produce false detections and erode trust. If an indicator only appears in narrative prose (not the IOC table), label it as such.

7. **Reference, don't reinvent.** Use the **kql-query-authoring** skill's discipline for query construction (schema validation via kql-search MCP, table pitfalls, `TimeGenerated` vs `Timestamp`), and the **detection-authoring** skill's **CD Metadata Contract** for the `<!-- cd-metadata -->` block on every query. Read those SKILL.md files when authoring.

8. **Workspace selection.** Follow the SENTINEL WORKSPACE SELECTION rule in `copilot-instructions.md`. In unattended runs the caller will specify the workspace; if exactly one exists, auto-select and state it.

9. **Read `config.json`** for workspace ID, tenant, and Azure MCP parameters before querying.

10. **Quiet runs are a success, not a failure.** If nothing in the window qualifies, that is a valid, expected outcome. Emit an empty/`"skipped"`-only result set and stop — do not lower the bar to manufacture a campaign.

---

## Prerequisites

| Dependency | Used for |
|------------|----------|
| **kql-search MCP** (`GITHUB_TOKEN` set) | Schema validation, table discovery, community query examples |
| **Sentinel Triage MCP** (`RunAdvancedHuntingQuery`) | Primary query testing/tuning (≤30d) |
| **Sentinel Data Lake MCP** (`query_lake`) | Supporting evidence only (>30d) |
| **Microsoft Learn MCP** | Grounding TTP/technique/error-code explanations |
| **Python 3** (stdlib `xml.etree`, `urllib`) | RSS/Atom parsing — no external dependency required |
| `web_fetch` / `web_search` tools | Fetching article bodies and the feed |
| `.github/manifests/build_manifest.py`, `scripts/generate_tocs.py` | Post-processing |

> Feed parsing uses Python stdlib (`xml.etree.ElementTree`) so it works unattended without `pip install`. `feedparser` may be used if already installed, but never assume it.

---

## Inputs / Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `feed_url` | *(required in feed mode)* | Any RSS 2.0 / Atom feed URL |
| `article_url` | *(none)* | A single article to process directly (single-article mode) |
| `lookback_hours` | `24` | How far back to consider feed entries (by published date) |
| `max_campaigns` | `3` | Cap on campaigns produced per run (bounds tenant query load + review burden) |
| `workspace_id` | from `config.json` | Sentinel workspace for testing |
| `min_queries` / `max_queries` | `4` / `9` | Soft bounds on queries per campaign (feed and single-article modes) |
| `max_queries_perception` | `15` | Mode C: soft cap on hunts per campaign. Perception has already drafted the detections, so more of them are kept than when hunts are written from an article, but each still has to be re-tested and tuned in Advanced Hunting |
| `perception_session` | *(none)* | Mode C: a finished Perception session ID (full GUID or 8-character prefix resolvable via the session cache) |
| `perception_lookback_days` | `7` | Mode C: when no session is given, how far back to look for candidate *Protect against a threat* sessions |
| `max_threat_age_days` | `60` | Mode C: a threat whose [source date](#c3b--source-date-and-staleness-gate) is older than this is `stale` and is not built unless overridden |
| `allow_stale` | `false` | Mode C: build stale candidates anyway (the basis and flags are still recorded) |
| `stale_override_list` | *(empty)* | Mode C: 8-character session prefixes to build even though `stale` or `unknown`. **Runtime input only: never write session prefixes or IDs to a tracked file** |
| `overlap_action` | `skip` | Mode C: what to do on a dedup `overlaps` verdict: `skip`, or `extend` the named file |

---

## Invocation Modes

**A. Single-article mode** — caller passes `article_url` (the classic "read this article and write hunts" prompt).
→ Skip Phase 1 (feed) and the time filter. Still run Phase 2 (dedup) and Phase 3 (relevance gate) unless the human explicitly says "build it regardless". Then Phases 4–6 for that one article.

**B. Feed mode** — caller passes `feed_url` (+ optional `lookback_hours`).
→ Full Phase 0–6 across all qualifying entries in the window, capped at `max_campaigns`.

**C. Perception mode** — caller passes `perception_session` (or asks for "recent Perception runs / protect-against-threat candidates").
→ Skip the feed fetch and the article fetch; follow [Mode C — Perception Session Input](#mode-c--perception-session-input), which replaces Phases 1–3 and the *input* half of Phase 4. Phases 4 (test/tune), 5 and 6 are unchanged.

---

## Execution Workflow

### Phase 0 — Setup
1. Read `config.json` (workspace ID, tenant, subscription, Azure MCP params).
2. Resolve workspace per the selection rule. State which workspace is in use.
3. Confirm kql-search + Triage MCP are available (needed for testing).

### Phase 1 — Fetch & parse the feed *(feed mode only)*
Fetch `feed_url` and parse entries with Python stdlib so it works for **both** RSS and Atom:

```python
import sys, urllib.request, datetime as dt
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

feed_url = sys.argv[1]
lookback_hours = int(sys.argv[2]) if len(sys.argv) > 2 else 24
cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=lookback_hours)

raw = urllib.request.urlopen(urllib.request.Request(feed_url, headers={"User-Agent": "ti-campaign/1.0"}), timeout=30).read()
root = ET.fromstring(raw)
ATOM = "{http://www.w3.org/2005/Atom}"

def text(el, *tags):
    for t in tags:
        for tag in (t, ATOM + t):
            f = el.find(tag)
            if f is not None and f.text:
                return f.text.strip()
    return None

def parse_date(s):
    if not s: return None
    try: return parsedate_to_datetime(s)              # RSS pubDate
    except Exception:
        try: return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))  # Atom ISO
        except Exception: return None

entries = list(root.iter("item")) or list(root.iter(ATOM + "entry"))  # RSS first, else Atom
for e in entries:
    title = text(e, "title")
    link = text(e, "link")
    if not link:
        a = e.find(ATOM + "link")
        link = a.get("href") if a is not None else None
    pub = parse_date(text(e, "pubDate", "published", "updated"))
    if pub and pub >= cutoff:
        print(f"{pub.isoformat()}\t{title}\t{link}")
```

Run it with the `powershell` tool (`python script.py <feed_url> <lookback_hours>`). Collect `(published, title, link)` for entries inside the window. If the feed only exposes summaries, you'll fetch full bodies in Phase 3.

### Phase 2 — Dedup against existing campaigns
For each candidate URL, check whether it's already been turned into a campaign:
- `grep` for the article URL (and a normalized form without trailing slash / query string) across `queries/threat-intelligence/**`.
- Also grep the proposed slug. If a match exists → mark `decision: "skipped"`, `reason: "already published"`, and drop it from the work list.
- For a candidate without a public URL (Mode C) or after the article body is fetched, also run `dedup_check.py` on the saved text/report (see [C4](#c4--gate-and-dedup-replaces-phases-23)); it matches names, CVEs and IOCs instead of the URL.

### Phase 3 — Relevance gate
For each remaining candidate, fetch the full article body (`web_fetch`) and apply the [Huntability Rubric](#the-relevance-gate--huntability-rubric). Produce a decision (`campaign` / `skipped`) with a one-line reason. Rank `campaign` candidates by huntability confidence and keep the top `max_campaigns`.

### Phase 4 — Write / test / tune *(per qualifying article)*
See [Writing / Testing / Tuning Queries](#writing--testing--tuning-queries). Output: a set of validated queries, each with an honest `cd-metadata` block and tuning notes.

### Phase 5 — Publish the campaign file
Write `queries/threat-intelligence/YYYY-MM/<slug>.md` in the exact [Campaign File Format](#campaign-file-format). `YYYY-MM` = the article's publication month. `<slug>` = short, kebab/underscore, descriptive (e.g., `soho_router_dns_hijacking`). **Do NOT hand-write the Quick Reference TOC** — `generate_tocs.py` creates it.

### Phase 6 — Regenerate artifacts + emit results
1. `python .github/manifests/build_manifest.py` (regenerate + validate; fix any error-level warnings on your new file).
2. `python scripts/generate_tocs.py` (insert the Quick Reference TOC; it reports how many files it really changed and how many were already up to date). **On Windows set `$env:PYTHONUTF8='1'` first** — the script prints emoji and crashes with `UnicodeEncodeError` under the default cp1252 console encoding.
2b. **Attach Detection Wizard links to every `cd_ready: true` query:** `python .github/skills/detection-authoring/query_file_wizard_links.py <campaign file>`, then `python .github/skills/detection-authoring/wizard_link.py verify <campaign file>` (exit code 0 required). The script converts each hunt to custom-detection form (NRT: no time filter; scheduled: `ingestion_time() > ago(<frequency>)`; no `order by`), validates it, builds the link with **no `?tid=`** (committed files stay tenant-free) and writes a `**Detection Wizard:**` line under the KQL block. **Never type or paste a token yourself.** Run it *before* step 1/2 if you prefer, but re-run `generate_tocs.py` afterwards; it is idempotent. NRT rules cannot use `let`, `ingestion_time()`, comments, or `tostring()` on dynamic columns — set `schedule: "1H"` for those queries rather than editing the helper. Run the generated detection-form queries once in Advanced Hunting to confirm they execute (the helper skips queries that already carry a valid link, so `--emit-json` then writes an empty list: to emit them for a test run without touching the file use `--dry-run --refresh --emit-json <file>`). **Each `cd_ready` hunt must project its required columns up front** (Defender device tables: `Timestamp`, `ReportId`, `DeviceId`, entity `DeviceId`; other Defender tables: `Timestamp`, `ReportId`; Sentinel tables: `TimeGenerated`), so the link has no "before saving" warning. After emitting with `--emit-json`, get output columns with `run_ah_columns.py` (Device tables) or `RunAdvancedHuntingQuery ... | getschema | project ColumnName`, and pass them via `--cols-file` (do not skip this: without it the helper cannot confirm `DeviceId` is output and may leave a `deviceName` entity binding on a Defender device table); see `.github/skills/detection-authoring/SKILL.md` ("Required output columns by table family").
3. Emit the [Structured Output Contract](#structured-output-contract) JSON + a human summary.
4. Emit the [In-Chat Hunt Findings Summary](#in-chat-hunt-findings-summary) — the per-article report of what the test runs actually found (hits, false positives to tune, follow-up actions). Chat/run output only; never write it to a tracked file.
5. **Stop. No git writes** (read-only git is fine).

---

## Mode C — Perception Session Input

Use when the input is a **finished Microsoft Perception *Protect against a threat*** (`proactive-protection`) session instead of an article. Perception has already done the reading, TTP/IOC extraction and detection drafting; this skill's job is to **re-verify, adapt to hunting form, test, tune and publish**. Shared Perception rules (MCP detection, session lookup, validation, evidence tags) live in `.github/skills/perception-shared/REFERENCE.md` — read §1, §3, §3.7 and §5 first. **Read-only: never call `start_session` from this mode** (a run costs money and ~1 h; if no usable session exists, say so and stop).

### Extra rules (in addition to the Critical Workflow Rules)

- **Evidence tags.** Everything taken from Perception is `[perception: session <id8>]` until re-run by this skill in Advanced Hunting (then `[verified]`). Perception's "measured hits" are *asserted*; in a 20-detection package about half were measured and half only estimated. Never copy a Perception claim of "validated/zero hits" into the campaign file as a tested claim.
- **Only the Threat Intelligence report and the Detection report feed the campaign file.** The Reconnaissance and Posture reports (and the session summary's tenant findings) describe **the tenant that ran the session** — resource names, subscriptions, exposed assets. They are PII-class: never put them in the committed file. They may inform the in-chat findings summary only.
- **IOC provenance.** Rule 6 (every IOC traces to the article) becomes: every IOC must appear verbatim in the **Perception TI report's Indicators section** (itself derived from the source). If the TI report names the original article URL, also re-check against it; if not, say in the IOC Reference note that indicators were transcribed from the Perception TI report and not re-checked against the public page. Perception TI reports often have **no public URL or publication date** (the input is a TI catalog Activity/Actor/Tool/Vulnerability Profile): put the profile title in `**Source:**`, state that the public URL was not supplied, record the date and its basis from [C3b](#c3b--source-date-and-staleness-gate) (`**Source date:**` plus the basis in the `**Source:**` text), and use the source date's month for `YYYY-MM`. A catalog `createdAt`/activation stamp is **not** a source date unless C3b says it is the only usable evidence (it can be a bulk-import timestamp). Never invent a URL; one web search for the public article is acceptable, and a hit may be cited only if the title matches exactly.
- **Do not leak session identifiers into tracked files.** Session GUIDs, `tid` links, initiator IDs stay in chat/`reports/perception/`. The file may say "Derived from Microsoft Perception Detection Authoring proposals and re-tested in Advanced Hunting".
- **Committed notes are tenant-neutral.** `adaptation_notes`, *General Tuning Notes* and *Hunt Pitfalls* describe the hunt, never the tenant it was tested in: **no hit counts or row counts, no "in the test tenant"/"in our environment", no telemetry-gap observations about the tenant ("no X events were seen"), no entity names (devices, users, hosts, processes of one estate)**. Write what a reader needs to promote or tune the rule, generically ("proven with a synthetic datatable; sensor path not exercised live", "may match management agents running as services; anchor on the initiating process"). Tenant baselines, re-test results (hit groups, counts, the entities behind them) and false-positive observations go to the **in-chat findings summary only**. This applies to everything written under `queries/**`; older campaign files that predate this rule are not rewritten.
- **Tenant-derived exclusions ship as options, not hard-coded predicates.** An exclusion that exists only because of benign activity seen in one tenant (a simulation or SecOps mailbox policy, a managed-device agent, an internal automation) is shipped as an **optional, clearly commented line** or a top-level `let` list that defaults to empty/disabled (for example `let ExcludedInitiators = dynamic([]); // add approved management agents here`), and the note states the trade-off generically ("excluding X hides activity by X; review before enabling"). Never bake a tenant-specific process, path, account or domain into the predicate itself.

### C1 — Select the session

1. **Explicit `perception_session`:** `get_session` → confirm `status=succeeded`, `playbook=proactive-protection`; resolve 8-char prefixes through `python .github/skills/perception-shared/session_cache.py` (`search`).
2. **Candidate discovery (no session given):** refresh the cache (REFERENCE §3.7: `list_sessions(pageSize=100)` → `session_cache.py ingest <saved file> --depth-days <perception_lookback_days>`, follow `CONTINUE` tokens; pages can interleave dates, so keep going until the printed depth target is reached), then rank the candidates instead of reading them one by one:

   ```powershell
   $env:PYTHONUTF8='1'
   python .github/skills/threat-intel-campaign/ti_candidates.py rank --since <date> --max-age-days <max_threat_age_days> --exclude-covered
   ```

   It groups re-runs of one article (one topic was run 25 times in a week), uses only free local evidence (usability, `thin`, cached summary, a title-only pre-screen against `queries/threat-intelligence/**`, and a **`built` hint**: the title matches a committed campaign's `**Source:**` text or source URL, a `threat-intel: add <slug>` commit subject on any local branch (read-only `git log`), or this run's and earlier runs' batch state) and prints a table with a next action per candidate (`read TI report header`, `build candidate`, `skip-stale`, `skip-overlap?`, `already decided? run dedup_check ...`, `skip: no usable report`). Every `?` marker is a **hint, never a verdict**: do not skip a candidate on it. It never calls Perception. `session_cache.py search --articles` remains available for ad-hoc lookups (it prints how many articles it did not show). Take **one session per article**, best candidates first, and run [C2](#c2--validate-usability-free-list_outputs-only), C3 and [C3b](#c3b--source-date-and-staleness-gate) on it.
3. State the scan depth honestly (REFERENCE §3 step 5).

### C1b — Unattended runs: fill the gaps before ranking is final

0. **Start the run's batch state.** `python .github/skills/threat-intel-campaign/ti_batch_state.py start` archives a leftover `temp/ti_batch_state.json` from an earlier run to `ti_batch_state_prev_<yyyymmdd>.json` (so yesterday's decisions are not mistaken for today's) and begins an empty one. After every candidate decision record it: `ti_batch_state.py add --slug <campaign file stem, or a label for a skip> --decision built|skipped|stale|overlaps|unknown_date|not_attempted|failed --title "<profile or article title>" --session <id8> [--source-date D --basis B --queries-written N --queries-tested N --cd-ready N --deferred N --commit SHA --note "..."]` (a built slug resolves to its campaign file automatically; `ti_batch_state.py show [--history]` prints it). `dedup_check.py --batch-state` and `ti_candidates.py rank` read this file and the archived ones. **A skip recorded as `overlaps` must come from `dedup_check.py` run on the TI report; a candidate skipped without that check (by file existence, a title, or budget) is recorded as `not_attempted`.** The file is local state (session prefixes included): never copy anything from it into a tracked file.

The first `rank` runs on the free cache only, so unread candidates show `ioc ?`, `det ?` and `age ?`. An unattended run (no human to ask) **must** do the following before it picks what to build:

1. **Store the TI header for the top 6–8 shortlisted candidates.** For each: `list_outputs` → `read_output` of `threat_intelligence_report.md` (the tool saves the large result to a file; never load it into chat) → `python .github/skills/threat-intel-campaign/ti_candidates.py header <id8> <saved file> --store`. Then run `ti_candidates.py rank` again: the `ioc`, `det` and `age` columns are now filled for those candidates, and `skip-stale` / `skip-overlap?` rows drop out before any detection report is read.
2. **Record catalog stamps so the import-day ledger learns.** After step 1, once per run: `python .github/skills/threat-intel-campaign/ti_source_date.py import-days --from-cache` (reads the stored headers' `createdAt`/`updatedAt` stamps of **every shortlisted candidate** into `temp/ti_import_days.json`; or `--file <batch.json>` with `{title, created, updated}`). Without this, a bulk-import day can pass as a genuine creation date.
3. **External-URL inputs need the article's own date.** A candidate whose input is a URL (not a TI profile) has no catalog dates and its TI report usually says the publication date is not exposed, so [C3b](#c3b--source-date-and-staleness-gate) returns `unknown` and the candidate is **skipped** (`reason: "unknown source date"`). Fetch the public article page (`web_fetch`), read the publication date shown on it, and pass it with `--article-published <date>` to `ti_source_date.py resolve`. If the page shows no date, leave it `unknown`.
4. Dedup every candidate that survived C3b with `dedup_check.py ... --include-branches --batch-state temp/ti_batch_state.json` (C4), so campaigns already built on unmerged earlier branches or earlier in this run are not rebuilt.

### C2 — Validate usability (free, `list_outputs` only)

A session is usable only if `list_outputs` shows **`detection_report.md` and `threat_intelligence_report.md`** with a real size (a TI report of ~150–600 bytes is an error stub; `prioritization_response.md` of ~191 bytes means the posture agent produced nothing). Then read the session summary (`get_session_summary`, ~2 KB) to see how many detections were authored/validated. Skip sessions with **zero detections** (e.g. an unconfirmed-exploitation CVE profile) or detections withheld for missing evidence.

### C3 — Pull the reports into `reports/perception/`

**Order matters for cost.** Read the **TI report first** (`read_output`, 40–130 KB) and decide [C3b](#c3b--source-date-and-staleness-gate) and [C4](#c4--gate-and-dedup-replaces-phases-23) from it; read the **detection report** (up to ~220 KB) only if the candidate survived both. The saved tool-output file is parsed by scripts, never loaded into chat; store its compact header on the session so the ranking and later runs reuse it:

```powershell
python .github/skills/threat-intel-campaign/ti_candidates.py header <id8> <saved TI report file> --store
```

`read_output` returns the file wrapped as `{"text": "<markdown>"}` and, above ~20 KB, saves it to a temp file. Unwrap with PowerShell (`(Get-Content <temp> -Raw | ConvertFrom-Json).text` → UTF-8 file, no BOM) into `reports/perception/protect-against-threat/<slug>_<yyyymmdd>/{threat_intelligence_report.md,detection_report.md}` (gitignored, REFERENCE §7 layout).

**Small TI reports (under ~20 KB) come back inline, not as a saved file.** The helpers (`ti_candidates.py header`, `dedup_check.py`, `ti_source_date.py extract|resolve`, `ti_report.py parse`) need a file or stdin, and they work on a **minimal excerpt**: the header block (title, `**Input:**`, `**Report Date:**`, `**Source Reports:**` with the profile's created/updated stamps, `**Source Selection:**`) plus sections **1 (Threat Summary), 4 (Malware and Tools) and 6 (Indicators)**. Sanctioned path: write that excerpt with the **create** tool to `reports/perception/protect-against-threat/<slug>_<yyyymmdd>/threat_intelligence_report.md` (note "Excerpt saved from the report read in chat" on a line of its own; copy indicator values verbatim, and re-check them against the full inline text before they go into a campaign), then run the helpers on that file, or pipe the text with `-` (`Get-Content <file> -Raw | python ...dedup_check.py -`). Read small reports **one at a time**: each inline read costs roughly 5–10k tokens of context, so do not batch several in parallel.

**Never `view` the whole detection report** — each "Open in Wizard" link is several KB of base64 (a 20-detection report is ~220 KB). Instead:

```powershell
python .github/skills/detection-authoring/wizard_link.py list-report <detection_report.md> --out-dir <session folder>/candidates
```

This prints the candidate table (readiness, severity, MITRE, frequency, **measured vs estimated** hits, plus `retest`/`retestReason` and `lint` fields, see C5 steps 2b and 3) and writes each candidate's `.kql` and `.rule.json`. Read the `.kql` files (0.6–3 KB each), the TI report sections 1, 3 (TTPs), 4, 6 (Indicators), 7 (source hunting queries) and the detection report's executive summary + "Rejected and Withheld" section.

### C3b — Source date and staleness gate

A Perception TI report usually has no public URL or publication date, and the catalog `createdAt` of a TI profile can be a **bulk-import timestamp** (many profiles share one day), so it is the weakest evidence of when a threat appeared. Resolve the source date with `ti_source_date.py` before building anything.

**Source date precedence** (first available wins):

| # | `source_date_basis` | Evidence |
|---|---|---|
| 1 | `article_published` | Publication date of the public article (one web search; cite only an exact title match; pass it with `--article-published`) |
| 2 | `profile_changelog_created` | The profile's own change log says when it was created |
| 3 | `profile_content_updated` | Profile content-created / last substantive update date from the TI report header |
| 4 | `catalog_created` | Catalog `createdAt`, **only** when 1–3 are absent **and** the date is not a bulk-import day; always flagged low confidence |
| 5 | `unknown` | None of the above |

```powershell
$env:PYTHONUTF8='1'
python .github/skills/threat-intel-campaign/ti_source_date.py extract <TI report>      # dated evidence by role, no guessing
python .github/skills/threat-intel-campaign/ti_source_date.py resolve --from-report <TI report> --max-age-days <max_threat_age_days> [--article-published D] [--catalog-created D --catalog-updated D] [--new-activity-documented] [--session <id8> --stale-override-list <a,b>] [--allow-stale]
```

- **Exit codes / `decision`:** `0` fresh (or stale but overridden) → `build`; `10` stale → `skip`; `20` unknown → `review`. Never build on `unknown` silently: in an unattended run skip it with `reason: "unknown source date"` unless the session is in `stale_override_list`; in an interactive run state the evidence and ask.
- **Catalog date looks like an import** (`catalog_date_on_import_day` / `catalog_date_contradicted_by_profile_dates`): a bulk import stamps a whole batch within seconds (and touches profiles it did not create), whereas ordinary publishing days spread stamps over hours. A day is an import day when **at least 3 distinct profiles have a catalog `createdAt` or `updatedAt` within 10 minutes of each other** (strong signal, needs the time of day, which TI headers carry), or, when no time of day is known, when at least 5 distinct profiles share the day. Three or four unrelated profiles on one day without a tight time cluster is normal and is **not** flagged (a false flag turns a genuinely fresh catalog-only date into `unknown`, which unattended runs skip). Record the stamps once per run (see [C1b](#c1b--unattended-runs-fill-the-gaps-before-ranking-is-final)); the local ledger `temp/ti_import_days.json` keeps hashed titles and stamps only. A catalog date is also not used when a higher-precedence date is more than 14 days older, and a content-update stamp equal to the catalog creation stamp counts as the catalog stamp (`content_date_equals_catalog_created`).
- **Old narrative, fresh stamp:** if the activity period described ended more than `max_threat_age_days` ago and the only fresh date is a catalog or profile-update stamp, the threat is `stale` unless the TI report documents **new, dated activity** inside the window (pass `--new-activity-documented` only then).
- **Overrides:** `allow_stale` (all candidates) or `stale_override_list` (per 8-character session prefix; runtime input only). An override still records the basis and flags.
- Put the result in the structured output (`source_date`, `source_date_basis`, `source_age_days`, `stale_verdict`), write `**Source date:**` in the campaign header and the basis in the `**Source:**` text, and use the source date's month for `YYYY-MM`.
- `ti_source_date.py audit` is a read-only report of committed campaign files whose source date rests on a catalog stamp; it changes nothing.

### C4 — Gate and dedup (replaces Phases 2–3)

- **Dedup:** the URL is usually absent, so run the deterministic helper on the TI report (it matches the **threat/actor/tool names, CVEs, IOCs and MITRE techniques**, not the URL) against every campaign in `queries/**`, plus campaigns written earlier in this run:

  ```powershell
  python .github/skills/threat-intel-campaign/dedup_check.py <TI report> [--batch-state temp/ti_batch_state.json] [--include-branches] [--extra-file <path> ...] [--name <tool or campaign name> ...] [--extend]
  ```

  | Verdict (exit) | Meaning | Action |
  |---|---|---|
  | `none` (0) | Nothing in common | Build |
  | `partial` (10) | Companions only: tools or an actor mentioned in Keywords, a few shared IOCs, similar techniques | Build, and cite the listed files under *References → Companion files* |
  | `overlaps` (20) | The **same input or subject** is already covered: the report's source URL or profile title is in an existing file's `**Source:**`; the profile's subject name (or the actor of an *Actor Profile*) is in that file's **title**; one tool mentioned far more than any other (≥ 8 times, ≥ 2× the next) is in a title; a CVE is in the file's header; or ≥ 2 IOCs and ≥ 30% of the report's IOCs are shared | `overlap_action`: skip (record `reason: "overlaps <file>"`) or extend that file |

  Incidental names never overlap: the tools listed in a report's Tools section, an actor merely mentioned, or a dual-use tool (`AnyDesk`, `PowerShell`, `curl`, ...) only make a file a companion. An article that names several tools in similar proportion (for example a survey of AI-assisted attacks) therefore comes out `partial` even when one of them has its own campaign file. Pass `--name` when a name really identifies the family. The helper reads files: `--batch-state` resolves the run's `slug` entries (and any `.md` paths) to files; `--include-branches` (read-only `git for-each-ref`/`merge-base`/`diff --name-only`/`show`; nothing is checked out, written or fetched; **recommended for the weekly automation** so unmerged earlier batches are not rebuilt) also reads campaign files that exist only on other local `ti-campaign/*` branches; `--extra-file` takes explicit paths. `dedup_check.py corpus-check` re-runs the helper over the committed files for calibration.
- **Gate:** apply the Huntability Rubric to the TI report. G1 is normally PASS (Perception only drafts detections for observed behavior); **G2 still needs verification** against ingested tables (see C5). Record `reason` as usual.

### C5 — Convert Perception detections into hunts (replaces the *input* half of Phase 4)

1. **Pick the hunts.** Perception can author up to 20 detections; the campaign cap is `max_queries_perception` (soft 15), so keep most of them. The filter is quality, not count: drop near-duplicates (variants of one behavior), anything needing telemetry we do not collect, and detections tied to tenant-specific facts; then order the remaining **distinct, observable, single-surface behaviors in kill-chain order**. If more than 15 survive, keep the 15 with the best signal (measured hits first, then highest severity) and list the rest in *General Tuning Notes* with a one-line reason so the file can be extended later. Never drop a distinct behavior silently, and say how many of Perception's detections were kept, dropped (and why) and deferred. Add an **IOC/artifact sweep** built from the TI report's Indicators (Perception rarely authors one), and a pivot for any source hunting queries in TI report §7 if not already covered. These two extras may take the file slightly past the cap.
2. **Rewrite from detection form to hunting form.** Perception KQL is written for scheduled custom detections: `ingestion_time() > ago(1h)`, a `let ExcludedDevices = dynamic([])` placeholder, and a mandatory column set. For the campaign file: replace the time predicate with `Timestamp > ago(30d)` (first filter), drop the placeholder, keep `Timestamp, ReportId, DeviceId, DeviceName` in the projection (so the query stays `cd_ready`), add `| order by Timestamp desc`, and describe in Tuning Notes that the detection-style time predicate must be restored when promoting to a custom detection. Keep Perception's regex/ancestry logic unless a test shows a problem (steps 2b and 3).
2b. **Re-test every flagged candidate (mandatory).** A candidate that Perception itself labelled **requires tuning**, or that has **any measured hits** (`retest: true`, `retestReason` in the `list-report` output), is always re-run in Advanced Hunting before it is kept. Group the hits (by initiating process, parent process, folder path or whichever fields describe the actor) and inspect the top groups for benign, repeating activity such as management agents or automation, then record **keep / tune / defer** in the query's `adaptation_notes` as a **tenant-neutral** decision and trade-off (for example "anchored on the initiating process instead of the service-host parent, which also matches management agents; excluding a specific agent is left to the operator"); the hit groups, counts and entities you saw go to the in-chat findings summary, never to the file. A flagged candidate may not be `cd_ready: true` without that note. Tuning choices are precision trade-offs observed in one environment, not defects: say what was traded away. This does not replace step 3: a clean `retest: false` candidate still needs the baseline.
3. **Baseline before trusting zero (mandatory).** Perception authored these rules against its own assumptions about field shapes and may be wrong for this tenant. Before running a hunt, run a **telemetry baseline** per table/field the hunt depends on (row counts of the relevant event types, share of rows with `ProcessVersionInfo*` populated, counts of the specific ActionTypes, sample of any JSON/XML field) and confirm the predicate *can* match. `wizard_link.py lint <hunt file or campaign file>` (and the `lint` field of `list-report`) catches the field-shape defects already known (see [Known field shapes](#known-field-shapes-and-perception-rule-issues)); it never replaces the baseline. Real findings from this step (field-shape facts, safe to record generically): (a) `DeviceEvents` `ScheduledTaskCreated` `AdditionalFields.TaskContent` is **JSON**, not the XML a Perception rule may parse, so an XML predicate returns 0 forever — rewrite against `Triggers.LogonTrigger` / `Actions.Exec.Command` / `Arguments`; (b) a sensor path with no events in the baseline (for example Startup-folder `.lnk` `FileCreated`) cannot be proven live: prove it with a synthetic datatable and say only that the path "was not exercised live" in the file, without describing the tenant's telemetry. The baseline numbers themselves stay in chat (see "Committed notes are tenant-neutral").
4. **Synthetic positive/negative proof for every query whose live result is 0.** Re-implement the predicate over a `datatable(...)` containing one row that must match and one or two that must not, run it in Advanced Hunting, and require exactly the intended row. For joins, put all events in one `datatable` and keep the join keys. Only after (3) and (4) may a query be called tested and `cd_ready: true`; state in *Tuning Notes* that false-positive rate against real activity was not measured.
5. **Throttle.** Advanced Hunting enforces **45 calls/min per tenant**. Run test batches sequentially or in groups of ≤ 10; a 12-way parallel batch hit `API calls quota exceeded` and one query had to be retried.

Then continue with Phase 4 step 5 (tune), 7 (CD metadata) and Phases 5–6. In the structured output add `"source": "perception"`, `"perception_session": "<id8>"` (chat/automation output only), `"queries_deferred": <n>`, and the C3b fields `"source_date"`, `"source_date_basis"`, `"source_age_days"`, `"stale_verdict"`.

### Known field shapes and Perception rule issues

Perception detections are AI-drafted proposals. Only defects verified against real telemetry are encoded as lint rules (`wizard_link.py lint`); everything else is tuning guidance. Confirm every shape on your own devices before trusting a zero.

| Field | Shape in Advanced Hunting | Lint rule | Reusable pattern |
|---|---|---|---|
| `DeviceEvents` `ScheduledTaskCreated` `AdditionalFields.TaskContent` | A **JSON** document (`Triggers`, `Actions.Exec.Command` / `Arguments`); `Exec` can be an object **or an array**. A rule that applies `<Exec>`/`<Command>` XML regexes to it can never match | `taskcontent-xml` (error) | See below |
| `DeviceRegistryEvents` per-user Run keys | Recorded as `HKEY_CURRENT_USER\<SID>\Software\...` (or `HKEY_USERS\<SID>\...`), so a regex anchoring `HKEY_CURRENT_USER` directly to `\Software\...\Run` matches nothing | `hkcu-run-key-no-sid` (warning) | Allow an optional SID segment, or match the key tail only |

```kql
// ScheduledTaskCreated: read TaskContent as JSON (object or array of Exec actions)
| extend af = parse_json(tostring(AdditionalFields))
| extend TaskName = tostring(af.TaskName), Content = parse_json(tostring(af.TaskContent))
| extend Execs = Content.Actions.Exec
| extend Execs = iff(gettype(Execs) == "array", Execs, pack_array(Execs))
| mv-expand Exec = Execs
| extend Command = tostring(Exec.Command), Arguments = tostring(Exec.Arguments)
```

Precision trade-offs seen when re-testing flagged candidates (guidance, not defects; record the choice in `adaptation_notes`): a parent-process list used to mean "PsExec" (for example a service host such as `services.exe`) also matches management agents running as services, so anchor on the initiating process or on the tool's own service binary; a Base64 decode token alone as a download trigger also matches legitimate automation, so pair it with a download or `Invoke-Expression` token; a user-path list for scheduled tasks also matches per-user updater launchers; a cloud-application entity bound to one constant value maps every alert to the same entity, so prefer a user or app-ID column where one exists.

#### Incremental / serialized Perception rules

Some Perception detections are **stateful**: a 7-day baseline compared with today, per-day windows, a "new evidence since the last alert" arm, `serialize`/`prev()` chains, or `let` baselines built from the same table. They cannot be turned into a faithful *scheduled* custom detection by a mechanical time-predicate swap, because the baseline and the "new" arm only make sense relative to the previous run. Keep the **hunting-form rewrite** (the baseline and the current window both inside `Timestamp > ago(30d)`, one run answers "has this behavior appeared that was not there before"), mark the query `cd_ready: false`, and say why in `adaptation_notes` ("stateful baseline and new-evidence arm; a scheduled run would re-alert on the same evidence or lose the baseline; promote only after redesigning it as a stateless threshold"). Do not strip the baseline to make it deployable; that changes what the rule means.

#### KQL test pitfalls (synthetic proofs and harnesses)

- When you `union` datatables generated by a lambda or `let` function, **cast every column** (`toint()`, `tolong()`, `tostring()`, `todatetime()`) in each branch. Mixed inferred types create suffixed columns (`RemotePort_int`, `RemotePort_long`) and a later reference fails with `Failed to resolve scalar expression ... RemotePort`.
- Do not name a lambda parameter after a column or keyword (for example `port`): it shadows the column and breaks resolution. Use a distinct name (`prt`).
- Define **every `let` at the top level**. A `let` inside a parenthesized `union` branch is a syntax error.
- A time-bucketed rule (`bin(Timestamp, N)`) needs all positive rows inside one bucket: align the start to the bucket and keep the span below it.

---

## The Relevance Gate — Huntability Rubric

This is the judgment step: *does this article warrant a hunting campaign?* Decide with explicit gates, not vibes. Cite the evidence from the article for each gate.

### Hard gates (BOTH must PASS to build)

| Gate | PASS criteria | FAIL examples |
|------|---------------|---------------|
| **G1 — Huntable behavior** | Article describes specific, observable attacker behaviors mappable to ≥1 ATT&CK technique (process exec, persistence mechanism, C2 pattern, auth abuse, mailbox manipulation, registry/file artifacts, etc.) | "Threat actor targeted sector X" with no technique detail; pure attribution/geopolitics |
| **G2 — Telemetry coverage** | ≥1 behavior or IOC maps to a table we ingest (`Device*`, `Email*`, `Identity*`, `Signin*`/`EntraId*`, `Cloud*`, `Audit*`, `OfficeActivity`, network/DNS) | Behaviors only observable in telemetry we don't collect (e.g., physical, OT-only with no connector, third-party logs not onboarded) |

### Confidence signals (raise/lower priority among passing candidates)

| Signal | Effect |
|--------|--------|
| Concrete IOCs (hashes, domains, IPs, filenames, command lines, registry keys, user-agents) | ↑↑ strong — enables direct-match hunts |
| Multiple distinct mappable TTPs (richer attack chain) | ↑ |
| Named ATT&CK technique IDs in the article | ↑ |
| Novel TTP not already covered by an existing campaign/query | ↑ |
| Overlaps heavily with an existing campaign | ↓ (consider extending the existing file instead of a new one) |

### Auto-skip categories (do not build)
- Product/feature announcements, GA/preview notices, roadmap posts
- Analyst-recognition / "named a Leader" / awards
- Strategy, opinion, policy, or business-update posts
- Event/webinar recaps and partner marketing
- Pure data-breach news with no attacker TTPs/IOCs

### Decision rule
> **BUILD** if **G1 PASS** and **G2 PASS** and (concrete IOCs present **OR** ≥2 distinct mappable TTPs).
> Otherwise **SKIP** with a specific reason (which gate failed / which auto-skip category).

Record the rubric outcome in the structured result `reason` field (e.g., `"BUILD: 4 IOCs + 6 mappable TTPs (endpoint, identity)"` or `"SKIP: product announcement, G1 fail"`).

---

## Writing / Testing / Tuning Queries

For each qualifying article:

1. **Extract** the TTPs and IOCs. Map each TTP to ATT&CK technique IDs (use Microsoft Learn MCP to confirm technique semantics). Build the IOC table (hashes, domains, IPs, filenames, etc.).

2. **Pick detection surfaces.** Map TTPs → tables. Prefer XDR-native tables for AH testing. Check the discovery manifest + `grep queries/**` first — if an existing query file already covers a TTP, reuse/adapt its pattern and cite it as a companion rather than duplicating.

3. **Author each query** following the **kql-query-authoring** discipline:
   - Validate the table/columns via kql-search MCP (`get_table_schema`) before writing.
   - Respect the table pitfalls in `copilot-instructions.md` (e.g., `TimeGenerated` vs `Timestamp`, dynamic-field `parse_json`, `IpAddress` casing).
   - Datetime filter first; `project` a useful, PII-light column set; `order by`/`summarize` to bound output.

4. **Test in Advanced Hunting (≤30d).** Run every query via `RunAdvancedHuntingQuery`. Apply the Step-5 zero-result sanity check from `copilot-instructions.md` — a 0-row result must be *verified correct* (e.g., a direct-IOC sweep returning 0 in a clean environment is the desired outcome; a 0 from a broken filter is not). **As you test, record the findings** for each query — row count, whether hits look like true/false positives, and any notable entities — so you can build the [In-Chat Hunt Findings Summary](#in-chat-hunt-findings-summary) in Phase 6. These raw findings stay in chat; they do NOT go into the campaign file.

5. **Tune.** If a query is noisy, add targeted exclusions (trusted publishers, known service accounts, expected automation) and document them in **Tuning Notes** — generically, never with live tenant identifiers. Re-run after tuning.

6. **Supporting evidence via Data Lake (>30d) — only if needed.** If 30 days is insufficient to characterize prevalence/absence of a rare IOC, run a scoped `query_lake` (adapt `Timestamp`→`TimeGenerated` for Sentinel/LA tables). Use this for evidence, not as the primary engine.

7. **CD metadata.** Attach a `<!-- cd-metadata -->` block to every query per the **detection-authoring** CD Metadata Contract. **Entity binding:** for queries on Defender device tables (`Device*`), use `type: device` with `identifier: deviceId` and make sure the final projection (or the `summarize` keys) outputs `DeviceId`; this binds the alert to the MDE machine entity by its stable ID. In Perception mode the candidate's `.rule.json` `entityDefinitions` already use `DeviceId`; carry that over. Use `deviceName` only for Sentinel/LA tables that have no `DeviceId`. Set `cd_ready: true` only for high-fidelity, low-noise queries that actually validated cleanly; otherwise `cd_ready: false` with `adaptation_notes` explaining what's needed. **Do not mark a query `cd_ready: false` merely because its subject is not a device, user or mailbox:** `azureResource`, `amazonResource`, `googleCloudResource` and `cloudApplication` are valid impacted assets for both wizard links and the Graph deploy script (see the detection-authoring skill, "Cloud asset types"). In Mode C, read the candidate's `entityDefinitions` in its `.rule.json` (written by `wizard_link.py list-report`) and carry the entity type and column into `impactedAssets` (for example `AmazonResource` / `AffectedResourceArn` → `type: amazonResource`, `identifier: amazonResourceId`, `column: AffectedResourceArn`).

8. **IOC freshness note.** IOC-match queries (hashes/domains) rot. Note that operators rotate IOCs and recommend periodic refresh from current MS TI / VirusTotal / a TI indicator table.

---

## Campaign File Format

Match the existing files in `queries/threat-intelligence/YYYY-MM/` exactly. Structure:

```markdown
# <Threat / Actor / Campaign> — Threat Hunts

**Created:** YYYY-MM-DD  
**Source date:** YYYY-MM-DD | unknown  
**Platform:** Microsoft Defender XDR | Microsoft Sentinel | Both  
**Tables:** <exact KQL table names, comma-separated>  
**Keywords:** <attack techniques, actor names, tooling, artifacts, field names>  
**MITRE:** <technique/tactic IDs, comma-separated>  
**Domains:** <threat-pulse domain tags: incidents|identity|spn|endpoint|email|admin|cloud|exposure>  
**Timeframe:** Last N days (configurable)  
**Source:** [<Article title> (<date>)](<article_url>)

---

## Threat Overview
<2–4 sentence synopsis grounded in the article. Include actor attribution if stated.>

### TTP Summary
| Capability | TTP |
|---|---|
| ... | ... |

### ⚠️ Hunt Pitfalls
| Pitfall | Mitigation |
|---|---|
| ... | ... |

---

## IOC Reference
<Table of published IOCs (hashes/domains/IPs/filenames). Note they rot; recommend refresh.>

---

## Query 1: <Title>

**Purpose:** <what it detects, and what a clean result looks like>  
**Severity:** <Low|Medium|High>  
**MITRE:** <technique IDs>  
<!-- cd-metadata
cd_ready: true|false
schedule: "0"            # "0" = NRT (single table, no join/union); "1H" | "3H" | "12H" | "24H" otherwise
category: "<Alert category, e.g. Execution|Persistence|DefenseEvasion|LateralMovement>"
title: "<Alert title with up to 3 unique {{Column}} placeholders>"
impactedAssets:
  - type: device
    identifier: deviceId     # Defender device tables: always deviceId (project DeviceId); deviceName only for Sentinel/LA tables
recommendedActions: "<triage guidance>"
adaptation_notes: "<honest notes: tested how, tuning needed, caveats>"
-->
` ` `kql
<tested query>
` ` `
**Expected results:** <what to expect; 0-row interpretation if a direct IOC sweep>

---

## Query 2: ...
...

---

## General Tuning Notes
1. IOC refresh ...
2. Telemetry gaps ...
3. CD-readiness summary ...

---

## References
- Microsoft Threat Intelligence — [<title>](<url>)
- MITRE ATT&CK — [<technique/actor>](<attack url>)
- Companion files: [`queries/<domain>/<file>.md`](...)
```

**cd-metadata schema:** the authoritative definition is the **CD Metadata Contract** in `.github/skills/detection-authoring/SKILL.md` — fields `schedule`, `category`, `title`, `impactedAssets`, `recommendedActions`, `adaptation_notes` (`responseActions` is prohibited). Do **not** use the older `cd_table` / `cd_frequency` / `cd_severity` / `cd_mitre` / `cd_entities` keys; nothing consumes them. For non-deployable queries use `cd_ready: false` with `adaptation_notes` only. Every `cd_ready: true` query must project `Timestamp`, `ReportId` (where the table has it) and the entity column(s) such as `DeviceId`/`DeviceName` (or the cloud resource/app column, for example `AmazonResourceId`).

**Header field requirements (enforced by `build_manifest.py`):** `Tables`, `Keywords`, `MITRE`, and `Domains` are mandatory. `Domains` values must come from the valid set (`incidents, identity, spn, endpoint, email, admin, cloud, exposure`). A missing `Domains` is an error-level manifest warning. `**Source date:**` is recommended (not enforced; it is the resolved date from [C3b](#c3b--source-date-and-staleness-gate), or `unknown`) and the basis (`article_published`, `profile_changelog_created`, `profile_content_updated`, `catalog_created`) is stated in the `**Source:**` text.

**Tenant-neutral notes.** `adaptation_notes`, *General Tuning Notes* and *Hunt Pitfalls* are written for any reader of the public file: no hit counts, no "in the test tenant", no observations about the tenant's telemetry or gaps, no entity names. Tenant baselines and re-test results belong to the in-chat findings summary only, and exclusions derived from one tenant's benign activity ship as optional, commented lines or an empty-by-default `let` list (see [Mode C extra rules](#extra-rules-in-addition-to-the-critical-workflow-rules)). Existing files that predate this rule are not rewritten.

**Do NOT** pre-write a `## Quick Reference — Query Index` section — `generate_tocs.py` inserts it. Pre-creating it breaks the strip-and-reinsert logic.

---

## Structured Output Contract

At the end of every run, emit a JSON array (one object per article considered) so the calling automation can isolate per-article PRs. Print it in a fenced ```json block:

```json
[
  {
    "article_title": "SOHO router compromise leads to DNS hijacking...",
    "article_url": "https://www.microsoft.com/en-us/security/blog/2026/04/07/...",
    "published": "2026-04-07T00:00:00Z",
    "decision": "campaign",
    "reason": "BUILD: 6 mappable TTPs + IOCs (endpoint, identity)",
    "file_path": "queries/threat-intelligence/2026-04/dns_hijacking_soho_compromise.md",
    "queries_written": 9,
    "queries_tested": 9,
    "queries_cd_ready": 4,
    "domains": ["endpoint", "identity"],
    "source_date": "2026-04-07",
    "source_date_basis": "article_published",
    "source_age_days": 12,
    "stale_verdict": "fresh"
  },
  {
    "article_title": "Microsoft named a Leader in ...",
    "article_url": "https://www.microsoft.com/en-us/security/blog/2026/04/05/...",
    "published": "2026-04-05T00:00:00Z",
    "decision": "skipped",
    "reason": "SKIP: analyst-recognition post, G1 fail",
    "file_path": null
  }
]
```

`decision` ∈ `campaign | skipped`. For `skipped`, `file_path` is `null`. In Mode C every candidate (built or skipped) also carries `source_date` (ISO date or `null`), `source_date_basis` (`article_published | profile_changelog_created | profile_content_updated | catalog_created | unknown`), `source_age_days`, and `stale_verdict` (`fresh | stale | unknown`, plus `overridden: true` when `allow_stale`/`stale_override_list` applied); a skip for dedup records `reason: "overlaps <file>"` from `dedup_check.py` (a candidate skipped without running it is `not_attempted`, never `overlaps`). Every decision is also appended to the run's batch state with `ti_batch_state.py add` (slug = campaign file stem; `decision`, `source_date`, `source_date_basis`, query counts, `commit`), so the structured output and `temp/ti_batch_state.json` agree and the next run archives it (`ti_batch_state.py start`). Follow the JSON block with a short human-readable summary (counts, what was built, what was skipped and why).

---

## In-Chat Hunt Findings Summary

After the structured JSON, emit a **per-article findings summary** that reports what the test runs actually surfaced in the tenant. This is the counterpart to the PII-free campaign file: the file is the reusable, sanitized hunt definition; this summary is the **investigation result** of running those hunts right now.

**Where it goes:** chat / run output only. **Never** write it to a tracked file (not the campaign file, not any `queries/**` or `docs/**` file). For unattended runs, the calling automation decides where to route it (e.g., PR description, notification, ticket) per its own data-handling policy — the skill just emits it.

**PII posture:** Unlike the committed campaign file, this summary **may include the concrete entities an analyst needs to act** (device names, UPNs, IPs, file hashes, sender addresses, message IDs) — it is investigation output to an operator who already has tenant access, the same as any other investigation skill's chat output. Do not redact what's needed for triage; do not persist it to the repo.

**Skip when nothing actionable:** If every query returned a verified-clean 0 (e.g., all IOC sweeps clean in a tenant where the IOCs predate the AH window), say so in one line per query rather than padding. The value is in the hits and the FPs, not in restating "0 rows" decoratively.

### Format

```markdown
## 🔎 Hunt Findings — <Article Title> (<run date>)
**Workspace:** <name>  **Lookback:** <window>  **Queries run:** <n>

| # | Query | Rows | Assessment | Action |
|---|-------|------|------------|--------|
| 1 | AI-brand display-name spoof | 0 | ✅ Clean (tuned; no spoofed-domain phish in window) | None |
| 4 | Fake-AI installer download | 3 | 🟠 2 likely FP (sanctioned vendor), 1 to review | Verify host on DEVICE-X; see below |
| 7 | Endpoint IOC sweep | 0 | ✅ Clean — IOCs predate 30d AH window | Re-run in Data Lake (90d) for retrospective |

### 🔴 True / suspected positives
- **Q4 — DEVICE-X / user@contoso.com:** downloaded `seedance_setup_x64.exe` from `hxxp://…` at <time>. Not a sanctioned vendor host. **Follow-up:** isolate/triage device, pivot Q5 (execution) + Q7 (C2).

### 🟠 False positives to tune
- **Q4 — 2 rows:** `<vendor>` installer from `downloads.<vendor>.com` — legitimate. **Tuning:** add `downloads.<vendor>.com` to the trusted-host list (reflected generically in the file's Tuning Notes, not as a literal tenant value).

### ⚠️ Follow-up actions
- [ ] Re-run Q3/Q7 IOC sweeps in Sentinel Data Lake (>30d) for retrospective coverage.
- [ ] Confirm DEVICE-X download disposition with endpoint team.
- [ ] If positives confirmed, consider promoting Q1/Q4/Q5 to custom detections (see detection-authoring skill).
```

**Closing the loop with the campaign file:** when a finding reveals a tuning need (e.g., a legitimate host triggering FPs), capture the *generic* fix in the campaign file's **Tuning Notes / `adaptation_notes`** (e.g., "exclude sanctioned vendor download hosts") — never the literal tenant value. The findings summary names the specific host; the file describes the class of exclusion.

---

## Known Pitfalls

| Pitfall | Mitigation |
|---|---|
| Feed exposes only summaries, not full TTPs | Always `web_fetch` the full article body before the relevance gate and query authoring |
| Atom vs RSS schema differences (`<entry>`/`<published>` vs `<item>`/`<pubDate>`) | The Phase-1 parser handles both; never hardcode one shape |
| Treating a marketing/recognition post as huntable | Apply the auto-skip categories; G1 must find real behavior |
| Claiming a query is "tested" when it errored or hit the AH safety filter | Only mark tested if it ran and returned a sane result; otherwise `cd_ready: false` + notes |
| Pasting live tenant entities (from test runs) into the committed file | Campaign files are PII-free; test data informs tuning notes only |
| **Placeholdering or omitting an article's published IOCs** | Published IOCs are public, not PII — transcribe them verbatim into the IOC Reference table AND the IOC-sweep queries. Never ship `<HASH1>` placeholders or "see table" stand-ins. |
| **Inventing / mis-transcribing an IOC** | Every hash/domain/URL/filename must appear character-for-character in the article's IOC table. Re-verify against the source before finalizing; a hallucinated IOC is a critical evidence-integrity failure. |
| Using Data Lake as the primary engine | AH ≤30d is primary; Data Lake >30d for supporting evidence only |
| Hand-writing the Quick Reference TOC | Let `generate_tocs.py` generate it |
| Forgetting to regenerate the manifest | Always run `build_manifest.py` after writing files; resolve error-level warnings |
| Duplicating an existing campaign/query | Grep first; extend or cite companions instead of duplicating |
| Performing git writes (commit, branch, push, tag, PR) | Never — publishing is the automation's responsibility. Read-only git (`show`, `ls-tree`, `branch --list`, `log`, `dedup_check.py --include-branches`) is allowed |
| **Trusting a source rule's field-shape assumptions (e.g. XML task content)** | A 0-row result can mean the predicate can never match. Baseline the telemetry and prove each zero-result query with a synthetic `datatable` positive/negative (see Mode C step C5). |
| **Perception tenant findings leaking into the file** | Recon/Posture reports and session summaries describe the tenant that ran the session. Only the TI and Detection reports feed the campaign file. |
| **Flooding context with a Perception detection report** | Wizard links make the file ~200 KB. Use `wizard_link.py list-report` to extract `.kql`/`.rule.json` and read those. |
| **Parallel Advanced Hunting bursts** | Tenant limit is 45 calls/min; batch ≤ 10 or run sequentially. |
| Putting real findings/entities in the committed file, OR omitting them from chat | Two separate outputs: campaign file = PII-free reusable hunt; In-Chat Hunt Findings Summary = real hits/FPs/follow-ups (chat only). Don't merge them. |
| **Using a catalog `createdAt` as the source date** | It can be a bulk-import stamp: a profile created years ago can show a fresh catalog date. Resolve the date with `ti_source_date.py` (C3b); a catalog date is last-resort evidence and never used on an import day. |
| **Treating an actor-name match as "already covered"** | One actor has several distinct campaigns. `dedup_check.py` makes an actor mentioned in Keywords, or a tool named in a Tools section, a `partial` companion; only the same input/subject (source URL, profile title, subject name or an Actor Profile's actor in a file title), a header CVE or shared IOCs `overlap`. |
| **Keeping a "requires tuning" or measured-hit rule without re-testing it** | Re-run it in Advanced Hunting, inspect the top hit groups, record keep/tune/defer in `adaptation_notes` (C5 step 2b). |
| **A rule that parses a JSON field as XML (or the reverse)** | Returns 0 forever. Run `wizard_link.py lint`, then baseline the field shape (C5 step 3). |

---

## Quality Checklist

Before emitting results, confirm:

- [ ] Every candidate has an explicit `decision` + evidence-based `reason`
- [ ] Each campaign file matches the standard format (header fields complete, `Domains` valid)
- [ ] Every query has a `cd-metadata` block with an honest `cd_ready` value
- [ ] Every query was tested in Advanced Hunting (or its non-execution is documented)
- [ ] Zero-result queries were sanity-checked (desired vs broken): telemetry baseline + synthetic positive/negative for each
- [ ] *(Mode C)* Only Perception TI + Detection reports used; no session IDs, tenant resources or `tid` links in the file; Perception "validated/measured" claims not repeated as tested claims; deferred behaviors listed in Tuning Notes
- [ ] *(Mode C)* Source date resolved with `ti_source_date.py` (basis recorded; stale candidates skipped or explicitly overridden; `unknown` never built silently), and `dedup_check.py` run (verdict recorded; companions cited)
- [ ] *(Mode C)* Every `retest: true` candidate was re-run and has a keep/tune/defer note in `adaptation_notes`; `wizard_link.py lint` is clean on the campaign file (exit 0)
- [ ] No live tenant PII anywhere in the committed file, and `adaptation_notes` / Tuning Notes / Hunt Pitfalls are tenant-neutral (no counts, no "test tenant", no telemetry-gap observations, no entity names; tenant-derived exclusions are optional commented lines or empty `let` lists)
- [ ] Every published IOC from the article is present verbatim (no placeholders/omissions) and every IOC in the file traces back to the article's IOC table (no invented/mis-transcribed indicators)
- [ ] Every `cd_ready: true` query has a `**Detection Wizard:**` link (generated by `query_file_wizard_links.py`, `wizard_link.py verify` exit 0, no `tid=` in the file)
- [ ] `build_manifest.py` runs clean (no error-level warnings on the new file)
- [ ] `generate_tocs.py` has inserted the Quick Reference TOC
- [ ] Structured JSON result emitted + human summary
- [ ] In-Chat Hunt Findings Summary emitted (hits, FPs to tune, follow-ups) — chat/run output only, not a tracked file
- [ ] No git writes performed (no commit, branch, push, tag or PR; read-only git is fine)
