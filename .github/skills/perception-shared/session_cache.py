#!/usr/bin/env python3
"""Local, gitignored cache of Microsoft Perception sessions (shared by the perception-get-* skills).

The Perception MCP cannot search sessions: `list_sessions` only filters on status/statusDetail, is
newest-first and returns at most 100 sessions (~30-100 KB) per page. This helper keeps an incremental
local cache so questions like "which threat-intelligence articles were analyzed recently?" or "has
anything covered <topic>?" become fast local lookups instead of paging through everything.

The model never reads the raw pages: each `list_sessions` result is saved to a file by the tool; pass that
path to `ingest`. Cache file: temp/perception_session_cache.json (gitignored).

Usage:
    python session_cache.py ingest <page.json>... [--continue] [--depth-days 14]
    python session_cache.py search [terms...] [--any] [--playbook a,b] [--ti-only] [--status succeeded]
                                   [--since YYYY-MM-DD] [--limit 20] [--articles]
    python session_cache.py need-summary [--ti-only] [--limit 30] [--all-sessions]
    python session_cache.py set <session-id-or-prefix> [--summary-file F | --summary-text T | --no-summary] [--ti-report yes|no]
    python session_cache.py set-many <summaries.json>        (one call instead of one `set` per session)
    python session_cache.py set-header <session-id-or-prefix> <header.json>   (compact TI-report header from threat-intel-campaign/ti_candidates.py; survives re-ingest)
    python session_cache.py need-validate [--limit 25] [--playbook a,b]   (newest unvalidated succeeded session per input, + newer-run challengers)
    python session_cache.py validate <session> <list_outputs.json> [--agent-runs F] [--summary-file F] [--report-file F]
    python session_cache.py validate-many <batch.json>     (one file for a whole batch: inline MCP results; see cmd_validate_many)
    python session_cache.py best [--playbook a,b] [--partial]              (the deduped, validated "best session per input" list the canvas shows)
    python session_cache.py coverage
    python session_cache.py show <session-id-or-prefix>
    python session_cache.py check-links <report.md> [--fix]   (every Perception session in a report must be a clickable link)
    python session_cache.py check-layout <report.md>          (Investigate attack / Triage alert: report.md + the verbatim Perception report, per-run folder)
    python session_cache.py selftest

Refresh protocol (what the skill does):
    1. list_sessions(pageSize=100) -> ingest <saved page file>            (starts a new run)
    2. if the output says CONTINUE: list_sessions(continuationToken=<printed token, unchanged>)
       -> ingest <next page file> --continue                                (repeat; cap 10 pages)
    3. STOP means the page overlapped the cache (refresh complete) or the depth target was reached.
Every answer must state the cache depth (`covers back to ...`) so "none found" is never overstated.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

TI_PLAYBOOKS = {"analyze-article", "proactive-protection", "detect-emerging-threats"}
SUMMARY_CAP = 2500

# Per-session validation fields that must survive a re-ingest (the MCP page never carries them).
KEPT_FIELDS = ("summary", "summaryChecked", "tiReport", "quality", "outputs", "agents", "validatedAt", "qualityNote", "verdict", "verdictChecked", "thin", "tiHeader")

# Active-testing / policy-deploying playbooks: never validated, never shown with run buttons (REFERENCE §1.4).
BLOCKED_PLAYBOOKS = {"red-web-pentest", "find-fix-web-app-security-risks", "threat-informed-posture-hardening", "phishing-resistant-authentication"}

# Output-file stems a finished session must hold (REFERENCE §5, §11, §12). `required` = analysis exists at all;
# `expected` = the full set (complete). Matching is on the file stem, case-insensitive, prefix for report families.
REPORT_FILES = {
    "investigate-incident": {"required": ["report"], "expected": ["report"]},
    "triage-security-copilot": {"required": ["triage_report"], "expected": ["triage_report"]},
    "analyze-article": {"required": ["threat_intelligence_report"], "expected": ["threat_intelligence_report"]},
    "proactive-protection": {"required": ["threat_intelligence_report", "reconnaissance_report", "detection_report", "prioritization_response"],
                             "expected": ["threat_intelligence_report", "reconnaissance_report", "detection_report", "prioritization_response"], "any": True},
    "detect-emerging-threats": {"required": ["threat_intelligence_report", "detection_report"],
                                "expected": ["threat_intelligence_report", "detection_report"], "any": True},
    "run-reconnaissance": {"required": ["reconnaissance_report"], "expected": ["reconnaissance_report"]},
    "assess-identity-risk": {"required": ["reconnaissance_report"], "expected": ["reconnaissance_report"]},
    "prioritize-posture": {"required": ["prioritization_response"], "expected": ["prioritization_response"]},
}
# Agents expected to complete per playbook (the Main Agent is ignored): used only to rank equally good sessions.
PLAYBOOK_AGENTS = {
    "investigate-incident": ["Attack Investigation Agent"],
    "triage-security-copilot": ["Triage Agent"],
    "analyze-article": ["Threat Intelligence Agent"],
    "proactive-protection": ["Threat Intelligence Agent", "Recon Agent", "Detection Authoring Agent", "Posture Prioritization Agent"],
    "detect-emerging-threats": ["Threat Intelligence Agent", "Detection Authoring Agent"],
    "run-reconnaissance": ["Recon Agent"],
    "assess-identity-risk": ["Recon Agent"],
    "prioritize-posture": ["Posture Prioritization Agent"],
}
QUALITY_RANK = {"complete": 2, "partial": 1, "failed": 0}
# A report file that exists but is this small (bytes) is "thin": a stopped or empty agent step rather than analysis
# (observed: recon reports of 2-2.6 KB with no tenant evidence, an 8.6 KB detection report with no detections; real
# ones were >= 5.7 KB and >= 37 KB). Thin never changes complete/partial/failed; it only loses a tie when ranking.
THIN_FLOORS = {"threat_intelligence_report": 3000, "reconnaissance_report": 3000, "detection_report": 10000,
               "prioritization_response": 3000}
THIN_PLAYBOOKS = {"proactive-protection", "detect-emerging-threats", "run-reconnaissance", "assess-identity-risk"}
# Output stem -> the agent that writes it: lets validate-many skip list_agent_runs (agents are inferred from the files).
STEM_AGENT = {"threat_intelligence_report": "Threat Intelligence Agent", "reconnaissance_report": "Recon Agent",
              "detection_report": "Detection Authoring Agent", "prioritization_response": "Posture Prioritization Agent",
              "report": "Attack Investigation Agent", "triage_report": "Triage Agent"}
# Phrases about the agent run itself. Bare "failed" / "not available" are left out on purpose: an attack summary
# legitimately talks about failed sign-ins.
FAILURE_LANGUAGE = re.compile(
    r"could not access|unable to access|couldn't access|throttl|rate limit|did not generate|incomplete|BrokenResourceError|"
    r"could not be validated|estimated \(not measured\)|failed to (?:retrieve|access|generate|complete|read|collect)", re.I)
RECON_MARKERS = re.compile(
    r"authorization_denied|AuthorizationFailed|subscription (?:was )?not found|0 collected records|could not be established|"
    r"coverage limitation|coverage failure|(?:did not|does not|not) recogni[sz]e|(?:was|were) not (?:visible|recogni[sz]ed)|"
    r"(?:produced|collected|contained|contains) 0 (?:\w+ ){0,4}records", re.I)
MIN_REPORT_BYTES = 200


def _repo_root() -> Path:
    for p in Path(__file__).resolve().parents:
        if (p / ".github").is_dir():
            return p
    return Path.cwd()


CACHE_PATH = _repo_root() / "temp" / "perception_session_cache.json"


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    v = re.sub(r"(\.\d{6})\d+", r"\1", value.strip())
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def iso(d: datetime | None) -> str | None:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def load_cache(path: Path = None) -> dict:
    path = path or CACHE_PATH
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"version": 1, "updatedAt": None, "floor": None, "newest": None, "run": {}, "sessions": {}}


def save_cache(cache: dict, path: Path = None) -> None:
    path = path or CACHE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=1, ensure_ascii=False), encoding="utf-8")


def normalize(s: dict) -> dict:
    tags = s.get("tags") or []
    playbook = next((t.split("=", 1)[1] for t in tags if t.startswith("playbookId=")), None)
    method = next((t.split(":", 1)[1] for t in tags if t.startswith("method:")), None)
    inputs = [{"type": i.get("type"), "value": i.get("value"), "displayName": i.get("displayName"),
               "entityUrl": i.get("entityUrl")} for i in (s.get("inputs") or [])]
    ti = next((i for i in inputs if i["type"] == "defenderThreatIntelligenceId"), None)
    external = bool(ti and ti["value"] == "EXTERNAL")
    return {
        "id": s["id"], "playbook": playbook, "status": s.get("status"), "statusDetail": s.get("statusDetail"),
        "createdAt": s.get("createdAt"), "updatedAt": s.get("updatedAt"), "title": s.get("displayName"),
        "webUrl": s.get("webUrl"),
        "method": method, "initiator": ((s.get("initiatedBy") or {}).get("user") or {}).get("id"),
        "inputs": inputs,
        "articleId": ti["value"] if ti and not external else None,
        "articleTitle": ti["displayName"] if ti and not external else None,
        "articleUrl": ti["displayName"] if external else None,
        "isTi": bool(ti),
    }


def read_page(path: str) -> tuple[list[dict], str | None]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, list):
        return data, None
    return data.get("value", []), data.get("continuationToken")


def cmd_ingest(args) -> int:
    cache = load_cache()
    if not args.cont:
        cache["run"] = {"floorBefore": cache.get("floor"), "overlap": False}
    run = cache.setdefault("run", {"floorBefore": cache.get("floor"), "overlap": False})
    new = upd = known = 0
    oldest = newest = None
    token = None
    for f in args.files:
        sessions, token = read_page(f)
        for s in sessions:
            rec = normalize(s)
            prev = cache["sessions"].get(rec["id"])
            if prev:
                known += 1
                upd += 1
                for k in KEPT_FIELDS:
                    if k in prev:
                        rec[k] = prev[k]
                if not rec.get("webUrl") and prev.get("webUrl"):
                    rec["webUrl"] = prev["webUrl"]
            else:
                new += 1
            cache["sessions"][rec["id"]] = rec
            d = parse_ts(rec["createdAt"])
            if d:
                oldest = d if oldest is None or d < oldest else oldest
                newest = d if newest is None or d > newest else newest
    if oldest is None:
        print("page had no sessions")
        return 0
    run["overlap"] = bool(run.get("overlap")) or known > 0
    floor_before = parse_ts(run.get("floorBefore"))
    if run["overlap"] and floor_before:
        floor = min(floor_before, oldest)
    else:
        floor = oldest
    cache["floor"] = iso(floor)
    prev_newest = parse_ts(cache.get("newest"))
    cache["newest"] = iso(max(prev_newest, newest) if prev_newest else newest)
    cache["updatedAt"] = iso(datetime.now(timezone.utc))
    save_cache(cache)

    depth_target = datetime.now(timezone.utc) - timedelta(days=args.depth_days)
    stop_reason = "page overlapped the cache (refresh complete)" if known > 0 else (
        f"depth target reached (>= {args.depth_days} days)" if floor <= depth_target else None)
    print(f"ingested: {new} new, {upd} already cached (page {iso(newest)} .. {iso(oldest)})")
    print(f"cache: {len(cache['sessions'])} sessions; covers back to {cache['floor']} (last refresh {cache['updatedAt']})")
    if stop_reason or not token:
        print("STOP: " + (stop_reason or "no continuationToken returned (end of history)"))
    else:
        print("CONTINUE: request the next page and pass this continuationToken UNCHANGED, then ingest with --continue")
        print("continuationToken: " + token)
    return 0


def _is_ti(s: dict) -> bool:
    return bool(s.get("isTi")) or s.get("playbook") in TI_PLAYBOOKS


def _candidate(s: dict) -> bool:
    """A TI session that may hold a report. Status alone is not proof either way: a run stopped or still
    running after its Threat Intelligence step keeps the TI report, so only a validated "no report" excludes."""
    return _is_ti(s) and s.get("tiReport") is not False


def _art_key(s: dict) -> str:
    return s.get("articleId") or s.get("articleUrl") or s.get("title") or s["id"]


def _article_summaries(cache: dict) -> dict[str, str]:
    """All cached summaries of an article joined, so a topic match works on any of its sessions."""
    out: dict[str, list[str]] = {}
    for s in cache["sessions"].values():
        if s.get("summary"):
            out.setdefault(_art_key(s), []).append(s["summary"])
    return {k: " ".join(v) for k, v in out.items()}


def _match(s: dict, terms: list[str], any_mode: bool, art_sum: dict[str, str] | None = None) -> bool:
    if not terms:
        return True
    extra = (art_sum or {}).get(_art_key(s), "")
    hay = " ".join(str(x or "") for x in (s.get("title"), s.get("articleTitle"), s.get("articleUrl"),
                                         s.get("playbook"), s.get("summary"), extra)).lower()
    hits = [t.lower() in hay for t in terms]
    return any(hits) if any_mode else all(hits)


def _summary_coverage(cache: dict) -> tuple[int, int]:
    """(articles with a cached summary or an already-checked "no summary", articles with a candidate TI session)."""
    arts: dict[str, bool] = {}
    for s in cache["sessions"].values():
        if _candidate(s):
            k = _art_key(s)
            arts[k] = arts.get(k, False) or bool(s.get("summary")) or bool(s.get("summaryChecked"))
    return sum(arts.values()), len(arts)


def _header(cache: dict) -> str:
    have, total = _summary_coverage(cache)
    return (f"[cache: {len(cache['sessions'])} sessions; covers back to {cache.get('floor') or 'n/a'}; "
            f"last refresh {cache.get('updatedAt') or 'never'}; topic-search summaries cached for {have} of {total} articles]")


def cmd_search(args) -> int:
    cache = load_cache()
    if not cache["sessions"]:
        print("cache is empty: run a refresh first (list_sessions -> ingest)")
        return 0
    pbs = set(args.playbook.split(",")) if args.playbook else None
    since = parse_ts(args.since + "T00:00:00Z") if args.since else None
    rows = []
    art_sum = _article_summaries(cache)
    for s in cache["sessions"].values():
        if pbs and s.get("playbook") not in pbs:
            continue
        if args.status and s.get("status") != args.status:
            continue
        if args.ti_only and not _is_ti(s):
            continue
        d = parse_ts(s.get("createdAt"))
        if since and (not d or d < since):
            continue
        if not _match(s, args.terms, args.any, art_sum):
            continue
        rows.append(s)
    rows.sort(key=lambda s: s.get("createdAt") or "", reverse=True)
    print(_header(cache))
    if args.articles:
        groups: dict[str, list[dict]] = {}
        for s in rows:
            key = s.get("articleId") or s.get("articleUrl") or s.get("title") or s["id"]
            groups.setdefault(key, []).append(s)
        print(f"{len(groups)} article(s) from {len(rows)} session(s)")
        shown = list(groups.items())[: args.limit]
        for key, ss in shown:
            first = ss[0]
            title = first.get("articleTitle") or first.get("articleUrl") or first.get("title")
            ok = [x for x in ss if x.get("status") == "succeeded" and _candidate(x)] or [x for x in ss if _candidate(x)]
            has_sum = _art_key(first) in art_sum
            print(f"- {str(title)[:110]}")
            print(f"    latest {first.get('createdAt', '')[:16]} | sessions {len(ss)} (usable? {len(ok)}) | "
                  f"{','.join(sorted({x.get('playbook') or '?' for x in ss}))} | "
                  f"best {ok[0]['id'][:8] if ok else 'none'} | summary {'yes' if has_sum else 'no'}")
        if len(groups) > len(shown):
            print(f"... {len(groups) - len(shown)} more article(s) (raise --limit)")
        return 0
    print(f"{len(rows)} session(s)")
    for s in rows[: args.limit]:
        print(f"{(s.get('createdAt') or '')[:16]} | {s.get('playbook') or '?':<24} | {s.get('status'):<9} | "
              f"{s['id'][:8]} | {str(s.get('title') or '')[:90]}"
              + (" | [summary]" if s.get("summary") else ""))
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit} more (raise --limit)")
    return 0


def _find(cache: dict, prefix: str) -> dict:
    hits = [s for sid, s in cache["sessions"].items() if sid.startswith(prefix)]
    if len(hits) != 1:
        raise SystemExit(f"{len(hits)} sessions match {prefix!r}")
    return hits[0]


def cmd_need_summary(args) -> int:
    """Candidate TI sessions (succeeded, stopped or running; not validated report-less) lacking a summary; one per
    article (newest) by default, since sessions of the same article share the intelligence."""
    cache = load_cache()
    art_sum = _article_summaries(cache)
    todo = [s for s in cache["sessions"].values()
            if (_candidate(s) if args.ti_only else s.get("status") == "succeeded" or _candidate(s))
            and not s.get("summary") and not s.get("summaryChecked")]
    todo.sort(key=lambda s: s.get("createdAt") or "", reverse=True)
    if not args.all_sessions:
        seen: set[str] = set()
        picked = []
        for s in todo:
            k = _art_key(s)
            if k in seen or k in art_sum:
                continue
            seen.add(k)
            picked.append(s)
        todo = picked
    print(f"{len(todo)} session(s) to fetch a summary for" + ("" if args.all_sessions else " (one per article)")
          + f" (showing {min(len(todo), args.limit)})")
    for s in todo[: args.limit]:
        print(s["id"])
    return 0


def cmd_set(args) -> int:
    cache = load_cache()
    s = _find(cache, args.session)
    if args.summary_file:
        raw = Path(args.summary_file).read_text(encoding="utf-8-sig")
        try:
            wrapped = json.loads(raw)
            if isinstance(wrapped, dict) and isinstance(wrapped.get("text"), str):
                raw = wrapped["text"]
        except json.JSONDecodeError:
            pass
        s["summary"] = re.sub(r"\s+", " ", raw).strip()[:SUMMARY_CAP]
        s["summaryChecked"] = True
    if args.summary_text:
        s["summary"] = re.sub(r"\s+", " ", args.summary_text).strip()[:SUMMARY_CAP]
        s["summaryChecked"] = True
    if args.no_summary:
        s["summaryChecked"] = True
    if args.ti_report:
        s["tiReport"] = args.ti_report == "yes"
    save_cache(cache)
    print(f"updated {s['id'][:8]}: summary={'yes' if s.get('summary') else 'no'} tiReport={s.get('tiReport')}")
    return 0


def cmd_set_many(args) -> int:
    """Store many summaries in one call: a JSON array of {"session": id-or-prefix, "summary": text,
    "tiReport": true|false (optional), "noSummary": true (optional)}."""
    cache = load_cache()
    items = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
    if not isinstance(items, list):
        raise SystemExit("expected a JSON array")
    ok = bad = 0
    for it in items:
        hits = [s for sid, s in cache["sessions"].items() if sid.startswith(str(it.get("session", "")))]
        if len(hits) != 1 or not it.get("session"):
            print(f"skip {it.get('session')!r}: {len(hits)} match(es)")
            bad += 1
            continue
        s = hits[0]
        if it.get("summary"):
            s["summary"] = re.sub(r"\s+", " ", str(it["summary"])).strip()[:SUMMARY_CAP]
            s["summaryChecked"] = True
        if it.get("noSummary"):
            s["summaryChecked"] = True
        if "tiReport" in it and it["tiReport"] is not None:
            s["tiReport"] = bool(it["tiReport"])
        if it.get("quality") in QUALITY_RANK:
            s["quality"] = it["quality"]
            s["validatedAt"] = it.get("validatedAt") or iso(datetime.now(timezone.utc))
        for k in ("qualityNote", "outputs", "agents", "tiHeader"):
            if k in it and it[k] is not None:
                s[k] = it[k]
        ok += 1
    save_cache(cache)
    have, total = _summary_coverage(cache)
    print(f"stored {ok}, skipped {bad}; summaries cached for {have} of {total} articles")
    return 0 if not bad else 1


def cmd_set_header(args) -> int:
    """Store the compact TI-report header (dates, IOC count, names; ~1 KB, written by threat-intel-campaign/ti_candidates.py
    `header`) on a session so candidate ranking and staleness checks need no second read of the TI report."""
    cache = load_cache()
    s = _find(cache, args.session)
    hdr = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
    if not isinstance(hdr, dict):
        raise SystemExit("expected a JSON object")
    s["tiHeader"] = hdr
    s["tiHeader"]["storedAt"] = iso(datetime.now(timezone.utc))
    save_cache(cache)
    print(f"updated {s['id'][:8]}: tiHeader stored ({len(json.dumps(hdr))} bytes)")
    return 0

# ---- validation + "best session per input" (what the Mission Control Perception tab shows) -------------------------

INDEX_PATH = _repo_root() / "temp" / "perception_sessions.json"


def _index_entries() -> dict[str, dict]:
    """Sessions the perception-* skills already used and saved a report for (local index, REFERENCE §3.1)."""
    try:
        data = json.loads(INDEX_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return {e["sessionId"]: e for e in data if isinstance(e, dict) and e.get("sessionId")}


def group_key(s: dict) -> str:
    """One key per (playbook, input): the sessions that are re-runs of the same thing."""
    pb = s.get("playbook") or "?"
    ins = {i.get("type"): i.get("value") for i in s.get("inputs") or [] if i.get("type")}
    if pb == "prioritize-posture":
        return pb
    if pb in TI_PLAYBOOKS:
        return f"{pb}|{str(_art_key(s)).lower()}"
    for t, tag in (("defenderIncidentId", "incident"), ("defenderAlertId", "alert"), ("defenderTriageAlertId", "alert")):
        if ins.get(t):
            return f"{pb}|{tag}:{str(ins[t]).lower()}"
    if ins.get("azureSubscriptionId"):
        sub = str(ins["azureSubscriptionId"]).lower()
        ident = ins.get("azureIdentityId")
        return f"{pb}|sub:{sub}" + (f"|id:{str(ident).lower()}" if ident else "")
    return f"{pb}|{s.get('title') or s['id']}"


def effective_quality(s: dict, idx: dict[str, dict]) -> tuple[str | None, str | None]:
    """(quality, source). A validated session wins; otherwise a session a skill already saved a report for counts as
    complete (or partial when its index entry says so), and a validated TI report counts for Extract threat intelligence."""
    if s.get("quality") in QUALITY_RANK:
        return s["quality"], "validated"
    if s.get("status") == "succeeded":
        e = idx.get(s["id"])
        if e:
            return ("partial" if str(e.get("coverage") or "").lower().startswith("partial") else "complete"), "index"
        if s.get("playbook") == "analyze-article" and s.get("tiReport") is True:
            return "complete", "ti-report"
    return None, None


def _agent_ratio(s: dict) -> float:
    exp = PLAYBOOK_AGENTS.get(s.get("playbook") or "") or []
    return min(1.0, len(s.get("agents") or []) / len(exp)) if exp else 1.0


def rank_key(s: dict, idx: dict[str, dict]) -> tuple:
    q, _ = effective_quality(s, idx)
    return (QUALITY_RANK.get(q, -1), _agent_ratio(s), -(s.get("thin") or 0), 1 if s.get("verdict") else 0, s.get("createdAt") or "")


def best_sessions(cache: dict, idx: dict[str, dict], playbooks: set[str] | None = None, include_partial: bool = False) -> list[dict]:
    """The best succeeded, validated session per input, newest first."""
    groups: dict[str, list[dict]] = {}
    for s in cache["sessions"].values():
        pb = s.get("playbook")
        if pb in BLOCKED_PLAYBOOKS or pb not in REPORT_FILES or (playbooks and pb not in playbooks):
            continue
        groups.setdefault(group_key(s), []).append(s)
    out = []
    for members in groups.values():
        ok = [m for m in members if m.get("status") == "succeeded"
              and effective_quality(m, idx)[0] in (("complete", "partial") if include_partial else ("complete",))]
        if ok:
            out.append(max(ok, key=lambda m: rank_key(m, idx)))
    out.sort(key=lambda m: m.get("createdAt") or "", reverse=True)
    return out


def cmd_need_validate(args) -> int:
    """Newest succeeded, unvalidated session per input. An input that already has a complete session is only queued
    again for a "challenger": a succeeded, unvalidated session NEWER than its best complete one (the card would
    otherwise go stale on inputs that are re-run, e.g. an article run several times)."""
    cache = load_cache()
    idx = _index_entries()
    pbs = set(args.playbook.split(",")) if args.playbook else set(REPORT_FILES)
    groups: dict[str, list[dict]] = {}
    for s in cache["sessions"].values():
        if s.get("playbook") in pbs and s.get("playbook") in REPORT_FILES:
            groups.setdefault(group_key(s), []).append(s)
    todo = []
    challengers: set[str] = set()
    for members in groups.values():
        # These cards need Perception's verdict, which only validation reads: index-backed sessions still qualify.
        verdict_pb = members[0].get("playbook") in VERDICT_PLAYBOOKS
        if verdict_pb:
            # Satisfied once any session of the input has a verdict; otherwise walk down the newest-first list of
            # sessions not yet read (an older run may have the report a newer one lacks).
            if any(m.get("verdict") for m in members):
                continue
            fresh = [m for m in members if m.get("status") == "succeeded" and not m.get("verdictChecked")]
        elif members[0].get("playbook") in SUMMARY_PLAYBOOKS:
            # Needs a description read from the session: satisfied once any session of the input has one.
            if any(m.get("summary") for m in members):
                continue
            fresh = [m for m in members if m.get("status") == "succeeded" and not m.get("summaryChecked")]
        else:
            done = [m for m in members if effective_quality(m, idx)[0] == "complete" and m.get("status") == "succeeded"]
            fresh = [m for m in members if m.get("status") == "succeeded" and not m.get("validatedAt") and m["id"] not in idx]
            if done:
                best = max(done, key=lambda m: rank_key(m, idx))
                fresh = [m for m in fresh if (m.get("createdAt") or "") > (best.get("createdAt") or "")]
                if fresh:
                    challengers.add(max(fresh, key=lambda m: m.get("createdAt") or "")["id"])
        if fresh:
            todo.append(max(fresh, key=lambda m: m.get("createdAt") or ""))
    todo.sort(key=lambda m: m.get("createdAt") or "", reverse=True)
    n_new = sum(1 for s in todo if s["id"] not in challengers)
    print(f"{len(todo)} input(s) need validation: {n_new} with no validated session yet, {len(todo) - n_new} with a run "
          f"newer than the best validated one (showing {min(len(todo), args.limit)}, newest first)")
    for s in todo[: args.limit]:
        print(f"{s['id']} {s.get('playbook')}" + (" newer-run" if s["id"] in challengers else ""))
    return 0


def _rows(raw) -> list[dict]:
    """A saved MCP result as a list: the tool returns {"value": [...]} but a bare list is accepted too."""
    if isinstance(raw, dict):
        for k in ("value", "outputs", "items", "agentRuns"):
            if isinstance(raw.get(k), list):
                return raw[k]
        return []
    return raw if isinstance(raw, list) else []


def _stem(path: str | None) -> str:
    name = re.split(r"[\\/]", str(path or ""))[-1]
    return re.sub(r"\.[^.]+$", "", name).lower()


def parse_outputs(raw) -> list[dict]:
    out = []
    for o in _rows(raw):
        if not isinstance(o, dict):
            continue
        path = o.get("path") or o.get("name") or o.get("fileName") or ""
        out.append({"name": re.split(r"[\\/]", str(path))[-1], "size": o.get("size"),
                    "readableAsText": o.get("readableAsText")})
    return out


def parse_agent_runs(raw) -> list[dict]:
    out = []
    for r in _rows(raw):
        if not isinstance(r, dict):
            continue
        a = r.get("agent") or {}
        name = a.get("displayName") or a.get("agentDefinitionName") or r.get("agentName") or r.get("name") or ""
        out.append({"name": name, "status": r.get("status"), "failure": (r.get("failureInfo") or {}).get("message")})
    return out


def classify(playbook: str, outputs: list[dict], summary: str = "", runs: list[dict] | None = None,
             report_text: str = "") -> tuple[str, str]:
    """Deterministic complete / partial / failed from REFERENCE §5, §11 and §12. Returns (quality, one-line note)."""
    spec = REPORT_FILES.get(playbook)
    if not spec:
        return "failed", f"{playbook} is not validated by this helper"

    def match(stem: str) -> list[dict]:
        return [o for o in outputs if _stem(o["name"]).startswith(stem) and "audit_log" not in _stem(o["name"])]

    req = [p for p in spec["required"] if match(p)]
    ok = bool(req) if spec.get("any") else len(req) == len(spec["required"])
    if not ok:
        names = ", ".join(sorted(o["name"] for o in outputs)) or "no outputs"
        return "failed", f"no report file (found: {names})"
    notes: list[str] = []
    missing = [p for p in spec["expected"] if not match(p)]
    if missing:
        notes.append("missing " + ", ".join(m + ".md" for m in missing))
    for p in req:
        for o in match(p):
            if isinstance(o.get("size"), int) and o["size"] < MIN_REPORT_BYTES:
                notes.append(f"{o['name']} is only {o['size']} bytes")
    hit = FAILURE_LANGUAGE.search(summary or "")
    if hit:
        notes.append(f"summary says \"{hit.group(0).lower()}\"")
    if playbook in ("run-reconnaissance", "assess-identity-risk", "proactive-protection"):
        hit = RECON_MARKERS.search(report_text or "") or (RECON_MARKERS.search(summary or "") if summary else None)
        if hit:
            notes.append(f"coverage failure (\"{hit.group(0)}\")")
    for r in runs or []:
        if r.get("status") == "failed" and "main" not in (r.get("name") or "").lower():
            notes.append(f"{r.get('name') or 'an agent'} run failed" + (f" ({r['failure'][:80]})" if r.get("failure") else ""))
    return ("partial" if notes else "complete"), "; ".join(notes)


def cmd_validate(args) -> int:
    cache = load_cache()
    s = _find(cache, args.session)
    outputs = parse_outputs(json.loads(Path(args.outputs).read_text(encoding="utf-8-sig")))
    runs = parse_agent_runs(json.loads(Path(args.agent_runs).read_text(encoding="utf-8-sig"))) if args.agent_runs else _infer_runs(outputs)

    def text(f: str | None) -> str:
        if not f:
            return ""
        raw = Path(f).read_text(encoding="utf-8-sig", errors="replace")
        try:
            w = json.loads(raw)
            if isinstance(w, dict) and isinstance(w.get("text"), str):
                return w["text"]
        except json.JSONDecodeError:
            pass
        return raw

    summary = text(args.summary_file)
    report = "\n".join(text(f) for f in args.report_file or [])
    line = _apply_validation(s, outputs, runs, summary, report)
    save_cache(cache)
    print(line)
    return 0


def _verdict_helper():
    """The triage skill's own parser module (one source of truth for verdict_kind / parse_report)."""
    import importlib.util
    path = Path(__file__).resolve().parent.parent / "perception-triage-alert" / "triage_helper.py"
    try:
        spec = importlib.util.spec_from_file_location("triage_helper", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


def _triage_verdict(report_text: str) -> dict | None:
    """Perception's verdict from a triage_report.md, using the triage skill's own parser."""
    if not report_text or not report_text.strip():
        return None
    mod = _verdict_helper()
    if mod is None:
        return None
    pr = mod.parse_report(report_text)
    if not pr.get("hasReport"):
        return None
    return {"classification": pr["classification"], "kind": mod.verdict_kind(pr["classification"]),
            "reasoning": re.sub(r"\s+", " ", pr["reasoning"]).strip()[:600]}


_INC_FIELD = r"\*\*Incident {0}:?\*\*:?\s*([^\r\n]*)"


def _incident_verdict(report_text: str) -> dict | None:
    """Perception's verdict from an Investigate attack report.md: the `### Verdict` block (Incident Classification,
    Incident Determination, Confidence) plus the first part of the Summary section."""
    if not report_text or not report_text.strip():
        return None
    cm = re.search(_INC_FIELD.format("Classification"), report_text, re.I)
    if not cm:
        return None
    mod = _verdict_helper()
    cls = cm.group(1).strip().strip("*` ")
    dm = re.search(_INC_FIELD.format("Determination"), report_text, re.I)
    fm = re.search(r"\*\*Confidence:?\*\*:?\s*([^\r\n]*)", report_text, re.I)
    sm = re.search(r"^#{2,3}\s+Summary\s*$", report_text, re.M | re.I)
    summary = ""
    if sm:
        rest = report_text[sm.end():]
        nxt = re.search(r"^#{1,3}\s+", rest, re.M)
        summary = re.sub(r"<[^>]+>", " ", rest[: nxt.start()] if nxt else rest)
        summary = re.sub(r"\s+", " ", summary).replace("**", "").strip()[:600]
    kind = mod.verdict_kind(cls) if mod else "OTHER"
    return {"classification": cls, "kind": kind, "determination": (dm.group(1).strip().strip("*` ") if dm else ""),
            "confidence": (fm.group(1).strip().strip("*` ") if fm else ""), "reasoning": summary}


# playbook -> (verdict parser, report file stem that must exist)
VERDICT_PLAYBOOKS = {
    "triage-security-copilot": (_triage_verdict, "triage_report"),
    "investigate-incident": (_incident_verdict, "report"),
}


# Playbooks whose card gets a description from the session itself: where it comes from and which file must exist.
# Recon sessions have no summary.md, so the report's own `## Summary` is the description; a posture plan has a real summary.md.
SUMMARY_PLAYBOOKS = {
    "run-reconnaissance": ("report", "reconnaissance_report"),
    "assess-identity-risk": ("report", "reconnaissance_report"),
    "prioritize-posture": ("summary", "summary"),
}
CARD_SUMMARY_CAP = 600


def _clean_md(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)  # links -> their text
    text = text.replace("**", "").replace("`", "")
    return re.sub(r"\s+", " ", text).strip()


def _report_summary(text: str, source: str) -> str:
    """A short description for a card: the `## Summary` section of a report, or the opening paragraphs of a summary.md."""
    if not text or not text.strip():
        return ""
    if source == "report":
        sm = re.search(r"^#{1,3}\s+Summary\s*$", text, re.M | re.I)
        if not sm:
            return ""
        rest = text[sm.end():]
    else:
        rest = text
    nxt = re.search(r"^#{1,3}\s+", rest, re.M)
    body = rest[: nxt.start()] if nxt else rest
    out = _clean_md(body)
    if len(out) > CARD_SUMMARY_CAP:
        cut = out[:CARD_SUMMARY_CAP]
        end = cut.rfind(". ")
        out = cut[: end + 1] if end >= 200 else cut.rstrip() + "\u2026"
    return out


def _apply_validation(s: dict, outputs: list[dict], runs: list[dict], summary: str, report: str) -> str:
    quality, note = classify(s.get("playbook") or "", outputs, summary, runs, report)
    s.update({"quality": quality, "qualityNote": note, "outputs": outputs, "validatedAt": iso(datetime.now(timezone.utc)),
              "agents": sorted({r["name"] for r in runs if r.get("status") == "succeeded" and r.get("name")
                                and "main" not in r["name"].lower()})})
    if s.get("playbook") in VERDICT_PLAYBOOKS:
        parse, stem = VERDICT_PLAYBOOKS[s["playbook"]]
        fname = stem + ".md"
        v = parse(report)
        if v:
            s["verdict"] = v
            if s["playbook"] == "triage-security-copilot" and v["kind"] == "NONE" and re.search(r"triage failed", v["reasoning"], re.I):
                s["quality"], quality = "failed", "failed"
                note = (note + "; " if note else "") + "triage_report.md says the triage failed"
            note = (note + "; " if note else "") + f"verdict: {v['classification'] or 'none'}"
        elif report:
            note = (note + "; " if note else "") + f"{fname} had no classification"
        # verdictChecked stops the re-queue: set once the report was read (even if unparseable) or when there is no
        # report file to read. A report that exists but was not passed in stays queued.
        has_file = any(_stem(o["name"]) == stem for o in outputs)
        if v or report.strip() or not has_file:
            s["verdictChecked"] = True
        else:
            s.pop("verdictChecked", None)
            note = (note + "; " if note else "") + f"{fname} not read (pass its text as reportText or its saved file as reportFile)"
        s["qualityNote"] = note
    if s.get("playbook") in SUMMARY_PLAYBOOKS:
        source, stem = SUMMARY_PLAYBOOKS[s["playbook"]]
        text = report if source == "report" else summary
        desc = _report_summary(text, source)
        has_file = any(_stem(o["name"]) == stem for o in outputs)
        # summaryChecked stops the re-queue (same rule as verdictChecked): the text was read, or there is no file to read.
        if desc:
            s["summary"] = desc
            s["summaryChecked"] = True
        elif text.strip() or not has_file:
            s["summaryChecked"] = True
        else:
            s.pop("summaryChecked", None)
            hint = "pass the report as reportText/reportFile" if source == "report" else "pass the get_session_summary text as summary"
            s["qualityNote"] = ((s.get("qualityNote") or "") + "; " if s.get("qualityNote") else "") + f"{stem}.md not read ({hint})"
    if summary and not s.get("summary") and s.get("playbook") in TI_PLAYBOOKS:
        s["summary"] = re.sub(r"\s+", " ", summary).strip()[:SUMMARY_CAP]
        s["summaryChecked"] = True
    if s.get("playbook") in TI_PLAYBOOKS and any(_stem(o["name"]).startswith("threat_intelligence_report") for o in outputs):
        s["tiReport"] = True
    # thin = expected report files that exist but are too small to hold analysis; a rank tiebreaker only (quality is unchanged)
    thin = []
    if s.get("playbook") in THIN_PLAYBOOKS:
        for o in outputs:
            floor = next((f for stem, f in THIN_FLOORS.items() if _stem(o["name"]).startswith(stem)), None)
            if floor and isinstance(o.get("size"), int) and MIN_REPORT_BYTES <= o["size"] < floor and "audit_log" not in _stem(o["name"]):
                thin.append(f"{o['name']} {o['size'] / 1000:.1f} KB")
    if thin:
        s["thin"] = len(thin)
        s["qualityNote"] = ((s.get("qualityNote") or "") + "; " if s.get("qualityNote") else "") + "thin: " + ", ".join(thin)
    else:
        s.pop("thin", None)
    return f"validated {s['id'][:8]} ({s.get('playbook')}): {quality}" + (f" - {s['qualityNote']}" if s.get("qualityNote") else "")


def _infer_runs(outputs: list[dict]) -> list[dict]:
    """Agent runs implied by the output files, for a validation that skipped list_agent_runs (a file means its agent
    finished; failed runs are then only caught through the summary's failure language and the file checks)."""
    seen: list[str] = []
    for o in outputs:
        st = _stem(o["name"])
        if "audit_log" in st:
            continue
        for stem, agent in STEM_AGENT.items():
            if (st == stem or (stem != "report" and st.startswith(stem))) and agent not in seen:
                seen.append(agent)
    return [{"name": a, "status": "succeeded", "failure": None} for a in seen]


def cmd_validate_many(args) -> int:
    """Validate many sessions from ONE file (MCP results often come back inline rather than as saved files). A JSON
    array of {"session": id-or-prefix, "outputs": <list_outputs result or its value array>, "agentRuns":
    <list_agent_runs result, its value array, or [{"name","status","failure"}]>, "summary": <text or {"text":...}>,
    "reportText": <optional text of the main report: scanned for Recon coverage markers and parsed for the verdict of
    triage / Investigate attack sessions>, "reportFile": <optional path of a read_output result the tool saved to a
    file; use it for large reports instead of pasting them>}."""
    cache = load_cache()
    items = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
    if not isinstance(items, list):
        raise SystemExit("expected a JSON array")
    counts = {"complete": 0, "partial": 0, "failed": 0}
    bad = 0
    for it in items:
        hits = [s for sid, s in cache["sessions"].items() if sid.startswith(str(it.get("session", "")))]
        if len(hits) != 1 or not it.get("session") or "outputs" not in it:
            print(f"skip {it.get('session')!r}: {len(hits)} match(es) or no outputs")
            bad += 1
            continue
        summary = it.get("summary") or ""
        if isinstance(summary, dict):
            summary = summary.get("text") or ""
        report = str(it.get("reportText") or "")
        if it.get("reportFile"):
            # a large read_output result the tool saved to a file ({"text": ...} JSON or plain markdown)
            try:
                raw = Path(it["reportFile"]).read_text(encoding="utf-8-sig", errors="replace")
            except OSError as e:
                print(f"skip {it.get('session')!r}: cannot read reportFile ({e.strerror})")
                bad += 1
                continue
            try:
                w = json.loads(raw)
                raw = w["text"] if isinstance(w, dict) and isinstance(w.get("text"), str) else raw
            except json.JSONDecodeError:
                pass
            report = raw
        outputs = parse_outputs(it["outputs"])
        runs = parse_agent_runs(it.get("agentRuns") or [])
        inferred = not runs
        if inferred:
            runs = _infer_runs(outputs)
        line = _apply_validation(hits[0], outputs, runs, str(summary), report)
        if inferred:
            line += " [agents inferred from output files]"
        counts[hits[0]["quality"]] += 1
        print(line)
    save_cache(cache)
    print(f"validated {sum(counts.values())}: {counts['complete']} complete, {counts['partial']} partial, "
          f"{counts['failed']} failed; skipped {bad}")
    return 0 if not bad else 1


def cmd_best(args) -> int:
    cache = load_cache()
    idx = _index_entries()
    pbs = set(args.playbook.split(",")) if args.playbook else None
    rows = best_sessions(cache, idx, pbs, args.partial)
    print(_header(cache))
    print(f"{len(rows)} best session(s), one per input")
    for s in rows:
        q, src = effective_quality(s, idx)
        print(f"{(s.get('createdAt') or '')[:16]} | {s.get('playbook'):<24} | {q:<8} ({src}) | {s['id'][:8]} | "
              f"{str(s.get('title') or '')[:70]}")
    return 0


def cmd_coverage(_: argparse.Namespace) -> int:
    cache = load_cache()
    have, total = _summary_coverage(cache)
    print(_header(cache))
    print(f"{have} of {total} articles with a candidate TI run (succeeded, stopped or running) have a cached summary ({total - have} missing)")
    return 0


def cmd_show(args) -> int:
    print(json.dumps(_find(load_cache(), args.session), indent=2, ensure_ascii=False))
    return 0


_SESSION_LINK = re.compile(r"\(https://security\.microsoft\.com/perception/session/([0-9a-fA-F-]{36})([^)\s]*)\)")
_NO_SESSION = re.compile(r"^\*\*Perception session:\*\*\s*none\b", re.M | re.I)
_BARE_ID8 = re.compile(r"`([0-9a-f]{8})`")
_MD_LINK = re.compile(r"\[[^\]]*\]\([^)\s]*\)")


def _link_spans(text: str) -> list[tuple[int, int]]:
    return [m.span() for m in _MD_LINK.finditer(text)]


def _tenant_id() -> str:
    try:
        v = json.loads((_repo_root() / "config.json").read_text(encoding="utf-8-sig")).get("tenant_id", "")
    except (OSError, ValueError):
        return ""
    return v if re.fullmatch(r"[0-9a-fA-F-]{36}", v or "") else ""


def check_report_links(text: str, cache: dict, tid: str, fix: bool = False) -> tuple[list[str], str]:
    """Problems with Perception session links in a report, and the (optionally fixed) text.
    Rules: a clickable session link within the first 30 lines; every session link carries ?tid=;
    every backticked 8-hex session id is a link (fixable from the cache's full GUID)."""
    problems: list[str] = []
    head = "\n".join(text.splitlines()[:30])
    if not _SESSION_LINK.search(head) and not _NO_SESSION.search(head):
        problems.append("no clickable Perception session link in the first 30 lines (add a `**Perception session:** [...](...)` header line)")
    for guid, rest in _SESSION_LINK.findall(text):
        if "tid=" not in rest:
            problems.append(f"session link {guid[:8]} has no ?tid=")
    full = {sid[:8]: sid for sid in cache.get("sessions", {})}
    fixed = 0
    unknown: set[str] = set()

    spans = _link_spans(text)

    def inside_link(m: re.Match) -> bool:
        return any(a <= m.start() < b for a, b in spans)

    def link(m: re.Match) -> str:
        nonlocal fixed
        if inside_link(m):
            return m.group(0)
        sid = full.get(m.group(1))
        if not sid:
            unknown.add(m.group(1))
            return m.group(0)
        fixed += 1
        return f"[`{m.group(1)}`](https://security.microsoft.com/perception/session/{sid}" + (f"?tid={tid}" if tid else "") + ")"

    new = _BARE_ID8.sub(link, text)
    bare = {m.group(1) for m in _BARE_ID8.finditer(text) if not inside_link(m)}
    if bare - unknown:
        problems.append(f"{len(bare - unknown)} session id(s) are not links: " + ", ".join(sorted(bare - unknown)))
    if unknown:
        problems.append("ids not in the session cache (cannot link; refresh the cache or check): " + ", ".join(sorted(unknown)))
    return problems, (new if fix else text)


def cmd_check_links(args) -> int:
    path = Path(args.file)
    text = path.read_text(encoding="utf-8-sig")
    problems, new = check_report_links(text, load_cache(), _tenant_id(), fix=args.fix)
    if args.fix and new != text:
        path.write_bytes(new.encode("utf-8"))
        print(f"fixed: linked unlinked session ids in {path.name}")
        problems, _ = check_report_links(new, load_cache(), _tenant_id())
    for pr in problems:
        print("PROBLEM:", pr)
    print("OK: all Perception sessions are clickable links" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_check_layout(args) -> int:
    """Self-check for skills whose Perception tab card needs two files: the skill's report.md (found through its session
    link line) and the verbatim Perception report saved unmodified beside it, in one per-run folder."""
    rules = {"investigate-attack": "perception_report.md", "triage-alert": "triage_report.md"}
    p = Path(args.file).resolve()
    parts = [x.lower() for x in p.parts]
    problems: list[str] = []
    try:
        i = len(parts) - 1 - parts[::-1].index("perception")
    except ValueError:
        print("OK: not under reports/perception (no layout rule)")
        return 0
    rel = list(p.parts[i + 1:])
    skill = rel[0].lower() if rel else ""
    if skill not in rules:
        print(f"OK: no layout rule for reports/perception/{skill or '?'}")
        return 0
    verbatim = rules[skill]
    if len(rel) < 3:
        problems.append(f"flat layout: save as reports/perception/{skill}/<run>/report.md with {verbatim} beside it "
                        "(the tab only attaches the verbatim file from a per-run folder)")
    else:
        if p.name.lower() != "report.md":
            problems.append(f"the skill report must be named report.md (got {p.name})")
        v = p.parent / verbatim
        if not v.is_file():
            problems.append(f"missing {verbatim}: save the Perception report verbatim, unmodified, beside report.md")
        elif v.stat().st_size == 0:
            problems.append(f"{verbatim} is empty")
    for pr in problems:
        print("PROBLEM:", pr)
    print("OK: report.md and the verbatim Perception report are saved together" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile
    global CACHE_PATH, INDEX_PATH
    saved, saved_idx = CACHE_PATH, INDEX_PATH
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        CACHE_PATH = d / "cache.json"
        INDEX_PATH = d / "no_index.json"

        def sess(i, minutes_ago, playbook="analyze-article", title="Activity Profile: Test Article", status="succeeded"):
            ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567+00:00")
            return {"id": f"{i:08x}-0000-0000-0000-000000000000", "status": status, "statusDetail": "completed",
                    "createdAt": ts, "displayName": f"Detect - {title}",
                    "inputs": [{"value": "aaaaaaaa-0000-0000-0000-%012x" % sum(map(ord, title)), "type": "defenderThreatIntelligenceId",
                                "displayName": title, "entityUrl": "https://example.invalid"}],
                    "initiatedBy": {"user": {"id": "u1"}}, "tags": [f"playbookId={playbook}", "method:Manual"]}

        p1 = d / "p1.json"
        p1.write_text(json.dumps({"value": [sess(1, 10), sess(2, 20, "proactive-protection", "Activity Profile: Other"),
                                            {"id": "dead0000-0", "status": "succeeded", "createdAt": "2026-01-01T00:00:00+00:00",
                                             "displayName": "Investigate attack - 1", "inputs": [{"type": "defenderIncidentId", "value": "1"}],
                                             "tags": ["playbookId=investigate-incident"]}],
                                  "continuationToken": "tok-1"}), encoding="utf-8")
        ns = lambda **k: argparse.Namespace(**{"files": [], "cont": False, "depth_days": 14, **k})  # noqa: E731
        assert cmd_ingest(ns(files=[str(p1)])) == 0
        c = load_cache()
        assert len(c["sessions"]) == 3 and c["sessions"][next(iter(c["sessions"]))]["id"]
        s1 = c["sessions"]["00000001-0000-0000-0000-000000000000"]
        assert s1["articleId"] and s1["articleTitle"] == "Activity Profile: Test Article" and s1["isTi"]
        assert not c["sessions"]["dead0000-0"]["isTi"]

        # incremental refresh: a newer page overlapping the cache must STOP and keep the old floor
        floor0 = c["floor"]
        p2 = d / "p2.json"
        p2.write_text(json.dumps({"value": [sess(3, 1), sess(1, 10)]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(p2)]))
        c = load_cache()
        assert len(c["sessions"]) == 4 and c["floor"] == floor0, (c["floor"], floor0)

        # summaries survive re-ingest; search finds them
        sf = d / "sum.json"
        sf.write_text(json.dumps({"text": "Covers a supply chain attack using npm packages."}), encoding="utf-8")
        cmd_set(argparse.Namespace(session="00000001", summary_file=str(sf), summary_text=None, no_summary=False, ti_report="yes"))
        cmd_ingest(ns(files=[str(p2)]))
        assert load_cache()["sessions"]["00000001-0000-0000-0000-000000000000"]["summary"].startswith("Covers")

        # the compact TI header survives re-ingest, and a truncated article list says so
        hf = d / "hdr.json"
        hf.write_text(json.dumps({"iocCount": 3, "dates": {"catalog_created": "2026-12-03"}}), encoding="utf-8")
        assert cmd_set_header(argparse.Namespace(session="00000001", file=str(hf))) == 0
        cmd_ingest(ns(files=[str(p2)]))
        assert load_cache()["sessions"]["00000001-0000-0000-0000-000000000000"]["tiHeader"]["iocCount"] == 3
        import contextlib as _cl
        import io as _io
        buf = _io.StringIO()
        with _cl.redirect_stdout(buf):
            cmd_search(argparse.Namespace(terms=[], any=False, playbook=None, ti_only=True, status=None, since=None,
                                          limit=1, articles=True))
        assert "more article(s) (raise --limit)" in buf.getvalue(), buf.getvalue()
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_search(argparse.Namespace(terms=["npm"], any=False, playbook=None, ti_only=True, status=None,
                                          since=None, limit=20, articles=False))
        out = buf.getvalue()
        assert "00000001" in out and "00000002" not in out, out
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_search(argparse.Namespace(terms=[], any=False, playbook=None, ti_only=True, status=None,
                                          since=None, limit=20, articles=True))
        assert "article(s)" in buf.getvalue()
        # one summary per article: need-summary dedupes, and a topic match works on sibling sessions
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_need_summary(argparse.Namespace(ti_only=True, limit=30, all_sessions=False))
        assert "(one per article)" in buf.getvalue(), buf.getvalue()
        art = {"id": "0000000a-0000-0000-0000-000000000000", "status": "succeeded", "createdAt": "2026-11-19T10:00:00+00:00",
               "displayName": "Protect - Activity Profile: Test Article", "tags": ["playbookId=proactive-protection"],
               "inputs": [{"value": "aaaaaaaa-0000-0000-0000-%012x" % sum(map(ord, "Activity Profile: Test Article")),
                           "type": "defenderThreatIntelligenceId", "displayName": "Activity Profile: Test Article"}]}
        p3 = d / "p3.json"
        p3.write_text(json.dumps({"value": [art]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(p3)]))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_search(argparse.Namespace(terms=["npm"], any=False, playbook="proactive-protection", ti_only=True,
                                          status=None, since=None, limit=20, articles=False))
        assert "0000000a" in buf.getvalue(), buf.getvalue()
        # set-many + coverage
        sm = d / "many.json"
        sm.write_text(json.dumps([{"session": "00000003", "summary": "npm supply chain test", "tiReport": True},
                                  {"session": "ffffffff", "summary": "nope"}]), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_set_many(argparse.Namespace(file=str(sm)))
        assert rc == 1 and "stored 1, skipped 1" in buf.getvalue(), buf.getvalue()
        assert load_cache()["sessions"]["00000003-0000-0000-0000-000000000000"]["summary"].startswith("npm")
        have, total = _summary_coverage(load_cache())
        assert total >= 1 and have >= 1

        # validation: group keys, need-validate, deterministic classification, best-per-input, quality survives re-ingest
        c = load_cache()
        k = lambda i: group_key(c["sessions"][f"{i:08x}-0000-0000-0000-000000000000"])  # noqa: E731
        assert k(1) == k(3) and k(1) != k(10) and k(10).startswith("proactive-protection|"), (k(1), k(3), k(10))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_need_validate(argparse.Namespace(limit=25, playbook=None))
        nv = buf.getvalue()
        # the article's analyze-article group already has a validated TI report (tiReport yes), so it is skipped
        assert "3 input(s)" in nv and "0000000a" in nv and "00000002" in nv and "dead0000-0" in nv and "00000003" not in nv, nv
        outs = d / "outs.json"
        outs.write_text(json.dumps({"value": [{"id": "a", "type": "summary", "path": "shared/outputs/summary.md", "size": 30, "readableAsText": True},
                                              {"id": "b", "type": "artifact", "path": "shared/outputs/investigation_audit_logs.md", "size": 900, "readableAsText": True}]}), encoding="utf-8")
        cmd_validate(argparse.Namespace(session="dead0000-0", outputs=str(outs), agent_runs=None, summary_file=None, report_file=None))
        assert load_cache()["sessions"]["dead0000-0"]["quality"] == "failed"
        outs.write_text(json.dumps({"value": [{"path": "shared/outputs/threat_intelligence_report.md", "size": 6000},
                                              {"path": "shared/outputs/detection_report.md", "size": 9000}]}), encoding="utf-8")
        cmd_validate(argparse.Namespace(session="0000000a", outputs=str(outs), agent_runs=None, summary_file=None, report_file=None))
        s10 = load_cache()["sessions"]["0000000a-0000-0000-0000-000000000000"]
        assert s10["quality"] == "partial" and "reconnaissance_report.md" in s10["qualityNote"], s10
        assert not best_sessions(load_cache(), {}, {"proactive-protection"})
        assert best_sessions(load_cache(), {}, {"proactive-protection"}, include_partial=True)
        outs.write_text(json.dumps({"value": [{"path": f"shared/outputs/{n}.md", "size": 5000} for n in
                                              ("threat_intelligence_report", "detection_report", "reconnaissance_report", "prioritization_response")]}), encoding="utf-8")
        runs = d / "runs.json"
        runs.write_text(json.dumps({"value": [{"agent": {"displayName": "Main Agent"}, "status": "succeeded"},
                                              {"agent": {"displayName": "Recon Agent"}, "status": "succeeded"}]}), encoding="utf-8")
        cmd_validate(argparse.Namespace(session="0000000a", outputs=str(outs), agent_runs=str(runs), summary_file=None, report_file=None))
        cmd_ingest(ns(files=[str(p3)]))  # a refresh must not drop validation
        s10 = load_cache()["sessions"]["0000000a-0000-0000-0000-000000000000"]
        assert s10["quality"] == "complete" and s10["agents"] == ["Recon Agent"], s10
        assert [x["id"][:8] for x in best_sessions(load_cache(), {}, {"proactive-protection"})] == ["0000000a"]
        assert 0 < _agent_ratio(s10) < 1
        rep = lambda n, size=5000: [{"name": n, "size": size}]  # noqa: E731
        assert classify("investigate-incident", rep("report.md"))[0] == "complete"
        assert classify("investigate-incident", rep("report.md", 100))[0] == "partial"
        assert classify("investigate-incident", rep("report.md"), summary="Attack with many failed sign-ins")[0] == "complete"
        assert classify("investigate-incident", rep("report.md"), summary="The agent could not access the incident")[0] == "partial"
        assert classify("run-reconnaissance", rep("reconnaissance_report.md"), report_text="collectors returned authorization_denied")[0] == "partial"
        for phrase in ("The authenticated Azure context did not recognize the requested subscription.",
                       "The inventory produced 0 entity evidence records in the collected scope.",
                       "collected 0 Azure resource inventory records", "an empty inventory is a coverage failure"):
            assert classify("run-reconnaissance", rep("reconnaissance_report.md"), report_text=phrase)[0] == "partial", phrase
        assert classify("run-reconnaissance", rep("reconnaissance_report.md"), report_text="The report contains 1,872 records and 24 endpoints responded.")[0] == "complete"
        assert classify("analyze-article", rep("threat_intelligence_report_2.md"))[0] == "complete"
        assert classify("analyze-article", rep("threat_intelligence_report_audit_logs.md"))[0] == "failed"
        assert classify("prioritize-posture", rep("prioritization_response.md"), runs=[{"name": "Posture Prioritization Agent", "status": "failed", "failure": "x"}])[0] == "partial"
        # a session a skill already saved a report for counts as complete via the local index
        assert effective_quality({"id": "x", "status": "succeeded"}, {"x": {"coverage": "complete-with-stated-limits"}}) == ("complete", "index")
        assert effective_quality({"id": "x", "status": "succeeded"}, {"x": {"coverage": "partial"}})[0] == "partial"
        assert effective_quality({"id": "x", "status": "failed"}, {"x": {}})[0] is None
        # validate-many takes raw MCP shapes (inline results) for a whole batch in one file
        batch = d / "batch.json"
        batch.write_text(json.dumps([
            {"session": "00000002", "outputs": {"value": [{"id": "i", "type": "artifact", "path": "shared/outputs/threat_intelligence_report.md", "size": 4000, "readableAsText": True}]},
             "agentRuns": {"value": [{"agent": {"displayName": "Threat Intelligence Agent"}, "status": "succeeded"},
                                     {"agent": {"displayName": "Recon Agent"}, "status": "failed", "failureInfo": {"message": "denied"}}]},
             "summary": {"text": "The article could not be retrieved; the agent could not access it."}},
            {"session": "dead0000-0", "outputs": [{"path": "shared/outputs/report.md", "size": 9000}], "summary": "Brute force with many failed sign-ins."},
            {"session": "ffffffff", "outputs": []}]), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_validate_many(argparse.Namespace(file=str(batch)))
        vm = load_cache()["sessions"]
        assert rc == 1 and "skipped 1" in buf.getvalue() and "1 complete, 1 partial, 0 failed" in buf.getvalue(), buf.getvalue()
        assert vm["00000002-0000-0000-0000-000000000000"]["quality"] == "partial" and vm["dead0000-0"]["quality"] == "complete"
        assert vm["00000002-0000-0000-0000-000000000000"]["agents"] == ["Threat Intelligence Agent"]
        # triage: the verdict is parsed from triage_report.md and survives re-ingest; unvalidated triage sessions need it
        tri = sess(0x20, 5, "triage-security-copilot", "Alert title - alert-x")
        tri["inputs"] = [{"type": "defenderTriageAlertId", "value": "alert-x", "displayName": "Alert title - alert-x"}]
        tri["isTi"] = False
        tri["articleId"] = tri["articleTitle"] = None
        tp = d / "pt.json"
        tp.write_text(json.dumps({"value": [tri]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(tp)]))
        tid = tri["id"]
        INDEX_PATH.write_text(json.dumps([{"sessionId": tid, "coverage": "complete"}]), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_need_validate(argparse.Namespace(limit=25, playbook="triage-security-copilot"))
        assert tid in buf.getvalue(), buf.getvalue()  # index-backed, but still needs its verdict
        batch.write_text(json.dumps([{"session": tid[:8], "outputs": [{"path": "shared/outputs/triage_report.md", "size": 900}],
                                      "reportText": "# T\n\n## Alert classification\n\n**False Positive**\n\n## Reasoning\n\nA legitimate system notification.\n"}]), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_validate_many(argparse.Namespace(file=str(batch)))
        assert load_cache()["sessions"][tid]["qualityNote"].endswith("verdict: False Positive")
        # "Triage failed." in a succeeded session is a failed validation, not a card
        batch.write_text(json.dumps([{"session": tid[:8], "outputs": [{"path": "shared/outputs/triage_report.md", "size": 140}],
                                      "reportText": "## Alert classification\n\nNot set\n\n## Reasoning\n\nTriage failed.\n"}]), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_validate_many(argparse.Namespace(file=str(batch)))
        assert load_cache()["sessions"][tid]["quality"] == "failed"
        batch.write_text(json.dumps([{"session": tid[:8], "outputs": [{"path": "shared/outputs/triage_report.md", "size": 900}],
                                      "reportText": "## Alert classification\n\n**False Positive**\n\n## Reasoning\n\nA legitimate system notification.\n"}]), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_validate_many(argparse.Namespace(file=str(batch)))
        cmd_ingest(ns(files=[str(tp)]))
        v = load_cache()["sessions"][tid]["verdict"]
        assert v["kind"] == "FP" and v["classification"] == "False Positive" and "legitimate" in v["reasoning"], v
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_need_validate(argparse.Namespace(limit=25, playbook="triage-security-copilot"))
        assert tid not in buf.getvalue(), buf.getvalue()

        # re-queue rules: validated before the verdict feature (no verdict) is re-queued; an unparseable report, a missing
        # triage_report.md and a verdict already read are not re-queued; a report that exists but was not read stays queued
        def triage_sess(n):
            t = sess(0x30 + n, 5 + n, "triage-security-copilot", f"Alert {n} - alert-{n}")
            t["inputs"] = [{"type": "defenderTriageAlertId", "value": f"alert-{n}", "displayName": f"Alert {n}"}]
            t["isTi"] = False
            t["articleId"] = t["articleTitle"] = None
            return t
        tris = [triage_sess(n) for n in range(1, 5)]
        tp2 = d / "pt2.json"
        tp2.write_text(json.dumps({"value": tris}), encoding="utf-8")
        cmd_ingest(ns(files=[str(tp2)]))
        c = load_cache()
        old = c["sessions"][tris[0]["id"]]
        old.update({"quality": "complete", "validatedAt": "2026-12-01T00:00:00Z", "outputs": []})  # pre-feature: no verdict
        save_cache(c)

        def queued() -> str:
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                cmd_need_validate(argparse.Namespace(limit=25, playbook="triage-security-copilot"))
            return b.getvalue()

        def validate_triage(t, outputs, report_text=None):
            item = {"session": t["id"], "outputs": outputs}
            if report_text is not None:
                item["reportText"] = report_text
            batch.write_text(json.dumps([item]), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                cmd_validate_many(argparse.Namespace(file=str(batch)))
        rep = [{"path": "shared/outputs/triage_report.md", "size": 900}]
        q = queued()
        assert all(t["id"] in q for t in tris), q  # all four need a verdict (the first was validated without one)
        validate_triage(tris[0], rep, "## Alert classification\n\nTrue Positive\n\n## Reasoning\n\nAccount takeover.\n")
        validate_triage(tris[1], rep, "this is not a triage report")                       # unparseable
        validate_triage(tris[2], [{"path": "shared/outputs/summary.md", "size": 300}])    # no triage_report.md at all
        validate_triage(tris[3], rep)                                                     # report exists, text not passed
        c = load_cache()["sessions"]
        assert c[tris[0]["id"]]["verdict"]["kind"] == "TP" and c[tris[0]["id"]].get("verdictChecked")
        assert c[tris[1]["id"]].get("verdictChecked") and "verdict" not in c[tris[1]["id"]]
        assert c[tris[2]["id"]].get("verdictChecked") and c[tris[2]["id"]]["quality"] == "failed"
        assert not c[tris[3]["id"]].get("verdictChecked") and "not read" in c[tris[3]["id"]]["qualityNote"]
        q = queued()
        assert tris[3]["id"] in q and not any(t["id"] in q for t in tris[:3]), q
        validate_triage(tris[3], rep, "## Alert classification\n\nFalse Positive\n\n## Reasoning\n\nBenign.\n")
        assert not any(t["id"] in queued() for t in tris)
        # the verdict and the check marker survive a refresh
        cmd_ingest(ns(files=[str(tp2)]))
        c = load_cache()["sessions"]
        assert c[tris[0]["id"]]["verdict"]["kind"] == "TP" and c[tris[1]["id"]]["verdictChecked"]

        # Investigate attack: the verdict block of report.md; a newest session without report.md must not hide an older one
        def inc_sess(n, minutes_ago):
            t = sess(0x50 + n, minutes_ago, "investigate-incident", "Incident 777 - x")
            t["inputs"] = [{"type": "defenderIncidentId", "value": "777", "displayName": "Incident: 777 - x"}]
            t["isTi"] = False
            t["articleId"] = t["articleTitle"] = None
            return t
        newer, older = inc_sess(1, 5), inc_sess(2, 50)
        tp3 = d / "pt3.json"
        tp3.write_text(json.dumps({"value": [newer, older]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(tp3)]))

        def queued_inc() -> str:
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                cmd_need_validate(argparse.Namespace(limit=25, playbook="investigate-incident"))
            return b.getvalue()
        assert newer["id"] in queued_inc() and older["id"] not in queued_inc().split("\n")[1:2]  # newest first
        no_report = [{"path": "shared/outputs/summary.md", "size": 300}]
        validate_triage(newer, no_report)
        assert load_cache()["sessions"][newer["id"]]["quality"] == "failed"
        q = queued_inc()
        assert older["id"] in q and newer["id"] not in q, q  # walks down to the older session
        report_md = ("# Investigation Report \u2014 Incident 777\n\n<details open>\n<summary><strong>Investigation Findings</strong></summary>\n\n"
                     "### Verdict\n\n**Incident Classification:** True Positive  \n**Incident Determination:** Security testing  \n"
                     "**Confidence:** High\n\n### Summary\n\nDuring the window the **activity** was lab testing.\n\n### Details\n\nmore\n")
        rf = d / "report_saved.txt"
        rf.write_text(json.dumps({"text": report_md}), encoding="utf-8")  # a saved read_output result
        batch.write_text(json.dumps([{"session": older["id"], "outputs": [{"path": "shared/outputs/report.md", "size": 5000}], "reportFile": str(rf)}]), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_validate_many(argparse.Namespace(file=str(batch)))
        iv = load_cache()["sessions"][older["id"]]["verdict"]
        assert iv["kind"] == "TP" and iv["determination"] == "Security testing" and iv["confidence"] == "High", iv
        assert iv["reasoning"] == "During the window the activity was lab testing.", iv
        assert older["id"] not in queued_inc() and newer["id"] not in queued_inc()
        best_ids = [x["id"] for x in best_sessions(load_cache(), {}, {"investigate-incident"})]
        assert older["id"] in best_ids and newer["id"] not in best_ids, best_ids
        fp = _incident_verdict("## Verdict\n\n**Incident Classification:** False Positive\n**Incident Determination:** Not malicious\n**Confidence:** Medium\n\n## Summary\n\nBenign.\n")
        assert fp["kind"] == "FP" and fp["determination"] == "Not malicious" and fp["confidence"] == "Medium", fp
        assert _incident_verdict("# R\n\nno verdict block here") is None
        assert _incident_verdict("**Incident Classification:** Inconclusive\n")["kind"] in ("OTHER", "NONE")

        # Recon / posture card descriptions: the report's `## Summary` (recon has no summary.md) or the summary.md text
        recon_md = ("# Reconnaissance Results\n\n## Summary\n\nThe saved evidence for subscription `sub-9` contains **1,872** records, "
                    "including [24 endpoints](shared/x.md) that responded to probes. " + ("Filler sentence about exposure. " * 30) + "\n\n## Scope\n\nQuestion: x\n")
        rs = _report_summary(recon_md, "report")
        assert rs.startswith("The saved evidence for subscription sub-9 contains 1,872 records, including 24 endpoints that responded")
        assert "**" not in rs and "`" not in rs and "](" not in rs and len(rs) <= CARD_SUMMARY_CAP + 1, (len(rs), rs[-40:])
        assert _report_summary("# R\n\nno summary heading here", "report") == ""
        assert _report_summary("First paragraph.\n\nSecond.\n\n## Key findings\n\n- x", "summary") == "First paragraph. Second."

        def recon_sess(n, minutes_ago, pb="run-reconnaissance"):
            t = sess(0x70 + n, minutes_ago, pb, f"Sub {n}")
            t["inputs"] = [{"type": "azureSubscriptionId", "value": f"sub-{n}", "displayName": f"Sub {n} (sub-{n})"}]
            t["isTi"] = False
            t["articleId"] = t["articleTitle"] = None
            return t
        rs_new, rs_old, rs_none, rs_unread = recon_sess(1, 5), recon_sess(2, 6), recon_sess(3, 7), recon_sess(4, 8)
        rp = d / "prr.json"
        rp.write_text(json.dumps({"value": [rs_new, rs_old, rs_none, rs_unread]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(rp)]))

        def queued_pb(pb) -> str:
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                cmd_need_validate(argparse.Namespace(limit=99, playbook=pb))
            return b.getvalue()
        q = queued_pb("run-reconnaissance")
        assert all(x["id"] in q for x in (rs_new, rs_old, rs_none, rs_unread)), q
        rrep = [{"path": "shared/outputs/reconnaissance_report.md", "size": 5000}]

        def validate_item(item):
            batch.write_text(json.dumps([item]), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                cmd_validate_many(argparse.Namespace(file=str(batch)))
        validate_item({"session": rs_new["id"], "outputs": rrep, "reportText": recon_md})
        validate_item({"session": rs_old["id"], "outputs": rrep, "reportText": "no heading at all"})          # unparseable
        validate_item({"session": rs_none["id"], "outputs": [{"path": "shared/outputs/summary.md", "size": 90}]})  # no report file
        validate_item({"session": rs_unread["id"], "outputs": rrep})                                          # not passed in
        c = load_cache()["sessions"]
        assert c[rs_new["id"]]["summary"].startswith("The saved evidence") and c[rs_new["id"]]["summaryChecked"]
        assert c[rs_old["id"]]["summaryChecked"] and not c[rs_old["id"]].get("summary")
        assert c[rs_none["id"]]["summaryChecked"] and c[rs_none["id"]]["quality"] == "failed"
        assert not c[rs_unread["id"]].get("summaryChecked") and "not read" in c[rs_unread["id"]]["qualityNote"]
        q = queued_pb("run-reconnaissance")
        assert rs_unread["id"] in q and not any(x["id"] in q for x in (rs_new, rs_old, rs_none)), q
        # posture: the description is the get_session_summary text, passed as `summary`
        ps = recon_sess(5, 9, "prioritize-posture")
        ps["inputs"] = []
        pp2 = d / "pps.json"
        pp2.write_text(json.dumps({"value": [ps]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(pp2)]))
        validate_item({"session": ps["id"], "outputs": [{"path": "shared/outputs/prioritization_response.md", "size": 30000}, {"path": "shared/outputs/summary.md", "size": 1700}],
                       "summary": "Ten risks were ranked; VM management exposure leads.\n\n## Key findings\n\n- more"})
        assert load_cache()["sessions"][ps["id"]]["summary"] == "Ten risks were ranked; VM management exposure leads."
        assert ps["id"] not in queued_pb("prioritize-posture")

        # a newer run of an input that already has a complete session is queued once as a "challenger" and then wins
        def ti_item(sid, files):
            return {"session": sid, "outputs": [{"path": f"shared/outputs/{n}.md", "size": z} for n, z in files],
                    "summary": "All specialists completed."}  # no agentRuns on purpose: agents are inferred from the files
        full = [("threat_intelligence_report", 20000), ("reconnaissance_report", 9000), ("detection_report", 60000), ("prioritization_response", 30000)]
        old, new = sess(0x40, 600, "proactive-protection", "Activity Profile: Rerun"), sess(0x41, 5, "proactive-protection", "Activity Profile: Rerun")
        rp = d / "rerun.json"
        rp.write_text(json.dumps({"value": [old, new]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(rp)]))
        bt = d / "bt.json"
        bt.write_text(json.dumps([ti_item(old["id"], full)]), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_validate_many(argparse.Namespace(file=str(bt)))
        assert "agents inferred from output files" in buf.getvalue(), buf.getvalue()
        assert load_cache()["sessions"][old["id"]]["agents"] == sorted(a for a in STEM_AGENT.values() if a in PLAYBOOK_AGENTS["proactive-protection"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cmd_need_validate(argparse.Namespace(limit=99, playbook="proactive-protection"))
        assert new["id"] + " proactive-protection newer-run" in buf.getvalue() and old["id"] not in buf.getvalue(), buf.getvalue()
        # the newer run is thin (stopped recon): it is validated, still complete, but loses the tie to the fuller older run
        thin_files = [("threat_intelligence_report", 20000), ("reconnaissance_report", 2100), ("detection_report", 60000), ("prioritization_response", 30000)]
        bt.write_text(json.dumps([ti_item(new["id"], thin_files)]), encoding="utf-8")
        cmd_validate_many(argparse.Namespace(file=str(bt)))
        sn = load_cache()["sessions"][new["id"]]
        assert sn["quality"] == "complete" and sn["thin"] == 1 and "thin: reconnaissance_report.md 2.1 KB" in sn["qualityNote"], sn
        best_rerun = [x["id"] for x in best_sessions(load_cache(), {}, {"proactive-protection"}) if x["id"] in (old["id"], new["id"])]
        assert best_rerun == [old["id"]], best_rerun
        assert new["id"] not in queued_pb("proactive-protection")
        # a thin-free newer run takes the card back (same agents, newest wins)
        newer = sess(0x42, 1, "proactive-protection", "Activity Profile: Rerun")
        rp.write_text(json.dumps({"value": [newer]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(rp)]))
        bt.write_text(json.dumps([ti_item(newer["id"], full)]), encoding="utf-8")
        cmd_validate_many(argparse.Namespace(file=str(bt)))
        assert [x["id"] for x in best_sessions(load_cache(), {}, {"proactive-protection"}) if x["id"] in (old["id"], new["id"], newer["id"])] == [newer["id"]]
        # an OLDER unvalidated run never challenges a validated newer one
        stale = sess(0x43, 900, "proactive-protection", "Activity Profile: Rerun")
        rp.write_text(json.dumps({"value": [stale]}), encoding="utf-8")
        cmd_ingest(ns(files=[str(rp)]))
        assert stale["id"] not in queued_pb("proactive-protection")
        CACHE_PATH = saved
        INDEX_PATH = saved_idx
    sid = "abcdef12-0000-4000-8000-000000000000"
    fake = {"sessions": {sid: {"id": sid}}}
    bad = "# R\n\nSession `abcdef12` and [`abcdef12`](https://security.microsoft.com/perception/session/" + sid + ")\n"
    pr, fixed = check_report_links(bad, fake, "11111111-1111-1111-1111-111111111111", fix=True)
    assert "[`abcdef12`](https://security.microsoft.com/perception/session/" + sid + "?tid=11111111" in fixed
    pr2, _ = check_report_links(fixed.replace("(https://security.microsoft.com/perception/session/" + sid + ")", "(https://security.microsoft.com/perception/session/" + sid + "?tid=1)"), fake, "")
    assert not pr2, pr2
    assert not check_report_links("[Open `abcdef12` here](https://security.microsoft.com/perception/session/" + sid + "?tid=1)", fake, "")[0]
    assert any("no clickable" in x for x in check_report_links("# R\n\nnothing\n", fake, "")[0])
    assert not check_report_links("# R\n\n**Perception session:** none (no run exists; nothing started)\n", fake, "")[0]
    assert any("no ?tid=" in x for x in check_report_links("[x](https://security.microsoft.com/perception/session/" + sid + ")", fake, "")[0])

    # check-layout: per-run folder with the verbatim report beside report.md
    import contextlib
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "reports" / "perception"

        def layout(rel: str) -> tuple[int, str]:
            b = io.StringIO()
            with contextlib.redirect_stdout(b):
                rc = cmd_check_layout(argparse.Namespace(file=str(base / rel)))
            return rc, b.getvalue()
        (base / "investigate-attack" / "incident_1_20261201").mkdir(parents=True)
        (base / "investigate-attack" / "incident_1_20261201" / "report.md").write_text("# r", encoding="utf-8")
        (base / "investigate-attack" / "incident_2.md").write_text("# flat", encoding="utf-8")
        assert layout("investigate-attack/incident_2.md")[0] == 1 and "flat layout" in layout("investigate-attack/incident_2.md")[1]
        rc, out = layout("investigate-attack/incident_1_20261201/report.md")
        assert rc == 1 and "missing perception_report.md" in out, out
        (base / "investigate-attack" / "incident_1_20261201" / "perception_report.md").write_text("# verbatim", encoding="utf-8")
        assert layout("investigate-attack/incident_1_20261201/report.md")[0] == 0
        (base / "triage-alert" / "alert_a_20261201").mkdir(parents=True)
        (base / "triage-alert" / "alert_a_20261201" / "report.md").write_text("# r", encoding="utf-8")
        assert layout("triage-alert/alert_a_20261201/report.md")[0] == 1
        (base / "triage-alert" / "alert_a_20261201" / "triage_report.md").write_text("# verbatim", encoding="utf-8")
        assert layout("triage-alert/alert_a_20261201/report.md")[0] == 0
        assert layout("recon/x_20261201/report.md")[0] == 0  # other skills have no layout rule here
    print("selftest ok")
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("ingest")
    i.add_argument("files", nargs="+")
    i.add_argument("--continue", dest="cont", action="store_true", help="this page continues the previous ingest run")
    i.add_argument("--depth-days", type=int, default=14, help="STOP once the cache covers this many days back")
    i.set_defaults(fn=cmd_ingest)
    s = sub.add_parser("search")
    s.add_argument("terms", nargs="*")
    s.add_argument("--any", action="store_true", help="match any term (default: all)")
    s.add_argument("--playbook")
    s.add_argument("--ti-only", action="store_true")
    s.add_argument("--status")
    s.add_argument("--since")
    s.add_argument("--limit", type=int, default=20)
    s.add_argument("--articles", action="store_true", help="group by article")
    s.set_defaults(fn=cmd_search)
    n = sub.add_parser("need-summary")
    n.add_argument("--ti-only", action="store_true")
    n.add_argument("--limit", type=int, default=30)
    n.add_argument("--all-sessions", action="store_true", help="do not dedupe by article")
    n.set_defaults(fn=cmd_need_summary)
    st = sub.add_parser("set")
    st.add_argument("session")
    st.add_argument("--summary-file")
    st.add_argument("--summary-text", help="condensed, keyword-rich description (threat, techniques, malware, sectors)")
    st.add_argument("--no-summary", action="store_true")
    st.add_argument("--ti-report", choices=["yes", "no"])
    st.set_defaults(fn=cmd_set)
    sm = sub.add_parser("set-many", help="store many summaries from one JSON file")
    sm.add_argument("file")
    sm.set_defaults(fn=cmd_set_many)
    sx = sub.add_parser("set-header", help="store a compact TI-report header (JSON file) on a session")
    sx.add_argument("session")
    sx.add_argument("file")
    sx.set_defaults(fn=cmd_set_header)
    cv = sub.add_parser("coverage", help="how many articles have a cached summary")
    cv.set_defaults(fn=cmd_coverage)
    nv = sub.add_parser("need-validate", help="newest unvalidated succeeded session per input")
    nv.add_argument("--limit", type=int, default=25)
    nv.add_argument("--playbook")
    nv.set_defaults(fn=cmd_need_validate)
    va = sub.add_parser("validate", help="classify a session complete/partial/failed from its saved list_outputs result")
    va.add_argument("session")
    va.add_argument("outputs", help="saved list_outputs result (JSON)")
    va.add_argument("--agent-runs", help="saved list_agent_runs result (JSON)")
    va.add_argument("--summary-file", help="saved get_session_summary result")
    va.add_argument("--report-file", action="append", help="saved read_output result of a report (scanned for Recon coverage failures); repeatable")
    va.set_defaults(fn=cmd_validate)
    vm = sub.add_parser("validate-many", help="validate many sessions from one JSON file (inline MCP results)")
    vm.add_argument("file")
    vm.set_defaults(fn=cmd_validate_many)
    be = sub.add_parser("best", help="the deduped, validated best session per input")
    be.add_argument("--playbook")
    be.add_argument("--partial", action="store_true", help="include partial sessions")
    be.set_defaults(fn=cmd_best)
    sh = sub.add_parser("show")
    sh.add_argument("session")
    sh.set_defaults(fn=cmd_show)
    cl = sub.add_parser("check-links", help="verify every Perception session in a report is a clickable link")
    cl.add_argument("file")
    cl.add_argument("--fix", action="store_true", help="link bare backticked session ids using the cache")
    cl.set_defaults(fn=cmd_check_links)
    ly = sub.add_parser("check-layout", help="Investigate attack / Triage alert: report.md and the verbatim Perception report saved together in a per-run folder")
    ly.add_argument("file")
    ly.set_defaults(fn=cmd_check_layout)
    t = sub.add_parser("selftest")
    t.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
