#!/usr/bin/env python3
"""Rank candidate Perception "Protect against a threat" sessions for the threat-intel-campaign skill (Mode C) before
any large report is read.

Tier 1 (free, cache only): usability from the cached outputs/quality, recency, a best-effort detection count from the
cached summary, and a cheap dedup pre-screen of the article title against `queries/**` titles and Keywords.
Tier 2 (shortlist only): `header` stores a compact TI-report header (dates, IOC count, names) on the session so the
staleness gate and `dedup_check.py` need no second look. The saved read_output file is parsed by a script; it is never
loaded into chat.

Usage:
    python ti_candidates.py rank [--since YYYY-MM-DD] [--max-age-days 60] [--limit 15] [--exclude-covered]
                                 [--playbook proactive-protection] [--queries-dir queries] [--today D] [--json]
    python ti_candidates.py header <session-id-or-prefix> <saved TI report> [--store]
    python ti_candidates.py selftest

The cache is `temp/perception_session_cache.json` (gitignored; maintained by perception-shared/session_cache.py).
Nothing here touches Perception or the network.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dedup_check  # noqa: E402
import ti_batch_state  # noqa: E402
import ti_report  # noqa: E402
import ti_source_date  # noqa: E402


def _session_cache():
    path = HERE.parent / "perception-shared" / "session_cache.py"
    spec = importlib.util.spec_from_file_location("session_cache", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["session_cache"] = mod
    spec.loader.exec_module(mod)
    return mod


sc = _session_cache()

NUMBER_WORDS = {w: i for i, w in enumerate(
    ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
     "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"])}
DETECTION_COUNT = re.compile(
    r"\b(\d+|%s)\s+(?:(?:validated|proposed|custom|new|delivered)\s+)*(?:detections?|detection rules?|detection proposals?|proposals?|candidates?)\b"
    % "|".join(NUMBER_WORDS), re.I)


def compact_header(text: str) -> dict:
    parsed = ti_report.parse_report(text)
    flat = ti_source_date.evidence_from_extract(parsed["dates"])
    return {
        "title": parsed["title"], "profileType": parsed["profileType"], "iocCount": parsed["iocCount"],
        "cveCount": len(parsed["cves"]), "mitreCount": len(parsed["mitre"]),
        "dates": {k: v.isoformat() for k, v in flat.items() if v},
        "stamps": ti_source_date.stamps_from_extract(parsed["dates"]),
        "actors": parsed["names"]["actors"][:5], "names": parsed["names"]["other"][:8],
    }


def detections_from(summary: str | None) -> int | None:
    nums = []
    for n in DETECTION_COUNT.findall(summary or ""):
        nums.append(int(n) if n.isdigit() else NUMBER_WORDS[n.lower()])
    return max(nums) if nums else None


def best_member(members: list[dict]) -> dict:
    def key(s: dict):
        return (1 if s.get("status") == "succeeded" else 0, sc.QUALITY_RANK.get(s.get("quality"), -1),
                -(s.get("thin") or 0), s.get("createdAt") or "")
    return max(members, key=key)


def prescreen(title: str | None, files: list[dict]) -> tuple[str, str | None]:
    """Cheap title-only dedup. ('covered?', file) when a tool/campaign-like name of the title is in a campaign's
    title/Keywords, ('slug-match?', file) when two words of an external URL's slug are, ('actor-seen', file) for an
    actor-only match, else ('', None). Only 'covered?' ranks a candidate down; the final verdict is dedup_check.py."""
    if not title:
        return "", None
    ptype, subject = ti_report.profile_title("# " + title)
    subject = subject or title
    url = re.match(r"https?://[^/\s]+/(\S*)", subject)
    if url:
        # An external URL names no tool: only its slug words can, and one shared word proves nothing (two are required).
        words = {w.lower() for w in re.split(r"[^A-Za-z0-9]+", url.group(1)) if len(w) >= 4 and not w.isdigit()}
        words = {w for w in words if not ti_report.is_generic(w) and w not in {"blog", "news", "security", "https", "html"}}
        best = None
        for pc in files:
            ident = " | ".join([pc["title"], pc["keywords"]])
            hits = [w for w in words if dedup_check.word_in(w, ident)]
            if len(hits) >= 2 and (best is None or len(hits) > best[0]):
                best = (len(hits), Path(pc["path"]).name)
        return ("slug-match?", best[1]) if best else ("", None)
    if ti_report.ACTOR.search(subject):
        needles = ti_report.ACTOR.findall(subject)
        kind = "actor-seen"
    else:
        needles = ti_report.distinctive_tokens(subject, strict=len(subject.split()) > 3)
        kind = "covered?"
    matches = [pc for pc in files if any(dedup_check.word_in(n, " | ".join([pc["title"], pc["keywords"]])) for n in needles)]
    if not matches:
        return "", None
    # the file that names it in its title is the most informative one to show
    matches.sort(key=lambda pc: not any(dedup_check.word_in(n, pc["title"]) for n in needles))
    return kind, Path(matches[0]["path"]).name


def git_added_slugs(repo: Path) -> list[str]:
    """Slugs from `threat-intel: add <slug> ...` commit subjects on any local branch (read-only `git log`)."""
    import subprocess
    try:
        r = subprocess.run(["git", "-C", str(repo), "log", "--all", "-n", "1000", "--format=%s", "--grep=threat-intel: add"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    return [m.group(1) for ln in r.stdout.splitlines() if (m := re.match(r"threat-intel: add (\S+)", ln))]


SLUG_NOISE = {"hunts", "hunt", "hunting", "campaign", "threat", "threats", "profile", "actor", "tool", "activity"}


def slug_matches_title(slug: str, title: str) -> bool:
    """A campaign slug (file stem) resembles a candidate title: 3+ shared words, or one shared token with digits
    (a storm number, a CVE number). Weak by design: it only raises a hint."""
    sw = {w for w in re.split(r"[^a-z0-9]+", slug.lower()) if len(w) >= 4 and w not in SLUG_NOISE and not re.fullmatch(r"20\d\d", w)}
    tw = {w for w in re.split(r"[^a-z0-9]+", title.lower()) if len(w) >= 4 and w not in SLUG_NOISE and not re.fullmatch(r"20\d\d", w)}
    shared = sw & tw
    return len(shared) >= 3 or any(re.search(r"\d", w) and len(w) >= 4 for w in shared)


def built_hint(title: str | None, id8: str, files: list[dict], git_slugs: list[str], history: list[dict]) -> str:
    """A hint that this subject was already built or decided, from free local evidence: the title in a campaign's
    `**Source:**` text, a `threat-intel: add <slug>` commit whose slug resembles it, or this run's/earlier runs' batch
    state. A hint only: a skip recorded as "overlaps" must come from dedup_check.py run on the TI report."""
    if not title:
        return ""
    sq = dedup_check._squash(title)
    if len(sq) >= 12:
        for pc in files:
            if sq in dedup_check._squash(pc["source"]):
                return f"built? source:{Path(pc['path']).name}"
    nu = ti_report.normalize_url(title) if re.match(r"https?://", title) else None
    if nu and "/" in nu:
        for pc in files:
            if nu in pc["sourceUrls"]:
                return f"built? source-url:{Path(pc['path']).name}"
    for h in history:
        if h.get("session") and h["session"] == id8:
            return f"history:{h.get('decision')}"
        if h.get("title") and len(dedup_check._squash(h["title"])) >= 12 and dedup_check._squash(h["title"]) == sq:
            return f"history:{h.get('decision')}"
    for slug in git_slugs:
        if slug_matches_title(slug, title):
            return f"built? commit:{slug[:40]}"
    for h in history:
        if h.get("decision") == "built" and h.get("slug") and slug_matches_title(h["slug"], title):
            return f"built? history:{h['slug'][:40]}"
    return ""


def rank(cache: dict, *, playbook: str, since: date | None, today: date, max_age_days: int,
         files: list[dict], import_days: set[date], git_slugs: list[str] | None = None,
         history: list[dict] | None = None) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for s in cache["sessions"].values():
        if s.get("playbook") != playbook or s.get("status") != "succeeded" or not sc._candidate(s):
            continue
        d = sc.parse_ts(s.get("createdAt"))
        if since and (not d or d.date() < since):
            continue
        groups.setdefault(sc._art_key(s), []).append(s)
    rows = []
    for members in groups.values():
        s = best_member(members)
        title = s.get("articleTitle") or s.get("articleUrl") or s.get("title")
        hdr = s.get("tiHeader") or {}
        stale = "?"
        if hdr.get("dates"):
            ev = {k: date.fromisoformat(v) for k, v in hdr["dates"].items()}
            stale = ti_source_date.resolve(ev, today, max_age_days=max_age_days, import_days=import_days)["verdict"]
        flag, covered_by = prescreen(title, files)
        built = built_hint(title, s["id"][:8], files, git_slugs or [], history or [])
        quality = s.get("quality") or "unvalidated"
        if quality == "failed":
            action, tier = "skip: no usable report", 2
        elif flag == "covered?":
            action, tier = "skip-overlap? run dedup_check on the TI report", 2
        elif stale == "stale":
            action, tier = "skip-stale", 2
        elif built:
            action, tier = "already decided? run dedup_check on the TI report before skipping (else record not_attempted)", 1
        elif not hdr:
            action, tier = "read TI report header", 1
        else:
            action, tier = "build candidate", 0
        rows.append({"id8": s["id"][:8], "title": str(title or "")[:70], "quality": quality, "thin": s.get("thin") or 0,
                     "sessions": len(members), "detections": detections_from(s.get("summary")),
                     "iocs": hdr.get("iocCount"), "stale": stale, "dedup": flag + (f" {covered_by}" if covered_by else ""),
                     "built": built, "action": action, "tier": tier, "created": (s.get("createdAt") or "")[:10]})
    rows.sort(key=lambda r: r["created"], reverse=True)
    rows.sort(key=lambda r: (r["tier"], 1 if r["built"] else 0, -(r["detections"] or 0), -(r["iocs"] or 0)))  # stable: newest first within ties
    return rows


def cmd_rank(args: argparse.Namespace) -> int:
    cache = sc.load_cache()
    if not cache["sessions"]:
        print("cache is empty: refresh it first (REFERENCE section 3.7)")
        return 0
    today = date.fromisoformat(args.today) if args.today else datetime.now(timezone.utc).date()
    since = date.fromisoformat(args.since) if args.since else None
    qdir = Path(args.queries_dir) / "threat-intelligence"
    files = [ti_report.parse_campaign_file(f) for f in sorted(qdir.rglob("*.md"))] if qdir.is_dir() else []
    imports = set(ti_source_date.import_days_from(ti_source_date.load_ledger(ti_source_date.LEDGER_PATH)))
    batch_path = Path(args.batch_state) if getattr(args, "batch_state", None) else ti_batch_state.DEFAULT_PATH
    rows = rank(cache, playbook=args.playbook, since=since, today=today, max_age_days=args.max_age_days,
                files=files, import_days=imports,
                git_slugs=git_added_slugs(ti_source_date._repo_root()) if not getattr(args, "no_git", False) else [],
                history=ti_batch_state.history(batch_path))
    dropped = 0
    if args.exclude_covered:
        keep = [r for r in rows if not r["dedup"].startswith("covered?")]
        dropped = len(rows) - len(keep)
        rows = keep
    if args.json:
        print(json.dumps(rows[: args.limit], indent=2))
        return 0
    print(sc._header(cache))
    print(f"{len(rows)} candidate article(s)" + (f" ({dropped} likely-covered excluded)" if dropped else "")
          + f"; stale = older than {args.max_age_days} d once the TI header is read")
    for r in rows[: args.limit]:
        print(f"- {r['id8']} | {r['quality']}{' thin' + str(r['thin']) if r['thin'] else ''} | det {r['detections'] if r['detections'] is not None else '?'}"
              f" | ioc {r['iocs'] if r['iocs'] is not None else '?'} | age {r['stale']} | dedup {r['dedup'] or '-'} | built {r['built'] or '-'}"
              f" | {r['created']} | {r['title']} => {r['action']}")
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit} more (raise --limit)")
    return 0


def cmd_header(args: argparse.Namespace) -> int:
    hdr = compact_header(ti_report.load_text(args.report))
    if args.store:
        cache = sc.load_cache()
        s = sc._find(cache, args.session)
        s["tiHeader"] = {**hdr, "storedAt": sc.iso(datetime.now(timezone.utc))}
        sc.save_cache(cache)
    print(json.dumps(hdr, indent=2, ensure_ascii=False))
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        saved = sc.CACHE_PATH
        sc.CACHE_PATH = td / "cache.json"
        try:
            def sess(n, title, **kw):
                return {"id": f"{n:08x}-0000-0000-0000-000000000000", "playbook": "proactive-protection", "status": "succeeded",
                        "createdAt": f"2026-12-{10 + n:02d}T00:00:00Z", "articleTitle": title, "articleId": f"art-{n}",
                        "isTi": True, "inputs": [], **kw}
            sessions = [
                sess(1, "Actor Profile: Storm-9001", quality="complete", summary="Authored 12 detections for the actor.",
                     tiHeader={"iocCount": 9, "dates": {"profile_changelog_created": "2023-07-06", "catalog_created": "2026-12-01"}}),
                sess(2, "Tool Profile: GlowWorm", quality="complete", summary="8 detections proposed."),
                sess(3, "Actor Profile: Storm-9003", quality="complete", summary="20 detections",
                     tiHeader={"iocCount": 4, "dates": {"article_published": "2026-12-05"}}),
                sess(4, "Actor Profile: Storm-9004", quality="failed"),
                sess(5, "Actor Profile: Storm-9005", quality="partial", thin=1, summary="Authored 3 detection proposals."),
                sess(6, "Actor Profile: Storm-9006"),
            ]
            sessions.append({**sess(7, "Actor Profile: Storm-9005", quality="complete"), "id": "00000007-0000-0000-0000-00000000000a"})
            sessions[-1]["articleId"] = "art-5"  # a re-run of article 5: grouped, best member wins
            sessions.append(sess(8, "https://example.invalid/blog/glowworm-lanternloader-wave", quality="complete"))
            sessions.append(sess(9, "https://example.invalid/", quality="complete"))
            cache = {"version": 1, "updatedAt": None, "floor": "2026-12-01T00:00:00Z", "newest": None, "run": {},
                     "sessions": {s["id"]: s for s in sessions}}
            sc.save_cache(cache)
            q = td / "queries" / "threat-intelligence" / "2026-12"
            q.mkdir(parents=True)
            (q / "glow.md").write_text("# GlowWorm Python RAT Hunts\n\n**Keywords:** GlowWorm, RAT  \n**MITRE:** T1059  \n", encoding="utf-8")
            (q / "s9003.md").write_text("# Earlier Storm-9003 Hunts\n\n**Keywords:** Storm-9003  \n**MITRE:** T1059  \n", encoding="utf-8")
            (q / "lantern.md").write_text("# GlowWorm Lanternloader Campaign\n\n**Keywords:** GlowWorm, Lanternloader  \n**MITRE:** T1059  \n", encoding="utf-8")
            files = [ti_report.parse_campaign_file(f) for f in sorted(q.rglob("*.md"))]
            rows = rank(cache, playbook="proactive-protection", since=None, today=date(2026, 12, 17), max_age_days=60,
                        files=files, import_days=set())
            by = {r["id8"]: r for r in rows}
            assert len(rows) == 8, rows  # article 5 collapses its two sessions
            # URL titles: two slug words must match (and never rank the candidate down); a bare host matches nothing
            assert by["00000008"]["dedup"].startswith("slug-match?") and by["00000008"]["tier"] == 1, by["00000008"]
            assert by["00000009"]["dedup"] == "" and by["00000009"]["action"] == "read TI report header", by["00000009"]
            assert by["00000001"]["action"] == "skip-stale", by["00000001"]          # created 2023
            assert by["00000002"]["action"].startswith("skip-overlap?") and by["00000002"]["dedup"].startswith("covered?"), by["00000002"]
            assert by["00000003"]["action"] == "build candidate" and by["00000003"]["dedup"].startswith("actor-seen"), by["00000003"]
            assert by["00000004"]["action"].startswith("skip: no usable"), by["00000004"]
            assert by["00000007"]["quality"] == "complete" and by["00000007"]["action"] == "read TI report header", by["00000007"]
            assert by["00000006"]["quality"] == "unvalidated" and by["00000006"]["action"] == "read TI report header"
            assert rows[0]["id8"] == "00000003" and rows[-1]["tier"] == 2, [(r["id8"], r["tier"]) for r in rows]
            assert detections_from("Authored 12 detections; 8 were validated") == 12 and detections_from("nothing") is None
            assert detections_from("producing seven proposed detections and ten actions") == 7

            # built? hints from free local evidence (hints only, never a verdict)
            pcs = [{"path": "x/glowfile.md", "source": "Microsoft Threat Intelligence \u2014 *Actor Profile: Storm-9777* (catalog entry)", "sourceUrls": ["example.invalid/blog/post-9"], "title": "", "keywords": ""}]
            assert built_hint("Actor Profile: Storm-9777", "aaaaaaaa", pcs, [], []) == "built? source:glowfile.md"
            assert built_hint("https://www.example.invalid/blog/post-9/?utm=1", "aaaaaaaa", pcs, [], []) == "built? source-url:glowfile.md"
            assert built_hint("Actor Profile: Storm-9000", "aaaaaaaa", pcs, ["storm_9000_ransom_hunts"], []).startswith("built? commit:")
            assert built_hint("Tool Profile: Quasar Lantern Loader Family", "aaaaaaaa", pcs, ["quasar_lantern_loader_hunts"], []).startswith("built? commit:")
            # a shared year or two shared words are not enough; unrelated titles stay unflagged
            assert built_hint("Vulnerability Profile: CVE-2026-100001 flaw", "aaaaaaaa", pcs, ["email_threat_landscape_november_2026_hunts"], []) == ""
            assert built_hint("Activity Profile: Email threat landscape, December 2026", "aaaaaaaa", pcs, ["email_threat_landscape_november_2026_hunts"], []) == ""
            hist = [{"slug": "x", "decision": "overlaps", "session": "bbbbbbbb"}, {"slug": "glow_hunts", "decision": "built", "title": "Tool Profile: Glow Quartz"}]
            assert built_hint("Anything", "bbbbbbbb", pcs, [], hist) == "history:overlaps"
            assert built_hint("Tool Profile: Glow Quartz", "cccccccc", pcs, [], hist) == "history:built"

            # header --store keeps the compact header on the session
            rep = td / "ti.json"
            rep.write_text(json.dumps({"text": ti_report.SAMPLE_REPORT}), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                assert cmd_header(argparse.Namespace(session="00000006", report=str(rep), store=True)) == 0
            h = sc.load_cache()["sessions"]["00000006-0000-0000-0000-000000000000"]["tiHeader"]
            assert h["iocCount"] == 3 and h["dates"]["profile_changelog_created"] == "2023-07-06" and h["storedAt"], h
            assert h["stamps"] == {"created": "2026-12-03", "updated": "2026-12-03"} and h["title"] == "Storm-9999", h

            # CLI paths: limit message and exclude-covered
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cmd_rank(argparse.Namespace(since=None, max_age_days=60, limit=2, exclude_covered=True, playbook="proactive-protection",
                                            queries_dir=str(td / "queries"), today="2026-12-17", json=False))
            out = buf.getvalue()
            assert "likely-covered excluded" in out and "more (raise --limit)" in out, out
        finally:
            sc.CACHE_PATH = saved
    print("selftest ok")
    return 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rank")
    r.add_argument("--since")
    r.add_argument("--max-age-days", type=int, default=ti_source_date.DEFAULT_MAX_AGE)
    r.add_argument("--limit", type=int, default=15)
    r.add_argument("--exclude-covered", action="store_true")
    r.add_argument("--playbook", default="proactive-protection")
    r.add_argument("--queries-dir", default=str(ti_source_date._repo_root() / "queries"))
    r.add_argument("--today")
    r.add_argument("--batch-state", help="batch-state file whose archived earlier batches are history (default temp/ti_batch_state.json)")
    r.add_argument("--no-git", action="store_true", help="skip the read-only `git log` scan for `threat-intel: add <slug>` commits")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_rank)
    h = sub.add_parser("header")
    h.add_argument("session")
    h.add_argument("report")
    h.add_argument("--store", action="store_true")
    h.set_defaults(fn=cmd_header)
    t = sub.add_parser("selftest")
    t.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
