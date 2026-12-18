#!/usr/bin/env python3
"""Deterministic dedup of a threat-intelligence report against the committed hunting campaigns.

Replaces the manual grep over `queries/**` in the threat-intel-campaign skill (Phase 2 / Mode C step C4).

Usage:
    python dedup_check.py <TI report (saved read_output file or .md)> [--queries-dir queries]
                          [--extra-file F ...] [--batch-state temp/ti_batch_state.json] [--include-branches [PATTERN]]
                          [--name NAME ...] [--extend] [--limit 8]
    python dedup_check.py corpus-check [--queries-dir queries]      (calibration: every file vs. every other file)
    python dedup_check.py selftest

Verdicts (exit code):
    none      0   nothing in common: build.
    partial  10   companions only (same actor, a few shared IOCs, similar techniques): build and cite them in References.
    overlaps 20   the same threat is already covered: skip (or, with --extend, extend the named file).
    error     2

Signals (compare(), see the SKILL.md table for the operational summary):
    strong  the same input or subject: the report's source URL or profile title is in a file's Source; the subject name
            (or the actor of an Actor Profile) is in the file's title; one tool the report is clearly about (>= 8
            mentions and >= 2x the next) or an explicit --name is in the title; a CVE is in the file's header; or
            >= 2 IOCs and >= 30% of the report's IOCs are shared.
    weak    tool names or an actor in Keywords, a few shared IOCs, the file mentions the CVE in its body, or the MITRE
            technique sets are similar (Jaccard >= 0.5).
Incidental names (Tools-section entries, dual-use tools, an actor merely mentioned) never overlap on their own.

The script reads files. Campaigns built earlier in a run: --batch-state resolves its `slug` entries (and .md paths) to
files, --extra-file takes explicit paths, and --include-branches (opt-in) also reads campaign files that exist only on
other local ti-campaign/* branches with read-only git (nothing is checked out, written or fetched).
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ti_report  # noqa: E402

IOC_SHARE_RATIO = 0.30
IOC_SHARE_MIN = 2
MITRE_JACCARD = 0.5


def _repo_root() -> Path:
    for p in Path(__file__).resolve().parents:
        if (p / ".github").is_dir():
            return p
    return Path.cwd()


def _squash(text: str) -> str:
    """Letters and digits only, lowercase: punctuation, dashes and mangled characters must not break a title match."""
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def word_in(name: str, haystack: str) -> bool:
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", haystack, re.I))


def collect_files(queries_dir: Path, extra: list[str], batch_state: str | None) -> list[Path]:
    files = {p.resolve(): p for p in sorted(queries_dir.rglob("*.md"))}
    paths = list(extra or [])
    if batch_state and Path(batch_state).is_file():
        try:
            data = json.loads(Path(batch_state).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            data = None

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k == "slug" and isinstance(v, str) and v:
                        # the run's own state records slugs, not paths: resolve them inside the queries tree
                        yield from (str(p) for p in queries_dir.rglob(f"{v}.md"))
                    else:
                        yield from walk(v)
            elif isinstance(o, list):
                for v in o:
                    yield from walk(v)
            elif isinstance(o, str) and o.lower().endswith(".md"):
                yield o
        if data is not None:
            paths.extend(walk(data))
    for p in paths:
        cand = Path(p)
        if not cand.is_absolute():
            cand = _repo_root() / p
        if cand.is_file():
            files.setdefault(cand.resolve(), cand)
    return list(files.values())


def branch_campaigns(repo: Path, pattern: str = "ti-campaign/*") -> list[dict]:
    """Campaign files that exist only on other local branches (campaigns built earlier in a run, not merged yet).
    Opt-in (--include-branches) and read-only: for-each-ref, merge-base, diff --name-only and show, nothing is checked
    out, written or fetched. Files already present in the working tree are skipped."""
    import subprocess

    def git(*a: str) -> str:
        r = subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, encoding="utf-8", errors="replace")
        return r.stdout if r.returncode == 0 else ""
    out = []
    for br in git("for-each-ref", "--format=%(refname:short)", f"refs/heads/{pattern}").split():
        base = git("merge-base", "HEAD", br).strip()
        if not base:
            continue
        for name in git("diff", "--name-only", "--diff-filter=AM", f"{base}..{br}", "--", "queries/threat-intelligence").split():
            if name.endswith(".md") and not (repo / name).is_file():
                text = git("show", f"{br}:{name}")
                if text:
                    out.append(ti_report.parse_campaign_text(text, f"git:{br}:{name}"))
    return out


def ti_signals(text: str, extra_names: list[str] | None = None) -> dict:
    parsed = ti_report.parse_report(text, extra_names=extra_names)
    ptype, subject = ti_report.profile_title(text)
    iocs = {v for vals in parsed["iocs"].values() for v in vals}
    subject_actors = set(ti_report.ACTOR.findall(subject or ""))
    explicit = {n.strip() for n in extra_names or [] if n.strip()}
    subject_names: set[str] = set()
    if subject and not subject_actors and not ti_report.is_generic(subject):
        subject_names = set(ti_report.distinctive_tokens(subject, strict=len(subject.split()) > 3))
    # names the report is clearly about, besides its title: one tool mentioned far more than any other
    strong_names = subject_names | set(parsed["dominantNames"]) | explicit
    return {"iocs": iocs, "cves": set(parsed["cves"]), "mitre": set(parsed["mitre"]),
            "actors": set(parsed["names"]["actors"]) | subject_actors, "subjectActors": subject_actors,
            "strongNames": strong_names, "explicit": explicit,
            "tools": set(parsed["names"]["other"]) - strong_names,
            "urls": set(parsed["sourceUrls"]), "subject": (subject or "").strip(), "title": subject}


def compare(ti: dict, pc: dict) -> dict:
    """Signals of one existing campaign against the TI report's signals.

    strong = the same input or the same subject: a source URL, the profile subject or a subject name in the file's
    title/Source, a CVE in its header, an explicit --name, or the IOC threshold.
    weak = related: tool names or an actor in Keywords, a few shared IOCs, similar techniques, a CVE in the body."""
    title, kw, src = pc["title"], pc["keywords"], pc["source"]
    ident = " | ".join([title, kw])
    header = " | ".join([title, kw, src])
    file_iocs = {v for vals in pc["iocs"].values() for v in vals}
    shared = sorted(ti["iocs"] & file_iocs)
    ratio = len(shared) / len(ti["iocs"]) if ti["iocs"] else 0.0
    names = sorted(n for n in ti["strongNames"] if word_in(n, title) or (n in ti["explicit"] and word_in(n, kw)))
    names_weak = sorted(n for n in ti["strongNames"] if n not in names and word_in(n, kw))
    actors_subject = sorted(a for a in ti["subjectActors"] if word_in(a, title) or word_in(a, src))
    same_url = sorted(ti["urls"] & set(pc["sourceUrls"]))
    subject_in_source = bool(len(_squash(ti["subject"])) >= 12 and _squash(ti["subject"]) in _squash(src))
    tools = sorted(n for n in ti["tools"] if word_in(n, ident))
    actors = sorted(a for a in ti["actors"] if word_in(a, header))
    cves_header = sorted(c for c in ti["cves"] if word_in(c, header))
    cves_body = sorted(c for c in ti["cves"] if c in set(pc["cves"]))
    a, b = ti["mitre"], set(pc["mitre"])
    jac = len(a & b) / len(a | b) if a and b else 0.0
    ioc_rule = len(shared) >= IOC_SHARE_MIN and ratio >= IOC_SHARE_RATIO
    strong = bool(names or actors_subject or same_url or subject_in_source or cves_header or ioc_rule)
    weak = bool(names_weak or tools or actors or shared or cves_body or jac >= MITRE_JACCARD)
    reasons = ([f"name in title: {n}" for n in names] + [f"profile actor in title/source: {a}" for a in actors_subject]
               + (["same source URL"] if same_url else []) + (["profile title in source"] if subject_in_source else [])
               + [f"CVE in header: {c}" for c in cves_header] + ([f"{len(shared)} shared IOCs ({round(ratio * 100)}%)"] if ioc_rule else []))
    return {"path": pc["path"], "strong": strong, "weak": weak, "reasons": reasons, "names": names,
            "toolMentions": sorted(set(tools) | set(names_weak)), "actors": actors,
            "cves": sorted(set(cves_header) | set(cves_body)), "sharedIocs": len(shared),
            "iocRatio": round(ratio, 2), "mitreJaccard": round(jac, 2)}


def check(ti: dict, files: list[Path], exclude: set[Path] | None = None, extra_pcs: list[dict] | None = None) -> dict:
    rows = []
    for f in files:
        if exclude and f.resolve() in exclude:
            continue
        rows.append(compare(ti, ti_report.parse_campaign_file(f)))
    rows.extend(compare(ti, pc) for pc in extra_pcs or [])
    strong = [r for r in rows if r["strong"]]
    weak = [r for r in rows if not r["strong"] and r["weak"]]
    verdict = "overlaps" if strong else "partial" if weak else "none"
    order = lambda r: (-len(r["reasons"]), -len(r["names"]), -r["sharedIocs"], -r["mitreJaccard"])  # noqa: E731
    return {"verdict": verdict, "overlaps": sorted(strong, key=order), "companions": sorted(weak, key=order)}


EXIT = {"none": 0, "partial": 10, "overlaps": 20}


def _rel(p: str) -> str:
    if p.startswith("git:"):
        return p
    try:
        return Path(p).resolve().relative_to(_repo_root()).as_posix()
    except ValueError:
        return Path(p).as_posix()


def cmd_check(args: argparse.Namespace) -> int:
    text = ti_report.load_text(args.report)
    ti = ti_signals(text, args.name)
    files = collect_files(Path(args.queries_dir), args.extra_file, args.batch_state)
    branches = branch_campaigns(_repo_root(), args.include_branches) if args.include_branches else []
    res = check(ti, files, extra_pcs=branches)
    if res["overlaps"]:
        top = _rel(res["overlaps"][0]["path"])
        rec = f"extend {top}" if args.extend else f"skip: already covered by {top}"
    elif res["companions"]:
        rec = "build; cite as companions: " + ", ".join(_rel(r["path"]) for r in res["companions"][: args.limit])
    else:
        rec = "build"
    out = {
        "verdict": res["verdict"], "recommendation": rec, "filesChecked": len(files) + len(branches),
        "branchFilesChecked": len(branches),
        "reportSignals": {"iocs": len(ti["iocs"]), "cves": sorted(ti["cves"]), "subjectActors": sorted(ti["subjectActors"]),
                          "subjectNames": sorted(ti["strongNames"]), "toolMentions": len(ti["tools"]),
                          "sourceUrls": len(ti["urls"]), "mitre": len(ti["mitre"])},
        "overlaps": [{**r, "path": _rel(r["path"])} for r in res["overlaps"][: args.limit]],
        "companions": [{**r, "path": _rel(r["path"])} for r in res["companions"][: args.limit]],
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return EXIT[res["verdict"]]


def ti_from_campaign(pc: dict) -> dict:
    """A campaign file read back as if it were a TI report (calibration only): the subject names come from the
    title, as they would from a profile title, not from the broad Keywords line."""
    title_actors = set(ti_report.ACTOR.findall(pc["title"]))
    names = {t for t in ti_report.distinctive_tokens(re.sub(r"\bHunts?\b|Threat", "", pc["title"]), strict=True)
             if not ti_report.ACTOR.fullmatch(t)}
    return {"iocs": {v for vals in pc["iocs"].values() for v in vals}, "cves": set(pc["cves"]), "mitre": set(pc["mitre"]),
            "actors": title_actors, "subjectActors": title_actors, "strongNames": names, "explicit": set(), "tools": set(),
            "urls": set(pc["sourceUrls"]), "subject": "", "title": pc["title"]}


def cmd_corpus(args: argparse.Namespace) -> int:
    files = [f for f in sorted((Path(args.queries_dir) / "threat-intelligence").rglob("*.md"))]
    parsed = {f: ti_report.parse_campaign_file(f) for f in files}
    miss, cross = [], []
    for f, pc in parsed.items():
        ti = ti_from_campaign(pc)
        for g, other in parsed.items():
            sig = compare(ti, other)
            if f == g:
                if not sig["strong"] and (ti["strongNames"] or len(ti["iocs"]) >= IOC_SHARE_MIN):
                    miss.append(f.name)
            elif sig["strong"]:
                cross.append((f.name, g.name, sig["names"], sig["sharedIocs"], sig["cves"]))
    print(f"{len(files)} campaign file(s); {len(miss)} not flagged as overlapping themselves; {len(cross)} cross-file strong match(es)")
    for m in miss:
        print(f"  SELF-MISS  {m}")
    for a, b, n, i, c in cross:
        print(f"  {a}  ~  {b}  names={n} iocs={i} cves={c}")
    return 1 if miss else 0


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile
    report = ("# Tool Profile: GlowWorm\n\nAlso known as Zephyr Sandstorm.\n\n## Tools\n| Name | D |\n|---|---|\n| **GlowWorm** | rat |\n\n"
              "## Indicators\n| Domain | c2-one[.]invalid |\n| Domain | c2-two[.]invalid |\n| IP | 203.0.113.7 |\n| IP | 203.0.113.8 |\n\n"
              "TTPs: T1059.001 T1547.001 T1053.005 CVE-2026-0001\n")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "queries" / "threat-intelligence" / "2026-12"
        root.mkdir(parents=True)

        def camp(name, title, kw, mitre, ioc_rows="", body=""):
            (root / name).write_text(f"# {title}\n\n**Keywords:** {kw}  \n**MITRE:** {mitre}  \n**Source:** Example\n\n"
                                     f"## IOC Reference\n{ioc_rows}\n\n## Query 1\n{body}\n", encoding="utf-8")
            return root / name
        qd = Path(td) / "queries"
        # unrelated campaign
        camp("other.md", "Unrelated Hunts", "ransomware, Storm-1111", "T1486")
        r = check(ti_signals(report), collect_files(qd, [], None))
        assert r["verdict"] == "none", r

        # same actor only -> companion, not overlap
        camp("actor.md", "Zephyr Sandstorm Intrusions", "Zephyr Sandstorm, phishing", "T1566")
        r = check(ti_signals(report), collect_files(qd, [], None))
        assert r["verdict"] == "partial" and r["companions"][0]["actors"] == ["Zephyr Sandstorm"], r

        # shared tool name in the title/keywords -> overlap
        camp("tool.md", "GlowWorm Python RAT Hunts", "GlowWorm, Python RAT", "T1059.006")
        r = check(ti_signals(report), collect_files(qd, [], None))
        assert r["verdict"] == "overlaps" and r["overlaps"][0]["names"] == ["GlowWorm"], r

        # IOC threshold: 2 of 4 shared IOCs = 50% -> overlap even without a name match
        (root / "tool.md").unlink()
        camp("ioc.md", "Different Name", "unrelated", "T1486", "| IP | 203.0.113.7 |\n| Domain | c2-one.invalid |")
        r = check(ti_signals(report), collect_files(qd, [], None))
        assert r["verdict"] == "overlaps" and r["overlaps"][0]["sharedIocs"] == 2 and r["overlaps"][0]["iocRatio"] == 0.5, r
        # 1 of 4 shared = weak only
        camp("ioc.md", "Different Name", "unrelated", "T1486", "| IP | 203.0.113.7 |")
        r = check(ti_signals(report), collect_files(qd, [], None))
        assert r["verdict"] == "partial", r
        (root / "ioc.md").unlink()

        # CVE in the header is strong; in the body only it is weak
        camp("cve.md", "Exploitation of CVE-2026-0001", "exploit", "T1190")
        assert check(ti_signals(report), collect_files(qd, [], None))["verdict"] == "overlaps"
        camp("cve.md", "Different", "exploit", "T1190", body="see CVE-2026-0001")
        assert check(ti_signals(report), collect_files(qd, [], None))["verdict"] == "partial"
        (root / "cve.md").unlink()

        # generic and dual-use names never overlap; an explicit --name is honoured
        camp("generic.md", "Remote Admin Hunts", "AnyDesk, PowerShell, ransomware", "T1219")
        gen = ("# Tool Profile: Lantern\n\n## Tools\n| **AnyDesk** | x |\n\n## Indicators\n| IP | 198.51.100.9 |\n")
        assert check(ti_signals(gen), collect_files(qd, [], None))["verdict"] == "none"
        assert check(ti_signals(gen, ["AnyDesk"]), collect_files(qd, [], None))["verdict"] == "overlaps"
        (root / "generic.md").unlink()

        # the same input: a profile of an actor already titled in a campaign is an overlap, a Keywords-only mention is not
        prof = "# Threat Intelligence Report: Actor Profile: Storm-9100\n\n## Indicators\n| IP | 198.51.100.50 |\n"
        camp("p1.md", "Unrelated Title", "Storm-9100, other", "T1059")
        assert check(ti_signals(prof), collect_files(qd, [], None))["verdict"] == "partial"
        camp("p2.md", "Storm-9100 Intrusion Hunts", "Storm-9100", "T1059")
        r = check(ti_signals(prof), collect_files(qd, [], None))
        assert r["verdict"] == "overlaps" and r["overlaps"][0]["path"].endswith("p2.md"), r
        (root / "p1.md").unlink()
        (root / "p2.md").unlink()

        # the same article: a report whose Input URL is a campaign's Source URL
        art = "# Threat Intelligence Report: Quiet Subject\n\n**Input URL:** https://www.example.invalid/blog/post-1?utm=x  \n"
        (root / "src.md").write_text("# Other Name\n\n**Keywords:** x  \n**Source:** [Post](https://example.invalid/blog/post-1/)\n", encoding="utf-8")
        r = check(ti_signals(art), collect_files(qd, [], None))
        assert r["verdict"] == "overlaps" and "same source URL" in r["overlaps"][0]["reasons"], r
        (root / "src.md").unlink()

        # the same profile title survives punctuation/encoding differences (comma vs none, mangled dash)
        art2 = "# Threat Intelligence Report: Threats to the sector, October 2025\ufffd October 2026\n"
        (root / "ti2.md").write_text("# Other Name\n\n**Keywords:** x  \n**Source:** Activity Profile: Threats to the sector October 2025 \u2013 October 2026 (catalog).\n", encoding="utf-8")
        r = check(ti_signals(art2), collect_files(qd, [], None))
        assert r["verdict"] == "overlaps" and "profile title in source" in r["overlaps"][0]["reasons"], r
        (root / "ti2.md").unlink()

        # a tool named in a campaign's Keywords is a companion unless the report is clearly about it
        multi = ("# Threat Intelligence Report: Broad Survey Of Attacks\n\n## Tools\n| Name | D |\n|---|---|\n| **Alphatool** | a |\n| **Betatool** | b |\n"
                 + "Alphatool Alphatool Alphatool Alphatool Alphatool Betatool Betatool Betatool Betatool.\n")
        camp("kw.md", "Some Other Hunts", "Alphatool", "T1059")
        assert check(ti_signals(multi), collect_files(qd, [], None))["verdict"] == "partial"
        focused = multi + "Alphatool " * 12
        assert check(ti_signals(focused), collect_files(qd, [], None))["verdict"] == "partial"  # keyword mention is still not a title
        camp("kw.md", "Alphatool Hunts", "Alphatool", "T1059")
        assert check(ti_signals(focused), collect_files(qd, [], None))["verdict"] == "overlaps"  # dominant name in a title
        assert check(ti_signals(multi), collect_files(qd, [], None))["verdict"] == "partial"      # no dominant name
        (root / "kw.md").unlink()

        # a batch-state file brings in campaigns written earlier in the same run (unmerged, outside queries/)
        side = Path(td) / "side"
        side.mkdir()
        (side / "new.md").write_text("# GlowWorm earlier in this run\n\n**Keywords:** GlowWorm\n**MITRE:** T1059\n", encoding="utf-8")
        (root / "actor.md").unlink()
        state = Path(td) / "state.json"
        state.write_text(json.dumps({"campaigns": [{"slug": "x", "file_path": str(side / "new.md")}]}), encoding="utf-8")
        assert check(ti_signals(report), collect_files(qd, [], str(state)))["verdict"] == "overlaps"

        # exit codes through the CLI path, and --extend wording
        rep = Path(td) / "ti.json"
        rep.write_text(json.dumps({"text": report}), encoding="utf-8")
        ns = argparse.Namespace(report=str(rep), queries_dir=str(qd), extra_file=[], batch_state=str(state), name=None,
                                extend=True, limit=8, include_branches=None)
        assert quiet(cmd_check, ns) == 20
        (side / "new.md").unlink()
        assert quiet(cmd_check, argparse.Namespace(report=str(rep), queries_dir=str(qd), extra_file=[], batch_state=None,
                                                   name=None, extend=False, limit=8, include_branches=None)) == 0

        # the run's state file records slugs: a slug resolves to the campaign file of that name inside the queries tree
        camp("slugged.md", "GlowWorm Slug Hunts", "GlowWorm", "T1059")
        slug_state = Path(td) / "slug_state.json"
        slug_state.write_text(json.dumps([{"slug": "slugged", "decision": "built", "commit": "abc"}]), encoding="utf-8")
        assert [p.name for p in collect_files(Path(td) / "elsewhere", [], str(slug_state))] == []  # not in that tree
        (root / "slugged.md").rename(Path(td) / "queries" / "slugged.md")
        assert "slugged.md" in [p.name for p in collect_files(Path(td) / "queries", [], str(slug_state))]

        # campaigns that exist only on another local branch (built earlier in the run, not merged) are read with read-only git
        import shutil
        import subprocess
        if shutil.which("git"):
            repo = Path(td) / "repo"
            (repo / "queries" / "threat-intelligence").mkdir(parents=True)
            g = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t", *a],  # noqa: E731
                                          capture_output=True, text=True, check=True)
            g("init", "-q")
            (repo / "queries" / "threat-intelligence" / "base.md").write_text("# Base Hunts\n\n**Keywords:** base\n", encoding="utf-8")
            g("add", "-A")
            g("commit", "-q", "-m", "base")
            g("checkout", "-q", "-b", "ti-campaign/glow")
            (repo / "queries" / "threat-intelligence" / "glow.md").write_text("# GlowWorm Branch Hunts\n\n**Keywords:** GlowWorm\n", encoding="utf-8")
            g("add", "-A")
            g("commit", "-q", "-m", "glow")
            g("checkout", "-q", "-")
            assert not (repo / "queries" / "threat-intelligence" / "glow.md").exists()
            found = branch_campaigns(repo)
            assert [Path(p["path"].split(":", 2)[2]).name for p in found] == ["glow.md"], found
            r = check(ti_signals(report), [], extra_pcs=found)
            assert r["verdict"] == "overlaps" and r["overlaps"][0]["path"].startswith("git:ti-campaign/glow:"), r
            assert branch_campaigns(repo, "other/*") == []
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", nargs="?", help="saved TI report, or the word corpus-check / selftest")
    ap.add_argument("--queries-dir", default=str(_repo_root() / "queries"))
    ap.add_argument("--extra-file", action="append", default=[])
    ap.add_argument("--batch-state")
    ap.add_argument("--include-branches", nargs="?", const="ti-campaign/*", metavar="PATTERN",
                    help="also read campaign files that exist only on local branches matching refs/heads/PATTERN "
                         "(default ti-campaign/*): read-only git, nothing is checked out or fetched")
    ap.add_argument("--name", action="append", help="extra tool/campaign name to match (repeatable)")
    ap.add_argument("--extend", action="store_true", help="on overlap, recommend extending the existing file instead of skipping")
    ap.add_argument("--limit", type=int, default=8)
    args = ap.parse_args()
    if not args.report:
        ap.error("a TI report file (or corpus-check / selftest) is required")
    if args.report == "selftest":
        return cmd_selftest(args)
    if args.report == "corpus-check":
        return cmd_corpus(args)
    if args.report != "-" and not Path(args.report).is_file():
        print(f"error: {args.report} not found", file=sys.stderr)
        return 2
    return cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())
