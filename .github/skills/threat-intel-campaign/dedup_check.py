#!/usr/bin/env python3
"""Deterministic dedup of a threat-intelligence report against the committed hunting campaigns.

Replaces the manual grep over `queries/**` in the threat-intel-campaign skill (Phase 2 / Mode C step C4).

Usage:
    python dedup_check.py <TI report (saved read_output file or .md)> [--queries-dir queries]
                          [--extra-file F ...] [--batch-state temp/ti_batch_state.json] [--name NAME ...]
                          [--extend] [--limit 8]
    python dedup_check.py corpus-check [--queries-dir queries]      (calibration: every file vs. every other file)
    python dedup_check.py selftest

Verdicts (exit code):
    none      0   nothing in common: build.
    partial  10   companions only (same actor, a few shared IOCs, similar techniques): build and cite them in References.
    overlaps 20   the same threat is already covered: skip (or, with --extend, extend the named file).
    error     2

Signals:
    strong  a tool/campaign/vulnerability name from the report appears in the file's title or Keywords, a CVE appears in
            the file's header, or >= 2 IOCs and >= 30% of the report's IOCs are shared.
    weak    only the actor name is shared, a few IOCs are shared, the file mentions the CVE in its body, or the MITRE
            technique sets are similar (Jaccard >= 0.5).
An actor name alone is never an overlap: one actor commonly has several distinct campaigns.

The script reads files only. It never calls git (the skill forbids it): unmerged campaigns from earlier runs are passed
with --extra-file / --batch-state.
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
                for v in o.values():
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


def ti_signals(text: str, extra_names: list[str] | None = None) -> dict:
    parsed = ti_report.parse_report(text, extra_names=extra_names)
    iocs = {v for vals in parsed["iocs"].values() for v in vals}
    return {"iocs": iocs, "cves": set(parsed["cves"]), "mitre": set(parsed["mitre"]),
            "actors": set(parsed["names"]["actors"]), "names": set(parsed["names"]["other"]),
            "title": parsed["title"]}


def compare(ti: dict, pc: dict) -> dict:
    """Signals of one existing campaign against the TI report's signals."""
    ident = " | ".join([pc["title"], pc["keywords"]])
    header = " | ".join([pc["title"], pc["keywords"], pc["source"]])
    file_iocs = {v for vals in pc["iocs"].values() for v in vals}
    shared = sorted(ti["iocs"] & file_iocs)
    ratio = len(shared) / len(ti["iocs"]) if ti["iocs"] else 0.0
    names = sorted(n for n in ti["names"] if word_in(n, ident))
    actors = sorted(a for a in ti["actors"] if word_in(a, header))
    cves_header = sorted(c for c in ti["cves"] if word_in(c, header))
    cves_body = sorted(c for c in ti["cves"] if c in set(pc["cves"]))
    a, b = ti["mitre"], set(pc["mitre"])
    jac = len(a & b) / len(a | b) if a and b else 0.0
    strong = bool(names or cves_header or (len(shared) >= IOC_SHARE_MIN and ratio >= IOC_SHARE_RATIO))
    weak = bool(actors or shared or cves_body or jac >= MITRE_JACCARD)
    return {"path": pc["path"], "strong": strong, "weak": weak, "names": names, "actors": actors,
            "cves": sorted(set(cves_header) | set(cves_body)), "sharedIocs": len(shared),
            "iocRatio": round(ratio, 2), "mitreJaccard": round(jac, 2)}


def check(ti: dict, files: list[Path], exclude: set[Path] | None = None) -> dict:
    rows = []
    for f in files:
        if exclude and f.resolve() in exclude:
            continue
        rows.append(compare(ti, ti_report.parse_campaign_file(f)))
    strong = [r for r in rows if r["strong"]]
    weak = [r for r in rows if not r["strong"] and r["weak"]]
    verdict = "overlaps" if strong else "partial" if weak else "none"
    order = lambda r: (-len(r["names"]), -r["sharedIocs"], -r["mitreJaccard"])  # noqa: E731
    return {"verdict": verdict, "overlaps": sorted(strong, key=order), "companions": sorted(weak, key=order)}


EXIT = {"none": 0, "partial": 10, "overlaps": 20}


def _rel(p: str) -> str:
    try:
        return Path(p).resolve().relative_to(_repo_root()).as_posix()
    except ValueError:
        return Path(p).as_posix()


def cmd_check(args: argparse.Namespace) -> int:
    text = ti_report.load_text(args.report)
    ti = ti_signals(text, args.name)
    files = collect_files(Path(args.queries_dir), args.extra_file, args.batch_state)
    res = check(ti, files)
    if res["overlaps"]:
        top = _rel(res["overlaps"][0]["path"])
        rec = f"extend {top}" if args.extend else f"skip: already covered by {top}"
    elif res["companions"]:
        rec = "build; cite as companions: " + ", ".join(_rel(r["path"]) for r in res["companions"][: args.limit])
    else:
        rec = "build"
    out = {
        "verdict": res["verdict"], "recommendation": rec, "filesChecked": len(files),
        "reportSignals": {"iocs": len(ti["iocs"]), "cves": sorted(ti["cves"]), "actors": sorted(ti["actors"]),
                          "names": sorted(ti["names"]), "mitre": len(ti["mitre"])},
        "overlaps": [{**r, "path": _rel(r["path"])} for r in res["overlaps"][: args.limit]],
        "companions": [{**r, "path": _rel(r["path"])} for r in res["companions"][: args.limit]],
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return EXIT[res["verdict"]]


def ti_from_campaign(pc: dict) -> dict:
    """A campaign file read back as if it were a TI report (calibration only): names come from the title, as they
    would from a profile title, not from the broad Keywords line."""
    actors = {m for m in ti_report.ACTOR.findall(pc["title"] + " " + pc["keywords"])}
    names = {t for t in ti_report.distinctive_tokens(re.sub(r"\bHunts?\b|Threat", "", pc["title"]), strict=True)
             if not ti_report.ACTOR.fullmatch(t)}
    return {"iocs": {v for vals in pc["iocs"].values() for v in vals}, "cves": set(pc["cves"]), "mitre": set(pc["mitre"]),
            "actors": actors, "names": names, "title": pc["title"]}


def cmd_corpus(args: argparse.Namespace) -> int:
    files = [f for f in sorted((Path(args.queries_dir) / "threat-intelligence").rglob("*.md"))]
    parsed = {f: ti_report.parse_campaign_file(f) for f in files}
    miss, cross = [], []
    for f, pc in parsed.items():
        ti = ti_from_campaign(pc)
        for g, other in parsed.items():
            sig = compare(ti, other)
            if f == g:
                if not sig["strong"] and (ti["names"] or len(ti["iocs"]) >= IOC_SHARE_MIN):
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

        # a batch-state file brings in campaigns written earlier in the same run (unmerged, outside queries/)
        side = Path(td) / "side"
        side.mkdir()
        (side / "new.md").write_text("# GlowWorm earlier in this run\n\n**Keywords:** GlowWorm\n**MITRE:** T1059\n", encoding="utf-8")
        (root / "generic.md").unlink()
        (root / "actor.md").unlink()
        state = Path(td) / "state.json"
        state.write_text(json.dumps({"campaigns": [{"slug": "x", "file_path": str(side / "new.md")}]}), encoding="utf-8")
        assert check(ti_signals(report), collect_files(qd, [], str(state)))["verdict"] == "overlaps"

        # exit codes through the CLI path, and --extend wording
        rep = Path(td) / "ti.json"
        rep.write_text(json.dumps({"text": report}), encoding="utf-8")
        ns = argparse.Namespace(report=str(rep), queries_dir=str(qd), extra_file=[], batch_state=str(state), name=None,
                                extend=True, limit=8)
        assert quiet(cmd_check, ns) == 20
        (side / "new.md").unlink()
        assert quiet(cmd_check, argparse.Namespace(report=str(rep), queries_dir=str(qd), extra_file=[], batch_state=None,
                                                   name=None, extend=False, limit=8)) == 0
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", nargs="?", help="saved TI report, or the word corpus-check / selftest")
    ap.add_argument("--queries-dir", default=str(_repo_root() / "queries"))
    ap.add_argument("--extra-file", action="append", default=[])
    ap.add_argument("--batch-state")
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
    if not Path(args.report).is_file():
        print(f"error: {args.report} not found", file=sys.stderr)
        return 2
    return cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())
