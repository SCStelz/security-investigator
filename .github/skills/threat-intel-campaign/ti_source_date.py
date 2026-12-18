#!/usr/bin/env python3
"""Source-date determination and staleness gate for the threat-intel-campaign skill (Mode C).

A Perception TI report is built from a TI catalog profile. The profile's catalog `createdAt` can be a bulk-import
timestamp (many profiles share one day), so it is the *weakest* evidence of when a threat appeared. This helper applies
the precedence in SKILL.md ("Source date precedence and staleness gate"), flags catalog dates that look like imports,
and returns a deterministic verdict the automation can branch on.

Usage:
    python ti_source_date.py extract <saved TI report> [--max-header-bytes 8192]
    python ti_source_date.py resolve [--from-report FILE] [--article-published D] [--changelog-created D]
                                     [--content-updated D] [--catalog-created D] [--catalog-updated D]
                                     [--narrative-end D] [--new-activity-documented] [--max-age-days 60]
                                     [--today D] [--import-day D ...] [--min-profiles 3] [--ledger FILE]
                                     [--allow-stale] [--stale-override-list a1b2c3d4,...] [--session ID]
    python ti_source_date.py import-days --file batch.json [--min-profiles 3] [--ledger FILE] [--no-record]
    python ti_source_date.py audit [--queries-dir queries]
    python ti_source_date.py selftest

resolve exit codes: 0 fresh (or stale but overridden), 10 stale, 20 unknown (needs judgment; never build silently), 2 error.

State: `temp/ti_import_days.json` (gitignored) keeps only a hash of each profile title and its catalog dates so import
days can be recognised across weekly runs. It holds no names, session IDs or tenant data. The `stale_override_list`
(8-character session prefixes) is runtime input only: never write it to a tracked file.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ti_report  # noqa: E402


def _repo_root() -> Path:
    for p in Path(__file__).resolve().parents:
        if (p / ".github").is_dir():
            return p
    return Path.cwd()


LEDGER_PATH = _repo_root() / "temp" / "ti_import_days.json"

BASES = ("article_published", "profile_changelog_created", "profile_content_updated", "catalog_created", "unknown")
DEFAULT_MAX_AGE = 60
DEFAULT_MIN_PROFILES = 3
DEFAULT_CONTRADICTION_DAYS = 14


def parse_day(value: str | None) -> date | None:
    if not value:
        return None
    m = ti_report.ISO_DATE.search(str(value))
    if not m:
        raise SystemExit(f"not an ISO date (YYYY-MM-DD): {value!r}")
    return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _first(evidence: dict, key: str, pick=min) -> date | None:
    vals = evidence.get(key) or []
    if isinstance(vals, str):
        vals = [{"date": vals}]
    ds = [parse_day(v["date"] if isinstance(v, dict) else v) for v in vals]
    ds = [d for d in ds if d]
    return pick(ds) if ds else None


def evidence_from_extract(extracted: dict) -> dict[str, date | None]:
    """Flatten ti_report.extract_dates() output into one date per role."""
    return {
        "article_published": _first(extracted, "article_published", min),
        "profile_changelog_created": _first(extracted, "profile_changelog_created", min),
        "profile_content_updated": _first(extracted, "profile_content_updated", max)
        or _first(extracted, "profile_changelog_last_update", max),
        "catalog_created": _first(extracted, "catalog_created", min),
        "catalog_updated": _first(extracted, "catalog_updated", max),
        "narrative_end": _first(extracted, "narrative_period", max),
    }


def resolve(evidence: dict[str, date | None], today: date, *, max_age_days: int = DEFAULT_MAX_AGE,
            import_days: set[date] | None = None, new_activity_documented: bool = False,
            contradiction_days: int = DEFAULT_CONTRADICTION_DAYS, allow_stale: bool = False,
            session: str | None = None, override_list: list[str] | None = None) -> dict:
    """Apply the precedence table and return {source_date, source_date_basis, age_days, verdict, overridden, flags[]}."""
    flags: list[str] = []
    imports = import_days or set()
    pub = evidence.get("article_published")
    created = evidence.get("profile_changelog_created")
    content = evidence.get("profile_content_updated")
    catalog = evidence.get("catalog_created")
    updated = evidence.get("catalog_updated")
    narrative = evidence.get("narrative_end")

    # A content-update stamp equal to the catalog creation stamp is the same event (a profile that was never revised,
    # or a bulk import that set both): it is not independent evidence, so the catalog rules (import check, low
    # confidence) apply to it.
    if content and catalog and content == catalog:
        content = None
        flags.append("content_date_equals_catalog_created")
    higher = [d for d in (pub, created, content) if d]
    catalog_import = False
    if catalog:
        if catalog in imports or (updated and updated in imports and catalog == updated):
            catalog_import = True
            flags.append("catalog_date_on_import_day")
        if higher and (catalog - min(higher)).days > contradiction_days:
            catalog_import = True
            flags.append("catalog_date_contradicted_by_profile_dates")

    chosen: tuple[str, date] | None = None
    if pub:
        chosen = ("article_published", pub)
    elif created:
        chosen = ("profile_changelog_created", created)
    elif content:
        chosen = ("profile_content_updated", content)
    elif catalog and not catalog_import:
        chosen = ("catalog_created", catalog)
        flags.append("low_confidence_basis")
    if catalog and catalog_import and not chosen:
        flags.append("catalog_date_unusable_as_source_date")

    result = {"source_date": None, "source_date_basis": "unknown", "age_days": None, "verdict": "unknown",
              "overridden": False, "flags": flags}
    if chosen:
        basis, d = chosen
        age = (today - d).days
        result.update(source_date=d.isoformat(), source_date_basis=basis, age_days=age)
        if age < 0:
            flags.append("source_date_in_future")
            result.update(source_date=None, source_date_basis="unknown", age_days=None)
        else:
            stale = age > max_age_days
            # A fresh catalog/update stamp on a narrative that ended long ago is not new intelligence.
            if not stale and narrative and basis in ("catalog_created", "profile_content_updated"):
                if (today - narrative).days > max_age_days and not new_activity_documented:
                    stale = True
                    flags.append("narrative_older_than_source_date")
            # An old profile that was substantively refreshed with documented new activity is fresh.
            if stale and new_activity_documented and content and (today - content).days <= max_age_days \
                    and basis != "profile_content_updated":
                stale = False
                result.update(source_date=content.isoformat(), source_date_basis="profile_content_updated",
                              age_days=(today - content).days)
                flags.append("refreshed_profile_new_activity_documented")
            result["verdict"] = "stale" if stale else "fresh"

    prefix = (session or "")[:8].lower()
    overrides = {o.strip().lower()[:8] for o in (override_list or []) if o.strip()}
    if result["verdict"] == "stale" and allow_stale:
        result["overridden"] = True
        flags.append("allow_stale")
    if result["verdict"] in ("stale", "unknown") and prefix and prefix in overrides:
        result["overridden"] = True
        flags.append("stale_override_list")
    result["decision"] = ("build" if result["verdict"] == "fresh" or result["overridden"]
                          else "skip" if result["verdict"] == "stale" else "review")
    return result


EXIT = {"fresh": 0, "stale": 10, "unknown": 20}


# ---------------------------------------------------------------------------------------------------------------
# import-day ledger

def _key(title: str) -> str:
    return hashlib.sha256(re.sub(r"\W+", " ", title.lower()).strip().encode("utf-8")).hexdigest()[:16]


def load_ledger(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict) and isinstance(data.get("profiles"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"version": 1, "profiles": {}}


def save_ledger(path: Path, ledger: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ledger, indent=1), encoding="utf-8")


def record_profiles(ledger: dict, items: list[dict], today: date) -> None:
    for it in items:
        c = parse_day(it.get("created"))
        if not c or not it.get("title"):
            continue
        ledger["profiles"][_key(it["title"])] = {"created": c.isoformat(),
                                                 "updated": (parse_day(it.get("updated")) or c).isoformat(),
                                                 "seen": today.isoformat()}


def import_days_from(ledger: dict, min_profiles: int = DEFAULT_MIN_PROFILES) -> dict[date, int]:
    """Calendar days on which at least `min_profiles` distinct profiles have a catalog createdAt **or updatedAt**.
    A bulk import stamps whole batches (a profile created in the batch next to profiles merely touched by it), so
    both stamps count, each profile once per day."""
    by_day: dict[str, set[str]] = {}
    for key, p in ledger["profiles"].items():
        for stamp in {p["created"], p.get("updated") or p["created"]}:
            by_day.setdefault(stamp, set()).add(key)
    return {parse_day(d): len(keys) for d, keys in by_day.items() if len(keys) >= min_profiles}


# ---------------------------------------------------------------------------------------------------------------
# commands

def cmd_extract(args: argparse.Namespace) -> int:
    text = ti_report.load_text(args.file)
    extracted = ti_report.extract_dates(text, args.max_header_bytes)
    flat = evidence_from_extract(extracted)
    print(json.dumps({"dates": extracted, "evidence": {k: v.isoformat() if v else None for k, v in flat.items()}},
                     indent=2, ensure_ascii=False))
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    today = parse_day(args.today) or datetime.now(timezone.utc).date()
    ev: dict[str, date | None] = {k: None for k in
                                  ("article_published", "profile_changelog_created", "profile_content_updated",
                                   "catalog_created", "catalog_updated", "narrative_end")}
    if args.from_report:
        ev.update({k: v for k, v in evidence_from_extract(
            ti_report.extract_dates(ti_report.load_text(args.from_report))).items() if v})
    for key, val in (("article_published", args.article_published), ("profile_changelog_created", args.changelog_created),
                     ("profile_content_updated", args.content_updated), ("catalog_created", args.catalog_created),
                     ("catalog_updated", args.catalog_updated), ("narrative_end", args.narrative_end)):
        if val:
            ev[key] = parse_day(val)
    imports = {parse_day(d) for d in args.import_day or []}
    ledger_path = Path(args.ledger) if args.ledger else LEDGER_PATH
    imports |= set(import_days_from(load_ledger(ledger_path), args.min_profiles))
    out = resolve(ev, today, max_age_days=args.max_age_days, import_days=imports,
                  new_activity_documented=args.new_activity_documented, contradiction_days=args.contradiction_days,
                  allow_stale=args.allow_stale, session=args.session,
                  override_list=[x for x in (args.stale_override_list or "").split(",") if x])
    out["evidence"] = {k: v.isoformat() if v else None for k, v in ev.items()}
    out["max_age_days"] = args.max_age_days
    out["today"] = today.isoformat()
    print(json.dumps(out, indent=2))
    return 0 if out["overridden"] else EXIT[out["verdict"]]


def cmd_import_days(args: argparse.Namespace) -> int:
    today = datetime.now(timezone.utc).date()
    ledger_path = Path(args.ledger) if args.ledger else LEDGER_PATH
    ledger = load_ledger(ledger_path)
    items = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
    if not isinstance(items, list):
        raise SystemExit("expected a JSON array of {title, created, updated?}")
    record_profiles(ledger, items, today)
    if not args.no_record:
        save_ledger(ledger_path, ledger)
    flagged = import_days_from(ledger, args.min_profiles)
    print(json.dumps({"profilesInLedger": len(ledger["profiles"]), "minProfiles": args.min_profiles,
                      "importDays": {d.isoformat(): n for d, n in sorted(flagged.items())}}, indent=2))
    return 0


CATALOG_SOURCE = re.compile(r"catalog (?:entry )?(?:created|added|activated|version)", re.I)


def cmd_audit(args: argparse.Namespace) -> int:
    """Read-only list of committed campaign files that rely on a catalog timestamp as their source date."""
    root = Path(args.queries_dir) / "threat-intelligence"
    rows = []
    for f in sorted(root.rglob("*.md")):
        head = "\n".join(f.read_text(encoding="utf-8-sig", errors="replace").splitlines()[:25])
        src = re.search(r"^\*\*Source:\*\*\s*(.+)$", head, re.M)
        sd = re.search(r"^\*\*Source date:\*\*\s*(\S+)", head, re.M)
        if src and CATALOG_SOURCE.search(src.group(1)):
            rows.append((f.relative_to(root).as_posix(), sd.group(1) if sd else "n/a"))
    days: dict[str, int] = {}
    for _, d in rows:
        days[d] = days.get(d, 0) + 1
    print(f"{len(rows)} file(s) whose Source says a catalog timestamp is the source date (read-only; nothing modified)")
    for name, d in rows:
        print(f"- {d}  {days[d]} file(s) share this date  {name}")
    return 0


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a)


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile
    d = date.fromisoformat
    today = d("2026-12-17")

    # created long ago + fresh catalog stamp: stale, the catalog date is flagged as an import
    r = resolve({"profile_changelog_created": d("2023-07-06"), "profile_content_updated": d("2026-02-13"),
                 "catalog_created": d("2026-10-20")}, today)
    assert r["source_date_basis"] == "profile_changelog_created" and r["verdict"] == "stale", r
    assert "catalog_date_contradicted_by_profile_dates" in r["flags"], r

    # only a content-update date and a fresh catalog stamp: stale via the content date
    r = resolve({"profile_content_updated": d("2025-08-27"), "catalog_created": d("2026-12-01"),
                 "catalog_updated": d("2026-12-01")}, today)
    assert r["source_date_basis"] == "profile_content_updated" and r["verdict"] == "stale", r

    # only a catalog stamp, not an import day: usable but low confidence
    r = resolve({"catalog_created": d("2026-12-05")}, today)
    assert r["verdict"] == "fresh" and r["source_date_basis"] == "catalog_created" and "low_confidence_basis" in r["flags"], r

    # a content-update stamp that equals the catalog creation stamp is not independent evidence
    r = resolve({"profile_content_updated": d("2026-11-04"), "catalog_created": d("2026-11-04")}, today)
    assert r["source_date_basis"] == "catalog_created" and "content_date_equals_catalog_created" in r["flags"], r
    r = resolve({"profile_content_updated": d("2026-10-20"), "catalog_created": d("2026-10-20")}, today,
                import_days={d("2026-10-20")})
    assert r["verdict"] == "unknown", r

    # only a catalog stamp that falls on an import day: unknown, never guessed
    r = resolve({"catalog_created": d("2026-12-05")}, today, import_days={d("2026-12-05")})
    assert r["verdict"] == "unknown" and r["source_date_basis"] == "unknown" and r["decision"] == "review", r

    # a published article wins over everything
    r = resolve({"article_published": d("2026-12-10"), "profile_changelog_created": d("2023-01-01")}, today)
    assert r["verdict"] == "fresh" and r["source_date_basis"] == "article_published" and r["age_days"] == 7, r

    # fresh catalog stamp over an old narrative is stale unless new activity is documented
    ev = {"catalog_created": d("2026-12-05"), "narrative_end": d("2026-01-31")}
    assert resolve(ev, today)["verdict"] == "stale"
    assert resolve(ev, today, new_activity_documented=True)["verdict"] == "fresh"

    # an old profile refreshed with documented new activity is fresh
    r = resolve({"profile_changelog_created": d("2024-03-01"), "profile_content_updated": d("2026-12-09")}, today,
                new_activity_documented=True)
    assert r["verdict"] == "fresh" and r["source_date_basis"] == "profile_content_updated", r
    assert resolve({"profile_changelog_created": d("2024-03-01"), "profile_content_updated": d("2026-12-09")}, today)["verdict"] == "stale"

    # overrides turn stale into build without hiding the verdict
    stale = {"profile_changelog_created": d("2024-03-01")}
    assert resolve(stale, today, allow_stale=True)["decision"] == "build"
    r = resolve(stale, today, session="a1b2c3d4-0000-0000-0000-000000000000", override_list=["a1b2c3d4"])
    assert r["overridden"] and r["verdict"] == "stale" and r["decision"] == "build", r
    assert not resolve(stale, today, session="ffffffff", override_list=["a1b2c3d4"])["overridden"]

    # age boundary and future dates
    assert resolve({"article_published": d("2026-10-18")}, today)["verdict"] == "fresh"  # exactly 60 days
    assert resolve({"article_published": d("2026-10-17")}, today)["verdict"] == "stale"   # 61 days
    assert resolve({"article_published": d("2027-01-01")}, today)["verdict"] == "unknown"

    # import-day ledger: three profiles share a creation day, hashed titles only
    with tempfile.TemporaryDirectory() as td:
        led = Path(td) / "ledger.json"
        batch = Path(td) / "batch.json"
        batch.write_text(json.dumps([{"title": f"Actor Profile: Storm-900{i}", "created": "2026-10-20"} for i in range(3)]
                                    + [{"title": "Tool Profile: Other", "created": "2026-11-02"}]), encoding="utf-8")
        ns = argparse.Namespace(file=str(batch), min_profiles=3, ledger=str(led), no_record=False)
        assert quiet(cmd_import_days, ns) == 0
        saved = led.read_text(encoding="utf-8")
        assert "Storm-900" not in saved, "ledger must not store profile names"
        flagged = import_days_from(load_ledger(led), 3)
        assert list(flagged) == [d("2026-10-20")] and flagged[d("2026-10-20")] == 3, flagged
        # a batch touches profiles it did not create: one created + two only updated on the same day is still a cluster
        mixed = Path(td) / "mixed.json"
        mixed.write_text(json.dumps([{"title": "Profile A", "created": "2026-09-01", "updated": "2026-10-05"},
                                     {"title": "Profile B", "created": "2026-05-01", "updated": "2026-10-05"},
                                     {"title": "Profile C", "created": "2026-10-05"},
                                     {"title": "Profile D", "created": "2026-08-01", "updated": "2026-08-02"}]), encoding="utf-8")
        led2 = Path(td) / "ledger2.json"
        assert quiet(cmd_import_days, argparse.Namespace(file=str(mixed), min_profiles=3, ledger=str(led2), no_record=False)) == 0
        assert list(import_days_from(load_ledger(led2), 3)) == [d("2026-10-05")], import_days_from(load_ledger(led2), 3)
        r = quiet(cmd_resolve, argparse.Namespace(
            from_report=None, article_published=None, changelog_created=None, content_updated=None,
            catalog_created="2026-10-20", catalog_updated=None, narrative_end=None, new_activity_documented=False,
            max_age_days=60, today="2026-12-17", import_day=None, min_profiles=3, ledger=str(led), contradiction_days=14,
            allow_stale=False, stale_override_list=None, session=None))
        assert r == 20, r

        # end to end from a saved report (JSON wrapper), explicit flag beats the report
        rep = Path(td) / "ti.json"
        rep.write_text(json.dumps({"text": ti_report.SAMPLE_REPORT}), encoding="utf-8")
        ex = ti_report.extract_dates(ti_report.load_text(rep))
        flat = evidence_from_extract(ex)
        assert flat["profile_changelog_created"] == d("2023-07-06") and flat["catalog_created"] == d("2026-12-03"), flat
        assert resolve(flat, today)["verdict"] == "stale"

        q = Path(td) / "threat-intelligence" / "2026-12"
        q.mkdir(parents=True)
        (q / "x.md").write_text("# X\n\n**Source date:** 2026-12-03  \n**Source:** Actor Profile (catalog entry created 2026-12-03, which is the source date used here).\n", encoding="utf-8")
        assert quiet(cmd_audit, argparse.Namespace(queries_dir=td)) == 0
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("file")
    e.add_argument("--max-header-bytes", type=int, default=ti_report.HEADER_BYTES)
    e.set_defaults(fn=cmd_extract)

    r = sub.add_parser("resolve")
    r.add_argument("--from-report")
    for flag in ("article-published", "changelog-created", "content-updated", "catalog-created", "catalog-updated", "narrative-end"):
        r.add_argument("--" + flag)
    r.add_argument("--new-activity-documented", action="store_true")
    r.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE)
    r.add_argument("--today")
    r.add_argument("--import-day", action="append")
    r.add_argument("--min-profiles", type=int, default=DEFAULT_MIN_PROFILES)
    r.add_argument("--contradiction-days", type=int, default=DEFAULT_CONTRADICTION_DAYS)
    r.add_argument("--ledger")
    r.add_argument("--allow-stale", action="store_true")
    r.add_argument("--stale-override-list")
    r.add_argument("--session")
    r.set_defaults(fn=cmd_resolve)

    i = sub.add_parser("import-days")
    i.add_argument("--file", required=True)
    i.add_argument("--min-profiles", type=int, default=DEFAULT_MIN_PROFILES)
    i.add_argument("--ledger")
    i.add_argument("--no-record", action="store_true")
    i.set_defaults(fn=cmd_import_days)

    a = sub.add_parser("audit")
    a.add_argument("--queries-dir", default=str(_repo_root() / "queries"))
    a.set_defaults(fn=cmd_audit)

    s = sub.add_parser("selftest")
    s.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
