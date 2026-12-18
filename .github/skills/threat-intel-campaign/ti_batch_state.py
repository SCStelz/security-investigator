#!/usr/bin/env python3
"""The run's batch-state file (`temp/ti_batch_state.json`, gitignored): one record per candidate decided in a run.

`dedup_check.py --batch-state` reads it (slugs and file paths become campaign files to dedup against) and
`ti_candidates.py rank` reads it plus the archived files of earlier runs as history ("this subject was already built").
This helper owns the format so the file is written by a program and never carries over silently into the next run.

Usage:
    python ti_batch_state.py start [--path temp/ti_batch_state.json]
        archive an existing file to ti_batch_state_prev_<yyyymmdd>.json (date of its last change) and begin an empty batch
    python ti_batch_state.py add --slug <campaign file stem or candidate label> --decision built|skipped|stale|overlaps|unknown_date|not_attempted|failed
                                 [--source-date D] [--basis article_published|...] [--queries-written N] [--queries-tested N]
                                 [--cd-ready N] [--deferred N] [--commit SHA] [--session ID8] [--title T] [--note TEXT]
        append (or replace the record of the same slug)
    python ti_batch_state.py show [--history]
    python ti_batch_state.py selftest

A skip recorded as `overlaps` must come from `dedup_check.py` run on the TI report; a candidate that was skipped without
that check (by file existence, title or budget) is recorded as `not_attempted`. The file is local state: it holds
session prefixes and nothing from it may be written to a tracked file.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

DECISIONS = ("built", "skipped", "stale", "overlaps", "unknown_date", "not_attempted", "failed")


def _repo_root() -> Path:
    for p in Path(__file__).resolve().parents:
        if (p / ".github").is_dir():
            return p
    return Path.cwd()


DEFAULT_PATH = _repo_root() / "temp" / "ti_batch_state.json"


def load(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def save(path: Path, records: list[dict]) -> None:
    """A JSON array with one record per line (easy to read and to diff)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = ",\n".join("  " + json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in records)
    path.write_text("[\n" + body + "\n]\n" if records else "[]\n", encoding="utf-8")


def archive(path: Path) -> Path | None:
    """Move an existing non-empty batch file to <name>_prev_<yyyymmdd>.json (date of its last change)."""
    if not path.is_file() or not load(path):
        return None
    day = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y%m%d")
    target = path.with_name(f"{path.stem}_prev_{day}{path.suffix}")
    n = 2
    while target.exists():
        target = path.with_name(f"{path.stem}_prev_{day}_{n}{path.suffix}")
        n += 1
    path.replace(target)
    return target


def history(path: Path) -> list[dict]:
    """Records of this batch and of every archived earlier batch next to it, oldest archive first."""
    out: list[dict] = []
    for p in sorted(path.parent.glob(f"{path.stem}_prev_*{path.suffix}")):
        out.extend(load(p))
    out.extend(load(path))
    return out


def add_record(path: Path, rec: dict, queries_dir: Path | None = None) -> dict:
    if rec["decision"] not in DECISIONS:
        raise SystemExit(f"decision must be one of {', '.join(DECISIONS)}")
    if queries_dir and rec["decision"] == "built" and not rec.get("file_path"):
        hits = sorted(queries_dir.rglob(f"{rec['slug']}.md"))
        if hits:
            try:
                rec["file_path"] = hits[0].resolve().relative_to(_repo_root()).as_posix()
            except ValueError:
                rec["file_path"] = hits[0].as_posix()
    records = [r for r in load(path) if r.get("slug") != rec["slug"]]
    records.append({k: v for k, v in rec.items() if v is not None})
    save(path, records)
    return rec


def cmd_start(args: argparse.Namespace) -> int:
    path = Path(args.path)
    old = archive(path)
    save(path, [])
    print(f"archived previous batch to {old.name}" if old else "no previous batch to archive")
    print(f"started {path.name}")
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    rec = {"slug": args.slug, "decision": args.decision, "title": args.title, "note": args.note,
           "source_date": args.source_date, "source_date_basis": args.basis, "queries_written": args.queries_written,
           "queries_tested": args.queries_tested, "queries_cd_ready": args.cd_ready, "queries_deferred": args.deferred,
           "commit": args.commit, "session": (args.session or "")[:8] or None,
           "recorded": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    add_record(Path(args.path), rec, Path(args.queries_dir))
    print(f"recorded {args.slug}: {args.decision}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    path = Path(args.path)
    recs = history(path) if args.history else load(path)
    print(f"{len(recs)} record(s)" + (" (including archived batches)" if args.history else ""))
    for r in recs:
        print(f"- {r.get('decision', '?'):<13} {r.get('slug', '?')}  {r.get('source_date') or ''} {r.get('source_date_basis') or ''}"
              f" {('built ' + str(r['queries_written']) + ' queries') if r.get('queries_written') is not None else ''} {r.get('note') or ''}".rstrip())
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        p = td / "ti_batch_state.json"
        q = td / "queries" / "threat-intelligence" / "2026-12"
        q.mkdir(parents=True)
        (q / "glow_hunts.md").write_text("# G\n", encoding="utf-8")
        assert archive(p) is None
        add_record(p, {"slug": "glow_hunts", "decision": "built", "queries_written": 5}, td / "queries")
        add_record(p, {"slug": "other", "decision": "overlaps", "note": "overlaps x"})
        add_record(p, {"slug": "glow_hunts", "decision": "built", "queries_written": 6}, td / "queries")  # replaces
        recs = load(p)
        assert [r["slug"] for r in recs] == ["other", "glow_hunts"] and recs[1]["queries_written"] == 6, recs
        assert recs[1]["file_path"].endswith("glow_hunts.md") or recs[1]["file_path"].endswith("glow_hunts.md".replace("/", os.sep)), recs
        try:
            add_record(p, {"slug": "bad", "decision": "maybe"})
        except SystemExit:
            pass
        else:
            raise AssertionError("expected a decision error")
        # the next run archives the old batch under the date of its last change and starts empty
        os.utime(p, (1_765_000_000, 1_765_000_000))  # 2025-12-06
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            assert cmd_start(argparse.Namespace(path=str(p))) == 0
        arch = list(td.glob("ti_batch_state_prev_*.json"))
        assert [a.name for a in arch] == ["ti_batch_state_prev_20251206.json"], arch
        assert load(p) == [] and len(load(arch[0])) == 2
        add_record(p, {"slug": "fresh", "decision": "not_attempted"})
        assert [r["slug"] for r in history(p)] == ["other", "glow_hunts", "fresh"], history(p)
        # an empty batch is not archived; two archives of one day do not overwrite each other
        save(p, [])
        assert archive(p) is None
        save(p, [{"slug": "a", "decision": "built"}])
        os.utime(p, (1_765_000_000, 1_765_000_000))
        assert archive(p).name == "ti_batch_state_prev_20251206_2.json"
        # dedup_check reads the same file: slugs resolve to campaign files, file_path entries are used as they are
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import dedup_check
        save(p, [{"slug": "glow_hunts", "decision": "built"}])
        assert [x.name for x in dedup_check.collect_files(td / "queries", [], str(p))] == ["glow_hunts.md"]
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--path", default=str(DEFAULT_PATH))
    s = sub.add_parser("start")
    common(s)
    s.set_defaults(fn=cmd_start)
    a = sub.add_parser("add")
    common(a)
    a.add_argument("--slug", required=True)
    a.add_argument("--decision", required=True, choices=DECISIONS)
    a.add_argument("--title")
    a.add_argument("--note")
    a.add_argument("--source-date")
    a.add_argument("--basis")
    a.add_argument("--queries-written", type=int)
    a.add_argument("--queries-tested", type=int)
    a.add_argument("--cd-ready", type=int)
    a.add_argument("--deferred", type=int)
    a.add_argument("--commit")
    a.add_argument("--session")
    a.add_argument("--queries-dir", default=str(_repo_root() / "queries"))
    a.set_defaults(fn=cmd_add)
    sh = sub.add_parser("show")
    common(sh)
    sh.add_argument("--history", action="store_true")
    sh.set_defaults(fn=cmd_show)
    t = sub.add_parser("selftest")
    t.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
