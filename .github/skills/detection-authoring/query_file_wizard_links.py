#!/usr/bin/env python3
"""Attach prefilled Detection Wizard links to every cd_ready query in a queries/ file.

Usage:
    python .github/skills/detection-authoring/query_file_wizard_links.py <query_file.md> [--manifest-out temp/x.json] [--dry-run]

For each `## Query N: <title>` section whose `<!-- cd-metadata -->` block says `cd_ready: true`,
the script
  1. adapts the hunting KQL to custom-detection form (NRT: drop the time filter; scheduled: replace the
     hunting window with `ingestion_time() > ago(<schedule>)`; drop trailing `| order by`),
  2. builds a Deploy-CustomDetections.ps1-style manifest entry from the cd-metadata + Severity/MITRE/Purpose,
  3. validates it and builds the link with wizard_link.py (no `?tid=`: committed files must stay tenant-free),
  4. writes/replaces a `**Detection Wizard:**` line directly under the KQL block.

The token is generated and written by this script, never typed by a model. Nothing is deployed.
Re-running is idempotent. Verify afterwards with: python wizard_link.py verify <query_file.md>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wizard_link as wl  # noqa: E402

SECTION_RE = re.compile(r"^## Query (\d+): (.+?)\s*$", re.M)
META_RE = re.compile(r"<!-- cd-metadata\n(.*?)\n-->", re.S)
KQL_RE = re.compile(r"```kql\n(.*?)\n```", re.S)
LINK_LINE_RE = re.compile(r"^\*\*Detection Wizard:\*\*.*\n?", re.M)
SCHEDULE_WINDOW = {"1H": "1h", "3H": "3h", "12H": "12h", "24H": "24h"}


def parse_meta(block: str) -> dict:
    """Tiny parser for the cd-metadata YAML subset (scalars + impactedAssets list)."""
    meta: dict = {}
    assets: list[dict] = []
    cur: dict | None = None
    for line in block.splitlines():
        if not line.strip():
            continue
        if re.match(r"^\s*-\s+type:", line):
            cur = {"type": line.split(":", 1)[1].strip()}
            assets.append(cur)
        elif cur is not None and re.match(r"^\s+(identifier|column):", line):
            k, v = line.strip().split(":", 1)
            cur[k] = v.strip().strip('"')
        else:
            cur = None
            k, _, v = line.partition(":")
            v = v.strip()
            if v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            meta[k.strip()] = v
    if assets:
        meta["impactedAssets"] = assets
    return meta


def to_cd_form(kql: str, schedule: str, title: str) -> str:
    lines = [ln for ln in kql.splitlines() if not re.match(r"^\s*\|\s*order by\b", ln)]
    out: list[str] = []
    for ln in lines:
        if re.match(r"^\s*\|\s*where Timestamp > ago\(30d\)\s*$", ln):
            if schedule == "0":
                continue
            out.append(re.sub(r"Timestamp > ago\(30d\)", f"ingestion_time() > ago({SCHEDULE_WINDOW[schedule]})", ln))
        else:
            out.append(ln)
    text = "\n".join(out)
    if "ago(30d)" in text:
        raise SystemExit(f"{title}: unexpected leftover hunting window (ago(30d)); adapt manually")
    return text


def plain(text: str) -> str:
    text = re.sub(r"[`*]", "", text)
    text = re.sub(r"\{\{|\}\}", "", text)
    return re.sub(r"\s+", " ", text).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("query_file")
    ap.add_argument("--manifest-out", help="also write the manifest JSON here (use temp/)")
    ap.add_argument("--dry-run", action="store_true", help="validate and report; do not modify the file")
    args = ap.parse_args()

    path = Path(args.query_file)
    text = path.read_text(encoding="utf-8")
    heads = list(SECTION_RE.finditer(text))
    manifest: list[dict] = []
    links: dict[int, str] = {}
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[m.end():end]
        meta_m = META_RE.search(body)
        if not meta_m:
            raise SystemExit(f"Query {m.group(1)}: missing cd-metadata block")
        meta = parse_meta(meta_m.group(1))
        if meta.get("cd_ready") != "true":
            continue
        kql_m = KQL_RE.search(body)
        if not kql_m:
            raise SystemExit(f"Query {m.group(1)}: no kql block")
        schedule = meta.get("schedule", "")
        title = m.group(2)
        sev = re.search(r"\*\*Severity:\*\*\s*(\w+)", body)
        mitre = re.search(r"\*\*MITRE:\*\*\s*([^\n]+)", body)
        purpose = re.search(r"\*\*Purpose:\*\*\s*(.+?)(?:\s{2}\n|\n\*\*)", body, re.S)
        rule = {
            "displayName": plain(title),
            "title": meta.get("title") or title,
            "queryText": to_cd_form(kql_m.group(1), schedule, title),
            "schedule": schedule,
            "severity": (sev.group(1).lower() if sev else "medium"),
            "category": meta.get("category"),
            "mitreTechniques": re.findall(r"T\d{4}(?:\.\d{3})?", mitre.group(1)) if mitre else [],
            "description": plain(purpose.group(1)) if purpose else title,
            "recommendedActions": meta.get("recommendedActions", ""),
            "impactedAssets": meta.get("impactedAssets", []),
            "responseActions": [],
        }
        errors, warnings = wl.validate_rule(rule)
        if errors:
            print(f"REFUSED Query {m.group(1)} ({title}): " + "; ".join(errors))
            return 2
        for w in warnings:
            print(f"  warn Query {m.group(1)}: {w}")
        payload, notes = wl.manifest_to_payload(rule)
        url = wl.WIZARD_URL + "#customDetectionRule=" + wl.encode_payload(payload)
        if wl.decode_token(wl.extract_token(url)) != payload:
            raise SystemExit("round-trip mismatch")
        if len(url) > wl.MAX_URL_CHARS:
            print(f"  WARN Query {m.group(1)}: link is {len(url):,} chars (> {wl.MAX_URL_CHARS:,})")
        freq = "NRT" if schedule == "0" else f"every {schedule[:-1]} h"
        links[int(m.group(1))] = (
            f"**Detection Wizard:** [Open Query {m.group(1)} in the Detection Wizard]({url}) — prefilled {freq} rule "
            "(review the entities and alert text, then click Save; nothing is deployed until you do)."
        )
        manifest.append(rule)
        print(f"OK Query {m.group(1)}: {title} [{freq}] {len(url):,} chars ({wl._fingerprint(wl.extract_token(url))})")
        for n in notes:
            print(f"    note: {n}")

    if args.manifest_out:
        Path(args.manifest_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.manifest_out).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    if args.dry_run:
        return 0

    # Rebuild the file section by section so earlier link lines are replaced, not duplicated.
    pieces: list[str] = [text[: heads[0].start()]] if heads else [text]
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        seg = text[m.start():end]
        seg = LINK_LINE_RE.sub("", seg)
        n = int(m.group(1))
        if n in links:
            seg = re.sub(r"(```kql\n.*?\n```\n)", lambda mm: mm.group(1) + "\n" + links[n] + "\n", seg, count=1, flags=re.S)
        pieces.append(seg)
    path.write_text("".join(pieces), encoding="utf-8")
    print(f"attached {len(links)} link(s) to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
