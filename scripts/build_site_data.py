#!/usr/bin/env python3
"""
Static site data generator for the GitHub Pages explorer (site/).

Reads the repo (skills, query library, curated MCP content, ATT&CK lookup) and writes JSON into site/data/:
    meta.json            counts, domains, generation time, repo info
    skills.json          skill catalog (category, triggers, domains, outline, linked queries, MCP servers)
    queries.json         query-file index (metadata + per-query title/purpose/CD readiness)
    queries/<id>.json    per-file KQL blocks (lazy-loaded by the browser)
    mcp.json             curated MCP servers/data sources + computed "used by" skill links
    mitre.json           ATT&CK coverage (tactics x techniques) built from query MITRE headers

Only public, versioned content is read: .github/skills, .github/copilot-instructions.md, queries/, site/content.
Nothing from reports/, temp/, config*.json, .env or .mission-control/ is touched.

Usage:
    python scripts/build_site_data.py            # generate
    python scripts/build_site_data.py --verbose  # print details
"""

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
QUERIES_DIR = REPO_ROOT / "queries"
SKILLS_DIR = REPO_ROOT / ".github" / "skills"
INSTRUCTIONS = REPO_ROOT / ".github" / "copilot-instructions.md"
CONTENT_DIR = REPO_ROOT / "site" / "content"
OUT_DIR = REPO_ROOT / "site" / "data"

HEADER_FIELDS = {
    "Tables": "tables",
    "Keywords": "keywords",
    "MITRE": "mitre",
    "Domains": "domains",
    "Platform": "platform",
    "Timeframe": "timeframe",
    "Created": "created",
}
MITRE_RE = re.compile(r"\b(TA\d{4}|T\d{4}(?:\.\d{3})?)\b")
FENCE_RE = re.compile(r"^```(\w*)\s*$")
HEADING_RE = re.compile(r"^(#{2,4})\s+(.*\S)\s*$")
CATEGORY_RE = re.compile(r"^\|\s*([^|]+?)\s*\|\s*\*\*([^*|]+)\*\*\s*\|\s*([^|]*)\|\s*([^|]*)\|")
QUOTED_RE = re.compile(r'"([^"]{3,60})"')
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F\u200d]+")

# Skills not (yet) listed in the copilot-instructions "Available Skills" table
CATEGORY_OVERRIDES = {"context-memory-review": "Tooling"}

# Techniques ATT&CK has since retired or restructured; keep the repo's references meaningful.
TECHNIQUE_FALLBACKS = {
    "T1562": {"name": "Impair Defenses", "tactics": ["defense-impairment"]},
    "T1656": {"name": "Impersonation", "tactics": ["stealth"]},
}


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_emoji(text: str) -> str:
    return EMOJI_RE.sub("", text).strip()


ACRONYMS = {"ca": "CA", "ioc": "IoC", "kql": "KQL", "mcp": "MCP", "mitre": "MITRE", "spn": "SPN", "ai": "AI", "svg": "SVG", "xdr": "XDR", "mdo": "MDO"}


def nice_title(name: str) -> str:
    words = name.replace("/", " ").replace("-", " ").split()
    return " ".join(ACRONYMS.get(w.lower(), w.capitalize()) for w in words)


def short_description(description: str) -> str:
    text = re.sub(r"^(Use this skill when (?:you(?:'re| are)? )?(?:asked|need|want)(?: to)?|Use this skill (?:to|for))\s+", "", description.strip("' "), flags=re.I)
    sentence = re.split(r"(?<=[.!?])\s", text)[0].rstrip(".")
    sentence = sentence[:1].upper() + sentence[1:]
    return sentence[:220]


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def split_csv(raw: str) -> list[str]:
    return [v.strip().strip("`").strip() for v in raw.split(",") if v.strip()]


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


# ── Queries ──────────────────────────────────────────────────────────────────


def parse_cd_metadata(block: str) -> dict:
    meta = {}
    m = re.search(r"cd_ready:\s*(true|false)", block)
    if m:
        meta["cdReady"] = m.group(1) == "true"
    m = re.search(r'category:\s*"?([^"\n]+)"?', block)
    if m:
        meta["category"] = m.group(1).strip()
    m = re.search(r'schedule:\s*"?([^"\n]+)"?', block)
    if m:
        meta["schedule"] = m.group(1).strip()
    return meta


def first_paragraph(lines: list[str]) -> str:
    """First meaningful prose paragraph from the lines following a heading."""
    out = []
    for raw in lines:
        line = raw.strip()
        if line.startswith("```") or line.startswith("<!--"):
            break
        if line.startswith("#"):
            # a heading ends a paragraph; before any prose it is just skipped (never used as text)
            if out:
                break
            continue
        if line.startswith(">"):
            continue
        if not line:
            if out:
                break
            continue
        if line.startswith("|") or line.startswith("---"):
            if out:
                break
            continue
        out.append(line)
        if len(" ".join(out)) > 400:
            break
    text = " ".join(out)
    text = re.sub(r"^\*\*[^*]+:\*\*\s*", "", text)
    text = re.sub(r"[*`]", "", text)
    return text[:420]


WIZARD_PREFIX = "https://security.microsoft.com/v2/custom_detection#customDetectionRule="
WIZARD_URL_RE = re.compile(re.escape(WIZARD_PREFIX) + r"[A-Za-z0-9_\-%=]+")
WIZARD_SCHEDULE_RE = re.compile(r"prefilled\s+(NRT|every\s+\d+\s*h)\b", re.I)
WIZARD_COLS_RE = re.compile(r"add to the query's final projection:\s*((?:`[^`]+`(?:,\s*)?)+)")


def find_wizard_link(lines: list[str], start: int) -> dict | None:
    """Detection Wizard link directly after a KQL block (before the next heading, fence or cd-metadata).

    The URL is copied verbatim; labels such as "Open Query 8" are not unique, so position is the only key.
    """
    for k in range(start, min(len(lines), start + 25)):
        s = lines[k].strip()
        if not s:
            continue
        if HEADING_RE.match(lines[k]) or s.startswith("```") or s.startswith("<!--"):
            return None
        m = WIZARD_URL_RE.search(s)
        if not m:
            continue
        out = {"url": m.group(0)}
        sm = WIZARD_SCHEDULE_RE.search(s)
        if sm:
            out["schedule"] = "NRT" if sm.group(1).upper() == "NRT" else re.sub(r"\s+", " ", sm.group(1)).lower()
        cm = WIZARD_COLS_RE.search(s)
        if cm:
            out["addColumns"] = re.findall(r"`([^`]+)`", cm.group(1))
        return out
    return None


def parse_query_file(path: Path) -> tuple[dict, dict] | None:
    text = read(path)
    lines = text.split("\n")
    title = next((l[2:].strip() for l in lines[:6] if l.startswith("# ")), None)
    if not title:
        return None
    rel = path.relative_to(QUERIES_DIR).as_posix()
    qid = rel[:-3]
    entry = {"id": qid, "title": strip_emoji(title), "path": "queries/" + rel, "folder": rel.split("/")[0]}

    header = "\n".join(lines[:15])
    for md_key, key in HEADER_FIELDS.items():
        m = re.search(rf"\*\*{md_key}:\*\*\s*(.+)", header)
        if m:
            raw = m.group(1).strip()
            entry[key] = raw if key in ("platform", "timeframe", "created") else split_csv(raw)
    entry["mitre"] = sorted({m for v in entry.get("mitre", []) for m in MITRE_RE.findall(v)})
    for key in ("tables", "keywords", "domains"):
        entry.setdefault(key, [])
    # Overview = first prose paragraph after the metadata header
    entry["overview"] = first_paragraph(_after_header(lines))

    queries = []
    heading = None
    heading_idx = 0
    cd = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        hm = HEADING_RE.match(line)
        if hm and not line.startswith("# "):
            heading = (hm.group(2), i)
            heading_idx = i
            cd = {}
        if line.strip().startswith("<!-- cd-metadata"):
            j = i
            blk = []
            while j < len(lines) and "-->" not in lines[j]:
                blk.append(lines[j])
                j += 1
            cd = parse_cd_metadata("\n".join(blk))
            i = j
        fm = FENCE_RE.match(line.strip())
        if fm:
            lang = fm.group(1).lower()
            j = i + 1
            body = []
            while j < len(lines) and not lines[j].strip().startswith("```"):
                body.append(lines[j])
                j += 1
            if lang in ("kql", "kusto") and heading and body:
                purpose = first_paragraph(lines[heading_idx + 1 : i])
                part = sum(1 for q in queries if q["_h"] == heading_idx) + 1
                wiz = find_wizard_link(lines, j + 1)
                queries.append(
                    {
                        "_h": heading_idx,
                        "_end": j,
                        "title": strip_emoji(heading[0]) + (f" (variant {part})" if part > 1 else ""),
                        "purpose": purpose,
                        "kql": "\n".join(body).rstrip(),
                        **({"wizard": wiz} if wiz else {}),
                        **cd,
                    }
                )
                cd = {}
            i = j
        i += 1

    # A few files put the cd-metadata block AFTER the KQL block (before the next heading/fence).
    for q in queries:
        if "cdReady" in q:
            continue
        for k in range(q["_end"] + 1, min(len(lines), q["_end"] + 60)):
            s = lines[k].strip()
            if HEADING_RE.match(lines[k]) or s.startswith("```"):
                break
            if s.startswith("<!-- cd-metadata"):
                blk = []
                while k < len(lines) and "-->" not in lines[k]:
                    blk.append(lines[k])
                    k += 1
                q.update(parse_cd_metadata("\n".join(blk)))
                break

    entry["queryCount"] = len(queries)
    entry["cdReadyCount"] = sum(1 for q in queries if q.get("cdReady"))
    entry["wizardCount"] = sum(1 for q in queries if q.get("wizard"))
    # The up-front index never carries kql or wizard tokens (they can be 14 KB each); both are lazy-loaded per file.
    hide = ("kql", "_h", "_end", "wizard")
    entry["queries"] = [
        {**{k: v for k, v in q.items() if k not in hide}, **({"hasWizard": True} if q.get("wizard") else {})}
        for q in queries
    ]
    detail = {"id": qid, "title": entry["title"], "queries": [{k: v for k, v in q.items() if k not in ("_h", "_end")} for q in queries]}
    return entry, detail


def _after_header(lines: list[str]) -> list[str]:
    idx = 0
    for n, l in enumerate(lines[:25]):
        if l.startswith("## ") or l.strip() == "---":
            break  # the metadata header ends at the first separator or section heading
        if re.match(r"\*\*(Created|Platform|Tables|Keywords|MITRE|Domains|Timeframe|Source|Source date):\*\*", l):
            idx = n + 1
    rest = lines[idx:]
    # skip separators and the first heading line (e.g. "## Overview")
    rest = [l for l in rest if not l.strip().startswith("---")]
    start = 0
    while start < len(rest) and (not rest[start].strip() or rest[start].startswith("#")):
        start += 1
    return rest[start:]


# ── Skills ───────────────────────────────────────────────────────────────────


def parse_instruction_table() -> dict:
    """skill-name -> {category, triggers} from copilot-instructions Available Skills table."""
    result = {}
    if not INSTRUCTIONS.exists():
        return result
    for line in read(INSTRUCTIONS).split("\n"):
        m = CATEGORY_RE.match(line)
        if not m:
            continue
        category, name, _desc, triggers = (g.strip() for g in m.groups())
        category = strip_emoji(category)
        result[name] = {"category": category, "triggers": QUOTED_RE.findall(triggers) or split_csv(triggers.replace('"', ""))}
    return result


def parse_skill(path: Path, table: dict, mcp_defs: list[dict], query_ids: set[str]) -> dict | None:
    text = read(path)
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end == -1:
        return None
    try:
        fm = yaml.safe_load(text[3:end])
    except yaml.YAMLError:
        return None
    if not isinstance(fm, dict) or not fm.get("name"):
        return None
    body = text[end + 4 :]
    rel_dir = path.parent.relative_to(SKILLS_DIR).as_posix()
    description = " ".join(str(fm.get("description", "")).split())

    # Table lookup tolerates folder-style names ("scope-drift-detection/device")
    info = table.get(rel_dir) or table.get(fm["name"]) or {}
    if not info:
        info = table.get(rel_dir.replace("/", "-")) or {}
    if not info and rel_dir in CATEGORY_OVERRIDES:
        info = {"category": CATEGORY_OVERRIDES[rel_dir]}
    triggers = info.get("triggers") or QUOTED_RE.findall(description)[:8]

    outline = []
    for l in body.split("\n"):
        hm = HEADING_RE.match(l)
        if hm and len(hm.group(1)) == 2:
            h = strip_emoji(hm.group(2))
            if h and "table of contents" not in h.lower():
                outline.append(h)
    purpose = ""
    pm = re.search(r"^##\s+.*?(Purpose|Overview|When to Use)[^\n]*\n(.*?)(?=\n##\s|\Z)", body, re.S | re.M | re.I)
    if pm:
        purpose = first_paragraph(pm.group(2).split("\n"))

    linked = sorted({q[len("queries/") : -3] for q in re.findall(r"queries/[\w\-./]+?\.md", body) if q[len("queries/") : -3] in query_ids})
    servers = []
    lowered = body
    for srv in mcp_defs:
        if any(sig in lowered for sig in srv.get("signals", [])):
            servers.append(srv["id"])
    if "enrich_ips.py" in body:
        servers.append("enrichment")

    return {
        "id": rel_dir,
        "name": fm["name"],
        "title": nice_title(fm["name"]),
        "category": info.get("category", "Other"),
        "description": description,
        "short": short_description(description),
        "triggers": triggers,
        "domains": fm.get("threat_pulse_domains") if isinstance(fm.get("threat_pulse_domains"), list) else split_csv(str(fm.get("threat_pulse_domains") or "")),
        "drillDownPrompt": fm.get("drill_down_prompt", ""),
        "path": path.relative_to(REPO_ROOT).as_posix(),
        "purpose": purpose,
        "outline": outline[:24],
        "queries": linked,
        "mcp": sorted(set(servers)),
        "bytes": len(text.encode("utf-8")),
    }


# ── MITRE ────────────────────────────────────────────────────────────────────


def build_mitre(queries: list[dict]) -> dict:
    lite = json.loads(read(CONTENT_DIR / "attack_lite.json"))
    techniques = {**TECHNIQUE_FALLBACKS, **lite["techniques"]}
    tactic_by_short = {t["shortname"]: t for t in lite["tactics"]}
    tactic_by_id = {t["id"]: t for t in lite["tactics"]}
    # Older content uses TA0005 for Defense Evasion; ATT&CK now splits it (Stealth / Defense Impairment).
    cover = {}
    tactic_files = {}
    for q in queries:
        for m in q["mitre"]:
            if m.startswith("TA"):
                tactic_files.setdefault(m, set()).add(q["id"])
            else:
                cover.setdefault(m, set()).add(q["id"])
    parents = {}
    for tid, files in cover.items():
        parents.setdefault(tid.split(".")[0], {"files": set(), "subs": {}})
        parents[tid.split(".")[0]]["files"] |= files
        if "." in tid:
            parents[tid.split(".")[0]]["subs"][tid] = sorted(files)
    out_t = []
    unknown = []
    for pid, data in sorted(parents.items()):
        info = techniques.get(pid)
        if not info:
            unknown.append(pid)
            continue
        out_t.append(
            {
                "id": pid,
                "name": info["name"],
                "tactics": info["tactics"],
                "files": sorted(data["files"]),
                "subs": [
                    {"id": s, "name": techniques.get(s, {}).get("name", ""), "files": f}
                    for s, f in sorted(data["subs"].items())
                ],
            }
        )
    return {
        "attribution": lite["attribution"],
        "tactics": [
            {**t, "count": sum(1 for x in out_t if t["shortname"] in x["tactics"]),
             "total": sum(1 for k, v in lite["techniques"].items() if "." not in k and t["shortname"] in v["tactics"])}
            for t in lite["tactics"]
        ],
        "techniques": out_t,
        "tacticTagged": {tid: sorted(files) for tid, files in sorted(tactic_files.items())},
        "unknown": unknown,
        "totals": {"techniques": len(out_t), "subTechniques": sum(len(t["subs"]) for t in out_t)},
    }


# ── Main ─────────────────────────────────────────────────────────────────────


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    mcp_cfg = json.loads(read(CONTENT_DIR / "mcp.json"))

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)

    queries, details = [], []
    for md in sorted(QUERIES_DIR.rglob("*.md")):
        parsed = parse_query_file(md)
        if parsed:
            queries.append(parsed[0])
            details.append(parsed[1])
        elif args.verbose:
            print(f"skip (no title): {md}", file=sys.stderr)
    query_ids = {q["id"] for q in queries}
    for d in details:
        write_json(OUT_DIR / "queries" / (d["id"] + ".json"), d)

    table = parse_instruction_table()
    skills = []
    for sk in sorted(SKILLS_DIR.rglob("SKILL.md")):
        parsed = parse_skill(sk, table, mcp_cfg["servers"], query_ids)
        if parsed:
            skills.append(parsed)
        elif args.verbose:
            print(f"skip skill: {sk}", file=sys.stderr)
    skills.sort(key=lambda s: (s["category"], s["name"]))

    # Skills <-> queries and MCP "used by"
    skill_by_query: dict[str, list[str]] = {}
    for s in skills:
        for qid in s["queries"]:
            skill_by_query.setdefault(qid, []).append(s["id"])
    for q in queries:
        q["skills"] = skill_by_query.get(q["id"], [])
    used_by: dict[str, list[str]] = {}
    for s in skills:
        for sid in s["mcp"]:
            used_by.setdefault(sid, []).append(s["id"])
    for srv in mcp_cfg["servers"]:
        srv["usedBy"] = used_by.get(srv["id"], [])
        srv.pop("signals", None)
    mcp_cfg["enrichmentUsedBy"] = used_by.get("enrichment", [])

    mitre = build_mitre(queries)

    domains = sorted({d for s in skills for d in s["domains"]} | {d for q in queries for d in q["domains"]})
    meta = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo": mcp_cfg["repo"],
        "branch": mcp_cfg["branch"],
        "counts": {
            "skills": len(skills),
            "queryFiles": len(queries),
            "queries": sum(q["queryCount"] for q in queries),
            "cdReady": sum(q["cdReadyCount"] for q in queries),
            "wizardLinks": sum(q["wizardCount"] for q in queries),
            "mitreTechniques": mitre["totals"]["techniques"],
            "mcpServers": len(mcp_cfg["servers"]),
        },
        "domains": domains,
        "categories": sorted({s["category"] for s in skills}),
    }

    write_json(OUT_DIR / "meta.json", meta)
    write_json(OUT_DIR / "skills.json", skills)
    write_json(OUT_DIR / "queries.json", queries)
    write_json(OUT_DIR / "mcp.json", mcp_cfg)
    write_json(OUT_DIR / "mitre.json", mitre)

    c = meta["counts"]
    print(f"Wrote {OUT_DIR.relative_to(REPO_ROOT)}: {c['skills']} skills, {c['queryFiles']} query files "
          f"({c['queries']} queries, {c['cdReady']} CD-ready, {c['wizardLinks']} with Detection Wizard links), {c['mitreTechniques']} ATT&CK techniques, {c['mcpServers']} MCP servers")
    if mitre["unknown"]:
        print(f"  note: techniques not in ATT&CK lookup (retired/typo?): {', '.join(mitre['unknown'])}")
    uncategorized = [s["id"] for s in skills if s["category"] == "Other"]
    if uncategorized:
        print(f"  note: skills without a category in copilot-instructions.md: {', '.join(uncategorized)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
