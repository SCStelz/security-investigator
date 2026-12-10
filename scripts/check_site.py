#!/usr/bin/env python3
"""
Local validation for the static site (site/). No network, no deployment.

Checks
  1. Required files exist and every JSON file parses.
  2. Cross-references: skills/queries/MCP ids used by curated content and generated data resolve.
  3. index.html asset references exist.
  4. Sensitive-content scan of everything under site/:
       - FAIL on any value taken from your local config.json*, .env or tenant memory files (tenant/workspace/subscription IDs, API tokens)
       - FAIL on private-key blocks, JWT-like tokens, common API-key shapes
       - FAIL on e-mail addresses outside placeholder domains
       - WARN (informational) on GUIDs and public-looking IPv4 addresses, so you can eyeball them
  5. Detection Wizard ("Deploy to Defender") links in site/data/queries/*.json:
       - FAIL on a URL outside the exact wizard prefix, or a token that does not decode to a rule with name + queryText
       - the DECODED rule is also scanned for local secrets / local e-mail domains (the base64 hides it from check 4)
       - WARN when a decoded rule shares no identifiers with the KQL shown beside it (possible link/query mix-up),
         when two queries in one file share a link, and for detection-ready queries that have no link

Usage:
    python scripts/build_site_data.py && python scripts/check_site.py
Exit code is non-zero when any FAIL is reported.
"""

import base64
import gzip
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
SITE = REPO_ROOT / "site"
DATA = SITE / "data"

PLACEHOLDER_EMAIL_DOMAINS = {"contoso.com", "example.com", "example.org", "example.net", "fabrikam.com", "northwind.com", "domain.com", "yourdomain.com", "company.com", "microsoft.com", "github.com", "users.noreply.github.com"}
GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SECRET_PATTERNS = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "JWT-like token": re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "bearer token": re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]{30,}"),
}
# RFC 5737 documentation ranges, loopback, private and link-local ranges are expected in docs.
SAFE_IP_PREFIXES = ("192.0.2.", "198.51.100.", "203.0.113.", "10.", "127.", "192.168.", "0.", "255.", "169.254.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.")

fails, warns = [], []


def fail(msg): fails.append(msg)
def warn(msg): warns.append(msg)


def load_local_secrets() -> dict[str, str]:
    """Collect real identifiers/tokens from local, gitignored files (values never printed in full)."""
    found = {}
    uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    sensitive_key = re.compile(r"token|secret|password|api_?key|workspace|tenant|subscription|resource_?group|client_?id", re.I)

    def add(label, value, key=""):
        v = value.strip() if isinstance(value, str) else ""
        if len(v) < 8 or " " in v or v.upper().startswith(("YOUR", "<", "REPLACE")):
            return
        is_uuid = bool(uuid_re.match(v))
        if (is_uuid and not re.search(r"mapping", label, re.I)) or (sensitive_key.search(key) and len(v) >= 12):
            found[v] = label

    def walk(obj, label, key=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and uuid_re.match(k):
                    continue  # GUID-keyed lookup tables (e.g. SIT/label name maps) carry public IDs
                walk(v, f"{label}.{k}", k)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, f"{label}[{i}]", key)
        else:
            add(label, obj, key)

    for cfg in sorted(REPO_ROOT.glob("config.json*")):
        if cfg.name.endswith(".template"):
            continue
        try:
            walk(json.loads(cfg.read_text(encoding="utf-8")), cfg.name)
        except Exception:
            pass
    env = REPO_ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, _, v = line.partition("=")
                add(f".env:{k.strip()}", v.strip().strip('"').strip("'"), k.strip())
    return found


def mask(v: str) -> str:
    return v[:4] + "…" + v[-2:] if len(v) > 8 else "…"


def check_files():
    required = [SITE / "index.html", SITE / "assets" / "app.js", SITE / "assets" / "style.css", DATA / "meta.json", DATA / "skills.json",
                DATA / "queries.json", DATA / "mcp.json", DATA / "mitre.json", SITE / "content" / "usecases.json", SITE / "content" / "architecture.json", SITE / "content" / "start.json",
                SITE / "content" / "missioncontrol.json"]
    for p in required:
        if not p.exists():
            fail(f"missing required file: {p.relative_to(REPO_ROOT)} (run scripts/build_site_data.py?)")
    for p in SITE.rglob("*.json"):
        try:
            json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            fail(f"invalid JSON {p.relative_to(REPO_ROOT)}: {e}")
    html = (SITE / "index.html").read_text(encoding="utf-8") if (SITE / "index.html").exists() else ""
    for ref in re.findall(r'(?:src|href)="([^"#]+)"', html):
        if ref.startswith(("http", "//", "mailto:")):
            continue
        if not (SITE / ref).exists():
            fail(f"index.html references missing file: {ref}")


def check_refs():
    try:
        skills = json.loads((DATA / "skills.json").read_text(encoding="utf-8"))
        queries = json.loads((DATA / "queries.json").read_text(encoding="utf-8"))
        mcp = json.loads((DATA / "mcp.json").read_text(encoding="utf-8"))
        uc = json.loads((SITE / "content" / "usecases.json").read_text(encoding="utf-8"))
        start = json.loads((SITE / "content" / "start.json").read_text(encoding="utf-8"))
    except Exception:
        return
    skill_ids = {s["id"] for s in skills}
    query_ids = {q["id"] for q in queries}
    mcp_ids = {s["id"] for s in mcp["servers"]} | {"enrichment"}
    for s in skills:
        for q in s["queries"]:
            if q not in query_ids: fail(f"skill {s['id']} links unknown query {q}")
        for m in s["mcp"]:
            if m not in mcp_ids: fail(f"skill {s['id']} references unknown MCP id {m}")
        if not s["description"]: warn(f"skill {s['id']} has no description")
    for q in queries:
        if not (DATA / "queries" / f"{q['id']}.json").exists(): fail(f"missing per-file detail for query file {q['id']}")
        if not q["domains"]: warn(f"query file {q['id']} has no Domains")
    for u in uc["useCases"]:
        f = u.get("finding")
        if not f:
            fail(f"use case {u['id']} has no finding")
        else:
            for k in ("skill", "title", "severity", "scope", "summary", "metrics", "entities", "followups"):
                if not f.get(k): fail(f"use case {u['id']} finding missing '{k}'")
            if f.get("skill") not in skill_ids: fail(f"use case {u['id']} finding references unknown skill {f.get('skill')}")
            for x in f.get("followups", []):
                if x["skill"] not in skill_ids: fail(f"use case {u['id']} follow-up references unknown skill {x['skill']}")
            if f.get("severity") not in {"critical", "high", "medium", "low", "info", "clean"}: fail(f"use case {u['id']} finding has invalid severity")
        for s in u["skills"]:
            if s not in skill_ids: fail(f"use case {u['id']} references unknown skill {s}")
        for st in u["steps"]:
            if st.get("skill") and st["skill"] not in skill_ids: fail(f"use case {u['id']} step references unknown skill {st['skill']}")
            if st.get("mcp") and st["mcp"] not in mcp_ids: fail(f"use case {u['id']} step references unknown MCP {st['mcp']}")
    for p in start["prompts"]:
        if p["skill"] and p["skill"] not in skill_ids: fail(f"start prompt references unknown skill {p['skill']}")
    mc_path = SITE / "content" / "missioncontrol.json"
    if mc_path.exists():
        for t in json.loads(mc_path.read_text(encoding="utf-8"))["tabs"]:
            if t.get("image") and not (SITE / t["image"]).exists():
                fail(f"Mission Control tab '{t['id']}' references missing image {t['image']}")


def scan_sensitive():
    secrets = load_local_secrets()
    local_domains = {d.lower() for d in re.findall(r"@?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", " ".join(secrets.keys())) if "." in d}
    foreign_emails = {}
    guids, ips = {}, {}
    for p in sorted(SITE.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in {".json", ".js", ".html", ".css", ".md", ".svg", ".txt"}:
            continue
        rel = p.relative_to(REPO_ROOT).as_posix()
        text = p.read_text(encoding="utf-8", errors="replace")
        low = text.lower()
        for value, label in secrets.items():
            if value.lower() in low:
                fail(f"{rel} contains a local secret/identifier ({label} = {mask(value)})")
        for name, rx in SECRET_PATTERNS.items():
            if rx.search(text):
                fail(f"{rel} matches secret pattern: {name}")
        for m in EMAIL_RE.finditer(text):
            dom = m.group(1).lower()
            if dom in local_domains:
                fail(f"{rel} contains e-mail on a domain from your local config: {m.group(0)}")
            elif dom not in PLACEHOLDER_EMAIL_DOMAINS and not dom.endswith((".example", ".invalid", ".test")):
                foreign_emails.setdefault(dom, set()).add(rel)
        for g in GUID_RE.findall(text):
            guids.setdefault(g.lower(), set()).add(rel)
        for ip in IPV4_RE.findall(text):
            if not ip.startswith(SAFE_IP_PREFIXES) and not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) is None:
                ips.setdefault(ip, set()).add(rel)
    if foreign_emails:
        files = sorted({f for fs in foreign_emails.values() for f in fs})
        warn(f"{len(foreign_emails)} non-placeholder e-mail domains present in {len(files)} file(s) (threat-intel IoCs such as phishing senders). Confirm none are your own: {', '.join(sorted(foreign_emails)[:6])}{' …' if len(foreign_emails) > 6 else ''}")
    if guids:
        warn(f"{len(guids)} distinct GUIDs present (expected: well-known app/SIT/role IDs inside KQL). Review: {', '.join(sorted(guids)[:8])}{' …' if len(guids) > 8 else ''}")
    if ips:
        warn(f"{len(ips)} IPv4-looking values outside documentation/private ranges (often version numbers). Review: {', '.join(sorted(ips)[:8])}{' …' if len(ips) > 8 else ''}")
    return len(secrets)


WIZARD_PREFIX = "https://security.microsoft.com/v2/custom_detection#customDetectionRule="
WIZARD_URL_RE = re.compile(re.escape(WIZARD_PREFIX) + r"[A-Za-z0-9_\-%=]+$")
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")


def decode_wizard(url: str) -> dict:
    """Decode a wizard link token (base64url -> gzip -> JSON). Raises on any problem."""
    token = unquote(url[len(WIZARD_PREFIX):])
    raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    return json.loads(gzip.decompress(raw).decode("utf-8"))


def check_wizard_links() -> None:
    qdir = DATA / "queries"
    if not qdir.exists():
        return
    secrets = load_local_secrets()
    local_domains = {d.lower() for d in re.findall(r"@?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)", " ".join(secrets.keys())) if "." in d}
    total = bad_map = 0
    no_link, mixups = [], []
    for p in sorted(qdir.rglob("*.json")):
        rel = p.relative_to(DATA).as_posix()
        d = json.loads(p.read_text(encoding="utf-8"))
        seen = {}
        for x in d["queries"]:
            w = x.get("wizard")
            if not w:
                if x.get("cdReady"):
                    no_link.append(f"{d['id']}: {x['title']}")
                continue
            total += 1
            url = w.get("url", "")
            if not WIZARD_URL_RE.match(url):
                fail(f"{rel}: wizard URL for '{x['title']}' is outside the expected Detection Wizard format")
                continue
            try:
                rule = decode_wizard(url)
            except Exception as e:
                fail(f"{rel}: wizard link for '{x['title']}' does not decode ({e.__class__.__name__}); it may be truncated or edited")
                continue
            if not rule.get("name") or not rule.get("queryText"):
                fail(f"{rel}: decoded wizard rule for '{x['title']}' lacks name or queryText")
                continue
            if url in seen:
                bad_map += 1
                warn(f"{rel}: '{x['title']}' and '{seen[url]}' share the same wizard link (mapping error?)")
            seen[url] = x["title"]
            blob = json.dumps(rule, ensure_ascii=False)
            low = blob.lower()
            for value, label in secrets.items():
                if value.lower() in low:
                    fail(f"{rel}: decoded wizard rule for '{x['title']}' contains a local secret/identifier ({label} = {mask(value)})")
            for rx_name, rx in SECRET_PATTERNS.items():
                if rx.search(blob):
                    fail(f"{rel}: decoded wizard rule for '{x['title']}' matches secret pattern: {rx_name}")
            for m in EMAIL_RE.finditer(blob):
                if m.group(1).lower() in local_domains:
                    fail(f"{rel}: decoded wizard rule for '{x['title']}' contains an e-mail on a domain from your local config")
            shown = set(IDENT_RE.findall(x.get("kql", "")))
            wiz = set(IDENT_RE.findall(rule["queryText"]))
            if len(shown & wiz) < 3:
                mixups.append(f"{d['id']}: {x['title']}")
    if mixups:
        warn(f"{len(mixups)} wizard link(s) whose decoded rule shares <3 identifiers with the KQL shown beside it (possible mix-up): {'; '.join(mixups[:4])}{' …' if len(mixups) > 4 else ''}")
    if no_link:
        warn(f"{len(no_link)} detection-ready (cd_ready) queries have no Detection Wizard link, so no Deploy button: {'; '.join(no_link[:4])}{' …' if len(no_link) > 4 else ''}")
    print(f"Verified {total} Detection Wizard links (decoded and scanned)")


def main() -> int:
    check_files()
    check_refs()
    n = scan_sensitive()
    check_wizard_links()
    print(f"Checked site/ against {n} local secret/identifier values from config*.json and .env")
    for w in warns:
        print(f"  WARN  {w}")
    for f in fails:
        print(f"  FAIL  {f}")
    print(f"{'FAILED' if fails else 'OK'}: {len(fails)} failure(s), {len(warns)} warning(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
