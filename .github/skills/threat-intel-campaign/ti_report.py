#!/usr/bin/env python3
"""Shared parser for threat-intelligence (TI) reports and committed campaign files.

Used by ti_source_date.py (dated evidence), dedup_check.py (names / IOCs / CVEs / MITRE) and
ti_candidates.py (header summary stored in the local session cache). Standard library only, offline.

A Perception TI report is saved by the MCP tool as a file (often the JSON wrapper {"text": "<markdown>"}).
Never load a whole report into chat: run `parse` and read the small JSON it prints.

Usage:
    python ti_report.py parse <saved read_output file | report.md> [--max-header-bytes 8192]
    python ti_report.py selftest

Everything here is label-driven: a date is only reported under a role when its own line (or table row) names
that role. Anything it cannot place is simply absent, never guessed.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date, datetime
from pathlib import Path

HEADER_BYTES = 8192

MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
     "november", "december"], 1)}
MONTHS.update({k[:3]: v for k, v in list(MONTHS.items())})
MONTHS["sept"] = 9

ISO_DATE = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?!\d)")
TEXT_DATE_MDY = re.compile(r"\b([A-Za-z]{3,9})\.? (\d{1,2})(?:st|nd|rd|th)?,? (\d{4})\b")
TEXT_DATE_DMY = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th)? ([A-Za-z]{3,9})\.?,? (\d{4})\b")

SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
SHA1 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
MD5 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]*\d)")
DOMAIN = re.compile(r"(?<![\w@./-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MITRE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

ACTOR_SUFFIXES = ("Sandstorm", "Blizzard", "Typhoon", "Sleet", "Tempest", "Tsunami", "Hail", "Flood", "Rain",
                  "Dust", "Cyclone", "Tornado", "Lightning", "Fog", "Ember", "Spider")
ACTOR = re.compile(r"\b(Storm-\d{3,4}|DEV-\d{3,4}|[A-Z][a-z]+ (?:%s))\b" % "|".join(ACTOR_SUFFIXES))

# Domains that appear in reports as references or victim-side services, never as attacker indicators.
REFERENCE_DOMAINS = (
    "microsoft.com", "windows.net", "live.com", "office.com", "office365.com", "mitre.org", "github.io",
    "learn.microsoft.com", "w3.org", "wikipedia.org", "virustotal.com", "example.com", "example.org",
    "example.invalid", "contoso.com", "azure.com", "azurewebsites.net", "windows.com", "msdn.com", "google.com",
    "twitter.com", "x.com", "linkedin.com", "youtube.com", "schemas.microsoft.com",
)
FILE_EXTENSIONS = {"exe", "dll", "ps1", "bat", "cmd", "js", "vbs", "py", "sh", "msi", "lnk", "zip", "txt", "md",
                   "json", "xml", "png", "jpg", "doc", "docx", "xls", "xlsx", "pdf", "iso", "img", "tmp", "log",
                   "dat", "bin", "sys", "ini", "cfg", "yml", "yaml", "html", "htm", "php", "asp", "aspx", "jar"}

GENERIC_WORDS = {
    "microsoft", "threat", "intelligence", "actor", "profile", "tool", "activity", "campaign", "report", "attack",
    "attacks", "attackers", "ransomware", "malware", "backdoor", "credential", "credentials", "theft", "inside",
    "supply", "chain", "compromise", "windows", "linux", "macos", "azure", "cloud", "identity", "email", "phishing",
    "detection", "detections", "hunting", "hunts", "access", "initial", "persistence", "execution", "impact",
    "using", "leverages", "targeting", "targets", "threats", "defender", "security", "sector", "sectors", "data",
    "exfiltration", "extortion", "intrusion", "tradecraft", "exploitation", "vulnerability", "remote", "code",
    "execution", "affiliate", "operators", "operator", "group", "network", "application", "applications", "server",
    "servers", "client", "update", "updates", "known", "also", "with", "from", "that", "this", "their", "and",
    "the", "for", "new", "via", "into", "over", "across", "against", "through", "after", "before",
}

# Dual-use products and platforms that many unrelated campaigns mention: never evidence of the same family.
COMMON_TOOLS = {
    "powershell", "javascript", "typescript", "github", "onedrive", "sharepoint", "outlook", "teams", "anydesk",
    "teamviewer", "screenconnect", "rclone", "mimikatz", "psexec", "certutil", "ngrok", "azcopy", "ntdsutil",
    "esentutl", "node.js", "nodejs", "python", "chrome", "edge", "firefox", "openai", "docker", "kubernetes",
    "cobalt strike", "metasploit", "cloudflare", "telegram", "discord", "paypal", "okta", "entra", "office",
    "exchange", "defender", "sentinel", "copilot", "chatgpt", "claude", "gemini", "pypi", "npm", "winrm", "wmi",
    "aws", "gcp", "dns", "dll", "iis", "lsass", "sam", "vbscript", "wscript", "applescript", "windowshide",
    "github actions", "cloudflare tunnel", "cloudflare workers", "windefend", "login data", "my apps",
    "side-loading", "sideloading", "zero-day", "third-party", "ai-assisted", "credential-theft",
}

# Techniques, platforms and artifact names shared by many unrelated campaigns: never evidence of the same family.
TECHNIQUE_TERMS = {
    "aitm", "clickfix", "clearfake", "bec", "phaas", "maas", "raas", "dpapi", "dcsync", "kerberoasting", "rmm",
    "rdp", "rat", "php", "dprk", "north korea", "russia", "china", "iran", "seo poisoning", "fake captcha",
    "captcha-gated", "dll side-loading", "dll sideloading", "qr code phishing", "rdp tunneling", "rmm abuse",
    "hidden powershell", "ntds.dit", "rundll32", "mshta", "regsvr32", "wmic", "schtasks", "domain", "ip", "type",
    "value", "hash", "sha-256", "sha256", "sha1", "md5", "url", "indicator", "indicators", "description", "details",
    "mailitemsaccessed", "oauth", "saml", "mfa", "vpn", "edr", "ioc", "iocs", "ttp", "ttps", "cve", "cves",
}
ARTIFACT_NAME = re.compile(r"\.(exe|dll|json|lock|js|ps1|py|sh|dit|bat|cmd|vbs|lnk|zip|msi|txt|xml|yml|yaml|sys|cfg|ini)$", re.I)


# ---------------------------------------------------------------------------------------------------------------
# loading

def load_text(path: str | Path) -> str:
    """A saved MCP read_output result ({"text": "..."}), plain Markdown, or `-` for stdin (an inline read_output result
    or a hand-made excerpt piped in)."""
    if str(path) == "-":
        raw = sys.stdin.read().lstrip("\ufeff")
    else:
        raw = Path(path).read_text(encoding="utf-8-sig", errors="replace")
    try:
        wrapped = json.loads(raw)
        if isinstance(wrapped, dict) and isinstance(wrapped.get("text"), str):
            return wrapped["text"]
    except json.JSONDecodeError:
        pass
    return raw


# ---------------------------------------------------------------------------------------------------------------
# dates

def find_dates(line: str) -> list[date]:
    """Every calendar date written in a line (ISO, `Month D, YYYY`, `D Month YYYY`), in order of appearance."""
    found: list[tuple[int, date]] = []
    for m in ISO_DATE.finditer(line):
        try:
            found.append((m.start(), date(int(m.group(1)), int(m.group(2)), int(m.group(3)))))
        except ValueError:
            pass
    for m in TEXT_DATE_MDY.finditer(line):
        mon = MONTHS.get(m.group(1).lower())
        if mon:
            try:
                found.append((m.start(), date(int(m.group(3)), mon, int(m.group(2)))))
            except ValueError:
                pass
    for m in TEXT_DATE_DMY.finditer(line):
        mon = MONTHS.get(m.group(2).lower())
        if mon:
            try:
                found.append((m.start(), date(int(m.group(3)), mon, int(m.group(1)))))
            except ValueError:
                pass
    return [d for _, d in sorted(found, key=lambda x: x[0])]


CREATED_ROW = re.compile(r"\b(created|creation|initial(?:ly)? (?:publish|release|version)|first (?:publish|release)|profile created|first version|v?1\.0\b)", re.I)
CHANGELOG_HEADING = re.compile(r"^#{1,6}\s*.*(change ?log|revision|version history|update history|history)\b", re.I | re.M)


def _changelog_region(text: str) -> str:
    m = CHANGELOG_HEADING.search(text)
    if not m:
        return ""
    rest = text[m.end():]
    nxt = re.search(r"^#{1,6}\s", rest, re.M)
    return rest[: nxt.start()] if nxt else rest[:6000]


def extract_dates(text: str, max_header_bytes: int = HEADER_BYTES) -> dict:
    """Dated evidence from the report header and change log, each under the role its own line names.

    Returns {role: [{"date": ISO, "line": snippet}, ...]} using the roles
    article_published, profile_changelog_created, profile_changelog_last_update, profile_content_updated,
    catalog_created, catalog_updated, narrative_period, report_date. Unplaceable dates are not reported.
    """
    out: dict[str, list[dict]] = {}

    def add(role: str, d: date, line: str, ts: str | None = None) -> None:
        snippet = re.sub(r"\s+", " ", line).strip()[:160]
        entry = {"date": d.isoformat(), "line": snippet}
        if ts:
            entry["ts"] = ts
        out.setdefault(role, []).append(entry)

    header = text[:max_header_bytes]
    log = _changelog_region(text)
    log_lines = [ln for ln in log.splitlines() if find_dates(ln)]
    log_rows: list[tuple[date, str]] = []
    for ln in log_lines:
        ds = find_dates(ln)
        log_rows.append((ds[0], ln))
    if log_rows:
        created = [(d, ln) for d, ln in log_rows if CREATED_ROW.search(ln)]
        if created:
            d, ln = min(created, key=lambda x: x[0])
            add("profile_changelog_created", d, ln)
        elif len(log_rows) >= 1 and len(log_rows) == len({d for d, _ in log_rows}):
            # No row says "created": the oldest row of a dated change log is still the earliest record, but only
            # report it when the log has more than one entry, otherwise it is just "the last update".
            if len(log_rows) > 1:
                d, ln = min(log_rows, key=lambda x: x[0])
                add("profile_changelog_created", d, ln)
        d, ln = max(log_rows, key=lambda x: x[0])
        add("profile_changelog_last_update", d, ln)

    for ln in header.splitlines():
        if ln.lstrip().startswith("|"):
            continue  # table rows (TTP tables, change logs) are not header statements
        for start, end, d in _dates_with_pos(ln):
            role = classify_date_window(_label_window(ln, start))
            if role:
                tm = re.match(r"[T ](\d{2}):(\d{2})(?::(\d{2}))?", ln[end:end + 12])
                ts = f"{d.isoformat()}T{tm.group(1)}:{tm.group(2)}:{tm.group(3) or '00'}" if tm else None
                add(role, d, ln[max(0, start - 60): end + 20], ts)
    return out


# The words just before a date name its role. "Profile created: 2026-11-04", "catalog updatedAt 2026-10-20",
# "Profile narrative update: 2026-02-13" and "Publication date: 2026-12-10" are all label-then-date; a date with no
# such label (an activity period, a first-seen field) is not evidence of when the profile appeared.
DATE_WINDOW_RULES: list[tuple[str, re.Pattern]] = [
    ("profile_changelog_created", re.compile(r"change\s*-?\s*log\b.*\bcreat|\bhistory\b.*\bcreat", re.I)),
    ("catalog_updated", re.compile(r"catalog\b.*\bupdat|catalog\b.*\bmodif", re.I)),
    ("catalog_created", re.compile(r"catalog\b.*\b(?:creat|added|import)", re.I)),
    ("profile_content_updated", re.compile(r"(?:content|narrative|substantive)\W*(?:\w+\W+){0,2}?updat", re.I)),
    ("article_published", re.compile(r"\bpublication date\b|\bpublished(?: on| at)?\b|\bpublish date\b|\bdate published\b", re.I)),
    ("catalog_created", re.compile(r"\b(?:profile|entry|record)\s+creat|^\W*creat\w*\W*$|\bcreatedat\b", re.I)),
    ("catalog_updated", re.compile(r"^\W*(?:last\s+)?updat\w*(?:\s+at)?\W*$|\bupdatedat\b|\b(?:profile|entry|record)\s+updat", re.I)),
    ("narrative_period", re.compile(r"activity period|observed (?:from|between|since)|campaign (?:ran|active|period)|reporting period", re.I)),
    ("report_date", re.compile(r"\breport(?:\s+date|ed)?\b|\bgenerated\b|\banalysis date\b", re.I)),
]


def _dates_with_pos(line: str) -> list[tuple[int, int, date]]:
    out = []
    for m in ISO_DATE.finditer(line):
        try:
            out.append((m.start(), m.end(), date(int(m.group(1)), int(m.group(2)), int(m.group(3)))))
        except ValueError:
            pass
    for m in TEXT_DATE_MDY.finditer(line):
        mon = MONTHS.get(m.group(1).lower())
        if mon:
            try:
                out.append((m.start(), m.end(), date(int(m.group(3)), mon, int(m.group(2)))))
            except ValueError:
                pass
    for m in TEXT_DATE_DMY.finditer(line):
        mon = MONTHS.get(m.group(2).lower())
        if mon:
            try:
                out.append((m.start(), m.end(), date(int(m.group(3)), mon, int(m.group(1)))))
            except ValueError:
                pass
    return sorted(out, key=lambda x: x[0])


def _label_window(line: str, pos: int) -> str:
    """The words immediately before a date: back to the previous statement boundary (`;`, `|`, sentence end, bracket,
    another date), at most 60 characters."""
    before = line[max(0, pos - 60): pos]
    before = re.sub(r"\*+|`", "", before)
    parts = re.split(r";|\||\. |[()\[\]]|\d{4}-\d{2}-\d{2}(?:T[\d:.+Z-]*)?(?:\s*UTC)?", before)
    return parts[-1].strip()


def classify_date_window(window: str) -> str | None:
    for role, pat in DATE_WINDOW_RULES:
        if pat.search(window):
            return role
    return None


# ---------------------------------------------------------------------------------------------------------------
# IOCs, names, CVEs, MITRE

def refang(text: str) -> str:
    t = text
    t = re.sub(r"hxxp(s?)://", r"http\1://", t, flags=re.I)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", ".", t, flags=re.I)
    t = re.sub(r"\[:\]", ":", t)
    return t


def _section(text: str, heading_pat: str, min_level: int = 1) -> str:
    """Text of the first section whose heading matches heading_pat (up to the next heading of the same or higher level)."""
    m = re.search(r"^(#{%d,6})\s*[^\n]*(?:%s)[^\n]*$" % (min_level, heading_pat), text, re.I | re.M)
    if not m:
        return ""
    level = len(m.group(1))
    rest = text[m.end():]
    nxt = re.search(r"^#{1,%d}\s" % level, rest, re.M)
    return rest[: nxt.start()] if nxt else rest


def extract_iocs(text: str, *, scope: str = "indicators") -> dict[str, set[str]]:
    """IOC values. Hashes, IPs and CVEs are taken from the whole text; domains and URL hosts only from the
    indicator section (`scope="indicators"`) or from the whole text (`scope="all"`), because the rest of a report
    mentions a lot of reference domains."""
    clean = refang(text)
    iocs = {
        "sha256": {h.lower() for h in SHA256.findall(clean)},
        "sha1": {h.lower() for h in SHA1.findall(clean)},
        "md5": {h.lower() for h in MD5.findall(clean)},
        "ipv4": set(IPV4.findall(clean)),
        "domain": set(),
    }
    # an md5/sha1 hit that is actually the prefix of a longer hash is not an IOC of its own
    iocs["sha1"] = {h for h in iocs["sha1"] if not any(h in s for s in iocs["sha256"])}
    iocs["md5"] = {h for h in iocs["md5"] if not any(h in s for s in iocs["sha256"] | iocs["sha1"])}
    iocs["ipv4"] = {ip for ip in iocs["ipv4"] if not ip.startswith(("0.", "127.", "10.")) and ip != "255.255.255.255"}
    if scope == "all":
        region = clean
    elif scope == "none":
        region = ""
    else:
        region = _section(clean, r"indicators?|iocs?|indicators of compromise") or ""
    candidates = DOMAIN.findall(region) + re.findall(r"https?://([A-Za-z0-9.-]+)", region)
    for d in candidates:
        d = d.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in FILE_EXTENSIONS:
            continue
        if any(d == r or d.endswith("." + r) for r in REFERENCE_DOMAINS):
            continue
        iocs["domain"].add(d)
    return iocs


def flatten_iocs(iocs: dict[str, set[str]]) -> set[str]:
    return {v for vals in iocs.values() for v in vals}


def extract_cves(text: str) -> set[str]:
    return {c.upper() for c in CVE.findall(text)}


def extract_mitre(text: str) -> set[str]:
    return set(MITRE.findall(text))


def profile_title(text: str) -> tuple[str | None, str | None]:
    """(profile type, subject) from the first H1, e.g. "Actor Profile: Storm-9999" -> ("Actor Profile", "Storm-9999")."""
    m = re.search(r"^#\s+(.+)$", text, re.M)
    if not m:
        return None, None
    title = re.sub(r"[*_`]", "", m.group(1)).strip()
    mm = re.match(r"((?:Actor|Tool|Activity|Vulnerability|OSINT|Threat Intelligence|Threat|Technique|Malware) (?:Profile|Report|Analysis))\s*[:\-–—]\s*(.+)$", title, re.I)
    if mm:
        ptype, subject = mm.group(1), mm.group(2).strip()
        # "Threat Intelligence Report: Actor Profile: X": the inner prefix is the profile type
        inner = re.match(r"((?:Actor|Tool|Activity|Vulnerability|OSINT|Technique|Malware) Profile)\s*[:\-–—]\s*(.+)$", subject, re.I)
        return (inner.group(1), inner.group(2).strip()) if inner else (ptype, subject)
    return None, title


def normalize_url(url: str) -> str:
    u = re.sub(r"^https?://(www\.)?", "", url.strip().strip("<>()[]\"'.,;").lower())
    return re.split(r"[?#]", u)[0].rstrip("/")


def source_urls(text: str, region: int = 3000) -> set[str]:
    """Normalized URLs of the report's own source (Input URL / Source Reports header lines)."""
    out = set()
    for ln in text[:region].splitlines():
        if re.match(r"\*\*(?:input url|source reports?|source url|source)\b", ln, re.I):
            out.update(normalize_url(u) for u in re.findall(r"https?://[^\s)>\]\"']+", ln))
    return {u for u in out if "/" in u}


def dominant_names(text: str, names: list[str], *, min_mentions: int = 8, ratio: float = 2.0) -> list[str]:
    """The one name that the report is clearly about: mentioned at least `min_mentions` times and `ratio` times more
    often than the next candidate. Reports that list several tools in similar proportion have none."""
    counts = sorted(((len(re.findall(r"(?<![A-Za-z0-9])" + re.escape(n) + r"(?![A-Za-z0-9])", text, re.I)), n)
                     for n in names if not is_generic(n) and not ACTOR.fullmatch(n)), reverse=True)
    if not counts or counts[0][0] < min_mentions:
        return []
    if len(counts) == 1 or counts[0][0] >= ratio * counts[1][0]:
        return [counts[0][1]]
    return []


ALIAS_PATTERN = re.compile(r"(?:also known as|a\.?k\.?a\.?|tracked as|overlaps? with|aliases?:?|formerly (?:known as|tracked as))\s*:?\s*([^.\n;]{2,120})", re.I)


def is_distinctive(token: str) -> bool:
    """A token that can name a tool/campaign: CamelCase, a 5+ letter ACRONYM, or containing digits/dots
    (ModeloRAT, ARTEX, LiteLLM, 1.107.0-style). Hyphenated words qualify only through one of their parts."""
    if MITRE.fullmatch(token) or CVE.fullmatch(token) or ACTOR.fullmatch(token) or re.fullmatch(r"[0-9a-fA-F]{32,64}", token):
        return False
    if "-" in token:
        return any(is_distinctive(p) for p in token.split("-") if p)
    return bool(re.search(r"[a-z][A-Z]", token) or re.fullmatch(r"[A-Z]{5,}", token)
                or re.search(r"[A-Za-z].*\d|\d.*[A-Za-z]", token) or re.search(r"\w\.\w", token))


def is_generic(name: str) -> bool:
    n = name.lower().strip()
    return (n in GENERIC_WORDS or n in COMMON_TOOLS or n in TECHNIQUE_TERMS or len(n) < 3
            or bool(ARTIFACT_NAME.search(n)))


def distinctive_tokens(phrase: str, *, strict: bool = True) -> list[str]:
    """Words of a title that can identify a campaign/tool. strict=True keeps only CamelCase/ALLCAPS/digit-bearing
    tokens (titles are Title Case, so plain capitalization says nothing); strict=False keeps any non-generic word
    (used when the whole subject is short, e.g. "Tool Profile: Lantern")."""
    toks = re.findall(r"[A-Za-z0-9][A-Za-z0-9._+-]*[A-Za-z0-9]|[A-Za-z0-9]", phrase)
    out = []
    for t in toks:
        if is_generic(t) or t.lower() in MONTHS or re.fullmatch(r"\d+(\.\d+)*", t):
            continue
        if strict and not is_distinctive(t):
            continue
        out.append(t)
    return out


def extract_names(text: str, extra: list[str] | None = None) -> dict[str, list[str]]:
    """Names that identify the threat. `actors` (Microsoft actor naming) are weak dedup signals; `other` names
    (tool/malware/campaign/CVE-like identifiers taken from the title, aliases and Tools/Malware sections, plus `extra`)
    are strong ones."""
    ptype, subject = profile_title(text)
    actors = {a for a in ACTOR.findall(text[:20000])}
    other: set[str] = set()
    if subject:
        if ACTOR.search(subject):
            actors.update(ACTOR.findall(subject))
        else:
            other.update(distinctive_tokens(subject, strict=len(subject.split()) > 3))
    for m in ALIAS_PATTERN.finditer(text[:8000]):
        for part in re.split(r",| and | or |/", m.group(1)):
            part = re.sub(r"[*_`()]", "", part).strip()
            if 3 <= len(part) <= 40 and not re.match(r"(?:none|not\b|n/a|unknown|no known|nil)", part, re.I):
                actors.add(part)  # aliases name groups, not tools: a weak signal
    for heading in (r"\btools?\b|\bmalware\b|\bimplants?\b|\bfamilies\b|\btooling\b",):
        sec = _section(text, heading, min_level=2)
        for row in sec.splitlines():
            cells = [c.strip() for c in row.strip().strip("|").split("|")] if row.strip().startswith("|") else []
            if cells and not set(cells[0]) <= set("-: "):
                name = re.sub(r"[*_`]", "", cells[0]).strip()
                if 3 <= len(name) <= 40 and not is_generic(name) and not name.lower().startswith(("name", "tool", "malware")):
                    other.add(name)
        for b in re.findall(r"\*\*([^*\n]{3,40})\*\*", sec):
            if not is_generic(b):
                other.add(b.strip())
    other = {o for o in other if not is_generic(o) and not ACTOR.fullmatch(o)}
    for e in extra or []:  # explicit names are the operator's call: never filtered
        if e.strip():
            (actors if ACTOR.search(e) else other).add(e.strip())
    return {"actors": sorted(actors), "other": sorted(other, key=str.lower)}


def parse_report(text: str, *, max_header_bytes: int = HEADER_BYTES, extra_names: list[str] | None = None) -> dict:
    ptype, subject = profile_title(text)
    iocs = extract_iocs(text)
    return {
        "title": subject,
        "profileType": ptype,
        "dates": extract_dates(text, max_header_bytes),
        "iocCount": len(flatten_iocs(iocs)),
        "iocs": {k: sorted(v) for k, v in iocs.items() if v},
        "cves": sorted(extract_cves(text)),
        "mitre": sorted(extract_mitre(text)),
        "names": extract_names(text, extra_names),
        "dominantNames": dominant_names(text, extract_names(text, extra_names)["other"]),
        "sourceUrls": sorted(source_urls(text)),
    }


# ---------------------------------------------------------------------------------------------------------------
# committed campaign files (queries/threat-intelligence/**)

HEADER_FIELD = re.compile(r"^\*\*([A-Za-z ]+):\*\*\s*(.*?)\s*$")


def parse_campaign_file(path: str | Path) -> dict:
    return parse_campaign_text(Path(path).read_text(encoding="utf-8-sig", errors="replace"), str(path))


def parse_campaign_text(text: str, path: str) -> dict:
    head = {}
    title = None
    for ln in text.splitlines()[:30]:
        if title is None and ln.startswith("# "):
            title = ln[2:].strip()
        m = HEADER_FIELD.match(ln)
        if m:
            head[m.group(1).strip().lower()] = m.group(2)
    ioc_sec = _section(text, r"ioc reference|indicators?")
    # hashes/IPs from the whole file, domains only from the IOC Reference section
    whole = extract_iocs(text, scope="none")
    if ioc_sec:
        whole["domain"] = extract_iocs(ioc_sec, scope="all")["domain"]
    return {
        "path": str(path),
        "title": title or "",
        "keywords": head.get("keywords", ""),
        "source": head.get("source", ""),
        "sourceUrls": sorted({normalize_url(u) for u in re.findall(r"https?://[^\s)>\]\"']+", head.get("source", ""))} - {""}),
        "tables": head.get("tables", ""),
        "mitre": sorted(extract_mitre(head.get("mitre", ""))),
        "iocs": whole,
        "cves": sorted(extract_cves(text)),
    }


# ---------------------------------------------------------------------------------------------------------------
# CLI + selftest

def cmd_parse(args: argparse.Namespace) -> int:
    text = load_text(args.file)
    print(json.dumps(parse_report(text, max_header_bytes=args.max_header_bytes, extra_names=args.name),
                     indent=2, ensure_ascii=False))
    return 0


SAMPLE_REPORT = """# Actor Profile: Storm-9999

**Report date:** 2026-12-10
**Catalog createdAt:** 2026-12-03
**Catalog updatedAt:** 2026-12-03
Profile content update 2025-08-27

Also known as Zephyr Sandstorm and ZephyrCrew.

## Change log

| Date | Change |
|---|---|
| 2023-07-06 | Profile created |
| 2026-02-13 | Added new activity and tooling |

## Tools and malware

| Name | Description |
|---|---|
| **GlowWorm** | Python RAT |
| `lantern.exe` | loader |

## Indicators

| Type | Value |
|---|---|
| SHA-256 | aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa |
| Domain | c2-example[.]invalid |
| IP | 203.0.113.7 |

## TTPs
T1059.001, T1547.001; exploits CVE-2026-0001.
"""


def cmd_selftest(_: argparse.Namespace) -> int:
    import tempfile
    r = parse_report(SAMPLE_REPORT)
    d = r["dates"]
    assert r["profileType"] == "Actor Profile" and r["title"] == "Storm-9999", r
    assert d["catalog_created"][0]["date"] == "2026-12-03", d
    assert d["catalog_updated"][0]["date"] == "2026-12-03", d
    assert d["profile_content_updated"][0]["date"] == "2025-08-27", d
    assert d["profile_changelog_created"][0]["date"] == "2023-07-06", d
    assert d["profile_changelog_last_update"][0]["date"] == "2026-02-13", d
    assert d["report_date"][0]["date"] == "2026-12-10", d
    assert r["iocCount"] == 3 and r["iocs"]["domain"] == ["c2-example.invalid"], r["iocs"]
    assert r["cves"] == ["CVE-2026-0001"] and "T1547.001" in r["mitre"], r
    assert "Zephyr Sandstorm" in r["names"]["actors"] and "GlowWorm" in r["names"]["other"], r["names"]
    assert "Storm-9999" in r["names"]["actors"], r["names"]

    # text-style dates, no change log: nothing is guessed
    t = "# Tool Profile: Lantern\nPublished: March 4, 2026\nSome text 2026-01-01 with no role.\n"
    dt = extract_dates(t)
    assert dt.get("article_published", [{}])[0].get("date") == "2026-03-04" and "catalog_created" not in dt, dt
    assert find_dates("from 5 May 2026 to 9 June 2026") == [date(2026, 5, 5), date(2026, 6, 9)]

    # header shapes seen in saved reports (synthetic values): label-then-date statements inside longer lines
    real1 = ("# Threat Intelligence Report: Actor Profile: Storm-9999\n**Report Date:** 2026-12-17  \n"
             "**Source Reports:** Example intel profile; display title: \u201cActor Profile: Storm-9999\u201d. Selected via: exact title; "
             "1 published/latest candidate considered. Profile created: 2026-11-04T17:06:50.775+00:00; "
             "updated: 2026-11-29T18:20:58.575+00:00; contentUpdatedAt: 2026-11-04T17:06:50.775+00:00.\n"
             "Narrative reporting dates activity to September 2024; the structured `firstActive` field is 2024-10-02. "
             "These are distinct source fields, not reconciled dates.\n")
    d1 = extract_dates(real1)
    assert [x["date"] for x in d1["catalog_created"]] == ["2026-11-04"] and [x["date"] for x in d1["catalog_updated"]] == ["2026-11-29"], d1
    assert [x["date"] for x in d1["profile_content_updated"]] == ["2026-11-04"] and "article_published" not in d1, d1
    real2 = ("**Source chronology:** Profile content update: 2025-08-27; catalog updatedAt: 2026-10-20T11:45:04.034+00:00. "
             "These are different timestamps.\n")
    d2 = extract_dates(real2)
    assert [x["date"] for x in d2["profile_content_updated"]] == ["2025-08-27"] and [x["date"] for x in d2["catalog_updated"]] == ["2026-10-20"], d2
    assert "catalog_created" not in d2, d2
    real3 = ("**Source dates:** Entry created 2026-12-15 22:47 UTC; catalog createdAt 2026-12-15T22:47:22.540+00:00; "
             "updatedAt 2026-12-16T00:56:29.483+00:00. The publication-date and article-URL fields were not populated.\n")
    d3 = extract_dates(real3)
    assert [x["date"] for x in d3["catalog_created"]] == ["2026-12-15", "2026-12-15"] and [x["date"] for x in d3["catalog_updated"]] == ["2026-12-16"], d3
    assert extract_dates("**Publication date:** Not explicitly included in the retrieved article body.\n") == {}
    assert "article_published" in extract_dates("**Publication date:** 2026-12-10\n")
    # table rows are not header statements
    assert extract_dates("| 1 | Created 2026-01-01 | x |\n") == {}
    real4 = ("**Source chronology:** Profile change log records creation on 2023-07-06 and a substantive update on 2026-02-13; "
             "narrative coverage extends through February 2026. Catalog createdAt: 2026-10-20T11:45:17.443+00:00; "
             "updatedAt: 2026-12-10T02:13:47.458+00:00. These catalog timestamps are not evidence of new operations.\n")
    d4 = extract_dates(real4)
    assert [x["date"] for x in d4["profile_changelog_created"]] == ["2023-07-06"], d4
    assert [x["date"] for x in d4["profile_content_updated"]] == ["2026-02-13"], d4
    assert [x["date"] for x in d4["catalog_created"]] == ["2026-10-20"] and [x["date"] for x in d4["catalog_updated"]] == ["2026-12-10"], d4

    # a minimal excerpt (header block + sections 1, 4 and 6), as hand-saved from a small inline read_output result,
    # works in every helper, also through stdin ("-")
    excerpt = ("# Threat Intelligence Report: Tool Profile: Lanternloader\n\n**Input:** Tool Profile: Lanternloader  \n"
               "**Report Date:** 2026-12-17  \n**Source Reports:** Example profile; aliases: none listed; created 2026-12-16T23:40:26.796+00:00; "
               "updated 2026-12-16T23:41:02.100+00:00.\n\n(Excerpt saved from the report read in chat; sections 1, 4 and 6 only.)\n\n"
               "## 1. Threat Summary\n\nLanternloader is a loader.\n\n## 4. Malware and Tools\n\n| Name | Type |\n|---|---|\n| Lanternloader | loader |\n\n"
               "## 6. Indicators\n\n| Type | Value |\n|---|---|\n| SHA-256 | `" + "b" * 64 + "` |\n")
    pe = parse_report(excerpt)
    assert pe["title"] == "Lanternloader" and pe["iocCount"] == 1 and "Lanternloader" in pe["names"]["other"], pe
    assert "none listed" not in pe["names"]["actors"], pe["names"]
    assert pe["dates"]["catalog_created"][0]["ts"] == "2026-12-16T23:40:26", pe["dates"]
    import io as _io
    _stdin = sys.stdin
    sys.stdin = _io.StringIO(json.dumps({"text": excerpt}))
    try:
        assert load_text("-") == excerpt
    finally:
        sys.stdin = _stdin

    # defanged indicators and domain filtering (reference domains and file names are not IOCs)
    ioc = extract_iocs("## Indicators\nhxxps://bad-site[.]invalid/a.exe learn.microsoft.com lantern.exe 198.51.100.4\n")
    assert ioc["domain"] == {"bad-site.invalid"} and ioc["ipv4"] == {"198.51.100.4"}, ioc

    # a saved MCP result is the JSON wrapper
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "wrapped.json"
        p.write_text(json.dumps({"text": SAMPLE_REPORT}), encoding="utf-8")
        assert load_text(p) == SAMPLE_REPORT
        c = Path(td) / "campaign.md"
        c.write_text("# Storm-9999 Hunts\n\n**Keywords:** Storm-9999, GlowWorm\n**MITRE:** T1059.001\n"
                     "**Source:** Example\n\n## IOC Reference\n| SHA-256 | " + "a" * 64 + " |\n| Domain | c2-example.invalid |\n\n"
                     "## Query 1\nmentions learn.microsoft.com\n", encoding="utf-8")
        pc = parse_campaign_file(c)
        assert pc["keywords"].startswith("Storm-9999") and pc["iocs"]["sha256"] == {"a" * 64} and pc["iocs"]["domain"] == {"c2-example.invalid"}, pc
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse", help="print a compact JSON summary of a saved TI report")
    p.add_argument("file")
    p.add_argument("--max-header-bytes", type=int, default=HEADER_BYTES)
    p.add_argument("--name", action="append", help="extra tool/campaign name (repeatable)")
    p.set_defaults(fn=cmd_parse)
    s = sub.add_parser("selftest")
    s.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
