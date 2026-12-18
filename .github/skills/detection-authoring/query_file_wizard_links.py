#!/usr/bin/env python3
"""Attach prefilled Detection Wizard links to every cd_ready query in queries/ files (v2).

Usage:
    python query_file_wizard_links.py <file-or-dir> [<file-or-dir> ...]
        [--dry-run] [--refresh] [--report report.json] [--emit-json queries.json]
        [--exclude-file ids.txt] [--manifest-out manifest.json] [--check]

For every `<!-- cd-metadata -->` block that says `cd_ready: true` and is followed by a ```kql block, the script
  1. normalises the metadata (current contract, plus the two legacy shapes: name/frequency/... and cd_*),
  2. adapts the hunting KQL to custom-detection form (NRT: drop time filters, strip comments; scheduled:
     `ingestion_time() > ago(<frequency>)`; trailing `order by` / `take` removed),
  3. falls back safely (NRT -> 1H when the query is not NRT-eligible, missing schedule -> 1H) and records why,
  4. validates the rule and builds the link with wizard_link.py (no `?tid=`: committed files stay tenant-free),
  5. writes/replaces a `**Detection Wizard:**` line directly under the KQL block.

Anything that cannot be converted safely is SKIPPED and listed (never guessed). Queries that already carry a valid link
are left alone unless --refresh is given. Tokens are generated here, never typed by a model. Nothing is deployed.

IDs look like `identity/aitm_threat_detection.md#3` (file relative to queries/, 0-based cd-metadata block index).
--emit-json writes every converted query (id, schedule, final KQL, and test_kql = the same query widened to ago(30d) for a
real execution test) so it can be executed in Advanced Hunting before the
links are applied; --exclude-file takes a text file of IDs (one per line) to leave out.
Queries that already carry a valid link are skipped, so they are NOT in the emitted list (it can be empty): to emit
them for a test run without touching the file, use `--dry-run --refresh --emit-json <file>`.
--check verifies instead of writing: every cd_ready query must carry a link that decodes.
"""
from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wizard_link as wl  # noqa: E402

ROOT = next((p for p in Path(__file__).resolve().parents if (p / ".github").is_dir() and (p / "queries").is_dir()), Path.cwd())
QUERIES_DIR = ROOT / "queries"

BLOCK_RE = re.compile(r"<!-- cd-metadata\n(.*?)\n-->", re.S)
HEAD_RE = re.compile(r"^(#{2,6})\s+(.+?)\s*$", re.M)
FENCE_RE = re.compile(r"```kql\n(.*?)\n```", re.S)
LINK_PREFIX = "**Detection Wizard:**"
SCHEDULE_WINDOW = {"1H": "1h", "3H": "3h", "12H": "12h", "24H": "24h"}
LOOKBACK_HOURS = {"1H": 4, "3H": 12, "12H": 48, "24H": 24 * 30}  # platform lookback per frequency (SKILL.md)
NRT_TABLES = {
    "AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
    "DeviceImageLoadEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceInfo",
    "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents",
    "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents",
    "AuditLogs", "AWSCloudTrail", "AWSGuardDuty", "AzureActivity", "CommonSecurityLog", "GCPAuditLogs",
    "MicrosoftGraphActivityLogs", "OfficeActivity", "SecurityAlert", "SecurityEvent", "SigninLogs",
}
NRT_BAD_OPS = re.compile(r"\b(summarize|mv-expand|mv-apply|evaluate|externaldata|serialize|make-series|partition|toscalar|union|join|lookup)\b|\b(prev|next)\(")
NRT_BAD_TOSTRING = re.compile(r"tostring\(\s*(AdditionalFields|RawEventData|Properties|ModifiedProperties|\w+_d)\b")
EXTRA_TABLES = {
    "EntraIdSignInEvents", "EntraIdSpnSignInEvents", "GraphAPIAuditEvents", "OAuthAppInfo", "AgentsInfo",
    "IdentityAccountInfo", "DataSecurityEvents", "BehaviorEntities", "BehaviorInfo", "ExposureGraphNodes",
    "ExposureGraphEdges", "CloudAuditEvents", "MessageEvents", "AIAgentsInfo", "DeviceTvmSoftwareVulnerabilities",
}
PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Za-z_ ]{2,}>|\bYOUR_[A-Z_]+|\bENTITY_VALUE\b|<[a-z_]+@[a-z.]+>")


class Skip(Exception):
    """Query cannot be converted safely; message is the reason code."""


# ------------------------------------------------------------------ reference data
_TACTIC_BY_TECHNIQUE: dict[str, str] | None = None
_KNOWN_TABLES: set[str] | None = None


def tactic_for(technique: str) -> str | None:
    global _TACTIC_BY_TECHNIQUE
    if _TACTIC_BY_TECHNIQUE is None:
        _TACTIC_BY_TECHNIQUE = {}
        ref = ROOT / ".github" / "skills" / "mitre-coverage-report" / "mitre-attck-enterprise.json"
        try:
            data = json.loads(ref.read_text(encoding="utf-8"))
            for tactic, info in data["tactics"].items():
                for t in info.get("techniques", []):
                    _TACTIC_BY_TECHNIQUE.setdefault(t["id"], tactic)
        except (OSError, KeyError, json.JSONDecodeError):
            pass
    base = technique.split(".")[0]
    cat = _TACTIC_BY_TECHNIQUE.get(base)
    return cat if cat in wl.VALID_CATEGORY else None


def known_tables() -> set[str]:
    global _KNOWN_TABLES
    if _KNOWN_TABLES is None:
        _KNOWN_TABLES = set(EXTRA_TABLES) | NRT_TABLES
        ref = ROOT / ".github" / "skills" / "mitre-coverage-report" / "known-kql-tables.json"
        try:
            _KNOWN_TABLES |= set(json.loads(ref.read_text(encoding="utf-8"))["tables"])
        except (OSError, KeyError, json.JSONDecodeError):
            pass
    return _KNOWN_TABLES


# ------------------------------------------------------------------ text helpers
def plain(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[`*]", "", text)
    text = re.sub(r"\{\{|\}\}", "", text)
    return re.sub(r"\s+", " ", text).strip()


def clean_title(heading: str) -> str:
    h = re.sub(r"^(?:Query|Hunt|Detection)\s*\d+[A-Za-z]?\s*[:.\-\u2013\u2014]\s*", "", heading, flags=re.I)
    return plain(h)


def display_name(title: str) -> str:
    """Rule displayName per the naming convention: a colon is the only sub-separator (no em/en dash)."""
    parts = re.split(r"\s*[\u2013\u2014]\s*", title.strip(), maxsplit=1)
    if len(parts) == 2 and parts[0] and parts[1]:
        return f"{parts[0]}: {re.sub(r'\s*[\u2013\u2014]\s*', ', ', parts[1])}"
    return title


def query_number(heading: str) -> str | None:
    m = re.match(r"^(?:Query|Hunt|Detection)\s*(\d+[A-Za-z]?)\b", heading, flags=re.I)
    return m.group(1) if m else None


def strip_quotes(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def strip_comments(kql: str) -> str:
    """Remove // comments (whole-line and trailing), aware of string literals."""
    out: list[str] = []
    for line in kql.split("\n"):
        i, n, quote, verbatim = 0, len(line), None, False
        cut = None
        while i < n:
            c = line[i]
            if quote:
                if verbatim:
                    if c == quote:
                        if i + 1 < n and line[i + 1] == quote:
                            i += 1
                        else:
                            quote = None
                elif c == "\\":
                    i += 1
                elif c == quote:
                    quote = None
            else:
                if c in "\"'":
                    verbatim = i > 0 and line[i - 1] == "@"
                    quote = c
                elif c == "/" and i + 1 < n and line[i + 1] == "/":
                    cut = i
                    break
            i += 1
        text = line[:cut].rstrip() if cut is not None else line
        if cut is not None and not text.strip():
            continue
        out.append(text)
    return "\n".join(out)


# ------------------------------------------------------------------ metadata
def parse_meta(block: str) -> dict:
    meta: dict = {}
    key = None
    cur: dict | None = None
    for raw in block.split("\n"):
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("#"):
            continue
        item = re.match(r"^\s*-\s*(.*)$", line)
        if item and key is not None:
            body = item.group(1)
            if ":" in body and key in ("impactedAssets", "impacted_entities"):
                k, _, v = body.partition(":")
                cur = {k.strip(): strip_quotes(v)}
                meta.setdefault(key, []).append(cur)
            else:
                meta.setdefault(key, []).append(strip_quotes(body))
            continue
        if cur is not None and re.match(r"^\s{2,}\w+:", line):
            k, _, v = line.strip().partition(":")
            cur[k.strip()] = strip_quotes(v)
            continue
        m = re.match(r"^(\w+):\s*(.*)$", line)
        if not m:
            continue
        cur = None
        key, val = m.group(1), m.group(2).strip()
        if val.startswith("["):
            try:
                meta[key] = json.loads(val.replace("'", '"'))
            except json.JSONDecodeError:
                meta[key] = [strip_quotes(x) for x in val.strip("[]").split(",") if x.strip()]
            key = None
        elif val == "":
            meta[key] = []
        else:
            meta[key] = strip_quotes(val)
            if not val.startswith(("'", '"')) and " #" in val:
                meta[key] = strip_quotes(val.split(" #", 1)[0])
    return meta


def norm_schedule(meta: dict) -> tuple[str | None, str | None]:
    raw = meta.get("schedule") or meta.get("cd_frequency") or meta.get("frequency")
    if raw is None:
        return None, None
    s = str(raw).strip().upper().replace(" ", "")
    if s in ("0", "NRT", "CONTINUOUS", "REALTIME", "REAL-TIME"):
        return "0", None
    if s in ("HOURLY", "EVERYHOUR"):
        return "1H", None
    m = re.fullmatch(r"(\d+)(H|HOUR|HOURS|D|DAY|DAYS)", s)
    if not m:
        if s == "DAILY":
            return "24H", None
        return None, f"unrecognised frequency {raw!r}"
    n, unit = int(m.group(1)), m.group(2)
    hours = n * (24 if unit.startswith("D") else 1)
    pick = max((h for h in (1, 3, 12, 24) if h <= max(hours, 1)), default=1)
    note = None if pick == hours else f"frequency {raw} mapped to {pick}H"
    return f"{pick}H", note


def asset_from_column(col: str) -> dict | None:
    c = col.strip()
    table = {
        "DeviceName": ("device", "deviceName"), "DeviceId": ("device", "deviceId"),
        "AccountUpn": ("user", "accountUpn"), "AccountObjectId": ("user", "accountObjectId"),
        "AccountName": ("user", "accountName"), "AccountSid": ("user", "accountSid"),
        "InitiatingProcessAccountUpn": ("user", "initiatingProcessAccountUpn"),
        "ServicePrincipalId": ("user", "servicePrincipalId"), "AccountId": ("user", "accountId"),
        "RecipientEmailAddress": ("mailbox", "recipientEmailAddress"),
        "SenderFromAddress": ("mailbox", "senderFromAddress"),
    }
    hit = table.get(c) or table.get(c[:1].upper() + c[1:])
    return {"type": hit[0], "identifier": hit[1]} if hit else None


def infer_assets(kql: str) -> list[dict]:
    assets: list[dict] = []
    for col in ("DeviceName", "DeviceId"):
        if re.search(rf"\b{col}\b", kql):
            assets.append(asset_from_column(col))
            break
    for col in ("AccountUpn", "AccountObjectId", "AccountName", "AccountSid", "ServicePrincipalId"):
        if re.search(rf"\b{col}\b", kql):
            assets.append(asset_from_column(col))
            break
    return [a for a in assets if a]


ASSET_ALIASES = {  # identifier written in older files -> (type, wizard identifier, query column)
    "initiatingprocessaccountname": ("user", "initiatingAccountName", "InitiatingProcessAccountName"),
    "initiatingprocessaccountdomain": ("user", "initiatingAccountDomain", "InitiatingProcessAccountDomain"),
}


def clean_asset(a: dict, notes: list[str]) -> dict | None:
    typ = str(a.get("type", "")).strip().lower()
    typ = {k.lower(): k for k in wl.CLOUD_ASSETS}.get(typ, typ)  # cloud asset types are camelCase
    ident = str(a.get("identifier", "")).strip()
    alias = ASSET_ALIASES.get(ident.lower())
    if alias:
        typ, ident, col = alias
        return {"type": typ, "identifier": ident, "column": col}
    ident = ident[:1].lower() + ident[1:]
    if ident in (wl.valid_identifiers(typ) or []):
        out = {"type": typ, "identifier": ident}
        if a.get("column"):
            out["column"] = a["column"]
        return out
    notes.append(f"impacted asset {a.get('type')}/{a.get('identifier')} is not a valid wizard entity; ignored")
    return None


MDE_TABLE_RE = re.compile(r"\bDevice(?:Logon|Process|File|Network|Registry|ImageLoad|Events|Info|FileCertificate)\w*\b")
XDR_TABLE_RE = re.compile(
    r"\b(?:Email(?:Events|AttachmentInfo|UrlInfo|PostDeliveryEvents)|UrlClickEvents|CloudAppEvents|CloudAuditEvents|"
    r"Alert(?:Info|Evidence)|Identity(?:Info|LogonEvents|QueryEvents|DirectoryEvents|AccountInfo)|EntraId(?:Spn)?SignInEvents|"
    r"OAuthAppInfo|GraphAPIAuditEvents|ExposureGraph(?:Nodes|Edges)|AgentsInfo|DataSecurityEvents|Behavior(?:Info|Entities)|"
    r"Message(?:Events|PostDeliveryEvents|UrlInfo|AttachmentInfo))\b"
)


def required_missing(kql: str, cols: list[str]) -> list[str]:
    """Columns a custom detection needs but the executed query does not output (by table family)."""
    have = set(cols)
    kql = strip_comments(kql)
    if MDE_TABLE_RE.search(kql):
        need = [c for c in ("ReportId", "DeviceId") if c not in have]
        time_col = "Timestamp"
    elif XDR_TABLE_RE.search(kql):
        need = [c for c in ("ReportId",) if c not in have]
        time_col = "Timestamp"
    else:  # Sentinel / Log Analytics tables: TimeGenerated as-is, a proxy ReportId is only recommended
        need = []
        time_col = "TimeGenerated"
    if time_col == "TimeGenerated":
        if "TimeGenerated" not in have:
            need.insert(0, "TimeGenerated")
    elif "Timestamp" not in have and "TimeGenerated" not in have:
        need.insert(0, "Timestamp")
    return need


ALT_ENTITY_COLUMNS = {  # query output column (older files use many names) -> wizard identifier it can stand in for
    "device": [("Computer", "deviceName"), ("TargetComputer", "deviceName"), ("ComputerName", "deviceName"),
               ("HostName", "deviceName"), ("Hostname", "deviceName"), ("Dvc", "deviceName"),
               ("DestinationDeviceName", "destinationDeviceName"),
               ("RemoteDeviceName", "remoteDeviceName"), ("TargetDeviceName", "targetDeviceName"), ("DeviceId", "deviceId")],
    "user": [("UserPrincipalName", "accountUpn"), ("UserUpn", "accountUpn"), ("AADEmail", "accountUpn"), ("RequesterUpn", "accountUpn"), ("UPN", "accountUpn"),
             ("SenderUPN", "accountUpn"), ("Actor", "accountUpn"), ("OwnerAddedBy", "accountUpn"),
             ("CredentialChangeBy", "accountUpn"), ("InitiatedByUpn", "accountUpn"),
             ("TargetUpn", "accountUpn"), ("AccountUpn", "accountUpn"), ("AccountObjectId", "accountObjectId"),
             ("AccountName", "accountName"), ("Caller", "accountName"), ("AccountDisplayName", "accountName"),
             ("InitiatingProcessAccountName", "initiatingAccountName"),
             ("Account", "accountName"), ("SuccessfulAccount", "accountName"), ("UserName", "accountName"),
             ("UserId", "accountUpn")],
}


def remap_assets(assets: list[dict], cols: list[str], notes: list[str]) -> tuple[list[dict], set[str]]:
    """Point each asset at a column the query actually outputs. Returns (assets, columns still missing)."""
    have = set(cols)
    out: list[dict] = []
    still_missing: set[str] = set()
    for a in assets:
        want = a.get("column") or a["identifier"][:1].upper() + a["identifier"][1:]
        if want in have:
            out.append(a)
            continue
        alt = next(((c, ident) for c, ident in ALT_ENTITY_COLUMNS.get(a["type"], []) if c in have), None)
        if alt:
            col, ident = alt
            out.append({"type": a["type"], "identifier": ident, "column": col})
            notes.append(f"impacted entity remapped to output column {col}")
        else:
            out.append(a)
            still_missing.add(want)
    return out, still_missing


def resolve_assets(meta: dict, kql: str, notes: list[str]) -> list[dict]:
    assets: list[dict] = []
    for a in meta.get("impactedAssets") or []:
        if isinstance(a, str):  # legacy form: impactedAssets: ["DeviceId"]
            a = asset_from_column(a)
            if a:
                assets.append(a)
            continue
        if isinstance(a, dict) and a.get("type") and a.get("identifier"):
            ca = clean_asset(a, notes)
            if ca:
                assets.append(ca)
    if not assets and meta.get("impacted_entities"):  # legacy form: [{entity_type: User, column: UserUpn}]
        kinds = {  # legacy entity_type (lowercase) -> (asset type, identifier)
            "user": ("user", "accountUpn"), "account": ("user", "accountUpn"),
            "device": ("device", "deviceName"), "host": ("device", "deviceName"),
            "mailbox": ("mailbox", "recipientEmailAddress"),
            "cloudapplication": ("cloudApplication", "appId"), "azureresource": ("azureResource", "resourceId"),
            "amazonresource": ("amazonResource", "amazonResourceId"),
            "googlecloudresource": ("googleCloudResource", "fullResourceName"),
        }
        for e in meta["impacted_entities"]:
            if not isinstance(e, dict):
                continue
            kind = str(e.get("entity_type", "")).strip().lower()
            if kind not in kinds:
                notes.append(f"entity type {e.get('entity_type')} has no wizard equivalent; ignored")
                continue
            typ, ident = kinds[kind]
            ca = clean_asset({"type": typ, "identifier": ident, "column": e.get("column")}, notes)
            if ca:
                assets.append(ca)
    if not assets and meta.get("impacted_entity"):
        a = asset_from_column(str(meta["impacted_entity"]))
        if a:
            assets.append(a)
    if not assets and meta.get("cd_entities"):
        wanted = {str(x).lower() for x in meta["cd_entities"]}
        for a in infer_assets(kql):
            if a["type"] in wanted:
                assets.append(a)
        if "mailbox" in wanted and not any(a["type"] == "mailbox" for a in assets) and re.search(r"\bRecipientEmailAddress\b", strip_comments(kql)):
            assets.append(asset_from_column("RecipientEmailAddress"))
    if not assets:
        assets = infer_assets(kql)
        if assets:
            notes.append("impacted entity inferred from query columns")
    return assets


# ------------------------------------------------------------------ KQL adaptation
TIMESPAN_RE = re.compile(r"^(\d+(?:\.\d+)?)([smhd])$")
PRED_RE = re.compile(r"\b(?:Timestamp|TimeGenerated)\s*>=?\s*ago\(\s*([A-Za-z_]\w*|\d+(?:\.\d+)?[smhd])\s*\)")
LET_SPAN_RE = re.compile(r"(?m)^[ \t]*let\s+(\w+)\s*=\s*(?:timespan\()?(\d+(?:\.\d+)?[smhd])\)?\s*;[ \t]*(?://.*)?$\n?")


def span_hours(span: str) -> float:
    m = TIMESPAN_RE.match(span)
    n, unit = float(m.group(1)), m.group(2)
    return n * {"s": 1 / 3600, "m": 1 / 60, "h": 1, "d": 24}[unit]


def is_table(name: str) -> bool:
    return name in known_tables() or bool(re.fullmatch(r"[A-Z][A-Za-z0-9_]*_CL", name))  # custom log tables


def referenced_tables(kql: str) -> set[str]:
    code = strip_comments(kql)
    code = re.sub(r'@?"(?:[^"\\\n]|\\.)*"|@?\'(?:[^\'\\\n]|\\.)*\'', '""', code)
    return {t for t in re.findall(r"\b[A-Z][A-Za-z0-9_]{3,}\b", code) if is_table(t)}


def nrt_blockers(kql: str) -> list[str]:
    reasons: list[str] = []
    code = strip_comments(kql)
    if re.search(r"(?m)^\s*let\s", code):
        reasons.append("let statement")
    m = NRT_BAD_OPS.search(code)
    if m:
        reasons.append(f"unsupported operator {m.group(0).strip('( ')}")
    if NRT_BAD_TOSTRING.search(code):
        reasons.append("tostring() on a dynamic column")
    tables = referenced_tables(kql)
    if len(tables) != 1:
        reasons.append(f"{len(tables)} tables referenced")
    elif next(iter(tables)) not in NRT_TABLES:
        reasons.append(f"{next(iter(tables))} is not NRT-supported")
    return reasons


def drop_trailing_ops(kql: str) -> tuple[str, bool]:
    lines = kql.rstrip().split("\n")
    changed = False
    while True:
        idx = next((i for i in range(len(lines) - 1, -1, -1) if lines[i].lstrip().startswith("|")), None)
        if idx is None:
            break
        if re.match(r"^\s*\|\s*(order by|sort by|take|limit)\b", lines[idx]):
            tail = lines[idx + 1:]
            if any(t.strip() and not t.lstrip().startswith(("//", "|")) and not re.match(r"^\s", t) for t in tail):
                break
            lines = lines[:idx]
            changed = True
        else:
            break
    return "\n".join(lines).rstrip(), changed


LET_STMT_RE = re.compile(r"(?ms)^let\s+(\w+)\s*=.*?;[ \t]*(?://[^\n]*)?$")


def protect_baseline_lets(text: str) -> tuple[str, dict[str, str], list[str]]:
    """Hide `let` reference sets (used via leftanti / in (...) / toscalar) so their own windows (<= 30d) are kept, not rewritten."""
    protected: dict[str, str] = {}
    names: list[str] = []
    for m in reversed(list(LET_STMT_RE.finditer(text))):
        name, body = m.group(1), m.group(0)
        windows = re.findall(r"\bago\(\s*(\d+(?:\.\d+)?[smhd])\s*\)", body)
        if not windows or any(span_hours(w) > 30 * 24 for w in windows):
            continue
        rest = text[:m.start()] + text[m.end():]
        if re.search(rf"leftanti\s+{re.escape(name)}\b|\bin~?\s*\(\s*{re.escape(name)}\s*\)|toscalar\(\s*{re.escape(name)}\s*\)", rest):
            token = f"__KEEP{len(protected)}__"
            protected[token] = body
            names.append(name)
            text = text[:m.start()] + token + text[m.end():]
    return text, protected, names


def adapt_time(kql: str, schedule: str) -> tuple[str, list[str]]:
    """Return (cd_form_kql, notes). Raises Skip when the time logic cannot be adapted safely."""
    notes: list[str] = []
    text = kql.strip("\n")
    if PLACEHOLDER_RE.search(strip_comments(text)):
        raise Skip("placeholder values in query")
    text, protected, kept = protect_baseline_lets(text)
    if kept:
        notes.append("baseline window kept in let " + ", ".join(sorted(kept)))
    lets = {m.group(1): m.group(2) for m in LET_SPAN_RE.finditer(text)}

    preds = list(PRED_RE.finditer(text))
    windows: set[str] = set()
    for p in preds:
        arg = p.group(1)
        span = arg if TIMESPAN_RE.match(arg) else lets.get(arg)
        if span is None:
            raise Skip(f"time window variable {arg!r} is not a plain timespan")
        windows.add(span)
    if len(windows) > 1:
        raise Skip("multiple time windows (baseline or comparison logic)")

    orig_window = next(iter(windows)) if windows else None
    new_window = SCHEDULE_WINDOW.get(schedule)

    if schedule == "0":
        # remove standalone filters and conjuncts; an unremovable filter is accepted by NRT, just unnecessary
        text = re.sub(r"(?m)^[ \t]*\|\s*where\s+" + PRED_RE.pattern + r"[ \t]*(?://.*)?$\n?", "", text)
        text = re.sub(PRED_RE.pattern + r"\s+and\s+", "", text)
        text = re.sub(r"\s+and\s+" + PRED_RE.pattern, "", text)
        if orig_window:
            notes.append(f"NRT: removed time filter ago({orig_window})")
        text = strip_comments(text)
    else:
        if preds:
            text = PRED_RE.sub(f"ingestion_time() > ago({new_window})", text)
            if orig_window and span_hours(orig_window) != span_hours(new_window):
                notes.append(f"time window ago({orig_window}) -> ingestion_time() > ago({new_window})")
        else:
            lines = text.split("\n")
            first = next((i for i, ln in enumerate(lines) if ln.strip() and not ln.lstrip().startswith("//")), None)
            if first is not None and re.fullmatch(r"[A-Z][A-Za-z0-9_]+\s*", lines[first]) and is_table(lines[first].strip()):
                lines.insert(first + 1, f"| where ingestion_time() > ago({new_window})")
                text = "\n".join(lines)
                notes.append(f"no time filter in source; added ingestion_time() > ago({new_window})")
            else:
                raise Skip("no time filter and no single leading table to attach one to")
        # drop timespan variables that are no longer used
        for var in list(lets):
            if len(re.findall(rf"\b{re.escape(var)}\b", text)) == 1:
                text = re.sub(rf"(?m)^[ \t]*let\s+{re.escape(var)}\s*=\s*(?:timespan\()?\d+(?:\.\d+)?[smhd]\)?\s*;[ \t]*(?://.*)?$\n?", "", text)
        # leftover long windows cannot be served by a scheduled rule of this frequency
        allowed = LOOKBACK_HOURS[schedule]
        for m in re.finditer(r"\bago\(\s*(\d+(?:\.\d+)?[smhd])\s*\)", text):
            if span_hours(m.group(1)) > allowed:
                raise Skip(f"leftover ago({m.group(1)}) exceeds the {allowed}h lookback of a {schedule} rule")
    text, dropped = drop_trailing_ops(text)
    if dropped:
        notes.append("removed trailing order by / take")
    for token, body in protected.items():
        text = text.replace(token, body)
    text = re.sub(r"\n{3,}", "\n\n", text).strip("\n")
    return text, notes


# ------------------------------------------------------------------ per-file processing
def read_text(path: Path) -> tuple[str, bool]:
    raw = path.read_bytes().decode("utf-8")
    crlf = "\r\n" in raw
    return raw.replace("\r\n", "\n"), crlf


def write_text(path: Path, text: str, crlf: bool) -> None:
    path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))


def description_for(section: str, title: str) -> str:
    m = re.search(r"\*\*Purpose:\*\*\s*(.+?)(?:\n\s*\n|\n\*\*|\Z)", section, re.S)
    if m:
        desc = plain(m.group(1))
    else:
        para = next((p for p in re.split(r"\n\s*\n", section) if p.strip() and not p.lstrip().startswith(("<!--", "```", "**", "|", "-", ">"))), "")
        desc = plain(para)
    if not desc:
        return title
    if len(desc) > 500:
        cut = desc[:500]
        desc = (cut[: cut.rfind(". ") + 1] if ". " in cut else cut.rstrip()) or cut
    return desc


def trim_placeholders(title: str, maxn: int = 3) -> str:
    seen: list[str] = []

    def repl(m: re.Match) -> str:
        name = m.group(1)
        if name not in seen:
            if len(seen) >= maxn:
                return name
            seen.append(name)
        return m.group(0)

    return re.sub(r"\{\{(\w+)\}\}", repl, title)


def process_file(path: Path, args, exclude: set[str], annotate: dict[str, dict]) -> tuple[list[dict], list[tuple[int, int, str]]]:
    text, _ = read_text(path)
    rel = path.resolve().relative_to(QUERIES_DIR).as_posix() if QUERIES_DIR in path.resolve().parents else path.name
    heads = list(HEAD_RE.finditer(text))
    head_starts = [h.start() for h in heads]
    metas = list(BLOCK_RE.finditer(text))
    results: list[dict] = []
    edits: list[tuple[int, int, str]] = []
    for i, m in enumerate(metas):
        meta = parse_meta(m.group(1))
        if str(meta.get("cd_ready", "")).lower() != "true":
            # a query downgraded to hunting-only must not keep a stale wizard link
            limit = metas[i + 1].start() if i + 1 < len(metas) else len(text)
            fm = FENCE_RE.search(text, m.end(), limit)
            if fm and not HEAD_RE.search(text, m.end(), fm.start()):
                stale = re.match(r"\n+\*\*Detection Wizard:\*\*[^\n]*", text[fm.end():fm.end() + 20000])
                if stale:
                    edits.append((fm.end(), fm.end() + stale.end(), ""))
            continue
        entry = {"id": f"{rel}#{i}", "file": rel, "index": i, "status": "skip", "reason": None, "notes": []}
        if getattr(args, "only", None) is not None and entry["id"] not in args.only:
            continue
        results.append(entry)
        try:
            limit = metas[i + 1].start() if i + 1 < len(metas) else len(text)
            fm = FENCE_RE.search(text, m.end(), limit)
            if fm and HEAD_RE.search(text, m.end(), fm.start()):
                fm = None
            if not fm:  # some files put the cd-metadata block after the query
                prev_end = metas[i - 1].end() if i > 0 else 0
                bi = bisect.bisect_right(head_starts, m.start()) - 1
                lo = max(prev_end, heads[bi].end() if bi >= 0 else 0)
                back = list(FENCE_RE.finditer(text, lo, m.start()))
                fm = back[-1] if back else None
            if not fm:
                raise Skip("no kql block next to cd-metadata")
            hi = bisect.bisect_right(head_starts, m.start()) - 1
            head = heads[hi] if hi >= 0 else None
            heading = head.group(2) if head else ""
            title = clean_title(heading) if heading else plain(str(meta.get("title") or meta.get("name") or Path(rel).stem))
            sec_end = heads[hi + 1].start() if head and hi + 1 < len(heads) else len(text)
            section = text[head.end():sec_end] if head else text[max(0, m.start() - 600):m.start()]
            entry["title"] = title
            notes: list[str] = entry["notes"]

            # existing link?
            after = fm.end()
            ex = re.match(r"\n+(\*\*Detection Wizard:\*\*[^\n]*)", text[after:after + 20000])
            existing = None
            if ex:
                existing = (after + ex.start(1), after + ex.end(1))
                tok = wl.TOKEN_RE.search(ex.group(1))
                if tok and not args.refresh:
                    try:
                        wl.decode_token(tok.group(1))
                        entry["status"] = "existing"
                        continue
                    except wl.WizardLinkError:
                        notes.append("existing link did not decode; regenerated")
            if args.check:
                entry["status"] = "missing-link"
                entry["reason"] = "no valid Detection Wizard link"
                continue
            if entry["id"] in exclude:
                raise Skip("excluded by --exclude-file (failed validation)")

            kql = fm.group(1)
            sched, note = norm_schedule(meta)
            if note:
                notes.append(note)
            default_sched = False
            if sched is None:
                sched, default_sched = "1H", True
                notes.append("no schedule in metadata; defaulted to 1H")
            entry["schedule_original"] = sched
            if sched == "0":
                blockers = nrt_blockers(kql)
                if blockers:
                    sched = "1H"
                    notes.append("NRT not eligible (" + "; ".join(blockers) + "); scheduled hourly instead")
            cd_kql, tnotes = adapt_time(kql, sched)
            notes.extend(tnotes)

            sev_m = re.search(r"\*\*Severity:\*\*\s*([^\n]+)", section)
            sev_txt = (sev_m.group(1) if sev_m else str(meta.get("severity") or meta.get("cd_severity") or "")).lower()
            sev = next((s for s in ("informational", "high", "medium", "low") if s in sev_txt), "high" if "critical" in sev_txt else None)
            if not sev:
                sev = "medium"
                notes.append("no severity found; defaulted to medium")
            mitre_m = re.search(r"\*\*MITRE:\*\*\s*([^\n]+)", section)
            techniques = re.findall(r"T\d{4}(?:\.\d{3})?", mitre_m.group(1)) if mitre_m else []
            if not techniques:
                mm = meta.get("mitre") or meta.get("cd_mitre") or []
                techniques = re.findall(r"T\d{4}(?:\.\d{3})?", " ".join(mm) if isinstance(mm, list) else str(mm))
            category = str(meta.get("category") or "").replace(" ", "")
            if category not in wl.VALID_CATEGORY:
                category = next((c for c in (tactic_for(t) for t in techniques) if c), "")
                if category:
                    notes.append(f"category inferred from MITRE ({category})")
                else:
                    category = "SuspiciousActivity"
                    notes.append("no category/MITRE; defaulted to SuspiciousActivity")
            assets = resolve_assets(meta, cd_kql, notes)
            if not assets:
                raise Skip("no impacted entity could be determined")
            info = annotate.get(entry["id"]) or {}
            need = list(info.get("miss") or [])
            if not info.get("cols") and MDE_TABLE_RE.search(strip_comments(cd_kql)) and re.search(r"\|\s*project\b[^\n]*\bDeviceId\b", cd_kql):
                # no executed column list, but the final projection itself names DeviceId: bind device entities by ID
                for a in assets:
                    if a["type"] == "device" and a["identifier"] != "deviceId":
                        a["identifier"], a["column"] = "deviceId", "DeviceId"
                        notes.append("device entity set to deviceId (MDE table; projection includes DeviceId)")
            if info.get("cols"):
                if info.get("auto"):
                    need = required_missing(cd_kql, info["cols"])
                if "DeviceId" in info["cols"] and MDE_TABLE_RE.search(strip_comments(cd_kql)):
                    # MDE tables: DeviceId is the unique, stable device key; a name can be reused or renamed
                    for a in assets:
                        if a["type"] == "device" and a["identifier"] != "deviceId":
                            a["identifier"], a["column"] = "deviceId", "DeviceId"
                            notes.append("device entity set to deviceId (MDE table outputs DeviceId)")
                assets, unresolved = remap_assets(assets, info["cols"], notes)
                entity_cols = {a.get("column") or a["identifier"][:1].upper() + a["identifier"][1:] for a in assets}
                known_entity = {c for c, _ in ALT_ENTITY_COLUMNS["device"] + ALT_ENTITY_COLUMNS["user"]} | {"DeviceName", "DeviceId", "AccountUpn", "AccountObjectId", "AccountName", "AccountSid", "ServicePrincipalId", "ServicePrincipalName", "TargetAccountUpn", "InitiatingAccountName", "RecipientEmailAddress", "SenderFromAddress", "AccountId"}
                # drop entity columns that are now satisfied; keep Timestamp/ReportId/DeviceId and unresolved entity columns
                need = [c for c in need if c not in known_entity or c in unresolved]
                for c in sorted(unresolved):
                    if c not in need:
                        need.append(c)
            alert_title = trim_placeholders(str(meta.get("title") or title))
            rule = {
                "displayName": display_name(title),
                "title": alert_title,
                "queryText": cd_kql,
                "schedule": sched,
                "severity": sev,
                "category": category,
                "mitreTechniques": techniques,
                "description": description_for(section, title),
                "recommendedActions": str(meta.get("recommendedActions") or ""),
                "impactedAssets": assets,
                "responseActions": [],
            }
            errors, warnings = wl.validate_rule(rule)
            if errors:
                raise Skip("validation: " + "; ".join(errors)[:200])
            payload, pnotes = wl.manifest_to_payload(rule)
            url = wl.WIZARD_URL + "#customDetectionRule=" + wl.encode_payload(payload)
            if wl.decode_token(wl.extract_token(url)) != payload:
                raise Skip("round-trip mismatch")
            if len(url) > wl.MAX_URL_CHARS:
                raise Skip(f"link is {len(url):,} chars (> {wl.MAX_URL_CHARS:,})")
            for w in warnings:
                notes.append("warn: " + w)
            entry.update(status="ok", schedule=sched, url_len=len(url), kql=cd_kql, rule=rule)

            n = query_number(heading)
            label = f"Open Query {n} in the Detection Wizard" if n else "Open in the Detection Wizard"
            freq = "NRT" if sched == "0" else f"every {sched[:-1]} h"
            adapted = [x for x in notes if x.startswith(("time window", "NRT not eligible", "no schedule", "no time filter"))]
            line = f"{LINK_PREFIX} [{label}]({url}) \u2014 prefilled {freq} rule"
            if adapted:
                line += " (adapted: " + "; ".join(adapted) + ")"
            line += "; review the entities and alert text, then click Save. Nothing is deployed until you do."
            need = [c for c in need if c]
            if need:
                line += " **Before saving, add to the query's final projection: " + ", ".join(f"`{c}`" for c in need) + ".**"
                entry["needs_columns"] = need
            remapped = [x for x in notes if x.startswith("impacted entity remapped")]
            if remapped:
                line += " (entity mapped to the query's own column)"
            if existing:
                edits.append((existing[0], existing[1], line))
            else:
                edits.append((fm.end(), fm.end(), "\n\n" + line))

            # keep the schedule in the metadata block in step with the link
            current_shape = "category" in meta or "impactedAssets" in meta or "schedule" in meta
            body = m.group(1)
            new_body = body
            if (sched != entry["schedule_original"] or default_sched) and current_shape:
                if re.search(r"(?m)^schedule:", body):
                    new_body = re.sub(r"(?m)^schedule:.*$", f'schedule: "{sched}"', body)
                else:
                    new_body = re.sub(r"(?m)^(cd_ready:.*)$", lambda mm: mm.group(1) + f'\nschedule: "{sched}"', body, count=1)
            elif sched != entry["schedule_original"] and "cd_frequency" in meta:
                new_body = re.sub(r"(?m)^cd_frequency:.*$", f"cd_frequency: {sched}", body)
            if new_body != body:
                edits.append((m.start(1), m.end(1), new_body))
        except Skip as exc:
            entry["status"] = "skip"
            entry["reason"] = str(exc)
        except (wl.WizardLinkError, ValueError, KeyError) as exc:
            entry["status"] = "skip"
            entry["reason"] = f"error: {exc}"[:200]
    return results, edits


def apply_edits(text: str, edits: list[tuple[int, int, str]]) -> str:
    for start, end, repl in sorted(edits, key=lambda e: (e[0], e[1]), reverse=True):
        text = text[:start] + repl + text[end:]
    return text


def collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            files.extend(sorted(pp.rglob("*.md")))
        elif pp.is_file():
            files.append(pp)
        else:
            raise SystemExit(f"not found: {p}")
    return files


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="query file(s) or directories (recursed)")
    ap.add_argument("--dry-run", action="store_true", help="convert and report; do not modify files")
    ap.add_argument("--refresh", action="store_true", help="regenerate links that already exist and decode")
    ap.add_argument("--check", action="store_true", help="verify every cd_ready query has a decodable link (exit 2 if not)")
    ap.add_argument("--report", help="write the per-query report JSON here")
    ap.add_argument("--emit-json", help="write converted queries (id, schedule, final KQL) here for execution testing")
    ap.add_argument("--chunk", type=int, default=0, help="with --emit-json, also write chunk files <name>_000.json ... of at most this many bytes each (tool outputs are limited to ~20 KB)")
    ap.add_argument("--exclude-file", help="text file of query IDs to skip, one per line")
    ap.add_argument("--annotate-file", help="JSON list of {id, miss:[columns], cols:[output columns]} from execution testing: adds a 'add these columns before saving' note and remaps the impacted entity to a column the query actually outputs")
    ap.add_argument("--only-ids", help="JSON list (or object keys) of query IDs; process only these and leave every other link untouched")
    ap.add_argument("--manifest-out", help="write the converted rules as a Deploy-CustomDetections manifest (use temp/)")
    ap.add_argument("--cols-file", help="JSON {id: {cols:[...]}} from run_ah_columns.py (executed output columns): computes the required Timestamp/ReportId/DeviceId/entity columns per table family, maps device entities to DeviceId on Defender tables, and notes only what is still missing")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    if args.only_ids:
        _o = json.loads(Path(args.only_ids).read_text(encoding="utf-8-sig"))
        args.only = set(_o if isinstance(_o, list) else _o.keys())
    else:
        args.only = None

    exclude = set()
    if args.exclude_file:
        exclude = {ln.strip() for ln in Path(args.exclude_file).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")}

    all_results: list[dict] = []
    changed_files = 0
    annotate: dict[str, dict] = {}
    if args.annotate_file:
        for item in json.loads(Path(args.annotate_file).read_text(encoding="utf-8-sig")):
            if item.get("miss") or item.get("cols"):
                annotate[item["id"]] = {"miss": sorted(set(item.get("miss") or [])), "cols": list(item.get("cols") or [])}
    if args.cols_file:  # {id: {"cols": [...]}} from run_ah_columns.py; missing columns are computed per table family
        for qid, item in json.loads(Path(args.cols_file).read_text(encoding="utf-8-sig")).items():
            if item.get("cols"):
                annotate[qid] = {"miss": [], "cols": list(item["cols"]), "auto": True}
    for path in collect_files(args.paths):
        results, edits = process_file(path, args, exclude, annotate)
        all_results.extend(results)
        if edits and not args.dry_run and not args.check:
            text, crlf = read_text(path)
            write_text(path, apply_edits(text, edits), crlf)
            changed_files += 1

    counts: dict[str, int] = {}
    reasons: dict[str, int] = {}
    for r in all_results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        if r["status"] == "skip":
            key = re.sub(r"\d+", "N", r["reason"] or "")[:90]
            reasons[key] = reasons.get(key, 0) + 1
        if not args.quiet and r["status"] in ("skip", "missing-link"):
            print(f"SKIP {r['id']} ({r.get('title', '')[:50]}): {r['reason']}")
    fixed = sum(1 for r in all_results if r["status"] == "ok" and r["notes"])
    print(f"\nqueries cd_ready: {len(all_results)}  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())) + f"  (ok with adaptations: {fixed})")
    if reasons:
        print("skip reasons:")
        for k, v in sorted(reasons.items(), key=lambda kv: -kv[1]):
            print(f"  {v:4d}  {k}")
    if not args.dry_run and not args.check:
        print(f"files modified: {changed_files}")

    if args.report:
        slim = [{k: v for k, v in r.items() if k not in ("kql", "rule")} for r in all_results]
        Path(args.report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report).write_text(json.dumps(slim, indent=1), encoding="utf-8")
    if args.emit_json:
        Path(args.emit_json).parent.mkdir(parents=True, exist_ok=True)
        # test_kql: the detection-form query widened to the 30 days Advanced Hunting keeps, for a real execution test.
        # NRT rules carry no time filter (Advanced Hunting already looks back 30 days), so they are unchanged.
        widen = lambda kql: re.sub(r"ingestion_time\(\)\s*>\s*ago\(\s*\w+\s*\)", "ingestion_time() > ago(30d)", kql)
        emit = [{"id": r["id"], "title": r.get("title"), "schedule": r["schedule"], "kql": r["kql"], "test_kql": widen(r["kql"]),
                 "columns": [a.get("column") or a["identifier"][:1].upper() + a["identifier"][1:] for a in r["rule"]["impactedAssets"]]}
                for r in all_results if r["status"] == "ok"]
        Path(args.emit_json).write_text(json.dumps(emit), encoding="utf-8")
        skipped_existing = sum(1 for r in all_results if r["status"] == "existing")
        if skipped_existing:
            print(f"note: {skipped_existing} quer{'y' if skipped_existing == 1 else 'ies'} already carry a valid link and "
                  f"{'was' if skipped_existing == 1 else 'were'} not emitted; use --dry-run --refresh --emit-json <file> "
                  f"to emit them (nothing is written to the query file)")
        if args.chunk:
            stem = Path(args.emit_json)
            parts: list[list[dict]] = [[]]
            for item in emit:
                if parts[-1] and len(json.dumps(parts[-1] + [item])) > args.chunk:
                    parts.append([])
                parts[-1].append(item)
            for n, part_items in enumerate(parts):
                stem.with_name(f"{stem.stem}_{n:03d}{stem.suffix}").write_text(json.dumps(part_items), encoding="utf-8")
            print(f"emitted {len(parts)} chunk files (<= {args.chunk} bytes each)")
    if args.manifest_out:
        Path(args.manifest_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.manifest_out).write_text(json.dumps([r["rule"] for r in all_results if r["status"] == "ok"], indent=2), encoding="utf-8")
    if args.check:
        return 2 if counts.get("missing-link") else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
