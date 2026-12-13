#!/usr/bin/env python3
"""Helper for perception-plan-posture-remediation: parse a Perception posture report, keep a history ledger, show a trend.

Nothing here calls Perception or the tenant. It only reads report files you give it and a local ledger.

Usage:
    python posture_helper.py parse <report>                          # JSON of the ranked risks (normally 10)
    python posture_helper.py ingest <report> --session <id> [--date YYYY-MM-DD] [--ledger PATH]
    python posture_helper.py trend [--ledger PATH] [--last N]        # new / persisting / recurrence view
    python posture_helper.py selftest

<report> is the verbatim prioritization_response.md, or the JSON ({"text": "..."}) file the MCP read_output
tool saves for large outputs. The ledger (default reports/perception/posture/history.jsonl, gitignored) holds
parsed fields only: no report text, no recommendation links.
"""
import argparse
import json
import os
import re
import sys

DEFAULT_LEDGER = os.path.join("reports", "perception", "posture", "history.jsonl")

# Ordered: first match wins. Keep the set small and stable so runs compare. Themes are re-derived from the stored
# titles whenever the ledger is read, so improving a pattern here also fixes runs that were ingested earlier.
THEMES = [
    ("ai-agent-owners", r"compromised.owner|agents? .*owner"),
    ("ai-agent-credentials", r"credential.* (in|inside) (ai|agent).*instruction|ai.agent.*(instruction|credential)|instructions? containing|credential-bearing|bearing instruction"),
    ("ai-agent-tools", r"prompt|tool misuse|tool use|autonomous|data.(export|transfer)|tool and data"),
    ("host-secrets", r"private key|keys? on .*server|secrets? (on|stored)|credential reuse"),
    ("aws-network", r"security.group|internet.gateway|route table|aws administration|unrestricted aws"),
    ("aws-s3", r"\bs3\b"),
    ("cloud-identity-controls", r"multi-?factor|mfa|console|weak authentication|\biam\b|root.(use|user|account)"),
    ("sql-controls", r"\bsql\b|database permission"),
    ("vulnerable-packages", r"unpatched|packages?|\bpatch|cve-"),
    ("vm-management-exposure", r"(virtual machine|vm).*(management|internet|reachable)|management.access|management surface|remote administration|\brdp\b|\bssh\b"),
    ("storage-exposure", r"storage|shared.key|blob"),
    ("repo-credentials", r"repository (token|credential)|source (control|delivery).*token|repository credential"),
    ("ai-service-exposure", r"ai.service|ai service reachab"),
    ("api-app-authentication", r"authentication (gap|control)|api operation|api management|web apps?|vault interfaces|identity gate"),
    ("kubernetes", r"kubernetes|\baks\b|node infrastructure"),
    ("delivery-pipelines", r"pipeline|delivery (connection|boundary)"),
]


def theme_of(title):
    t = title.lower()
    for name, rx in THEMES:
        if re.search(rx, t):
            return name
    return "other"


def load_text(path):
    raw = open(path, encoding="utf-8").read()
    s = raw.lstrip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict) and "text" in obj:
                return obj["text"]
        except ValueError:
            pass
    return raw


def parse_report(text):
    risks = []
    table = {}
    m = re.search(r"## Overall risk prioritization(.*?)(?=\n## \d+ - )", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            if not line.startswith("|") or "---" in line or "Priority" in line:
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 5:
                n = re.search(r"#(\d+)", cells[0])
                if n:
                    table[int(n.group(1))] = {"likelihood": cells[2].split(" - ")[0].strip(),
                                              "impact": cells[3].split(" - ")[0].strip(),
                                              "assets": cells[4]}
    for mm in re.finditer(r"^## (\d+) - (.*)$", text, re.M):
        rank, title = int(mm.group(1)), mm.group(2).strip()
        row = table.get(rank, {})
        assets = row.get("assets", "")
        assets = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", assets)  # drop links, keep names
        assets = re.sub(r"\s*[↗]", "", assets)
        risks.append({"rank": rank, "title": title, "theme": theme_of(title),
                      "likelihood": row.get("likelihood", ""), "impact": row.get("impact", ""),
                      "assets": assets[:200]})
    date = re.search(r"Report date:\s*(\d{4}-\d{2}-\d{2})", text)
    return {"reportDate": date.group(1) if date else "", "risks": risks,
            "hasCoverage": "## Coverage" in text, "count": len(risks)}


def read_ledger(path):
    out = []
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line:
                out.append(json.loads(line))
    for run in out:
        for r in run.get("risks", []):
            r["theme"] = theme_of(r.get("title", ""))
    return sorted(out, key=lambda r: (r.get("reportDate", ""), r.get("sessionId", "")))


def cmd_ingest(a):
    parsed = parse_report(load_text(a.report))
    if parsed["count"] == 0 or not parsed["hasCoverage"]:
        print("WARN: no ranked risks or no Coverage section found (%d risks); not ingested" % parsed["count"])
        return 2
    if parsed["count"] != 10:
        print("NOTE: this report ranks %d risks, not 10 (older or shorter report). Ingested anyway; a theme missing from it is weak evidence of absence." % parsed["count"])
    rec = {"sessionId": a.session, "reportDate": a.date or parsed["reportDate"], "risks": parsed["risks"]}
    if not rec["reportDate"]:
        print("ERROR: no report date; pass --date YYYY-MM-DD")
        return 2
    led = read_ledger(a.ledger)
    if any(r["sessionId"] == a.session for r in led):
        print("already in ledger: %s (%d runs total)" % (a.session[:8], len(led)))
        return 0
    os.makedirs(os.path.dirname(a.ledger) or ".", exist_ok=True)
    with open(a.ledger, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print("ingested %s (%s): %d runs total" % (a.session[:8], rec["reportDate"], len(led) + 1))
    return 0


def cmd_trend(a):
    led = read_ledger(a.ledger)
    if a.last:
        led = led[-a.last:]
    n = len(led)
    if n == 0:
        print("No runs in the ledger.")
        return 0
    print("Runs in view: %d (%s to %s)" % (n, led[0]["reportDate"], led[-1]["reportDate"]))
    for run in led:
        if len(run["risks"]) != 10:
            print("NOTE: run %s (%s) ranks only %d risks, so a theme missing from it is weak evidence of absence." % (
                run["sessionId"][:8], run["reportDate"], len(run["risks"])))
    if n == 1:
        print("MODE: single sample. The ranking is not stable run to run; do not treat it as the priority list.")
        for r in led[0]["risks"]:
            print("  #%d [%s] %s" % (r["rank"], r["theme"], r["title"]))
        return 0
    themes = {}
    for i, run in enumerate(led):
        seen = {}
        for r in run["risks"]:
            seen.setdefault(r["theme"], []).append(r["rank"])
        for th, ranks in seen.items():
            d = themes.setdefault(th, {"runs": [], "ranks": [], "first": run["reportDate"]})
            d["runs"].append(i)
            d["ranks"].append(min(ranks))
    last = n - 1
    prev = n - 2
    if n <= 3:
        print("MODE: change view (2 to 3 runs)")
        for th, d in sorted(themes.items(), key=lambda kv: -len(kv[1]["runs"])):
            status = "still present" if (last in d["runs"] and prev in d["runs"]) else (
                "new this run" if last in d["runs"] else "not seen this run")
            print("  %-26s %-16s runs %s" % (th, status, ",".join(str(x + 1) for x in d["runs"])))
        return 0
    print("MODE: trend view (4+ runs)")
    print("  %-26s %-10s %-9s %-10s %s" % ("theme", "recurrence", "best/worst", "first seen", "state"))
    for th, d in sorted(themes.items(), key=lambda kv: -len(kv[1]["runs"])):
        absent_tail = 0
        for i in range(last, -1, -1):
            if i in d["runs"]:
                break
            absent_tail += 1
        state = "present" if absent_tail == 0 else ("absent %d run(s): not yet 'resolved'" % absent_tail if absent_tail < 2
                                                    else "absent %d consecutive runs: candidate resolved, confirm with a repo check" % absent_tail)
        print("  %-26s %d of %-5d %d / %-6d %-10s %s" % (th, len(d["runs"]), n, min(d["ranks"]), max(d["ranks"]), d["first"], state))
    return 0


def selftest():
    sample = """# Posture Top Actions

Report date: 2026-12-11

### Executive Summary
x
## Overall risk prioritization

| Priority | Risk | Likelihood | Potential Impact | Critical Assets | Why Prioritized | Recommendations |
| --- | --- | --- | --- | --- | --- | --- |
| 🟡 #1 | Compromised owners can place published AI agents at risk | Low | Low - x | 7 verified AI agents; sample: A, B | y | z |
| 🟠 #2 | Internet-facing VM management access can lead to critical workload compromise | Medium | High - x | 1 verified virtual machine: [vm1 ↗](http://x) | y | z |

## 1 - Compromised owners can place published AI agents at risk
body
## 2 - Internet-facing VM management access can lead to critical workload compromise
body
## Coverage
Current coverage is based on exposure data from MDE.
"""
    p = parse_report(sample)
    assert p["reportDate"] == "2026-12-11" and p["count"] == 2 and p["hasCoverage"], p
    assert p["risks"][0]["theme"] == "ai-agent-owners", p["risks"][0]
    assert p["risks"][1]["theme"] == "vm-management-exposure", p["risks"][1]
    assert "vm1" in p["risks"][1]["assets"] and "http" not in p["risks"][1]["assets"], p["risks"][1]
    for title, th in [("Sensitive storage with public-access and network-control gaps", "storage-exposure"),
                      ("Repository credential exposure with unknown token scope", "repo-credentials"),
                      ("AI-agent instructions containing secrets or credentials", "ai-agent-credentials"),
                      ("Kubernetes API access restrictions need to be tightened", "kubernetes"),
                      ("Broad pipeline access can cross the delivery trust boundary", "delivery-pipelines"),
                      ("Cloud console users without multi-factor authentication", "cloud-identity-controls"),
                      ("Published AI agents have weak prompt-resilience controls", "ai-agent-tools"),
                      ("SSH private keys on vulnerable servers could support credential reuse", "host-secrets"),
                      ("Broad inbound security-group rules can expose AWS workloads to direct attack", "aws-network"),
                      ("Unrestricted AWS administration rules can expose attached workloads", "aws-network"),
                      ("Missing account-wide S3 guardrail leaves public-policy risk open", "aws-s3"),
                      ("AWS root-use control gap leaves an account-wide compromise path", "cloud-identity-controls"),
                      ("SQL database permissions can enable privilege abuse", "sql-controls"),
                      ("Unpatched Linux packages retain verified vulnerability conditions", "vulnerable-packages"),
                      ("Broad AI-service reachability increases the exposed interaction surface", "ai-service-exposure"),
                      ("Reachable web application lacks the recommended identity gate", "api-app-authentication"),
                      ("Public Container App needs both network and authentication controls", "api-app-authentication"),
                      ("Credential leaks through tasks", "other")]:
        assert theme_of(title) == th, (title, theme_of(title))
    print("selftest ok")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("parse"); p.add_argument("report")
    i = sub.add_parser("ingest"); i.add_argument("report"); i.add_argument("--session", required=True)
    i.add_argument("--date", default=""); i.add_argument("--ledger", default=DEFAULT_LEDGER)
    t = sub.add_parser("trend"); t.add_argument("--ledger", default=DEFAULT_LEDGER); t.add_argument("--last", type=int, default=0)
    sub.add_parser("selftest")
    a = ap.parse_args()
    if a.cmd == "parse":
        print(json.dumps(parse_report(load_text(a.report)), indent=1, ensure_ascii=False))
        return 0
    if a.cmd == "ingest":
        return cmd_ingest(a)
    if a.cmd == "trend":
        return cmd_trend(a)
    if a.cmd == "selftest":
        return selftest()
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
