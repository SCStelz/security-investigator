#!/usr/bin/env python3
"""Get the output columns of converted detection queries (from `query_file_wizard_links.py --emit-json`).

Feeds `query_file_wizard_links.py --cols-file`, which then computes the required Timestamp / ReportId /
DeviceId / entity columns per table family and maps device entities to DeviceId on Defender tables.

    python .github/skills/detection-authoring/run_ah_columns.py temp/all_q.json temp/cols.json [--only-device]

Uses the Defender (MDE) advanced-queries API with your `az login` session
(`az account get-access-token --resource https://api.securitycenter.microsoft.com`). That API resolves only
Device* tables; queries over other tables are recorded as errors, so run those with the Advanced Hunting MCP
tool (append `| getschema | project ColumnName`) and add them to the same JSON as {"<id>": {"cols": [...]}}.
Rate limit is 45 calls/min, so the script sleeps 1.5 s between calls and resumes from an existing output file.
Set PYTHONUTF8=1 on Windows. Tenant comes from config.json.
"""
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

RES = "https://api.securitycenter.microsoft.com"
MDE = re.compile(r"\bDevice(?:Logon|Process|File|Network|Registry|ImageLoad|Events|Info|FileCertificate)\w*\b")


def token(tenant: str) -> str:
    return subprocess.check_output(
        ["az", "account", "get-access-token", "--resource", RES, "--tenant", tenant, "--query", "accessToken", "-o", "tsv"],
        text=True, shell=True).strip()


def columns(tok: str, kql: str) -> list[str]:
    body = json.dumps({"Query": kql.rstrip() + "\n| getschema | project ColumnName"}).encode()
    req = urllib.request.Request(RES + "/api/advancedqueries/run", data=body, method="POST",
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return [x["ColumnName"] for x in json.load(r)["Results"]]


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    only_device = "--only-device" in sys.argv
    if len(args) != 2:
        print(__doc__)
        return 2
    src, dst = args
    tenant = json.loads(Path("config.json").read_text(encoding="utf-8"))["tenant_id"]
    items = json.loads(Path(src).read_text(encoding="utf-8"))
    if only_device:
        items = [i for i in items if MDE.search(i["kql"])]
    out = json.loads(Path(dst).read_text()) if Path(dst).exists() else {}
    tok, t0 = token(tenant), time.time()
    for n, it in enumerate(items):
        if "cols" in out.get(it["id"], {}):
            continue
        if time.time() - t0 > 2400:
            tok, t0 = token(tenant), time.time()
        for _ in range(4):
            try:
                out[it["id"]] = {"cols": columns(tok, it["kql"])}
                break
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    time.sleep(30)
                    continue
                out[it["id"]] = {"error": f"{e.code} {e.read().decode()[:300]}"}
                break
            except Exception as e:  # noqa: BLE001
                out[it["id"]] = {"error": str(e)[:300]}
                break
        time.sleep(1.5)
        if n % 20 == 0:
            Path(dst).write_text(json.dumps(out))
            print(f"{n}/{len(items)}", flush=True)
    Path(dst).write_text(json.dumps(out))
    print("done", len(out), "errors", sum("error" in v for v in out.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
