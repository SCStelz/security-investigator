#!/usr/bin/env python3
"""Create site/content/attack_lite.json (technique id -> name + tactics) from the MITRE ATT&CK
Enterprise STIX bundle. One-off helper; build_site_data.py only needs the small output file.

Usage:
    python scripts/fetch_attack_lite.py [path/to/enterprise-attack.json]
If no path is given the bundle is downloaded from mitre-attack/attack-stix-data.

ATT&CK(R) is a registered trademark of The MITRE Corporation. Data used under the ATT&CK Terms of Use.
"""

import json
import sys
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = Path(__file__).resolve().parent.parent / "site" / "content" / "attack_lite.json"


def main() -> None:
    if len(sys.argv) > 1:
        bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=120) as resp:
            bundle = json.load(resp)

    tactics = {}
    techniques = {}
    for obj in bundle["objects"]:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        if obj["type"] == "x-mitre-tactic":
            tactics[obj["x_mitre_shortname"]] = {"id": ext["external_id"], "name": obj["name"]}
        elif obj["type"] == "attack-pattern":
            techniques[ext["external_id"]] = {
                "name": obj["name"],
                "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])],
            }

    order = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
             "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
             "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]
    result = {
        "attribution": "MITRE ATT&CK(R) Enterprise. (c) The MITRE Corporation, used under the ATT&CK Terms of Use.",
        "tactics": [{"shortname": s, **tactics[s]} for s in order if s in tactics],
        "techniques": dict(sorted(techniques.items())),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {OUT} ({len(techniques)} techniques, {len(result['tactics'])} tactics)")


if __name__ == "__main__":
    main()
