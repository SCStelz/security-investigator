# Security Investigator Explorer (static site)

A no-build, dependency-free site (vanilla HTML/JS/CSS) that lets people explore the architecture, Agent Skills,
MCP servers, KQL query library, MITRE coverage and use cases of this project.

Status: **not published yet**. The deploy workflow (`.github/workflows/pages.yml`) is gated: it only deploys from `main` when the
repo variable `PAGES_ENABLED` is `true` and Pages is set to the GitHub Actions source.

## Publish / roll back

1. Merge to `main`. The `build` job validates the site; the `deploy` job is skipped while `PAGES_ENABLED` is unset.
2. Settings > Pages > Source: **GitHub Actions**. Settings > Environments > `github-pages`: restrict deployment branches to `main`.
3. Settings > Secrets and variables > Actions > Variables: add `PAGES_ENABLED` = `true`, then run the workflow (Actions > Pages > Run workflow).
4. Verify https://scstelz.github.io/security-investigator/, then set the repo About > Website and add the README banner link.
5. Roll back: set `PAGES_ENABLED` to `false` and unpublish in Settings > Pages.

Pull requests run the `build` job only and upload the site as a downloadable artifact for review.

## Preview locally

```powershell
# 1. Generate the catalog JSON (site/data/, gitignored) from skills/, queries/ and site/content/
python scripts/build_site_data.py

# 2. Validate links, cross-references and scan for sensitive values
python scripts/check_site.py

# 3. Serve over http (the site fetches JSON, so file:// will not work)
python -m http.server 8000 --bind 127.0.0.1 -d site
# open http://127.0.0.1:8000/
```

Re-run step 1 after adding or editing a skill or query file.

## Layout

| Path | Purpose |
|------|---------|
| `index.html`, `assets/` | The single-page app (hash routes: `#/skills`, `#/queries/<id>`, `#/mitre/T1078`, ...) |
| `content/*.json` | Hand-written content: architecture layers, use-case walkthroughs, getting-started, MCP server catalog, ATT&CK lookup |
| `data/*.json` | **Generated** by `scripts/build_site_data.py` (skills, queries, per-file KQL, MCP usage links, MITRE coverage) |

## How the generated data is built

- **Skills**: YAML frontmatter and headings of `.github/skills/**/SKILL.md`; categories and trigger phrases come from the
  Available Skills table in `.github/copilot-instructions.md`. MCP usage is inferred from tool names mentioned in each
  skill (`signals` in `content/mcp.json`).
- **Queries**: the metadata header (`Tables`, `Keywords`, `MITRE`, `Domains`, ...) and every `kql` block of `queries/**/*.md`.
  Per-file KQL is lazy-loaded from `data/queries/`.
- **Deploy to Defender**: for each KQL block the builder takes the Detection Wizard link that follows it in the query file
  (`**Detection Wizard:** [...](https://security.microsoft.com/v2/custom_detection#customDetectionRule=...)`), copying the URL
  verbatim, plus the rule schedule and any "add column X before saving" note from the same line. Links are matched by position
  (the "Open Query N" label is not unique) and live only in the lazy-loaded per-file JSON, never in the `queries.json` index.
  The button opens the wizard prefilled; the analyst reviews and clicks Save, so nothing is deployed by the site. Query files
  must keep the link line directly after the KQL block. `check_site.py` decodes every link, scans the decoded rule for local
  secrets, cross-checks it against the KQL shown beside it, and lists detection-ready queries that have no link (these get no button).
- **MITRE**: query-file `MITRE:` headers joined to `content/attack_lite.json` (regenerate with
  `python scripts/fetch_attack_lite.py`; ATT&CK data (c) The MITRE Corporation, used under the ATT&CK Terms of Use).

## Safety

Only versioned, PII-free sources are read (`.github/skills`, `.github/copilot-instructions.md`, `queries/`, `site/content`).
`reports/`, `temp/`, `config.json*`, `.env` and `.mission-control/` are never read. `scripts/check_site.py` fails if any
value from your local `config.json*` / `.env` appears in the site files, and warns about GUIDs, public IPs and e-mail
domains for manual review.
