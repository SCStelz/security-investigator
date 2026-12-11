# Multi-Tenant Setup Guide

Work against several Entra tenants (for example a lab, a customer, and a demo tenant) without signing MCP servers out and back in every time you switch.

> **Placeholders:** this guide uses `contoso` and `fabrikam` as tenant short names. Replace them with your own. Do not commit real tenant IDs, workspace IDs, or account names.

---

## The problem

Two separate things decide which tenant a query hits, and they are controlled in different places:

| Layer | What it controls | Where it lives | Switches by |
|-------|------------------|----------------|-------------|
| **Repo config** | Values that scripts, the Azure MCP server and `enrich_ips.py` read (`tenant_id`, `sentinel_workspace_id`, subscription) | `config.json` in the repo root | Copying `config.json.<name>` over `config.json` |
| **MCP sign-in** | Which account the hosted Sentinel, Graph and Perception MCP servers answer as | An OAuth token cache in the host's config folder | Signing in with a different account, **or using a separate host profile** |

Copying `config.json` does **not** change the MCP sign-in. The hosted Sentinel servers (`sentinel-data-mcp`, `sentinel-triage-mcp`) use whichever account is cached, so after a `config.json` switch they can still answer from the previous tenant. Always confirm the tenant before trusting results (see [Verify the active tenant](#verify-the-active-tenant)).

---

## Recommended approach: one profile per tenant

Give each tenant its own **Copilot home folder** and its own **VS Code user-data folder**, and launch each from its own desktop shortcut. Each profile then keeps its own sign-in, so you can switch by opening a different shortcut and can run several tenants side by side.

| Per-tenant item | Purpose |
|-----------------|---------|
| `~/.copilot-<tenant>/` | Used as `COPILOT_HOME`. Holds `mcp-config.json`, the MCP OAuth token cache, session history and plugins. |
| `~/.vscode-insiders-<tenant>/` | Used as `--user-data-dir`. Gives a separate VS Code instance with its own settings and account sign-ins. |
| Desktop shortcut | Sets `COPILOT_HOME` and launches VS Code against the repo. |

### Why both folders are needed

- `COPILOT_HOME` replaces the whole `~/.copilot` path, including the MCP token cache. Setting it before launch is what separates the sign-ins. See [Copilot CLI configuration directory](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- VS Code reuses an already-running window and ignores new environment variables. A separate `--user-data-dir` forces a new instance that actually receives the variable.
- Environment variables are read **once at process start**. Setting one inside a running terminal or chat session has no effect on the host that is already running.

---

## Setup

Run once per tenant. Replace `contoso` with your tenant short name and adjust the repo path.

### 1. Create the folders and copy your configuration

```powershell
$t    = 'contoso'
$repo = "$HOME\repos\security-investigator"
$home_ = "$HOME\.copilot-$t"
$ud    = "$HOME\.vscode-insiders-$t"

New-Item -ItemType Directory $home_, "$ud\User" -Force | Out-Null

# MCP server definitions (user scope)
Copy-Item "$HOME\.copilot\mcp-config.json" "$home_\mcp-config.json" -Force

# Optional: keep your editor settings and keybindings familiar
foreach ($f in 'settings.json','keybindings.json') {
  Copy-Item "$env:APPDATA\Code - Insiders\User\$f" "$ud\User\$f" -Force
}
```

> The folders are created for you by the script above, but the **`mcp-config.json` must be copied in**. A fresh `COPILOT_HOME` starts with no user MCP servers, only the built-ins.

For stable VS Code, use `Code` instead of `Code - Insiders` in the paths and the executable name.

### 2. Create the desktop shortcut

```powershell
$exe  = "$env:LOCALAPPDATA\Programs\Microsoft VS Code Insiders\Code - Insiders.exe"
$desk = [Environment]::GetFolderPath('Desktop')

$cmd = "`$env:COPILOT_HOME='$home_'; Start-Process -FilePath '$exe' -ArgumentList '--user-data-dir','$ud','$repo'"

$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$desk\VS Code Insiders - $t.lnk")
$lnk.TargetPath       = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$lnk.Arguments        = "-NoProfile -WindowStyle Hidden -Command `"$cmd`""
$lnk.IconLocation     = "$exe,0"
$lnk.WorkingDirectory = $repo
$lnk.Description      = "VS Code Insiders with COPILOT_HOME=$home_"
$lnk.Save()
```

`Start-Process` passes the environment to the new VS Code process, so the agent host inherits `COPILOT_HOME`. The PowerShell window is hidden and closes on its own.

### 3. Sign in once per profile

Open the shortcut, then:

1. Sign in to GitHub Copilot in that window.
2. Authenticate the MCP servers that use OAuth (Sentinel Data Lake, Sentinel Triage, Graph, Perception) using the **account for that tenant**. In the Copilot CLI use `/mcp`; in VS Code use **MCP: List Servers** and start each server.
3. If the browser keeps picking the wrong account, complete the sign-in in a private window or a separate browser profile.

Tokens are stored under that profile's `COPILOT_HOME`, so they persist and refresh without prompting again.

### Known limitation: GitHub Copilot sign-in is shared between profile windows

The Microsoft and MCP sign-ins are kept per profile, but the **GitHub Copilot sign-in in VS Code is not**. In testing, signing in to GitHub in one profile window caused the other profile windows to ask for a GitHub sign-in again the next time they were opened. This happened with the same GitHub account in every window and with the device-code sign-in flow (`github-authentication.preferDeviceCodeFlow`). The cause was not confirmed; the VS Code GitHub authentication log shows sessions being read from the OS keychain, which separate `--user-data-dir` folders do not isolate.

What this means in practice:

- Expect a quick **Sign in to GitHub Copilot** prompt when you switch to a different profile window. It takes a few seconds.
- Only the GitHub sign-in is affected. Your Sentinel, Graph and other MCP sign-ins, the per-tenant `config.json`, and the Microsoft accounts stay separate and are not re-prompted.
- This is still much cheaper than the alternative of signing every MCP server out and back in whenever you change tenants.
- Using the same GitHub account in every profile avoids a mismatch between windows.

---

## Pair each profile with its `config.json`

Keep one config file per tenant next to `config.json`, copied from `config.json.template`:

```
config.json.contoso
config.json.fabrikam
config.json        <- the active one (gitignored)
```

```powershell
Copy-Item config.json.contoso config.json -Force
```

`config.json` and `config.json.*` are gitignored.

#### Optional: let the agent switch `config.json` for you

Add a section like the one below to your personal `AGENTS.md` (it is gitignored in this repo, so it stays on your machine). When you name a tenant in a prompt, for example "use **contoso**" or "run this against **fabrikam**", the agent copies the matching file for you and confirms the tenant before running anything.

```markdown
## Tenant Selection — Multi-Config Shortcut

I keep one config file per tenant next to `config.json`. When I name one of these tenants
(for example "use **contoso**", "switch to **fabrikam**", or just mention the name as the
target), **activate that config before running any tenant-scoped tool** by copying the
matching file over `config.json`:

    Copy-Item config.json.<name> config.json -Force

| Name | Config file | tenant_id | sentinel_workspace_id |
|------|-------------|-----------|------------------------|
| **contoso** | `config.json.contoso` | `<contoso-tenant-id>` | `<contoso-workspace-id>` |
| **fabrikam** | `config.json.fabrikam` | `<fabrikam-tenant-id>` | `<fabrikam-workspace-id>` |

Rules:
- After copying, **confirm which tenant is now active** (state the name and tenant_id) before proceeding.
- All scripts and the Azure MCP server read `config.json`, so the copy makes the selection take effect there.
- The copy does **not** change the signed-in account of the hosted Sentinel, Graph or Perception
  MCP servers. Before trusting results, check that `list_sentinel_workspaces` and the `tenantId`
  from `ListIncidents` match the active tenant. If they do not, stop and tell me to switch profiles.
- If I haven't named a tenant and `config.json` already exists, use what is in `config.json`.
  Don't switch on your own.
- `config.json` and `config.json.*` are gitignored. Never commit them.
```

> Keep real tenant and workspace IDs only in your own gitignored `AGENTS.md` and `config.json.*` files, never in committed docs. The agent can switch the repo config this way, but it cannot change which account an already running MCP server is signed in as. Use the per-tenant profiles above for that.

### One repo or one clone per tenant?

`config.json` is a single file in the repo, and so are several other pieces of local state. Decide up front how you want to handle that, because it affects what you share across tenants and what stays separate.

**Local state that lives in the repo folder** (all gitignored):

| Item | Holds |
|------|-------|
| `config.json` | Active tenant ID, workspace ID, subscription |
| `reports/` | Generated investigation and scan reports |
| `.mission-control/` | Mission Control findings, archives, prefs, cost estimates and activity |
| `temp/` | Scratch files, enrichment output, session caches |
| `.env`, `.mcp.json` | Enrichment API tokens and the workspace MCP server list |

#### Option A: one repo, switch `config.json`

Keep a single checkout and copy the right `config.json.<tenant>` over `config.json` when you change tenants.

| Pros | Cons |
|------|------|
| One set of `reports/` and one Mission Control findings list, so everything is in one place | You must flip `config.json` every time you change windows |
| One checkout to update, customize and build (venv, MCP Apps) | Two windows on two tenants at once can overwrite each other's selection, so a query may run against the wrong tenant's settings |
| Your local query, skill and memory edits apply to every tenant | Reports and findings from all tenants mix in the same folders, so tenant separation depends on file names and your own discipline |
| Least disk space and setup | Harder to hand over, archive or delete one tenant's data |

Best when you work on one tenant at a time and want a single combined view.

#### Option B: one clone (or `git worktree`) per tenant

Give each tenant its own folder, each with its own `config.json` set once. Point that tenant's [desktop shortcut](#2-create-the-desktop-shortcut) at its folder.

| Pros | Cons |
|------|------|
| `config.json` is set once and never flipped | Reports and Mission Control findings are not shared, so there is no combined view across tenants |
| Windows can run side by side without overwriting each other | Mission Control starts empty in each clone |
| Reports, findings and `temp/` are separated per tenant, so each tenant's data is easy to review, archive or delete | Each clone needs its own `config.json`, `.env`, `.mcp.json` (or the user-scope file), Python venv and built MCP Apps |
| No chance of mixing one tenant's findings into another's | Updates (`git pull`) and local customizations must be repeated per clone |

With `git worktree`, the clones share one `.git` history, so a single fetch updates all of them. A branch can only be checked out in one worktree at a time, so give each tenant its own branch. Gitignored files such as `config.json` and `.env` are not copied automatically; use the post-checkout hook described in the [README](../README.md#post-checkout-workflow-persist-config-into-each-session) to seed them.

Best when you run tenants concurrently, or when customer or tenant data must stay separate.

> **Tip:** the README places tenant context memory under `~/.copilot/memories/`, and `COPILOT_HOME` replaces that whole folder, so with the per-tenant profiles in this guide it should already be separate per tenant (check this in your own setup). The choice above only decides how the repo-local state is handled.

---

## Verify the active tenant

Do this at the start of a session and after any switch. Compare the results to the tenant you intend.

| Check | Tool | What to look for |
|-------|------|------------------|
| Workspaces visible | `list_sentinel_workspaces` (Sentinel Data Lake) | Only the expected workspace name and ID is listed |
| Tenant of incidents | `ListIncidents` with `top: 1` (Sentinel Triage) | `tenantId` in the response matches your tenant |
| Config in use | `config.json` | `tenant_id` and `sentinel_workspace_id` match the same tenant |

If the MCP results and `config.json` disagree, the MCP sign-in is on a different account. Stop and fix the sign-in before running investigations, otherwise findings will be attributed to the wrong tenant.

---

## What does not work

| Approach | Why it fails |
|----------|--------------|
| Copying `config.json` and expecting MCP servers to follow | The hosted MCP servers use the cached account, not `config.json`. |
| Setting `COPILOT_HOME` inside a running chat or terminal | The host process already started; each tool call also runs in a child process whose environment is discarded. |
| Merging `.mcp.json` and `~/.copilot/mcp-config.json` into one file | Both use the same `mcpServers` format, but they are different scopes (project vs user). Merging does not separate sign-ins either. The deprecated `.vscode/mcp.json` uses a different `servers` format. |
| `code --profile <name>` | VS Code profiles open inside the already-running instance, so a new environment variable is not applied. |

---

## Using the Copilot CLI without VS Code

The same variable works for a standalone `copilot` session. Add wrappers to your PowerShell `$PROFILE`:

```powershell
function copilot-contoso  { $env:COPILOT_HOME = "$HOME\.copilot-contoso";  copilot @args }
function copilot-fabrikam { $env:COPILOT_HOME = "$HOME\.copilot-fabrikam"; copilot @args }
```

Each wrapper starts the CLI with that tenant's MCP configuration and token cache. Setting the variable in the wrapper affects that shell session, so open a new terminal when you want to return to the default profile.

---

## Maintenance

| Task | How |
|------|-----|
| Add an MCP server everywhere | Add it to `~/.copilot/mcp-config.json`, then copy that file into each `~/.copilot-<tenant>` folder |
| Reset one tenant's sign-in | Close that profile's windows, delete `~/.copilot-<tenant>/mcp-oauth-config`, relaunch and sign in again |
| Remove a tenant | Delete the shortcut, `~/.copilot-<tenant>`, and `~/.vscode-insiders-<tenant>` |
| Update shared extensions | Extensions are shared with your normal VS Code install, so no per-profile updates are needed |

### Security notes

- `mcp-config.json` can contain secrets such as a GitHub token for the `kql-search` server. Copying the file copies the secret into every profile folder. Prefer environment variables or input prompts over plain-text values, and rotate any token that has been exposed.
- Per-tenant folders contain cached OAuth tokens. Treat them like credentials and keep them out of backups, cloud-synced folders, and source control.
- Sign in to each tenant with an account that has only the roles that tenant requires (for example Security Reader and Log Analytics Reader).
