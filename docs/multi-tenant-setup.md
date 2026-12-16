# Multi-Tenant Setup Guide

Work against several Entra tenants (for example a lab, a customer, and a demo tenant) without signing MCP servers out and back in every time you switch.

> **Placeholders:** this guide uses `contoso` and `fabrikam` as tenant short names. Replace them with your own. Do not commit real tenant IDs, workspace IDs, or account names.

---

## The problem

Two separate things decide which tenant a query hits, and they are controlled in different places. A third, the Azure CLI sign-in, is behind the Azure MCP server:

| Layer | What it controls | Where it lives | Switches by |
|-------|------------------|----------------|-------------|
| **Repo config** | Values that scripts, the Azure MCP server and `enrich_ips.py` read (`tenant_id`, `sentinel_workspace_id`, subscription) | `config.json` in the repo root | Copying `config.json.<name>` over `config.json` |
| **MCP sign-in** | Which account the hosted Sentinel, Graph and Perception MCP servers answer as | An OAuth token cache in the host's config folder | Signing in with a different account, **or using a separate host profile** |
| **Azure CLI sign-in** | Which account the Azure MCP server and `az` commands run as, and which subscriptions they see | The Azure CLI config folder (`~/.azure`, or `AZURE_CONFIG_DIR`) | `az login` with a different account, **or using a separate `AZURE_CONFIG_DIR`** |

Copying `config.json` does **not** change either sign-in. The hosted Sentinel servers (`sentinel-data-mcp`, `sentinel-triage-mcp`) use whichever account is cached, and the Azure MCP server uses whichever account the Azure CLI is signed in as, so after a `config.json` switch they can still answer from the previous tenant. Always confirm the tenant before trusting results (see [Verify the active tenant](#verify-the-active-tenant)).

A third question is how your windows share the repo folder, and with it `config.json`, reports and findings. See [Choosing a layout](#choosing-a-layout).

---

## Recommended approach: one profile per tenant

Give each tenant its own **Copilot home folder**, its own **VS Code user-data folder** and its own **Azure CLI config folder**, and launch each from its own desktop shortcut. Each profile then keeps its own sign-ins, so you can switch by opening a different shortcut and can run several tenants side by side.

| Per-tenant item | Purpose |
|-----------------|---------|
| `~/.copilot-<tenant>/` | Used as `COPILOT_HOME`. Holds `mcp-config.json`, the MCP OAuth token cache, session history and plugins. |
| `~/.vscode-insiders-<tenant>/` | Used as `--user-data-dir`. Gives a separate VS Code instance with its own settings and account sign-ins. |
| `~/.azure-<tenant>/` | Used as `AZURE_CONFIG_DIR`. Holds the Azure CLI sign-in and subscription list that the Azure MCP server and `az` commands use. |
| Desktop shortcut | Sets `COPILOT_HOME` and `AZURE_CONFIG_DIR`, and launches VS Code against the repo. |

### Why separate folders are needed

- `COPILOT_HOME` replaces the whole `~/.copilot` path, including the MCP token cache. Setting it before launch is what separates the sign-ins. See [Copilot CLI configuration directory](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- `AZURE_CONFIG_DIR` tells the Azure CLI where to keep its sign-in and subscription list instead of `~/.azure`. The Azure MCP server uses the Azure CLI sign-in, so it follows this variable. See [Azure CLI configuration](https://learn.microsoft.com/cli/azure/azure-cli-configuration).
- VS Code reuses an already-running window and ignores new environment variables. A separate `--user-data-dir` forces a new instance that actually receives the variables.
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
$az    = "$HOME\.azure-$t"

New-Item -ItemType Directory $home_, "$ud\User", $az -Force | Out-Null

# MCP server definitions (user scope)
Copy-Item "$HOME\.copilot\mcp-config.json" "$home_\mcp-config.json" -Force

# Optional: keep your editor settings and keybindings familiar
foreach ($f in 'settings.json','keybindings.json') {
  Copy-Item "$env:APPDATA\Code - Insiders\User\$f" "$ud\User\$f" -Force
}
```

> The folders are created for you by the script above, but the **`mcp-config.json` must be copied in**. A fresh `COPILOT_HOME` starts with no user MCP servers, only the built-ins. Leave the new `~/.azure-<tenant>` folder **empty**: do not copy your existing `~/.azure` into it, because that would copy another tenant's cached sign-in.

> **Graph MCP needs a client ID per tenant.** The Graph server signs in through your own single-tenant Entra app registration (see [README, Graph MCP](../README.md#2-graph-mcp-microsofts-mcp-server-for-it-admins)), so a copied `mcp-config.json` still carries the other tenant's `oauthClientId`. After copying, open `~/.copilot-<tenant>/mcp-config.json` and set `Graph-mcp-server` > `oauthClientId` to the client ID of that tenant's app registration.

For stable VS Code, use `Code` instead of `Code - Insiders` in the paths and the executable name.

### 2. Create the desktop shortcut

```powershell
$exe  = "$env:LOCALAPPDATA\Programs\Microsoft VS Code Insiders\Code - Insiders.exe"
$desk = [Environment]::GetFolderPath('Desktop')

$cmd = "`$env:COPILOT_HOME='$home_'; `$env:AZURE_CONFIG_DIR='$az'; Start-Process -FilePath '$exe' -ArgumentList '--user-data-dir','$ud','$repo'"

$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$desk\VS Code Insiders - $t.lnk")
$lnk.TargetPath       = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$lnk.Arguments        = "-NoProfile -WindowStyle Hidden -Command `"$cmd`""
$lnk.IconLocation     = "$exe,0"
$lnk.WorkingDirectory = $repo
$lnk.Description      = "VS Code Insiders with COPILOT_HOME=$home_ and AZURE_CONFIG_DIR=$az"
$lnk.Save()
```

`Start-Process` passes the environment to the new VS Code process, so the agent host, its terminals and the Azure MCP server inherit `COPILOT_HOME` and `AZURE_CONFIG_DIR`. The PowerShell window is hidden and closes on its own.

> Running several tenants side by side? Set `$repo` to that tenant's own worktree folder instead of the shared checkout. See [One folder per tenant with git worktrees](#one-folder-per-tenant-with-git-worktrees).

### 3. Sign in once per profile

Open the shortcut, then:

1. Sign in to GitHub Copilot in that window.
2. Authenticate the MCP servers that use OAuth (Sentinel Data Lake, Sentinel Triage, Graph, Perception) using the **account for that tenant**. In the Copilot CLI use `/mcp`; in VS Code use **MCP: List Servers** and start each server.
3. If the browser keeps picking the wrong account, complete the sign-in in a private window or a separate browser profile.

Tokens are stored under that profile's `COPILOT_HOME`, so they persist and refresh without prompting again.

For the **Azure CLI** (which the Azure MCP server uses), open a terminal **in that profile's VS Code window** and sign in with the account for that tenant:

```powershell
az login --tenant <tenant-id>
az account show --query "{tenant:tenantId, subscription:name}"
```

Because the shortcut set `AZURE_CONFIG_DIR`, this sign-in is saved in `~/.azure-<tenant>` and is not visible to the other profiles. Run it once per profile.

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

### Switch tenants from Mission Control

The [Mission Control](../README.md#️-mission-control-canvas-extension) canvas does the `config.json` copy for you, and keeps the tenant files tidy.

| Control | What it does |
|---------|--------------|
| **Tenant dropdown** (top right) | Lists your `config.json.<name>` files and marks the active one. Picking another copies it over `config.json`. Any hand edits you made to `config.json` are first written back to its own `config.json.<name>`, so nothing is lost. If investigations are running or queued you get a confirmation first. |
| **🗂️ Tenant configs** (next to the dropdown) | A window to view, edit and save each `config.json.<name>` file. The active tenant is listed first and selected when the window opens. JSON is validated as you type, and **Save & switch** saves and activates in one step. The live `config.json` is shown read-only. |
| **+ Add** (in the Tenant configs window) | Creates a new `config.json.<name>` from `config.json.template`. It never overwrites an existing file. A tenant whose `tenant_id` is still the `YOUR_…` placeholder is marked **Needs setup** and can't be switched to until you fill it in. |

Notes:

- **API keys belong in `.env`.** The token fields in `config.json.<name>` are only a fallback; see the comment at the top of `config.json.template`.
- **The header follows `config.json`.** If another window (or you, by hand) changes `config.json`, the dropdown and findings update on their own within a few seconds, with no refresh.
- **Each investigation shows its tenant** as a small pill in the running and recent-runs list, so you can tell which tenant a run belongs to when several are going at once.
- **Autopilot stops** if you switch tenants, because a follow-up chain should not cross tenants.
- The switch only changes the repo's `config.json`. Like the manual copy, it does **not** change the signed-in account of the hosted Sentinel, Graph or Perception MCP servers, or of the Azure CLI. Use the per-tenant profiles above (`COPILOT_HOME` and `AZURE_CONFIG_DIR`) for that.
- **Windows that share one folder share one `config.json`.** Switching in one window switches the other. To run two tenants side by side without flipping, give each its own folder; see [One folder per tenant with git worktrees](#one-folder-per-tenant-with-git-worktrees).

### Keep findings separate per tenant

By default every Mission Control finding goes into one shared list. To keep each tenant's findings apart, turn on **Settings → Record → Separate findings by tenant**.

- **On:** each tenant gets its own findings and archives, stored under `.mission-control/tenants/<tenant_id>/`. The Findings tab shows the active tenant and follows a switch.
- **A run is filed under the tenant it started in**, even if you switch (or another window switches) before the agent records the result.
- **Scope picker** (Findings tab): **All tenants** shows every tenant's findings, live and archived, read-only and labelled by tenant.
- **Cost history stays shared** across tenants.
- **Turning it off** goes back to the single shared list. Tenant folders are kept on disk.

**Findings recorded before you turned it on** stay in the original shared list, shown as **Legacy (unassigned)** in the scope picker. To move them, use **Settings → Record → Assign to <tenant>**. Findings that already carry a tenant stamp go to that tenant, and the rest go to the active tenant. A backup copy is saved first in `.mission-control/legacy-backup-<date>/`.

> The extension in **each** VS Code window needs to be reloaded after an update. A window still running the old code ignores this setting and writes to the shared list, where the finding shows up as Legacy. Reload extensions, then use **Assign** to move it.

### Optional: let the agent switch `config.json` for you

If you'd rather switch by naming a tenant in chat, add a section like the one below to your personal `AGENTS.md` (it is gitignored in this repo, so it stays on your machine). When you name a tenant in a prompt, for example "use **contoso**" or "run this against **fabrikam**", the agent copies the matching file for you and confirms the tenant before running anything.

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
  MCP servers, or of the Azure CLI. Before trusting results, check that `list_sentinel_workspaces`
  and the `tenantId` from `ListIncidents` match the active tenant. If they do not, stop and tell
  me to switch profiles.
- If I haven't named a tenant and `config.json` already exists, use what is in `config.json`.
  Don't switch on your own.
- `config.json` and `config.json.*` are gitignored. Never commit them.
```

> Keep real tenant and workspace IDs only in your own gitignored `AGENTS.md` and `config.json.*` files, never in committed docs. The agent can switch the repo config this way, but it cannot change which account an already running MCP server is signed in as. Use the per-tenant profiles above for that.

## One folder per tenant with git worktrees

This is the recommended way to run **several tenants side by side**, for example one VS Code window on `contoso` and another on `fabrikam` at the same time.

### Why a separate folder helps

`config.json` is one file in the repo folder, and every tool reads it. Two windows on the same folder share it, so switching tenants in one window switches the other. Giving each tenant its own folder gives it its own `config.json`, set once and never flipped.

### What a worktree is

A [`git worktree`](https://git-scm.com/docs/git-worktree) is an extra working folder for the **same repository**.

- It holds its own checkout of the **tracked** files (skills, queries, the Mission Control extension). That is a normal-sized copy of the working files.
- It **shares the git history** with the original folder, so there is no second clone to fetch or keep in sync.
- It does **not** contain gitignored files (`config.json*`, `.env`, `AGENTS.md`, `.mission-control/`, `temp/`). You link or copy those in once, as below.
- A branch can be checked out in only one worktree at a time, so create the worktree **detached** at `main`.

### Layout

```
repos\
  security-investigator\            <- original checkout, keeps the shared data
    .mission-control\               <- findings, tenant ledgers, prefs, activity (shared)
  security-investigator-contoso\    <- worktree: config.json = contoso
    .mission-control\  ──junction──> ..\security-investigator\.mission-control
  security-investigator-fabrikam\   <- worktree: config.json = fabrikam
    .mission-control\  ──junction──> ..\security-investigator\.mission-control
```

Because `.mission-control` is shared, both windows write to the same findings store and the same live "running investigations" list. With [Separate findings by tenant](#keep-findings-separate-per-tenant) on, each tenant still gets its own findings, and each window shows both windows' running investigations, labelled by tenant.

### Create a worktree for a tenant

Run once per tenant from the original folder. Replace `contoso` and the path.

```powershell
$t    = 'contoso'
$main = "$HOME\repos\security-investigator"   # the original checkout
$wt   = "$main-$t"                            # sibling folder for this tenant

Set-Location $main

# 0. Pre-checks: the tenant file must exist and the folder must not.
if (-not (Test-Path "$main\config.json.$t")) { throw "config.json.$t not found" }
if (Test-Path $wt) { throw "$wt already exists" }

# 1. Create the worktree, detached at main.
git worktree add --detach $wt main

# 2. Share runtime data with the original folder (junction; no admin needed).
New-Item -ItemType Directory "$main\.mission-control" -Force | Out-Null
New-Item -ItemType Junction -Path "$wt\.mission-control" -Target "$main\.mission-control" | Out-Null

# 3. Copy the gitignored files a worktree does not get.
foreach ($f in '.env', 'AGENTS.md') {
  if (Test-Path "$main\$f") { Copy-Item "$main\$f" $wt }
}
Get-ChildItem "$main\config.json.*" | Where-Object Name -ne 'config.json.template' |
  Copy-Item -Destination $wt

# 4. Activate the tenant in THIS worktree only.
Copy-Item "$wt\config.json.$t" "$wt\config.json" -Force
```

Check it:

```powershell
git worktree list                            # shows the new folder, detached HEAD
(Get-Item "$wt\.mission-control").LinkType   # Junction
(Get-Content "$wt\config.json" -Raw | ConvertFrom-Json).tenant_id   # the tenant you expect
```

### Point the tenant's shortcut at the worktree

Reuse the [desktop shortcut](#2-create-the-desktop-shortcut) from the setup steps, but set `$repo` to the worktree folder (`$wt` above) before you create it. For an existing shortcut, change the folder in its arguments and the working directory:

```powershell
$lnkPath = "$([Environment]::GetFolderPath('Desktop'))\VS Code Insiders - $t.lnk"
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($lnkPath)
$lnk.Arguments        = $lnk.Arguments.Replace("'$main'", "'$wt'")
$lnk.WorkingDirectory = $wt
$lnk.Save()
```

The first time each profile opens its worktree, trust the folder and reload extensions.

### What is shared and what is separate

| Item | In a worktree |
|------|---------------|
| Git history and branches | Shared with the original folder |
| Skills, queries, extension code (tracked files) | Separate checkout; update it as below |
| `.mission-control/` (findings, tenant ledgers, prefs, running list) | Shared through the junction |
| `config.json` | Separate, set once per worktree |
| `config.json.<name>` files | Separate **copies**. Edit them in one folder only, or copy changes across |
| `.env`, `AGENTS.md` | Separate copies |
| `reports/` | Separate (see the note below) |
| `temp/` | Separate |

> **Reports are separate, not linked.** `reports/` contains tracked example files, so a worktree already has its own `reports` folder and it can't be replaced with a junction. Each window saves reports in its own worktree, and finding links point there. A report written in one worktree will **not open** from the other window's canvas (the canvas only reads files inside its own folder). This matters mainly in the **All tenants** view.

### Keep a worktree up to date

After you commit or pull in the original folder, bring each worktree to the same commit and reload the extension in that window:

```powershell
git -C $wt checkout --detach main
```

If a worktree has local edits to the same tracked files, commit or stash them first. To change tracked files from a worktree, create a branch there first (`git switch -c my-change`), because a detached HEAD can't hold commits you want to keep.

### Remove a worktree

Remove the junction first, so the shared data is never touched, then the worktree:

```powershell
cmd /c rmdir "$wt\.mission-control"     # removes only the link, not its target
git worktree remove --force $wt         # --force because ignored files are present
```

Then delete the tenant's shortcut and profile folders as listed under [Maintenance](#maintenance).

---

## Choosing a layout

`config.json` is a single file in the repo, and so are several other pieces of local state. Decide up front how you want to handle that, because it affects what you share across tenants and what stays separate.

**Local state that lives in the repo folder** (all gitignored unless noted):

| Item | Holds |
|------|-------|
| `config.json` | Active tenant ID, workspace ID, subscription |
| `reports/` | Generated investigation and scan reports (also holds some tracked example files) |
| `.mission-control/` | Mission Control findings, archives, prefs, cost estimates and activity |
| `temp/` | Scratch files, enrichment output, session caches |
| `.env`, `.mcp.json` | Enrichment API tokens and the workspace MCP server list |

### Option A: one folder, switch `config.json`

Keep a single checkout and switch tenants from the Mission Control dropdown (or copy the right `config.json.<tenant>` over `config.json`).

| Pros | Cons |
|------|------|
| One set of `reports/` and one findings store, so everything is in one place | Every window on the folder shares one active tenant, so you flip it whenever you change windows |
| One checkout to update, customize and build (venv, MCP Apps) | Two windows on two tenants at once can overwrite each other's selection, so a tool may read the wrong tenant's settings |
| Your local query, skill and memory edits apply to every tenant | Reports from all tenants mix in the same folder, so separation depends on file names |
| Least disk space and setup | Harder to hand over, archive or delete one tenant's data |

Best when you work on one tenant at a time. Turn on [Separate findings by tenant](#keep-findings-separate-per-tenant) to keep the findings apart.

### Option B: one worktree per tenant (recommended for side by side)

Follow [One folder per tenant with git worktrees](#one-folder-per-tenant-with-git-worktrees).

| Pros | Cons |
|------|------|
| `config.json` is set once per tenant and never flipped | Reports and `temp/` are separate per worktree, so a report from one window doesn't open in another |
| Windows run side by side without overwriting each other | `config.json.<name>` files, `.env` and `AGENTS.md` are copies you keep in step |
| Findings, tenant ledgers and the running list stay shared through the junction | Tracked-file updates must be applied to each worktree |
| One git history, one fetch | Each worktree needs its own folder trust and extension reload |

Best when you run tenants concurrently.

### Option C: one full clone per tenant

Give each tenant its own clone, each with its own `config.json`, and point its shortcut at that folder.

| Pros | Cons |
|------|------|
| Complete separation of every file, including reports and findings | No shared history or findings, so every update (`git pull`) and customization is repeated per clone |
| Easy to hand over, archive or delete one tenant's data | Each clone needs its own `config.json`, `.env`, `.mcp.json`, Python venv and built MCP Apps |
| No chance of one tenant's data landing in another's folder | Mission Control starts empty in each clone and there is no combined view |

Best when customer or tenant data must stay strictly separate.

> **Tip:** the README places tenant context memory under `~/.copilot/memories/`, and `COPILOT_HOME` replaces that whole folder, so with the per-tenant profiles in this guide it should already be separate per tenant (check this in your own setup). The choice above only decides how the repo-local state is handled.

---

## Verify the active tenant

Do this at the start of a session and after any switch. Compare the results to the tenant you intend.

| Check | Tool | What to look for |
|-------|------|------------------|
| Workspaces visible | `list_sentinel_workspaces` (Sentinel Data Lake) | Only the expected workspace name and ID is listed |
| Tenant of incidents | `ListIncidents` with `top: 1` (Sentinel Triage) | `tenantId` in the response matches your tenant |
| Azure sign-in | `az account show` in that window's terminal, or an Azure MCP subscription list | The tenant and subscription match your tenant |
| Config in use | `config.json` | `tenant_id` and `sentinel_workspace_id` match the same tenant |

If the MCP results and `config.json` disagree, the MCP sign-in is on a different account. Stop and fix the sign-in before running investigations, otherwise findings will be attributed to the wrong tenant. If only the Azure results disagree, run `az login --tenant <tenant-id>` in that window's terminal.

---

## What does not work

| Approach | Why it fails |
|----------|--------------|
| Copying `config.json` and expecting MCP servers to follow | The hosted MCP servers use the cached account, and the Azure MCP server uses the Azure CLI sign-in, not `config.json`. |
| Setting `COPILOT_HOME` or `AZURE_CONFIG_DIR` inside a running chat or terminal | The host process already started; each tool call also runs in a child process whose environment is discarded. |
| Running `az login` to change tenant while every window shares `~/.azure` | The Azure CLI sign-in is shared, so it switches the Azure MCP server in every window. Give each profile its own `AZURE_CONFIG_DIR`. |
| Merging `.mcp.json` and `~/.copilot/mcp-config.json` into one file | Both use the same `mcpServers` format, but they are different scopes (project vs user). Merging does not separate sign-ins either. The deprecated `.vscode/mcp.json` uses a different `servers` format. |
| `code --profile <name>` | VS Code profiles open inside the already-running instance, so a new environment variable is not applied. |
| Two windows on the **same folder** at different tenants | They share one `config.json`, so switching in one switches the other. Use [one worktree per tenant](#one-folder-per-tenant-with-git-worktrees). |
| Linking `reports/` between worktrees with a junction | `reports/` contains tracked example files, so each worktree already has its own folder. Keep the reports separate. |

---

## Using the Copilot CLI without VS Code

The same variable works for a standalone `copilot` session. Add wrappers to your PowerShell `$PROFILE`:

```powershell
function copilot-contoso  { $env:COPILOT_HOME = "$HOME\.copilot-contoso";  $env:AZURE_CONFIG_DIR = "$HOME\.azure-contoso";  copilot @args }
function copilot-fabrikam { $env:COPILOT_HOME = "$HOME\.copilot-fabrikam"; $env:AZURE_CONFIG_DIR = "$HOME\.azure-fabrikam"; copilot @args }
```

Each wrapper starts the CLI with that tenant's MCP configuration, token cache and Azure CLI sign-in. Setting the variables in the wrapper affects that shell session, so open a new terminal when you want to return to the default profile.

---

## Maintenance

| Task | How |
|------|-----|
| Add an MCP server everywhere | Add it to `~/.copilot/mcp-config.json`, then copy that file into each `~/.copilot-<tenant>` folder. After copying, edit the Graph `oauthClientId` in each copy: it is per tenant |
| Reset one tenant's sign-in | Close that profile's windows, delete `~/.copilot-<tenant>/mcp-oauth-config`, relaunch and sign in again. For the Azure CLI, run `az logout` in that window's terminal (or delete `~/.azure-<tenant>`) and `az login` again |
| Remove a tenant | Delete the shortcut, `~/.copilot-<tenant>`, `~/.vscode-insiders-<tenant>` and `~/.azure-<tenant>`. If it has a worktree, [remove that too](#remove-a-worktree) |
| Update shared extensions | Extensions are shared with your normal VS Code install, so no per-profile updates are needed |
| Update the repo in worktrees | Commit or pull in the original folder, then run `git -C <worktree> checkout --detach main` for each worktree and reload extensions in that window |

### Security notes

- `mcp-config.json` can contain secrets such as a GitHub token for the `kql-search` server. Copying the file copies the secret into every profile folder. Prefer environment variables or input prompts over plain-text values, and rotate any token that has been exposed.
- Per-tenant folders (including `~/.azure-<tenant>`, which holds Azure CLI tokens) contain cached OAuth tokens. Treat them like credentials and keep them out of backups, cloud-synced folders, and source control.
- Sign in to each tenant with an account that has only the roles that tenant requires (for example Security Reader and Log Analytics Reader).
