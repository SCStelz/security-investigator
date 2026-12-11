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

`config.json` and `config.json.*` are gitignored. If you document tenant selection in `AGENTS.md` (for example, "when I say *contoso*, copy `config.json.contoso` over `config.json`"), the agent can perform the copy for you and then confirm the tenant before running tenant-scoped tools.

> **Caveat when running profiles side by side:** `config.json` is a single shared file in the repo. Two windows on two tenants can overwrite each other's selection. Either switch it deliberately whenever you change windows, or keep a separate clone or `git worktree` of the repo per tenant so each has its own `config.json`.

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
| Merging `.vscode/mcp.json`, `.mcp.json` and `~/.copilot/mcp-config.json` into one file | The formats differ (`servers` with comments and `${workspaceFolder}` for VS Code; strict-JSON `mcpServers` for the Copilot app and CLI). Merging does not separate sign-ins either. |
| `code --profile <name>` | VS Code profiles open inside the already-running instance, so a new environment variable is not applied. |

---

## Other option: pin the tenant with a header (untested here)

The [README](../README.md#mcp-config-for-the-app) documents an `x-mcp-client-tenant-id` header you can add to `sentinel-data-mcp`, `sentinel-triage-mcp` and `Graph-mcp-server` entries in `mcp-config.json`. It is intended for accounts that can reach several tenants (guest/B2B or CSP). This guide's profile approach has not been combined with or compared against it, so test it in your environment and confirm with the [verification checks](#verify-the-active-tenant) before relying on it.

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
