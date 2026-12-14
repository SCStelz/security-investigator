<#
.SYNOPSIS
    Tenant-safe Microsoft Graph sign-in for the detection-authoring skill.

.DESCRIPTION
    The Microsoft Graph PowerShell SDK keeps ONE user-wide token cache (~/.graph), so a plain
    Connect-MgGraph can silently reuse a session for whichever tenant was used last. This helper
    makes the target tenant explicit and refuses to continue on the wrong one:

      1. Expected tenant = -TenantId, otherwise tenant_id from the repo's config.json.
      2. An existing Graph context for a different tenant (or missing scopes) is disconnected.
      3. Connect-MgGraph -TenantId <expected> -ContextScope Process: the token lives in memory for this
         PowerShell process only, so it is never written to the shared cache and cannot leak into
         another tenant's window. Cost: one sign-in per PowerShell process (run list and deploy in the
         SAME pwsh session or script, not in separate pwsh calls).
      4. The signed-in tenant is read back from Graph (/v1.0/organization) and must equal the
         expected tenant, otherwise the helper throws before any rule is created or changed. The tenant
         name, ID and default domain are printed so two similarly named tenants cannot be confused.
      5. The token's scopes are compared with the requested ones and extras are reported. They come from
         consent already granted to the Microsoft Graph Command Line Tools app in the tenant (Entra returns
         every consented scope), not from the shared cache; -ContextScope does not remove them.

    Headless hosts (agent terminals, SSH, no browser window): interactive sign-in fails with
    "A window handle must be configured". Use -UseDeviceCode, or let the helper fall back to the device
    code automatically. A device code expires after about 2 minutes: the SDK then throws "Authentication
    timed out after 120 seconds" and does NOT issue a new code by itself. The helper therefore catches that
    timeout and requests a fresh code, up to -MaxDeviceCodeAttempts (default 3), printing each one. The
    sign-in output MUST stay visible: never pipe it to Out-Null.

    Dot-source it, then call Connect-TenantGraph:
        . "$PSScriptRoot\Connect-TenantGraph.ps1"
        Connect-TenantGraph -Scopes 'CustomDetection.ReadWrite.All'              # browser, falls back to device code
        Connect-TenantGraph -Scopes 'CustomDetection.ReadWrite.All' -UseDeviceCode
#>

function Get-ExpectedTenantId {
    [CmdletBinding()]
    param([string]$TenantId)

    if ($TenantId) { return $TenantId.Trim() }

    $repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..\..') -ErrorAction SilentlyContinue
    $cfgPath = if ($repoRoot) { Join-Path $repoRoot 'config.json' } else { $null }
    if ($cfgPath -and (Test-Path $cfgPath)) {
        $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json
        $id = [string]$cfg.tenant_id
        if ($id -and $id -notmatch 'YOUR' -and $id -match '^[0-9a-fA-F-]{36}$') { return $id }
    }
    throw "No tenant to connect to: pass -TenantId <guid> or set tenant_id in config.json (repo root)."
}

function Connect-TenantGraph {
    [CmdletBinding()]
    param(
        [string[]]$Scopes = @('CustomDetection.ReadWrite.All'),
        [string]$TenantId,
        # Process = token kept in memory only (tenant-safe). CurrentUser = shared ~/.graph cache (not recommended with several tenants).
        [ValidateSet('Process', 'CurrentUser')]
        [string]$ContextScope = 'Process',
        # Skip the browser and sign in with a device code (headless hosts). Also used automatically if the browser sign-in is unavailable.
        [switch]$UseDeviceCode,
        # A device code lapses after about 2 minutes and the SDK does not issue a new one; retry this many times in total.
        [ValidateRange(1, 5)]
        [int]$MaxDeviceCodeAttempts = 3
    )

    $expected = Get-ExpectedTenantId -TenantId $TenantId

    $deviceSignIn = {
        for ($attempt = 1; $attempt -le $MaxDeviceCodeAttempts; $attempt++) {
            Write-Host "ACTION REQUIRED - device code sign-in (attempt $attempt of $MaxDeviceCodeAttempts) for tenant ${expected}: open the page shown below and enter the code within about 2 minutes." -ForegroundColor Cyan
            try {
                Connect-MgGraph -TenantId $expected -Scopes $Scopes -ContextScope $ContextScope -UseDeviceCode -NoWelcome | Out-Host
                return
            }
            catch {
                if ($_.Exception.Message -match 'timed out|inactivity' -and $attempt -lt $MaxDeviceCodeAttempts) {
                    Write-Host "The device code expired before sign-in. Requesting a new code..." -ForegroundColor Yellow
                }
                elseif ($_.Exception.Message -match 'timed out|inactivity') {
                    throw "Device code sign-in timed out $MaxDeviceCodeAttempts times. Nothing was changed. Re-run when someone is ready to enter the code."
                }
                else { throw }
            }
        }
    }

    $ctx = Get-MgContext
    if ($ctx) {
        $sameTenant = ($ctx.TenantId -eq $expected)
        $hasScopes = -not ($Scopes | Where-Object { $ctx.Scopes -notcontains $_ })
        if ($sameTenant -and $hasScopes) {
            Write-Host "Reusing Graph session for tenant $expected as $($ctx.Account)" -ForegroundColor DarkGray
        }
        else {
            $why = if (-not $sameTenant) { "tenant $($ctx.TenantId) is not the target $expected" } else { 'required scopes are missing' }
            Write-Host "Existing Graph session ignored: $why. Reconnecting." -ForegroundColor Yellow
            Disconnect-MgGraph | Out-Null
            $ctx = $null
        }
    }

    if (-not $ctx) {
        Write-Host "Signing in to Microsoft Graph for tenant $expected (token kept in memory only)..." -ForegroundColor Cyan
        if ($UseDeviceCode) {
            & $deviceSignIn
        }
        else {
            try {
                Connect-MgGraph -TenantId $expected -Scopes $Scopes -ContextScope $ContextScope -NoWelcome | Out-Host
            }
            catch {
                if ($_.Exception.Message -match 'window handle|InteractiveBrowser|browser') {
                    Write-Host "Browser sign-in is not available in this host. Falling back to a device code." -ForegroundColor Yellow
                    & $deviceSignIn
                }
                else { throw }
            }
        }
        $ctx = Get-MgContext
    }

    # Trust the tenant Graph reports, not the one we asked for.
    $org = (Invoke-MgGraphRequest -Method GET -Uri '/v1.0/organization?$select=id,displayName,verifiedDomains' -OutputType PSObject).value[0]
    $domain = ($org.verifiedDomains | Where-Object { $_.isDefault } | Select-Object -First 1).name
    if (-not $domain) { $domain = ($org.verifiedDomains | Select-Object -First 1).name }
    if ($org.id -ne $expected) {
        throw "Wrong tenant: signed in to '$($org.displayName)' ($($org.id), $domain) but the target is $expected. Nothing was changed. Disconnect-MgGraph and sign in with an account for the target tenant."
    }

    Write-Host "Graph tenant confirmed: $($org.displayName) | $domain | $($org.id) | as $($ctx.Account)" -ForegroundColor Green

    # Informational: Entra returns every scope already consented for this app and user, not only the requested ones.
    $extra = @($ctx.Scopes | Where-Object { $Scopes -notcontains $_ -and $_ -notin @('openid', 'profile', 'offline_access', 'email') })
    if ($extra.Count -gt 0) {
        Write-Host "Note: the token carries $($extra.Count) scope(s) beyond the $($Scopes.Count) requested (for example $((($extra | Select-Object -First 3) -join ', '))). A new process or -ContextScope Process does not remove them: Entra includes every scope already consented to the Microsoft Graph Command Line Tools app for this user or tenant. To review or revoke them: Entra admin center > Enterprise applications > Microsoft Graph Command Line Tools > Permissions. For a least-privilege workflow, consider a dedicated app registration (Connect-MgGraph -ClientId)." -ForegroundColor Yellow
    }

    return $ctx
}
