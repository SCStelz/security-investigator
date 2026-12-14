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
         PowerShell session only, so it is never written to the shared cache and cannot leak into
         another tenant's window. Cost: one interactive sign-in per PowerShell session.
      4. The signed-in tenant is read back from Graph (/v1.0/organization) and must equal the
         expected tenant, otherwise the helper throws before any rule is created or changed.

    Dot-source it, then call Connect-TenantGraph:
        . "$PSScriptRoot\Connect-TenantGraph.ps1"
        Connect-TenantGraph -Scopes 'CustomDetection.ReadWrite.All'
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
        # Process = token kept in memory only (tenant-safe). User = shared ~/.graph cache (not recommended with several tenants).
        [ValidateSet('Process', 'CurrentUser')]
        [string]$ContextScope = 'Process'
    )

    $expected = Get-ExpectedTenantId -TenantId $TenantId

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
        Connect-MgGraph -TenantId $expected -Scopes $Scopes -ContextScope $ContextScope -NoWelcome | Out-Null
        $ctx = Get-MgContext
    }

    # Trust the tenant Graph reports, not the one we asked for.
    $org = (Invoke-MgGraphRequest -Method GET -Uri '/v1.0/organization?$select=id,displayName' -OutputType PSObject).value[0]
    if ($org.id -ne $expected) {
        throw "Wrong tenant: signed in to '$($org.displayName)' ($($org.id)) but the target is $expected. Nothing was changed. Disconnect-MgGraph and sign in with an account for the target tenant."
    }

    Write-Host "Graph tenant confirmed: $($org.displayName) ($($org.id)) as $($ctx.Account)" -ForegroundColor Green
    return $ctx
}
