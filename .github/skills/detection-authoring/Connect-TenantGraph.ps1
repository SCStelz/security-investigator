<#
.SYNOPSIS
    Tenant-safe Microsoft Graph sign-in for the detection-authoring skill.

.DESCRIPTION
    The Microsoft Graph PowerShell SDK keeps ONE user-wide token cache (~/.graph), so a plain
    Connect-MgGraph can silently reuse a session for whichever tenant was used last. This helper
    makes the target tenant explicit and refuses to continue on the wrong one:

      1. Expected tenant = -TenantId, otherwise tenant_id from the repo's config.json.
      2. An existing Graph context for a different tenant (or missing scopes) is disconnected.
      3. Sign-in keeps the token in memory for this PowerShell process only (never the shared cache), so it
         cannot leak into another tenant's window. Run list and deploy in the SAME pwsh session or script.
      4. The signed-in tenant is read back from Graph (/v1.0/organization) and must equal the
         expected tenant, otherwise the helper throws before any rule is created or changed. The tenant
         name, ID and default domain are printed so two similarly named tenants cannot be confused.
      5. The token's scopes are compared with the requested ones and extras are reported. They come from
         consent already granted to the Microsoft Graph Command Line Tools app in the tenant (Entra returns
         every consented scope), not from the shared cache.

    Sign-in methods
      - Browser (default): Connect-MgGraph interactive, token in memory (-ContextScope Process).
      - Device code (-UseDeviceCode, and the automatic fallback in hosts with no browser window, which fail
        with "A window handle must be configured"): the helper runs the OAuth device-code flow itself
        instead of the SDK's, because the SDK gives up after 120 seconds while Microsoft's code is valid for
        15 minutes. It prints the code and URL FIRST, copies the code to the clipboard and opens the sign-in
        page in the default browser (skip both with -NoLaunch), then polls until the code is used or expires
        (a fresh code is requested up to -MaxDeviceCodeAttempts times), and passes the token to
        Connect-MgGraph -AccessToken. The token is not refreshed: re-run the sign-in for a session longer
        than about an hour.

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

function Get-OAuthErrorCode {
    param($ErrorRecord)
    try {
        $body = $ErrorRecord.ErrorDetails.Message
        if (-not $body) {
            $stream = $ErrorRecord.Exception.Response.GetResponseStream()
            $body = (New-Object IO.StreamReader($stream)).ReadToEnd()
        }
        return [string](($body | ConvertFrom-Json).error)
    }
    catch { return '' }
}

# Runs the OAuth device-code flow and returns an access token. Prints the code before anything else.
function Get-DeviceCodeAccessToken {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string[]]$Scopes,
        [switch]$NoLaunch
    )

    # Public client of "Microsoft Graph Command Line Tools" (the Graph PowerShell SDK app).
    $clientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
    $authority = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0"
    $scopeText = (@($Scopes | ForEach-Object { "https://graph.microsoft.com/$_" }) + @('offline_access')) -join ' '
    $dc = Invoke-RestMethod -Method Post -Uri "$authority/devicecode" -ContentType 'application/x-www-form-urlencoded' `
        -Body @{ client_id = $clientId; scope = $scopeText }

    $minutes = [math]::Max(1, [int]($dc.expires_in / 60))
    Write-Host ""
    Write-Host "================ ACTION REQUIRED: SIGN IN TO MICROSOFT GRAPH ================" -ForegroundColor Cyan
    Write-Host "  Tenant : $TenantId" -ForegroundColor Cyan
    Write-Host "  Open   : $($dc.verification_uri)" -ForegroundColor Cyan
    Write-Host "  Code   : $($dc.user_code)" -ForegroundColor Yellow
    Write-Host "  Valid  : about $minutes minutes. Use an account that belongs to this tenant." -ForegroundColor Cyan
    if (-not $NoLaunch) {
        $done = @()
        try { Set-Clipboard -Value $dc.user_code; $done += 'code copied to the clipboard' } catch { }
        try { Start-Process $dc.verification_uri; $done += 'sign-in page opened in your default browser' } catch { }
        if ($done) { Write-Host "  Also   : $($done -join '; ') (use -NoLaunch to skip)." -ForegroundColor DarkGray }
    }
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host ""

    $deadline = (Get-Date).AddSeconds([int]$dc.expires_in)
    $interval = [int]$dc.interval
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        try {
            $tok = Invoke-RestMethod -Method Post -Uri "$authority/token" -ContentType 'application/x-www-form-urlencoded' `
                -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $clientId; device_code = $dc.device_code }
            return $tok.access_token
        }
        catch {
            switch (Get-OAuthErrorCode $_) {
                'authorization_pending' { }
                'slow_down' { $interval += 5 }
                'expired_token' { throw 'DEVICE_CODE_EXPIRED' }
                'authorization_declined' { throw 'Sign-in was declined. Nothing was changed.' }
                default { throw }
            }
        }
    }
    throw 'DEVICE_CODE_EXPIRED'
}

function Connect-TenantGraph {
    [CmdletBinding()]
    param(
        [string[]]$Scopes = @('CustomDetection.ReadWrite.All'),
        [string]$TenantId,
        # Process = token kept in memory only (tenant-safe). CurrentUser = shared ~/.graph cache (not recommended with several tenants). Browser sign-in only.
        [ValidateSet('Process', 'CurrentUser')]
        [string]$ContextScope = 'Process',
        # Skip the browser and sign in with a device code (headless hosts). Also used automatically if the browser sign-in is unavailable.
        [switch]$UseDeviceCode,
        # Do not copy the device code to the clipboard or open the sign-in page in the default browser.
        [switch]$NoLaunch,
        # A device code is valid for about 15 minutes; if it lapses, request a new one up to this many times in total.
        [ValidateRange(1, 5)]
        [int]$MaxDeviceCodeAttempts = 3
    )

    $expected = Get-ExpectedTenantId -TenantId $TenantId

    $deviceSignIn = {
        for ($attempt = 1; $attempt -le $MaxDeviceCodeAttempts; $attempt++) {
            try {
                $token = Get-DeviceCodeAccessToken -TenantId $expected -Scopes $Scopes -NoLaunch:$NoLaunch
                Connect-MgGraph -AccessToken (ConvertTo-SecureString $token -AsPlainText -Force) -NoWelcome | Out-Null
                return
            }
            catch {
                if ($_.Exception.Message -ne 'DEVICE_CODE_EXPIRED') { throw }
                if ($attempt -lt $MaxDeviceCodeAttempts) {
                    Write-Host "The device code expired before sign-in. Requesting a new code (attempt $($attempt + 1) of $MaxDeviceCodeAttempts)..." -ForegroundColor Yellow
                }
                else {
                    throw "Device code sign-in expired $MaxDeviceCodeAttempts times. Nothing was changed. Re-run when someone is ready to sign in."
                }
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
