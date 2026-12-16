<#
.SYNOPSIS
    Deploy custom detection rules to Microsoft Defender XDR via the Graph API.

.DESCRIPTION
    Reads a JSON manifest of detection rule definitions and creates them as
    custom detection rules using Invoke-MgGraphRequest (POST /beta/security/rules/detectionRules).

    Supports dry-run mode, duplicate checking (default: skip existing), and post-creation verification.
    Manifest supports dynamic alert titles ({{ColumnName}} syntax) and recommended actions.
    Impacted assets: device, user and mailbox (impactedAssets + entityMappings), plus the cloud types
    azureResource, amazonResource, googleCloudResource and cloudApplication (entityMappings only).
    Response actions are always set to empty — automated response actions are prohibited.

.PARAMETER ManifestPath
    Path to a JSON file containing an array of detection rule definitions.

.PARAMETER QueryFile
    Alternative to -ManifestPath: a query file under queries/ (for example
    queries\threat-intelligence\2026-10\litellm_1_107_0_privcollect_supply_chain.md). In one step the
    script builds a manifest from the file's cd_ready cd-metadata blocks (query_file_wizard_links.py
    --dry-run --refresh --manifest-out; the .md file is not modified), pre-flights it
    (wizard_link.py validate, stops on any failure), lists what was skipped and why, then continues
    with the normal sign-in and deploy or dry-run flow. The converted KQL is NOT executed here: test it in
    Advanced Hunting first if it has not been run recently.

.PARAMETER OnlyIndex
    With -QueryFile: deploy only these rules, numbered 1..N in the order the script prints them.

.PARAMETER PreflightOnly
    Offline step with no Graph sign-in: builds the manifest (with -QueryFile), validates every rule, writes the
    test queries (temp\<file>_tests.json) and stops. Run it before testing so the only sign-in of the whole job is
    the one at deploy time.

.PARAMETER VerifyOnly
    Read-only check of rules that were already deployed: finds each manifest rule in the tenant by displayName and
    compares the saved rule with what the manifest or query file generates (display name, schedule, enabled, query
    text, severity, impactedAssets, entity mappings when returned). Creates nothing; uses the read-only scope.

.PARAMETER DryRun
    List rules to deploy without creating them. Shows status (New/Exists), schedule, and severity for each rule.

.PARAMETER Schema
    Graph payload shape. `Legacy` (default) sends isEnabled, schedule.period and responseActions, which are documented
    as deprecated but still accepted. `Current` sends status and schedule.frequency (ISO 8601), the documented
    replacements; NRT is sent as PT0S, which Learn does not document, so treat `Current` as a test. Read-back
    (-VerifyOnly and the post-create check) accepts either shape.

.PARAMETER Force
    Deploy rules even if a rule with the same displayName already exists.
    Without -Force, existing rules are skipped automatically to prevent 409 errors.

.PARAMETER TenantId
    Target tenant GUID. Defaults to tenant_id in config.json. The script signs in with
    Connect-TenantGraph.ps1 (in-memory token, tenant verified against Graph) and aborts before any
    change if the signed-in tenant is not this one.

.EXAMPLE
    .\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json -DryRun
    .\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json
    .\Deploy-CustomDetections.ps1 -ManifestPath .\temp\4799_4702.json -Force
    .\Deploy-CustomDetections.ps1 -QueryFile .\queries\threat-intelligence\2026-10\litellm_1_107_0_privcollect_supply_chain.md -DryRun
    .\Deploy-CustomDetections.ps1 -QueryFile .\queries\threat-intelligence\2026-10\litellm_1_107_0_privcollect_supply_chain.md -OnlyIndex 1,3
#>

[CmdletBinding(DefaultParameterSetName = 'Manifest')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Manifest')]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$ManifestPath,

    [Parameter(Mandatory, ParameterSetName = 'QueryFile')]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$QueryFile,

    [Parameter(ParameterSetName = 'QueryFile')]
    [int[]]$OnlyIndex,

    [switch]$DryRun,

    # No sign-in at all: build the manifest (with -QueryFile), validate every rule offline and write the test queries, then stop.
    # Use this before testing so the only Graph sign-in of the whole job is the one at deploy time.
    [switch]$PreflightOnly,

    # Read-only: do not create anything; read back the rules that already exist in the tenant (matched by displayName)
    # and compare them with what this manifest or query file would generate. Uses the read-only scope.
    [switch]$VerifyOnly,

    [switch]$Force,

    # Graph payload shape. 'Legacy' (default) sends the fields proven to work: isEnabled, schedule.period, responseActions.
    # 'Current' sends the fields Learn documents as their replacements (status, schedule.frequency as an ISO 8601 duration,
    # no responseActions). The legacy fields are documented as deprecated, with removal dated 2026-10-01. 'Current' is for
    # testing: NRT is sent as frequency PT0S, which Learn does not document. Read-back accepts either shape.
    [ValidateSet('Legacy', 'Current')]
    [string]$Schema = 'Legacy',

    # Target tenant GUID. Defaults to tenant_id in config.json; deployment aborts if Graph signs in to a different tenant.
    [string]$TenantId,

    # Sign in with a device code instead of the browser (headless hosts). Falls back automatically if no browser window is available.
    [switch]$UseDeviceCode,

    # With a device code: do not copy it to the clipboard or open the sign-in page in the default browser.
    [switch]$NoLaunch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── Helpers ──────────────────────────────────────────────────────────────────

function Connect-GraphIfNeeded {
    . (Join-Path $PSScriptRoot 'Connect-TenantGraph.ps1')
    # Least privilege: a dry run or verify-only run only reads rules, so it asks for the read-only scope.
    $scope = if ($DryRun -or $VerifyOnly) { 'CustomDetection.Read.All' } else { 'CustomDetection.ReadWrite.All' }
    Connect-TenantGraph -Scopes $scope -TenantId $TenantId -UseDeviceCode:$UseDeviceCode -NoLaunch:$NoLaunch | Out-Null
}

function Get-ExistingRules {
    $response = Invoke-MgGraphRequest -Method GET `
        -Uri "/beta/security/rules/detectionRules" -OutputType PSObject
    return $response.value
}

function Build-RuleBody {
    param([PSCustomObject]$Rule)

    # NRT rules fail at enable time on ingestion_time() (400 "Runtime scalar function provider not found").
    # A rule created disabled passes, so the failure would only surface later. Reject here, as wizard_link.py does.
    if ([string]$Rule.schedule -eq '0' -and [string]$Rule.queryText -match 'ingestion_time\s*\(') {
        throw "NRT rules cannot use ingestion_time(): the API rejects it when the rule is enabled. Remove it (NRT needs no time filter) or use a 1H+ schedule."
    }

    # Validate impactedAssets is non-empty (API rejects empty arrays with 400 BadRequest)
    if (-not $Rule.impactedAssets -or $Rule.impactedAssets.Count -eq 0) {
        throw "impactedAssets must contain at least 1 element. The API rejects empty arrays."
    }

    # Validate max 3 unique dynamic {{Column}} references across title + description combined
    # Graph API rejects >3 with 400: "Dynamic properties in alertTitle and alertDescription must not exceed 3 fields"
    $alertTitle = if ($Rule.PSObject.Properties['title'] -and $Rule.title) { $Rule.title } else { $Rule.displayName }
    $combinedText = "$alertTitle $($Rule.description)"
    # NOTE: @() wrapper is mandatory — Sort-Object -Unique returns a scalar string (not array)
    # when only 1 unique column exists. Under Set-StrictMode -Version Latest, calling .Count
    # on a scalar string throws "The property 'Count' cannot be found on this object".
    $dynamicCols = @([regex]::Matches($combinedText, '\{\{(\w+)\}\}') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    if ($dynamicCols.Count -gt 3) {
        throw "title + description contain $($dynamicCols.Count) unique dynamic columns ($($dynamicCols -join ', ')) — max 3 allowed. Remove or inline some as static text."
    }

    # Valid identifier values per asset type (from Graph API enum — MS Learn /graph/api/resources/security-impacted*asset)
    $validIdentifiers = @{
        'device'  = @('deviceId', 'deviceName', 'remoteDeviceName', 'targetDeviceName', 'destinationDeviceName')
        'user'    = @('accountObjectId', 'accountSid', 'accountUpn', 'accountName', 'accountDomain', 'accountId',
                       'requestAccountSid', 'requestAccountName', 'requestAccountDomain', 'recipientObjectId',
                       'processAccountObjectId', 'initiatingAccountSid', 'initiatingProcessAccountUpn',
                       'initiatingAccountName', 'initiatingAccountDomain', 'servicePrincipalId',
                       'servicePrincipalName', 'targetAccountUpn')
        'mailbox' = @('accountUpn', 'fileOwnerUpn', 'initiatingProcessAccountUpn', 'lastModifyingAccountUpn',
                       'targetAccountUpn', 'senderFromAddress', 'senderDisplayName', 'recipientEmailAddress',
                       'senderMailFromAddress')
    }

    # Cloud asset types have no impactedAsset subtype: they exist only as entityMappings
    # (azureResources, amazonResources, googleCloudResources, cloudApplications). Verified live: the API stores
    # only these column properties and silently drops any other (e.g. cloudApplication saasId/instanceName,
    # googleCloudResource location/projectId/...), so those identifiers are rejected here instead of lost.
    $cloudAssetMap = @{
        'azureResource'       = @{ Key = 'azureResources';       Props = @{ 'resourceId' = 'resourceIdColumn' } }
        'amazonResource'      = @{ Key = 'amazonResources';      Props = @{ 'amazonResourceId' = 'amazonResourceIdColumn' } }
        'googleCloudResource' = @{ Key = 'googleCloudResources'; Props = @{ 'fullResourceName' = 'fullResourceNameColumn' } }
        'cloudApplication'    = @{ Key = 'cloudApplications';    Props = @{ 'appId' = 'appIdColumn'; 'name' = 'nameColumn' } }
    }

    $impactedAssets = @()
    foreach ($asset in $Rule.impactedAssets) {
        if ($cloudAssetMap.ContainsKey($asset.type)) {
            $cloudProps = $cloudAssetMap[$asset.type].Props
            if ($asset.identifier -cnotin $cloudProps.Keys) {
                throw "Cannot deploy $($asset.type) identifier '$($asset.identifier)' via Graph. Supported (case-sensitive): $($cloudProps.Keys -join ', '). The Graph API silently drops other identifiers; use a Detection Wizard link (wizard_link.py) for them. See SKILL.md, Cloud asset types."
            }
            continue
        }
        $odataType = switch ($asset.type) {
            'device'  { "#microsoft.graph.security.impactedDeviceAsset" }
            'user'    { "#microsoft.graph.security.impactedUserAsset" }
            'mailbox' { "#microsoft.graph.security.impactedMailboxAsset" }
            default   { throw "Unknown asset type: $($asset.type). Valid: device, user, mailbox, $($cloudAssetMap.Keys -join ', ')." }
        }

        # Validate identifier against the predefined API enum (Pitfall 9 — silent 400 InvalidInput)
        $allowed = $validIdentifiers[$asset.type]
        if ($asset.identifier -cnotin $allowed) {
            $suggestion = $allowed -join ', '
            throw "Invalid $($asset.type) identifier '$($asset.identifier)'. Valid values (case-sensitive): $suggestion. See SKILL.md Pitfall 9 — the query must also project a column matching this identifier name."
        }

        $assetEntry = @{
            identifier = $asset.identifier
        }
        $assetEntry['@odata.type'] = $odataType
        $impactedAssets += $assetEntry
    }

    # ── entityMappings — REQUIRED column binding (Pitfall 19) ────────────────
    # impactedAssets alone only declares the asset *type*. The query-column→entity
    # binding lives in entityMappings. The API auto-derives it from impactedAssets for
    # recognized tables/columns, but that derivation SILENTLY FAILS for some connector
    # tables (e.g. GSA NetworkAccess*), dropping impactedAssets entirely. The portal
    # always writes entityMappings explicitly — so do we. Identifier→column lookup below
    # is verified against live rules. Column NAME defaults to PascalCase(identifier)
    # (the mandated projection convention, Pitfall 9); override per-asset with `column`.
    $entityColumnProp = @{
        'user' = @{
            'accountObjectId' = 'aadUserIdColumn'; 'accountId' = 'aadUserIdColumn'
            'recipientObjectId' = 'aadUserIdColumn'; 'processAccountObjectId' = 'aadUserIdColumn'
            'servicePrincipalId' = 'aadUserIdColumn'
            'accountSid' = 'sidColumn'; 'requestAccountSid' = 'sidColumn'; 'initiatingAccountSid' = 'sidColumn'
            'accountUpn' = 'upnColumn'; 'initiatingProcessAccountUpn' = 'upnColumn'; 'targetAccountUpn' = 'upnColumn'
            'accountName' = 'nameColumn'; 'requestAccountName' = 'nameColumn'
            'initiatingAccountName' = 'nameColumn'; 'servicePrincipalName' = 'nameColumn'
            'accountDomain' = 'ntDomainColumn'; 'requestAccountDomain' = 'ntDomainColumn'
            'initiatingAccountDomain' = 'ntDomainColumn'
        }
        'device' = @{
            'deviceId' = 'deviceIdColumn'; 'deviceName' = 'nameColumn'; 'remoteDeviceName' = 'nameColumn'
            'targetDeviceName' = 'nameColumn'; 'destinationDeviceName' = 'nameColumn'
        }
        'mailbox' = @{
            'accountUpn' = 'primaryAddressColumn'; 'fileOwnerUpn' = 'primaryAddressColumn'
            'initiatingProcessAccountUpn' = 'primaryAddressColumn'; 'lastModifyingAccountUpn' = 'primaryAddressColumn'
            'targetAccountUpn' = 'primaryAddressColumn'; 'senderFromAddress' = 'primaryAddressColumn'
            'recipientEmailAddress' = 'primaryAddressColumn'; 'senderMailFromAddress' = 'primaryAddressColumn'
            'senderDisplayName' = 'displayNameColumn'
        }
    }
    $entityKeyForType = @{ 'user' = 'accounts'; 'device' = 'hosts'; 'mailbox' = 'mailboxes' }

    $entityMappings = @{}
    foreach ($asset in $Rule.impactedAssets) {
        if ($cloudAssetMap.ContainsKey($asset.type)) {
            $cloudKey  = $cloudAssetMap[$asset.type].Key
            $cloudProp = $cloudAssetMap[$asset.type].Props[$asset.identifier]
            $cloudCol  = if ($asset.PSObject.Properties['column'] -and $asset.column) {
                $asset.column
            } else {
                $asset.identifier.Substring(0, 1).ToUpper() + $asset.identifier.Substring(1)
            }
            if (-not $entityMappings.ContainsKey($cloudKey)) { $entityMappings[$cloudKey] = @() }
            # Identifiers of one entity share an object (cloudApplication appId + name); a repeated
            # property starts a new entity (two Amazon resource columns).
            $last = if ($entityMappings[$cloudKey].Count -gt 0) { $entityMappings[$cloudKey][-1] } else { $null }
            if ($last -and -not $last.ContainsKey($cloudProp)) {
                $last[$cloudProp] = $cloudCol
            } else {
                $entityMappings[$cloudKey] += @{ $cloudProp = $cloudCol }
            }
            continue
        }
        $entityKey = $entityKeyForType[$asset.type]
        $colProp   = $entityColumnProp[$asset.type][$asset.identifier]
        if (-not $colProp) {
            Write-Warning "No entityMappings column mapping for $($asset.type)/$($asset.identifier) — relying on API auto-derivation (may fail silently)."
            continue
        }
        $colName = if ($asset.PSObject.Properties['column'] -and $asset.column) {
            $asset.column
        } else {
            $asset.identifier.Substring(0, 1).ToUpper() + $asset.identifier.Substring(1)
        }
        if (-not $entityMappings.ContainsKey($entityKey)) { $entityMappings[$entityKey] = @() }
        $entityMappings[$entityKey] += @{ $colProp = $colName }
    }

    # Merge explicit related-evidence entityMappings from the manifest (ips, urls,
    # cloudApplications, dns, files, processes, oAuthApplications, etc.).
    if ($Rule.PSObject.Properties['entityMappings'] -and $Rule.entityMappings) {
        foreach ($prop in $Rule.entityMappings.PSObject.Properties) {
            $key = $prop.Name
            if (-not $entityMappings.ContainsKey($key)) { $entityMappings[$key] = @() }
            foreach ($m in @($prop.Value)) {
                $h = @{}
                $m.PSObject.Properties | ForEach-Object { $h[$_.Name] = $_.Value }
                $entityMappings[$key] += $h
            }
        }
    }

    # Alert title: use 'title' field if specified, fallback to displayName
    $alertTitle = if ($Rule.PSObject.Properties['title'] -and $Rule.title) {
        $Rule.title
    } else {
        $Rule.displayName
    }

    # Recommended actions: optional string field
    $recActions = if ($Rule.PSObject.Properties['recommendedActions'] -and $Rule.recommendedActions) {
        $Rule.recommendedActions
    } else {
        $null
    }

    # Response actions: ALWAYS empty — automated response actions are prohibited.
    # They must only be configured manually in the Defender portal after rule validation.
    # NOTE: Must be @(), not $null — $null serializes to "responseActions": null which
    # the API rejects with 400 Bad Request.
    $respActions = @()

    $alertTemplate = @{
        title              = $alertTitle
        description        = $Rule.description
        severity           = $Rule.severity
        category           = $Rule.category
        recommendedActions = $recActions
        mitreTechniques    = @($Rule.mitreTechniques)
        impactedAssets     = $impactedAssets
        entityMappings     = $entityMappings
    }

    if ($Schema -eq 'Current') {
        # No responseActions and no automatedActions: automated response actions stay prohibited here.
        $body = @{
            displayName     = $Rule.displayName
            status          = 'enabled'
            queryCondition  = @{ queryText = $Rule.queryText }
            schedule        = @{ frequency = (ConvertTo-ScheduleDuration $Rule.schedule) }
            detectionAction = @{ alertTemplate = $alertTemplate }
        }
    }
    else {
        $body = @{
            displayName    = $Rule.displayName
            isEnabled      = $true
            queryCondition = @{ queryText = $Rule.queryText }
            schedule       = @{ period = $Rule.schedule }
            detectionAction = @{
                alertTemplate   = $alertTemplate
                responseActions = $respActions
            }
        }
    }

    return $body | ConvertTo-Json -Depth 10
}

function Get-Prop {
    # Null-safe property read: StrictMode throws on a property the API no longer returns (deprecated fields).
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] } else { return $null } }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value } else { return $null }
}

function ConvertTo-ScheduleDuration {
    # Manifest schedule token ('0', '1H', '3H', '12H', '24H') -> ISO 8601 duration for schedule.frequency.
    param([string]$Period)
    switch ($Period) {
        '0'   { 'PT0S' }
        '1H'  { 'PT1H' }
        '3H'  { 'PT3H' }
        '12H' { 'PT12H' }
        '24H' { 'P1D' }
        default { $Period }
    }
}

function ConvertTo-SchedulePeriod {
    # Schedule object (legacy period and/or current frequency) -> manifest token, so either shape can be compared.
    param($Schedule)
    $period = Get-Prop $Schedule 'period'
    if ($period) { return [string]$period }
    $freq = [string](Get-Prop $Schedule 'frequency')
    switch ($freq) {
        { $_ -in 'PT0S', 'P0D', 'PT0M' } { return '0' }
        'PT1H'  { return '1H' }
        'PT3H'  { return '3H' }
        'PT12H' { return '12H' }
        { $_ -in 'P1D', 'PT24H' } { return '24H' }
        default { return $freq }
    }
}

function Test-CreatedRule {
    # Read the saved rule back in the same session (no second sign-in) and compare it with what was sent.
    param([string]$Id, [string]$Body)

    try {
        $sent = $Body | ConvertFrom-Json
        $saved = Invoke-MgGraphRequest -Method GET -Uri "/beta/security/rules/detectionRules/$Id" -OutputType PSObject
        $problems = @()
        $norm = { param($q) (([string]$q) -replace "`r`n", "`n").Trim() }

        if ($saved.displayName -ne $sent.displayName) { $problems += 'displayName differs' }
        # isEnabled and schedule.period are deprecated in favor of status and schedule.frequency; accept either shape.
        $isEnabledBack = Get-Prop $saved 'isEnabled'
        $statusBack = Get-Prop $saved 'status'
        $enabled = if ($null -ne $statusBack) { [string]$statusBack -eq 'enabled' } else { [bool]$isEnabledBack }
        if (-not $enabled) { $problems += "rule is not enabled (status=$statusBack, isEnabled=$isEnabledBack)" }
        $savedPeriod = ConvertTo-SchedulePeriod $saved.schedule
        $sentPeriod = ConvertTo-SchedulePeriod $sent.schedule
        if ($savedPeriod -ne $sentPeriod) { $problems += "schedule $savedPeriod (sent $sentPeriod; observed frequency=$(Get-Prop $saved.schedule 'frequency'), period=$(Get-Prop $saved.schedule 'period'))" }
        if ((& $norm $saved.queryCondition.queryText) -ne (& $norm $sent.queryCondition.queryText)) { $problems += 'query text differs' }

        $tpl = $saved.detectionAction.alertTemplate
        if ($tpl.severity -ne $sent.detectionAction.alertTemplate.severity) { $problems += 'severity differs' }
        # Entity binding. entityMappings is the real binding (Pitfall 19) and the API may legitimately return impactedAssets
        # empty for some identifiers (for example servicePrincipalId), so when entityMappings come back they decide;
        # only when they are not returned does an empty impactedAssets count as a dropped binding.
        $sentTpl = $sent.detectionAction.alertTemplate
        $assetsBack = @($tpl.impactedAssets).Count
        $observed = "impactedAssets=$assetsBack"
        if ($tpl.PSObject.Properties['entityMappings'] -and $tpl.entityMappings) {
            $em = $tpl.entityMappings
            $parts = @()
            foreach ($p in $sentTpl.entityMappings.PSObject.Properties) {
                if (@($p.Value).Count -eq 0) { continue }
                $back = $null
                if ($em -is [System.Collections.IDictionary]) { if ($em.Contains($p.Name)) { $back = $em[$p.Name] } }
                else { $prop = $em.PSObject.Properties[$p.Name]; if ($prop) { $back = $prop.Value } }
                $backCount = if ($null -eq $back) { 0 } else { @($back).Count }
                $parts += "$($p.Name)=$backCount"
                if ($backCount -lt @($p.Value).Count) { $problems += "entityMappings.$($p.Name) incomplete" }
            }
            if ($parts) { $observed += "; entityMappings: $($parts -join ', ')" }
        }
        elseif ($assetsBack -lt @($sentTpl.impactedAssets).Count) {
            $problems += 'impactedAssets were dropped and entityMappings were not returned to confirm the binding'
        }
        if (@(Get-Prop $saved.detectionAction 'responseActions').Count -gt 0) { $problems += 'responseActions are not empty' }

        if ($problems.Count) { return "MISMATCH: $($problems -join '; ') [observed: $observed]" }
        return 'OK'
    }
    catch { return "VERIFY ERROR: $($_.Exception.Message)" }
}

function Deploy-SingleRule {
    param(
        [string]$Body,
        [string]$DisplayName
    )

    try {
        $result = Invoke-MgGraphRequest -Method POST `
            -Uri "/beta/security/rules/detectionRules" `
            -Body $Body -ContentType "application/json" -OutputType PSObject
        return @{ Success = $true; Id = $result.id; Error = $null }
    }
    catch {
        $statusCode = $null
        if ($_.Exception.Response) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }

        # 409 Conflict may still create the rule (deletion propagation race)
        if ($statusCode -eq 409) {
            Write-Warning "⚠️  409 Conflict for '$DisplayName' — checking if rule was created despite error..."
            Start-Sleep -Seconds 5
            $existing = Get-ExistingRules | Where-Object { $_.displayName -eq $DisplayName }
            if ($existing) {
                return @{ Success = $true; Id = $existing.id; Error = "409 (rule created despite conflict)" }
            }
        }

        return @{ Success = $false; Id = $null; Error = $_.Exception.Message }
    }
}

function New-ManifestFromQueryFile {
    param([string]$Path, [int[]]$Only)

    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command py -ErrorAction SilentlyContinue }
    if (-not $python) { throw "Python is required for -QueryFile (query_file_wizard_links.py). Install it or use -ManifestPath." }

    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
    $tempDir = Join-Path $repoRoot 'temp'
    New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
    $stem = [IO.Path]::GetFileNameWithoutExtension($Path)
    $manifestFile = Join-Path $tempDir "${stem}_manifest.json"
    $qfile = (Resolve-Path $Path).Path

    Write-Host "🧩 Building manifest from $([IO.Path]::GetFileName($qfile)) (cd_ready queries only; the file is not modified)..." -ForegroundColor White
    $testsFile = Join-Path $tempDir "${stem}_tests.json"
    & $python.Source (Join-Path $PSScriptRoot 'query_file_wizard_links.py') $qfile --dry-run --refresh --manifest-out $manifestFile --emit-json $testsFile 2>&1 | ForEach-Object { Write-Host "   $_" -ForegroundColor Gray }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $manifestFile)) { throw "Could not build a manifest from $qfile (see output above)." }

    $rules = @(Get-Content $manifestFile -Raw | ConvertFrom-Json)
    if ($rules.Count -eq 0) { throw "No deployable rules: every query in the file is cd_ready: false or could not be converted safely (see output above)." }

    if ($Only) {
        $bad = @($Only | Where-Object { $_ -lt 1 -or $_ -gt $rules.Count })
        if ($bad.Count) { throw "-OnlyIndex $($bad -join ',') is outside 1..$($rules.Count)." }
        $rules = @($Only | ForEach-Object { $rules[$_ - 1] })
        ConvertTo-Json -InputObject $rules -Depth 20 | Set-Content -Path $manifestFile -Encoding UTF8
    }

    Write-Host "   Rules selected for this run:" -ForegroundColor White
    $i = 0; foreach ($r in $rules) { $i++; Write-Host ("   {0,2}. [{1}] {2}" -f $i, $r.schedule, $r.displayName) -ForegroundColor Gray }

    # Pre-flight (same checks the wizard path uses); stop before any sign-in or change on a failure
    $validate = & $python.Source (Join-Path $PSScriptRoot 'wizard_link.py') validate $manifestFile 2>&1
    $validate | ForEach-Object { Write-Host "   $_" -ForegroundColor Gray }
    if ($LASTEXITCODE -ne 0) { throw "Pre-flight validation failed; nothing was signed in or changed." }

    Write-Host "   ⚠️  Not tested yet: this script compiles nothing and runs no query. Execute each rule's test_kql from $testsFile in Advanced Hunting (30-day window), review the rows, and only then deploy. A getschema or compile check is NOT a test.`n" -ForegroundColor Yellow
    return $manifestFile
}

# ── Main ─────────────────────────────────────────────────────────────────────

Write-Host "`n╔══════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host   "║    Custom Detection Rule Deployment              ║" -ForegroundColor Cyan
Write-Host   "╚══════════════════════════════════════════════════╝`n" -ForegroundColor Cyan
if ($Schema -eq 'Current') { Write-Host "🧪 Payload schema: Current (status, schedule.frequency; NRT sent as PT0S, unverified)" -ForegroundColor Yellow }

# -QueryFile: build the manifest from the query file's cd-metadata in one step, pre-flight it, then continue as usual
if ($PSCmdlet.ParameterSetName -eq 'QueryFile') {
    $ManifestPath = New-ManifestFromQueryFile -Path $QueryFile -Only $OnlyIndex
}

# Load manifest — @() forces array even for single-rule manifests (ConvertFrom-Json
# returns a scalar PSCustomObject for single-element JSON arrays under StrictMode)
$manifest = @(Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json)
Write-Host "📋 Loaded $($manifest.Count) rule(s) from manifest" -ForegroundColor White

if ($DryRun) {
    Write-Host "🔍 DRY RUN — listing rules to deploy (no queries executed, no rules created)`n" -ForegroundColor Yellow
}

if ($PreflightOnly) {
    Write-Host "🧪 PRE-FLIGHT ONLY: validating every rule offline (no Graph sign-in, nothing is created)`n" -ForegroundColor Yellow
    $pre = @()
    $n = 0
    foreach ($rule in $manifest) {
        $n++
        try {
            $null = Build-RuleBody -Rule $rule
            Write-Host "   [$n/$($manifest.Count)] ✅ $($rule.displayName)  (schedule $($rule.schedule), $($rule.severity))" -ForegroundColor Gray
            $pre += [pscustomobject]@{ Name = $rule.displayName; Status = 'Validated'; Id = $null }
        }
        catch {
            Write-Host "   [$n/$($manifest.Count)] ❌ $($rule.displayName): $($_.Exception.Message)" -ForegroundColor Red
            $pre += [pscustomobject]@{ Name = $rule.displayName; Status = 'Failed'; Id = $null }
        }
    }
    Write-Host "`n   Next: execute each rule's test_kql in Advanced Hunting, review the rows, get approval, then deploy (one sign-in).`n" -ForegroundColor Cyan
    return $pre
}

# Connect to Graph
Connect-GraphIfNeeded

# Get existing rules for dedup — @() forces array for tenants with 0 or 1 existing rule
$existingRules = @(Get-ExistingRules)
$existingNames = @($existingRules | ForEach-Object { $_.displayName })
Write-Host "📊 Found $($existingRules.Count) existing rule(s) in tenant`n" -ForegroundColor White

# Process each rule
$results = @()
$index = 0

if ($VerifyOnly) {
    Write-Host "🔎 VERIFY ONLY: reading back existing rules and comparing them with this manifest (nothing is created or changed)`n" -ForegroundColor Yellow
    foreach ($rule in $manifest) {
        $index++
        $match = @($existingRules | Where-Object { $_.displayName -ieq $rule.displayName }) | Select-Object -First 1
        if (-not $match) {
            Write-Host "[$index/$($manifest.Count)] $($rule.displayName)`n   ❓ Not found in the tenant" -ForegroundColor Yellow
            $results += [pscustomobject]@{ Name = $rule.displayName; Status = 'NotFound'; Id = $null; Verified = '' }
            continue
        }
        $verified = Test-CreatedRule -Id $match.id -Body (Build-RuleBody -Rule $rule)
        Write-Host "[$index/$($manifest.Count)] $($rule.displayName)`n   🔎 Rule $($match.id): $verified" -ForegroundColor $(if ($verified -eq 'OK') { 'Green' } else { 'Yellow' })
        $results += [pscustomobject]@{ Name = $rule.displayName; Status = 'Existing'; Id = $match.id; Verified = $verified }
    }
    $ok = @($results | Where-Object { $_.Verified -eq 'OK' }).Count
    Write-Host "`n   Read back OK: $ok of $($manifest.Count)`n" -ForegroundColor $(if ($ok -eq $manifest.Count) { 'Green' } else { 'Yellow' })
    return $results
}

foreach ($rule in $manifest) {
    $index++
    $prefix = "[$index/$($manifest.Count)]"

    Write-Host "$prefix $($rule.displayName)" -ForegroundColor White

    # Duplicate check (default: skip existing; -Force overrides)
    if ($rule.displayName -in $existingNames) {
        if (-not $Force) {
            $existingId = ($existingRules | Where-Object { $_.displayName -eq $rule.displayName }).id
            Write-Host "   ⏭️  Already exists (ID: $existingId) — skipping (use -Force to override)" -ForegroundColor Yellow
            $results += [pscustomobject]@{ Name = $rule.displayName; Status = "Skipped"; Id = $existingId }
            continue
        }
        Write-Host "   ⚠️  Exists but -Force specified — attempting POST anyway" -ForegroundColor Yellow
    }

    if ($DryRun) {
        $status = if ($rule.displayName -in $existingNames) { "Exists" } else { "New" }
        # Run Build-RuleBody to validate even in dry-run (catches identifier, dynamic column, and other errors)
        try {
            $null = Build-RuleBody -Rule $rule
            Write-Host "   📝 $status — schedule: $($rule.schedule), severity: $($rule.severity)" -ForegroundColor Gray
            $results += [pscustomobject]@{ Name = $rule.displayName; Status = "Validated"; Id = $null }
        }
        catch {
            Write-Host "   ❌ Validation failed: $($_.Exception.Message)" -ForegroundColor Red
            $results += [pscustomobject]@{ Name = $rule.displayName; Status = "Failed"; Id = $null }
        }
        continue
    }

    # Build and deploy
    $body = Build-RuleBody -Rule $rule
    $deployResult = Deploy-SingleRule -Body $body -DisplayName $rule.displayName

    if ($deployResult.Success) {
        Write-Host "   ✅ Created (ID: $($deployResult.Id))" -ForegroundColor Green
        if ($deployResult.Error) {
            Write-Host "   ⚠️  Note: $($deployResult.Error)" -ForegroundColor Yellow
        }
        $verified = Test-CreatedRule -Id $deployResult.Id -Body $body
        Write-Host "   🔎 Read back: $verified" -ForegroundColor $(if ($verified -eq 'OK') { 'Green' } else { 'Yellow' })
        $results += [pscustomobject]@{ Name = $rule.displayName; Status = "Created"; Id = $deployResult.Id; Verified = $verified }
    }
    else {
        Write-Host "   ❌ Failed: $($deployResult.Error)" -ForegroundColor Red
        $results += [pscustomobject]@{ Name = $rule.displayName; Status = "Failed"; Id = $null }
    }
}

# Summary
Write-Host "`n╔══════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host   "║    Deployment Summary                            ║" -ForegroundColor Cyan
Write-Host   "╚══════════════════════════════════════════════════╝`n" -ForegroundColor Cyan

$created = @($results | Where-Object { $_.Status -eq 'Created' }).Count
$skipped = @($results | Where-Object { $_.Status -eq 'Skipped' }).Count
$failed  = @($results | Where-Object { $_.Status -eq 'Failed' }).Count
$validated = @($results | Where-Object { $_.Status -eq 'Validated' }).Count

if ($DryRun) {
    Write-Host "   Validated: $validated" -ForegroundColor Green
}
else {
    Write-Host "   Created:  $created" -ForegroundColor Green
    Write-Host "   Skipped:  $skipped" -ForegroundColor Yellow
    Write-Host "   Failed:   $failed" -ForegroundColor Red
    $notOk = @($results | Where-Object { $_.Status -eq 'Created' -and $_.Verified -ne 'OK' })
    Write-Host "   Read back OK: $($created - $notOk.Count) of $created" -ForegroundColor $(if ($notOk.Count) { 'Yellow' } else { 'Green' })
}

Write-Host ""

# Return results for pipeline use
return $results
