[CmdletBinding()]
param(
    [string]$DotnetPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$project = Join-Path $projectRoot 'tests\live\Wvac.FirstSoundGateS2\Wvac.FirstSoundGateS2.csproj'
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$output = Join-Path $tempRoot ('wvac-s2-verification-' + [Guid]::NewGuid().ToString('N'))

function Remove-VerifiedOutput {
    $full = [IO.Path]::GetFullPath($output)
    $prefix = $tempRoot.TrimEnd(
        [IO.Path]::DirectorySeparatorChar,
        [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
        -not [IO.Path]::GetFileName($full).StartsWith(
            'wvac-s2-verification-', [StringComparison]::Ordinal)) {
        return $false
    }
    if ([IO.Directory]::Exists($full)) {
        $ownedItems = @(Get-Item -LiteralPath $full -ErrorAction Stop) +
            @(Get-ChildItem -LiteralPath $full -Recurse -ErrorAction Stop)
        if (@($ownedItems | Where-Object {
            ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
        }).Count -ne 0) { return $false }
        Remove-Item -LiteralPath $full -Recurse -ErrorAction Stop
    }
    return -not [IO.Directory]::Exists($full)
}

function Stop-S2Test([string]$phase, [int]$exitCode) {
    $null = Remove-VerifiedOutput
    [ordered]@{
        code = 'WVAC_FIRST_SOUND_GATE_S2_VERIFICATION_V1'
        ok = $false
        scope = 'synthetic_temp_only'
        phase = $phase
        exitCode = $exitCode
        systemMutated = $false
        realOperationsPerformed = $false
    } | ConvertTo-Json -Compress | Write-Output
    exit 1
}

try {
    if ([string]::IsNullOrWhiteSpace($DotnetPath)) {
        $dotnet = (Get-Command 'dotnet.exe' -CommandType Application -ErrorAction Stop |
            Select-Object -First 1).Source
    }
    else {
        $item = Get-Item -LiteralPath $DotnetPath -Force -ErrorAction Stop
        if ($item.PSIsContainer -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Invalid dotnet path.'
        }
        $dotnet = $item.FullName
    }
    $null = [IO.Directory]::CreateDirectory($output)
}
catch {
    Stop-S2Test 'preparation' 1
}

$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'

$policyTests = Join-Path $projectRoot 'tests\run-first-sound-gate-s2-policy-tests.ps1'
$windowsPowerShell = Join-Path $env:SystemRoot `
    'System32\WindowsPowerShell\v1.0\powershell.exe'
$policyRaw = @(& $windowsPowerShell -NoLogo -NoProfile -NonInteractive `
    -ExecutionPolicy Bypass -File $policyTests 2>$null)
$policyExit = $LASTEXITCODE
try {
    $policyReport = (($policyRaw | ForEach-Object { [string]$_ }) -join "`n").Trim() |
        ConvertFrom-Json -ErrorAction Stop
    $policyValid = $policyExit -eq 0 -and
        $policyReport.code -ceq 'WVAC_FIRST_SOUND_GATE_S2_POLICY_TEST_V1' -and
        $policyReport.ok -eq $true -and
        $policyReport.systemMutated -eq $false -and
        $policyReport.realOperationsPerformed -eq $false
}
catch { $policyValid = $false }
if (-not $policyValid) { Stop-S2Test 'policy-selftest' $policyExit }

$pairRunner = Join-Path $projectRoot 'tools\Invoke-WvacFirstSoundGateS2PreflightPair.ps1'
$integrityRaw = @(& $windowsPowerShell -NoLogo -NoProfile -NonInteractive `
    -ExecutionPolicy Bypass -File $pairRunner -IntegritySelfTest 2>$null)
$integrityExit = $LASTEXITCODE
try {
    $integrityReport = (($integrityRaw | ForEach-Object { [string]$_ }) -join "`n").Trim() |
        ConvertFrom-Json -ErrorAction Stop
    $integrityValid = $integrityExit -eq 0 -and
        $integrityReport.code -ceq 'WVAC_S2_PREPARED_INTEGRITY_SELFTEST_V1' -and
        $integrityReport.ok -eq $true -and
        $integrityReport.workerStarted -eq $false -and
        $integrityReport.systemMutated -eq $false -and
        $integrityReport.realOperationsPerformed -eq $false
}
catch { $integrityValid = $false }
if (-not $integrityValid) { Stop-S2Test 'integrity-selftest' $integrityExit }

$namespaceTests = Join-Path $projectRoot 'tests\run-namespace-fixture-diagnostic.ps1'
$namespaceRaw = @(& $windowsPowerShell -NoLogo -NoProfile -NonInteractive `
    -ExecutionPolicy Bypass -File $namespaceTests -ContractSelfTest 2>$null)
$namespaceExit = $LASTEXITCODE
try {
    $namespaceReport = (($namespaceRaw | ForEach-Object { [string]$_ }) -join "`n").Trim() |
        ConvertFrom-Json -ErrorAction Stop
    $namespaceValid = $namespaceExit -eq 0 -and
        $namespaceReport.code -ceq 'WVAC_NAMESPACE_FIXTURE_CONTRACT_V1' -and
        $namespaceReport.ok -eq $true -and
        $namespaceReport.nativeFixtureExecuted -eq $false -and
        $namespaceReport.ownedTempCleanupVerified -eq $true -and
        $namespaceReport.systemMutated -eq $false -and $namespaceReport.liveAdmission -eq $false
}
catch { $namespaceValid = $false }
if (-not $namespaceValid) { Stop-S2Test 'namespace-contract-selftest' $namespaceExit }

$null = & $dotnet restore $project `
    --runtime win-x64 `
    --locked-mode `
    --nologo `
    --verbosity quiet 2>$null
if ($LASTEXITCODE -ne 0) {
    Stop-S2Test 'restore' $LASTEXITCODE
}

$null = & $dotnet build $project `
    --configuration Release `
    --framework net10.0-windows10.0.26100.0 `
    --runtime win-x64 `
    --output $output `
    --no-restore `
    --no-incremental `
    --nologo `
    --verbosity quiet 2>$null
if ($LASTEXITCODE -ne 0) {
    Stop-S2Test 'build' $LASTEXITCODE
}

$executable = Join-Path $output 'Wvac.FirstSoundGateS2.exe'
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
    Stop-S2Test 'build-output' 1
}
$raw = @(& $executable selftest 2>$null)
$childExit = $LASTEXITCODE
if ($childExit -ne 0) {
    Stop-S2Test 'selftest' $childExit
}
$line = (($raw | ForEach-Object { [string]$_ }) -join "`n").Trim()
try {
    $report = $line | ConvertFrom-Json -ErrorAction Stop
    $valid = $report -is [pscustomobject] -and
        $report.code -ceq 'WVAC_FIRST_SOUND_GATE_S2_V1' -and
        $report.ok -eq $true -and
        $report.operation -ceq 'selftest' -and
        $report.state -ceq 'selftest_pass' -and
        $report.scope -ceq 'synthetic_temp_only' -and
        $report.cardStoreMutated -eq $false -and
        $report.systemMutated -eq $false -and
        $report.realOperationsPerformed -eq $false -and
        $report.details.realRecoveryCardCreated -eq $false -and
        $report.details.namespaceFixtureSyntheticMatrix -eq $true -and
        $report.details.witnessedModuleAssociationSyntheticMatrix -eq $true -and
        $report.details.witnessedOwnershipBridgeSyntheticMatrix -eq $true -and
        $report.details.witnessedPostChildCustodySyntheticMatrix -eq $true -and
        $report.details.witnessedPreparationCapsuleSyntheticMatrix -eq $true -and
        $report.details.securityReadbackSoftwareMatrix -eq $true -and
        $report.details.runnerSecurityObservationSyntheticMatrix -eq $true -and
        $report.details.witnessedSecurityCustodySyntheticMatrix -eq $true -and
        $report.details.securityManifestCandidateGraphSyntheticMatrix -eq $true -and
        $report.details.securityLoaderInputSyntaxSyntheticMatrix -eq $true -and
        $report.details.securityPublisherPolicyInputSyntheticMatrix -eq $true -and
        $report.details.securityDependencyClosureComplete -eq $false -and
        $report.details.nativeSecurityCollectorConnected -eq $false
}
catch {
    $valid = $false
}
if (-not $valid) {
    Stop-S2Test 'public-contract' 1
}
if (-not (Remove-VerifiedOutput)) {
    Stop-S2Test 'cleanup' 1
}

[ordered]@{
    code = 'WVAC_FIRST_SOUND_GATE_S2_VERIFICATION_V1'
    ok = $true
    scope = 'synthetic_temp_only'
    buildExitCode = 0
    selftestExitCode = 0
    policySelftestExitCode = 0
    integritySelftestExitCode = 0
    namespaceContractSelftestExitCode = 0
    witnessedPostChildCustodySyntheticMatrix = $true
    witnessedPreparationCapsuleSyntheticMatrix = $true
    securityReadbackSoftwareMatrix = $true
    runnerSecurityObservationSyntheticMatrix = $true
    witnessedSecurityCustodySyntheticMatrix = $true
    securityManifestCandidateGraphSyntheticMatrix = $true
    securityLoaderInputSyntaxSyntheticMatrix = $true
    securityPublisherPolicyInputSyntheticMatrix = $true
    securityDependencyClosureComplete = $false
    nativeSecurityCollectorConnected = $false
    marker = 'WVAC_FIRST_SOUND_GATE_S2_V1:selftest_pass'
    systemMutated = $false
    realOperationsPerformed = $false
} | ConvertTo-Json -Compress | Write-Output
