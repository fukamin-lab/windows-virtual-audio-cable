param(
    [string]$DotnetPath = '',
    [string]$OutputRoot = '',
    [switch]$RetainOutput,
    [switch]$OfflineRestore
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'
$script:verificationOutputRoot = $null
$script:verificationTempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())

function Remove-CSharpVerificationOutput {
    if ([string]::IsNullOrWhiteSpace($script:verificationOutputRoot)) {
        return $true
    }
    if ($RetainOutput) {
        return $true
    }

    try {
        $outputRoot = [IO.Path]::GetFullPath($script:verificationOutputRoot)
        $tempRoot = $script:verificationTempRoot.TrimEnd(
            [IO.Path]::DirectorySeparatorChar,
            [IO.Path]::AltDirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        $leafName = [IO.Path]::GetFileName($outputRoot)
        if (-not $outputRoot.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or
            -not $leafName.StartsWith(
                'wvac-csharp-verification-',
                [StringComparison]::Ordinal)) {
            return $false
        }
        if ([IO.Directory]::Exists($outputRoot)) {
            [IO.Directory]::Delete($outputRoot, $true)
        }
        $script:verificationOutputRoot = $null
        return $true
    }
    catch {
        return $false
    }
}

function Stop-CSharpVerification {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Phase,
        [Parameter(Mandatory = $true)]
        [string]$Project,
        [Parameter(Mandatory = $true)]
        [int]$ExitCode
    )

    $null = Remove-CSharpVerificationOutput
    [ordered]@{
        code = 'WVAC_CSHARP_VERIFICATION_V1'
        ok = $false
        configuration = 'Release'
        scope = 'pure_selftest'
        failure = [ordered]@{
            phase = $Phase
            project = $Project
            exitCode = $ExitCode
        }
    } | ConvertTo-Json -Compress -Depth 4 | Write-Output
    exit 1
}

function Test-ExactJsonObjectProperties {
    param(
        [AllowNull()]
        [object]$Value,
        [Parameter(Mandatory = $true)]
        [string[]]$ExpectedNames
    )

    if ($null -eq $Value -or $Value -isnot [pscustomobject]) {
        return $false
    }
    $actualNames = @($Value.PSObject.Properties.Name | Sort-Object)
    $sortedExpectedNames = @($ExpectedNames | Sort-Object)
    if ($actualNames.Count -ne $sortedExpectedNames.Count) {
        return $false
    }
    for ($index = 0; $index -lt $actualNames.Count; $index++) {
        if (-not [string]::Equals(
                $actualNames[$index],
                $sortedExpectedNames[$index],
                [StringComparison]::Ordinal)) {
            return $false
        }
    }
    return $true
}

function Test-ExactJsonString {
    param(
        [AllowNull()]
        [object]$Value,
        [Parameter(Mandatory = $true)]
        [string]$Expected
    )

    if ($Value -isnot [string]) {
        return $false
    }
    return [string]::Equals($Value, $Expected, [StringComparison]::Ordinal)
}

function Test-ExactJsonBoolean {
    param(
        [AllowNull()]
        [object]$Value,
        [Parameter(Mandatory = $true)]
        [bool]$Expected
    )

    if ($Value -isnot [bool]) {
        return $false
    }
    return $Value -eq $Expected
}

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
try {
    if ([string]::IsNullOrWhiteSpace($DotnetPath)) {
        $dotnetPath = (Get-Command 'dotnet.exe' -CommandType Application -ErrorAction Stop |
            Select-Object -First 1).Source
    }
    else {
        $dotnetItem = Get-Item -LiteralPath $DotnetPath -Force -ErrorAction Stop
        if ($dotnetItem.PSIsContainer -or
            ($dotnetItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Supplied dotnet executable is invalid.'
        }
        $dotnetPath = $dotnetItem.FullName
    }
}
catch {
    Stop-CSharpVerification -Phase 'discovery' -Project 'dotnet' -ExitCode 1
}

$targetFramework = 'net10.0-windows10.0.26100.0'
$runtimeIdentifier = 'win-x64'
$fixedProvenanceOutput = [IO.Path]::GetFullPath((
    Join-Path $projectRoot 'out\software\Release'))
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    if ($RetainOutput -or $OfflineRestore) {
        Stop-CSharpVerification -Phase 'output-policy' -Project 'all' -ExitCode 1
    }
    $script:verificationOutputRoot = Join-Path $script:verificationTempRoot (
        'wvac-csharp-verification-' + [Guid]::NewGuid().ToString('N'))
}
else {
    $requestedOutput = [IO.Path]::GetFullPath($OutputRoot)
    if (-not [string]::Equals(
            $requestedOutput,
            $fixedProvenanceOutput,
            [StringComparison]::OrdinalIgnoreCase) -or
        -not $RetainOutput -or -not $OfflineRestore -or
        [IO.Directory]::Exists($requestedOutput) -or [IO.File]::Exists($requestedOutput)) {
        Stop-CSharpVerification -Phase 'output-policy' -Project 'all' -ExitCode 1
    }
    $script:verificationOutputRoot = $requestedOutput
}
try {
    $null = [IO.Directory]::CreateDirectory($script:verificationOutputRoot)
}
catch {
    Stop-CSharpVerification -Phase 'output-preparation' -Project 'all' -ExitCode 1
}

$offlineConfig = $null
if ($OfflineRestore) {
    $globalPackages = [IO.Path]::GetFullPath((
        Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget\packages'))
    foreach ($package in @('naudio.core\2.3.0', 'naudio.wasapi\2.3.0')) {
        $packageRoot = Join-Path $globalPackages $package
        if (-not (Test-Path -LiteralPath $packageRoot -PathType Container)) {
            Stop-CSharpVerification -Phase 'offline-dependency' -Project $package -ExitCode 1
        }
    }
    $offlineConfig = Join-Path $script:verificationOutputRoot 'NuGet.offline.config'
    $escapedPackages = [Security.SecurityElement]::Escape($globalPackages)
    $offlineXml = @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources><clear /></packageSources>
  <config><add key="globalPackagesFolder" value="$escapedPackages" /></config>
</configuration>
"@
    [IO.File]::WriteAllText($offlineConfig, $offlineXml, [Text.UTF8Encoding]::new($false))
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
    $env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'
    $env:NUGET_CERT_REVOCATION_MODE = 'offline'
}
$projects = @(
    [pscustomobject]@{ Name = 'Wvac.LiveAudio'; LockedRestore = $true },
    [pscustomobject]@{ Name = 'Wvac.ProtectedReceipts'; LockedRestore = $false },
    [pscustomobject]@{ Name = 'Wvac.ProofOperator'; LockedRestore = $false }
) | ForEach-Object {
    $directory = Join-Path $projectRoot (Join-Path 'tests\live' $_.Name)
    [pscustomobject]@{
        Name = $_.Name
        LockedRestore = $_.LockedRestore
        ProjectPath = Join-Path $directory ($_.Name + '.csproj')
        OutputPath = Join-Path $script:verificationOutputRoot $_.Name
        ExecutablePath = Join-Path (
            (Join-Path $script:verificationOutputRoot $_.Name)) ($_.Name + '.exe')
    }
}

foreach ($project in $projects) {
    $restoreArguments = @(
        'restore',
        $project.ProjectPath,
        '--runtime',
        $runtimeIdentifier,
        '--nologo',
        '--verbosity',
        'quiet'
    )
    if ($project.LockedRestore) {
        $restoreArguments += '--locked-mode'
    }
    if ($OfflineRestore) {
        $restoreArguments += @(
            '--configfile',
            $offlineConfig,
            '-p:NuGetAudit=false',
            '-p:RestoreIgnoreFailedSources=true'
        )
    }
    $null = & $dotnetPath @restoreArguments 2>$null
    if ($LASTEXITCODE -ne 0) {
        Stop-CSharpVerification -Phase 'restore' -Project $project.Name -ExitCode $LASTEXITCODE
    }
}

foreach ($project in $projects) {
    $null = & $dotnetPath build $project.ProjectPath `
        --configuration Release `
        --framework $targetFramework `
        --runtime $runtimeIdentifier `
        --output $project.OutputPath `
        --no-restore `
        --no-incremental `
        --nologo `
        --verbosity quiet 2>$null
    if ($LASTEXITCODE -ne 0) {
        Stop-CSharpVerification -Phase 'build' -Project $project.Name -ExitCode $LASTEXITCODE
    }
    if (-not (Test-Path -LiteralPath $project.ExecutablePath -PathType Leaf)) {
        Stop-CSharpVerification -Phase 'build-output' -Project $project.Name -ExitCode 1
    }
}

$results = @()
foreach ($project in $projects) {
    $selftestOutput = @(& $project.ExecutablePath selftest 2>$null)
    $selftestExitCode = $LASTEXITCODE
    if ($selftestExitCode -ne 0) {
        Stop-CSharpVerification `
            -Phase 'selftest' -Project $project.Name -ExitCode $selftestExitCode
    }
    $publicLine = (($selftestOutput | ForEach-Object { [string]$_ }) -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($publicLine)) {
        Stop-CSharpVerification -Phase 'public-output' -Project $project.Name -ExitCode 1
    }
    if ($publicLine.Length -lt 2 -or
        $publicLine[0] -ne '{' -or
        $publicLine[$publicLine.Length - 1] -ne '}') {
        Stop-CSharpVerification -Phase 'public-output' -Project $project.Name -ExitCode 1
    }
    try {
        $publicResult = $publicLine | ConvertFrom-Json -ErrorAction Stop
        $valid = $false
        $publicMarker = $null
        if ($project.Name -eq 'Wvac.LiveAudio') {
            $valid = (Test-ExactJsonObjectProperties $publicResult @(
                    'status', 'defaults_unchanged', 'details')) -and
                (Test-ExactJsonString $publicResult.status 'selftest_pass') -and
                (Test-ExactJsonBoolean $publicResult.defaults_unchanged $false) -and
                $publicResult.details -is [pscustomobject]
            $publicMarker = 'selftest_pass'
        }
        elseif ($project.Name -eq 'Wvac.ProtectedReceipts') {
            $valid = (Test-ExactJsonObjectProperties $publicResult @(
                    'code',
                    'forward_allowed',
                    'ok',
                    'operation',
                    'reason',
                    'receipt_store_mutated',
                    'restoration_required',
                    'state',
                    'system_mutated')) -and
                (Test-ExactJsonString $publicResult.code 'WVAC_PROTECTED_RECEIPTS_V2') -and
                (Test-ExactJsonString $publicResult.operation 'selftest') -and
                (Test-ExactJsonBoolean $publicResult.ok $true) -and
                (Test-ExactJsonBoolean $publicResult.forward_allowed $false) -and
                (Test-ExactJsonBoolean $publicResult.restoration_required $false) -and
                (Test-ExactJsonString $publicResult.state 'selftest_pass') -and
                (Test-ExactJsonString $publicResult.reason 'selftest_pass') -and
                (Test-ExactJsonBoolean $publicResult.receipt_store_mutated $false) -and
                (Test-ExactJsonBoolean $publicResult.system_mutated $false)
            $publicMarker = 'WVAC_PROTECTED_RECEIPTS_V2:selftest_pass'
        }
        elseif ($project.Name -eq 'Wvac.ProofOperator') {
            $valid = (Test-ExactJsonObjectProperties $publicResult @(
                    'code',
                    'forwardAllowed',
                    'gatePassed',
                    'ok',
                    'operation',
                    'reason',
                    'restorationRequired',
                    'state',
                    'systemMutated')) -and
                (Test-ExactJsonString $publicResult.code 'WVAC_PROOF_OPERATOR_V2') -and
                (Test-ExactJsonString $publicResult.operation 'selftest') -and
                (Test-ExactJsonBoolean $publicResult.ok $true) -and
                (Test-ExactJsonBoolean $publicResult.gatePassed $false) -and
                (Test-ExactJsonBoolean $publicResult.forwardAllowed $false) -and
                (Test-ExactJsonBoolean $publicResult.restorationRequired $false) -and
                (Test-ExactJsonString $publicResult.state 'selftest_pass') -and
                (Test-ExactJsonString $publicResult.reason 'selftest_pass') -and
                (Test-ExactJsonBoolean $publicResult.systemMutated $false)
            $publicMarker = 'WVAC_PROOF_OPERATOR_V2:selftest_pass'
        }
    }
    catch {
        Stop-CSharpVerification -Phase 'public-output' -Project $project.Name -ExitCode 1
    }
    if (-not $valid) {
        Stop-CSharpVerification -Phase 'public-contract' -Project $project.Name -ExitCode 1
    }

    $results += [ordered]@{
        project = $project.Name
        buildExitCode = 0
        selftestExitCode = 0
        publicMarker = $publicMarker
        status = 'pass'
    }
}

$summary = [ordered]@{
    code = 'WVAC_CSHARP_VERIFICATION_V1'
    ok = $true
    configuration = 'Release'
    scope = 'pure_selftest'
    projects = $results
}
if (-not (Remove-CSharpVerificationOutput)) {
    Stop-CSharpVerification -Phase 'cleanup' -Project 'all' -ExitCode 1
}
$summary | ConvertTo-Json -Compress -Depth 4 | Write-Output
