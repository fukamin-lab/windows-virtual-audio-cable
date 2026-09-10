[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
# Materializes source/build/observed-target bindings only. No provider/key API or recovery launch.
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$packageRoot = Join-Path $repoRoot 'out/signer-residual-recovery-v1'
$observationPath = Join-Path $repoRoot 'out/signer-residual-inspection-v2/result.json'
$stateRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'WvacTest/signer-residual-recovery-v1'
$project = Join-Path $repoRoot 'tests/live/Wvac.FirstSoundSignerProbe/Wvac.FirstSoundSignerProbe.csproj'
$sourceBuild = Join-Path $repoRoot 'tests/live/Wvac.FirstSoundSignerProbe/bin/Release/net10.0-windows10.0.26100.0/win-x64'
$runnerPath = Join-Path $PSScriptRoot 'Invoke-SignerResidualRecovery.ps1'
if (Test-Path -LiteralPath $packageRoot) { throw 'Recovery package exists; do not overwrite an approved candidate' }
if (Test-Path -LiteralPath $stateRoot) { throw 'Recovery incident record exists; inspect it instead of preparing a retry' }
$sourceCommit = (git -C $repoRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $sourceCommit -cnotmatch '^[a-f0-9]{40}$') { throw 'Source commit unavailable' }
$sourceTree = (git -C $repoRoot rev-parse 'HEAD^{tree}').Trim()
if ($LASTEXITCODE -ne 0 -or $sourceTree -cnotmatch '^[a-f0-9]{40}$') { throw 'Source tree unavailable' }
$dirty = git -C $repoRoot status --porcelain=v1
if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Clean source required' }
$observationBytes = [IO.File]::ReadAllBytes($observationPath)
$observationSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($observationBytes))
$observation = [Text.Encoding]::UTF8.GetString($observationBytes).TrimStart([char]0xfeff) | ConvertFrom-Json
if ($observation.schema -cne 'WVAC_RESIDUAL_INSPECTION_RUN_V2' -or -not $observation.started -or
    -not $observation.processExited -or $observation.timedOut -or $observation.exitCode -ne 0 -or
    $observation.reason -cne 'result_received' -or $observation.result.Schema -cne 'WVAC_SIGNER_RESIDUAL_INSPECTION_V2' -or
    $observation.result.Presence -cne 'present' -or -not $observation.result.Complete -or
    $observation.result.KeyFreeStatus -cne '0x00000000' -or $observation.result.ProviderFreeStatus -cne '0x00000000' -or
    $observation.result.CurrentPublicDigest -cnotmatch '^[a-f0-9]{64}$' -or $observation.result.Properties.Count -ne 7) { throw 'Complete current target observation required' }
$expectedNumbers = [ordered]@{ 'Export Policy'=0; 'Key Usage'=2; 'Key Type'=0; 'Length'=256; 'UI Policy.Version'=1; 'UI Policy.Flags'=2 }
foreach ($entry in $expectedNumbers.GetEnumerator()) {
    $property = @($observation.result.Properties | Where-Object Property -CEQ $entry.Key)
    if ($property.Count -ne 1 -or $property[0].State -cne 'match' -or $property[0].Actual -ne $entry.Value) { throw 'Observed numeric target changed' }
}
$algorithm = @($observation.result.Properties | Where-Object Property -CEQ 'Algorithm Name')
if ($algorithm.Count -ne 1 -or $algorithm[0].ActualText -cne 'ECDSA' -or $algorithm[0].ByteLength -ne 12 -or
    $algorithm[0].State -cne 'mismatch') { throw 'Observed algorithm target changed' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Requires non-elevated Windows x64' }
dotnet build $project -c Release --no-restore
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
$frozenBuild = Join-Path $packageRoot 'build'
New-Item -ItemType Directory -Path $frozenBuild > $null
$names = @('Wvac.FirstSoundSignerProbe.exe','Wvac.FirstSoundSignerProbe.dll','Wvac.FirstSoundSignerProbe.deps.json','Wvac.FirstSoundSignerProbe.runtimeconfig.json','Microsoft.Windows.SDK.NET.dll','WinRT.Runtime.dll')
$files = @($names | ForEach-Object {
    $source = Join-Path $sourceBuild $_
    $destination = Join-Path $frozenBuild $_
    if (((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Build link rejected' }
    Copy-Item -LiteralPath $source -Destination $destination
    [ordered]@{ name=$_; sha256=(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash }
})
$leases = [Collections.Generic.List[IO.FileStream]]::new()
try {
    foreach ($name in $names) {
        $leases.Add([IO.File]::Open((Join-Path $frozenBuild $name), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    }
    & (Join-Path $frozenBuild 'Wvac.FirstSoundSignerProbe.exe') --selftest
    if ($LASTEXITCODE -ne 0) { throw 'Frozen selftest under artifact leases failed' }
} finally { foreach ($lease in $leases) { $lease.Dispose() } }
if ((git -C $repoRoot rev-parse HEAD).Trim() -cne $sourceCommit -or (git -C $repoRoot status --porcelain=v1)) { throw 'Source changed during preparation' }
$manifest = [ordered]@{
    schema='WVAC_RESIDUAL_RECOVERY_BUILD_V1'; sourceCommit=$sourceCommit; sourceTree=$sourceTree;
    files=$files; runnerSha256=(Get-FileHash -LiteralPath $runnerPath -Algorithm SHA256).Hash;
    observationSha256=$observationSha256; currentPublicDigest=$observation.result.CurrentPublicDigest;
    userSidSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity.User.Value)));
    maximumDeletes=1; deleteFlags=0; deleteTimeoutMilliseconds=120000;
    historicalOwnership='NOT_PROVEN'; newKeys=0; signAttempts=0
}
$manifestPath = Join-Path $packageRoot 'build-manifest.json'
$stream = [IO.File]::Open($manifestPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
try {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Depth 8))
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
} finally { $stream.Dispose() }
[ordered]@{ status='PREPARED'; sourceCommit=$sourceCommit; files=$files.Count;
    manifestSha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash;
    realKeyOperationsPerformed=$false; executionStarted=$false } | ConvertTo-Json
