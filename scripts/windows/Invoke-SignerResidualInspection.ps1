[CmdletBinding()]
param([switch]$ExecuteReviewedInspection)
$ErrorActionPreference = 'Stop'
$inspectionRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../out/signer-residual-inspection-v2'))
$manifestPath = Join-Path $inspectionRoot 'build-manifest.json'
if (-not $ExecuteReviewedInspection) {
    Write-Output 'PREPARED ONLY. Fresh owner approval is required for the fixed read-only inspection. No key API called.'
    return
}
# This switch prevents accidental launch; it does not authenticate or replace owner approval.
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.schema -ne 'WVAC_RESIDUAL_INSPECTION_BUILD_V2') { throw 'manifest schema mismatch' }
$buildRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../tests/live/Wvac.FirstSoundSignerProbe/bin/Release/net10.0-windows10.0.26100.0/win-x64'))
$expectedNames = @('Wvac.FirstSoundSignerProbe.exe','Wvac.FirstSoundSignerProbe.dll','Wvac.FirstSoundSignerProbe.deps.json','Wvac.FirstSoundSignerProbe.runtimeconfig.json','Microsoft.Windows.SDK.NET.dll','WinRT.Runtime.dll')
if ($manifest.files.Count -ne 6) { throw 'manifest file count mismatch' }
foreach ($name in $expectedNames) {
    $entry = @($manifest.files | Where-Object name -CEQ $name)
    if ($entry.Count -ne 1 -or (Get-FileHash -LiteralPath (Join-Path $buildRoot $name) -Algorithm SHA256).Hash -cne $entry[0].sha256) {
        throw 'build digest mismatch'
    }
}
if ((Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash -cne $manifest.runnerSha256) { throw 'runner digest mismatch' }
$attemptPath = Join-Path $inspectionRoot 'attempt-once.txt'
$claim = [IO.File]::Open($attemptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
$claim.Dispose()
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = Join-Path $buildRoot 'Wvac.FirstSoundSignerProbe.exe'
$start.Arguments = '--inspect-residual-once'
$start.WorkingDirectory = $buildRoot
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$child = [Diagnostics.Process]::new()
$child.StartInfo = $start
$record = [ordered]@{ schema='WVAC_RESIDUAL_INSPECTION_RUN_V2'; started=$false; timedOut=$false; processExited=$false; exitCode=$null; result=$null; reason='not_started'; retryProhibited=$true }
try {
    if (-not $child.Start()) { throw 'process start failed' }
    $record.started = $true
    $stdout = $child.StandardOutput.ReadToEndAsync()
    $stderr = $child.StandardError.ReadToEndAsync()
    if (-not $child.WaitForExit(15000)) {
        $record.timedOut = $true
        $record.reason = 'timeout_observation_unknown'
        $child.Kill() # Only this exact process object; the fixed reader creates no children.
        $record.processExited = $child.WaitForExit(5000)
    } else {
        $record.processExited = $true
        if (-not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) { throw 'output drain incomplete' }
        if ($stdout.Result.Length -gt 16384 -or $stderr.Result.Length -ne 0) { throw 'unexpected output' }
        $result = $stdout.Result | ConvertFrom-Json
        if ($result.Schema -ne 'WVAC_SIGNER_RESIDUAL_INSPECTION_V2') { throw 'result schema mismatch' }
        $record.result = $result
        $record.reason = 'result_received'
    }
    if ($record.processExited) { $record.exitCode = $child.ExitCode }
} catch {
    $record.reason = 'runner_failure_observation_unknown'
    if ($record.started) {
        try {
            if (-not $child.HasExited) { $child.Kill() }
            $record.processExited = $child.WaitForExit(5000)
        } catch { $record.processExited = $false }
    }
} finally {
    $child.Dispose()
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $inspectionRoot 'result.json') -Encoding utf8
}
$record | ConvertTo-Json -Depth 8
if (-not $record.processExited -or $record.timedOut -or $record.reason -ne 'result_received' -or $record.exitCode -ne 0) { exit 2 }
