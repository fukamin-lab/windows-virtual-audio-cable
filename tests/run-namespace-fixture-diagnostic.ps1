[CmdletBinding()]
param([switch]$ExplicitOptIn, [switch]$ContractSelfTest)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$domain = 'WVAC_NAMESPACE_FIXTURE_V1'
$prefix = 'wvac-namespace-fixture-'
$caseNames = @('Idle', 'DirectoryOpen', 'DirectoryConfirm', 'MembershipRead', 'FileOpen', 'FileRead', 'FileConfirm', 'InsertEntry')
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\', '/')

function Assert-RegularAncestors([string]$path) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    while ($null -ne $item) {
        if ($item -isnot [IO.DirectoryInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'nonregular_ancestor'
        }
        $item = $item.Parent
    }
}
function Get-Creation([string]$line) {
    $value = ConvertFrom-Json -InputObject $line -ErrorAction Stop
    if ($value -isnot [pscustomobject] -or
        (@($value.PSObject.Properties.Name | Sort-Object) -join '|') -cne 'code|rootLeaf|state' -or
        $value.code -cne $domain -or $value.state -cne 'created' -or
        $value.rootLeaf -isnot [string] -or $value.rootLeaf -cnotmatch '^wvac-namespace-fixture-[0-9a-f]{32}$') {
        throw 'invalid_creation_record'
    }
    return $value
}
function Get-OwnedRoot($creation) {
    # Only the first record of this owned child, or this script's self-test creation, is supplied.
    $leaf = $creation.rootLeaf
    if ($leaf -isnot [string] -or $leaf -cnotmatch '^wvac-namespace-fixture-[0-9a-f]{32}$') { throw 'invalid_root_leaf' }
    $full = [IO.Path]::GetFullPath((Join-Path $tempBase $leaf))
    if ([IO.Path]::GetDirectoryName($full) -cne $tempBase -or [IO.Path]::GetFileName($full) -cne $leaf) { throw 'root_outside_temp' }
    return $full
}
function Assert-OwnedTree([string]$root, $creation) {
    if ($root -cne (Get-OwnedRoot $creation)) { throw 'root_binding_mismatch' }
    Assert-RegularAncestors $root
    $items = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)
    if ($items.Count -eq 0) { return } # Created, then failed before marker: still exactly empty.
    $marker = Join-Path $root 'fixture-owner.txt'
    $markerItem = Get-Item -LiteralPath $marker -Force -ErrorAction Stop
    if ($markerItem.PSIsContainer -or ($markerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $markerItem.Length -gt 256 -or [IO.File]::ReadAllText($marker) -cne ($domain + '|' + $creation.rootLeaf)) {
        throw 'owner_marker_mismatch'
    }
    foreach ($item in $items) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'reparse_item' }
        if ($item.Name -ceq 'fixture-owner.txt' -and -not $item.PSIsContainer) { continue }
        if (-not $item.PSIsContainer -or $caseNames -cnotcontains $item.Name) { throw 'mixed_root' }
        # Nonrecursive traversal: never enumerate through a link before checking its attributes.
        foreach ($child in @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop)) {
            if ($child.PSIsContainer -or ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                ($child.Name -cne 'seed.bin' -and -not ($item.Name -ceq 'InsertEntry' -and $child.Name -ceq 'probe.bin'))) {
                throw 'mixed_case'
            }
            if ($child.Length -ne 8 -or ([IO.File]::ReadAllBytes($child.FullName) -join ',') -cne '1,3,5,7,11,13,17,19') {
                throw 'unexpected_file_content'
            }
        }
    }
}
function Remove-OwnedTree([string]$root, $creation) {
    Assert-OwnedTree $root $creation
    Remove-Item -LiteralPath $root -Recurse -ErrorAction Stop
    if (Test-Path -LiteralPath $root) { throw 'cleanup_not_absent' }
}
function Get-Final([string]$line, $creation) {
    $value = ConvertFrom-Json -InputObject $line -ErrorAction Stop
    foreach ($flag in @('nativeFixtureExecuted', 'ownedTempFilesMutated', 'cleanupRequiresProcessExit')) {
        if ($value.$flag -isnot [bool] -or $value.$flag -ne $true) { throw 'invalid_true_flag' }
    }
    foreach ($flag in @('installedRuntimeProbed', 'systemMutated', 'liveAdmission', 'actorIdentified', 'continuousStabilityProven')) {
        if ($value.$flag -isnot [bool] -or $value.$flag -ne $false) { throw 'invalid_false_flag' }
    }
    if ($value -isnot [pscustomobject] -or $value.code -cne $domain -or
        $value.rootLeaf -cne $creation.rootLeaf -or $value.state -cnotin @('observed', 'drain_uncertain') -or
        $value.scope -cne 'owned_temp_namespace_fixture' -or $value.nativeFixtureExecuted -ne $true -or
        $value.ownedTempFilesMutated -ne $true -or $value.installedRuntimeProbed -ne $false -or
        $value.systemMutated -ne $false -or $value.liveAdmission -ne $false -or $value.actorIdentified -ne $false -or
        $value.cleanupRequiresProcessExit -ne $true -or $value.continuousStabilityProven -ne $false) { throw 'invalid_final_record' }
    $cases = @($value.observations)
    if ($cases.Count -lt 1 -or $cases.Count -gt 8 -or ($value.state -ceq 'observed' -and $cases.Count -ne 8)) { throw 'invalid_case_count' }
    for ($i = 0; $i -lt $cases.Count; $i++) {
        if ($cases[$i].caseName -cne $caseNames[$i]) { throw 'invalid_case_order' }
    }
    return $value
}
function Require-Rejection([scriptblock]$action) {
    $rejected = $false
    try { & $action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'contract_expected_rejection' }
}
function Stop-OwnedProcess($child) {
    # Works only on the caller's retained Process object. Dispose alone does not stop a process.
    try {
        if ($child.HasExited) { return $true }
        try { $child.Kill() }
        catch { if (-not $child.HasExited) { return $false } }
        return $child.WaitForExit(10000)
    }
    catch { return $false }
}
function Get-OutcomeFailure($final, [int]$childExit, [bool]$timedOut, [int]$stderrLength) {
    if ($timedOut -or $stderrLength -ne 0 -or ($final.state -ceq 'observed' -and $childExit -ne 0) -or
        ($final.state -ceq 'drain_uncertain' -and $childExit -ne 1)) { return 'fixture_outcome_unconfirmed' }
    if ($final.state -ceq 'drain_uncertain') { return 'drain_uncertain' }
    return $null
}
function Get-ExitFailure([bool]$started, [bool]$exited) {
    if ($started -and -not $exited) { return 'child_exit_unconfirmed' }
    return $null
}

if ($ContractSelfTest -and -not $ExplicitOptIn) {
    Assert-RegularAncestors $tempBase
    $leaf = $prefix + [Guid]::NewGuid().ToString('N')
    $record = [pscustomobject]@{ code = $domain; state = 'created'; rootLeaf = $leaf }
    $null = Get-Creation ($record | ConvertTo-Json -Compress)
    foreach ($bad in @('../other', ($prefix + ('a' * 31)), ($prefix + ('A' * 32)), ($leaf + '\other'))) {
        Require-Rejection { Get-Creation (@{ code = $domain; state = 'created'; rootLeaf = $bad } | ConvertTo-Json -Compress) }
    }
    Require-Rejection { Get-Creation (@{ code = $domain; state = 'created'; rootLeaf = $leaf; extra = 1 } | ConvertTo-Json -Compress) }
    Require-Rejection { Get-Creation 'malformed' }
    $root = Get-OwnedRoot $record
    $null = [IO.Directory]::CreateDirectory($root) # Exact creation record held by this script; pure guard IO only.
    try {
        Assert-OwnedTree $root $record
        [IO.File]::WriteAllText((Join-Path $root 'fixture-owner.txt'), $domain + '|' + $leaf)
        $directory = Join-Path $root 'Idle'
        $null = [IO.Directory]::CreateDirectory($directory)
        $seed = Join-Path $directory 'seed.bin'
        [IO.File]::WriteAllBytes($seed, [byte[]]@(1, 3, 5, 7, 11, 13, 17, 19))
        Assert-OwnedTree $root $record
        Require-Rejection { Assert-OwnedTree $tempBase $record }
        $extra = Join-Path $directory 'foreign.txt'
        [IO.File]::WriteAllText($extra, 'guard-selftest-owned')
        Require-Rejection { Assert-OwnedTree $root $record }
        Remove-Item -LiteralPath $extra -ErrorAction Stop # Own exact test file, no recursive cleanup/bypass.
        [IO.File]::WriteAllBytes($seed, [byte[]]@(0))
        Require-Rejection { Assert-OwnedTree $root $record }
        [IO.File]::WriteAllBytes($seed, [byte[]]@(1, 3, 5, 7, 11, 13, 17, 19))
        $final = [ordered]@{ code = $domain; state = 'drain_uncertain'; rootLeaf = $leaf; scope = 'owned_temp_namespace_fixture';
            nativeFixtureExecuted = $true; ownedTempFilesMutated = $true; installedRuntimeProbed = $false; systemMutated = $false;
            liveAdmission = $false; actorIdentified = $false; cleanupRequiresProcessExit = $true; continuousStabilityProven = $false;
            observations = @(@{ caseName = 'Idle' }) }
        $null = Get-Final ($final | ConvertTo-Json -Depth 8 -Compress) $record
        $final.liveAdmission = $true
        Require-Rejection { Get-Final ($final | ConvertTo-Json -Depth 8 -Compress) $record }
        $final.liveAdmission = 'false'
        Require-Rejection { Get-Final ($final | ConvertTo-Json -Depth 8 -Compress) $record }
        $final.liveAdmission = $false; $final.rootLeaf = $prefix + ('b' * 32)
        Require-Rejection { Get-Final ($final | ConvertTo-Json -Depth 8 -Compress) $record }
        if ((Get-OutcomeFailure ([pscustomobject]@{ state = 'drain_uncertain' }) 1 $false 0) -cne 'drain_uncertain' -or
            $null -ne (Get-OutcomeFailure ([pscustomobject]@{ state = 'observed' }) 0 $false 0) -or
            (Get-OutcomeFailure ([pscustomobject]@{ state = 'observed' }) 0 $true 0) -cne 'fixture_outcome_unconfirmed') {
            throw 'outcome_contract_failed'
        }
        foreach ($mode in @('already_exited', 'kill_then_exit', 'kill_exit_race', 'kill_rejected', 'wait_throws')) {
            $fake = [pscustomobject]@{ HasExited = ($mode -ceq 'already_exited'); Mode = $mode; Kills = 0; Waits = 0 }
            $fake | Add-Member ScriptMethod Kill {
                $this.Kills++
                if ($this.Mode -ceq 'kill_rejected') { throw 'fake_kill_failure' }
                $this.HasExited = $true
                if ($this.Mode -ceq 'kill_exit_race') { throw 'fake_exit_race' }
            }
            $fake | Add-Member ScriptMethod WaitForExit {
                param($bound)
                $this.Waits++
                if ($bound -ne 10000 -or $this.Mode -ceq 'wait_throws') { throw 'fake_wait_failure' }
                return $this.HasExited
            }
            $confirmed = Stop-OwnedProcess $fake
            $exitFailure = Get-ExitFailure $true $confirmed
            if ($confirmed -ne ($mode -cnotin @('kill_rejected', 'wait_throws')) -or
                $fake.Kills -ne $(if ($mode -ceq 'already_exited') { 0 } else { 1 }) -or
                ($confirmed -and $null -ne $exitFailure) -or
                (-not $confirmed -and $exitFailure -cne 'child_exit_unconfirmed')) { throw 'stop_contract_failed' }
        }
    }
    finally { Remove-OwnedTree $root $record }
    [ordered]@{ code = 'WVAC_NAMESPACE_FIXTURE_CONTRACT_V1'; ok = $true; nativeFixtureExecuted = $false;
        ownedTempCleanupVerified = $true; systemMutated = $false; liveAdmission = $false } | ConvertTo-Json -Compress
    exit 0
}
if (-not $ExplicitOptIn -or $ContractSelfTest) {
    [ordered]@{ code = $domain; state = 'explicit_opt_in_required'; nativeFixtureExecuted = $false; systemMutated = $false } | ConvertTo-Json -Compress
    exit 1
}

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$executable = Join-Path $projectRoot 'tests\live\Wvac.FirstSoundGateS2\bin\Release\net10.0-windows10.0.26100.0\win-x64\Wvac.FirstSoundGateS2.exe'
$process = $null; $started = $false; $exited = $false; $timedOut = $false
$creation = $null; $final = $null; $root = $null; $cleanup = $false; $failure = $null; $childExit = $null
$stdoutTask = $null; $stderrTask = $null
try {
    Assert-RegularAncestors $tempBase
    Assert-RegularAncestors ([IO.Path]::GetDirectoryName($executable))
    $binary = Get-Item -LiteralPath $executable -Force -ErrorAction Stop
    if ($binary.PSIsContainer -or ($binary.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'invalid_executable' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $executable; $start.Arguments = 'namespace-fixture-once --explicit-opt-in'
    $start.WorkingDirectory = $projectRoot; $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process; $process.StartInfo = $start
    $started = $process.Start()
    if (-not $started) { throw 'child_not_started' }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync(); $stderrTask = $process.StandardError.ReadToEndAsync()
    $exited = $process.WaitForExit(60000)
    if (-not $exited) { $timedOut = $true }
}
catch { $failure = 'fixture_outcome_unconfirmed' }
finally {
    if ($started -and -not $exited) { $exited = Stop-OwnedProcess $process }
    $exitFailure = Get-ExitFailure $started $exited
    if ($null -ne $exitFailure) { $failure = $exitFailure }
    # Even after a wait/kill exception, collect this child's creation record once exit is confirmed.
    if ($exited) {
        try {
            $childExit = $process.ExitCode
            if ($null -eq $stdoutTask -or $null -eq $stderrTask -or
                -not $stdoutTask.Wait(10000) -or -not $stderrTask.Wait(10000)) { throw 'child_output_unconfirmed' }
            $raw = $stdoutTask.Result
            if ($raw.Length -gt 131072) { throw 'oversize_output' }
            $lines = @($raw -split '\r?\n' | Where-Object { $_.Length -gt 0 })
            if ($lines.Count -lt 1) { throw 'missing_creation_record' }
            $creation = Get-Creation $lines[0]; $root = Get-OwnedRoot $creation
            if ($lines.Count -ne 2) { throw 'invalid_record_count' }
            $final = Get-Final $lines[1] $creation
            $outcomeFailure = Get-OutcomeFailure $final $childExit $timedOut $stderrTask.Result.Length
            if ($null -ne $outcomeFailure) { $failure = $outcomeFailure }
        }
        catch { $failure = 'fixture_outcome_unconfirmed' }
    }
    # No tree cleanup while the child is alive or without its strict creation record.
    if ($exited -and $null -ne $creation -and $null -ne $root) {
        try { Remove-OwnedTree $root $creation; $cleanup = $true }
        catch { $failure = 'owned_cleanup_unconfirmed' }
    }
    if ($null -ne $process) { $process.Dispose() }
}
[ordered]@{ code = 'WVAC_NAMESPACE_FIXTURE_PARENT_V1'; state = $(if ($null -eq $failure) { 'observed' } else { $failure });
    childStarted = $started; childExited = $exited; childExitCode = $childExit; timedOut = $timedOut;
    creationRecord = $creation; fixture = $final; ownedTempCleanupVerified = $cleanup;
    systemMutated = $false; installedRuntimeProbed = $false; liveAdmission = $false; actorIdentified = $false } | ConvertTo-Json -Depth 16 -Compress
if ($null -ne $failure -or -not $cleanup) { exit 1 }
exit 0
