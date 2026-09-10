[CmdletBinding()]
param([switch]$ExecuteReviewedRecovery)
$ErrorActionPreference = 'Stop'

# This switch prevents accidental launch. It is not a signature or an approval authority.
$packageRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../out/signer-residual-recovery-v1'))
$buildRoot = Join-Path $packageRoot 'build'
$stateRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'WvacTest/signer-residual-recovery-v1'
$observationPath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../out/signer-residual-inspection-v2/result.json'))

function Assert-PlainPath([string]$Path) {
    $item = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path))
    while ($null -ne $item) {
        if ($item.Exists -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Reparse path rejected' }
        $item = $item.Parent
    }
}

function ConvertFrom-RecoveryJson([string]$Text) {
    # PowerShell can unwrap a one-element array and coerce strings to booleans. Reject
    # ambiguous JSON before conversion, including duplicate names at every depth.
    $options = [Text.Json.JsonDocumentOptions]::new()
    $options.MaxDepth = 16
    $document = [Text.Json.JsonDocument]::Parse($Text, $options)
    try {
        if ($document.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'JSON object required' }
        $pending = [Collections.Generic.Stack[Text.Json.JsonElement]]::new()
        $pending.Push($document.RootElement)
        while ($pending.Count -gt 0) {
            $element = $pending.Pop()
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($property in $element.EnumerateObject()) {
                    if (-not $names.Add($property.Name)) { throw 'Duplicate JSON field rejected' }
                    $pending.Push($property.Value)
                }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
                foreach ($value in $element.EnumerateArray()) { $pending.Push($value) }
            }
        }
        return ConvertFrom-Json -InputObject $Text -NoEnumerate
    } finally { $document.Dispose() }
}

function Test-RecoveryFields($Value, [Collections.IDictionary]$Shape) {
    if ($Value -isnot [PSCustomObject]) { return $false }
    if (@($Value.PSObject.Properties).Count -ne $Shape.Count) { return $false }
    foreach ($field in $Shape.GetEnumerator()) {
        $property = @($Value.PSObject.Properties | Where-Object Name -CEQ $field.Key)
        if ($property.Count -ne 1) { return $false }
        $actual = $property[0].Value
        $valid = switch ($field.Value) {
            'bool' { $actual -is [bool] }
            'string' { $actual -is [string] }
            'nullableString' { $null -eq $actual -or $actual -is [string] }
            'array' { $actual -is [array] }
            'nullableUInt' { $null -eq $actual -or (($actual -is [int] -or $actual -is [long]) -and $actual -ge 0 -and $actual -le [uint32]::MaxValue) }
            default { $false }
        }
        if (-not $valid) { return $false }
    }
    return $true
}

function Test-RecoveryCapture($Value) {
    if ($null -eq $Value -or ($Value -isnot [PSCustomObject] -and $Value -isnot [Collections.IDictionary])) { return $false }
    return $Value.started -is [bool] -and $Value.processExited -is [bool] -and $Value.timedOut -is [bool] -and
        ($Value.exitCode -is [int] -or $Value.exitCode -is [long]) -and $Value.reason -is [string] -and
        $Value.started -and $Value.processExited -and -not $Value.timedOut -and $Value.reason -ceq 'result_received'
}

function Test-RecoveryProperties($Properties, [switch]$Matched) {
    if ($Properties -isnot [array]) { return $false }
    foreach ($property in $Properties) {
        if (-not (Test-RecoveryFields $property ([ordered]@{Property='string'; Expected='nullableUInt'; Actual='nullableUInt';
            State='string'; NativeStatus='nullableString'; ActualText='nullableString'; ByteLength='nullableUInt'}))) { return $false }
    }
    if (-not $Matched) { return $true }
    if ($Properties.Count -ne 7) { return $false }
    $numbers = [ordered]@{ 'Export Policy'=0; 'Key Usage'=2; 'Key Type'=0; 'Length'=256; 'UI Policy.Version'=1; 'UI Policy.Flags'=2 }
    foreach ($entry in $numbers.GetEnumerator()) {
        $value = @($Properties | Where-Object Property -CEQ $entry.Key)
        if ($value.Count -ne 1 -or $value[0].State -cne 'match' -or $value[0].Expected -ne $entry.Value -or
            $value[0].Actual -ne $entry.Value -or $null -ne $value[0].NativeStatus -or
            $null -ne $value[0].ActualText -or $null -ne $value[0].ByteLength) { return $false }
    }
    $algorithm = @($Properties | Where-Object Property -CEQ 'Algorithm Name')
    return $algorithm.Count -eq 1 -and $algorithm[0].State -ceq 'mismatch' -and $algorithm[0].ActualText -ceq 'ECDSA' -and
        $algorithm[0].ByteLength -eq 12 -and $null -eq $algorithm[0].NativeStatus -and
        $null -eq $algorithm[0].Expected -and $null -eq $algorithm[0].Actual
}

function Invoke-FixedRecoveryChild([string]$Argument, [string]$InputText, [int]$TimeoutMilliseconds) {
    if ($Argument -cnotin @('--delete-current-residual-once','--observe-recovery-absence-once')) { throw 'Unexpected child operation' }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $buildRoot 'Wvac.FirstSoundSignerProbe.exe'
    $start.Arguments = $Argument
    $start.WorkingDirectory = $buildRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $child = [Diagnostics.Process]::new()
    $child.StartInfo = $start
    $capture = [ordered]@{ started=$false; processId=$null; startedAtUtc=$null; processExited=$false; timedOut=$false; exitCode=$null; result=$null; reason='not_started' }
    try {
        if (-not $child.Start()) { throw 'Child start failed' }
        $capture.started = $true
        $capture.processId = $child.Id
        $capture.startedAtUtc = $child.StartTime.ToUniversalTime().ToString('o')
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if ($InputText.Length -ne 0) { $child.StandardInput.Write($InputText) }
        $child.StandardInput.Close()
        if (-not $child.WaitForExit($TimeoutMilliseconds)) {
            $capture.timedOut = $true
            $capture.reason = 'timeout_outcome_unknown'
            $child.Kill() # Only the retained exact child object. This does not stop provider-owned UI.
            $capture.processExited = $child.WaitForExit(5000)
        } else {
            $capture.processExited = $true
            if (-not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) { throw 'Output drain incomplete' }
            if ($stdout.Result.Length -gt 16384 -or $stderr.Result.Length -ne 0) { throw 'Unexpected output' }
            $capture.result = ConvertFrom-RecoveryJson $stdout.Result
            $capture.reason = 'result_received'
        }
        if ($capture.processExited) { $capture.exitCode = $child.ExitCode }
    } catch {
        $capture.reason = 'child_outcome_unknown'
        if ($capture.started) {
            try {
                if (-not $child.HasExited) { $child.Kill() }
                $capture.processExited = $child.WaitForExit(5000)
                if ($capture.processExited) { $capture.exitCode = $child.ExitCode }
            } catch { $capture.processExited = $false }
        }
    } finally { $child.Dispose() }
    return $capture
}

function Get-SignerRecoveryOutcome($Deletion, $Absence, [string]$ExpectedPublicDigest) {
    $knownDelete = (Test-RecoveryCapture $Deletion) -and
        (Test-RecoveryFields $Deletion.result ([ordered]@{ Schema='string'; Reason='string'; PresenceBefore='string';
            TargetMatched='bool'; DeleteAttempted='bool'; DeleteStatus='nullableString'; DeleteResultRecorded='bool';
            KeyFreeStatus='nullableString'; ProviderFreeStatus='nullableString'; FinalRecordSaved='bool'; FailureStatus='nullableString';
            Properties='array'; CurrentPublicDigest='nullableString'; RetryProhibited='bool'; HistoricalOwnership='string' })) -and
        $Deletion.result.Schema -ceq 'WVAC_SIGNER_RESIDUAL_DELETE_V1' -and $Deletion.result.RetryProhibited -and
        $Deletion.result.HistoricalOwnership -ceq 'NOT_PROVEN' -and (Test-RecoveryProperties $Deletion.result.Properties)
    $deleteReturned = $knownDelete -and $Deletion.exitCode -eq 0 -and $Deletion.result.FinalRecordSaved -and
        $Deletion.result.ProviderFreeStatus -ceq '0x00000000' -and $null -eq $Deletion.result.FailureStatus
    $absent = (Test-RecoveryCapture $Absence) -and
        (Test-RecoveryFields $Absence.result ([ordered]@{ Schema='string'; Presence='string'; Reason='string'; OpenStatus='nullableString';
            KeyFreeStatus='nullableString'; ProviderFreeStatus='nullableString'; Complete='bool' })) -and $Absence.exitCode -eq 0 -and
        $Absence.result.Schema -ceq 'WVAC_SIGNER_RESIDUAL_ABSENCE_V1' -and $Absence.result.Complete -and
        $Absence.result.Presence -ceq 'absent' -and $Absence.result.Reason -ceq 'key_not_found' -and
        $Absence.result.OpenStatus -ceq '0x80090016' -and $Absence.result.ProviderFreeStatus -ceq '0x00000000' -and
        $null -eq $Absence.result.KeyFreeStatus
    $outcome = [ordered]@{ status='OUTCOME_UNKNOWN'; residualResolved=$false; currentKeyAbsent=[bool]$absent }
    if ($deleteReturned -and $absent -and $Deletion.result.TargetMatched -and $Deletion.result.DeleteAttempted -and
        $Deletion.result.DeleteStatus -ceq '0x00000000' -and $Deletion.result.DeleteResultRecorded -and
        $Deletion.result.Reason -ceq 'delete_returned_success' -and $null -eq $Deletion.result.KeyFreeStatus -and
        $Deletion.result.PresenceBefore -ceq 'present' -and (Test-RecoveryProperties $Deletion.result.Properties -Matched) -and
        $ExpectedPublicDigest -cmatch '^[a-f0-9]{64}$' -and $Deletion.result.CurrentPublicDigest -ceq $ExpectedPublicDigest) {
        $outcome.status = 'DELETED_AND_ABSENT'
        $outcome.residualResolved = $true
    } elseif ($deleteReturned -and $absent -and -not $Deletion.result.DeleteAttempted -and -not $Deletion.result.TargetMatched -and
        $Deletion.result.PresenceBefore -ceq 'absent' -and $Deletion.result.Reason -ceq 'current_target_already_absent' -and
        $null -eq $Deletion.result.DeleteStatus -and -not $Deletion.result.DeleteResultRecorded -and
        $null -eq $Deletion.result.KeyFreeStatus -and $null -eq $Deletion.result.CurrentPublicDigest -and
        $Deletion.result.Properties.Count -eq 0) {
        $outcome.status = 'ALREADY_ABSENT_NO_DELETE'
        $outcome.residualResolved = $true
    } elseif ($knownDelete -and $Deletion.exitCode -ne 0 -and $Deletion.result.PresenceBefore -ceq 'present' -and
        $Deletion.result.TargetMatched -and $Deletion.result.DeleteAttempted -and $Deletion.result.DeleteResultRecorded -and
        $Deletion.result.Reason -ceq 'delete_returned_failure' -and $Deletion.result.DeleteStatus -cmatch '^0x[0-9A-F]{8}$' -and
        $Deletion.result.DeleteStatus -cne '0x00000000') {
        $outcome.status = 'DELETE_FAILED'
    } elseif ($knownDelete -and -not $Deletion.result.DeleteAttempted -and
        $null -eq $Deletion.result.DeleteStatus -and -not $Deletion.result.DeleteResultRecorded) {
        $outcome.status = 'TARGET_NOT_DELETED'
    }
    return $outcome
}

if (-not $ExecuteReviewedRecovery) {
    Write-Output 'PREPARED ONLY. This is a single irreversible deletion of the separately approved current test key. No key API called.'
    return
}

Assert-PlainPath $packageRoot
Assert-PlainPath $buildRoot
Assert-PlainPath (Split-Path -Parent $observationPath)
Assert-PlainPath $stateRoot
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [OperatingSystem]::IsWindows() -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64' -or
    [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Requires non-elevated Windows x64' }
$userDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($identity.User.Value)))
$manifest = Get-Content -LiteralPath (Join-Path $packageRoot 'build-manifest.json') -Raw | ConvertFrom-Json
if ($manifest.schema -cne 'WVAC_RESIDUAL_RECOVERY_BUILD_V1' -or $manifest.userSidSha256 -cne $userDigest -or
    $manifest.maximumDeletes -ne 1 -or $manifest.deleteFlags -ne 0 -or $manifest.deleteTimeoutMilliseconds -ne 120000) { throw 'Recovery manifest mismatch' }
if ((Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash -cne $manifest.runnerSha256) { throw 'Runner digest mismatch' }
$expectedNames = @('Wvac.FirstSoundSignerProbe.exe','Wvac.FirstSoundSignerProbe.dll','Wvac.FirstSoundSignerProbe.deps.json','Wvac.FirstSoundSignerProbe.runtimeconfig.json','Microsoft.Windows.SDK.NET.dll','WinRT.Runtime.dll')
if ($manifest.files.Count -ne 6) { throw 'Build file count mismatch' }
$leases = [Collections.Generic.List[IO.FileStream]]::new()
$record = $null
try {
    # Keep each verified artifact open against replacement through both fixed child invocations.
    foreach ($name in $expectedNames) {
        $entry = @($manifest.files | Where-Object name -CEQ $name)
        if ($entry.Count -ne 1) { throw 'Build member mismatch' }
        $path = Join-Path $buildRoot $name
        if (((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Build link rejected' }
        $lease = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $leases.Add($lease)
        $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($lease))
        if ($actual -cne $entry[0].sha256) { throw 'Build digest mismatch' }
    }
    if (((Get-Item -LiteralPath $observationPath).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Observation link rejected' }
    $observationLease = [IO.File]::Open($observationPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $leases.Add($observationLease)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($observationLease)) -cne $manifest.observationSha256) { throw 'Observation digest mismatch' }
    $observationLease.Position = 0
    $reader = [IO.StreamReader]::new($observationLease, [Text.Encoding]::UTF8, $true, 4096, $true)
    try { $observation = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    if ($observation.schema -cne 'WVAC_RESIDUAL_INSPECTION_RUN_V2' -or -not $observation.started -or
        -not $observation.processExited -or $observation.timedOut -or $observation.exitCode -ne 0 -or
        $observation.reason -cne 'result_received' -or $observation.result.Schema -cne 'WVAC_SIGNER_RESIDUAL_INSPECTION_V2' -or
        -not $observation.result.Complete -or $observation.result.Presence -cne 'present' -or
        $observation.result.CurrentPublicDigest -cnotmatch '^[a-f0-9]{64}$') { throw 'Current target observation incomplete' }
    if ($manifest.currentPublicDigest -cne $observation.result.CurrentPublicDigest) { throw 'Approved target digest mismatch' }
    if (Test-Path -LiteralPath $stateRoot) { throw 'Recovery state already exists; no retry or overwrite' }
    New-Item -ItemType Directory -Path $stateRoot > $null
    Assert-PlainPath $stateRoot
    $launch = [IO.File]::Open((Join-Path $stateRoot 'launch-once.json'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $launchBytes = [Text.Encoding]::UTF8.GetBytes((@{ schema='WVAC_SIGNER_RECOVERY_LAUNCH_V1'; sourceCommit=$manifest.sourceCommit;
            manifestSha256=(Get-FileHash -LiteralPath (Join-Path $packageRoot 'build-manifest.json') -Algorithm SHA256).Hash;
            retryProhibited=$true } | ConvertTo-Json -Compress))
        $launch.Write($launchBytes, 0, $launchBytes.Length)
        $launch.Flush($true)
    } finally { $launch.Dispose() }
    $record = [ordered]@{ schema='WVAC_SIGNER_RESIDUAL_RECOVERY_RUN_V1'; deletion=$null; absence=$null;
        status='OUTCOME_UNKNOWN'; residualResolved=$false; currentKeyAbsent=$false; retryProhibited=$true; historicalOwnership='NOT_PROVEN' }
    $record.deletion = Invoke-FixedRecoveryChild '--delete-current-residual-once' ($manifest.currentPublicDigest + "`n") 120000
    # A fresh process performs only OpenProvider/OpenKey/Free. Its absence result never replaces
    # a failed, unrecorded, or unknown deletion result.
    if ($record.deletion.started -and $record.deletion.processExited -and
        (Test-Path -LiteralPath (Join-Path $stateRoot 'delete-once.jsonl'))) {
        $record.absence = Invoke-FixedRecoveryChild '--observe-recovery-absence-once' '' 15000
    }
    $outcome = Get-SignerRecoveryOutcome $record.deletion $record.absence $manifest.currentPublicDigest
    $record.status = $outcome.status
    $record.residualResolved = $outcome.residualResolved
    $record.currentKeyAbsent = $outcome.currentKeyAbsent
} finally {
    foreach ($lease in $leases) { $lease.Dispose() }
    if ($null -ne $record) {
        $record | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $stateRoot 'result.json') -Encoding utf8
    }
}
# Detailed current-target/PID evidence stays in the local incident record. This output is a summary.
[ordered]@{ status=$record.status; residualResolved=$record.residualResolved; currentKeyAbsent=$record.currentKeyAbsent;
    deletionStarted=$record.deletion.started; deletionProcessExited=$record.deletion.processExited;
    deleteAttempted=$record.deletion.result.DeleteAttempted; deleteStatus=$record.deletion.result.DeleteStatus;
    absence=$record.absence.result.Presence; retryProhibited=$true } | ConvertTo-Json
if (-not $record.residualResolved) { exit 2 }
