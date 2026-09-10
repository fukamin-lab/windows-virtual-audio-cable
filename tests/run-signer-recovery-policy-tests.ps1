$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/windows/Invoke-SignerResidualRecovery.ps1') > $null
$count = 0
$digest = 'a' * 64
function New-Properties {
    $numbers = [ordered]@{ 'Export Policy'=0; 'Key Usage'=2; 'Key Type'=0; 'Length'=256; 'UI Policy.Version'=1; 'UI Policy.Flags'=2 }
    foreach ($entry in $numbers.GetEnumerator()) {
        [PSCustomObject]@{ Property=$entry.Key; Expected=$entry.Value; Actual=$entry.Value; State='match'; NativeStatus=$null; ActualText=$null; ByteLength=$null }
    }
    [PSCustomObject]@{ Property='Algorithm Name'; Expected=$null; Actual=$null; State='mismatch'; NativeStatus=$null; ActualText='ECDSA'; ByteLength=12 }
}
function New-Deletion {
    return [PSCustomObject]@{ started=$true; processExited=$true; timedOut=$false; exitCode=0; reason='result_received'; result=[PSCustomObject]@{
        Schema='WVAC_SIGNER_RESIDUAL_DELETE_V1'; Reason='delete_returned_success'; PresenceBefore='present'; TargetMatched=$true;
        DeleteAttempted=$true; DeleteStatus='0x00000000'; DeleteResultRecorded=$true; KeyFreeStatus=$null; ProviderFreeStatus='0x00000000';
        FinalRecordSaved=$true; FailureStatus=$null; CurrentPublicDigest=$digest; Properties=@(New-Properties);
        RetryProhibited=$true; HistoricalOwnership='NOT_PROVEN' } }
}
function New-Absence {
    return [PSCustomObject]@{ started=$true; processExited=$true; timedOut=$false; exitCode=0; reason='result_received'; result=[PSCustomObject]@{
        Schema='WVAC_SIGNER_RESIDUAL_ABSENCE_V1'; Presence='absent'; Reason='key_not_found'; OpenStatus='0x80090016';
        KeyFreeStatus=$null; ProviderFreeStatus='0x00000000'; Complete=$true } }
}
function Assert-Outcome($Deletion, $Absence, [bool]$Expected, [string]$Status, [bool]$CurrentAbsent) {
    $result = Get-SignerRecoveryOutcome $Deletion $Absence $digest
    if ($result.residualResolved -ne $Expected -or $result.status -cne $Status -or $result.currentKeyAbsent -ne $CurrentAbsent) {
        throw "Recovery outcome assertion: expected $Status, actual $($result.status)"
    }
    $script:count++
}
Assert-Outcome (New-Deletion) (New-Absence) $true 'DELETED_AND_ABSENT' $true
Assert-Outcome (New-Deletion) $null $false 'OUTCOME_UNKNOWN' $false
foreach ($case in @('not_started','alive','timeout','bad_exit','bad_output','bad_schema','not_recorded','provider_free_failed','key_free_present','failure_status','wrong_digest')) {
    $deletion = New-Deletion
    switch ($case) {
        not_started { $deletion.started=$false }
        alive { $deletion.processExited=$false }
        timeout { $deletion.timedOut=$true }
        bad_exit { $deletion.exitCode=2 }
        bad_output { $deletion.reason='child_outcome_unknown' }
        bad_schema { $deletion.result.Schema='OTHER' }
        not_recorded { $deletion.result.DeleteResultRecorded=$false }
        provider_free_failed { $deletion.result.ProviderFreeStatus='0x80090020' }
        key_free_present { $deletion.result.KeyFreeStatus='0x00000000' }
        failure_status { $deletion.result.FailureStatus='0x80090009' }
        wrong_digest { $deletion.result.CurrentPublicDigest='b' * 64 }
    }
    Assert-Outcome $deletion (New-Absence) $false 'OUTCOME_UNKNOWN' $true
}
$deletion = New-Deletion
$deletion.result.FinalRecordSaved=$false
Assert-Outcome $deletion (New-Absence) $false 'OUTCOME_UNKNOWN' $true
foreach ($case in @('not_started','alive','timeout','bad_exit','bad_schema','present','incomplete','wrong_status','provider_free_failed','key_free_present')) {
    $absence = New-Absence
    switch ($case) {
        not_started { $absence.started=$false }
        alive { $absence.processExited=$false }
        timeout { $absence.timedOut=$true }
        bad_exit { $absence.exitCode=2 }
        bad_schema { $absence.result.Schema='OTHER' }
        present { $absence.result.Presence='present' }
        incomplete { $absence.result.Complete=$false }
        wrong_status { $absence.result.OpenStatus='0x80090009' }
        provider_free_failed { $absence.result.ProviderFreeStatus='0x80090020' }
        key_free_present { $absence.result.KeyFreeStatus='0x00000000' }
    }
    Assert-Outcome (New-Deletion) $absence $false 'OUTCOME_UNKNOWN' $false
}
$deletion = New-Deletion
$deletion.exitCode=2; $deletion.result.DeleteStatus='0x80090009'; $deletion.result.Reason='delete_returned_failure'
# A failed deletion stays failed even when the independent current-state observation is absent.
Assert-Outcome $deletion (New-Absence) $false 'DELETE_FAILED' $true
$deletion = New-Deletion
$deletion.exitCode=2; $deletion.result.DeleteAttempted=$false; $deletion.result.TargetMatched=$false
$deletion.result.DeleteStatus=$null; $deletion.result.DeleteResultRecorded=$false; $deletion.result.Reason='current_target_public_digest_changed'
Assert-Outcome $deletion (New-Absence) $false 'TARGET_NOT_DELETED' $true
$deletion = New-Deletion
$deletion.result.DeleteAttempted=$false; $deletion.result.TargetMatched=$false; $deletion.result.PresenceBefore='absent'
$deletion.result.DeleteStatus=$null; $deletion.result.DeleteResultRecorded=$false; $deletion.result.CurrentPublicDigest=$null
$deletion.result.Properties=@()
$deletion.result.Reason='current_target_already_absent'
Assert-Outcome $deletion (New-Absence) $true 'ALREADY_ABSENT_NO_DELETE' $true

# Reject coercion, arrays, missing fields and producer-inconsistent success claims.
foreach ($field in @('TargetMatched','DeleteAttempted','DeleteResultRecorded','FinalRecordSaved','RetryProhibited')) {
    foreach ($value in @('false', 'true', 0, 1, $null)) {
        $deletion = New-Deletion
        $deletion.result.$field = $value
        Assert-Outcome $deletion (New-Absence) $false 'OUTCOME_UNKNOWN' $true
    }
}
foreach ($value in @('false','true',0,1,$null)) {
    $absence = New-Absence
    $absence.result.Complete=$value
    Assert-Outcome (New-Deletion) $absence $false 'OUTCOME_UNKNOWN' $false
}
foreach ($target in @('deletion','absence')) {
    foreach ($field in @('started','processExited','timedOut','exitCode')) {
        $deletion = New-Deletion; $absence = New-Absence
        $capture = if ($target -eq 'deletion') { $deletion } else { $absence }
        $capture.$field = if ($field -eq 'exitCode') { '0' } else { 'false' }
        Assert-Outcome $deletion $absence $false 'OUTCOME_UNKNOWN' ($target -eq 'deletion')
    }
    $deletion = New-Deletion; $absence = New-Absence
    $capture = if ($target -eq 'deletion') { $deletion } else { $absence }
    $capture.result = @($capture.result)
    Assert-Outcome $deletion $absence $false 'OUTCOME_UNKNOWN' ($target -eq 'deletion')
}
foreach ($case in @('missing_boolean','missing_nullable','extra_field','wrong_presence','wrong_property_number',
    'wrong_property_state','missing_properties','duplicate_property','string_length','float_exit','false_ownership')) {
    $deletion = New-Deletion
    switch ($case) {
        missing_boolean { $deletion.result.PSObject.Properties.Remove('DeleteAttempted') }
        missing_nullable { $deletion.result.PSObject.Properties.Remove('KeyFreeStatus') }
        extra_field { $deletion.result | Add-Member NoteProperty Extra 1 }
        wrong_presence { $deletion.result.PresenceBefore='absent' }
        wrong_property_number { $deletion.result.Properties[0].Actual='0' }
        wrong_property_state { $deletion.result.Properties[0].State='mismatch' }
        missing_properties { $deletion.result.Properties=@() }
        duplicate_property { $deletion.result.Properties[1]=$deletion.result.Properties[0] }
        string_length { $deletion.result.Properties[6].ByteLength='12' }
        float_exit { $deletion.exitCode=[double]0 }
        false_ownership { $deletion.result.HistoricalOwnership='PROVEN' }
    }
    Assert-Outcome $deletion (New-Absence) $false 'OUTCOME_UNKNOWN' $true
}
$deletion = New-Deletion
$deletion.result.TargetMatched='false'; $deletion.result.DeleteAttempted='false'
$deletion.result.DeleteResultRecorded='false'; $deletion.result.FinalRecordSaved='false'
$absence = New-Absence; $absence.result.Complete='false'
Assert-Outcome $deletion $absence $false 'OUTCOME_UNKNOWN' $false

# Exercise the actual ingestion function, not just fixtures constructed in PowerShell.
$goodJson = (New-Deletion).result | ConvertTo-Json -Depth 8 -Compress
$deletion = New-Deletion
$deletion.result = ConvertFrom-RecoveryJson $goodJson
Assert-Outcome $deletion (New-Absence) $true 'DELETED_AND_ABSENT' $true
foreach ($badJson in @("[$goodJson]", 'null', 'true', '0', '"object"',
    '{"Complete":false,"Complete":true}', '{"Complete":false,"complete":true}',
    '{"child":{"x":0,"X":1}}', '{"child":[{"x":0,"x":1}]}', '{}{}')) {
    $rejected = $false
    try { $null = ConvertFrom-RecoveryJson $badJson } catch { $rejected = $true }
    if (-not $rejected) { throw 'Malformed JSON accepted' }
    $script:count++
}
[ordered]@{status='PASS';tests=$count;scope='synthetic_only';realOperationsPerformed=$false} | ConvertTo-Json -Compress
