param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$module=[IO.Path]::Combine($projectRoot,'tools','security-readback','SecurityReadbackProjection.psm1')
Import-Module -Name $module -ErrorAction Stop
function Require($Condition,[string]$Reason) { if (-not $Condition) { throw ('security_projection_test_'+$Reason) } }
function Fixture {
    return [ordered]@{
        boot=[datetime]::SpecifyKind([datetime]'2026-01-01T00:00:00',[DateTimeKind]::Utc)
        systemDrive='C:'; volume=[pscustomobject]@{DeviceID='\\?\Volume{00000000-0000-0000-0000-000000000001}\';DriveLetter='C:'}
        secureBoot=$true; deviceGuard=[pscustomobject]@{SecurityServicesConfigured=[uint32[]]@(2);SecurityServicesRunning=[uint32[]]@(2)}
        codeIntegrity=[uint32]0x1001
        protection=[pscustomobject]@{ReturnValue=[uint32]0;ProtectionStatus=[uint32]1}
        conversion=[pscustomobject]@{ReturnValue=[uint32]0;ConversionStatus=[uint32]1;EncryptionPercentage=[uint32]100}
        lock=[pscustomobject]@{ReturnValue=[uint32]0;LockStatus=[uint32]0}
        bcd="identifier              {current}`r`nnointegritychecks       No"
    }
}
$known=Get-WvacSecurityReadbackProjection -Observations (Fixture)
foreach ($key in $known.Keys) { if ($key.EndsWith('ReadSucceeded')) { Require ($known[$key] -eq $true) $key } }
Require ($known.testSigning.present -eq $false -and $null -eq $known.testSigning.value -and
    $known.noIntegrityChecks.present -eq $true -and $known.noIntegrityChecks.value -eq $false) 'bcd_absent_explicit_off'
Require ($known.volumeIdentitySha256 -match '^[a-f0-9]{64}$' -and $known.bootTimeUtc -ceq '2026-01-01T00:00:00.0000000Z') 'identity_projection'
foreach ($name in @('boot','volume','secureBoot','deviceGuard','codeIntegrity','protection','conversion','lock','bcd')) {
    $input=Fixture; $input[$name]=$null; $data=Get-WvacSecurityReadbackProjection $input
    $flag=switch ($name) {boot {'bootIdentityReadSucceeded'} volume {'volumeIdentityReadSucceeded'}
        secureBoot {'secureBootReadSucceeded'} deviceGuard {'hvciReadSucceeded'} codeIntegrity {'codeIntegrityReadSucceeded'}
        bcd {'bcdReadSucceeded'} default {'bitLockerReadSucceeded'}}
    Require ($data[$flag] -eq $false) ('null_'+$name)
}
foreach ($bad in @('4097',[int]4097,[double]4097,[bool]$true)) {
    $input=Fixture; $input.codeIntegrity=$bad
    Require (-not (Get-WvacSecurityReadbackProjection $input).codeIntegrityReadSucceeded) 'ci_wrong_type'
}
foreach ($mask in @(0,1,2,0x800,0x1000)) {
    $input=Fixture; $input.codeIntegrity=[uint32]$mask; $data=Get-WvacSecurityReadbackProjection $input
    Require ($data.codeIntegrityReadSucceeded -and $data.kmciEnabled -eq ($mask -eq 1) -and
        $data.runtimeTestSigning -eq ($mask -eq 2) -and $data.kmciAudit -eq ($mask -eq 0x800) -and
        $data.kmciStrict -eq ($mask -eq 0x1000)) 'ci_individual_bit_mapping'
}
$input=Fixture; $input.deviceGuard=[pscustomobject]@{SecurityServicesConfigured=@(2,'2');SecurityServicesRunning=@(2)}
Require (-not (Get-WvacSecurityReadbackProjection $input).hvciReadSucceeded) 'guard_mixed_type'
$input=Fixture; $input.boot=[datetime]::SpecifyKind([datetime]'2026-01-01',[DateTimeKind]::Unspecified)
Require (-not (Get-WvacSecurityReadbackProjection $input).bootIdentityReadSucceeded) 'boot_unknown_timezone'
foreach ($bad in @([pscustomobject]@{},[pscustomobject]@{DeviceID='wrong';DriveLetter='C:'},
    [pscustomobject]@{DeviceID='\\?\Volume{00000000-0000-0000-0000-000000000001}\';DriveLetter='D:'})) {
    $input=Fixture; $input.volume=$bad; Require (-not (Get-WvacSecurityReadbackProjection $input).volumeIdentityReadSucceeded) 'wrong_volume'
}
foreach ($bad in @('1',[double]1,[bool]$true,[pscustomobject]@{},[uint32]2)) {
    $input=Fixture; $input.protection=[pscustomobject]@{ReturnValue=[uint32]0;ProtectionStatus=$bad}
    Require (-not (Get-WvacSecurityReadbackProjection $input).bitLockerReadSucceeded) 'protection_unknown_or_wrong_type'
}
for ($n=0;$n -le 5;$n++) {
    $input=Fixture; $input.conversion=[pscustomobject]@{ReturnValue=[uint32]0;ConversionStatus=[uint32]$n;EncryptionPercentage=[uint32]25}
    $data=Get-WvacSecurityReadbackProjection $input
    Require ($data.bitLockerReadSucceeded -and $data.bitLockerVolumeStatus -ceq
        @('FullyDecrypted','FullyEncrypted','EncryptionInProgress','DecryptionInProgress','EncryptionPaused','DecryptionPaused')[$n]) 'conversion_mapping'
}
foreach ($bad in @([pscustomobject]@{},[pscustomobject]@{ReturnValue='0';ConversionStatus=1;EncryptionPercentage=100},
    [pscustomobject]@{ReturnValue=1;ConversionStatus=1;EncryptionPercentage=100},
    [pscustomobject]@{ReturnValue=0;ConversionStatus=6;EncryptionPercentage=100},
    [pscustomobject]@{ReturnValue=0;ConversionStatus=1;EncryptionPercentage=101})) {
    $input=Fixture; $input.conversion=$bad; Require (-not (Get-WvacSecurityReadbackProjection $input).bitLockerReadSucceeded) 'conversion_failed_or_unknown'
}
$japaneseIdentifier=[string]([char]0x8b58)+[char]0x5225+[char]0x5b50
foreach ($text in @('',"identifier {current}`ntestsigning", "identifier {current}`ntestsigning unknown",
    "identifier {current}`ntestsigning On`ntestsigning Off", "identifier {current}`nidentifier {current}",
    "identifier {current}`n$japaneseIdentifier {current}", "identifier {other}",
    "identifier {current}`nidentifier {other}`ntestsigning On", "identifier {current}`ntestsigning`nNo",
    "identifier {current}`ntestsigning Off extra", ('x'*16385))) {
    Require ($null -eq (Get-WvacSecurityBcdProjection $text)) 'bcd_malformed_or_duplicate'
}
Require ((Get-WvacSecurityBcdProjection "$japaneseIdentifier {current}`ntestsigning Yes").testsigning.value -eq $true) 'japanese_identifier'
$input=Fixture; $input.secureBoot=$false; $input.codeIntegrity=[uint32]0x802
$unsafe=Get-WvacSecurityReadbackProjection $input
Require ($unsafe.secureBootReadSucceeded -and -not $unsafe.secureBoot -and $unsafe.codeIntegrityReadSucceeded -and
    -not $unsafe.kmciEnabled -and $unsafe.kmciAudit -and $unsafe.runtimeTestSigning) 'known_unsafe_data_only'
# Parse entry/builder/helper contracts without importing or invoking the native getter.
foreach ($relative in @('tools/Get-WvacSecurityReadbackData.ps1','tools/Build-WvacSecurityReadbackNative.ps1')) {
    $tokens=$null; $errors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile([IO.Path]::Combine($projectRoot,$relative),[ref]$tokens,[ref]$errors)
    Require ($errors.Count -eq 0) 'entry_parse'
}
$json=Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $known -Compress -Depth 4
Require (-not $json.Contains('00000000-0000-0000-0000-000000000001') -and -not $json.Contains('DeviceID')) 'raw_volume_not_serialized'
[ordered]@{code='WVAC_SECURITY_GETTER_SOURCE_TEST_V1';ok=$true;nativeQueriesExecuted=$false;systemMutated=$false;
    dataSchema=$known.code;projection=$known} | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress -Depth 5
