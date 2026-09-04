[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$policy = Join-Path (Split-Path -Parent $PSScriptRoot) `
    'tools\WvacFirstSoundGateS2PreflightPolicy.ps1'
. $policy

function New-SafeBaseline {
    return [pscustomobject][ordered]@{
        secureBootReadSucceeded = $true
        secureBoot = $true
        bitLockerReadSucceeded = $true
        bitLockerProtection = 'On'
        bitLockerVolumeStatus = 'FullyEncrypted'
        bitLockerLockStatus = 'Unlocked'
        bitLockerEncryptionPercentage = 100
        bitLockerRecoveryPasswordProtectorReadSucceeded = $true
        bitLockerRecoveryPasswordProtectorCount = 1
        bcdReadSucceeded = $true
        bcdTestSigningElementPresent = $false
        bcdNoIntegrityChecksElementPresent = $false
        hvciReadSucceeded = $true
        codeIntegrityRuntimeReadSucceeded = $true
        codeIntegrityRuntimeEnabled = $true
        testSigningRuntimeEnabled = $false
        hvciConfigured = $true
        hvciRunning = $true
        hvciKmciRuntimeEnabled = $true
        hvciKmciAuditModeEnabled = $false
        hvciKmciStrictModeEnabled = $true
    }
}

$safe = New-SafeBaseline
if (-not (Test-WvacFirstSoundGateS2SecurityBaseline $safe)) { throw 'safe_baseline_rejected' }
$negativeCases = @(
    @('secureBoot', $false),
    @('bitLockerProtection', 'Off'),
    @('bitLockerVolumeStatus', 'EncryptionInProgress'),
    @('bitLockerLockStatus', 'Locked'),
    @('bitLockerEncryptionPercentage', 99),
    @('bitLockerRecoveryPasswordProtectorCount', 0),
    @('bitLockerRecoveryPasswordProtectorCount', 2),
    @('bcdTestSigningElementPresent', $true),
    @('bcdNoIntegrityChecksElementPresent', $true),
    @('testSigningRuntimeEnabled', $true),
    @('hvciRunning', $false),
    @('hvciKmciAuditModeEnabled', $true),
    @('hvciKmciStrictModeEnabled', $false)
)
foreach ($case in $negativeCases) {
    $candidate = New-SafeBaseline
    $candidate.($case[0]) = $case[1]
    if (Test-WvacFirstSoundGateS2SecurityBaseline $candidate) {
        throw ('unsafe_baseline_accepted_' + $case[0])
    }
}
if (Test-WvacFirstSoundCurrentOwnerRecoveryConfirmation '') {
    throw 'empty_owner_confirmation_accepted'
}
if (Test-WvacFirstSoundCurrentOwnerRecoveryConfirmation ('A' * 64)) {
    throw 'noncanonical_owner_confirmation_accepted'
}
if (-not (Test-WvacFirstSoundCurrentOwnerRecoveryConfirmation ('a' * 64))) {
    throw 'canonical_owner_confirmation_rejected'
}

[ordered]@{
    code = 'WVAC_FIRST_SOUND_GATE_S2_POLICY_TEST_V1'
    ok = $true
    negativeCaseCount = $negativeCases.Count
    currentOwnerConfirmationRequired = $true
    systemMutated = $false
    realOperationsPerformed = $false
} | ConvertTo-Json -Compress | Write-Output
