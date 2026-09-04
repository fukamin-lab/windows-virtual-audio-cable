Set-StrictMode -Version Latest

function Test-WvacFirstSoundGateS2SecurityBaseline([object]$Readiness) {
    return [bool](
        $Readiness.secureBootReadSucceeded -eq $true -and
        $Readiness.secureBoot -eq $true -and
        $Readiness.bitLockerReadSucceeded -eq $true -and
        $Readiness.bitLockerProtection -ceq 'On' -and
        $Readiness.bitLockerVolumeStatus -ceq 'FullyEncrypted' -and
        $Readiness.bitLockerLockStatus -ceq 'Unlocked' -and
        $Readiness.bitLockerEncryptionPercentage -eq 100 -and
        $Readiness.bitLockerRecoveryPasswordProtectorReadSucceeded -eq $true -and
        $Readiness.bitLockerRecoveryPasswordProtectorCount -eq 1 -and
        $Readiness.bcdReadSucceeded -eq $true -and
        $Readiness.bcdTestSigningElementPresent -eq $false -and
        $Readiness.bcdNoIntegrityChecksElementPresent -eq $false -and
        $Readiness.hvciReadSucceeded -eq $true -and
        $Readiness.codeIntegrityRuntimeReadSucceeded -eq $true -and
        $Readiness.codeIntegrityRuntimeEnabled -eq $true -and
        $Readiness.testSigningRuntimeEnabled -eq $false -and
        $Readiness.hvciConfigured -eq $true -and
        $Readiness.hvciRunning -eq $true -and
        $Readiness.hvciKmciRuntimeEnabled -eq $true -and
        $Readiness.hvciKmciAuditModeEnabled -eq $false -and
        $Readiness.hvciKmciStrictModeEnabled -eq $true
    )
}

function Test-WvacFirstSoundCurrentOwnerRecoveryConfirmation([string]$EvidenceSha256) {
    return [bool]($EvidenceSha256 -cmatch '^[0-9a-f]{64}$')
}
