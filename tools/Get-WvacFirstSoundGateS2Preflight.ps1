[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Repository,
    [Parameter(Mandatory = $true)][string]$ArtifactRoot,
    [Parameter(Mandatory = $true)][string]$HelperExecutable,
    [Parameter(Mandatory = $true)][string]$HelperSha256,
    [Parameter(Mandatory = $true)][string]$NodeExecutable,
    [Parameter(Mandatory = $true)][string]$NodeSha256,
    [Parameter(Mandatory = $true)][string]$GitExecutable,
    [Parameter(Mandatory = $true)][string]$GitSha256,
    [Parameter(Mandatory = $true)][string]$BindingScript,
    [Parameter(Mandatory = $true)][string]$BindingScriptSha256,
    [Parameter(Mandatory = $true)][string]$ReadinessScript,
    [Parameter(Mandatory = $true)][string]$ReadinessScriptSha256,
    [Parameter(Mandatory = $true)][string]$PolicyScript,
    [Parameter(Mandatory = $true)][string]$PolicyScriptSha256,
    [Parameter(Mandatory = $true)][string]$KeyFile,
    [string]$OwnerRecoveryAccessConfirmationDigest = '',
    [string]$OutputFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SafeAbsoluteItem([string]$LiteralPath, [bool]$Directory) {
    if ($LiteralPath -notmatch '^[A-Za-z]:[\\/]') {
        throw 'path_not_absolute'
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if ($item.PSIsContainer -ne $Directory) {
        throw 'path_invalid'
    }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'path_invalid'
    }
    $cursor = if ($item.PSIsContainer) { $item } else { $item.Directory }
    while ($null -ne $cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'path_invalid'
        }
        $cursor = $cursor.Parent
    }
    return $item.FullName
}

function Assert-FileHash([string]$LiteralPath, [string]$Expected) {
    if ($Expected -notmatch '^[0-9a-f]{64}$') { throw 'integrity_hash_invalid' }
    $actual = (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $Expected) { throw 'integrity_hash_mismatch' }
}

function Test-OwnerSystemOnlyAcl([string]$LiteralPath) {
    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $system = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::LocalSystemSid, $null).Value
    if (-not $acl.AreAccessRulesProtected) { return $false }
    $rules = @($acl.Access | Where-Object { -not $_.IsInherited })
    if ($rules.Count -ne 2) { return $false }
    foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Translate(
            [Security.Principal.SecurityIdentifier]).Value
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
            @($owner, $system) -notcontains $sid -or
            ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne
                [Security.AccessControl.FileSystemRights]::FullControl) {
            return $false
        }
    }
    return $true
}

function Invoke-SingleJson([string]$Executable, [string[]]$Arguments, [string]$StandardInput = '') {
    if ([string]::IsNullOrEmpty($StandardInput)) {
        $output = @(& $Executable @Arguments 2>$null)
    }
    else {
        $output = @($StandardInput | & $Executable @Arguments 2>$null)
    }
    $exitCode = $LASTEXITCODE
    $line = (($output | ForEach-Object { [string]$_ }) -join "`n").Trim()
    if ($exitCode -ne 0 -or [string]::IsNullOrWhiteSpace($line) -or
        $line.Contains("`n")) {
        throw 'child_failure'
    }
    try { return $line | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'child_json_failure' }
}

function Get-HmacHex([byte[]]$Key, [string]$Domain, [string]$Value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Domain + "`0" + $Value)
    $hmac = [Security.Cryptography.HMACSHA256]::new($Key)
    try {
        return [BitConverter]::ToString($hmac.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hmac.Dispose()
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function Write-Result([object]$Result) {
    $json = $Result | ConvertTo-Json -Compress -Depth 20
    if ([string]::IsNullOrWhiteSpace($OutputFile)) {
        $json | Write-Output
        return
    }
    $target = Get-SafeAbsoluteItem $OutputFile $false
    if (-not (Test-OwnerSystemOnlyAcl $target)) { throw 'output_acl_invalid' }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + "`r`n")
    try {
        $stream = [IO.FileStream]::new($target, [IO.FileMode]::Truncate,
            [IO.FileAccess]::Write, [IO.FileShare]::None, 4096,
            [IO.FileOptions]::WriteThrough)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        finally { $stream.Dispose() }
    }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

$key = $null
try {
    $administrator = Test-Administrator
    if (-not $administrator) { throw 'administrator_required' }
        $repositoryPath = Get-SafeAbsoluteItem $Repository $true
        $artifactPath = Get-SafeAbsoluteItem $ArtifactRoot $true
        $helperPath = Get-SafeAbsoluteItem $HelperExecutable $false
        $nodePath = Get-SafeAbsoluteItem $NodeExecutable $false
        $gitPath = Get-SafeAbsoluteItem $GitExecutable $false
        $bindingPath = Get-SafeAbsoluteItem $BindingScript $false
        $readinessPath = Get-SafeAbsoluteItem $ReadinessScript $false
        $policyPath = Get-SafeAbsoluteItem $PolicyScript $false
        $keyPath = Get-SafeAbsoluteItem $KeyFile $false
        foreach ($protectedPath in @(
            $helperPath, $bindingPath, $readinessPath, $policyPath, $keyPath)) {
            if (-not (Test-OwnerSystemOnlyAcl $protectedPath)) { throw 'prepared_acl_invalid' }
        }
        Assert-FileHash $helperPath $HelperSha256
        Assert-FileHash $nodePath $NodeSha256
        Assert-FileHash $gitPath $GitSha256
        Assert-FileHash $bindingPath $BindingScriptSha256
        Assert-FileHash $readinessPath $ReadinessScriptSha256
        Assert-FileHash $policyPath $PolicyScriptSha256
        . $policyPath

    $keyText = [IO.File]::ReadAllText($keyPath, [Text.Encoding]::ASCII).Trim()
    $key = [Convert]::FromBase64String($keyText)
    if ($key.Length -ne 32) { throw 'key_invalid' }
    try {
        $binding = Invoke-SingleJson $nodePath @(
            $bindingPath, '--repository', $repositoryPath, '--artifact-root', $artifactPath,
            '--git-executable', $gitPath, '--git-sha256', $GitSha256)
        if ($binding.status -cne 'pass' -or $binding.realOperationsPerformed -ne $false) {
            throw 'binding_failed'
        }

        $windowsPowerShell = Join-Path $env:SystemRoot `
            'System32\WindowsPowerShell\v1.0\powershell.exe'
        $privateReadback = Invoke-SingleJson $windowsPowerShell @(
            '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', $readinessPath, '-PrivateSecurityReadback',
            '-ProjectRoot', $repositoryPath)
        $readiness = $privateReadback.readiness
        if ($null -eq $readiness -or $privateReadback.mutatesSystem -ne $false -or
            $readiness.mutatesSystem -ne $false) {
            throw 'readiness_invalid'
        }

        $audioRequest = [ordered]@{ keyBase64 = [Convert]::ToBase64String($key) } |
            ConvertTo-Json -Compress
        $audioWire = Invoke-SingleJson $helperPath @('audio-snapshot') $audioRequest
        if ($audioWire.ok -ne $true -or $audioWire.systemMutated -ne $false -or
            $audioWire.realOperationsPerformed -ne $false) {
            throw 'audio_readback_failed'
        }
        $audio = $audioWire.details
        $machineKeyWire = Invoke-SingleJson $helperPath @('machine-key-snapshot')
        if ($machineKeyWire.ok -ne $true -or $machineKeyWire.systemMutated -ne $false -or
            $machineKeyWire.realOperationsPerformed -ne $false) {
            throw 'machine_key_readback_failed'
        }
        $machineKeys = $machineKeyWire.details

        $ownerConfirmationProvided = Test-WvacFirstSoundCurrentOwnerRecoveryConfirmation `
            $OwnerRecoveryAccessConfirmationDigest
        $securityBaselineExact = Test-WvacFirstSoundGateS2SecurityBaseline $readiness

        $checks = [ordered]@{
            binding = $true
            securityBaselineExact = $securityBaselineExact
            platform = $readiness.platformReady -eq $true
            administrator = $readiness.administrator -eq $true
            pnputilPresent = $readiness.pnputilPresent -eq $true
            bootIdentityReadable = $privateReadback.bootIdentityReadSucceeded -eq $true
            bitLockerVolumeIdentityReadable =
                $privateReadback.bitLockerVolumeIdentityReadSucceeded -eq $true
            secureBootReadable = $readiness.secureBootReadSucceeded -eq $true
            secureBootBaseline = $readiness.secureBoot -eq $true
            bitLockerReadable = $readiness.bitLockerReadSucceeded -eq $true
            bitLockerBaseline = $readiness.bitLockerProtection -ceq 'On' -and
                $readiness.bitLockerVolumeStatus -ceq 'FullyEncrypted' -and
                $readiness.bitLockerLockStatus -ceq 'Unlocked' -and
                $readiness.bitLockerEncryptionPercentage -eq 100
            bitLockerRecoveryProtectorReadable =
                $readiness.bitLockerRecoveryPasswordProtectorReadSucceeded -eq $true
            bitLockerRecoveryProtectorPresent =
                $readiness.bitLockerRecoveryPasswordProtectorCount -eq 1
            bcdReadable = $readiness.bcdReadSucceeded -eq $true
            bcdTestSigningKnown = $readiness.bcdTestSigningElementPresent -eq $false -or
                $readiness.bcdTestSigningValue -is [bool]
            bcdNoIntegrityChecksKnown =
                $readiness.bcdNoIntegrityChecksElementPresent -eq $false -or
                $readiness.bcdNoIntegrityChecksValue -is [bool]
            bcdSecurityBaseline =
                $readiness.bcdTestSigningElementPresent -eq $false -and
                $readiness.bcdNoIntegrityChecksElementPresent -eq $false
            hvciReadable = $readiness.hvciReadSucceeded -eq $true
            codeIntegrityRuntimeReadable =
                $readiness.codeIntegrityRuntimeReadSucceeded -eq $true
            codeIntegritySecurityBaseline =
                $readiness.codeIntegrityRuntimeEnabled -eq $true -and
                $readiness.testSigningRuntimeEnabled -eq $false -and
                $readiness.hvciConfigured -eq $true -and
                $readiness.hvciRunning -eq $true -and
                $readiness.hvciKmciRuntimeEnabled -eq $true -and
                $readiness.hvciKmciAuditModeEnabled -eq $false -and
                $readiness.hvciKmciStrictModeEnabled -eq $true
            pendingRebootReadable = $readiness.pendingRebootReadSucceeded -eq $true
            pendingRebootAbsent = $readiness.pendingReboot -eq $false
            targetDeviceAbsent = $readiness.targetDeviceCount -eq 0
            targetDriverPackageAbsent = $readiness.targetDriverPackageCount -eq 0
            targetServiceAbsent = $readiness.targetServiceCount -eq 0 -and
                $readiness.targetServiceKeyPresent -eq $false
            targetDriverStoreFolderAbsent = $readiness.targetDriverStoreFolderCount -eq 0
            targetLegacyBinaryAbsent = $readiness.targetLegacyDriverBinaryPresent -eq $false
            legacyRunCertificateFamilyReadable =
                $readiness.legacyTestCertificateFamilyReadSucceeded -eq $true
            legacyRunCertificateFamilyAbsent =
                $readiness.legacyTestCertificateStoreEntryCount -eq 0 -and
                $readiness.legacyTestCertificateUniquePublicCount -eq 0 -and
                $readiness.legacyTestCertificatePrivateKeyCount -eq 0
            legacyRunMachineKeyFamilyReadable =
                $machineKeys.machineKeyFamilyReadSucceeded -eq $true
            legacyRunMachineKeyFamilyAbsent = $machineKeys.machineKeyFamilyCount -eq 0
            sixDefaultRolesPresent = $audio.defaultRoleCount -eq 6 -and
                $audio.defaultRolePresentCount -eq 6
            activeAudioControlsReadable = $audio.activeEndpointCount -ge 1 -and
                $audio.volumeMuteReadableCount -eq $audio.activeEndpointCount -and
                $audio.volumeMuteUnreadableCount -eq 0
            rawAudioIdentitySuppressed = $audio.rawIdentityEmitted -eq $false
            audioSettingsUnchanged = $audio.audioSettingsMutated -eq $false
        }
        $failedChecks = @($checks.GetEnumerator() |
            Where-Object { $_.Value -ne $true } | ForEach-Object { $_.Key })
        $status = if ($failedChecks.Count -eq 0) { 'pass' } else { 'fail' }
        $technicalPreflightReady = $failedChecks.Count -eq 0
        # These stay false until the post-approval Run ID/card preparation and the
        # real First Sound connection are production-wired and independently reviewed.
        $postApprovalRunIdPreparationReady = $false
        $realFirstSoundConnectionReady = $false
        $approvalBlockers = @()
        if (-not $technicalPreflightReady) {
            $approvalBlockers += 'technicalPreflight'
        }
        if (-not $ownerConfirmationProvided) {
            $approvalBlockers += 'ownerRecoveryMaterialAccessCurrentConfirmation'
        }
        if (-not $postApprovalRunIdPreparationReady) {
            $approvalBlockers += 'postApprovalRunIdPreparationNotProductionWired'
        }
        if (-not $realFirstSoundConnectionReady) {
            $approvalBlockers += 'realFirstSoundConnectionNotProductionWired'
        }
        $approvalReady = $technicalPreflightReady -and
            $ownerConfirmationProvided -and
            $postApprovalRunIdPreparationReady -and
            $realFirstSoundConnectionReady
        $machine = [ordered]@{
            bootIdentityDigest = if ($privateReadback.bootIdentityReadSucceeded) {
                Get-HmacHex $key 'WVAC_S2_BOOT_V1' $privateReadback.bootTimeUtc
            } else { $null }
            bitLockerVolumeIdentityDigest =
                if ($privateReadback.bitLockerVolumeIdentityReadSucceeded) {
                    Get-HmacHex $key 'WVAC_S2_VOLUME_V1' `
                        $privateReadback.bitLockerVolumeIdentitySha256
                } else { $null }
            secureBoot = $readiness.secureBoot
            bitLockerProtection = $readiness.bitLockerProtection
            bitLockerVolumeStatus = $readiness.bitLockerVolumeStatus
            bitLockerLockStatus = $readiness.bitLockerLockStatus
            bitLockerEncryptionPercentage = $readiness.bitLockerEncryptionPercentage
            bitLockerRecoveryPasswordProtectorCount =
                $readiness.bitLockerRecoveryPasswordProtectorCount
            bcdTestSigningElementPresent = $readiness.bcdTestSigningElementPresent
            bcdTestSigningValue = $readiness.bcdTestSigningValue
            bcdNoIntegrityChecksElementPresent =
                $readiness.bcdNoIntegrityChecksElementPresent
            bcdNoIntegrityChecksValue = $readiness.bcdNoIntegrityChecksValue
            hvciConfigured = $readiness.hvciConfigured
            hvciRunning = $readiness.hvciRunning
            codeIntegrityRuntimeEnabled = $readiness.codeIntegrityRuntimeEnabled
            testSigningRuntimeEnabled = $readiness.testSigningRuntimeEnabled
            hvciKmciRuntimeEnabled = $readiness.hvciKmciRuntimeEnabled
            hvciKmciAuditModeEnabled = $readiness.hvciKmciAuditModeEnabled
            hvciKmciStrictModeEnabled = $readiness.hvciKmciStrictModeEnabled
            pendingReboot = $readiness.pendingReboot
            targetDeviceCount = $readiness.targetDeviceCount
            targetDriverPackageCount = $readiness.targetDriverPackageCount
            targetServiceCount = $readiness.targetServiceCount
            targetServiceKeyPresent = $readiness.targetServiceKeyPresent
            targetDriverStoreFolderCount = $readiness.targetDriverStoreFolderCount
            targetLegacyDriverBinaryPresent = $readiness.targetLegacyDriverBinaryPresent
            legacyTestCertificateStoreEntryCount =
                $readiness.legacyTestCertificateStoreEntryCount
            legacyTestCertificateUniquePublicCount =
                $readiness.legacyTestCertificateUniquePublicCount
            legacyTestCertificatePrivateKeyCount =
                $readiness.legacyTestCertificatePrivateKeyCount
            legacyTestMachineKeyFamilyCount = $machineKeys.machineKeyFamilyCount
        }
        $result = [ordered]@{
            code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_V1'
            status = $status
            failedChecks = $failedChecks
            technicalPreflightReady = $technicalPreflightReady
            approvalReady = $approvalReady
            approvalBlockers = $approvalBlockers
            ownerRecoveryAccess = [ordered]@{
                currentConfirmationProvided = $ownerConfirmationProvided
                confirmationEvidenceSha256 = if ($ownerConfirmationProvided) {
                    $OwnerRecoveryAccessConfirmationDigest
                } else { $null }
                historicalConfirmationIsNotCurrentProof = $true
            }
            executionPath = [ordered]@{
                postApprovalRunIdPreparationReady = $postApprovalRunIdPreparationReady
                realFirstSoundConnectionReady = $realFirstSoundConnectionReady
                productionEnabled = $false
            }
            binding = $binding
            helperSha256 = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
            machine = $machine
            audio = $audio
            machineKeys = $machineKeys
            checks = $checks
            privacy = 'ephemeral_hmac_no_raw_machine_identity'
            systemMutated = $false
            realOperationsPerformed = $false
        }
    }
    finally {
        if ($null -ne $key) {
            [Array]::Clear($key, 0, $key.Length)
        }
    }
    Write-Result $result
    if ($result.status -cne 'pass') { exit 1 }
}
catch {
    $failure = [ordered]@{
        code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_V1'
        status = 'fail'
        failedChecks = @('preflight_runtime')
        reason = if ($_.Exception.Message -match '^[a-z0-9_]+$') {
            $_.Exception.Message
        } else { 'preflight_runtime_failure' }
        systemMutated = $false
        realOperationsPerformed = $false
    }
    try { Write-Result $failure } catch { }
    exit 1
}
