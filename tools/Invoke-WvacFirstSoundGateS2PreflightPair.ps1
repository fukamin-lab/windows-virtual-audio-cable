[CmdletBinding()]
param(
    [string]$Repository = '',
    [string]$ArtifactRoot = '',
    [string]$OwnerRecoveryAccessConfirmationDigest = '',
    [switch]$IntegritySelfTest,
    [switch]$ElevatedCoordinator,
    [string]$PreparedRoot = '',
    [string]$ResultFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$expectedWindowsPowerShellHome = [IO.Path]::GetFullPath([IO.Path]::Combine(
    $env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0'))
if ($PSVersionTable.PSEdition -cne 'Desktop' -or
    $PSVersionTable.PSVersion.Major -ne 5 -or
    -not [string]::Equals(
        [IO.Path]::GetFullPath($PSHOME),
        $expectedWindowsPowerShellHome,
        [StringComparison]::OrdinalIgnoreCase)) {
    throw 'windows_powershell_5_1_required'
}
$windowsPowerShellModuleRoot = [IO.Path]::Combine(
    $expectedWindowsPowerShellHome, 'Modules')
if (-not [IO.Directory]::Exists($windowsPowerShellModuleRoot)) {
    throw 'windows_powershell_module_root_missing'
}
# A cmd.exe/npm parent can pass PowerShell 7's PSModulePath to Windows PowerShell.
# Use only the protected in-box 5.1 module root before resolving any module cmdlet.
$env:PSModulePath = $windowsPowerShellModuleRoot

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-OwnerSystemAcl([string]$LiteralPath, [bool]$Directory) {
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $system = [Security.Principal.SecurityIdentifier]::new(
        [Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    if ($Directory) {
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
            [Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        $security = [Security.AccessControl.FileSecurity]::new()
        $inheritance = [Security.AccessControl.InheritanceFlags]::None
    }
    $security.SetOwner($owner)
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($owner, $system)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance, [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    if ($Directory) {
        [IO.DirectoryInfo]::new($LiteralPath).SetAccessControl($security)
    } else {
        [IO.FileInfo]::new($LiteralPath).SetAccessControl($security)
    }
}

function Test-OwnerSystemOnlyAcl([string]$LiteralPath) {
    $acl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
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

function Assert-NoReparseComponents([string]$LiteralPath) {
    if ($LiteralPath -notmatch '^[A-Za-z]:[\\/]') { throw 'path_not_absolute' }
    $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'reparse_path_rejected'
    }
    $cursor = if ($item.PSIsContainer) { $item } else { $item.Directory }
    while ($null -ne $cursor) {
        if (($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'reparse_path_rejected'
        }
        $cursor = $cursor.Parent
    }
    return $item.FullName
}

function Get-FileSha256([string]$LiteralPath) {
    return (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-ProtectedFile([string]$LiteralPath, [string]$Content = '') {
    [IO.File]::WriteAllText($LiteralPath, $Content, [Text.UTF8Encoding]::new($false))
    Set-OwnerSystemAcl $LiteralPath $false
}

function Write-ProtectedResult([string]$LiteralPath, [object]$Value) {
    $json = $Value | ConvertTo-Json -Compress -Depth 30
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + "`r`n")
    try {
        $stream = [IO.FileStream]::new($LiteralPath, [IO.FileMode]::Truncate,
            [IO.FileAccess]::Write, [IO.FileShare]::None, 4096,
            [IO.FileOptions]::WriteThrough)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Get-Sha256Text([string]$Value) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
}

function Test-PreparedPath([string]$Candidate, [string]$Root) {
    if ($Candidate -notmatch '^[A-Za-z]:[\\/]' -or $Root -notmatch '^[A-Za-z]:[\\/]') {
        return $false
    }
    $full = [IO.Path]::GetFullPath($Candidate)
    $prefix = [IO.Path]::GetFullPath($Root).TrimEnd(
        [IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    return $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-PowerShellLiteral([string]$Value) {
    return "'" + $Value.Replace("'", "''") + "'"
}

function Get-EncodedCommandArguments([string]$Command) {
    $bytes = [Text.Encoding]::Unicode.GetBytes($Command)
    try {
        return '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' +
            [Convert]::ToBase64String($bytes)
    } finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Invoke-GitSingle([string]$Git, [string[]]$Arguments) {
    $output = @(& $Git @Arguments 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'git_readback_failure' }
    return (($output | ForEach-Object { [string]$_ }) -join "`n").Trim()
}

function Read-IntegrityManifest {
    $manifestPath = Join-Path $PreparedRoot 'integrity.json'
    Assert-NoReparseComponents $manifestPath | Out-Null
    if (-not (Test-OwnerSystemOnlyAcl $manifestPath)) { throw 'prepared_acl_invalid' }
    $manifest = [IO.File]::ReadAllText($manifestPath, [Text.Encoding]::UTF8) |
        ConvertFrom-Json -ErrorAction Stop
    if ($manifest.code -cne 'WVAC_S2_PREPARED_INTEGRITY_V1') {
        throw 'integrity_manifest_invalid'
    }
    return $manifest
}

function Assert-PreparedAssets {
    Assert-NoReparseComponents $PreparedRoot | Out-Null
    if (-not (Test-OwnerSystemOnlyAcl $PreparedRoot)) { throw 'prepared_acl_invalid' }
    $manifest = Read-IntegrityManifest

    $expectedFiles = @($manifest.preparedFiles | ForEach-Object { [string]$_.relativePath }) +
        @($manifest.mutableFiles | ForEach-Object { [string]$_ })
    $actualFiles = @(Get-ChildItem -LiteralPath $PreparedRoot -File -Recurse -Force |
        ForEach-Object {
            $_.FullName.Substring($PreparedRoot.TrimEnd('\').Length + 1)
        } | Where-Object { $_ -cne 'integrity.json' })
    if (@($expectedFiles).Count -ne @($actualFiles).Count -or
        ((@($expectedFiles | Sort-Object) -join "`n") -cne
            (@($actualFiles | Sort-Object) -join "`n"))) {
        throw 'prepared_file_set_mismatch'
    }
    $directories = @(Get-ChildItem -LiteralPath $PreparedRoot -Directory -Recurse -Force |
        ForEach-Object { $_.FullName.Substring($PreparedRoot.TrimEnd('\').Length + 1) })
    if ((@($directories | Sort-Object) -join "`n") -cne
        (@('helper', 'scripts') -join "`n")) {
        throw 'prepared_directory_set_mismatch'
    }
    foreach ($file in $manifest.preparedFiles) {
        $path = Join-Path $PreparedRoot ([string]$file.relativePath)
        if (-not (Test-PreparedPath $path $PreparedRoot)) { throw 'prepared_path_invalid' }
        Assert-NoReparseComponents $path | Out-Null
        if (-not (Test-OwnerSystemOnlyAcl $path)) { throw 'prepared_acl_invalid' }
        if ((Get-FileSha256 $path) -cne [string]$file.sha256) {
            throw 'prepared_hash_mismatch'
        }
    }
    foreach ($relative in $manifest.mutableFiles) {
        $path = Join-Path $PreparedRoot ([string]$relative)
        Assert-NoReparseComponents $path | Out-Null
        if (-not (Test-OwnerSystemOnlyAcl $path)) { throw 'prepared_acl_invalid' }
    }
    foreach ($directory in @($PreparedRoot, (Join-Path $PreparedRoot 'helper'),
            (Join-Path $PreparedRoot 'scripts'))) {
        if (-not (Test-OwnerSystemOnlyAcl $directory)) { throw 'prepared_acl_invalid' }
    }
    return $manifest
}

function Assert-PreparedIntegrity {
    $manifest = Assert-PreparedAssets
    foreach ($runtime in $manifest.runtimes) {
        $runtimePath = Assert-NoReparseComponents ([string]$runtime.path)
        if ((Get-FileSha256 $runtimePath) -cne [string]$runtime.sha256) {
            throw 'runtime_hash_mismatch'
        }
    }

    $git = [string]($manifest.runtimes | Where-Object { $_.name -ceq 'git' }).path
    $repositoryPath = Assert-NoReparseComponents ([string]$manifest.repository)
    if ((Invoke-GitSingle $git @('-C', $repositoryPath, 'status', '--porcelain=v1',
            '--untracked-files=all')) -cne '') { throw 'worktree_not_clean' }
    if ((Invoke-GitSingle $git @('-C', $repositoryPath, 'rev-parse', 'HEAD')) -cne
        [string]$manifest.repositoryHead) { throw 'repository_head_mismatch' }
    if ((Invoke-GitSingle $git @('-C', $repositoryPath, 'rev-parse',
            '--symbolic-full-name', 'HEAD')) -cne
        'refs/heads/main') { throw 'repository_not_main' }
    if ((Invoke-GitSingle $git @('-C', $repositoryPath, 'rev-parse',
            'refs/remotes/origin/main')) -cne [string]$manifest.repositoryHead) {
        throw 'local_origin_main_mismatch'
    }
    $remoteLine = Invoke-GitSingle $git @('-C', $repositoryPath, 'ls-remote', '--exit-code',
        'origin', 'refs/heads/main')
    if ($remoteLine -cne ([string]$manifest.repositoryHead + "`trefs/heads/main")) {
        throw 'remote_main_mismatch'
    }
    foreach ($repoFile in $manifest.repositoryFiles) {
        $path = Join-Path $repositoryPath ([string]$repoFile.relativePath)
        Assert-NoReparseComponents $path | Out-Null
        if ((Get-FileSha256 $path) -cne [string]$repoFile.sha256) {
            throw 'repository_file_hash_mismatch'
        }
        $diff = Invoke-GitSingle $git @('-C', $repositoryPath, 'diff', '--name-only', 'HEAD',
            '--', [string]$repoFile.relativePath)
        if ($diff -cne '') { throw 'repository_file_not_head' }
    }
    return $manifest
}

function Start-Worker([object]$Manifest, [string]$Output) {
    $powershell = [string]($Manifest.runtimes |
        Where-Object { $_.name -ceq 'windowsPowerShell' }).path
    $node = $Manifest.runtimes | Where-Object { $_.name -ceq 'node' }
    $git = $Manifest.runtimes | Where-Object { $_.name -ceq 'git' }
    $worker = Join-Path $PreparedRoot 'scripts\preflight-worker.ps1'
    $binding = Join-Path $PreparedRoot 'scripts\binding.mjs'
    $readiness = Join-Path $PreparedRoot 'scripts\readiness.ps1'
    $policy = Join-Path $PreparedRoot 'scripts\policy.ps1'
    $helper = Join-Path $PreparedRoot 'helper\Wvac.FirstSoundGateS2.exe'
    $key = Join-Path $PreparedRoot 'key.b64'
    $command = '& ' + (ConvertTo-PowerShellLiteral $worker) +
        ' -Repository ' + (ConvertTo-PowerShellLiteral ([string]$Manifest.repository)) +
        ' -ArtifactRoot ' + (ConvertTo-PowerShellLiteral ([string]$Manifest.artifactRoot)) +
        ' -HelperExecutable ' + (ConvertTo-PowerShellLiteral $helper) +
        ' -HelperSha256 ' + (ConvertTo-PowerShellLiteral (Get-FileSha256 $helper)) +
        ' -NodeExecutable ' + (ConvertTo-PowerShellLiteral ([string]$node.path)) +
        ' -NodeSha256 ' + (ConvertTo-PowerShellLiteral ([string]$node.sha256)) +
        ' -GitExecutable ' + (ConvertTo-PowerShellLiteral ([string]$git.path)) +
        ' -GitSha256 ' + (ConvertTo-PowerShellLiteral ([string]$git.sha256)) +
        ' -BindingScript ' + (ConvertTo-PowerShellLiteral $binding) +
        ' -BindingScriptSha256 ' + (ConvertTo-PowerShellLiteral (Get-FileSha256 $binding)) +
        ' -ReadinessScript ' + (ConvertTo-PowerShellLiteral $readiness) +
        ' -ReadinessScriptSha256 ' + (ConvertTo-PowerShellLiteral (Get-FileSha256 $readiness)) +
        ' -PolicyScript ' + (ConvertTo-PowerShellLiteral $policy) +
        ' -PolicyScriptSha256 ' + (ConvertTo-PowerShellLiteral (Get-FileSha256 $policy)) +
        ' -KeyFile ' + (ConvertTo-PowerShellLiteral $key) +
        ' -OwnerRecoveryAccessConfirmationDigest ' +
            (ConvertTo-PowerShellLiteral $OwnerRecoveryAccessConfirmationDigest) +
        ' -OutputFile ' + (ConvertTo-PowerShellLiteral $Output) +
        '; exit $LASTEXITCODE'
    $start = [Diagnostics.ProcessStartInfo]::new($powershell)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.Arguments = Get-EncodedCommandArguments $command
    $process = [Diagnostics.Process]::Start($start)
    if ($null -eq $process) { throw 'worker_start_failure' }
    return $process
}

function Invoke-Coordinator {
    if (-not (Test-Administrator)) { throw 'administrator_required' }
    if (-not [IO.Path]::GetFileName($PreparedRoot).StartsWith(
            'wvac-s2-preflight-', [StringComparison]::Ordinal)) {
        throw 'prepared_root_invalid'
    }
    if (-not (Test-PreparedPath $ResultFile $PreparedRoot)) {
        throw 'prepared_path_invalid'
    }
    $manifest = Assert-PreparedIntegrity
    $sampleOneFile = Join-Path $PreparedRoot 'sample-1.json'
    $sampleTwoFile = Join-Path $PreparedRoot 'sample-2.json'

    $first = Start-Worker $manifest $sampleOneFile
    $firstId = $first.Id
    $first.WaitForExit()
    $firstExit = $first.ExitCode
    $first.Dispose()

    $manifest = Assert-PreparedIntegrity
    $second = Start-Worker $manifest $sampleTwoFile
    $secondId = $second.Id
    $second.WaitForExit()
    $secondExit = $second.ExitCode
    $second.Dispose()
    $manifest = Assert-PreparedIntegrity

    $sampleOneText = [IO.File]::ReadAllText($sampleOneFile, [Text.Encoding]::UTF8).Trim()
    $sampleTwoText = [IO.File]::ReadAllText($sampleTwoFile, [Text.Encoding]::UTF8).Trim()
    try { $sampleOne = $sampleOneText | ConvertFrom-Json -ErrorAction Stop }
    catch { $sampleOne = $null }
    try { $sampleTwo = $sampleTwoText | ConvertFrom-Json -ErrorAction Stop }
    catch { $sampleTwo = $null }
    $separate = $firstId -ne $secondId
    $stable = -not [string]::IsNullOrWhiteSpace($sampleOneText) -and
        [string]::Equals($sampleOneText, $sampleTwoText, [StringComparison]::Ordinal)
    $samplePass = $firstExit -eq 0 -and $secondExit -eq 0 -and
        $null -ne $sampleOne -and $null -ne $sampleTwo -and
        $sampleOne.status -ceq 'pass' -and $sampleTwo.status -ceq 'pass' -and
        $sampleOne.technicalPreflightReady -eq $true -and
        $sampleTwo.technicalPreflightReady -eq $true
    $technicalReady = $separate -and $stable -and $samplePass
    $ownerConfirmed = $samplePass -and
        $sampleOne.ownerRecoveryAccess.currentConfirmationProvided -eq $true -and
        $sampleTwo.ownerRecoveryAccess.currentConfirmationProvided -eq $true
    $postApprovalRunIdPreparationReady = $samplePass -and
        $sampleOne.executionPath.postApprovalRunIdPreparationReady -eq $true -and
        $sampleTwo.executionPath.postApprovalRunIdPreparationReady -eq $true
    $realFirstSoundConnectionReady = $samplePass -and
        $sampleOne.executionPath.realFirstSoundConnectionReady -eq $true -and
        $sampleTwo.executionPath.realFirstSoundConnectionReady -eq $true
    $approvalReady = $technicalReady -and $ownerConfirmed -and
        $postApprovalRunIdPreparationReady -and $realFirstSoundConnectionReady
    $failed = @()
    if (-not $separate) { $failed += 'separate_processes' }
    if (-not $stable) { $failed += 'stable_fields' }
    if (-not $samplePass) {
        $failed += 'sample_pass'
        if ($null -ne $sampleOne -and $null -ne $sampleOne.failedChecks) {
            $failed += @($sampleOne.failedChecks)
        }
        if ($null -ne $sampleTwo -and $null -ne $sampleTwo.failedChecks) {
            $failed += @($sampleTwo.failedChecks)
        }
    }
    $approvalBlockers = @()
    if (-not $technicalReady) {
        $approvalBlockers += 'technicalPreflight'
    } else {
        if (-not $ownerConfirmed) {
            $approvalBlockers += 'ownerRecoveryMaterialAccessCurrentConfirmation'
        }
        if (-not $postApprovalRunIdPreparationReady) {
            $approvalBlockers += 'postApprovalRunIdPreparationNotProductionWired'
        }
        if (-not $realFirstSoundConnectionReady) {
            $approvalBlockers += 'realFirstSoundConnectionNotProductionWired'
        }
    }
    $summary = [ordered]@{
        code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_PAIR_V1'
        status = if ($approvalReady) { 'pass' } elseif (-not $technicalReady) {
            'fail'
        } elseif (-not $ownerConfirmed -and
            $postApprovalRunIdPreparationReady -and
            $realFirstSoundConnectionReady) {
            'owner_confirmation_required'
        } else { 'approval_blocked' }
        technicalPreflightReady = $technicalReady
        approvalReady = $approvalReady
        approvalBlockers = $approvalBlockers
        separateProcesses = $separate
        stableFields = $stable
        sampleCount = 2
        failedChecks = @($failed | Select-Object -Unique)
        sampleEvidenceSha256 = if ($stable) { Get-Sha256Text $sampleOneText } else { $null }
        binding = if ($null -ne $sampleOne) { $sampleOne.binding } else { $null }
        helperSha256 = if ($null -ne $sampleOne) { $sampleOne.helperSha256 } else { $null }
        machine = if ($null -ne $sampleOne) { $sampleOne.machine } else { $null }
        audio = if ($null -ne $sampleOne) { $sampleOne.audio } else { $null }
        machineKeys = if ($null -ne $sampleOne) { $sampleOne.machineKeys } else { $null }
        checks = if ($null -ne $sampleOne) { $sampleOne.checks } else { $null }
        ownerRecoveryAccess = if ($null -ne $sampleOne) {
            $sampleOne.ownerRecoveryAccess
        } else { $null }
        executionPath = if ($null -ne $sampleOne) {
            $sampleOne.executionPath
        } else { $null }
        preparedIntegrityVerifiedBeforeEachWorker = $true
        preparedIntegrityVerifiedAfterWorkers = $true
        privacy = 'ephemeral_hmac_no_raw_machine_identity'
        systemMutated = $false
        realOperationsPerformed = $false
    }
    Write-ProtectedResult $ResultFile $summary
    return $technicalReady
}

function Remove-PreparedRoot([string]$Root) {
    $full = [IO.Path]::GetFullPath($Root)
    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd(
        [IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $full.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -or
        -not [IO.Path]::GetFileName($full).StartsWith(
            'wvac-s2-preflight-', [StringComparison]::Ordinal)) {
        return $false
    }
    if ([IO.Directory]::Exists($full)) { [IO.Directory]::Delete($full, $true) }
    return -not [IO.Directory]::Exists($full)
}

function Invoke-IntegritySelfTest {
    $root = Join-Path ([IO.Path]::GetTempPath()) (
        'wvac-s2-integrity-test-' + [Guid]::NewGuid().ToString('N'))
    $originalPreparedRoot = $script:PreparedRoot
    $hashRejected = $false
    $extraRejected = $false
    $aclRejected = $false
    $mutableAccepted = $false
    try {
        [IO.Directory]::CreateDirectory($root) | Out-Null
        Set-OwnerSystemAcl $root $true
        foreach ($name in @('helper', 'scripts')) {
            $directory = Join-Path $root $name
            [IO.Directory]::CreateDirectory($directory) | Out-Null
            Set-OwnerSystemAcl $directory $true
        }
        $fixed = Join-Path $root 'helper\fixed.bin'
        $scriptFile = Join-Path $root 'scripts\worker.ps1'
        $mutable = Join-Path $root 'sample.json'
        New-ProtectedFile $fixed 'fixed'
        New-ProtectedFile $scriptFile 'worker'
        New-ProtectedFile $mutable ''
        $manifest = [ordered]@{
            code = 'WVAC_S2_PREPARED_INTEGRITY_V1'
            preparedFiles = @(
                [ordered]@{ relativePath = 'helper\fixed.bin'; sha256 = Get-FileSha256 $fixed },
                [ordered]@{ relativePath = 'scripts\worker.ps1'; sha256 = Get-FileSha256 $scriptFile }
            )
            mutableFiles = @('sample.json')
        }
        New-ProtectedFile (Join-Path $root 'integrity.json') `
            ($manifest | ConvertTo-Json -Compress -Depth 10)
        $script:PreparedRoot = $root
        $null = Assert-PreparedAssets

        [IO.File]::WriteAllText($fixed, 'tampered', [Text.UTF8Encoding]::new($false))
        try { $null = Assert-PreparedAssets }
        catch { $hashRejected = $_.Exception.Message -ceq 'prepared_hash_mismatch' }
        [IO.File]::WriteAllText($fixed, 'fixed', [Text.UTF8Encoding]::new($false))
        Set-OwnerSystemAcl $fixed $false

        $extra = Join-Path $root 'helper\extra.bin'
        New-ProtectedFile $extra 'extra'
        try { $null = Assert-PreparedAssets }
        catch { $extraRejected = $_.Exception.Message -ceq 'prepared_file_set_mismatch' }
        [IO.File]::Delete($extra)

        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $ownerOnly = [Security.AccessControl.FileSecurity]::new()
        $ownerOnly.SetOwner($owner)
        $ownerOnly.SetAccessRuleProtection($true, $false)
        $ownerOnly.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $owner, [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.AccessControlType]::Allow))
        [IO.FileInfo]::new($scriptFile).SetAccessControl($ownerOnly)
        try { $null = Assert-PreparedAssets }
        catch { $aclRejected = $_.Exception.Message -ceq 'prepared_acl_invalid' }
        Set-OwnerSystemAcl $scriptFile $false

        [IO.File]::WriteAllText($mutable, 'changed', [Text.UTF8Encoding]::new($false))
        Set-OwnerSystemAcl $mutable $false
        $null = Assert-PreparedAssets
        $mutableAccepted = $true
    } finally {
        $script:PreparedRoot = $originalPreparedRoot
        $full = [IO.Path]::GetFullPath($root)
        $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd(
            [IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        if ($full.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -and
            [IO.Path]::GetFileName($full).StartsWith(
                'wvac-s2-integrity-test-', [StringComparison]::Ordinal) -and
            [IO.Directory]::Exists($full)) {
            [IO.Directory]::Delete($full, $true)
        }
    }
    $passed = $hashRejected -and $extraRejected -and $aclRejected -and $mutableAccepted
    [ordered]@{
        code = 'WVAC_S2_PREPARED_INTEGRITY_SELFTEST_V1'
        ok = $passed
        preparedHashTamperRejected = $hashRejected
        extraFileRejected = $extraRejected
        aclDriftRejected = $aclRejected
        mutableEvidenceAccepted = $mutableAccepted
        workerStarted = $false
        systemMutated = $false
        realOperationsPerformed = $false
    } | ConvertTo-Json -Compress | Write-Output
    if (-not $passed) { exit 1 }
}

if ($IntegritySelfTest) {
    Invoke-IntegritySelfTest
    exit 0
}

if ($ElevatedCoordinator) {
    try { $coordinatorPassed = Invoke-Coordinator }
    catch {
        try {
            Write-ProtectedResult $ResultFile ([ordered]@{
                code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_PAIR_V1'
                status = 'fail'
                technicalPreflightReady = $false
                approvalReady = $false
                approvalBlockers = @('technicalPreflight')
                failedChecks = @('coordinator_runtime')
                reason = if ($_.Exception.Message -match '^[a-z0-9_]+$') {
                    $_.Exception.Message
                } else { 'coordinator_runtime_failure' }
                systemMutated = $false
                realOperationsPerformed = $false
            })
        } catch { }
        exit 1
    }
    if ($coordinatorPassed) { exit 0 }
    exit 1
}

$prepared = $null
$finalText = $null
$finalExit = 1
try {
    if ([string]::IsNullOrWhiteSpace($Repository)) {
        $Repository = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    }
    if (-not [string]::IsNullOrEmpty($OwnerRecoveryAccessConfirmationDigest) -and
        $OwnerRecoveryAccessConfirmationDigest -cnotmatch '^[0-9a-f]{64}$') {
        throw 'owner_confirmation_digest_invalid'
    }
    $Repository = Assert-NoReparseComponents $Repository
    $ArtifactRoot = Assert-NoReparseComponents $ArtifactRoot
    $node = Assert-NoReparseComponents ((Get-Command 'node.exe' -CommandType Application `
        -ErrorAction Stop | Select-Object -First 1).Source)
    $git = Assert-NoReparseComponents ((Get-Command 'git.exe' -CommandType Application `
        -ErrorAction Stop | Select-Object -First 1).Source)
    $dotnet = Assert-NoReparseComponents ((Get-Command 'dotnet.exe' -CommandType Application `
        -ErrorAction Stop | Select-Object -First 1).Source)
    $windowsPowerShell = Assert-NoReparseComponents (Join-Path $env:SystemRoot `
        'System32\WindowsPowerShell\v1.0\powershell.exe')

    $bindingSource = Join-Path $Repository 'tools\Verify-WvacFirstSoundGateS2Binding.mjs'
    $bindingRaw = @(& $node $bindingSource '--repository' $Repository '--artifact-root' `
        $ArtifactRoot '--git-executable' $git '--git-sha256' (Get-FileSha256 $git) 2>$null)
    $bindingExit = $LASTEXITCODE
    $bindingText = (($bindingRaw | ForEach-Object { [string]$_ }) -join "`n").Trim()
    $binding = $bindingText | ConvertFrom-Json -ErrorAction Stop
    if ($bindingExit -ne 0 -or $binding.status -cne 'pass' -or
        $binding.worktreeClean -ne $true -or $binding.mainBranchMatched -ne $true -or
        $binding.localMainMatched -ne $true -or $binding.remoteMainMatched -ne $true) {
        throw 'binding_failed'
    }

    $prepared = Join-Path ([IO.Path]::GetTempPath()) (
        'wvac-s2-preflight-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($prepared) | Out-Null
    Set-OwnerSystemAcl $prepared $true
    $helperOutput = Join-Path $prepared 'helper'
    $scriptsOutput = Join-Path $prepared 'scripts'
    foreach ($directory in @($helperOutput, $scriptsOutput)) {
        [IO.Directory]::CreateDirectory($directory) | Out-Null
        Set-OwnerSystemAcl $directory $true
    }

    $project = Join-Path $Repository `
        'tests\live\Wvac.FirstSoundGateS2\Wvac.FirstSoundGateS2.csproj'
    $null = & $dotnet restore $project --runtime win-x64 --locked-mode --nologo `
        --verbosity quiet 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'helper_restore_failure' }
    $null = & $dotnet build $project --configuration Release `
        --framework net10.0-windows10.0.26100.0 --runtime win-x64 `
        --output $helperOutput --no-restore --no-incremental --nologo `
        --verbosity quiet 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'helper_build_failure' }

    $copyMap = [ordered]@{
        'tools\Get-WvacFirstSoundGateS2Preflight.ps1' = 'scripts\preflight-worker.ps1'
        'tools\Verify-WvacFirstSoundGateS2Binding.mjs' = 'scripts\binding.mjs'
        'tools\Get-WvacV1Readiness.ps1' = 'scripts\readiness.ps1'
        'tools\WvacFirstSoundGateS2PreflightPolicy.ps1' = 'scripts\policy.ps1'
    }
    foreach ($relative in $copyMap.Keys) {
        [IO.File]::Copy((Join-Path $Repository $relative),
            (Join-Path $prepared $copyMap[$relative]), $false)
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $helperOutput -File -Force) +
            @(Get-ChildItem -LiteralPath $scriptsOutput -File -Force)) {
        Set-OwnerSystemAcl $file.FullName $false
    }

    $key = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $random.GetBytes($key)
        New-ProtectedFile (Join-Path $prepared 'key.b64') ([Convert]::ToBase64String($key))
    } finally {
        $random.Dispose()
        [Array]::Clear($key, 0, $key.Length)
    }
    foreach ($name in @('sample-1.json', 'sample-2.json', 'pair-result.json')) {
        New-ProtectedFile (Join-Path $prepared $name)
    }
    $result = Join-Path $prepared 'pair-result.json'

    $preparedFiles = @()
    $mutableFiles = @('sample-1.json', 'sample-2.json', 'pair-result.json')
    foreach ($file in Get-ChildItem -LiteralPath $prepared -File -Recurse -Force) {
        $relative = $file.FullName.Substring($prepared.TrimEnd('\').Length + 1)
        if ($mutableFiles -contains $relative) { continue }
        $preparedFiles += [ordered]@{
            relativePath = $relative
            sha256 = Get-FileSha256 $file.FullName
        }
    }
    $repositoryFiles = @()
    foreach ($relative in @('tools\Invoke-WvacFirstSoundGateS2PreflightPair.ps1') +
            @($copyMap.Keys)) {
        $repositoryFiles += [ordered]@{
            relativePath = $relative
            sha256 = Get-FileSha256 (Join-Path $Repository $relative)
        }
    }
    $manifest = [ordered]@{
        code = 'WVAC_S2_PREPARED_INTEGRITY_V1'
        repository = $Repository
        artifactRoot = $ArtifactRoot
        repositoryHead = [string]$binding.source.currentCommit
        repositoryFiles = $repositoryFiles
        preparedFiles = $preparedFiles
        mutableFiles = $mutableFiles
        runtimes = @(
            [ordered]@{ name = 'node'; path = $node; sha256 = Get-FileSha256 $node },
            [ordered]@{ name = 'git'; path = $git; sha256 = Get-FileSha256 $git },
            [ordered]@{ name = 'windowsPowerShell'; path = $windowsPowerShell;
                sha256 = Get-FileSha256 $windowsPowerShell },
            [ordered]@{ name = 'dotnetBuild'; path = $dotnet; sha256 = Get-FileSha256 $dotnet }
        )
    }
    New-ProtectedFile (Join-Path $prepared 'integrity.json') `
        ($manifest | ConvertTo-Json -Compress -Depth 20)

    if (Test-Administrator) {
        $PreparedRoot = $prepared
        $ResultFile = $result
        $null = Invoke-Coordinator
    } else {
        $start = [Diagnostics.ProcessStartInfo]::new($windowsPowerShell)
        $start.UseShellExecute = $true
        $start.Verb = 'runas'
        $start.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
        $command = '& ' + (ConvertTo-PowerShellLiteral $PSCommandPath) +
            ' -ElevatedCoordinator' +
            ' -Repository ' + (ConvertTo-PowerShellLiteral $Repository) +
            ' -ArtifactRoot ' + (ConvertTo-PowerShellLiteral $ArtifactRoot) +
            ' -OwnerRecoveryAccessConfirmationDigest ' +
                (ConvertTo-PowerShellLiteral $OwnerRecoveryAccessConfirmationDigest) +
            ' -PreparedRoot ' + (ConvertTo-PowerShellLiteral $prepared) +
            ' -ResultFile ' + (ConvertTo-PowerShellLiteral $result) +
            '; exit $LASTEXITCODE'
        $start.Arguments = Get-EncodedCommandArguments $command
        try {
            $process = [Diagnostics.Process]::Start($start)
        }
        catch [ComponentModel.Win32Exception] {
            if ($_.Exception.NativeErrorCode -eq 1223) {
                throw 'elevation_cancelled'
            }
            throw
        }
        if ($null -eq $process) { throw 'elevation_start_failure' }
        $process.WaitForExit()
        $elevatedExit = $process.ExitCode
        $process.Dispose()
        if ($elevatedExit -ne 0 -and (Get-Item -LiteralPath $result).Length -eq 0) {
            throw 'elevated_coordinator_failure'
        }
    }
    $finalText = [IO.File]::ReadAllText($result, [Text.Encoding]::UTF8).Trim()
    $parsed = $finalText | ConvertFrom-Json -ErrorAction Stop
    $finalExit = if ($parsed.technicalPreflightReady -eq $true) { 0 } else { 1 }
} catch {
    $failure = [ordered]@{
        code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_PAIR_V1'
        status = 'fail'
        technicalPreflightReady = $false
        approvalReady = $false
        approvalBlockers = @('technicalPreflight')
        failedChecks = @('pair_runtime')
        reason = if ($_.Exception.Message -match '^[a-z0-9_]+$') {
            $_.Exception.Message
        } else { 'pair_runtime_failure' }
        systemMutated = $false
        realOperationsPerformed = $false
    }
    $finalText = $failure | ConvertTo-Json -Compress -Depth 20
    $finalExit = 1
} finally {
    if ($null -ne $prepared -and -not (Remove-PreparedRoot $prepared)) {
        $cleanupFailure = [ordered]@{
            code = 'WVAC_FIRST_SOUND_GATE_S2_PREFLIGHT_PAIR_V1'
            status = 'fail'
            technicalPreflightReady = $false
            approvalReady = $false
            approvalBlockers = @('technicalPreflight')
            failedChecks = @('prepared_cleanup')
            incident = 'protected_preflight_material_cleanup_failed'
            systemMutated = $false
            realOperationsPerformed = $false
        }
        $finalText = $cleanupFailure | ConvertTo-Json -Compress
        $finalExit = 1
    }
}

$finalText | Write-Output
exit $finalExit
