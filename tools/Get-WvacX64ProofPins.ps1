[CmdletBinding()]
param(
  [ValidatePattern('^[a-fA-F0-9]{64}$')]
  [string]$ExpectedPinSetSha256
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Test-ReparsePoint {
  param([Parameter(Mandatory = $true)][IO.FileSystemInfo]$Item)

  return [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Get-StrictDirectory {
  param([Parameter(Mandatory = $true)][string]$LiteralPath)

  $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
  if (-not $item.PSIsContainer -or (Test-ReparsePoint -Item $item)) {
    throw 'Required directory is missing or is a reparse point.'
  }
  return $item
}

function Get-StrictLeaf {
  param([Parameter(Mandatory = $true)][string]$LiteralPath)

  $item = Get-Item -LiteralPath $LiteralPath -Force -ErrorAction Stop
  if ($item.PSIsContainer -or (Test-ReparsePoint -Item $item)) {
    throw 'Required file is missing or is a reparse point.'
  }
  return $item
}

function Get-StrictSha256 {
  param([Parameter(Mandatory = $true)][string]$LiteralPath)

  $item = Get-StrictLeaf -LiteralPath $LiteralPath
  return (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

function New-ClosureComponent {
  param(
    [Parameter(Mandatory = $true)][string]$Id,
    [Parameter(Mandatory = $true)][string]$LiteralPath
  )

  return [pscustomobject][ordered]@{
    id = $Id
    sha256 = Get-StrictSha256 -LiteralPath $LiteralPath
  }
}

function Get-FixedOutputClosure {
  param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string[]]$AllowedNames,
    [Parameter(Mandatory = $true)][string[]]$RuntimeNames,
    [Parameter(Mandatory = $true)][string]$ComponentIdPrefix
  )

  if (
    $ComponentIdPrefix.StartsWith('/') -or
    $ComponentIdPrefix.EndsWith('/') -or
    $ComponentIdPrefix.Contains('//') -or
    $ComponentIdPrefix.Split('/') -contains '.' -or
    $ComponentIdPrefix.Split('/') -contains '..' -or
    $ComponentIdPrefix -notmatch '^[A-Za-z0-9.][A-Za-z0-9._/-]*$'
  ) {
    throw 'Built output component prefix is invalid.'
  }
  $rootItem = Get-StrictDirectory -LiteralPath $Root
  $items = @(Get-ChildItem -LiteralPath $rootItem.FullName -Force -ErrorAction Stop)
  if ($items.Count -ne $AllowedNames.Count) {
    throw 'Built output does not match the fixed file policy.'
  }
  foreach ($item in $items) {
    if ($item.PSIsContainer -or (Test-ReparsePoint -Item $item) -or -not ($AllowedNames -ccontains $item.Name)) {
      throw 'Built output does not match the fixed file policy.'
    }
  }
  foreach ($name in $AllowedNames) {
    if (-not (@($items.Name) -ccontains $name)) {
      throw 'Built output does not match the fixed file policy.'
    }
  }
  $components = @()
  foreach ($name in $RuntimeNames) {
    $components += New-ClosureComponent -Id ($ComponentIdPrefix + '/' + $name) -LiteralPath (Join-Path $rootItem.FullName $name)
  }
  return @($components)
}

function Get-DirectoryFileClosure {
  param([Parameter(Mandatory = $true)][string]$Root)

  $rootItem = Get-StrictDirectory -LiteralPath $Root
  $prefix = $rootItem.FullName.TrimEnd('\') + '\'
  $items = @(Get-ChildItem -LiteralPath $rootItem.FullName -Recurse -Force -ErrorAction Stop)
  foreach ($item in $items) {
    if (Test-ReparsePoint -Item $item) {
      throw 'Runtime closure contains a reparse point.'
    }
  }
  $files = @($items | Where-Object { -not $_.PSIsContainer })
  if ($files.Count -eq 0 -or $files.Count -gt 512) {
    throw 'Runtime closure has an invalid file count.'
  }
  $components = @()
  foreach ($file in $files) {
    if (-not $file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
      throw 'Runtime closure escaped its fixed root.'
    }
    $relative = $file.FullName.Substring($prefix.Length).Replace('\', '/')
    $components += New-ClosureComponent -Id $relative -LiteralPath $file.FullName
  }
  return @($components | Sort-Object -Property id)
}

function Get-ExactDirectoryMembershipSha256 {
  param([Parameter(Mandatory = $true)][IO.FileSystemInfo[]]$Items)

  if ($Items.Count -eq 0 -or $Items.Count -gt 512) {
    throw 'Loader directory membership has an invalid entry count.'
  }
  $byName = New-Object 'Collections.Generic.Dictionary[string,IO.FileSystemInfo]' ([StringComparer]::Ordinal)
  foreach ($item in $Items) {
    if (
      (Test-ReparsePoint -Item $item) -or
      ($item -isnot [IO.FileInfo] -and $item -isnot [IO.DirectoryInfo]) -or
      [string]::IsNullOrEmpty($item.Name) -or
      $byName.ContainsKey($item.Name)
    ) {
      throw 'Loader directory membership contains an unsupported entry.'
    }
    $byName.Add($item.Name, $item)
  }
  [string[]]$names = @($byName.Keys)
  [Array]::Sort($names, [StringComparer]::Ordinal)
  $stream = New-Object IO.MemoryStream
  $writer = New-Object IO.BinaryWriter($stream, [Text.UTF8Encoding]::new($false), $true)
  try {
    $writer.Write([Text.Encoding]::UTF8.GetBytes("WVAC_LOADER_DIRECTORY_MEMBERSHIP_V1`0"))
    $writer.Write([int]$names.Count)
    foreach ($name in $names) {
      $item = $byName[$name]
      $writer.Write([byte]$(if ($item.PSIsContainer) { 2 } else { 1 }))
      $encoded = [Text.Encoding]::UTF8.GetBytes($name)
      try {
        $writer.Write([int]$encoded.Length)
        $writer.Write($encoded)
      }
      finally {
        [Array]::Clear($encoded, 0, $encoded.Length)
      }
    }
    $writer.Flush()
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
      return -join @($sha256.ComputeHash($stream.ToArray()) | ForEach-Object {
        $_.ToString('x2', [Globalization.CultureInfo]::InvariantCulture)
      })
    }
    finally {
      $sha256.Dispose()
    }
  }
  finally {
    $writer.Dispose()
    $stream.Dispose()
  }
}

function Get-LoaderRootClosure {
  param(
    [Parameter(Mandatory = $true)][string]$RootId,
    [Parameter(Mandatory = $true)][string]$Root,
    [string[]]$PinnedNames = @(),
    [switch]$PinAdjacentDlls
  )

  if ($RootId -notmatch '^[A-Za-z0-9.][A-Za-z0-9._/-]*$') {
    throw 'Loader root identifier is invalid.'
  }
  $rootItem = Get-StrictDirectory -LiteralPath $Root
  $items = @(Get-ChildItem -LiteralPath $rootItem.FullName -Force -ErrorAction Stop)
  $components = @([pscustomobject][ordered]@{
    id = 'loader/' + $RootId + '/membership'
    sha256 = Get-ExactDirectoryMembershipSha256 -Items $items
  })
  $pinned = New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
  foreach ($name in $PinnedNames) {
    $item = $items | Where-Object { -not $_.PSIsContainer -and $_.Name -ceq $name }
    if (@($item).Count -ne 1 -or $pinned.ContainsKey($name)) {
      throw 'Loader root pinned file is missing or ambiguous.'
    }
    $pinned.Add($name, @($item)[0].FullName)
  }
  if ($PinAdjacentDlls) {
    foreach ($item in $items) {
      if (-not $item.PSIsContainer -and $item.Extension -ieq '.dll') {
        if (-not $pinned.ContainsKey($item.Name)) {
          $pinned.Add($item.Name, $item.FullName)
        }
      }
    }
  }
  [string[]]$names = @($pinned.Keys)
  [Array]::Sort($names, [StringComparer]::Ordinal)
  for ($index = 0; $index -lt $names.Count; $index += 1) {
    $components += New-ClosureComponent `
      -Id ('loader/' + $RootId + '/file/' + $index.ToString('D4', [Globalization.CultureInfo]::InvariantCulture)) `
      -LiteralPath $pinned[$names[$index]]
  }
  return @($components)
}

function Invoke-StrictGit {
  param(
    [Parameter(Mandatory = $true)][string]$GitPath,
    [Parameter(Mandatory = $true)][string]$RepositoryRoot,
    [Parameter(Mandatory = $true)][string[]]$Arguments
  )

  $result = Invoke-BoundedProcess `
    -FilePath $GitPath `
    -Arguments (@('-C', $RepositoryRoot) + $Arguments) `
    -TimeoutMilliseconds 120000
  if ($result.ExitCode -ne 0) {
    throw 'Git read-back failed.'
  }
  return @($result.StdoutLines)
}

function ConvertTo-StrictProcessArguments {
  param([Parameter(Mandatory = $true)][string[]]$Values)

  $quoted = @()
  foreach ($value in $Values) {
    if (
      $null -eq $value -or
      $value.Contains('"') -or
      $value.Contains("`r") -or
      $value.Contains("`n") -or
      $value.EndsWith('\')
    ) {
      throw 'Bounded process argument is not representable.'
    }
    $quoted += '"' + $value + '"'
  }
  return [string]::Join(' ', $quoted)
}

function Invoke-BoundedProcess {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [int]$TimeoutMilliseconds = 30000,
    [string]$StandardInput = '',
    [int]$MaximumOutputCharacters = 1048576
  )

  if ($TimeoutMilliseconds -le 0 -or $MaximumOutputCharacters -le 0) {
    throw 'Bounded process policy is invalid.'
  }
  $leaf = Get-StrictLeaf -LiteralPath $FilePath
  $startInfo = New-Object Diagnostics.ProcessStartInfo
  $startInfo.FileName = $leaf.FullName
  $startInfo.Arguments = ConvertTo-StrictProcessArguments -Values $Arguments
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardInput = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  foreach ($name in @($startInfo.EnvironmentVariables.Keys)) {
    if ([string]$name -like 'NODE_*') {
      [void]$startInfo.EnvironmentVariables.Remove([string]$name)
    }
  }
  $process = New-Object Diagnostics.Process
  $process.StartInfo = $startInfo
  $originalInputEncoding = [Console]::InputEncoding
  try {
    # Windows PowerShell 5.1 derives redirected StandardInput from this
    # setting and otherwise may prefix UTF-8 input with a BOM.
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
    if (-not $process.Start()) {
      throw 'Bounded process start failed.'
    }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $stdinTask = $process.StandardInput.WriteAsync($StandardInput)
    if (-not $stdinTask.Wait([Math]::Min($TimeoutMilliseconds, 30000))) {
      try { $process.Kill() } catch { }
      throw 'Bounded process stdin timed out.'
    }
    $process.StandardInput.Close()
    if (-not $process.WaitForExit($TimeoutMilliseconds)) {
      try { $process.Kill() } catch { }
      [void]$process.WaitForExit(5000)
      throw 'Bounded process timed out.'
    }
    # The process is already exited; this parameterless call only drains the
    # asynchronous pipe completion notifications and cannot wait on child work.
    $process.WaitForExit()
    if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
      throw 'Bounded process output drain failed.'
    }
    $stdout = [string]$stdoutTask.Result
    $stderr = [string]$stderrTask.Result
    if (
      $stdout.Length -gt $MaximumOutputCharacters -or
      $stderr.Length -gt $MaximumOutputCharacters
    ) {
      throw 'Bounded process output limit exceeded.'
    }
    $trimmed = $stdout.TrimEnd("`r", "`n")
    $lines = if ([string]::IsNullOrEmpty($trimmed)) {
      @()
    }
    else {
      @($trimmed -split "`r?`n")
    }
    return [pscustomobject][ordered]@{
      ExitCode = $process.ExitCode
      Stdout = $stdout
      StdoutLines = $lines
    }
  }
  finally {
    try {
      $process.Dispose()
    }
    finally {
      [Console]::InputEncoding = $originalInputEncoding
    }
  }
}

function Get-RepositoryCapture {
  param(
    [Parameter(Mandatory = $true)][string]$GitPath,
    [Parameter(Mandatory = $true)][string]$GhPath,
    [Parameter(Mandatory = $true)][string]$RepositoryRoot,
    [Parameter(Mandatory = $true)][string]$ExpectedOrigin,
    [Parameter(Mandatory = $true)][string]$RepositorySlug
  )

  $root = Get-StrictDirectory -LiteralPath $RepositoryRoot
  $branch = [string](@(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('symbolic-ref', '--short', 'HEAD'))[0])
  $head = [string](@(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('rev-parse', 'HEAD'))[0])
  $tree = [string](@(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('rev-parse', 'HEAD^{tree}'))[0])
  $trackingHead = [string](@(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('rev-parse', 'refs/remotes/origin/main'))[0])
  $origin = [string](@(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('remote', 'get-url', 'origin'))[0])
  $status = @(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('status', '--porcelain=v1', '--untracked-files=all'))
  $indexFlags = @(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('ls-files', '-v'))
  if (@($indexFlags | Where-Object { $_ -cmatch '^(?:[a-z]|S) ' }).Count -ne 0) {
    throw 'Git index contains a hidden-worktree flag.'
  }
  $remoteLines = @(Invoke-StrictGit -GitPath $GitPath -RepositoryRoot $root.FullName -Arguments @('ls-remote', '--refs', 'origin', 'refs/heads/main'))
  if ($remoteLines.Count -ne 1 -or $remoteLines[0] -notmatch '^(?<sha>[a-f0-9]{40})\s+refs/heads/main$') {
    throw 'Git live remote read-back was not exact.'
  }
  $remoteMetadataResult = Invoke-BoundedProcess `
    -FilePath $GhPath `
    -Arguments @('repo', 'view', $RepositorySlug, '--json', 'nameWithOwner,isPrivate,isArchived') `
    -TimeoutMilliseconds 120000
  $remoteMetadataLines = @($remoteMetadataResult.StdoutLines)
  if ($remoteMetadataResult.ExitCode -ne 0 -or $remoteMetadataLines.Count -ne 1) {
    throw 'Private repository metadata read-back failed.'
  }
  $remoteMetadata = $remoteMetadataLines[0] | ConvertFrom-Json -ErrorAction Stop
  $privateRemote = [bool](
    $remoteMetadata.nameWithOwner -ceq $RepositorySlug -and
    $remoteMetadata.isPrivate -eq $true -and
    $remoteMetadata.isArchived -eq $false
  )

  return [pscustomobject][ordered]@{
    branch = $branch
    head = $head
    tree = $tree
    trackingHead = $trackingHead
    remoteHead = $Matches['sha']
    clean = [bool]($status.Count -eq 0)
    canonicalOrigin = [bool]($origin -ceq $ExpectedOrigin)
    privateRemote = $privateRemote
    liveRemoteRead = $true
  }
}

function Get-HighestVersionDirectory {
  param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$RequiredPrefix
  )

  $rootItem = Get-StrictDirectory -LiteralPath $Root
  $candidates = @()
  foreach ($directory in @(Get-ChildItem -LiteralPath $rootItem.FullName -Directory -Force -ErrorAction Stop)) {
    if (Test-ReparsePoint -Item $directory) {
      throw 'Runtime version directory is a reparse point.'
    }
    $version = $null
    if (
      $directory.Name.StartsWith($RequiredPrefix, [StringComparison]::Ordinal) -and
      [Version]::TryParse($directory.Name, [ref]$version)
    ) {
      $candidates += [pscustomobject]@{ Item = $directory; Version = $version }
    }
  }
  if ($candidates.Count -eq 0) {
    throw 'Required runtime version is missing.'
  }
  return @($candidates | Sort-Object -Property Version)[-1]
}

function Invoke-VerifiedPinCanonicalizer {
  param(
    [Parameter(Mandatory = $true)][string]$NodePath,
    [Parameter(Mandatory = $true)][string]$VerifierPath,
    [Parameter(Mandatory = $true)][string]$CaptureJson,
    [string]$ExpectedSha256
  )

  $arguments = @($VerifierPath, 'verify')
  if (-not [string]::IsNullOrEmpty($ExpectedSha256)) {
    $arguments += @('--expected-pin-set-sha256', $ExpectedSha256.ToLowerInvariant())
  }
  $result = Invoke-BoundedProcess `
    -FilePath $NodePath `
    -Arguments $arguments `
    -TimeoutMilliseconds 30000 `
    -StandardInput $CaptureJson
  # A one-line stdout array is unwrapped when stored on PSCustomObject in
  # Windows PowerShell. Re-wrap before both count validation and indexing.
  $stdoutLines = @($result.StdoutLines)
  if ($result.ExitCode -ne 0 -or $stdoutLines.Count -ne 1) {
    throw 'Pin verifier rejected the capture.'
  }
  return [string]$stdoutLines[0]
}

try {
  if ($env:OS -cne 'Windows_NT') {
    throw 'This collector requires Windows.'
  }
  if ($PSVersionTable.PSEdition -cne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) {
    throw 'This collector requires Windows PowerShell 5.1.'
  }
  if (-not [Environment]::Is64BitProcess) {
    throw 'This collector requires a 64-bit process.'
  }
  foreach ($environmentName in @(
    'DOTNET_ROOT',
    'DOTNET_ROOT_X64',
    'DOTNET_ROLL_FORWARD',
    'DOTNET_ROLL_FORWARD_TO_PRERELEASE',
    'DOTNET_STARTUP_HOOKS',
    'DOTNET_ADDITIONAL_DEPS',
    'DOTNET_SHARED_STORE',
    'DOTNET_HOST_PATH'
  )) {
    if (-not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable($environmentName, 'Process'))) {
      throw 'A .NET host override is present.'
    }
  }
  foreach ($environmentName in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
    if (
      (
        [string]$environmentName -like 'NODE_*' -or
        [string]$environmentName -like 'CORECLR_*PROFIL*' -or
        [string]$environmentName -like 'COR_*PROFIL*'
      ) -and
      -not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable([string]$environmentName, 'Process'))
    ) {
      throw 'A Node or .NET code-injection override is present.'
    }
  }

  $projectRoot = Split-Path -Parent $PSScriptRoot
  $developmentRoot = Split-Path -Parent $projectRoot
  $observerRoot = Join-Path $developmentRoot 'meeting-copilot'
  $programFilesRoot = [Environment]::GetFolderPath('ProgramFiles')
  $systemDirectory = [Environment]::SystemDirectory
  $gitPath = Join-Path $programFilesRoot 'Git\cmd\git.exe'
  $gitRemoteHttpsPath = Join-Path $programFilesRoot 'Git\mingw64\libexec\git-core\git-remote-https.exe'
  $ghPath = Join-Path $programFilesRoot 'GitHub CLI\gh.exe'
  $nodePath = Join-Path $programFilesRoot 'nodejs\node.exe'
  $windowsPowerShellPath = Join-Path $systemDirectory 'WindowsPowerShell\v1.0\powershell.exe'
  $cscPath = Join-Path (Split-Path -Parent $systemDirectory) 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
  $bcdeditPath = Join-Path $systemDirectory 'bcdedit.exe'
  $pnputilPath = Join-Path $systemDirectory 'pnputil.exe'
  $dotnetRoot = Join-Path $programFilesRoot 'dotnet'
  $dotnetPath = Join-Path $dotnetRoot 'dotnet.exe'
  $verifierPath = Join-Path $projectRoot 'tools\Verify-WvacX64ProofPins.mjs'

  $currentPowerShellPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
  if (
    -not [IO.Path]::GetFullPath($currentPowerShellPath).Equals(
      [IO.Path]::GetFullPath($windowsPowerShellPath),
      [StringComparison]::OrdinalIgnoreCase
    )
  ) {
    throw 'Executing Windows PowerShell host is not the fixed x64 host.'
  }

  $nodeVersionOutput = @(& $nodePath '--version' 2>$null)
  if ($LASTEXITCODE -ne 0 -or $nodeVersionOutput.Count -ne 1 -or $nodeVersionOutput[0] -notmatch '^v(?<version>(?:22|24)\.\d+\.\d+)$') {
    throw 'Node runtime identity is invalid.'
  }
  $nodeVersion = $Matches['version']
  $nodeArchitectureOutput = @(& $nodePath '-p' 'process.arch' 2>$null)
  if ($LASTEXITCODE -ne 0 -or $nodeArchitectureOutput.Count -ne 1 -or $nodeArchitectureOutput[0] -cne 'x64') {
    throw 'Node runtime architecture is invalid.'
  }

  $runtimeDirectory = Get-HighestVersionDirectory -Root (Join-Path $dotnetRoot 'shared\Microsoft.NETCore.App') -RequiredPrefix '10.0.'
  $hostFxrDirectory = Get-HighestVersionDirectory -Root (Join-Path $dotnetRoot 'host\fxr') -RequiredPrefix '10.0.'
  $registeredRoots = @()
  foreach ($registryKey in @(
    'HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\x64',
    'HKLM:\SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions\x64'
  )) {
    if (Test-Path -LiteralPath $registryKey -PathType Container -ErrorAction Stop) {
      $properties = Get-ItemProperty -LiteralPath $registryKey -ErrorAction Stop
      $installLocationProperty = $properties.PSObject.Properties['InstallLocation']
      if (
        $null -ne $installLocationProperty -and
        -not [string]::IsNullOrWhiteSpace([string]$installLocationProperty.Value)
      ) {
        $registeredRoots += [IO.Path]::GetFullPath([string]$installLocationProperty.Value).TrimEnd('\')
      }
    }
  }
  $fixedDotnetRoot = [IO.Path]::GetFullPath($dotnetRoot).TrimEnd('\')
  if (
    $registeredRoots.Count -eq 0 -or
    @($registeredRoots | Where-Object { -not $_.Equals($fixedDotnetRoot, [StringComparison]::OrdinalIgnoreCase) }).Count -ne 0
  ) {
    throw 'Registered x64 .NET install root does not match the fixed root.'
  }

  $packageRoot = Join-Path $projectRoot 'driver\out\package\Release\Package'
  $liveOutputRoot = Join-Path $projectRoot 'tests\live\Wvac.LiveAudio\bin\Release\net10.0-windows10.0.26100.0\win-x64'
  $receiptsOutputRoot = Join-Path $projectRoot 'tests\live\Wvac.ProtectedReceipts\bin\Release\net10.0-windows10.0.26100.0\win-x64'
  $operatorOutputRoot = Join-Path $projectRoot 'tests\live\Wvac.ProofOperator\bin\Release\net10.0-windows10.0.26100.0\win-x64'
  $wdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.WDK.x64.10.0.26100.6584'
  $sdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.SDK.CPP.10.0.26100.6584'
  $devgenPath = Join-Path $wdkRoot 'c\tools\10.0.26100.0\x64\devgen.exe'
  $inf2catPath = Join-Path $wdkRoot 'c\bin\10.0.26100.0\x86\Inf2Cat.exe'
  $signtoolPath = Join-Path $sdkRoot 'c\bin\10.0.26100.0\x64\signtool.exe'

  $repositoryCapture = [pscustomobject][ordered]@{
    wvac = Get-RepositoryCapture -GitPath $gitPath -GhPath $ghPath -RepositoryRoot $projectRoot -ExpectedOrigin 'https://github.com/fukamin-lab/windows-virtual-audio-cable.git' -RepositorySlug 'fukamin-lab/windows-virtual-audio-cable'
    observer = Get-RepositoryCapture -GitPath $gitPath -GhPath $ghPath -RepositoryRoot $observerRoot -ExpectedOrigin 'https://github.com/fukamin-lab/ChappyJoin.git' -RepositorySlug 'fukamin-lab/ChappyJoin'
  }

  $readinessComponents = @(
    New-ClosureComponent -Id 'source/tools/Get-WvacV1Readiness.ps1' -LiteralPath (Join-Path $projectRoot 'tools\Get-WvacV1Readiness.ps1')
    New-ClosureComponent -Id 'system/bcdedit.exe' -LiteralPath $bcdeditPath
    New-ClosureComponent -Id 'system/bitlocker/BitLocker.Format.ps1xml' -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.Format.ps1xml')
    New-ClosureComponent -Id 'system/bitlocker/BitLocker.psd1' -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.psd1')
    New-ClosureComponent -Id 'system/bitlocker/BitLocker.psm1' -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\BitLocker\BitLocker.psm1')
    New-ClosureComponent -Id 'system/bitlocker/Microsoft.BitLocker.Structures.dll' -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\BitLocker\Microsoft.BitLocker.Structures.dll')
    New-ClosureComponent -Id 'system/bitlocker/ja-JP/BitLocker.psd1' -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\BitLocker\ja-JP\BitLocker.psd1')
  )
  $observerComponents = @(
    New-ClosureComponent -Id 'source/scripts/core/audio-routing-plan.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\core\audio-routing-plan.mjs')
    New-ClosureComponent -Id 'source/scripts/core/default-endpoint-observer-containment.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\core\default-endpoint-observer-containment.mjs')
    New-ClosureComponent -Id 'source/scripts/core/default-endpoint-observer.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\core\default-endpoint-observer.mjs')
    New-ClosureComponent -Id 'source/scripts/core/diagnostic-redaction.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\core\diagnostic-redaction.mjs')
    New-ClosureComponent -Id 'source/scripts/windows/audio-poc.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\windows\audio-poc.mjs')
    New-ClosureComponent -Id 'source/scripts/windows/CoreAudioEndpointObserver.cs' -LiteralPath (Join-Path $observerRoot 'scripts\windows\CoreAudioEndpointObserver.cs')
    New-ClosureComponent -Id 'source/scripts/windows/default-endpoint-observer.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\windows\default-endpoint-observer.mjs')
    New-ClosureComponent -Id 'source/scripts/windows/JobContainedProcessHost.cs' -LiteralPath (Join-Path $observerRoot 'scripts\windows\JobContainedProcessHost.cs')
    New-ClosureComponent -Id 'source/scripts/windows/job-contained-default-endpoint-observer.mjs' -LiteralPath (Join-Path $observerRoot 'scripts\windows\job-contained-default-endpoint-observer.mjs')
    New-ClosureComponent -Id 'source/scripts/windows/Start-JobContainedDefaultEndpointObserver.ps1' -LiteralPath (Join-Path $observerRoot 'scripts\windows\Start-JobContainedDefaultEndpointObserver.ps1')
    New-ClosureComponent -Id 'source/scripts/windows/Watch-DefaultAudioEndpoints.ps1' -LiteralPath (Join-Path $observerRoot 'scripts\windows\Watch-DefaultAudioEndpoints.ps1')
  )

  $liveAllowedNames = @(
    'Microsoft.Windows.SDK.NET.dll',
    'NAudio.Core.dll',
    'NAudio.Wasapi.dll',
    'WinRT.Runtime.dll',
    'Wvac.LiveAudio.deps.json',
    'Wvac.LiveAudio.dll',
    'Wvac.LiveAudio.exe',
    'Wvac.LiveAudio.pdb',
    'Wvac.LiveAudio.runtimeconfig.json'
  )
  $liveRuntimeNames = @($liveAllowedNames | Where-Object { $_ -cne 'Wvac.LiveAudio.pdb' })
  $protectedReceiptsAllowedNames = @(
    'Microsoft.Windows.SDK.NET.dll',
    'WinRT.Runtime.dll',
    'Wvac.ProtectedReceipts.deps.json',
    'Wvac.ProtectedReceipts.dll',
    'Wvac.ProtectedReceipts.exe',
    'Wvac.ProtectedReceipts.pdb',
    'Wvac.ProtectedReceipts.runtimeconfig.json'
  )
  $protectedReceiptsRuntimeNames = @($protectedReceiptsAllowedNames | Where-Object { $_ -cne 'Wvac.ProtectedReceipts.pdb' })
  $proofOperatorAllowedNames = @(
    'Microsoft.Windows.SDK.NET.dll',
    'WinRT.Runtime.dll',
    'Wvac.ProofOperator.deps.json',
    'Wvac.ProofOperator.dll',
    'Wvac.ProofOperator.exe',
    'Wvac.ProofOperator.pdb',
    'Wvac.ProofOperator.runtimeconfig.json',
    'Wvac.ProtectedReceipts.deps.json',
    'Wvac.ProtectedReceipts.dll',
    'Wvac.ProtectedReceipts.exe',
    'Wvac.ProtectedReceipts.pdb',
    'Wvac.ProtectedReceipts.runtimeconfig.json'
  )
  $proofOperatorRuntimeNames = @($proofOperatorAllowedNames | Where-Object {
    $_ -cne 'Wvac.ProofOperator.pdb' -and $_ -cne 'Wvac.ProtectedReceipts.pdb'
  })
  $loaderSearchComponents = @(
    Get-LoaderRootClosure -RootId 'output/live-audio' -Root $liveOutputRoot
    Get-LoaderRootClosure -RootId 'output/protected-receipts' -Root $receiptsOutputRoot
    Get-LoaderRootClosure -RootId 'output/proof-operator' -Root $operatorOutputRoot
    Get-LoaderRootClosure -RootId 'dotnet/runtime-parent' -Root (Split-Path -Parent $runtimeDirectory.Item.FullName)
    Get-LoaderRootClosure -RootId 'dotnet/hostfxr-parent' -Root (Split-Path -Parent $hostFxrDirectory.Item.FullName)
    Get-LoaderRootClosure -RootId 'dotnet/runtime' -Root $runtimeDirectory.Item.FullName
    Get-LoaderRootClosure -RootId 'dotnet/hostfxr' -Root $hostFxrDirectory.Item.FullName
    Get-LoaderRootClosure -RootId 'app/node' -Root (Split-Path -Parent $nodePath) -PinnedNames @('node.exe')
    Get-LoaderRootClosure -RootId 'app/windows-powershell' -Root (Split-Path -Parent $windowsPowerShellPath) -PinnedNames @('powershell.exe')
    Get-LoaderRootClosure -RootId 'app/csc' -Root (Split-Path -Parent $cscPath) -PinnedNames @('csc.exe')
    Get-LoaderRootClosure -RootId 'app/devgen' -Root (Split-Path -Parent $devgenPath) -PinnedNames @('devgen.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'app/inf2cat' -Root (Split-Path -Parent $inf2catPath) -PinnedNames @('Inf2Cat.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'app/signtool' -Root (Split-Path -Parent $signtoolPath) -PinnedNames @('signtool.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'app/git' -Root (Split-Path -Parent $gitPath) -PinnedNames @('git.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'app/git-remote-https' -Root (Split-Path -Parent $gitRemoteHttpsPath) -PinnedNames @('git-remote-https.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'app/gh' -Root (Split-Path -Parent $ghPath) -PinnedNames @('gh.exe') -PinAdjacentDlls
    Get-LoaderRootClosure -RootId 'cwd/wvac' -Root $projectRoot
    Get-LoaderRootClosure -RootId 'cwd/observer' -Root $observerRoot
  )

  $capture = [pscustomobject][ordered]@{
    schema = 'WVAC_X64_PIN_CAPTURE_V1'
    mutatesSystem = $false
    repositories = $repositoryCapture
    packageSha256 = [pscustomobject][ordered]@{
      inf = Get-StrictSha256 -LiteralPath (Join-Path $packageRoot 'VirtualAudioCable.inf')
      sys = Get-StrictSha256 -LiteralPath (Join-Path $packageRoot 'wvac.sys')
      cat = Get-StrictSha256 -LiteralPath (Join-Path $packageRoot 'wvac.cat')
    }
    closures = [pscustomobject][ordered]@{
      readiness = @($readinessComponents)
      observer = @($observerComponents)
      liveHarness = @(Get-FixedOutputClosure -Root $liveOutputRoot -AllowedNames $liveAllowedNames -RuntimeNames $liveRuntimeNames -ComponentIdPrefix 'output')
      protectedReceipts = @(
        Get-FixedOutputClosure -Root $receiptsOutputRoot -AllowedNames $protectedReceiptsAllowedNames -RuntimeNames $protectedReceiptsRuntimeNames -ComponentIdPrefix 'output/protected-receipts'
        Get-FixedOutputClosure -Root $operatorOutputRoot -AllowedNames $proofOperatorAllowedNames -RuntimeNames $proofOperatorRuntimeNames -ComponentIdPrefix 'output/proof-operator'
      )
      loaderSearch = @($loaderSearchComponents)
    }
    runtimes = [pscustomobject][ordered]@{
      node = [pscustomobject][ordered]@{
        version = $nodeVersion
        architecture = 'x64'
        sha256 = Get-StrictSha256 -LiteralPath $nodePath
      }
      windowsPowerShell = [pscustomobject][ordered]@{
        version = '5.1'
        architecture = 'x64'
        sha256 = Get-StrictSha256 -LiteralPath $windowsPowerShellPath
      }
      dotnet = [pscustomobject][ordered]@{
        runtimeVersion = $runtimeDirectory.Version.ToString()
        hostFxrVersion = $hostFxrDirectory.Version.ToString()
        architecture = 'x64'
        registeredInstallRootMatches = $true
        executableSha256 = Get-StrictSha256 -LiteralPath $dotnetPath
        hostFxrComponents = @(Get-DirectoryFileClosure -Root $hostFxrDirectory.Item.FullName)
        netCoreComponents = @(Get-DirectoryFileClosure -Root $runtimeDirectory.Item.FullName)
      }
    }
    directTools = [pscustomobject][ordered]@{
      devgen = Get-StrictSha256 -LiteralPath $devgenPath
      inf2cat = Get-StrictSha256 -LiteralPath $inf2catPath
      signtool = Get-StrictSha256 -LiteralPath $signtoolPath
      pnputil = Get-StrictSha256 -LiteralPath $pnputilPath
    }
  }

  $captureJson = $capture | ConvertTo-Json -Compress -Depth 12
  $verifiedJson = Invoke-VerifiedPinCanonicalizer -NodePath $nodePath -VerifierPath $verifierPath -CaptureJson $captureJson -ExpectedSha256 $ExpectedPinSetSha256
  $postRepositoryCapture = [pscustomobject][ordered]@{
    wvac = Get-RepositoryCapture -GitPath $gitPath -GhPath $ghPath -RepositoryRoot $projectRoot -ExpectedOrigin 'https://github.com/fukamin-lab/windows-virtual-audio-cable.git' -RepositorySlug 'fukamin-lab/windows-virtual-audio-cable'
    observer = Get-RepositoryCapture -GitPath $gitPath -GhPath $ghPath -RepositoryRoot $observerRoot -ExpectedOrigin 'https://github.com/fukamin-lab/ChappyJoin.git' -RepositorySlug 'fukamin-lab/ChappyJoin'
  }
  if (
    ($repositoryCapture | ConvertTo-Json -Compress -Depth 4) -cne
    ($postRepositoryCapture | ConvertTo-Json -Compress -Depth 4)
  ) {
    throw 'Repository state changed during pin capture.'
  }
  [Console]::Out.WriteLine($verifiedJson)
  exit 0
}
catch {
  [Console]::Error.WriteLine('WVAC x64 pin capture failed.')
  exit 1
}
