[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$packageRoot = Join-Path $projectRoot 'driver\out\package\Release\Package'
$pinnedWdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.WDK.x64.10.0.26100.6584'
$pinnedSdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.SDK.CPP.10.0.26100.6584'
$devgen = Join-Path $pinnedWdkRoot 'c\tools\10.0.26100.0\x64\devgen.exe'
$inf2cat = Join-Path $pinnedWdkRoot 'c\bin\10.0.26100.0\x86\Inf2Cat.exe'
$signtool = Join-Path $pinnedSdkRoot 'c\bin\10.0.26100.0\x64\signtool.exe'
$pnputil = Join-Path $env:SystemRoot 'System32\pnputil.exe'
$hardwareId = 'Root\FukaminVirtualAudioCable'

function Test-PinnedTool {
  param(
    [Parameter(Mandatory = $true)][string]$LiteralPath,
    [Parameter(Mandatory = $true)][string]$ExpectedSha256
  )

  if (-not (Test-Path -LiteralPath $LiteralPath -PathType Leaf)) {
    return $false
  }

  try {
    $actualHash = (Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash
    return $actualHash -ceq $ExpectedSha256
  } catch {
    return $false
  }
}

function Get-NullableCheck {
  param([Parameter(Mandatory = $true)][scriptblock]$Operation)

  try {
    return & $Operation
  } catch {
    return $null
  }
}

$isWindowsHost = $env:OS -eq 'Windows_NT'
$isX64Process = [Environment]::Is64BitProcess
$os = Get-NullableCheck { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop }
$processor = Get-NullableCheck { Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1 }
$isX64Machine = $null -ne $processor -and [int]$processor.Architecture -eq 9 -and [int]$processor.AddressWidth -eq 64
$isWindows11Workstation = $false
if ($null -ne $os) {
  $build = 0
  $buildParsed = [int]::TryParse([string]$os.BuildNumber, [ref]$build)
  $isWindows11Workstation = $buildParsed -and $build -ge 22000 -and [int]$os.ProductType -eq 1
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$secureBoot = Get-NullableCheck { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }

$hvciRunning = Get-NullableCheck {
  $deviceGuard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
  return [bool](@($deviceGuard.SecurityServicesRunning) -contains 2)
}

$bitLockerProtection = Get-NullableCheck {
  $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  return [string]$volume.ProtectionStatus
}

$pendingFileRenameOperations = @(
  Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' `
    -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
)
$pendingFileRenameRequired = @(
  $pendingFileRenameOperations | Where-Object {
    -not [string]::IsNullOrWhiteSpace([string]$_)
  }
).Count -gt 0
$pendingReboot = [bool](
  (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
  (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
  $pendingFileRenameRequired
)

$packageFiles = @(
  (Join-Path $packageRoot 'VirtualAudioCable.inf'),
  (Join-Path $packageRoot 'wvac.sys'),
  (Join-Path $packageRoot 'wvac.cat')
)
$packagePresent = @($packageFiles | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }).Count -eq $packageFiles.Count
$packageMatchesX64Build = $false
if ($packagePresent) {
  $expectedPackageHashes = [ordered]@{
    'VirtualAudioCable.inf' = '731F25E1E30EE649307CB47BB9D0F2051C2CB8A14A35F62BBDBDF377C65D954F'
    'wvac.sys' = 'EE8CEA668F2B76CE5417739C1EB664F6ECFA26A926AA161E946306BE71C22B2F'
    'wvac.cat' = 'EAF3CD955B8275F79967E05D7704A876877C7B50EDDA8849F4FC1B3D2825AA5C'
  }
  $packageMatchesX64Build = $true
  foreach ($fileName in $expectedPackageHashes.Keys) {
    $actualHash = (Get-FileHash -LiteralPath (Join-Path $packageRoot $fileName) -Algorithm SHA256).Hash
    if ($actualHash -cne $expectedPackageHashes[$fileName]) {
      $packageMatchesX64Build = $false
    }
  }
}

$targetDeviceCount = Get-NullableCheck {
  $devices = Get-CimInstance -ClassName Win32_PnPEntity -ErrorAction Stop
  return @($devices | Where-Object { @($_.HardwareID) -contains $hardwareId }).Count
}

$targetDriverPackageCount = Get-NullableCheck {
  $rawXml = (& $pnputil '/enum-drivers' '/files' '/format' 'XML' 2>$null | Out-String)
  if ($LASTEXITCODE -ne 0) {
    throw 'pnputil enumeration failed'
  }
  [xml]$driverStore = $rawXml
  return @($driverStore.PnpUtil.Driver | Where-Object {
    [string]$_.ProviderName -eq 'Fukamin Lab' -and
    [string]$_.OriginalName -ieq 'VirtualAudioCable.inf'
  }).Count
}

$devgenReady = Test-PinnedTool -LiteralPath $devgen -ExpectedSha256 'AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170'
$inf2catReady = Test-PinnedTool -LiteralPath $inf2cat -ExpectedSha256 'B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC'
$signtoolReady = Test-PinnedTool -LiteralPath $signtool -ExpectedSha256 '010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287'
$pnputilPresent = Test-Path -LiteralPath $pnputil -PathType Leaf
$toolsReady = $devgenReady -and $inf2catReady -and $signtoolReady -and $pnputilPresent
$platformReady = $isWindowsHost -and $isX64Process -and $isX64Machine -and $isWindows11Workstation
$cleanTarget = $targetDeviceCount -eq 0 -and $targetDriverPackageCount -eq 0
$manualSigningPrechecksPass = $platformReady -and $isAdministrator -and $toolsReady -and $packageMatchesX64Build -and $cleanTarget

[ordered]@{
  code = 'WVAC_READINESS_V1'
  platformReady = $platformReady
  administrator = $isAdministrator
  devgenReady = $devgenReady
  inf2catReady = $inf2catReady
  signtoolReady = $signtoolReady
  pnputilPresent = $pnputilPresent
  toolsReady = $toolsReady
  packagePresent = $packagePresent
  packageMatchesX64Build = $packageMatchesX64Build
  targetDeviceCount = $targetDeviceCount
  targetDriverPackageCount = $targetDriverPackageCount
  secureBoot = $secureBoot
  hvciRunning = $hvciRunning
  bitLockerProtection = $bitLockerProtection
  pendingReboot = $pendingReboot
  manualSigningPrechecksPass = $manualSigningPrechecksPass
  installReadinessAsserted = $false
  mutatesSystem = $false
} | ConvertTo-Json -Compress
