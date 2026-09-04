[CmdletBinding()]
param(
  [switch]$PrivateSecurityReadback,
  [string]$ProjectRoot = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
  Split-Path -Parent $PSScriptRoot
} else {
  $candidateRoot = [IO.Path]::GetFullPath($ProjectRoot)
  $candidateItem = Get-Item -LiteralPath $candidateRoot -Force -ErrorAction Stop
  if (-not $candidateItem.PSIsContainer -or
      ($candidateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Invalid project root'
  }
  $candidateItem.FullName
}
$packageRoot = Join-Path $projectRoot 'driver\out\package\Release\Package'
$pinnedWdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.WDK.x64.10.0.26100.6584'
$pinnedSdkRoot = Join-Path $projectRoot 'packages\Microsoft.Windows.SDK.CPP.10.0.26100.6584'
$devgen = Join-Path $pinnedWdkRoot 'c\tools\10.0.26100.0\x64\devgen.exe'
$inf2cat = Join-Path $pinnedWdkRoot 'c\bin\10.0.26100.0\x86\Inf2Cat.exe'
$signtool = Join-Path $pinnedSdkRoot 'c\bin\10.0.26100.0\x64\signtool.exe'
$pnputil = Join-Path $env:SystemRoot 'System32\pnputil.exe'
$bcdedit = Join-Path $env:SystemRoot 'System32\bcdedit.exe'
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

function Get-Utf8Sha256Hex {
  param([Parameter(Mandatory = $true)][string]$Value)

  $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
  $sha256 = [Security.Cryptography.SHA256]::Create()
  try {
    return [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
  } finally {
    $sha256.Dispose()
    [Array]::Clear($bytes, 0, $bytes.Length)
  }
}

function Get-BcdBooleanElement {
  param(
    [Parameter(Mandatory = $true)][string]$Text,
    [Parameter(Mandatory = $true)][string]$Name
  )

  $match = [regex]::Match(
    $Text,
    '(?im)^\s*' + [regex]::Escape($Name) + '\s+(?<value>\S+)\s*$'
  )
  if (-not $match.Success) {
    return [pscustomobject][ordered]@{
      ElementPresent = $false
      Value = $null
    }
  }

  $value = switch -Regex ($match.Groups['value'].Value) {
    '^(?i:yes|on|true|1)$' { $true; break }
    '^(?i:no|off|false|0)$' { $false; break }
    default { $null; break }
  }

  return [pscustomobject][ordered]@{
    ElementPresent = $true
    Value = $value
  }
}

function Get-LegacyTestCertificateFamilySummary {
  $storeNames = @('My', 'Root', 'TrustedPublisher')
  $runIdPattern = '[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}'
  $subjectPattern = '^CN=WVAC Test ' + $runIdPattern + '$'
  $friendlyNamePattern = '^WVAC Test ' + $runIdPattern + '$'
  $storeEntryCount = 0
  $privateKeyCount = 0
  $uniquePublicDerHashes = @{}

  foreach ($storeName in $storeNames) {
    $storePath = 'Cert:\LocalMachine\' + $storeName
    $certificates = @(Get-ChildItem -LiteralPath $storePath -ErrorAction Stop)

    foreach ($certificate in $certificates) {
      if ($null -eq $certificate) {
        throw 'Certificate store returned an incomplete entry'
      }

      $subjectProperty = $certificate.PSObject.Properties['Subject']
      $friendlyNameProperty = $certificate.PSObject.Properties['FriendlyName']
      if (
        $null -eq $subjectProperty -or
        $null -eq $subjectProperty.Value -or
        $null -eq $friendlyNameProperty -or
        $null -eq $friendlyNameProperty.Value
      ) {
        throw 'Certificate family identity readback is incomplete'
      }

      $subjectMatches = [regex]::IsMatch(
        [string]$subjectProperty.Value,
        $subjectPattern,
        [Text.RegularExpressions.RegexOptions]::CultureInvariant
      )
      $friendlyNameMatches = [regex]::IsMatch(
        [string]$friendlyNameProperty.Value,
        $friendlyNamePattern,
        [Text.RegularExpressions.RegexOptions]::CultureInvariant
      )
      if (-not ($subjectMatches -or $friendlyNameMatches)) {
        continue
      }

      $rawDataProperty = $certificate.PSObject.Properties['RawData']
      $hasPrivateKeyProperty = $certificate.PSObject.Properties['HasPrivateKey']
      if (
        $null -eq $rawDataProperty -or
        $null -eq $rawDataProperty.Value -or
        @($rawDataProperty.Value).Count -eq 0 -or
        $null -eq $hasPrivateKeyProperty -or
        $null -eq $hasPrivateKeyProperty.Value
      ) {
        throw 'Certificate family residue readback is incomplete'
      }

      $sha256 = [Security.Cryptography.SHA256]::Create()
      try {
        $publicDerHashBytes = $sha256.ComputeHash([byte[]]$rawDataProperty.Value)
      } finally {
        $sha256.Dispose()
      }
      if ($null -eq $publicDerHashBytes -or @($publicDerHashBytes).Count -ne 32) {
        throw 'Certificate public DER hash readback is incomplete'
      }

      $publicDerHash = [BitConverter]::ToString($publicDerHashBytes).Replace('-', '')
      $uniquePublicDerHashes[$publicDerHash] = $true
      $storeEntryCount++
      if ([bool]$hasPrivateKeyProperty.Value) {
        $privateKeyCount++
      }
    }
  }

  return [pscustomobject][ordered]@{
    StoreEntryCount = [int]$storeEntryCount
    UniquePublicDerCount = [int]$uniquePublicDerHashes.Count
    PrivateKeyCount = [int]$privateKeyCount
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

$tpm20 = Get-NullableCheck {
  $devices = @(Get-CimInstance `
    -Namespace 'root\CIMV2\Security\MicrosoftTpm' `
    -ClassName Win32_Tpm `
    -Property SpecVersion `
    -ErrorAction Stop)
  if ($devices.Count -gt 1) {
    throw 'Win32_Tpm returned an ambiguous device set'
  }
  if ($devices.Count -eq 0) {
    return $false
  }

  $specVersionProperty = $devices[0].PSObject.Properties['SpecVersion']
  if (
    $null -eq $specVersionProperty -or
    $null -eq $specVersionProperty.Value -or
    [string]::IsNullOrWhiteSpace([string]$specVersionProperty.Value)
  ) {
    throw 'Win32_Tpm did not return SpecVersion'
  }
  return [bool]([string]$specVersionProperty.Value -match '(?i)(?:^|,)\s*2\.0(?:\s*,|\s*$)')
}
$tpm20ReadSucceeded = $null -ne $tpm20
$tpm20Present = if ($tpm20ReadSucceeded) { [bool]$tpm20 } else { $null }

$platformCryptoProvider = Get-NullableCheck {
  if ($null -eq ('WvacPlatformCryptoProviderReadback' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public sealed class WvacPlatformCryptoProviderResult
{
    public bool ProviderPresent { get; set; }
    public bool P256Supported { get; set; }
}

public static class WvacPlatformCryptoProviderReadback
{
    private const int Success = 0;
    private const int BadProvider = unchecked((int)0x80090013);
    private const int NotSupported = unchecked((int)0x80090029);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(
        out IntPtr provider,
        string providerName,
        int flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptIsAlgSupported(
        IntPtr provider,
        string algorithm,
        int flags);

    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(IntPtr handle);

    public static WvacPlatformCryptoProviderResult Query()
    {
        IntPtr provider;
        int openStatus = NCryptOpenStorageProvider(
            out provider,
            "Microsoft Platform Crypto Provider",
            0);
        if (openStatus == BadProvider)
        {
            return new WvacPlatformCryptoProviderResult
            {
                ProviderPresent = false,
                P256Supported = false
            };
        }
        if (openStatus != Success || provider == IntPtr.Zero)
        {
            throw new InvalidOperationException();
        }

        try
        {
            int algorithmStatus = NCryptIsAlgSupported(
                provider,
                "ECDSA_P256",
                0);
            if (algorithmStatus != Success && algorithmStatus != NotSupported)
            {
                throw new InvalidOperationException();
            }
            return new WvacPlatformCryptoProviderResult
            {
                ProviderPresent = true,
                P256Supported = algorithmStatus == Success
            };
        }
        finally
        {
            if (NCryptFreeObject(provider) != Success)
            {
                throw new InvalidOperationException();
            }
        }
    }
}
'@
  }

  return [WvacPlatformCryptoProviderReadback]::Query()
}
$platformCryptoProviderReadSucceeded = [bool]($null -ne $platformCryptoProvider)
$platformCryptoProviderPresent = if ($platformCryptoProviderReadSucceeded) {
  [bool]$platformCryptoProvider.ProviderPresent
} else {
  $null
}
$platformCryptoProviderP256Supported = if ($platformCryptoProviderReadSucceeded) {
  [bool]$platformCryptoProvider.P256Supported
} else {
  $null
}

$secureBoot = Get-NullableCheck { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }
$secureBootReadSucceeded = $null -ne $secureBoot

$deviceGuard = Get-NullableCheck {
  Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
}
$securityServicesConfiguredProperty = if ($null -ne $deviceGuard) {
  $deviceGuard.PSObject.Properties['SecurityServicesConfigured']
} else {
  $null
}
$securityServicesRunningProperty = if ($null -ne $deviceGuard) {
  $deviceGuard.PSObject.Properties['SecurityServicesRunning']
} else {
  $null
}
$vbsStatusProperty = if ($null -ne $deviceGuard) {
  $deviceGuard.PSObject.Properties['VirtualizationBasedSecurityStatus']
} else {
  $null
}
$kernelPolicyStatusProperty = if ($null -ne $deviceGuard) {
  $deviceGuard.PSObject.Properties['CodeIntegrityPolicyEnforcementStatus']
} else {
  $null
}
$userModePolicyStatusProperty = if ($null -ne $deviceGuard) {
  $deviceGuard.PSObject.Properties['UsermodeCodeIntegrityPolicyEnforcementStatus']
} else {
  $null
}
$hvciReadSucceeded = [bool](
  $null -ne $securityServicesConfiguredProperty -and
  $null -ne $securityServicesConfiguredProperty.Value -and
  $null -ne $securityServicesRunningProperty -and
  $null -ne $securityServicesRunningProperty.Value
)
$hvciConfigured = if (
  $null -ne $securityServicesConfiguredProperty -and
  $null -ne $securityServicesConfiguredProperty.Value
) {
  [bool](@($securityServicesConfiguredProperty.Value) -contains 2)
} else {
  $null
}
$hvciRunning = if (
  $null -ne $securityServicesRunningProperty -and
  $null -ne $securityServicesRunningProperty.Value
) {
  [bool](@($securityServicesRunningProperty.Value) -contains 2)
} else {
  $null
}
$virtualizationBasedSecurityStatus = if (
  $null -ne $vbsStatusProperty -and $null -ne $vbsStatusProperty.Value
) {
  [int]$vbsStatusProperty.Value
} else {
  $null
}
$kernelCodeIntegrityPolicyStatus = if (
  $null -ne $kernelPolicyStatusProperty -and
  $null -ne $kernelPolicyStatusProperty.Value
) {
  [int]$kernelPolicyStatusProperty.Value
} else {
  $null
}
$userModeCodeIntegrityPolicyStatus = if (
  $null -ne $userModePolicyStatusProperty -and
  $null -ne $userModePolicyStatusProperty.Value
) {
  [int]$userModePolicyStatusProperty.Value
} else {
  $null
}

$bitLockerVolume = Get-NullableCheck {
  Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
}
$bitLockerProtectionProperty = if ($null -ne $bitLockerVolume) {
  $bitLockerVolume.PSObject.Properties['ProtectionStatus']
} else {
  $null
}
$bitLockerVolumeStatusProperty = if ($null -ne $bitLockerVolume) {
  $bitLockerVolume.PSObject.Properties['VolumeStatus']
} else {
  $null
}
$bitLockerLockStatusProperty = if ($null -ne $bitLockerVolume) {
  $bitLockerVolume.PSObject.Properties['LockStatus']
} else {
  $null
}
$bitLockerEncryptionPercentageProperty = if ($null -ne $bitLockerVolume) {
  $bitLockerVolume.PSObject.Properties['EncryptionPercentage']
} else {
  $null
}
$bitLockerReadSucceeded = [bool](
  $null -ne $bitLockerProtectionProperty -and
  $null -ne $bitLockerProtectionProperty.Value -and
  $null -ne $bitLockerVolumeStatusProperty -and
  $null -ne $bitLockerVolumeStatusProperty.Value -and
  $null -ne $bitLockerLockStatusProperty -and
  $null -ne $bitLockerLockStatusProperty.Value -and
  $null -ne $bitLockerEncryptionPercentageProperty -and
  $null -ne $bitLockerEncryptionPercentageProperty.Value
)
$bitLockerProtection = if (
  $null -ne $bitLockerProtectionProperty -and
  $null -ne $bitLockerProtectionProperty.Value
) {
  [string]$bitLockerProtectionProperty.Value
} else {
  $null
}
$bitLockerVolumeStatus = if (
  $null -ne $bitLockerVolumeStatusProperty -and
  $null -ne $bitLockerVolumeStatusProperty.Value
) {
  [string]$bitLockerVolumeStatusProperty.Value
} else {
  $null
}
$bitLockerLockStatus = if (
  $null -ne $bitLockerLockStatusProperty -and
  $null -ne $bitLockerLockStatusProperty.Value
) {
  [string]$bitLockerLockStatusProperty.Value
} else {
  $null
}
$bitLockerEncryptionPercentage = if (
  $null -ne $bitLockerEncryptionPercentageProperty -and
  $null -ne $bitLockerEncryptionPercentageProperty.Value
) {
  [int]$bitLockerEncryptionPercentageProperty.Value
} else {
  $null
}
$bitLockerRecoveryPasswordProtectorCount = Get-NullableCheck {
  if (-not $bitLockerReadSucceeded) {
    throw 'BitLocker volume readback is incomplete'
  }

  $keyProtectorProperty = $bitLockerVolume.PSObject.Properties['KeyProtector']
  if ($null -eq $keyProtectorProperty -or $null -eq $keyProtectorProperty.Value) {
    throw 'BitLocker key protector readback is incomplete'
  }

  $recoveryPasswordProtectorCount = 0
  foreach ($keyProtector in @($keyProtectorProperty.Value)) {
    if ($null -eq $keyProtector) {
      throw 'BitLocker key protector entry is incomplete'
    }

    $keyProtectorTypeProperty = $keyProtector.PSObject.Properties['KeyProtectorType']
    if (
      $null -eq $keyProtectorTypeProperty -or
      $null -eq $keyProtectorTypeProperty.Value -or
      [string]::IsNullOrWhiteSpace([string]$keyProtectorTypeProperty.Value)
    ) {
      throw 'BitLocker key protector type is incomplete'
    }

    if ([string]$keyProtectorTypeProperty.Value -ieq 'RecoveryPassword') {
      $recoveryPasswordProtectorCount++
    }
  }

  return [int]$recoveryPasswordProtectorCount
}
$bitLockerRecoveryPasswordProtectorReadSucceeded = [bool](
  $null -ne $bitLockerRecoveryPasswordProtectorCount
)

$codeIntegrityOptions = Get-NullableCheck {
  if ($null -eq ('WvacCodeIntegrityReadback' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class WvacCodeIntegrityReadback
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SystemCodeIntegrityInformation
    {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int informationClass,
        ref SystemCodeIntegrityInformation information,
        uint informationLength,
        out uint returnLength);

    public static uint Query()
    {
        var information = new SystemCodeIntegrityInformation
        {
            Length = (uint)Marshal.SizeOf(typeof(SystemCodeIntegrityInformation))
        };
        uint returnLength;
        int status = NtQuerySystemInformation(
            103,
            ref information,
            information.Length,
            out returnLength);
        if (status != 0)
        {
            throw new InvalidOperationException();
        }
        return information.CodeIntegrityOptions;
    }
}
'@
  }

  return [uint32][WvacCodeIntegrityReadback]::Query()
}
$codeIntegrityRuntimeReadSucceeded = $null -ne $codeIntegrityOptions
$codeIntegrityRuntimeEnabled = if ($codeIntegrityRuntimeReadSucceeded) {
  [bool]($codeIntegrityOptions -band 0x1)
} else {
  $null
}
$testSigningRuntimeEnabled = if ($codeIntegrityRuntimeReadSucceeded) {
  [bool]($codeIntegrityOptions -band 0x2)
} else {
  $null
}
$hvciKmciRuntimeEnabled = if ($codeIntegrityRuntimeReadSucceeded) {
  [bool]($codeIntegrityOptions -band 0x400)
} else {
  $null
}
$hvciKmciAuditModeEnabled = if ($codeIntegrityRuntimeReadSucceeded) {
  [bool]($codeIntegrityOptions -band 0x800)
} else {
  $null
}
$hvciKmciStrictModeEnabled = if ($codeIntegrityRuntimeReadSucceeded) {
  [bool]($codeIntegrityOptions -band 0x1000)
} else {
  $null
}

$bcdLines = @(& $bcdedit '/enum' '{current}' 2>&1)
$bcdExitCode = $LASTEXITCODE
$bcdText = $bcdLines -join [Environment]::NewLine
$bcdCommandReadSucceeded = [bool](
  $bcdExitCode -eq 0 -and $bcdText -match '(?im)\{current\}'
)
$bcdTestSigningElement = if ($bcdCommandReadSucceeded) {
  Get-BcdBooleanElement -Text $bcdText -Name 'testsigning'
} else {
  $null
}
$bcdTestSigningElementPresent = if ($null -ne $bcdTestSigningElement) {
  [bool]$bcdTestSigningElement.ElementPresent
} else {
  $null
}
$bcdTestSigningValue = if ($null -ne $bcdTestSigningElement) {
  $bcdTestSigningElement.Value
} else {
  $null
}
$bcdNoIntegrityChecksElement = if ($bcdCommandReadSucceeded) {
  Get-BcdBooleanElement -Text $bcdText -Name 'nointegritychecks'
} else {
  $null
}
$bcdNoIntegrityChecksElementPresent = if ($null -ne $bcdNoIntegrityChecksElement) {
  [bool]$bcdNoIntegrityChecksElement.ElementPresent
} else {
  $null
}
$bcdNoIntegrityChecksValue = if ($null -ne $bcdNoIntegrityChecksElement) {
  $bcdNoIntegrityChecksElement.Value
} else {
  $null
}
$bcdReadSucceeded = [bool](
  $bcdCommandReadSucceeded -and
  -not (
    $bcdTestSigningElementPresent -eq $true -and
    $null -eq $bcdTestSigningValue
  ) -and
  -not (
    $bcdNoIntegrityChecksElementPresent -eq $true -and
    $null -eq $bcdNoIntegrityChecksValue
  )
)
if (-not $bcdReadSucceeded) {
  $bcdTestSigningElementPresent = $null
  $bcdTestSigningValue = $null
  $bcdNoIntegrityChecksElementPresent = $null
  $bcdNoIntegrityChecksValue = $null
}

$sessionManager = Get-NullableCheck {
  Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
}
$pendingFileRenameRegistryReadSucceeded = $null -ne $sessionManager
$pendingFileRenameElements = @()
if ($pendingFileRenameRegistryReadSucceeded) {
  $pendingFileRenameProperty = $sessionManager.PSObject.Properties['PendingFileRenameOperations']
  if (
    $null -ne $pendingFileRenameProperty -and
    $null -ne $pendingFileRenameProperty.Value
  ) {
    $pendingFileRenameElements = @($pendingFileRenameProperty.Value)
  }
}
$pendingFileRenamePairsValid = [bool](
  $pendingFileRenameRegistryReadSucceeded -and
  $pendingFileRenameElements.Count % 2 -eq 0
)
$pendingFileRenameReadSucceeded = $pendingFileRenamePairsValid
$pendingFileRenameOperationCount = if ($pendingFileRenameReadSucceeded) {
  [int]($pendingFileRenameElements.Count / 2)
} else {
  $null
}
$pendingFileRenameMentionsTarget = if ($pendingFileRenameReadSucceeded) {
  [bool](@(
    $pendingFileRenameElements | Where-Object {
      -not [string]::IsNullOrWhiteSpace([string]$_) -and
      [string]$_ -match '(?i)wvac|virtualaudiocable|windows-virtual-audio-cable'
    }
  ).Count -gt 0)
} else {
  $null
}
$cbsPendingReboot = Get-NullableCheck {
  [bool](Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop)
}
$cbsPendingRebootReadSucceeded = $null -ne $cbsPendingReboot
$windowsUpdatePendingReboot = Get-NullableCheck {
  [bool](Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop)
}
$windowsUpdatePendingRebootReadSucceeded = $null -ne $windowsUpdatePendingReboot
$pendingRebootReadSucceeded = [bool](
  $cbsPendingRebootReadSucceeded -and
  $windowsUpdatePendingRebootReadSucceeded -and
  $pendingFileRenameReadSucceeded
)
$pendingReboot = if ($pendingRebootReadSucceeded) {
  [bool](
    $cbsPendingReboot -or
    $windowsUpdatePendingReboot -or
    $pendingFileRenameOperationCount -gt 0
  )
} else {
  $null
}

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

$targetServiceCount = Get-NullableCheck {
  return @(Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='wvac'" -ErrorAction Stop).Count
}
$targetServiceKeyPresent = Get-NullableCheck {
  return [bool](Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\wvac' -PathType Container -ErrorAction Stop)
}
$targetDriverStoreFolderCount = Get-NullableCheck {
  return @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32\DriverStore\FileRepository') -Directory -Filter 'virtualaudiocable.inf_*' -ErrorAction Stop).Count
}
$targetLegacyDriverBinaryPresent = Get-NullableCheck {
  return [bool](Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\drivers\wvac.sys') -PathType Leaf -ErrorAction Stop)
}
$targetCertificateSelectorKnown = $false
$targetCertificateCount = $null
$targetCertificatePrivateKeyCount = $null
$legacyTestCertificateFamilySummary = Get-NullableCheck {
  Get-LegacyTestCertificateFamilySummary
}
$legacyTestCertificateFamilyReadSucceeded = [bool](
  $null -ne $legacyTestCertificateFamilySummary
)
$legacyTestCertificateStoreEntryCount = if ($legacyTestCertificateFamilyReadSucceeded) {
  [int]$legacyTestCertificateFamilySummary.StoreEntryCount
} else {
  $null
}
$legacyTestCertificateUniquePublicCount = if ($legacyTestCertificateFamilyReadSucceeded) {
  [int]$legacyTestCertificateFamilySummary.UniquePublicDerCount
} else {
  $null
}
$legacyTestCertificatePrivateKeyCount = if ($legacyTestCertificateFamilyReadSucceeded) {
  [int]$legacyTestCertificateFamilySummary.PrivateKeyCount
} else {
  $null
}

$devgenReady = Test-PinnedTool -LiteralPath $devgen -ExpectedSha256 'AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170'
$inf2catReady = Test-PinnedTool -LiteralPath $inf2cat -ExpectedSha256 'B594728D38B271979367ABC8060A971B8E42422738009BE126710B1F5DD0FCBC'
$signtoolReady = Test-PinnedTool -LiteralPath $signtool -ExpectedSha256 '010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287'
$pnputilPresent = Test-Path -LiteralPath $pnputil -PathType Leaf
$toolsReady = $devgenReady -and $inf2catReady -and $signtoolReady -and $pnputilPresent
$platformReady = $isWindowsHost -and $isX64Process -and $isX64Machine -and $isWindows11Workstation
$cleanTarget = [bool](
  $targetDeviceCount -eq 0 -and
  $targetDriverPackageCount -eq 0 -and
  $targetServiceCount -eq 0 -and
  $targetServiceKeyPresent -eq $false -and
  $targetDriverStoreFolderCount -eq 0 -and
  $targetLegacyDriverBinaryPresent -eq $false -and
  $targetCertificateSelectorKnown -and
  $targetCertificateCount -eq 0 -and
  $targetCertificatePrivateKeyCount -eq 0
)
$manualSigningPrechecksStatus = if (-not $targetCertificateSelectorKnown) {
  'not_executed_missing_certificate_selector'
} elseif (
  $null -eq $pendingReboot -or
  $null -eq $targetDeviceCount -or
  $null -eq $targetDriverPackageCount -or
  $null -eq $targetServiceCount -or
  $null -eq $targetServiceKeyPresent -or
  $null -eq $targetDriverStoreFolderCount -or
  $null -eq $targetLegacyDriverBinaryPresent
) {
  'unknown'
} elseif (
  $platformReady -and
  $isAdministrator -and
  $toolsReady -and
  $packageMatchesX64Build -and
  $cleanTarget -and
  $pendingReboot -eq $false
) {
  'pass'
} else {
  'fail'
}

$readiness = [ordered]@{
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
  targetServiceCount = $targetServiceCount
  targetServiceKeyPresent = $targetServiceKeyPresent
  targetDriverStoreFolderCount = $targetDriverStoreFolderCount
  targetLegacyDriverBinaryPresent = $targetLegacyDriverBinaryPresent
  targetCertificateSelectorKnown = $targetCertificateSelectorKnown
  targetCertificateCount = $targetCertificateCount
  targetCertificatePrivateKeyCount = $targetCertificatePrivateKeyCount
  legacyTestCertificateFamilyReadSucceeded = $legacyTestCertificateFamilyReadSucceeded
  legacyTestCertificateStoreEntryCount = $legacyTestCertificateStoreEntryCount
  legacyTestCertificateUniquePublicCount = $legacyTestCertificateUniquePublicCount
  legacyTestCertificatePrivateKeyCount = $legacyTestCertificatePrivateKeyCount
  tpm20ReadSucceeded = $tpm20ReadSucceeded
  tpm20Present = $tpm20Present
  platformCryptoProviderReadSucceeded = $platformCryptoProviderReadSucceeded
  platformCryptoProviderPresent = $platformCryptoProviderPresent
  platformCryptoProviderP256Supported = $platformCryptoProviderP256Supported
  secureBootReadSucceeded = $secureBootReadSucceeded
  secureBoot = $secureBoot
  hvciReadSucceeded = $hvciReadSucceeded
  hvciConfigured = $hvciConfigured
  hvciRunning = $hvciRunning
  virtualizationBasedSecurityStatus = $virtualizationBasedSecurityStatus
  kernelCodeIntegrityPolicyStatus = $kernelCodeIntegrityPolicyStatus
  userModeCodeIntegrityPolicyStatus = $userModeCodeIntegrityPolicyStatus
  codeIntegrityRuntimeReadSucceeded = $codeIntegrityRuntimeReadSucceeded
  codeIntegrityRuntimeEnabled = $codeIntegrityRuntimeEnabled
  testSigningRuntimeEnabled = $testSigningRuntimeEnabled
  hvciKmciRuntimeEnabled = $hvciKmciRuntimeEnabled
  hvciKmciAuditModeEnabled = $hvciKmciAuditModeEnabled
  hvciKmciStrictModeEnabled = $hvciKmciStrictModeEnabled
  bitLockerReadSucceeded = $bitLockerReadSucceeded
  bitLockerProtection = $bitLockerProtection
  bitLockerVolumeStatus = $bitLockerVolumeStatus
  bitLockerLockStatus = $bitLockerLockStatus
  bitLockerEncryptionPercentage = $bitLockerEncryptionPercentage
  bitLockerRecoveryPasswordProtectorReadSucceeded = $bitLockerRecoveryPasswordProtectorReadSucceeded
  bitLockerRecoveryPasswordProtectorCount = $bitLockerRecoveryPasswordProtectorCount
  bcdReadSucceeded = $bcdReadSucceeded
  bcdTestSigningElementPresent = $bcdTestSigningElementPresent
  bcdTestSigningValue = $bcdTestSigningValue
  bcdNoIntegrityChecksElementPresent = $bcdNoIntegrityChecksElementPresent
  bcdNoIntegrityChecksValue = $bcdNoIntegrityChecksValue
  cbsPendingRebootReadSucceeded = $cbsPendingRebootReadSucceeded
  cbsPendingReboot = $cbsPendingReboot
  windowsUpdatePendingRebootReadSucceeded = $windowsUpdatePendingRebootReadSucceeded
  windowsUpdatePendingReboot = $windowsUpdatePendingReboot
  pendingFileRenameReadSucceeded = $pendingFileRenameReadSucceeded
  pendingFileRenameOperationCount = $pendingFileRenameOperationCount
  pendingFileRenameMentionsTarget = $pendingFileRenameMentionsTarget
  pendingRebootReadSucceeded = $pendingRebootReadSucceeded
  pendingReboot = $pendingReboot
  manualSigningPrechecksStatus = $manualSigningPrechecksStatus
  installReadinessStatus = 'not_executed'
  mutatesSystem = $false
}

if ($PrivateSecurityReadback) {
  $bootTimeUtc = $null
  $bootIdentityReadSucceeded = $false
  try {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop
    if ($null -eq $operatingSystem -or $null -eq $operatingSystem.LastBootUpTime) {
      throw 'Win32_OperatingSystem did not return LastBootUpTime'
    }
    $bootTimeUtc = $operatingSystem.LastBootUpTime.ToUniversalTime().ToString(
      'yyyy-MM-ddTHH:mm:ss.fffffffZ',
      [System.Globalization.CultureInfo]::InvariantCulture
    )
    $bootIdentityReadSucceeded = $true
  } catch {
    $bootTimeUtc = $null
    $bootIdentityReadSucceeded = $false
  }

  $bitLockerVolumeIdentitySha256 = $null
  $bitLockerVolumeIdentityReadSucceeded = $false
  try {
    $systemDrive = [string]$env:SystemDrive
    if (-not [regex]::IsMatch($systemDrive, '^[A-Za-z]:$')) {
      throw 'SystemDrive is not an exact drive-letter mount point'
    }
    $escapedDrive = $systemDrive.Replace("'", "''")
    $encryptableVolumes = @(Get-CimInstance `
      -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' `
      -ClassName Win32_EncryptableVolume `
      -Filter ("DriveLetter='" + $escapedDrive + "'") `
      -Property DeviceID,DriveLetter `
      -ErrorAction Stop)
    if ($encryptableVolumes.Count -ne 1) {
      throw 'Win32_EncryptableVolume did not return exactly one system volume'
    }
    $deviceId = [string]$encryptableVolumes[0].DeviceID
    $driveLetter = [string]$encryptableVolumes[0].DriveLetter
    if (
      -not [regex]::IsMatch(
        $deviceId,
        '^\\\\\?\\Volume\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\\$'
      ) -or
      $driveLetter -ine $systemDrive
    ) {
      throw 'Win32_EncryptableVolume returned an invalid system-volume identity'
    }
    $identityMaterial = "WVAC_BITLOCKER_VOLUME_IDENTITY_V1`n" + $deviceId.ToLowerInvariant()
    $bitLockerVolumeIdentitySha256 = Get-Utf8Sha256Hex -Value $identityMaterial
    $bitLockerVolumeIdentityReadSucceeded = $true
  } catch {
    $bitLockerVolumeIdentitySha256 = $null
    $bitLockerVolumeIdentityReadSucceeded = $false
  }

  [ordered]@{
    code = 'WVAC_PRIVATE_SECURITY_READBACK_V1'
    bootIdentityReadSucceeded = $bootIdentityReadSucceeded
    bootTimeUtc = $bootTimeUtc
    bitLockerVolumeIdentityReadSucceeded = $bitLockerVolumeIdentityReadSucceeded
    bitLockerVolumeIdentitySha256 = $bitLockerVolumeIdentitySha256
    readiness = $readiness
    mutatesSystem = $false
  } | ConvertTo-Json -Compress -Depth 8
} else {
  $readiness | ConvertTo-Json -Compress
}
