param()
# Dedicated private DATA_V1 getter SOURCE. Its stdout is untrusted data, not native origin/admission.
# Run only through a separately reviewed fixed collector/Job/dependency custody. That collector is absent.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSModuleAutoLoadingPreference = 'None'
if ($args.Count -ne 0 -or $PSVersionTable.PSEdition -ne 'Desktop' -or [IntPtr]::Size -ne 8) {
    throw 'security_getter_unsupported'
}
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$systemRoot = [Environment]::GetFolderPath('Windows')
$systemDirectory = [IO.Path]::Combine($systemRoot,'System32')
$moduleRoot = [IO.Path]::Combine($systemDirectory,'WindowsPowerShell','v1.0','Modules')
Import-Module -Name ([IO.Path]::Combine($moduleRoot,'Microsoft.PowerShell.Utility','Microsoft.PowerShell.Utility.psd1')) -ErrorAction Stop
Import-Module -Name ([IO.Path]::Combine($PSScriptRoot,'security-readback','SecurityReadbackProjection.psm1')) -ErrorAction Stop
$observations = [ordered]@{ boot=$null; volume=$null; systemDrive=$null; secureBoot=$null;
    deviceGuard=$null; codeIntegrity=$null; protection=$null; conversion=$null; lock=$null; bcd=$null }
$cimAvailable=$false
try {
    Import-Module -Name ([IO.Path]::Combine($moduleRoot,'CimCmdlets','CimCmdlets.psd1')) -ErrorAction Stop
    $cimAvailable=$true
} catch { }
if ($cimAvailable) {
    try {
        $os = @(CimCmdlets\Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 10 -ErrorAction Stop)
        if ($os.Count -eq 1) { $observations.boot=$os[0].LastBootUpTime }
    } catch { }
    try {
        $guard = @(CimCmdlets\Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard `
            -Property SecurityServicesConfigured,SecurityServicesRunning -OperationTimeoutSec 10 -ErrorAction Stop)
        if ($guard.Count -eq 1) { $observations.deviceGuard=$guard[0] }
    } catch { }
    try {
        $drive = [IO.Path]::GetPathRoot($systemRoot).TrimEnd('\')
        if ($drive -notmatch '^[A-Za-z]:$') { throw 'security_getter_system_drive_unknown' }
        $observations.systemDrive=$drive
        $volumes = @(CimCmdlets\Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' `
            -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='"+$drive+"'") -Property DeviceID,DriveLetter -OperationTimeoutSec 10 -ErrorAction Stop)
        if ($volumes.Count -ne 1) { throw 'security_getter_system_volume_unknown' }
        $observations.volume=$volumes[0]
        $observations.protection=CimCmdlets\Invoke-CimMethod -InputObject $volumes[0] -MethodName GetProtectionStatus -OperationTimeoutSec 10 -ErrorAction Stop
        $observations.conversion=CimCmdlets\Invoke-CimMethod -InputObject $volumes[0] -MethodName GetConversionStatus `
            -Arguments @{PrecisionFactor=[uint32]0} -OperationTimeoutSec 10 -ErrorAction Stop
        $observations.lock=CimCmdlets\Invoke-CimMethod -InputObject $volumes[0] -MethodName GetLockStatus -OperationTimeoutSec 10 -ErrorAction Stop
    } catch { }
}
try {
    $projectRoot=[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'..'))
    $helper=[IO.Path]::Combine($projectRoot,'out','security-readback-native','Release','Wvac.SecurityReadback.Native.dll')
    $assembly=[Reflection.Assembly]::LoadFile($helper)
    $nativeType=$assembly.GetType('Wvac.SecurityReadback.NativeReads',$true,$false)
    try { $observations.codeIntegrity=$nativeType.GetMethod('ReadCodeIntegrityOptions').Invoke($null,$null) } catch { }
    try { $observations.secureBoot=$nativeType.GetMethod('ReadSecureBoot').Invoke($null,$null) } catch { }
} catch { }
try {
    $bcdedit=[IO.Path]::Combine($systemDirectory,'bcdedit.exe')
    $lines=@(& $bcdedit '/enum' '{current}' 2>$null)
    if ($LASTEXITCODE -eq 0) {
        $text=$lines -join [Environment]::NewLine
        if ($text.Length -le 16384) { $observations.bcd=$text }
    }
} catch { }
$projection=Get-WvacSecurityReadbackProjection -Observations $observations
[Console]::WriteLine((Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $projection -Compress -Depth 4))
