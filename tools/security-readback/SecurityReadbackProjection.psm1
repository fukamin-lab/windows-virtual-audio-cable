Set-StrictMode -Version Latest

function Get-WvacProjectionProperty {
    param($Value,[string]$Name)
    if ($null -eq $Value) { return $null }
    if ($Value -is [Collections.IDictionary]) { return $Value[$Name] }
    $property = $Value.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}
function Test-WvacProjectionUInt32 {
    param($Value)
    return ($Value -is [uint32] -or ($Value -is [int] -and $Value -ge 0))
}

# Pure projection of untrusted observations. Neither this module nor the DATA_V1 wire issues origin.
function Get-WvacSecurityBcdProjection {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text) -or $Text.Length -gt 16384) { return $null }
    $japaneseIdentifier = [string]([char]0x8b58)+[char]0x5225+[char]0x5b50
    $identifiers = [regex]::Matches($Text, '(?im)^[ \t]*(?:identifier|'+$japaneseIdentifier+')[ \t]+(?<value>[^\r\n]+?)[ \t]*\r?$')
    if ($identifiers.Count -ne 1 -or $identifiers[0].Groups['value'].Value -ine '{current}') { return $null }
    $result = [ordered]@{}
    foreach ($name in @('testsigning','nointegritychecks')) {
        $matches = [regex]::Matches($Text, '(?im)^[ \t]*' + $name + '[ \t]+(?<value>[^\s]+)[ \t]*\r?$')
        $keys = [regex]::Matches($Text, '(?im)^[ \t]*' + $name + '(?:[ \t]+[^\r\n]*)?\r?$')
        if ($matches.Count -gt 1 -or $keys.Count -ne $matches.Count) { return $null }
        if ($matches.Count -eq 0) { $result[$name] = [ordered]@{present=$false;value=$null}; continue }
        $textValue = $matches[0].Groups['value'].Value
        if ($textValue -match '^(?i:yes|on|true|1)$') { $value = $true }
        elseif ($textValue -match '^(?i:no|off|false|0)$') { $value = $false }
        else { return $null }
        $result[$name] = [ordered]@{present=$true;value=$value}
    }
    return $result
}

function Get-WvacSecurityReadbackProjection {
    param([Collections.IDictionary]$Observations)
    $result = [ordered]@{
        code='WVAC_SECURITY_READBACK_DATA_V1'; version=1; mutatesSystem=$false
        bootIdentityReadSucceeded=$false; bootTimeUtc=$null
        volumeIdentityReadSucceeded=$false; volumeIdentitySha256=$null
        secureBootReadSucceeded=$false; secureBoot=$null
        hvciReadSucceeded=$false; hvciConfigured=$null; hvciRunning=$null
        codeIntegrityReadSucceeded=$false; kmciEnabled=$null; kmciStrict=$null; kmciAudit=$null; runtimeTestSigning=$null
        bitLockerReadSucceeded=$false; bitLockerProtection=$null; bitLockerVolumeStatus=$null
        bitLockerLockStatus=$null; bitLockerEncryptionPercentage=$null
        bcdReadSucceeded=$false; testSigning=$null; noIntegrityChecks=$null
    }
    if ($null -eq $Observations) { return $result }
    $boot = $Observations['boot']
    if ($boot -is [datetime] -and $boot.Kind -ne [DateTimeKind]::Unspecified -and $boot -ne [datetime]::MinValue) {
        $result.bootTimeUtc = $boot.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ',[Globalization.CultureInfo]::InvariantCulture)
        $result.bootIdentityReadSucceeded = $true
    }
    $volume = $Observations['volume']; $systemDrive = $Observations['systemDrive']
    $deviceId = Get-WvacProjectionProperty $volume 'DeviceID'
    $driveLetter = Get-WvacProjectionProperty $volume 'DriveLetter'
    if ($null -ne $volume -and $systemDrive -is [string] -and $systemDrive -match '^[A-Za-z]:$' -and
        $deviceId -is [string] -and $driveLetter -is [string] -and $driveLetter -ieq $systemDrive -and
        $deviceId -match '^\\\\\?\\Volume\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}\\$') {
        $bytes = [Text.Encoding]::UTF8.GetBytes("WVAC_BITLOCKER_VOLUME_IDENTITY_V1`n" + $deviceId.ToLowerInvariant())
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $result.volumeIdentitySha256 = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose(); [Array]::Clear($bytes,0,$bytes.Length) }
        $result.volumeIdentityReadSucceeded = $true
    }
    $secureBoot = $Observations['secureBoot']
    if ($secureBoot -is [bool]) { $result.secureBootReadSucceeded=$true; $result.secureBoot=$secureBoot }
    $guard = $Observations['deviceGuard']
    $configured = Get-WvacProjectionProperty $guard 'SecurityServicesConfigured'
    $running = Get-WvacProjectionProperty $guard 'SecurityServicesRunning'
    if ($null -ne $guard -and $null -ne $configured -and $null -ne $running) {
        $valid = $true
        foreach ($n in (@($configured) + @($running))) {
            if (-not (Test-WvacProjectionUInt32 $n)) { $valid = $false }
        }
        if ($valid) {
            $result.hvciReadSucceeded=$true
            $result.hvciConfigured=[bool](@($configured) -contains 2)
            $result.hvciRunning=[bool](@($running) -contains 2)
        }
    }
    $ci = $Observations['codeIntegrity']
    if ($ci -is [uint32]) {
        $result.codeIntegrityReadSucceeded=$true; $result.kmciEnabled=[bool]($ci -band 1)
        $result.runtimeTestSigning=[bool]($ci -band 2); $result.kmciStrict=[bool]($ci -band 0x1000)
        $result.kmciAudit=[bool]($ci -band 0x800)
    }
    $protection = $Observations['protection']; $conversion = $Observations['conversion']; $lock = $Observations['lock']
    $protectionReturn = Get-WvacProjectionProperty $protection 'ReturnValue'
    $conversionReturn = Get-WvacProjectionProperty $conversion 'ReturnValue'
    $lockReturn = Get-WvacProjectionProperty $lock 'ReturnValue'
    $protectionStatus = Get-WvacProjectionProperty $protection 'ProtectionStatus'
    $conversionStatus = Get-WvacProjectionProperty $conversion 'ConversionStatus'
    $lockStatus = Get-WvacProjectionProperty $lock 'LockStatus'
    $percentage = Get-WvacProjectionProperty $conversion 'EncryptionPercentage'
    $typed = $true
    foreach ($v in @($protectionReturn,$conversionReturn,$lockReturn,$protectionStatus,$conversionStatus,$lockStatus,$percentage)) {
        if (-not (Test-WvacProjectionUInt32 $v)) { $typed=$false }
    }
    if ($null -ne $protection -and $null -ne $conversion -and $null -ne $lock -and
        $typed -and $protectionReturn -eq 0 -and $conversionReturn -eq 0 -and $lockReturn -eq 0 -and
        $protectionStatus -in @(0,1) -and $conversionStatus -in @(0,1,2,3,4,5) -and
        $lockStatus -in @(0,1) -and $percentage -le 100) {
        $result.bitLockerReadSucceeded=$true
        $result.bitLockerProtection=@('off','on')[[int]$protectionStatus]
        $result.bitLockerVolumeStatus=@('FullyDecrypted','FullyEncrypted','EncryptionInProgress','DecryptionInProgress','EncryptionPaused','DecryptionPaused')[[int]$conversionStatus]
        $result.bitLockerLockStatus=@('Unlocked','Locked')[[int]$lockStatus]
        $result.bitLockerEncryptionPercentage=[int]$percentage
    }
    $bcd = $Observations['bcd']
    if ($bcd -is [string]) {
        $elements = Get-WvacSecurityBcdProjection -Text $bcd
        if ($null -ne $elements) {
            $result.bcdReadSucceeded=$true; $result.testSigning=$elements.testsigning; $result.noIntegrityChecks=$elements.nointegritychecks
        }
    }
    return $result
}

Export-ModuleMember -Function Get-WvacSecurityReadbackProjection,Get-WvacSecurityBcdProjection
