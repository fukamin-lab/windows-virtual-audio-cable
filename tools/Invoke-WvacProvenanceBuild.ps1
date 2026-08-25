param(
    [Parameter(Mandatory = $true)]
    [string]$SourceRoot,
    [Parameter(Mandatory = $true)]
    [string]$MsBuildPath,
    [Parameter(Mandatory = $true)]
    [string]$DotnetPath,
    [Parameter(Mandatory = $true)]
    [string]$WdkPackagesRoot,
    [Parameter(Mandatory = $true)]
    [string]$LogPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:resolvedLog = $null

$entrypoints = @(
    'driver/VirtualAudioCable.sln#Package',
    'tests/run-csharp-selftests.ps1'
)

function Resolve-RegularFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -and
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        return $item.FullName
    }
    throw 'Required regular file is unavailable.'
}

function Resolve-RegularDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -and
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        return $item.FullName
    }
    throw 'Required regular directory is unavailable.'
}

function Append-BoundedLog {
    param([AllowEmptyString()][string]$Text)
    $currentLength = (Get-Item -LiteralPath $script:resolvedLog).Length
    $bytes = [Text.Encoding]::UTF8.GetByteCount($Text + [Environment]::NewLine)
    if ($currentLength + $bytes -gt 8MB) {
        throw 'Build log exceeded the fixed bound.'
    }
    [IO.File]::AppendAllText(
        $script:resolvedLog,
        $Text + [Environment]::NewLine,
        [Text.UTF8Encoding]::new($false))
}

try {
    $resolvedSource = Resolve-RegularDirectory -Path $SourceRoot
    $resolvedMsBuild = Resolve-RegularFile -Path $MsBuildPath
    $resolvedDotnet = Resolve-RegularFile -Path $DotnetPath
    $resolvedWdkRoot = Resolve-RegularDirectory -Path $WdkPackagesRoot
    $logParent = Resolve-RegularDirectory -Path (Split-Path -Parent $LogPath)
    $script:resolvedLog = Join-Path $logParent (Split-Path -Leaf $LogPath)
    $logStream = [IO.File]::Open(
        $script:resolvedLog,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::Read)
    $logStream.Dispose()

    $solution = Resolve-RegularFile -Path (Join-Path $resolvedSource 'driver\VirtualAudioCable.sln')
    $csharpEntrypoint = Resolve-RegularFile -Path (
        Join-Path $resolvedSource 'tests\run-csharp-selftests.ps1')
    $driverOutput = Join-Path $resolvedSource 'driver\out'
    $softwareOutput = Join-Path $resolvedSource 'out\software\Release'
    $snapshotPackages = Join-Path $resolvedSource 'packages'
    foreach ($newTarget in @($driverOutput, (Join-Path $resolvedSource 'out'), $snapshotPackages)) {
        if (Test-Path -LiteralPath $newTarget) {
            throw 'Fresh source snapshot contains a reused build or dependency directory.'
        }
    }

    $expectedPackages = @(
        'Microsoft.Windows.SDK.CPP.10.0.26100.6584',
        'Microsoft.Windows.SDK.CPP.x64.10.0.26100.6584',
        'Microsoft.Windows.WDK.x64.10.0.26100.6584'
    )
    $null = New-Item -ItemType Directory -Path $snapshotPackages
    $robocopy = Resolve-RegularFile -Path (
        Join-Path $env:SystemRoot 'System32\robocopy.exe')
    foreach ($name in $expectedPackages) {
        $package = Resolve-RegularDirectory -Path (Join-Path $resolvedWdkRoot $name)
        $destination = Join-Path $snapshotPackages $name
        $copyOutput = @(& $robocopy $package $destination `
            /E /COPY:DAT /DCOPY:DAT /R:0 /W:0 /XJ /NFL /NDL /NJH /NJS /NP 2>&1)
        $copyExit = $LASTEXITCODE
        Append-BoundedLog (($copyOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
        if ($copyExit -lt 0 -or $copyExit -gt 7) {
            throw 'Fixed local WDK package copy failed.'
        }
    }

    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_NOLOGO = '1'
    $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
    $env:NUGET_CERT_REVOCATION_MODE = 'offline'

    Append-BoundedLog 'PHASE=MSBUILD_PACKAGE'
    $msbuildOutput = @(& $resolvedMsBuild $solution `
        '/t:Rebuild' `
        '/p:Configuration=Release' `
        '/p:Platform=x64' `
        '/p:RestorePackages=false' `
        '/p:Restore=false' `
        '/m:1' `
        '/nr:false' `
        '/verbosity:minimal' 2>&1)
    $msbuildExit = $LASTEXITCODE
    Append-BoundedLog (($msbuildOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
    if ($msbuildExit -ne 0) {
        throw 'Fixed MSBuild entrypoint failed.'
    }

    Append-BoundedLog 'PHASE=CSHARP_SELFTEST_ENTRYPOINT'
    $csharpOutput = @(& powershell.exe `
        -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $csharpEntrypoint `
        -DotnetPath $resolvedDotnet `
        -OutputRoot $softwareOutput `
        -RetainOutput `
        -OfflineRestore 2>&1)
    $csharpExit = $LASTEXITCODE
    Append-BoundedLog (($csharpOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
    if ($csharpExit -ne 0) {
        throw 'Fixed CSharp entrypoint failed.'
    }

    $packageOutput = Join-Path $resolvedSource 'driver\out\package\Release\Package'
    foreach ($file in @('VirtualAudioCable.inf', 'wvac.sys', 'wvac.cat')) {
        $null = Resolve-RegularFile -Path (Join-Path $packageOutput $file)
    }
    foreach ($project in @('Wvac.LiveAudio', 'Wvac.ProtectedReceipts', 'Wvac.ProofOperator')) {
        $null = Resolve-RegularFile -Path (
            Join-Path (Join-Path $softwareOutput $project) ($project + '.exe'))
    }

    [ordered]@{
        schema = 'WVAC_PROVENANCE_BUILD_ADAPTER_V1'
        ok = $true
        configuration = 'Release'
        platform = 'x64'
        entrypoints = $entrypoints
    } | ConvertTo-Json -Compress | Write-Output
}
catch {
    if ($null -ne $script:resolvedLog -and (Test-Path -LiteralPath $script:resolvedLog)) {
        try { Append-BoundedLog ('FAILURE=' + $_.Exception.Message) } catch { }
    }
    [Console]::Error.WriteLine('WVAC provenance build adapter failed.')
    exit 1
}
