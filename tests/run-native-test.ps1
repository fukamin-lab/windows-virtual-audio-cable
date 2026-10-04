Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
    throw 'Visual Studio Build Tools discovery is unavailable.'
}

$LASTEXITCODE = 0
$installationPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($installationPath)) {
    throw 'Visual C++ x64 Build Tools are unavailable.'
}

$vcvars = Join-Path $installationPath.Trim() 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) {
    throw 'The Visual C++ x64 environment initializer is unavailable.'
}

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$outputDirectory = Join-Path $projectRoot 'out\native'
New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null

# Compile the actual WaveRT method bodies against the host shim. This catches
# integration defects that portable arithmetic tests alone cannot exercise.
$streamSource = Get-Content -LiteralPath (Join-Path $projectRoot `
    'driver\sysvad\EndpointsCommon\minwavertstream.cpp') -Raw
$streamMethods = @(
    '(?m)^VOID CMiniportWaveRTStream::UpdatePosition\s*\(',
    '(?m)^VOID CMiniportWaveRTStream::TransferCableBytes\s*\(',
    '(?m)^NTSTATUS CMiniportWaveRTStream::GetReadPacket\s*\(',
    '(?m)^void\s+TimerNotifyRT\s*\('
)
$extracted = foreach ($pattern in $streamMethods) {
    $matches = [regex]::Matches($streamSource, $pattern)
    if ($matches.Count -ne 1) { throw 'WaveRT method extraction is ambiguous.' }
    $start = $matches[0].Index
    $body = $streamSource.IndexOf('{', $start)
    $depth = 1
    $end = $body + 1
    while ($end -lt $streamSource.Length -and $depth -gt 0) {
        if ($streamSource[$end] -eq '{') { $depth++ }
        elseif ($streamSource[$end] -eq '}') { $depth-- }
        $end++
    }
    if ($body -lt 0 -or $depth -ne 0) { throw 'WaveRT method body is incomplete.' }
    $streamSource.Substring($start, $end - $start)
}
[IO.File]::WriteAllText((Join-Path $outputDirectory 'wavert_stream_methods.inc'),
    ($extracted -join "`n`n"), [Text.UTF8Encoding]::new($false))

$nativeTests = @(
    [pscustomobject]@{
        Name = 'cable_ring_core_test'
        Sources = @((Join-Path $projectRoot 'tests\native\cable_ring_core_test.cpp'))
        Include = $null
    },
    [pscustomobject]@{
        Name = 'virtual_cable_transport_test'
        Sources = @(
            (Join-Path $projectRoot 'tests\native\virtual_cable_transport_test.cpp'),
            (Join-Path $projectRoot 'driver\transport\VirtualCableTransport.cpp')
        )
        Include = Join-Path $projectRoot 'tests\native\kernel_shim'
    },
    [pscustomobject]@{
        Name = 'wavert_transport_core_test'
        Sources = @((Join-Path $projectRoot 'tests\native\wavert_transport_core_test.cpp'))
        Include = $null
    },
    [pscustomobject]@{
        Name = 'wavert_stream_regression_test'
        Sources = @((Join-Path $projectRoot 'tests\native\wavert_stream_regression_test.cpp'))
        Include = $outputDirectory
    }
)

function Invoke-NativeTests {
    foreach ($nativeTest in $nativeTests) {
        $outputPath = Join-Path $outputDirectory ($nativeTest.Name + '.exe')
        $sourceArguments = @($nativeTest.Sources | ForEach-Object { '"{0}"' -f $_ }) -join ' '
        $includeArgument = if ([string]::IsNullOrWhiteSpace($nativeTest.Include)) {
            ''
        }
        else {
            ' /I"{0}"' -f $nativeTest.Include
        }
        $commandLine = 'call "{0}" >nul && cl.exe /nologo /std:c++17 /EHsc /W4 /WX{1} {2} /Fo:"{4}\\" /Fe:"{3}" && "{3}"' -f `
            $vcvars, $includeArgument, $sourceArguments, $outputPath, $outputDirectory
        & $env:ComSpec /d /s /c $commandLine
        if ($LASTEXITCODE -ne 0) {
            throw ('Portable native test failed: {0}' -f $nativeTest.Name)
        }
    }
}

# vcvars appends its tool paths. An inherited PATH near cmd.exe's 8191-character
# limit can fail before the compiler starts. Use only Windows tool paths for this
# process, then restore the caller's PATH even if build or execution fails.
$originalPath = $env:PATH
try {
    $windowsRoot = [Environment]::GetFolderPath('Windows')
    $systemDirectory = [Environment]::GetFolderPath('System')
    $env:PATH = @(
        $systemDirectory,
        $windowsRoot,
        (Join-Path $systemDirectory 'Wbem'),
        (Join-Path $systemDirectory 'WindowsPowerShell\v1.0')
    ) -join ';'
    Invoke-NativeTests
}
finally {
    $env:PATH = $originalPath
}

Write-Output ('Portable native tests passed: {0}' -f $nativeTests.Count)
