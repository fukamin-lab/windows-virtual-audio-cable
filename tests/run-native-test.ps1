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
    }
)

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

Write-Output ('Portable native tests passed: {0}' -f $nativeTests.Count)
