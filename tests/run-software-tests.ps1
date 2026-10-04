# Source-only test entrypoint. Invoke directly from any working directory, or
# through npm test. No installation, signing, audio or security mutation.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$dotnet = (Get-Command dotnet.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$windowsRoot = [Environment]::GetFolderPath('Windows')
$systemDirectory = [Environment]::GetFolderPath('System')
$windowsPowerShell = Join-Path $systemDirectory 'WindowsPowerShell\v1.0\powershell.exe'
$names = @('PATH', 'DOTNET_GENERATE_ASPNET_CERTIFICATE', 'DOTNET_CLI_TELEMETRY_OPTOUT',
    'DOTNET_SKIP_FIRST_TIME_EXPERIENCE', 'DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE')
$original = @{}
foreach ($name in $names) { $original[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

$resultCode = 1
Push-Location -LiteralPath $projectRoot
try {
    # Nested npm run calls append tool directories repeatedly and can exceed
    # cmd.exe's environment limit. Only these tools are needed by this suite.
    $env:PATH = @((Split-Path $node), (Split-Path $dotnet), (Split-Path $git),
        $systemDirectory, $windowsRoot, (Join-Path $systemDirectory 'Wbem'),
        (Split-Path $windowsPowerShell)) -join ';'
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
    $env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = '1'
    & $node --test 'tests/*.test.mjs'
    if ($LASTEXITCODE -ne 0) { throw 'Core tests failed.' }
    foreach ($script in @('run-native-test.ps1', 'run-csharp-selftests.ps1',
            'run-first-sound-gate-s2-tests.ps1')) {
        & $windowsPowerShell -NoLogo -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot $script)
        if ($LASTEXITCODE -ne 0) { throw ('Software tests failed: ' + $script) }
    }
    $resultCode = 0
}
finally {
    Pop-Location
    foreach ($name in $names) {
        [Environment]::SetEnvironmentVariable($name, $original[$name], 'Process')
    }
}
exit $resultCode
