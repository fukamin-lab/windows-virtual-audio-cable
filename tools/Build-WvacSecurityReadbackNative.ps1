param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($args.Count -ne 0 -or [IntPtr]::Size -ne 8 -or $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'security_helper_build_unsupported'
}
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$framework = [IO.Path]::Combine([Environment]::GetFolderPath('Windows'), 'Microsoft.NET', 'Framework64', 'v4.0.30319')
$compiler = [IO.Path]::Combine($framework, 'csc.exe')
$reference = [IO.Path]::Combine($framework, 'mscorlib.dll')
$source = [IO.Path]::Combine($PSScriptRoot, 'security-readback', 'SecurityReadbackNative.cs')
$outputRoot = [IO.Path]::Combine($projectRoot, 'out', 'security-readback-native', 'Release')
$output = [IO.Path]::Combine($outputRoot, 'Wvac.SecurityReadback.Native.dll')
# Build inputs/output ancestry cannot pass through a junction/symlink. This builder never queries APIs.
foreach ($path in @($compiler, $reference, $source, $outputRoot, $output)) {
    $current = [IO.Path]::GetFullPath($path)
    while ($null -ne $current) {
        if ([IO.File]::Exists($current) -or [IO.Directory]::Exists($current)) {
            if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'security_helper_build_reparse'
            }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
}
$null = [IO.Directory]::CreateDirectory($outputRoot)
$compileArguments = @('/nologo', '/noconfig', '/nostdlib+', '/target:library', '/platform:x64',
    '/optimize+', '/warnaserror+', ("/reference:" + $reference), ("/out:" + $output), $source)
$compileOutput = @(& $compiler @compileArguments 2>&1)
if ($LASTEXITCODE -ne 0 -or -not [IO.File]::Exists($output)) { throw 'security_helper_build_failed' }
[ordered]@{code='WVAC_SECURITY_HELPER_BUILD_V1'; ok=$true; nativeQueriesExecuted=$false;
    outputRelativePath='out/security-readback-native/Release/Wvac.SecurityReadback.Native.dll'} |
    Microsoft.PowerShell.Utility\ConvertTo-Json -Compress
