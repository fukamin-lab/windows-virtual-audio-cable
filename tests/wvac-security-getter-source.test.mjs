import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const root = path.resolve(import.meta.dirname, '..');
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8');

test('security getter pure projection matches the strict decoder wire without native reads', {
  skip: process.platform !== 'win32',
}, () => {
  const result = spawnSync(path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', path.join(root, 'tests', 'run-security-getter-source-tests.ps1')],
    { cwd: root, encoding: 'utf8', timeout: 30000, maxBuffer: 64 * 1024 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout.trim());
  assert.equal(report.ok, true);
  assert.equal(report.nativeQueriesExecuted, false);
  assert.equal(report.systemMutated, false);
  const data = report.projection;
  const decoder = read('tests/live/Wvac.FirstSoundGateS2/SecurityReadback.cs');
  const allowed = decoder.match(/RequireObject\(document.RootElement,([\s\S]*?)\);/u)[1];
  const fields = [...allowed.matchAll(/"([a-zA-Z][a-zA-Z0-9]*)"/gu)].map((match) => match[1]);
  assert.deepEqual(Object.keys(data).sort(), fields.sort());
  assert.equal(data.code, 'WVAC_SECURITY_READBACK_DATA_V1');
  assert.equal(data.version, 1);
  assert.equal(data.mutatesSystem, false);
  for (const name of fields.filter((name) => name.endsWith('ReadSucceeded'))) assert.equal(data[name], true);
  for (const name of ['secureBoot', 'hvciConfigured', 'hvciRunning', 'kmciEnabled', 'kmciStrict', 'kmciAudit', 'runtimeTestSigning']) {
    assert.equal(typeof data[name], 'boolean');
  }
  assert.equal(data.bootTimeUtc, '2026-01-01T00:00:00.0000000Z');
  assert.equal(data.volumeIdentitySha256, crypto.createHash('sha256')
    .update('WVAC_BITLOCKER_VOLUME_IDENTITY_V1\n' + '\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\'.toLowerCase()).digest('hex'));
  assert.deepEqual(data.testSigning, { present: false, value: null });
  assert.deepEqual(data.noIntegrityChecks, { present: true, value: false });
  assert.equal(data.bitLockerProtection, 'on');
  assert.equal(data.bitLockerVolumeStatus, 'FullyEncrypted');
  assert.equal(data.bitLockerLockStatus, 'Unlocked');
  assert.equal(data.bitLockerEncryptionPercentage, 100);
  assert.ok(Buffer.byteLength(JSON.stringify(data)) <= 16 * 1024);
});

test('dedicated getter source restricts CIM methods and native helper to read-only primitives', () => {
  const getter = read('tools/Get-WvacSecurityReadbackData.ps1');
  assert.deepEqual([...getter.matchAll(/-ClassName\s+(\w+)/gu)].map((match) => match[1]),
    ['Win32_OperatingSystem', 'Win32_DeviceGuard', 'Win32_EncryptableVolume']);
  assert.deepEqual([...getter.matchAll(/-MethodName\s+(\w+)/gu)].map((match) => match[1]),
    ['GetProtectionStatus', 'GetConversionStatus', 'GetLockStatus']);
  assert.match(getter, /\$PSModuleAutoLoadingPreference\s*=\s*'None'/u);
  assert.match(getter, /'\/enum'\s+'\{current\}'/u);
  assert.doesNotMatch(getter, /Add-Type|Get-WvacLiveReadiness|GetKeyProtectors|Set-(?!StrictMode)|Remove-|New-|Enable-|Disable-|Restart-|Suspend-|Resume-/u);
  const helper = read('tools/security-readback/SecurityReadbackNative.cs');
  const imports = [...helper.matchAll(/private static extern \w+ (\w+)\(/gu)].map((match) => match[1]);
  assert.deepEqual(imports, ['NtQuerySystemInformation', 'GetFirmwareEnvironmentVariableW']);
  assert.equal([...helper.matchAll(/DefaultDllImportSearchPaths\(DllImportSearchPath.System32\)/gu)].length, 2);
  assert.match(helper, /NtQuerySystemInformation\(103, ref information, 8, out returned\)/u);
  assert.match(helper, /returned == 8 && information.Length == 8/u);
  assert.match(helper, /length == 1 && value\[0\] <= 1/u);
  assert.doesNotMatch(helper, /AdjustTokenPrivileges|SetFirmwareEnvironmentVariable|CreateProcess|Registry|GetKeyProtectors/u);
});

test('new getter request does not join legacy production authority or claim held closure', () => {
  const production = read('tests/live/Wvac.ProofOperator/ProductionProcessBindings.cs');
  assert.doesNotMatch(production, /CollectWitnessedSecurityData/u);
  const contract = read('tests/live/Wvac.FirstSoundGateS2/SecurityGetterSourceContract.cs');
  assert.match(contract, /NativeCollectorConnected => false/u);
  assert.match(contract, /DeclaredPathsAreHeldClosure => false/u);
  assert.match(contract, /gac_bound_utility_automation_cimcmdlets_infrastructure_assemblies/u);
  assert.match(contract, /independent_security_catalog_session_job_before_after_stop_origin_issuer/u);
  const builder = read('tools/Build-WvacSecurityReadbackNative.ps1');
  assert.match(builder, /'\/noconfig', '\/nostdlib\+'/u);
  assert.match(builder, /'\/platform:x64'/u);
  assert.match(builder, /FileAttributes\]::ReparsePoint/u);
  assert.doesNotMatch(builder, /Add-Type|NativeReads|ReadSecureBoot|ReadCodeIntegrityOptions/u);
});
