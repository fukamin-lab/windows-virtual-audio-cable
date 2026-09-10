import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const root = new URL('./live/Wvac.FirstSoundSignerProbe/', import.meta.url);
const read = file => readFileSync(new URL(file, root), 'utf8');
test('residual reader imports only five read-only native functions', () => {
  const source = read('ResidualInspection.cs');
  assert.deepEqual([...source.matchAll(/private static extern uint (\w+)\(/g)].map(m => m[1]),
    ['NCryptOpenStorageProvider', 'NCryptOpenKey', 'NCryptGetProperty', 'NCryptExportKey', 'NCryptFreeObject']);
  assert.doesNotMatch(source, /NCrypt(?:Create|Set|Sign|Delete|Enum|Finalize)|Process\.|RunNative\(\);/);
  assert.match(source, /Probe\.KeyName, 0, NativeKey\.Silent/);
  assert.match(source, /"ECCPUBLICBLOB", 0, value, value.Length, out size, NativeKey.Silent/);
});
test('residual CLI returns before other native command branches', () => {
  const source = read('Program.cs');
  const branch = source.slice(source.indexOf('if (args.SequenceEqual(["--inspect-residual-once"]))'),
    source.indexOf('if (args.SequenceEqual(["--query-p256-once"]))'));
  assert.match(branch, /ResidualInspection.RunNative\(\)/);
  assert.match(branch, /return result.Complete \? 0 : 2;/);
  assert.doesNotMatch(branch, /RunWindow|Sign|Create|Delete/);
});
test('diagnostic V2 keeps the old attempt namespace separate and requires its current result schema', () => {
  const runner = readFileSync(new URL('../scripts/windows/Invoke-SignerResidualInspection.ps1', import.meta.url), 'utf8');
  assert.match(read('ResidualInspection.cs'), /WVAC_SIGNER_RESIDUAL_INSPECTION_V2/);
  assert.match(runner, /out\/signer-residual-inspection-v2/);
  assert.match(runner, /WVAC_RESIDUAL_INSPECTION_BUILD_V2/);
  assert.match(runner, /WVAC_SIGNER_RESIDUAL_INSPECTION_V2/);
  assert.match(runner, /\[IO\.FileMode\]::CreateNew/);
  assert.doesNotMatch(runner, /Remove-Item|Delete\(/);
});
