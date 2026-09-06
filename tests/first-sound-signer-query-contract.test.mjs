import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const root = new URL('./live/Wvac.FirstSoundSignerProbe/', import.meta.url);
const read = name => readFileSync(new URL(name, root), 'utf8');

test('query-only code has precisely the three read-only native entry points', () => {
  const source = read('P256Query.cs');
  const imports = [...source.matchAll(/extern uint (NCrypt\w+)\(/g)].map(m => m[1]);
  assert.deepEqual(imports, ['NCryptOpenStorageProvider', 'NCryptIsAlgSupported', 'NCryptFreeObject']);
  assert.equal((source.match(/DllImport\("ncrypt\.dll"/g) ?? []).length, 3);
  assert.doesNotMatch(source, /GetLast(?:Win32|PInvoke)Error|SetLastError\s*=\s*true|new NativeKey|new Probe\(|Process\.Start/);
  assert.match(source, /NCryptOpenStorageProvider\(out handle, provider, flags\)/);
  assert.match(source, /NCryptIsAlgSupported\(handle, algorithm, flags\)/);
  assert.match(source, /NCryptFreeObject\(handle\)/);
});

test('query CLI is an exact, terminal branch with no key-probe fallthrough', () => {
  const source = read('Program.cs');
  const branch = source.match(/if \(args\.SequenceEqual\(\["--query-p256-once"\]\)\)\s*\{([^}]+)\}/s)?.[1];
  assert.ok(branch);
  assert.match(branch, /P256Query\.RunNative\(\)/);
  assert.match(branch, /return result\.Verdict == "PASS" \? 0 : 2;/);
  assert.doesNotMatch(branch, /Probe\(|NativeKey|RunWindow|Sign/);
  assert.match(source, /args\.SequenceEqual\(\["--selftest"\]\)/);
});

test('key preflight uses the observed query flags while both silent signatures retain protection', () => {
  const source = read('NativeKey.cs');
  assert.match(source, /const uint Silent = 0x40;/);
  assert.match(source, /Check\(Api\.NCryptIsAlgSupported\(_provider, "ECDSA_P256", 0\), "p256_support"\);/);
  assert.match(source, /stage is SignStage\.SilentBefore or SignStage\.SilentAfter/);
  assert.match(source, /signature\.Length, out int length, silent \? Silent : 0\)/);
  assert.match(source, /DefaultDllImportSearchPaths\(DllImportSearchPath\.System32\)/);
});
