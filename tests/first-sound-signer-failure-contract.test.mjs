import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Source-contract tests, not a C# compiler or a live CNG/TPM capability test.
const root = new URL('./live/Wvac.FirstSoundSignerProbe/', import.meta.url);
const read = name => readFileSync(new URL(name, root), 'utf8');
const native = read('NativeKey.cs');
const probe = read('Probe.cs');
const selftests = read('SelfTests.cs');

function between(source, start, end) {
  const a = source.indexOf(start);
  const b = source.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, `missing source boundaries: ${start}`);
  return source.slice(a, b);
}

test('native readback checks each unchanged numeric policy in order', () => {
  const body = between(native, 'public void ReadBack()', '// Pure checks');
  const calls = [...body.matchAll(/RequireDword\("([^"]+)", (\d+), ReadDword\(_key, "([^"]+)"\)\);/g)];
  assert.deepEqual(calls.map(m => [m[1], Number(m[2]), m[3]]), [
    ['Export Policy', 0, 'Export Policy'], ['Key Usage', 2, 'Key Usage'],
    ['Key Type', 0, 'Key Type'], ['Length', 256, 'Length'],
  ]);
  assert.doesNotMatch(body, /\|\|/);
  assert.ok(body.indexOf('RequireUiPolicy') < body.indexOf('_publicDigest ='));
});

test('the actual policy validator retains expected and observed values without native calls', () => {
  const body = between(native, 'internal static void RequireDword(', 'internal static void RequireUiPolicy(');
  assert.match(body, /if \(actual != expected\)/);
  assert.match(body, /throw new ProbeFailure\(reason, propertyFailure: new\(property, expected, actual\)\)/);
  assert.doesNotMatch(body, /Api\.|Process\.|catch/);
});

test('UI policy remains strict and preserves the failed header field', () => {
  const body = between(native, 'internal static void RequireUiPolicy(', 'public SignResult SignInFreshProcess(');
  assert.match(body, /ui\.Length < 8/);
  assert.match(body, /new\("UI Policy.HeaderLength", 8, \(uint\)ui.Length\)/);
  assert.match(body, /RequireDword\("UI Policy.Version", 1,/);
  assert.match(body, /RequireDword\("UI Policy.Flags", 2,/);
  assert.doesNotMatch(body, /Api\.|catch/);
});

test('original-handle delete retains Silent while zero flags are deferred; no fallback', () => {
  const body = between(native, 'public void DeleteOwnedKey()', 'internal static SignResult SignOnce(');
  assert.match(body, /_key == 0 \|\| _deleteAttempted/);
  assert.match(body, /if \(_childExitUnknown\) throw new ProbeFailure\("child_exit_unknown"\)/);
  assert.equal((body.match(/Api\.NCryptDeleteKey\(/g) ?? []).length, 1);
  assert.match(body, /Api\.NCryptDeleteKey\(_key, Silent\)/);
  assert.ok(body.indexOf('_deleteAttempted = true;') < body.indexOf('Api.NCryptDeleteKey'));
  assert.match(body, /if \(status == 0\) _key = 0;/);
  assert.match(body, /Check\(status, "owned_key_delete"\)/);
  assert.doesNotMatch(body, /Api\.NCryptOpenKey|for\s*\(|while\s*\(|catch\s*\(/);
  assert.match(native, /const uint Silent = 0x40;/);
  assert.match(native, /out int length, silent \? Silent : 0\)/);
});

test('native property-read errors retain the property and SECURITY_STATUS', () => {
  assert.match(native, /"property_read", new\(property, null, null\)\)/);
  assert.match(native, /throw new ProbeFailure\(reason, status, propertyFailure\)/);
  assert.doesNotMatch(native, /GetLast(?:Win32|PInvoke)Error|SetLastError\s*=\s*true/);
});

test('main failure metadata survives to the public result without replacing primary status', () => {
  assert.match(probe, /propertyFailure = \(error as ProbeFailure\)\?\.PropertyFailure;/);
  assert.match(probe, /PropertyFailure: propertyFailure, AbsenceObservation: absenceObservation/);
  assert.match(probe, /if \(error is ProbeFailure \{ Status: uint code \}\) status =/);
  assert.match(probe, /record ProbePropertyFailure\(string Property, uint\? Expected, uint\? Actual\)/);
});

test('delete failure preserves an independent absence observation but cannot pass', () => {
  assert.match(probe, /absenceObservation = backend.IsAbsent\(\) \? "absent" : "present";/);
  assert.match(probe, /if \(deleteFailed\) cleanup = "unknown";/);
  assert.doesNotMatch(probe, /if \(deleteFailed\)[^\n]*absenceObservation\s*=/);
  const body = between(probe, 'try { backend.DeleteOwnedKey(); }', 'if (backend.CreationAttempted)');
  assert.match(body, /deleteFailed = true;/);
  assert.match(body, /passed = false;/);
});

test('absence error reason and status are independent from deletion error', () => {
  assert.match(probe, /string absenceObservation = "not_checked";/);
  assert.match(probe, /absenceReason = error is ProbeFailure failure \? failure.Reason/);
  assert.match(probe, /absenceStatus = \$"0x\{code:X8\}";/);
  assert.match(probe, /AbsenceReason: absenceReason, AbsenceStatus: absenceStatus/);
  assert.match(probe, /string ProductionAuthority = "NOT_PROVEN"/);
});

test('synthetic regressions exercise the production validators and simultaneous failures', () => {
  assert.match(selftests, /ReadBackCheck = \(\) =>\s*NativeKey.RequireDword/);
  assert.match(selftests, /NativeKey.RequireUiPolicy\(value\)/);
  assert.match(selftests, /FailAt = "delete", AbsenceFails = true/);
  assert.match(selftests, /r.PropertyFailure == new ProbePropertyFailure\("Key Usage", 2, 0\)/);
  assert.match(selftests, /r.AbsenceStatus == "0x80090009"/);
  assert.match(selftests, /policy.Signed.Count == 0/);
});
