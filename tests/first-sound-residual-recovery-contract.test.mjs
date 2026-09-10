import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const root = new URL('./live/Wvac.FirstSoundSignerProbe/', import.meta.url);
const read = name => readFileSync(new URL(name, root), 'utf8');

test('current-target recovery adds only a fixed flags-zero DeleteKey import', () => {
  const source = read('ResidualRecovery.cs');
  assert.deepEqual([...source.matchAll(/private static extern uint (\w+)\(/g)].map(m => m[1]), ['NCryptDeleteKey']);
  assert.match(source, /Delete\(nint key\) => NCryptDeleteKey\(key, 0\)/);
  assert.doesNotMatch(source, /NCrypt(?:Create|Set|Sign|Enum|Finalize)|new Probe\(|SignOnce\(/);
  assert.match(source, /ResidualInspection\.ObserveKey\(api, key, properties\)/);
  assert.ok(source.indexOf('MatchCurrentTarget(properties') < source.indexOf('journal.DeleteStarted()'));
  assert.ok(source.indexOf('journal.DeleteStarted()') < source.indexOf('api.Delete(key)'));
  assert.ok(source.indexOf('journal.DeleteReturned(status)') < source.indexOf('if (ownsProvider) providerFree'));
});

test('recovery has exact commands and bounded stdin instead of caller-controlled key selectors', () => {
  const source = read('Program.cs');
  assert.match(source, /args.SequenceEqual\(\["--delete-current-residual-once"\]\)/);
  assert.match(source, /args.SequenceEqual\(\["--observe-recovery-absence-once"\]\)/);
  assert.match(source, /char\[\] input = new char\[66\]/);
  assert.match(source, /count != 65 \|\| input\[64\] != '\\n'/);
  assert.doesNotMatch(source.slice(source.indexOf('private static string ReadCurrentTargetDigest'), source.indexOf('private static void RunWindow')), /ReadToEnd|RunWindow|Process/);
});

test('no-retry records live outside worktrees and are created without overwrite', () => {
  const source = read('ResidualRecoveryJournal.cs');
  assert.match(source, /SpecialFolder.LocalApplicationData/);
  assert.match(source, /"WvacTest", "signer-residual-recovery-v1"/);
  assert.match(source, /Mode = FileMode.CreateNew/);
  assert.match(source, /FileOptions.WriteThrough/);
  assert.match(source, /Flush\(flushToDisk: true\)/);
  assert.doesNotMatch(source, /File\.Delete|Directory\.Delete|FileMode\.Create[,\s]/);
});
