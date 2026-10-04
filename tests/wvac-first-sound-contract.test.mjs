import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const live = path.join(root, 'tests', 'live', 'Wvac.LiveAudio');
const firstSound = fs.readFileSync(path.join(live, 'FirstSound.cs'), 'utf8');
const endpointSet = fs.readFileSync(path.join(live, 'EndpointSet.cs'), 'utf8');
const streamingAnalysis = fs.readFileSync(path.join(live, 'StreamingSignalAnalysis.cs'), 'utf8');
const program = fs.readFileSync(path.join(live, 'Program.cs'), 'utf8');
const attestation = fs.readFileSync(path.join(live, 'EndpointAttestation.cs'), 'utf8');
const collector = fs.readFileSync(
  path.join(live, 'WindowsEndpointAttestationCollector.cs'), 'utf8');
const proofOperator = path.join(root, 'tests', 'live', 'Wvac.ProofOperator');
const fixedProcess = fs.readFileSync(path.join(proofOperator, 'FixedProcessRunner.cs'), 'utf8');
const processBindings = fs.readFileSync(
  path.join(proofOperator, 'ProductionProcessBindings.cs'), 'utf8');
const processPort = fs.readFileSync(
  path.join(proofOperator, 'FirstSoundProcessPort.cs'), 'utf8');
const provenance = fs.readFileSync(
  path.join(root, 'tools', 'WvacSourceArtifactProvenance.mjs'), 'utf8');

test('first sound consumer duration constants stay aligned with the PCM producer', () => {
  function constant(source, name) {
    const match = source.match(new RegExp(`\\bconst (?:int|double) ${name} = ([\\d_]+);`));
    assert.ok(match, `missing numeric constant ${name}`);
    return Number(match[1].replaceAll('_', ''));
  }
  for (const name of ['ShortSeconds', 'FiveMinuteSeconds']) {
    assert.equal(constant(processPort, name), constant(firstSound, name));
  }
  assert.equal(constant(processPort, 'SampleRate'), constant(endpointSet, 'SampleRate'));
  assert.equal(constant(processPort, 'MaximumClockDeltaSeconds'),
    constant(streamingAnalysis, 'MaximumClockDeltaSeconds'));
});

test('first sound role binding is package-owned, active, flow-correct, and strongly named', () => {
  assert.match(firstSound, /internal sealed record FirstSoundRoleCandidate/);
  assert.match(firstSound, /bool PackageOwned/);
  assert.match(firstSound, /DataFlow Flow/);
  assert.match(firstSound, /DeviceState State/);
  assert.match(firstSound, /StrictProperty<string> DeviceDescription/);
  assert.match(firstSound, /StrictProperty<string> InterfaceFriendlyName/);
  assert.match(firstSound, /candidate\.PackageOwned/);
  assert.match(firstSound, /candidate\.State != DeviceState\.Active/);
  assert.match(firstSound, /candidate\.Flow != (?:contract|resolvedContract)\.Flow/);
  assert.match(firstSound, /DeviceDescription\.Value/);
  assert.match(firstSound, /InterfaceFriendlyName\.Value/);
  assert.match(attestation, /StrictProperty<string> DeviceDescription/);
  assert.match(attestation, /StrictProperty<string> InterfaceFriendlyName/);
  assert.match(collector,
    /ReadStrictProperty<string>\(endpoint, PropertyKeys\.PKEY_Device_DeviceDesc\)/);
  assert.match(collector,
    /ReadStrictProperty<string>\(endpoint,\s*PropertyKeys\.PKEY_DeviceInterface_FriendlyName\)/);
});

test('role resolver has separate positive and required fail-closed fixtures', () => {
  for (const fixture of [
    'role_all_four_positive',
    'role_missing_rejected',
    'role_duplicate_rejected',
    'role_ambiguous_rejected',
    'role_wrong_flow_rejected',
    'role_wrong_state_rejected',
    'role_cross_role_reuse_rejected',
    'role_friendly_name_only_rejected',
  ]) assert.match(firstSound, new RegExp(fixture));
  assert.match(firstSound, /FirstSoundRoleFailure\.Missing/);
  assert.match(firstSound, /FirstSoundRoleFailure\.Duplicate/);
  assert.match(firstSound, /FirstSoundRoleFailure\.Ambiguous/);
  assert.match(firstSound, /FirstSoundRoleFailure\.WrongFlow/);
  assert.match(firstSound, /FirstSoundRoleFailure\.WrongState/);
  assert.match(firstSound, /FirstSoundRoleFailure\.CrossRoleReuse/);
  assert.match(firstSound, /FirstSoundRoleFailure\.FriendlyNameOnly/);
});

test('first sound coordinator exposes one fixed no-retry sequence', () => {
  assert.match(firstSound, /ShortSeconds = 10/);
  assert.match(firstSound, /FiveMinuteSeconds = 300/);
  for (const operation of [
    'ResolveRoles',
    'OpenSharedCableAAsync',
    'OpenSharedCableBAsync',
    'RunShortCableAAsync',
    'RunShortCableBAsync',
    'RunShortSimultaneousAsync',
    'RunFiveMinuteSimultaneousAsync',
    'ConfirmStopResidual',
  ]) assert.match(firstSound, new RegExp(operation));

  const order = [
    'operations.ResolveRoles()',
    'operations.OpenSharedCableAAsync(cancellationToken)',
    'operations.OpenSharedCableBAsync(cancellationToken)',
    'operations.RunShortCableAAsync(cancellationToken)',
    'operations.RunShortCableBAsync(cancellationToken)',
    'operations.RunShortSimultaneousAsync(cancellationToken)',
    'operations.RunFiveMinuteSimultaneousAsync(cancellationToken)',
    'operations.ConfirmStopResidual()',
  ];
  let previous = -1;
  for (const marker of order) {
    const current = firstSound.indexOf(marker);
    assert.ok(current > previous, `missing or out-of-order operation: ${marker}`);
    previous = current;
  }
  assert.match(firstSound, /if \(!result\.Passed\)\s*return FirstSoundReport\.Failure/);
  assert.doesNotMatch(firstSound, /\bretry\b|Retry|Process\.Start|Registry|bcdedit|pnputil/iu);
});

test('shared-open probes initialize but never start or feed PCM', () => {
  const start = firstSound.indexOf('internal static class SharedPlaybackOpenProbe');
  const end = firstSound.indexOf('internal sealed class WindowsFirstSoundOperations', start);
  assert.ok(start >= 0 && end > start);
  const block = firstSound.slice(start, end);
  assert.match(block, /device\.AudioClient/);
  assert.match(block, /client\.Initialize\(/);
  assert.match(block, /AudioClientShareMode\.Shared/);
  assert.match(block, /AudioClientStreamFlags\.NoPersist/);
  assert.match(block, /EndpointSet\.CanonicalFormat/);
  assert.doesNotMatch(block,
    /\.Start\(|\.Play\(|GetService|GetBuffer|AudioRenderClient|WasapiOut|IWaveProvider|DeterministicSignal/u);
});

test('first sound has one exact selector-stdin command and reuses bounded audio checks', () => {
  assert.match(program,
    /"first-sound" when args is \[_, "--selector-stdin"\] =>\s*await RunFirstSoundAsync/);
  assert.match(program, /FirstSoundSelfTests\.Run\(\)/);
  const commandStart = program.indexOf('private static async Task<int> RunFirstSoundAsync');
  const commandEnd = program.indexOf('private static bool TryReadDigestKey', commandStart);
  assert.ok(commandStart >= 0 && commandEnd > commandStart);
  const command = program.slice(commandStart, commandEnd);
  assert.match(command, /EndpointAttestationSelectorCodec\.TryReadFromStandardInput/);
  assert.match(command, /WindowsEndpointAttestationCollector\.TryOpen/);
  assert.match(command, /FirstSoundCoordinator\.RunAsync/);
  assert.doesNotMatch(command, /VerifyOptions\.TryParse|--mode|--case|--seconds/);
  assert.match(firstSound, /LiveAudioRunner\.RunAsync/);
  assert.match(firstSound, /lease\.Revalidate/);
  assert.match(firstSound, /defaults\.IsUnchangedStrict/);

  const audioStart = firstSound.indexOf('private async Task<FirstSoundStepResult> RunAudioAsync');
  const audioEnd = firstSound.indexOf('private bool TryValidateRoles', audioStart);
  const audioBlock = firstSound.slice(audioStart, audioEnd);
  assert.ok(audioStart >= 0 && audioEnd > audioStart);
  assert.ok(audioBlock.indexOf('try') < audioBlock.indexOf('TryValidateRoles'));
  assert.match(command,
    /FirstSoundReport\.Failure\(\s*report\.Steps,\s*FirstSoundStepResult\.Fail\(/u);
  assert.match(command,
    /TryReadDefaultsUnchanged\([\s\S]*"defaults_readback_failure"/u);
  assert.match(firstSound,
    /TryValidateRoles\(bool setInitial,[\s\S]*catch \(Exception ex\)[\s\S]*"endpoint_attestation_failure"/u);
});

test('first sound public result is bounded and identity-free', () => {
  const start = firstSound.indexOf('public object PublicDetails =>');
  const end = firstSound.indexOf('};', start);
  assert.ok(start >= 0 && end > start);
  const block = firstSound.slice(start, end + 2);
  for (const field of [
    'step',
    'system_monotonic_elapsed_seconds',
    'unbiased_elapsed_seconds',
    'frames',
    'verdict',
    'reason',
  ]) {
    assert.match(block, new RegExp(field));
  }
  assert.doesNotMatch(block,
    /EndpointId|FriendlyName|DeviceDescription|InterfaceFriendlyName|PublishedInf|RunId|path/iu);
  assert.match(firstSound, /public_wire_excludes_raw_identity/);
  assert.doesNotMatch(firstSound, /Console\.(?:Write|WriteLine)|File\.(?:Write|Append)/u);
});

test('proof operator exposes one fixed contained first sound child seam', () => {
  assert.match(fixedProcess, /LiveAudioFirstSound/);
  assert.match(fixedProcess,
    /CreateFirstSound\([\s\S]*EndpointSelectorAsset[\s\S]*ReadOnlySpan<byte> secret/u);
  assert.match(fixedProcess,
    /FixedProcessOperation\.LiveAudioFirstSound,[\s\S]*FixedExecutable\.LiveAudio,[\s\S]*\["first-sound", "--selector-stdin"\]/u);
  assert.match(fixedProcess, /maximumStdinBytes: 2 \* 1024/);
  assert.match(fixedProcess, /maximumStdoutBytes: 256 \* 1024/);
  assert.match(fixedProcess, /maximumStderrBytes: 16 \* 1024/);
  assert.match(fixedProcess, /timeout: TimeSpan\.FromMinutes\(10\)/);
  assert.match(fixedProcess, /requiresAuditedSecretChannel: true/);
  assert.match(processBindings,
    /result\.Add\(FixedProcessOperation\.LiveAudioFirstSound,[\s\S]*liveClosure/u);
  assert.match(processBindings,
    /FixedProcessOperation\.LiveAudioFirstSound[\s\S]*FixedExecutable\.LiveAudio/u);
  assert.match(provenance, /tests\/live\/Wvac\.LiveAudio\/FirstSound\.cs/u);
  assert.match(provenance,
    /tests\/live\/Wvac\.ProofOperator\/FirstSoundProcessPort\.cs/u);
  assert.match(provenance,
    /tests\/live\/Wvac\.ProofOperator\/FirstSoundProcessPortSelfTests\.cs/u);
});

test('first sound process port is one-use, fail-closed, and owns no authority state', () => {
  const executablePort = processPort.replace(/\/\/.*$/gmu, '');
  assert.match(processPort, /Interlocked\.Exchange\(ref _attempted, 1\)/);
  assert.match(processPort, /FixedProcessCatalog\.CreateFirstSound\(_selector, key\)/);
  assert.match(processPort,
    /ProcessExecutionStatus\.Completed[\s\S]*ProcessMayBeAlive[\s\S]*ExitDrainUncertain[\s\S]*StderrBytes/u);
  assert.match(processPort,
    /StrictJson\.RequireObject\([\s\S]*"status", "defaults_unchanged", "details"/u);
  assert.match(processPort, /"WVAC_FIRST_SOUND_V1"/);
  assert.match(processPort, /"first_sound_pass", "first_sound_failure"/);
  assert.match(processPort, /CryptographicOperations\.ZeroMemory\(request\.Stdin\)/);
  assert.match(processPort, /CryptographicOperations\.ZeroMemory\(request\.Secret\)/);
  assert.doesNotMatch(executablePort,
    /RecoveryCard|ReceiptOperatorFacade|OwnerApproval|RunId|CreateProduction|Process\.Start/u);
});
