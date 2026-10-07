import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  BindingError,
  canonicalJson,
  verifyArtifactSet,
  verifyCanonicalMainBinding,
} from '../tools/Verify-WvacFirstSoundGateS2Binding.mjs';

const root = path.resolve(import.meta.dirname, '..');
const bindingPath = path.join(root, 'tools', 'Verify-WvacFirstSoundGateS2Binding.mjs');
const preflightPath = path.join(root, 'tools', 'Get-WvacFirstSoundGateS2Preflight.ps1');
const pairPath = path.join(root, 'tools', 'Invoke-WvacFirstSoundGateS2PreflightPair.ps1');
const runnerPath = path.join(root, 'tests', 'run-first-sound-gate-s2-tests.ps1');
const helperRoot = path.join(root, 'tests', 'live', 'Wvac.FirstSoundGateS2');

function read(file) {
  return fs.readFileSync(file, 'utf8');
}

function digest(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

test('S2 binding pins S1 source and the distinct S0 artifact set', () => {
  const source = read(bindingPath);
  for (const pin of [
    '8e6143ddbdb6baedd9605ff70b62ca1c2c803c54',
    'eb92ebdd09ee4f124089e66ea6daeb3d5f59c6c0',
    'd00cef917eb16c1c248002acaf58c623255f7795',
    '4bbfbec0be7328f2d1e8eac138001f889bfbc735',
    '4067934ffadb44966728fec22664f81797ba9f787b311f5fd7d6dabbd2e14d22',
    'e5b5d5974a845c7bfb6dde036d2d48b79656e54d14b3e3cad26a909d80ef0b75',
    'd14457099d7aa1edab8c59bdb719ff51f528fe81e72d3efe721ab7a03cb2a07d',
    '26d969b2dbb8cadbe0c2f5e1343a6371d4d59e6a82eb9a60f4ca54c11b38f5fa',
  ]) assert.match(source, new RegExp(pin));
  assert.match(source, /VirtualAudioCable\.inf/);
  assert.match(source, /wvac\.cat/);
  assert.match(source, /wvac\.sys/);
  assert.match(source, /symbolic_link_or_reparse/u);
  assert.match(source, /unexpected_artifact/u);
  assert.match(source, /git[^\n]+diff[^\n]+driver/u);
  assert.match(source, /realOperationsPerformed:\s*false/u);
});

test('artifact binding accepts an exact set and rejects drift or extras', () => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'wvac-s2-binding-'));
  const files = [
    { name: 'VirtualAudioCable.inf', value: Buffer.from('inf') },
    { name: 'wvac.cat', value: Buffer.from('cat') },
    { name: 'wvac.sys', value: Buffer.from('sys') },
  ];
  const pins = files.map(({ name, value }) => ({
    name,
    bytes: value.length,
    sha256: digest(value),
  }));
  try {
    for (const file of files) fs.writeFileSync(path.join(temporary, file.name), file.value);
    assert.equal(verifyArtifactSet(temporary, pins).length, 3);
    fs.writeFileSync(path.join(temporary, 'unexpected.bin'), 'x');
    assert.throws(
      () => verifyArtifactSet(temporary, pins),
      (error) => error instanceof BindingError && error.reason === 'unexpected_artifact',
    );
    fs.rmSync(path.join(temporary, 'unexpected.bin'));
    fs.writeFileSync(path.join(temporary, 'wvac.sys'), 'tampered');
    assert.throws(
      () => verifyArtifactSet(temporary, pins),
      (error) => error instanceof BindingError &&
        error.reason === 'artifact_hash_or_size_mismatch',
    );
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
});

test('binding digest canonicalization is property-order independent', () => {
  assert.equal(canonicalJson({ b: 2, a: [3, { d: 4, c: 5 }] }),
    canonicalJson({ a: [3, { c: 5, d: 4 }], b: 2 }));
});

test('S2 main binding rejects detached, alternate, stale-tracking, and remote-drift states', () => {
  const currentCommit = 'a'.repeat(40);
  const remoteLine = `${currentCommit}\trefs/heads/main`;
  assert.deepEqual(verifyCanonicalMainBinding({
    currentCommit,
    symbolicRef: 'refs/heads/main',
    trackingCommit: currentCommit,
    remoteLine,
  }), {
    mainBranchMatched: true,
    localMainMatched: true,
    remoteMainMatched: true,
  });
  for (const [expectedReason, override] of [
    ['repository_not_main', { symbolicRef: '' }],
    ['repository_not_main', { symbolicRef: 'refs/heads/feature' }],
    ['local_origin_main_mismatch', { trackingCommit: 'b'.repeat(40) }],
    ['remote_main_mismatch', { remoteLine: `${'c'.repeat(40)}\trefs/heads/main` }],
  ]) {
    assert.throws(
      () => verifyCanonicalMainBinding({
        currentCommit,
        symbolicRef: 'refs/heads/main',
        trackingCommit: currentCommit,
        remoteLine,
        ...override,
      }),
      (error) => error instanceof BindingError && error.reason === expectedReason,
    );
  }
});

test('S2 recovery card is private, durable, fixed-order, and no-authority', () => {
  const program = read(path.join(helperRoot, 'Program.cs'));
  const card = read(path.join(helperRoot, 'RecoveryCard.cs'));
  const planner = read(path.join(helperRoot, 'L0ActionPlanner.cs'));
  const coordinator = read(path.join(helperRoot, 'L0Coordinator.cs'));
  const coordinatorSelfTests = read(path.join(helperRoot, 'L0CoordinatorShellSelfTests.cs'));
  const productionComposition = read(path.join(helperRoot, 'L0ProductionComposition.cs'));
  const productionCompositionSelfTests = read(
    path.join(helperRoot, 'L0ProductionCompositionSelfTests.cs'),
  );
  const ownerApproval = read(path.join(helperRoot, 'FirstSoundOwnerApprovalV1.cs'));
  const privateRecovery = read(path.join(helperRoot, 'PrivateRecovery.cs'));
  const lease = read(path.join(helperRoot, 'RecoveryCardLease.cs'));
  const security = read(path.join(helperRoot, 'WindowsSecurity.cs'));
  for (const command of [
    'card-init',
    'card-show',
    'card-private-check',
    'card-begin',
    'card-complete',
    'card-reconcile',
    'card-restoration-sample',
    'card-cleanup',
  ]) assert.doesNotMatch(program, new RegExp(`"${command}"`));
  const publicSwitch = program.match(/return args\[0\] switch\s*\{([\s\S]*?)\n\s*\};/u);
  assert.ok(publicSwitch);
  assert.deepEqual(
    [...publicSwitch[1].matchAll(/"([^"]+)"\s*=>/gu)].map((match) => match[1]),
    [
      'selftest',
      'selftest-preparation-records',
      'selftest-security-readbacks',
      'selftest-security-custody',
      'audio-snapshot',
      'machine-key-snapshot',
      'artifact-candidate-readback',
      'process-custody-readback',
    ],
  );
  const isolatedPreparation = read(path.join(helperRoot, 'WitnessedPreparationCapsuleSelfTests.cs'))
    .match(/internal static bool RunIsolated\(\)([\s\S]*?)internal static bool Run\(/u);
  assert.ok(isolatedPreparation);
  assert.match(isolatedPreparation[1], /wvac-s2-synthetic-/u);
  assert.match(isolatedPreparation[1], /finally \{ SelfTests\.DeleteSyntheticRoot/u);
  assert.doesNotMatch(isolatedPreparation[1], /CaptureNative|Production\(|AudioSnapshot\.Take|Process\.Start|SetDefaultEndpoint|PnPUtil/iu);
  assert.match(card, /not_started/);
  assert.match(card, /started/);
  assert.match(card, /completed/);
  assert.match(card, /outcome_unknown/);
  assert.match(card, /forward_retry_forbidden/);
  assert.match(card, /ForwardClosed/);
  assert.match(card, /forward_closed/);
  assert.match(card, /stale_card_revision/);
  assert.match(card, /unresolved_obligations/);
  assert.match(card, /final_restoration/);
  assert.match(card, /RestorationSamples/);
  assert.match(card, /Owner approval nor mutation authority/u);
  for (const action of [
    'BeginForward',
    'ReconcileStarted',
    'BeginRecovery',
    'CollectRestorationSample',
    'Cleanup',
    'Blocked',
  ]) assert.match(planner, new RegExp(`\\b${action}\\b`));
  assert.match(planner, /next_forward_operation/u);
  assert.match(planner, /started_operation_requires_reconciliation/u);
  assert.match(planner, /next_recovery_operation/u);
  assert.match(planner, /restoration_sample_required/u);
  assert.match(planner, /unresolved_obligations/u);
  assert.doesNotMatch(program, /L0ActionPlanner/u);
  assert.doesNotMatch(planner,
    /Process\.Start|System\.Diagnostics|File\.|Directory\.|Registry|X509Store|CngKey|AudioClient|Wvac\.LiveAudio|RecoveryCardStore|WindowsSecurity|ProofOperator|DllImport|LibraryImport/iu);
  assert.doesNotMatch(planner,
    /\.\s*(?:Begin|Complete|Reconcile|AddRestorationSample|Cleanup)\s*\(/u);
  assert.match(coordinator, /internal interface IL0CoordinatorPort/u);
  assert.match(coordinator, /using RecoveryCardLease lease/u);
  assert.match(coordinator,
    /card\.Begin\(operation\);\s*_store\.Save\(card\);\s*L0PortExecution receipt;\s*using \(CurrentExecutionContext[\s\S]*?context\.ReadStartedCard\(operation\);\s*receipt = _port\.Execute\(operation, context\)/u);
  assert.match(coordinator, /L0ActionKind\.ReconcileStarted => Reconcile/u);
  assert.match(coordinator, /L0ActionKind\.Blocked => Result\(decision, cardUpdated: false\)/u);
  assert.match(coordinator, /systemMutated = SystemMutated/u);
  assert.match(coordinator, /realOperationsPerformed = RealOperationsPerformed/u);
  assert.match(coordinator, /bool SystemMutated = false, bool RealOperationsPerformed = false/u);
  assert.doesNotMatch(coordinator,
    /Process\.Start|System\.Diagnostics|File\.|Directory\.|Registry|X509Store|CngKey|AudioClient|Wvac\.LiveAudio|ProofOperator|DllImport|LibraryImport/iu);
  assert.match(coordinatorSelfTests, /synthetic_execute_failure/u);
  assert.match(coordinatorSelfTests, /l0_coordinator_blocked_side_effect/u);
  assert.match(coordinatorSelfTests, /AllExecutionsObservedDurableStartedState/u);
  assert.match(productionComposition, /internal enum L0ForwardOperation/u);
  assert.match(productionComposition, /internal enum L0RecoveryOperation/u);
  assert.match(productionComposition, /internal interface IFirstSoundConnection/u);
  assert.match(productionComposition, /internal sealed class L0FixedForwardPort/u);
  assert.match(productionComposition, /internal sealed class L0FixedRecoveryPort/u);
  assert.match(productionComposition, /internal sealed class L0FixedCoordinatorPort/u);
  assert.match(productionComposition, /internal sealed record L0ApprovalReadiness/u);
  assert.doesNotMatch(productionComposition, /L0OwnerApprovalCapability|L0AuthorizedCoordinator/u);
  assert.match(productionComposition, /internal sealed class L0ProductionComposition/u);
  assert.match(productionComposition, /EnabledByDefault\s*=\s*false/u);
  assert.match(productionComposition, /GetApprovalReadiness/u);
  assert.match(productionComposition, /technicalPreflightReady/u);
  assert.match(productionComposition, /ownerRecoveryAccessConfirmed/u);
  assert.match(productionComposition, /TryCreateCoordinator/u);
  assert.match(productionComposition, /coordinator\s*=\s*null;\s*return false;/u);
  for (const operation of [
    'security_prepare',
    'reboot_after_security_prepare',
    'certificate_create',
    'driver_install',
    'wvac_audio_adjust',
    'first_sound_test',
    'wvac_audio_restore',
    'driver_uninstall',
    'certificate_cleanup',
    'security_restore',
    'reboot_after_security_restore',
    'final_restoration',
  ]) assert.match(productionComposition, new RegExp(`"${operation}"`));
  assert.match(productionCompositionSelfTests, /l0_production_composition_disabled/u);
  assert.match(productionCompositionSelfTests, /l0_not_forward_operation/u);
  assert.match(productionCompositionSelfTests, /l0_not_recovery_operation/u);
  assert.doesNotMatch(productionComposition, /CreateForSourceSelfTest/u);
  assert.match(productionComposition, /exact Owner approval/u);
  assert.match(productionComposition, /one post-approval Run ID/u);
  assert.match(productionCompositionSelfTests, /l0_recovery_port_mismatch/u);
  assert.match(productionCompositionSelfTests, /connection\.Calls != 0/u);
  assert.match(productionCompositionSelfTests, /connection\.ApprovalReadinessCalls != 0/u);
  assert.doesNotMatch(program, /L0ProductionComposition|L0FixedForwardPort|IFirstSoundConnection/u);
  assert.match(ownerApproval, /WVAC_FIRST_SOUND_OWNER_APPROVAL_PACKET_V1/u);
  assert.match(ownerApproval, /FirstSoundOwnerApprovalProductionV1/u);
  assert.match(ownerApproval, /IsReady\s*=\s*false/u);
  assert.match(ownerApproval,
    /human_verified_signer_authoritative_binding_protected_trust_and_replay_root_not_wired/u);
  assert.match(ownerApproval, /FirstSoundOwnerApprovalSyntheticClaimStoreV1/u);
  assert.match(ownerApproval, /RequireSyntheticRoot/u);
  assert.match(ownerApproval, /windows_hello_keycredential_v1/u);
  assert.match(ownerApproval, /owner_confirms_usable_bitlocker_recovery_material_is_accessible_now/u);
  assert.match(ownerApproval, /generate_during_claim_release_after_durable_readback/u);
  assert.match(ownerApproval, /MaxRuns[^\n]+1/u);
  assert.match(ownerApproval, /FileMode\.CreateNew/u);
  assert.match(ownerApproval, /FileOptions\.WriteThrough/u);
  assert.match(ownerApproval, /owner_approval_already_consumed_or_unknown/u);
  assert.doesNotMatch(ownerApproval,
    /OwnerRecoveryAccessConfirmationDigest|IFirstSoundConnection|Action<|Func</u);
  assert.doesNotMatch(program, /FirstSoundOwnerApproval|owner-approval|owner-grant/iu);
  assert.doesNotMatch(productionComposition, /FirstSoundOwnerApproval/u);
  assert.doesNotMatch(productionComposition,
    /Process\.Start|System\.Diagnostics|File\.|Directory\.|Registry|X509Store|CngKey|AudioClient|Wvac\.LiveAudio|ProofOperator|DllImport|LibraryImport/iu);
  assert.match(privateRecovery, /WVAC_FIRST_SOUND_PRIVATE_RECOVERY_V1/u);
  assert.match(privateRecovery, /WVAC_FIRST_SOUND_PRIVATE_STEP_EVIDENCE_V1/u);
  assert.match(privateRecovery, /SourceCommit/u);
  assert.match(privateRecovery, /ApprovalDigest/u);
  assert.match(privateRecovery, /requiredRollbackSelectorsReady/u);
  assert.match(lease, /Mutex/u);
  assert.match(lease, /card_busy/u);
  assert.match(security, /CryptProtectData/);
  assert.match(security, /CryptUnprotectData/);
  assert.match(security, /MoveFileExW/);
  assert.match(security, /MoveFileWriteThrough/);
  assert.match(security, /ReparsePoint/);
  assert.match(security, /WellKnownSidType\.LocalSystemSid/);
  assert.doesNotMatch(program, /bcdedit|pnputil|devgen|New-SelfSignedCertificate|Set-Audio/iu);
});

test('S2 audio preflight is anonymous, volume-aware, and read-only', () => {
  const audio = read(path.join(helperRoot, 'AudioSnapshot.cs'));
  const machineKeys = read(path.join(helperRoot, 'MachineKeySnapshot.cs'));
  const preflight = read(preflightPath);
  assert.match(audio, /GetDefaultAudioEndpoint/);
  assert.match(audio, /MasterVolumeLevelScalar/);
  assert.match(audio, /\.Mute/);
  assert.match(audio, /CreateHMAC/);
  assert.doesNotMatch(audio, /Console\.(?:Write|WriteLine)|SetMasterVolume|Mute\s*=/u);
  assert.match(preflight, /PrivateSecurityReadback/);
  assert.match(preflight, /securityBaselineExact/u);
  assert.match(preflight, /OwnerRecoveryAccessConfirmationDigest/u);
  assert.match(preflight, /technicalPreflightReady/u);
  assert.match(preflight, /approvalReady/u);
  assert.match(preflight, /postApprovalRunIdPreparationReady\s*=\s*\$false/u);
  assert.match(preflight, /realFirstSoundConnectionReady\s*=\s*\$false/u);
  assert.match(preflight, /postApprovalRunIdPreparationNotProductionWired/u);
  assert.match(preflight, /realFirstSoundConnectionNotProductionWired/u);
  assert.match(preflight, /legacyRunMachineKeyFamilyAbsent/u);
  assert.match(machineKeys, /NCryptEnumKeys/u);
  assert.match(machineKeys, /WVAC_Test_Key_/u);
  assert.doesNotMatch(machineKeys, /NCryptDeleteKey|CngKey\.Delete/u);
  assert.match(preflight, /administrator/u);
  assert.match(preflight, /systemMutated\s*=\s*\$false/u);
  assert.doesNotMatch(preflight, /^\s*mutatesSystem\s*=/mu);
  assert.match(preflight, /realOperationsPerformed\s*=\s*\$false/u);
  assert.doesNotMatch(preflight,
    /New-SelfSignedCertificate|Import-Certificate|Set-ItemProperty|Restart-Computer|\/add-driver|\/delete-driver/iu);
});

test('S2 pair runner uses one elevation and two distinct read-only workers', () => {
  const pair = read(pairPath);
  assert.match(pair, /Verb\s*=\s*'runas'/u);
  assert.match(pair, /WindowStyle\s*=\s*\[Diagnostics\.ProcessWindowStyle\]::Hidden/u);
  assert.equal((pair.match(/Start-Worker \$manifest/g) ?? []).length, 2);
  assert.equal((pair.match(/\$manifest = Assert-PreparedIntegrity/g) ?? []).length, 3);
  assert.match(pair, /preflight-worker\.ps1/u);
  assert.match(pair, /prepared_hash_mismatch/u);
  assert.match(pair, /runtime_hash_mismatch/u);
  assert.match(pair, /repository_file_hash_mismatch/u);
  assert.match(pair, /refs\/heads\/main/u);
  assert.match(pair, /repository_not_main/u);
  assert.match(pair, /local_origin_main_mismatch/u);
  assert.match(pair, /remote_main_mismatch/u);
  assert.match(pair, /windows_powershell_5_1_required/u);
  assert.match(pair, /\$env:PSModulePath = \$windowsPowerShellModuleRoot/u);
  assert.match(pair, /NativeErrorCode -eq 1223/u);
  assert.match(pair, /elevation_cancelled/u);
  assert.match(pair, /prepared_cleanup/u);
  assert.match(pair, /separateProcesses/);
  assert.match(pair, /stableFields/);
  assert.match(pair, /approvalReady/);
  assert.match(pair, /status\s*=\s*if[\s\S]*'approval_blocked'/u);
  assert.match(pair, /ownerRecoveryAccess\.currentConfirmationProvided/u);
  assert.match(pair, /postApprovalRunIdPreparationNotProductionWired/u);
  assert.match(pair, /realFirstSoundConnectionNotProductionWired/u);
  assert.match(pair, /ephemeral_hmac_no_raw_machine_identity/);
  assert.match(pair, /systemMutated\s*=\s*\$false/u);
  assert.doesNotMatch(pair, /^\s*mutatesSystem\s*=/mu);
  assert.match(pair, /realOperationsPerformed\s*=\s*\$false/u);
});

test('S2 has a dedicated synthetic-only runner in the full suite', () => {
  const packageJson = JSON.parse(read(path.join(root, 'package.json')));
  assert.match(packageJson.scripts.test, /-File tests\/run-software-tests\.ps1$/u);
  const aggregate = read(path.join(root, 'tests', 'run-software-tests.ps1'));
  assert.match(aggregate, /'run-native-test\.ps1', 'run-csharp-selftests\.ps1',\s*'run-first-sound-gate-s2-tests\.ps1'/u);
  assert.match(aggregate, /if \(\$LASTEXITCODE -ne 0\) \{ throw/u);
  assert.equal(
    packageJson.scripts['test:s2'],
    'powershell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File tests/run-first-sound-gate-s2-tests.ps1',
  );
  const runner = read(runnerPath);
  assert.match(runner, /Wvac\.FirstSoundGateS2\.csproj/);
  assert.match(runner, /selftest/);
  assert.match(runner, /policy-selftest/u);
  assert.match(runner, /integrity-selftest/u);
  assert.match(runner, /synthetic_temp_only/u);
  assert.match(runner, /systemMutated/u);
  assert.match(runner, /realOperationsPerformed/u);
});
