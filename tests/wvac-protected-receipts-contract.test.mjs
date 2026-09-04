import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  X64_FRESH_PROOF_TRIAL_MATRIX,
  X64_FRESH_PROOF_TRIAL_MATRIX_SHA256,
  createFreshProofPlan,
} from '../src/reference/x64-proof-plan.mjs';
import { canonicalSha256 } from '../src/reference/x64-run-lifecycle.mjs';

const root = path.resolve(import.meta.dirname, '..');
const project = path.join(root, 'tests', 'live', 'Wvac.ProtectedReceipts');
const csproj = fs.readFileSync(path.join(project, 'Wvac.ProtectedReceipts.csproj'), 'utf8');
const sources = fs.readdirSync(project)
  .filter(file => file.endsWith('.cs'))
  .sort()
  .map(file => fs.readFileSync(path.join(project, file), 'utf8'))
  .join('\n');
const program = fs.readFileSync(path.join(project, 'Program.cs'), 'utf8');
const store = fs.readFileSync(path.join(project, 'ReceiptStore.cs'), 'utf8');
const state = fs.readFileSync(path.join(project, 'StateMachine.cs'), 'utf8');
const manifestV2 = fs.readFileSync(path.join(project, 'ManifestV2.cs'), 'utf8');
const facade = fs.readFileSync(path.join(project, 'ReceiptOperatorFacade.cs'), 'utf8');
const proofPlanTemplate = JSON.parse(fs.readFileSync(
  path.join(project, 'ProofPlanV3Template.json'),
  'utf8',
));
const security = fs.readFileSync(path.join(project, 'WindowsSecurity.cs'), 'utf8');
const selftests = fs.readFileSync(path.join(project, 'SelfTests.cs'), 'utf8');
const liveAudioRunner = fs.readFileSync(
  path.join(root, 'tests', 'live', 'Wvac.LiveAudio', 'LiveAudioRunner.cs'),
  'utf8',
);

test('protected receipts is a Windows x64 zero-package helper with a read-only public CLI', () => {
  assert.match(csproj, /net10\.0-windows10\.0\.26100\.0/);
  assert.match(csproj, /RuntimeIdentifier>win-x64/);
  assert.match(csproj, /PlatformTarget>x64/);
  assert.doesNotMatch(csproj, /PackageReference/);
  for (const command of ['selftest', 'root-absent']) {
    assert.match(program, new RegExp(`"${command}"`));
  }
  for (const command of ['initialize', 'append', 'verify', 'seal']) {
    assert.doesNotMatch(program, new RegExp(`"${command}"`));
  }
  assert.match(program, /\["root-absent"\]/);
  assert.doesNotMatch(program, /request-stdin|ReadBoundedStdin|OpenStandardInput/);
  assert.match(sources, /InitializeMaximumBytes = 32 \* 1024/);
  assert.match(sources, /AppendMaximumBytes = 256 \* 1024/);
  assert.match(sources, /RecordMaximumBytes = AppendMaximumBytes \+ 4 \* 1024/);
  assert.match(sources, /RunRequestMaximumBytes = 512/);
  assert.match(sources, /InternalsVisibleTo\("Wvac\.ProofOperator"\)/);
  assert.match(csproj, /EmbeddedResource Include="ProofPlanV3Template\.json"/);
  assert.doesNotMatch(program, /--(?:run-id|path|selector|thumbprint|receipt)/i);
  assert.doesNotMatch(program, /GetEnvironmentVariable|SetEnvironmentVariable/);
});

test('production storage is internally derived and every managed object is ACL and reparse guarded', () => {
  assert.match(store, /SpecialFolder\.LocalApplicationData/);
  assert.match(store, /Path\.Combine\(localAppData, "WvacTest", "manual"\)/);
  assert.match(store, /ValidateProductionRoot/);
  assert.match(store, /StringComparer\.OrdinalIgnoreCase\.Equals\(exact, _root\)/);
  assert.match(security, /WellKnownSidType\.LocalSystemSid/);
  assert.match(security, /SetAccessRuleProtection\(isProtected: true, preserveInheritance: false\)/);
  assert.match(security, /rules\.Count != 2|explicitRules\.Count != 2/);
  assert.match(security, /FileAttributes\.ReparsePoint/);
  assert.match(store, /RequireNoReparseComponents/);
  assert.match(store, /ValidateRootEntries/);
  assert.match(store, /ValidateAssetsLayout/);
  for (const asset of [
    'assets', 'digest-key.dpapi', 'endpoint-selector.v1.json', 'package',
    'VirtualAudioCable.inf', 'wvac.sys', 'wvac.cat',
  ]) assert.match(store, new RegExp(asset.replaceAll('.', '\\.')));
  assert.match(store, /runId != expectedRunId/);
  assert.match(store, /manifest\.RunId != expectedRunId/);
  assert.match(store, /FileShare\.None/);
  assert.doesNotMatch(store, /Thread\.Sleep|Task\.Delay|SpinWait|retry/i);
});

test('DPAPI is CurrentUser UI-forbidden PInvoke and plaintext keys are zeroized', () => {
  assert.match(security, /CryptProtectData/);
  assert.match(security, /CryptUnprotectData/);
  assert.match(security, /CryptprotectUiForbidden = 0x1/);
  assert.doesNotMatch(security, /CRYPTPROTECT_LOCAL_MACHINE|0x4/);
  assert.match(security, /CryptographicOperations\.ZeroMemory/);
  assert.match(store, /RandomNumberGenerator\.GetBytes\(32\)/);
  assert.match(store, /CryptographicOperations\.ZeroMemory\(key\)/);
  assert.match(program, /CryptographicOperations\.ZeroMemory\(bytes\)/);
});

test('journal is canonical immutable hash-chain storage with an atomic no-repair tail', () => {
  for (const literal of [
    'WVAC_PROTECTED_RECEIPT_RUN_V2',
    'WVAC_PROTECTED_RECEIPT_MANIFEST_V2',
    'WVAC_PROTECTED_RECEIPT_RECORD_V2',
    'WVAC_PROTECTED_RECEIPT_RECORD_HMAC_V1',
    'run.v1',
    'manifest.v1.json',
    'key.dpapi',
  ]) assert.match(sources, new RegExp(literal.replaceAll('.', '\\.')));
  assert.match(store, /FileMode\.CreateNew/);
  assert.match(store, /FileOptions\.WriteThrough/);
  assert.match(store, /Flush\(flushToDisk: true\)/);
  assert.match(security, /MoveFileExW/);
  assert.match(security, /MovefileWriteThrough = 0x8/);
  assert.match(store, /AtomicFile\.MoveNoReplaceWriteThrough\(tempPath, finalPath\)/);
  assert.match(store, /previousRecordSha256/);
  assert.match(store, /PayloadSha256/);
  assert.match(store, /manifestSha256/);
  assert.match(sources, /TryGetDecimal/);
  assert.match(sources, /double\.IsFinite/);
  assert.match(store, /CryptographicOperations\.FixedTimeEquals/);
  assert.match(store, /Path\.GetFileName\(entries\[sequence\]\) != expectedName/);
  assert.match(store, /ReadBounded\(entries\[sequence\], ContractConstants\.RecordMaximumBytes\)/);
  assert.match(store, /RecordSizeGuard\.RequireWritable\(bytes\.Length\)/);
  assert.doesNotMatch(store, /FileMode\.Truncate|\bFile\.Move\(|overwrite: true|File\.Replace/);
  assert.doesNotMatch(sources, /active\.marker|sealed\.marker|\brepair\b/i);
});

test('forward append uses a permanent exact intent and commit protocol before semantic evaluation', () => {
  assert.match(store, /AppendIntentKind = "append-intent"/);
  assert.match(store, /AppendCommitKind = "append-commit"/);
  assert.match(store, /AppendIntentEvidenceDomain = "WVAC_PROTECTED_APPEND_REJECTION_EVIDENCE_V1\\0"/);
  assert.match(store, /WriteRecord\([\s\S]*AppendIntentKind[\s\S]*state\.Apply\(request\.Kind, request\.Payload\)[\s\S]*AppendCommitKind/);
  assert.match(store, /"requestKind"[\s\S]*"requestPayloadSha256"[\s\S]*"evidenceSha256"/);
  assert.match(store, /if \(request\.Kind == "mutation-complete"\)[\s\S]*intentFields\["requestPayload"\] = request\.Payload/);
  assert.match(store, /"intentRecordSha256"[\s\S]*"requestPayload"/);
  assert.match(store, /ParseAndMatchAppendCommit/);
  assert.match(store, /current\.Record\.Kind == AppendIntentKind/);
  assert.match(store, /\(requestKind == "mutation-complete"\) != hasRecoveryRequestPayload/);
  assert.match(store, /StrictJson\.Sha256Hex\(payloadCanonical\) != requestPayloadSha256/);
  assert.match(store, /ComputeAppendIntentEvidence\(requestKind, payloadCanonical\) != evidenceSha256/);
  assert.match(store, /intent\.RecoveryRequestPayload is JsonElement recoveryRequestPayload[\s\S]*state\.Apply\(intent\.RequestKind, recoveryRequestPayload\)/);
  assert.match(store, /CryptographicOperations\.FixedTimeEquals\([\s\S]*recoveryCanonical,[\s\S]*payloadCanonical/);
  assert.match(store, /payload => state\.Apply\("abort", payload\)/);
  assert.doesNotMatch(program, /requestPayload|RecoveryRequestPayload|selector|thumbprint/i);
  assert.match(sources, /MaximumSuccessfulLifecycleRecords/);
  assert.match(sources, /MaximumSuccessfulLifecycleRecords =\s*1 \+ \(2 \* MaximumForwardLifecycleAppends\) \+ MaximumRollbackAndSealRecords/);
  assert.match(selftests, /TestNearMaximumRejectedRequestLeavesReadableIntent/);
  assert.match(selftests, /TestAppendIntentProtocolRejectsMalformedPairs/);
  assert.match(selftests, /TestTerminalMutationCompleteIntentRecoversEverySelector/);
  assert.match(selftests, /TestMutationCompleteIntentTamperAndCrashBoundaries/);
  assert.match(selftests, /foreach \(\(string forward, string inverse\) in ContractConstants\.MutationPairs\)/);
  assert.match(selftests, /AssertFullMutationIntent/);
  assert.match(selftests, /AssertHashOnlyIntent/);
  assert.match(selftests, /tampered-full-intent-evidence/);
  assert.match(selftests, /ProtectedAcl\.VerifyFile\(commitTail\)/);
  for (const seam of [
    'BeforeTempCreate', 'AfterTempFlush', 'AfterAtomicRename',
    'BeforeCommitTempCreate', 'AfterCommitTempFlush', 'AfterCommitAtomicRename',
  ]) assert.match(selftests, new RegExp(seam));
});

test('state machine fixes source/package/tools, security phases, selectors and two stable probes', () => {
  for (const pin of [
    'readiness', 'observer', 'liveHarness', 'protectedReceipts',
    'devgen', 'inf2cat', 'signtool', 'pnputil',
  ]) assert.match(sources, new RegExp(`"${pin}"`));
  for (const kind of [
    'run-manifest', 'signed-assets', 'security-readback', 'install-selector',
    'install-window-start', 'install-window-complete',
    'post-install-probe', 'observer-ready', 'verify-complete',
    'observer-complete', 'rollback-attempt', 'rollback-result',
    'rollback-unavailable', 'final-restoration',
    'receipt-index', 'abort', 'seal',
  ]) assert.match(state + store, new RegExp(`"${kind}"`));
  for (const phase of [
    'pre-security', 'bitlocker-suspended', 'secure-boot-off', 'testsigning-on',
    'testsigning-restored', 'secure-boot-on', 'bitlocker-on',
  ]) assert.match(state, new RegExp(`"${phase}"`));
  assert.match(state, /RequireInteger\(value\["sample"\], 1, 2\) != expectedSample/);
  assert.match(state, /attestation != _probeAttestationHmac/);
  assert.match(state, /inventory != _probeInventorySha256/);
  assert.match(state, /counts != _probeCountsSha256/);
  assert.match(state, /activeEndpointCount/);
  assert.match(state, /SourceAndPackage/);
  assert.match(state, /BindingDigests\.Proof/);
  assert.match(state, /_selectorSha256/);
  assert.match(state, /_probeAttestationHmac/);
  assert.match(state, /_probeInventorySha256/);
  assert.match(state, /_probeCountsSha256/);
  assert.match(state, /certificateThumbprintSha256/);
  assert.match(state, /dpapiEnvelopeSha256/);
  for (const schema of [
    'RollbackSelectorSchema',
    'ProbeReceiptSchema',
    'ReceiptBindingSchema',
    'ObserverReadyReceiptSchema',
    'VerifyReceiptSchema',
    'ObserverReceiptSchema',
  ]) assert.match(sources, new RegExp(schema));
  for (const validator of [
    'ValidateMutationSelector',
    'ValidateCertificateSelector',
    'ValidateSignedAssetsSelector',
    'ValidateBitLockerSelector',
    'ValidateSecureBootSelector',
    'ValidateTestSigningSelector',
    'ValidateRootDeviceSelector',
    'ValidateDriverPackageSelector',
    'ValidateProbeReceipt',
    'ValidateReceiptBinding',
    'ValidateObserverReadyReceipt',
    'ValidateVerifyReceipt',
    'ValidateObserverReceipt',
  ]) assert.match(state, new RegExp(validator));
  assert.match(state, /ExpectedDeviceInstanceId\(Manifest\.RunId\)/);
  assert.match(state, /ContractPatterns\.IsPublishedInf\(publishedInf\)/);
  assert.match(state, /expectedSubject = \$"CN=WVAC Test \{Manifest\.RunId\}"/);
  assert.match(state, /expectedFriendlyName = \$"WVAC Test \{Manifest\.RunId\}"/);
  assert.match(selftests, /\("subject", \$"WVAC Test \{TestRunId\}"\)/);
  assert.match(selftests, /\("friendlyName", \$"CN=WVAC Test \{TestRunId\}"\)/);
  assert.match(state, /ValidateSnapshotPublicResult/);
  assert.match(state, /ValidateAttestationPublicResult/);
  assert.match(state, /ValidateVerifyPublicResult/);
  assert.match(state, /ValidateObserverPublicReady/);
  assert.match(state, /ValidateObserverPublicSummary/);
});

test('protected verify case schema is byte-for-field exact with the LiveAudio public case', () => {
  const liveMatch = liveAudioRunner.match(
    /return new LiveAudioReport\(exitCode, status, new\s*\{(?<body>[\s\S]*?)\n\s*\},\s*processedFrames,\s*duration\.SystemMonotonicElapsedSeconds,\s*\n?\s*duration\.UnbiasedElapsedSeconds,\s*stopResidual\);/u,
  );
  const protectedMatch = state.match(
    /AudioCaseFieldNames\s*=\s*\[(?<body>[\s\S]*?)\];/u,
  );
  assert.ok(liveMatch?.groups?.body);
  assert.ok(protectedMatch?.groups?.body);
  const liveFields = [...liveMatch.groups.body.matchAll(/^\s{12}([a-z][a-z0-9_]*)\s*=/gmu)]
    .map(match => match[1]);
  const protectedFields = [...protectedMatch.groups.body.matchAll(/"([^"]+)"/gu)]
    .map(match => match[1]);
  assert.equal(liveFields.length, 89);
  assert.deepEqual(protectedFields, liveFields);
  for (const validator of [
    'ValidateSignalProfileAndTone',
    'ValidateCableEvidence',
    'ValidateSignalMetric',
    'ValidateGuardEvidence',
    'ValidateTailEvidence',
    'ValidateLagEvidence',
    'ValidateOppositeCoefficient',
    'ValidateSilenceEvidence',
  ]) assert.match(state, new RegExp(validator));
  for (const negative of [
    'signal_profile',
    'minimum_window_snr_db',
    'amplification_detected',
    'cable_a_tone_maximum_upper_frobenius_norm',
    'cable_b_tone_nonfinite_detected',
  ]) assert.match(selftests, new RegExp(negative));
});

test('C# and JavaScript share one exact canonical 18-trial matrix and digest', () => {
  assert.equal(X64_FRESH_PROOF_TRIAL_MATRIX.length, 18);
  assert.deepEqual(Object.keys(X64_FRESH_PROOF_TRIAL_MATRIX[0]), [
    'order',
    'id',
    'stageOrder',
    'stage',
    'mode',
    'case',
    'seconds',
    'observerDurationMilliseconds',
    'verifyReceiptId',
    'observerReceiptId',
  ]);
  assert.deepEqual(X64_FRESH_PROOF_TRIAL_MATRIX[0], {
    order: 1,
    id: 'short-shared-a',
    stageOrder: 1,
    stage: 'short',
    mode: 'shared',
    case: 'a',
    seconds: 10,
    observerDurationMilliseconds: 60_000,
    verifyReceiptId: 'verify-short-shared-a',
    observerReceiptId: 'observer-short-shared-a',
  });
  assert.deepEqual(X64_FRESH_PROOF_TRIAL_MATRIX.at(-1), {
    order: 18,
    id: 'thirty-minute-exclusive-simultaneous',
    stageOrder: 3,
    stage: 'thirty-minute',
    mode: 'exclusive',
    case: 'simultaneous',
    seconds: 1_800,
    observerDurationMilliseconds: 2_100_000,
    verifyReceiptId: 'verify-thirty-minute-exclusive-simultaneous',
    observerReceiptId: 'observer-thirty-minute-exclusive-simultaneous',
  });
  assert.equal(
    canonicalSha256(X64_FRESH_PROOF_TRIAL_MATRIX),
    X64_FRESH_PROOF_TRIAL_MATRIX_SHA256,
  );
  const match = state.match(/CanonicalSha256 = "([a-f0-9]{64})"/u);
  assert.ok(match);
  assert.equal(match[1], X64_FRESH_PROOF_TRIAL_MATRIX_SHA256);
  assert.match(sources, /"trialMatrixSha256"/);
  assert.match(sources, /matrix != TrialMatrix\.CanonicalSha256/);
  assert.match(selftests, /TrialMatrix\.Sha256\(\) == TrialMatrix\.CanonicalSha256/);
});

test('C# embedded proof-plan template is byte-for-value exact with JavaScript V3', () => {
  const runId = '12345678-1234-4123-8123-123456789abc';
  const plan = createFreshProofPlan({
    schemaVersion: 3,
    runId,
    sourceCommit: '1'.repeat(40),
    sourceTree: '2'.repeat(40),
    sourceClean: true,
    packageSha256: {
      inf: 'a'.repeat(64),
      sys: 'b'.repeat(64),
      cat: 'c'.repeat(64),
    },
    toolPins: {
      readiness: '1'.repeat(64),
      observer: '2'.repeat(64),
      liveHarness: '3'.repeat(64),
      protectedReceipts: '4'.repeat(64),
      devgen: '5'.repeat(64),
      inf2cat: '6'.repeat(64),
      signtool: '7'.repeat(64),
      pnputil: '8'.repeat(64),
    },
  });
  assert.deepEqual(proofPlanTemplate, plan);
  assert.equal(
    canonicalSha256(proofPlanTemplate),
    'a833d181e91146d1bffc1d6ee879f85b8aabdfcd68864178bced8a626cd39814',
  );
});

test('production source verification accepts only semantic pinned runtime evidence', () => {
  const validator = manifestV2.match(
    /private static void ValidateSourceVerification\(JsonElement element\)([\s\S]*?)private static void ValidateMissingRoot/,
  );
  assert.ok(validator);
  assert.match(
    validator[1],
    /StrictJson\.RequireObject\(\s*element,\s*"schema",\s*"liveHarnessSelftest",\s*"protectedReceiptsSelftest"\s*\)/,
  );
  assert.match(validator[1], /ValidateLiveHarnessSelftestEvidence/);
  assert.match(validator[1], /ContractConstants\.PublicCode/);
  assert.match(validator[1], /"selftest_pass"/);
  assert.doesNotMatch(
    validator[1],
    /wvacCore|wvacNative|chappyObserver|ValidateHashedToolRun|stdoutSha256/,
  );

  const fixture = selftests.match(
    /private static Dictionary<string, object\?> TestSourceVerification\(\) => new\(\)([\s\S]*?)private static Dictionary<string, object\?> TestEndpointVisibility/,
  );
  assert.ok(fixture);
  assert.match(fixture[1], /"liveHarnessSelftest"/);
  assert.match(fixture[1], /"protectedReceiptsSelftest"/);
  assert.doesNotMatch(fixture[1], /wvacCore|wvacNative|chappyObserver|stdoutSha256/);

  for (const [field, tool] of [
    ['wvacCore', 'wvac-core'],
    ['wvacNative', 'wvac-native'],
    ['chappyObserver', 'chappy-observer'],
  ]) {
    assert.match(selftests, new RegExp(`\\("${field}", "${tool}"\\)`));
  }
  assert.match(selftests, /callerShapedGenericRun/);
  assert.match(selftests, /genericRunEnvelope/);
  assert.match(selftests, /genericSemanticEvidence/);
  assert.match(selftests, /genericSemanticEnvelope/);
});

test('the exact 18 trials are ordered ready to verify to observer with no forward retry', () => {
  assert.match(state, /\(1, "short", 10, 60_000\)/);
  assert.match(state, /\(2, "five-minute", 300, 360_000\)/);
  assert.match(state, /\(3, "thirty-minute", 1800, 2_100_000\)/);
  assert.match(state, /string\[\] modes = \["shared", "exclusive"\]/);
  assert.match(state, /string\[\] cases = \["a", "b", "simultaneous"\]/);
  assert.match(state, /TrialStep == 0[\s\S]*ApplyObserverReady[\s\S]*TrialStep == 1[\s\S]*ApplyVerifyComplete[\s\S]*ApplyObserverComplete/);
  assert.match(state, /if \(!ForwardAllowed\)[\s\S]*TransitionRejected/);
  assert.match(state, /FailureRecorded = true/);
  assert.match(state, /TrialIndex == TrialMatrix\.All\.Count/);
  assert.match(state, /"ready"/);
  assert.match(state, /"status"/);
  assert.match(state, /"exitCode"/);
  assert.match(state, /status == "verify_pass" && exitCode == 0/);
  assert.match(state, /status == "PASS" && exitCode == 0/);
  assert.match(state, /_observerRunHashes\.Add\(observerRun\)/);
  assert.match(state, /_allPrivateReceiptHashes\.Add\(readyReceipt\)/);
  assert.match(state, /_allPrivateReceiptHashes\.Add\(receipt\)/);
  assert.match(state, /allReceiptHashes\.Add\(verify\)/);
  assert.match(state, /allReceiptHashes\.Add\(observer\)/);
  assert.match(state, /verify != _verifyReceiptHashes\[index\]/);
  assert.match(state, /observer != _observerReceiptHashes\[index\]/);
});

test('rollback and final restoration remain possible after abort or public failure', () => {
  for (const [forward, inverse] of [
    ['create-test-certificate', 'remove-test-certificate'],
    ['create-signed-assets', 'remove-signed-assets'],
    ['suspend-bitlocker', 'resume-bitlocker'],
    ['disable-secure-boot', 'enable-secure-boot'],
    ['enable-testsigning', 'restore-testsigning'],
    ['create-root-device', 'remove-root-device'],
    ['install-driver-package', 'delete-driver-package'],
  ]) {
    assert.match(sources, new RegExp(`\\("${forward}", "${inverse}"\\)`));
  }
  assert.match(program, /ForwardAllowed: false/);
  assert.match(program, /RestorationRequired: activeRun/);
  assert.match(state, /ApplyRollback/);
  assert.match(state, /_rollbackAttempted\.Add\(inverse\)/);
  assert.match(state, /_rollbackEvidenceFailed = true/);
  assert.match(state, /"rollback-unavailable"/);
  assert.match(state, /"selector-not-recoverable" or[\s\S]*"selector-ambiguous"/);
  assert.doesNotMatch(state, /_rollbackAttempted\.(?:Remove|Clear)/);
  assert.match(state, /ApplyFinalRestoration/);
  assert.match(state, /ValidateSecurityReadback/);
  assert.match(state, /FinalResidueMatches/);
  assert.match(state, /AudioSnapshotPairMatchesBaseline/);
  assert.match(state, /ValidateApprovedPinPair/);
  assert.match(state, /sourcePinSamples/);
  assert.match(state, /ordinaryAudioSmokeEvidenceSha256/);
  assert.match(state, /ValidateOrdinaryAudioSmokeEvidence/);
  assert.doesNotMatch(sources, /rollback_(?:prohibited|forbidden)|rollbackProhibited/i);
  assert.match(store, /terminal intent|ApplyJournalTransition\(payload => state\.Apply\("abort", payload\), abortPayload\)/i);
  assert.match(store, /receiptStoreMutated: true/);
  assert.match(program, /store\?\.ConservativeRunExists\(\) == true/);
  assert.doesNotMatch(program, /parsedRunId/);
});

test('helper has no process, approval, audio, driver, certificate-store or security mutation API', () => {
  assert.doesNotMatch(sources,
    /ProcessStartInfo|Process\.Start|child_process|powershell|pwsh|cmd\.exe/i);
  assert.doesNotMatch(sources,
    /ownerApproval|approvalToken|approvalRecorded|commandLine|commandGeneration/i);
  assert.doesNotMatch(
    program + manifestV2 + facade,
    /ownerAcknowledged|pinReviewAcknowledgement/i,
  );
  assert.doesNotMatch(sources,
    /NAudio|MMDevice|IPolicyConfig|SetupDi|CM_Locate|pnputil\.exe|bcdedit\s+\/|Resume-BitLocker\s+-|Suspend-BitLocker\s+-|New-SelfSignedCertificate|X509Store|RegistryKey/i);
  assert.doesNotMatch(sources, /HttpClient|TcpClient|UdpClient|Socket/);
});

test('selftest covers private temp cleanup and all corruption and transition seams', () => {
  for (const fixture of [
    'TestCurrentUserDpapiRoundTripAndTamper',
    'TestOperatorFacadeValidatedPreflightOrdering',
    'TestOperatorFacadeDigestKeyCustodyAndAtomicity',
    'TestSignedPackageAssetCustodyAndCrashRecovery',
    'TestPartialRealizationFacadeAndRollbackCustody',
    'TestOperatorFacadeRemainsInternalWithoutCliExpansion',
    'TestReparseGuardSeam',
    'TestExistingRootReparseRejectedBeforeAclMutation',
    'TestStoreRoundTripAbortSealAndConcurrentWriter',
    'TestStoreDurablyClosesForwardOnRejectedAppend',
    'TestNearMaximumRejectedRequestLeavesReadableIntent',
    'TestAppendIntentProtocolRejectsMalformedPairs',
    'TestTerminalMutationCompleteIntentRecoversEverySelector',
    'TestMutationCompleteIntentTamperAndCrashBoundaries',
    'TestConservativeRunDetectionFailsClosed',
    'TestStoreRejectsDpapiAndAclTamper',
    'TestStoreRejectsAtomicCrashAndJournalDamage',
    'TestStoreRejectsCrossRunReplay',
    'TestCanonicalTrialMatrixAndRecordSizeBound',
    'TestStrictSelectorProbeAndEnvelopeBindings',
    'TestTransitionTrialReceiptIndexAndRestorationContract',
    'TestRollbackFailuresDoNotBlockIndependentRestoration',
    'TestRollbackUnavailableDoesNotBlockSecurityRestoration',
    'TestFailedTrialCannotRetry',
    'TestInstallWindowOrderingAndRawEvidence',
    'TestPendingRollbackAttemptCrashReconciliation',
    'TestPrivacySafeFinalEvidenceAndSealedCleanupCrashRecovery',
  ]) assert.match(selftests, new RegExp(fixture));
  for (const drift of [
    'driftedOrdinaryPreflight',
    'emptySelector',
    'crossRunSelector',
    'driftedProbeReceipt',
    'failInsidePassOutside',
    'selector-not-recoverable',
  ]) assert.match(selftests, new RegExp(drift));
  assert.match(selftests, /Wvac\.ProtectedReceipts\.SelfTest\./);
  assert.match(selftests, /Directory\.Delete\(full, recursive: true\)/);
  assert.match(selftests, /Require\(!Directory\.Exists\(full\)\)/);
  assert.doesNotMatch(selftests, /SpecialFolder\.LocalApplicationData/);
});
