import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const project = path.join(root, 'tests', 'live', 'Wvac.LiveAudio');
const csproj = fs.readFileSync(path.join(project, 'Wvac.LiveAudio.csproj'), 'utf8');
const lock = JSON.parse(fs.readFileSync(path.join(project, 'packages.lock.json'), 'utf8'));
const source = fs.readdirSync(project)
  .filter(file => file.endsWith('.cs'))
  .sort()
  .map(file => fs.readFileSync(path.join(project, file), 'utf8'))
  .join('\n');
const programSource = fs.readFileSync(path.join(project, 'Program.cs'), 'utf8');
const digestKeySource = fs.readFileSync(path.join(project, 'DigestKeyChannel.cs'), 'utf8');
const sourceWithoutDigestKeyChannel = source.replace(digestKeySource, '');
const runnerSource = fs.readFileSync(path.join(project, 'LiveAudioRunner.cs'), 'utf8');
const endpointSource = fs.readFileSync(path.join(project, 'EndpointSet.cs'), 'utf8');
const streamingSource = fs.readFileSync(path.join(project, 'StreamingSignalAnalysis.cs'), 'utf8');
const signalSource = fs.readFileSync(path.join(project, 'SignalAnalysis.cs'), 'utf8');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
const proofOperator = path.join(root, 'tests', 'live', 'Wvac.ProofOperator');
const fixedProcessSource = fs.readFileSync(
  path.join(proofOperator, 'FixedProcessRunner.cs'), 'utf8');
const nativeProcessSmokeSource = fs.readFileSync(
  path.join(proofOperator, 'NativeProcessSmoke.cs'), 'utf8');

test('live harness pins net10 x64 and direct NAudio packages', () => {
  assert.match(csproj, /net10\.0-windows10\.0\.26100\.0/);
  assert.match(csproj, /RuntimeIdentifier>win-x64/);
  assert.match(csproj, /PlatformTarget>x64/);
  assert.match(csproj, /RestorePackagesWithLockFile>true/);
  assert.match(csproj, /RestoreLockedMode>true/);
  assert.match(csproj, /NAudio\.Wasapi" Version="\[2\.3\.0\]"/);
  assert.match(csproj, /NAudio\.Core" Version="\[2\.3\.0\]"/);
  assert.doesNotMatch(csproj, /PackageReference Include="NAudio"/);
  const target = lock.dependencies['net10.0-windows10.0.26100'];
  assert.deepEqual(Object.keys(target).sort(), ['NAudio.Core', 'NAudio.Wasapi']);
  assert.equal(target['NAudio.Core'].resolved, '2.3.0');
  assert.equal(target['NAudio.Wasapi'].resolved, '2.3.0');
  assert.equal(target['NAudio.Core'].type, 'Direct');
  assert.equal(target['NAudio.Wasapi'].type, 'Direct');
});

test('live harness has exact endpoint and format contracts', () => {
  for (const name of ['Virtual Cable A Playback', 'Virtual Cable A Recording', 'Virtual Cable B Playback', 'Virtual Cable B Recording']) assert.match(source, new RegExp(name));
  assert.match(source, /DeviceState\.Active/);
  assert.match(source, /DeviceState\.All/);
  assert.match(source, /PKEY_Device_DeviceDesc/);
  assert.match(source, /EndpointVisibilitySummary/);
  assert.match(source, /EndpointFlowVisibility/);
  assert.match(source, /EndpointRoleVisibility/);
  assert.match(source, /classification = Classify\(\)/);
  assert.match(source, /ExactFriendlyNameOnlyCount/);
  assert.match(source, /CompositeFriendlyNameOnlyCount/);
  assert.match(source, /friendlyNameExact = StringComparer\.Ordinal\.Equals/);
  assert.match(source, /friendlyNameComposite = !friendlyNameExact && friendlyName\?\.Contains/);
  assert.match(source, /"exact_friendly_name"/);
  assert.match(source, /"composite_friendly_name"/);
  for (const role of ['cable_a_playback', 'cable_a_recording', 'cable_b_playback', 'cable_b_recording']) assert.match(source, new RegExp(`${role} = Roles`));
  assert.match(source, /WVAC Topology Cable A Playback/);
  assert.match(source, /visibility = visibility\.PublicDetails/);
  assert.match(source, /enumerated_endpoints = new/);
  assert.match(source, /render = EnumeratedFlows\[DataFlow\.Render\]\.PublicDetails/);
  assert.match(source, /capture = EnumeratedFlows\[DataFlow\.Capture\]\.PublicDetails/);
  assert.match(
    source,
    /flowVisibility\[flow\]\.Observe\(state\);[\s\S]+?var match = MatchRole[\s\S]+?if \(match is not \{ \} matched\)/,
  );
  assert.match(source, /\(string Name, DataFlow Flow\)/);
  assert.match(source, /DataFlow\.Render/);
  assert.match(source, /DataFlow\.Capture/);
  assert.match(source, /SampleRate = 48_000/);
  assert.match(source, /BitsPerSample = 16/);
  assert.match(source, /Channels = 2/);
  assert.match(source, /--mode/);
  assert.match(source, /--case/);
  assert.match(source, /WasapiOut/);
  assert.match(source, /WasapiCapture/);
  assert.match(source, /AudioClientShareMode\.Exclusive/);
  assert.match(source, /AudioClientShareMode\.Shared/);
});

test('live harness is fail-closed around defaults and private data', () => {
  assert.match(source, /DefaultEndpointSnapshot\.Take/);
  assert.match(source, /defaults-digest/);
  assert.match(source, /HMACSHA256/);
  assert.match(digestKeySource, /WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE/);
  assert.match(digestKeySource, /LegacyKeyEnvironmentVariable = "WVAC_DEFAULT_DIGEST_KEY"/);
  assert.match(source, /CryptographicOperations\.ZeroMemory\(key\)/);
  assert.match(source, /defaults_unchanged/);
  assert.match(source, /DefaultEndpointChanged,\s*"defaults_changed"/);
  assert.doesNotMatch(source, /WasapiLoopbackCapture/);
  assert.doesNotMatch(source, /SetDefaultEndpoint|IPolicyConfig/);
  assert.doesNotMatch(sourceWithoutDigestKeyChannel,
    /File\.Write|FileStream|WaveFileWriter|HttpClient|TcpClient|UdpClient|Socket/);
  assert.doesNotMatch(source, /Console\.WriteLine\([^)]*(?:ID|FriendlyName)/);
});

test('post-execution attestation failure retains the last typed audio evidence', () => {
  const retainedEvidence = [
    'lastProcessedFrames',
    'lastSystemMonotonicElapsedSeconds',
    'lastUnbiasedElapsedSeconds',
    'lastStopResidualPassed',
  ].join(',\\s*');
  assert.equal(
    (runnerSource.match(new RegExp(
      `AttestationFailure\\(options, results,\\s*${retainedEvidence}\\)`, 'gu')) ?? []).length,
    2,
  );
  assert.match(
    runnerSource,
    /AttestationFailure\(VerifyOptions options,[\s\S]*processedFrames = 0,[\s\S]*stopResidualPassed = false\)[\s\S]*processedFrames, systemMonotonicElapsedSeconds,[\s\S]*unbiasedElapsedSeconds, stopResidualPassed\);/u,
  );
  assert.match(
    runnerSource,
    /defaultsUnchanged = TryReadDefaultsUnchanged\(defaults\);[\s\S]*"defaults_readback_failure"[\s\S]*lastProcessedFrames, lastSystemMonotonicElapsedSeconds,[\s\S]*lastUnbiasedElapsedSeconds, lastStopResidualPassed/u,
  );
});

test('digest key transport is a cleared inherited binary pipe and fails closed', () => {
  const capture = 'var digestKeyStartup = DigestKeyChannel.CaptureAndClearEnvironment();';
  assert.ok(programSource.indexOf(capture) >= 0);
  assert.ok(programSource.indexOf(capture) < programSource.indexOf('if (args.Length == 0)'));
  assert.doesNotMatch(programSource,
    /WVAC_DEFAULT_DIGEST_KEY|GetEnvironmentVariable|FromHexString/);
  assert.match(digestKeySource,
    /handleText = environment\.Read\(PipeHandleEnvironmentVariable\)/);
  assert.match(digestKeySource,
    /legacyPresent = environment\.IsPresent\(LegacyKeyEnvironmentVariable\)/);
  assert.match(digestKeySource,
    /environment\.Clear\(PipeHandleEnvironmentVariable\)[\s\S]*environment\.Clear\(LegacyKeyEnvironmentVariable\)/);
  assert.match(digestKeySource, /MaximumHandleDigits = 19/);
  assert.match(digestKeySource, /NumberStyles\.None/);
  assert.match(digestKeySource, /character is < '0' or > '9'/);
  assert.match(digestKeySource, /text\[0\] == '0'/);
  assert.match(digestKeySource, /new byte\[KeyLength\]/);
  assert.match(digestKeySource, /while \(offset < candidate\.Length\)/);
  assert.match(digestKeySource, /stream\.Read\(trailingByte\.AsSpan\(\)\) != 0/);
  assert.match(digestKeySource, /new SafeFileHandle\(inheritedHandle, ownsHandle: true\)/);
  assert.match(digestKeySource, /GetFileType[\s\S]*FileTypePipe/);
  assert.match(digestKeySource,
    /new FileStream\(safeHandle, FileAccess\.Read, bufferSize: 1, isAsync: false\)/);
  assert.match(digestKeySource, /CryptographicOperations\.ZeroMemory\(candidate\)/);
  assert.match(digestKeySource, /CryptographicOperations\.ZeroMemory\(trailingByte\)/);
  assert.doesNotMatch(digestKeySource,
    /Encoding|StreamReader|BinaryReader|ReadToEnd|FromHexString|GetString|Console\.(?:Write|Error)/);
  assert.equal(
    (programSource.match(/TryReadDigestKey\(digestKeyStartup, out var key\)/gu) ?? []).length,
    5,
  );
  assert.match(programSource,
    /DigestKeyChannel\.TryRead\(digestKeyStartup, out key\)/);
  for (const check of [
    'exact_32_bytes_then_eof', 'returned_key_zeroized',
    'short_input_rejected', 'long_input_rejected', 'read_failure_rejected',
    'invalid_handle_rejected', 'legacy_environment_rejected',
    'both_environments_rejected', 'environments_cleared',
    'binary_bounded_no_text_decode', 'virtual_source_not_production_pipe',
  ]) assert.match(digestKeySource, new RegExp(check));
  assert.match(programSource, /DigestKeyChannelSelfTests\.Run\(\)/);
});

test('operator docs expose only the anonymous binary digest-key pipe', () => {
  assert.match(readme, /anonymous binary pipe[\s\S]*WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE/iu);
  assert.doesNotMatch(readme, /\bWVAC_DEFAULT_DIGEST_KEY\b/u);
  assert.match(
    readme,
    /target-absent[\s\S]*exit 4[\s\S]*endpoint_attestation_failure[\s\S]*root_not_found/iu,
  );
  assert.match(
    readme,
    /defaults[^\n]*unchanged[^\n]*diagnostic[^\n]*(?:endpoint|audio)[^\n]*PASS/iu,
  );
});

test('capture analysis cancellation is cooperative with outer Job containment', () => {
  assert.match(
    runnerSource,
    /delegate void PcmBlockProcessor\(ReadOnlySpan<byte> pcm,\s*CancellationToken cancellationToken\)/u,
  );
  assert.match(runnerSource, /CancellationTokenSource _processorCancellation/u);
  assert.match(
    runnerSource,
    /_processor\(block\.Buffer\.AsSpan\(0, block\.Count\),\s*_processorCancellation\.Token\)/u,
  );
  assert.match(runnerSource, /CancelProcessing\(\)/u);
  assert.match(
    streamingSource,
    /Process\(ReadOnlySpan<byte> pcm, CancellationToken cancellationToken\)/u,
  );
  assert.match(streamingSource, /RunAnalysisCancellation\(\)/u);
  assert.match(streamingSource, /streaming_pipeline_analysis_cancellation_drained/u);
  assert.match(
    streamingSource,
    /RunAnalysisCancellation\(\)[\s\S]*?analysis\.Process\(pcm, cancellationToken\)[\s\S]*?OperationCanceledException/u,
  );

  assert.match(
    fixedProcessSource,
    /FixedProcessOperation\.LiveAudioTrialVerify,[\s\S]*FixedExecutable\.LiveAudio/u,
  );
  assert.match(
    fixedProcessSource,
    /LimitFlags = NativeMethods\.JobObjectLimitKillOnJobClose/u,
  );
  assert.match(nativeProcessSmokeSource, /FixedProcessOperation\.NativeSmokeCancellation/u);
  assert.match(
    nativeProcessSmokeSource,
    /!result\.ProcessMayBeAlive[\s\S]*!result\.ExitDrainUncertain/u,
  );
  assert.match(
    fixedProcessSource,
    /RunNativeSmokeCancellationWithReadySignalAsync[\s\S]*FixedProcessOperation\.NativeSmokeCancellation/u,
  );
  assert.match(nativeProcessSmokeSource, /NativeSmokeCancellationReadyLine/u);
  assert.match(
    nativeProcessSmokeSource,
    /void CancelOnReady\(ReadOnlyMemory<byte> firstLine\)[\s\S]*local\.Cancel\(\)/u,
  );
  assert.match(nativeProcessSmokeSource, /RunNativeSmokeCancellationWithReadySignalAsync/u);
  assert.match(nativeProcessSmokeSource, /WVAC_PROOF_OPERATOR_SMOKE_SENTINEL_NAME/u);
  assert.match(nativeProcessSmokeSource, /CompareObjectHandles/u);
  assert.match(nativeProcessSmokeSource, /ErrorNotSameObject\s*=\s*1656/u);
  assert.match(
    nativeProcessSmokeSource,
    /LastTerminationObservedActiveProcesses[\s\S]*?before\.ActiveProcesses > 0/u,
  );
  assert.match(
    nativeProcessSmokeSource,
    /readySignalCount == 1 &&\s*jobs\.LastTerminationObservedActiveProcesses/u,
  );
  assert.doesNotMatch(
    nativeProcessSmokeSource,
    /CancelAfter\(TimeSpan\.FromMilliseconds\(300\)\)/u,
  );
});

test('snapshot digest has a canonical privacy-safe full inventory contract', () => {
  assert.match(source,
    /"snapshot-digest" when args\.Length == 1 =>\s*RunSnapshotDigest\(digestKeyStartup\)/);
  assert.match(source, /DefaultEndpointSnapshot\.TakeStrict\(\)/);
  assert.match(source, /defaults\.IsUnchangedStrict\(\)/);
  assert.match(source, /status[^\n]*"snapshot_digest"|"snapshot_digest"/);
  assert.match(source, /defaultDigest = defaultsDigest/);
  assert.match(source, /audioInventoryDigest = inventoryDigest/);
  assert.match(source, /counts = inventory\.PublicCounts/);
  assert.match(source, /Render = _counts\[DataFlow\.Render\]\.PublicDetails/);
  assert.match(source, /Capture = _counts\[DataFlow\.Capture\]\.PublicDetails/);
  assert.match(source, /public object PublicDetails => new[\s\S]*Active,[\s\S]*Disabled,[\s\S]*NotPresent,[\s\S]*Unplugged,[\s\S]*Total/);

  assert.match(source, /CapturedFlows[\s\S]*DataFlow\.Render,[\s\S]*DataFlow\.Capture/);
  assert.match(source, /CapturedStates[\s\S]*DeviceState\.Active,[\s\S]*DeviceState\.Disabled,[\s\S]*DeviceState\.NotPresent,[\s\S]*DeviceState\.Unplugged/);
  assert.match(source, /foreach \(var flow in CapturedFlows\)[\s\S]*foreach \(var state in CapturedStates\)[\s\S]*EnumerateAudioEndPoints\(flow, state\)/);
  assert.match(source, /entries\.Add\(new AudioInventoryEntry\([\s\S]*counts\[flow\]\.Observe\(observedState\)/);
  assert.match(source, /Endpoint state changed during capture/);
  assert.match(source, /Endpoint identity is missing or duplicated/);
  assert.match(source, /PKEY_Device_DeviceDesc/);
  assert.match(source, /PKEY_DeviceInterface_FriendlyName/);
  assert.match(source, /PKEY_Device_FriendlyName/);
  assert.match(source, /SnapshotIdentityKind\.Unknown, null/);
  assert.match(source, /state == DeviceState\.NotPresent[\s\S]*NoSuchDeviceInstanceHResult/);

  assert.match(source, /WVAC_AUDIO_INVENTORY_SNAPSHOT_V1/);
  assert.match(source, /IncrementalHash\.CreateHMAC\(HashAlgorithmName\.SHA256, keyCopy\)/);
  assert.match(source, /OrderBy\(item => \(int\)item\.Flow\)[\s\S]*ThenBy\(item => \(int\)item\.State\)[\s\S]*ThenBy\(item => item\.EndpointId, StringComparer\.Ordinal\)/);
  assert.match(source, /AppendString\(hmac, entry\.EndpointId\)/);
  assert.match(source, /AppendNullableString\(hmac, entry\.Identity\.Value\)/);
  assert.match(source, /CryptographicOperations\.ZeroMemory\(keyCopy\)/);
  assert.match(source, /CryptographicOperations\.ZeroMemory\(key\)/);
  assert.match(digestKeySource,
    /Environment\.SetEnvironmentVariable\(name, null, EnvironmentVariableTarget\.Process\)/);
  assert.match(source, /catch \(Exception ex\)[\s\S]*"runtime_failure"/);

  // The public snapshot payload is deliberately constructed from digests and counts only.
  const publicSnapshotBlock = source.match(/return Emit\(ExitCode\.Success, "snapshot_digest"[\s\S]*?\n\s*}\);/)?.[0];
  assert.ok(publicSnapshotBlock);
  assert.doesNotMatch(publicSnapshotBlock, /EndpointId|FriendlyName|DeviceDescription|Identity\.Value|key/);
});

test('snapshot inventory canonical encoding is order-independent and includes unknown identities', () => {
  const appendInt32 = (parts, value) => {
    const encoded = Buffer.alloc(4);
    encoded.writeInt32LE(value);
    parts.push(encoded);
  };
  const appendString = (parts, value) => {
    const encoded = Buffer.from(value, 'utf8');
    appendInt32(parts, encoded.length);
    parts.push(encoded);
  };
  const appendNullableString = (parts, value) => {
    parts.push(Buffer.from([value === null ? 0 : 1]));
    if (value !== null) appendString(parts, value);
  };
  const ordinalCompare = (left, right) => left === right ? 0 : left < right ? -1 : 1;
  const digest = entries => {
    const parts = [];
    appendString(parts, 'WVAC_AUDIO_INVENTORY_SNAPSHOT_V1');
    appendInt32(parts, entries.length);
    const ordered = [...entries].sort((left, right) =>
      left.flow - right.flow ||
      left.state - right.state ||
      ordinalCompare(left.endpointId, right.endpointId) ||
      left.identityKind - right.identityKind ||
      ordinalCompare(left.identityValue ?? '', right.identityValue ?? ''));
    for (const entry of ordered) {
      appendInt32(parts, entry.flow);
      appendInt32(parts, entry.state);
      appendString(parts, entry.endpointId);
      appendInt32(parts, entry.identityKind);
      appendNullableString(parts, entry.identityValue);
    }
    return crypto.createHmac('sha256', Buffer.alloc(32, 0x5a))
      .update(Buffer.concat(parts))
      .digest('hex')
      .toUpperCase();
  };

  const entries = [
    { flow: 1, state: 4, endpointId: 'endpoint-a', identityKind: 0, identityValue: null },
    { flow: 0, state: 1, endpointId: 'endpoint-b', identityKind: 1, identityValue: 'Known B' },
  ];
  const expected = digest(entries);
  assert.equal(expected, '048B08146D21896D4246FF4E97676F496F5C653D48A4CD7EF0465C1AC0E0438F');
  assert.equal(digest([...entries].reverse()), expected);
  assert.notEqual(digest(entries.filter(entry => entry.identityKind !== 0)), expected);
  assert.notEqual(digest(entries.map(entry => entry.identityKind === 0
    ? { ...entry, identityKind: 1, identityValue: 'Now known' }
    : entry)), expected);
  assert.match(expected, /^[0-9A-F]{64}$/);
});

test('live harness keeps pure selftest bounded', () => {
  assert.match(source, /new byte\[checked\(frames \* EndpointSet\.BytesPerFrame\)\]/);
  assert.match(source, /SelfTests\.Run/);
  assert.match(source, /endpoint_flow_visibility = endpointFlowVisibilityPass/);
  assert.match(source, /endpointFlowVisibility\.DisabledCount == 2/);
  assert.match(source, /correlation/i);
  assert.match(source, /drop_detected/);
  assert.match(source, /insert_detected/);
});

test('live harness has fixed streaming acceptance thresholds through thirty minutes', () => {
  assert.match(programSource, /MaximumSeconds = 1_800/);
  assert.match(programSource, /parsed is >= 3 && parsed <= maximumSeconds/);
  assert.match(source, /Correlation >= 0\.999/);
  assert.match(source, /MinimumWindowCorrelation >= 0\.999/);
  assert.match(source, /MinimumWindowSnrDb >= 60/);
  assert.match(source, /Gain is >= 0\.995 and <= 1\.005/);
  assert.match(source, /SnrDb >= 60/);
  assert.match(streamingSource, /MaximumOppositeFrobeniusNorm = 0\.0001/);
  assert.match(streamingSource, /upper <= MaximumOppositeFrobeniusNorm/);
  assert.match(streamingSource, /OppositeLeakBlockFrames = EndpointSet\.SampleRate \/ 10/);
  assert.match(streamingSource, /for \(var block = 0; block < blockCount; block\+\+\)/);
  assert.match(streamingSource, /QuadratureToneLeastSquares\.Fit/);
  assert.match(streamingSource, /residualMaximum <= AssumedMaximumResidual/);
  assert.match(streamingSource, /MaximumSourceCoefficientRelativeBias/);
  assert.match(streamingSource, /CertifyAllCircularPhases/);
  assert.match(streamingSource, /for \(var cableIndex = 0; cableIndex < 2; cableIndex\+\+\)/);
  assert.match(streamingSource, /for \(var phase = 0; phase < frames; phase\+\+\)/);
  assert.match(streamingSource, /maximumLoss\[0\] <= MaximumSourceCoefficientRelativeBias/);
  assert.match(streamingSource, /maximumLoss\[1\] <= MaximumSourceCoefficientRelativeBias/);
  assert.match(streamingSource, /result\.OppositeBlockCount == 100/);
  assert.match(streamingSource, /\{ ValidBlockCount: 100, ModelValid: true \}/);
  assert.match(streamingSource, /residual\.MaximumResidualRms > residual\.AssumedResidualRms/);
  assert.match(streamingSource, /Opposite isolation requires the quadrature-tone profile/);
  assert.doesNotMatch(streamingSource, /spatial profile/);
  assert.match(streamingSource, /SearchRadiusFrames = 4/);
  assert.doesNotMatch(streamingSource, /PriorityQueue|OppositeCoarse|OppositeCandidate|MaximumOppositeLag/);
  assert.match(streamingSource, /DefaultWindowFrames = EndpointSet\.SampleRate \* 10/);
  assert.match(streamingSource, /metrics\.MaximumWindowLagDriftFrames > \(exclusive \? 1 : 2\)/);
  assert.match(streamingSource, /return lag == 0 && exact/);
  assert.match(source, /MeasureGuardSilence/);
  assert.match(source, /TailWindowFrames = EndpointSet\.SampleRate \/ 10/);
  assert.match(source, /MaximumFeedbackDelayFrames = EndpointSet\.SampleRate \/ 4/);
  assert.match(runnerSource, /tailA is \{ \} aTail && PassesTailDynamics\(aTail\)/);
  assert.match(runnerSource, /tailB is \{ \} bTail && PassesTailDynamics\(bTail\)/);
  assert.match(source, /TailGrowthThresholdDb = 6/);
  assert.match(source, /TailSlopeThresholdDbPerSecond = 6/);
  assert.match(source, /TailNondecreasingThreshold = 0\.75/);
  assert.match(source, /AmplificationDetected/);
  assert.match(source, /MaximumSelfCorrelation/);
  assert.match(source, /leading_peak = metrics\.Value\.LeadingPeak/);
  assert.match(source, /trailing_peak = metrics\.Value\.TrailingPeak/);
  assert.match(source, /tail_discontinuity_detected/);
  assert.match(source, /tail_clean_pass/);
  assert.match(source, /tail_one_lsb_pass/);
  assert.match(source, /tail_self_residual_detected/);
  assert.match(source, /tail_self_amplification_detected/);
  assert.match(source, /tail_decay_not_misclassified/);
  assert.match(source, /tail_unrelated_noise_not_misclassified/);
  assert.match(source, /tail_jitter_not_misclassified/);
  assert.match(source, /tail_single_channel_self_correlation_detected/);
  assert.match(source, /tail_insufficient_fails_closed/);
  assert.match(source, /payload_amplification_detected/);
  assert.match(signalSource, /BlockFrames = EndpointSet\.SampleRate \/ 10/);
  assert.match(signalSource, /CableABin = 97/);
  assert.match(signalSource, /CableBBin = 211/);
  assert.match(signalSource, /Amplitude = 24_000/);
  assert.match(signalSource, /0439E4856216D524A1D2365994AE38B7304B506098E9ED5DBB784FF0A22F23E2/);
  assert.match(runnerSource, /simultaneous \? SignalProfile\.QuadratureTone/);
  assert.match(runnerSource, /"real_static_2x2_common_delay_bounded_int16_v1"/);
  assert.match(runnerSource, /"nonlinear_frequency_conversion_and_fir_out_of_scope"/);
});

test('verify uses procedural playback and a bounded zeroized streaming capture engine', () => {
  assert.match(signalSource, /public static void Fill\(int cable, long startFrame, Span<byte> destination\)/);
  assert.match(runnerSource, /DeterministicSignal\.Fill\(_cable, payloadByteOffset \/ EndpointSet\.BytesPerFrame/);
  assert.doesNotMatch(runnerSource, /readonly byte\[\] _payload|MemoryStream|CopyCapturedBytes/);
  assert.match(runnerSource, /Channel\.CreateBounded<CapturedBlock>/);
  assert.match(runnerSource, /QueueItemCapacity = 1_024/);
  assert.match(runnerSource, /MaximumQueuedPcmBytes = 4 \* 1024 \* 1024/);
  assert.match(runnerSource, /MaximumQueueMetadataBytes = QueueItemCapacity \* 128L \+ 64 \* 1024/);
  assert.match(runnerSource, /MaximumConfiguredCaseRetainedPcmBytes/);
  assert.match(runnerSource, /MaximumConfiguredCaseRetainedBytes/);
  assert.match(runnerSource, /MaximumConfiguredCaseRetainedPcmBytes <= RetainedPcmLimitBytes/);
  assert.match(runnerSource, /count % EndpointSet\.BytesPerFrame != 0/);
  assert.match(runnerSource, /_queue\.Writer\.TryWrite/);
  assert.match(runnerSource, /CaptureSequenceGuard/);
  assert.match(runnerSource, /class PooledCapturePipeline/);
  assert.match(runnerSource, /interface IPcmBufferPool/);
  assert.match(runnerSource, /OutstandingBytes/);
  assert.match(runnerSource, /OutstandingItems/);
  assert.match(runnerSource, /Volatile\.Read\(ref _stopStarted\) == 0/);
  assert.match(runnerSource, /_pipeline\.CompleteAsync\(cancellationToken\)[\s\S]*?\.WaitAsync\(TimeSpan\.FromSeconds\(5\), cancellationToken\)/);
  assert.match(runnerSource, /catch \(TimeoutException\)[\s\S]*?MarkFailed\(\);[\s\S]*?throw;/);
  assert.match(runnerSource, /CryptographicOperations\.ZeroMemory\(block\.Buffer\)/);
  assert.match(runnerSource, /ArrayPool<byte>\.Shared\.Return\(buffer, clearArray: true\)/);
  assert.match(streamingSource, /RetainedPcmLimitBytes = 32L \* 1024 \* 1024/);
  assert.match(streamingSource, /_processedFrames == _expectedFrames/);
  assert.match(streamingSource, /_nextWindow == expectedWindowCount/);
  assert.match(streamingSource, /CryptographicOperations\.ZeroMemory\(_windowCapture/);
  assert.doesNotMatch(runnerSource, /File\.Write|FileStream|WaveFileWriter|Console\.Write/);
});

test('case receipts bind real monotonic duration and privacy-safe scalar evidence', () => {
  for (const field of [
    'test_case', 'mode', 'requested_seconds', 'streaming',
    'system_monotonic_clock', 'unbiased_clock',
    'system_monotonic_elapsed_seconds', 'unbiased_elapsed_seconds',
    'expected_frames', 'processed_frames', 'window_count', 'expected_window_count',
    'duration_requirement_met', 'sleep_gap_detected',
    'bounded_peak_retained_pcm_bytes', 'retained_pcm_limit_bytes',
    'configured_case_retained_pcm_upper_bound_bytes',
    'configured_queue_metadata_upper_bound_bytes',
    'configured_case_retained_upper_bound_bytes',
    'playback_complete',
    'cable_a_playback_payload_frames_supplied',
    'cable_b_playback_payload_frames_supplied',
    'cable_a_capture_processed_frames',
    'cable_b_capture_processed_frames',
    'signal_profile', 'isolation_model', 'isolation_model_exclusions',
    'opposite_coefficient_semantics',
    'tone_sample_rate_hz', 'tone_block_frames', 'tone_cable_a_bin',
    'tone_cable_b_bin', 'tone_amplitude', 'tone_lookup_sha256',
    'tone_lookup_hash_valid', 'tone_gain_1_005_headroom_valid',
    'tone_design_valid', 'tone_gram_condition_number',
    'tone_maximum_design_coherence',
    'tone_assumed_conversion_error_per_sample',
    'tone_source_coefficient_relative_bias_upper_bound',
    'tone_assumed_maximum_residual',
    'tone_assumed_residual_rms',
    'tone_residual_projection_maximum_amplification',
    'expected_opposite_block_count',
    'cable_a_opposite_blocks_evaluated',
    'cable_b_opposite_blocks_evaluated',
    'cable_a_tone_valid_blocks', 'cable_b_tone_valid_blocks',
    'cable_a_tone_model_valid', 'cable_b_tone_model_valid',
    'cable_a_tone_conversion_vector_upper_bound',
    'cable_b_tone_conversion_vector_upper_bound',
    'cable_a_tone_maximum_observed_frobenius_norm',
    'cable_b_tone_maximum_observed_frobenius_norm',
    'cable_a_tone_maximum_upper_frobenius_norm',
    'cable_b_tone_maximum_upper_frobenius_norm',
    'cable_a_tone_maximum_observed_residual',
    'cable_b_tone_maximum_observed_residual',
    'cable_a_tone_maximum_residual_rms',
    'cable_b_tone_maximum_residual_rms',
    'cable_a_tone_clipping_detected', 'cable_b_tone_clipping_detected',
    'cable_a_tone_block_length_mismatch', 'cable_b_tone_block_length_mismatch',
    'cable_a_tone_nonfinite_detected', 'cable_b_tone_nonfinite_detected',
  ]) assert.match(runnerSource, new RegExp(field));
  assert.match(runnerSource, /playbackFramesA == expectedFrames/);
  assert.match(runnerSource, /playbackFramesB == expectedFrames/);
  assert.match(runnerSource, /Stopwatch\.GetTimestamp\(\)/);
  assert.match(runnerSource, /QueryUnbiasedInterruptTime/);
  assert.match(streamingSource, /double\.IsFinite\(systemMonotonicElapsedSeconds\)/);
  assert.match(streamingSource, /systemMonotonicElapsedSeconds >= requestedSeconds/);
  assert.match(streamingSource, /unbiasedElapsedSeconds >= requestedSeconds/);
  assert.match(streamingSource, /Math\.Abs\(systemMonotonicElapsedSeconds - unbiasedElapsedSeconds\)/);
  assert.doesNotMatch(runnerSource, /run[_ ]?id|Guid\.NewGuid|UtcNow|DateTime/);
});

test('all default endpoint gates are strict and only exact endpoint-not-found is nullable', () => {
  assert.doesNotMatch(programSource, /DefaultEndpointSnapshot\.Take\(\)/);
  assert.doesNotMatch(programSource, /\.IsUnchanged\(\)/);
  assert.match(programSource, /DefaultEndpointSnapshot\.TakeStrict\(\)/g);
  assert.match(programSource, /\.IsUnchangedStrict\(\)/g);
  assert.match(runnerSource, /defaults\.IsUnchangedStrict\(\)/);
  assert.match(endpointSource, /catch \(COMException ex\) when \(ex\.HResult == EndpointNotFoundHResult\)/);
  assert.doesNotMatch(endpointSource, /!strict \|\| ex\.HResult/);
});

test('fast selftests cover streaming failure modes without claiming real proof', () => {
  for (const field of [
    'streaming_chunk_split', 'streaming_alignment_plus_two',
    'streaming_late_window_corruption_detected', 'streaming_missing_window_detected',
    'streaming_tone_clean', 'streaming_tone_bounded_conversion_noise',
    'streaming_tone_all_4800_phase_bias_certificate',
    'streaming_tone_e11_e12_e21_e22_detected',
    'streaming_tone_common_lag_frobenius_invariant',
    'streaming_tone_threshold_below_pass', 'streaming_tone_threshold_above_fail',
    'streaming_tone_conversion_ucb_crossing_fail',
    'streaming_tone_clipping_fails', 'streaming_tone_partial_block_fails',
    'streaming_tone_drop_jitter_fails',
    'streaming_tone_residual_only_model_invalid',
    'streaming_tone_clean_production_100_blocks_both',
    'streaming_tone_production_100_blocks_both',
    'streaming_tone_matrix_0005_exploit_detected',
    'streaming_tone_residual_bound_checked',
    'streaming_tone_nonlinear_frequency_conversion_out_of_scope',
    'streaming_tail_amplification_detected',
    'streaming_transient_leak_detected',
    'streaming_inactive_early_completion_detected',
    'streaming_sequence_gap_detected',
    'streaming_queue_overflow_detected', 'streaming_early_elapsed_detected',
    'streaming_pipeline_item_overflow_drained',
    'streaming_pipeline_byte_overflow_drained',
    'streaming_pipeline_writer_completion_race_drained',
    'streaming_pipeline_analysis_throw_drained',
    'streaming_pipeline_completion_first_rejected_zeroized',
    'streaming_pipeline_production_constants_drained',
    'streaming_pipeline_sequence_exact_once',
    'streaming_pipeline_buffers_zeroized',
    'streaming_retained_bound',
    'streaming_legacy_parity', 'streaming_legacy_batch_metric_parity',
    'streaming_procedural_provider_chunk_split',
    'streaming_virtual_evidence_not_real_proof',
  ]) assert.match(streamingSource, new RegExp(field));
});
