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
  assert.match(source, /WVAC_DEFAULT_DIGEST_KEY/);
  assert.match(source, /CryptographicOperations\.ZeroMemory\(key\)/);
  assert.match(source, /defaults_unchanged/);
  assert.match(source, /DefaultEndpointChanged,\s*"defaults_changed"/);
  assert.doesNotMatch(source, /WasapiLoopbackCapture/);
  assert.doesNotMatch(source, /SetDefaultEndpoint|IPolicyConfig/);
  assert.doesNotMatch(source, /File\.Write|FileStream|WaveFileWriter|HttpClient|TcpClient|UdpClient|Socket/);
  assert.doesNotMatch(source, /Console\.WriteLine\([^)]*(?:ID|FriendlyName)/);
});

test('snapshot digest has a canonical privacy-safe full inventory contract', () => {
  assert.match(source, /"snapshot-digest" when args\.Length == 1 => RunSnapshotDigest\(\)/);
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
  assert.match(source, /Environment\.SetEnvironmentVariable\("WVAC_DEFAULT_DIGEST_KEY", null\)/);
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

test('live harness has fixed acceptance thresholds and bounded duration', () => {
  assert.match(source, /MaximumSeconds = 300/);
  assert.match(source, /Correlation >= 0\.999/);
  assert.match(source, /MinimumWindowCorrelation >= 0\.999/);
  assert.match(source, /MinimumWindowSnrDb >= 60/);
  assert.match(source, /Gain is >= 0\.995 and <= 1\.005/);
  assert.match(source, /SnrDb >= 60/);
  assert.match(source, /Math\.Abs\(mixA\.Opposite\) <= 0\.0001/);
  assert.match(source, /MeasureGuardSilence/);
  assert.match(source, /MeasureTailDynamics/);
  assert.match(source, /TailWindowFrames = EndpointSet\.SampleRate \/ 10/);
  assert.match(source, /MaximumFeedbackDelayFrames = EndpointSet\.SampleRate \/ 4/);
  assert.match(source, /tailA is null \|\| PassesTailDynamics\(tailA\.Value\)/);
  assert.match(source, /tailB is null \|\| PassesTailDynamics\(tailB\.Value\)/);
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
});
