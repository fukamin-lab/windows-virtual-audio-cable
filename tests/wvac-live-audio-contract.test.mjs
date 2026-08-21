import test from 'node:test';
import assert from 'node:assert/strict';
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
