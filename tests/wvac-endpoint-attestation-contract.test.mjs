import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const live = path.join(root, 'tests', 'live', 'Wvac.LiveAudio');
const pure = fs.readFileSync(path.join(live, 'EndpointAttestation.cs'), 'utf8');
const windows = fs.readFileSync(
  path.join(live, 'WindowsEndpointAttestationCollector.cs'), 'utf8');
const program = fs.readFileSync(path.join(live, 'Program.cs'), 'utf8');
const runner = fs.readFileSync(path.join(live, 'LiveAudioRunner.cs'), 'utf8');
const endpoints = fs.readFileSync(path.join(live, 'EndpointSet.cs'), 'utf8');
const targetAbsentSmoke = fs.readFileSync(
  path.join(live, 'TargetAbsentAttestorSmoke.cs'), 'utf8');
const digestKeyChannel = fs.readFileSync(
  path.join(live, 'DigestKeyChannel.cs'), 'utf8');

test('attestation selector is exact, bounded, private stdin only', () => {
  assert.match(pure, /WVAC_ENDPOINT_ATTESTATION_SELECTOR_V1/);
  assert.match(pure, /MaximumInputBytes = 2 \* 1024/);
  assert.match(pure, /new byte\[MaximumInputBytes \+ 1\]/);
  assert.match(pure, /Console\.OpenStandardInput\(\)/);
  assert.match(pure, /CryptographicOperations\.ZeroMemory\(buffer\)/);
  assert.match(pure, /values\.Count != 4/);
  for (const field of ['schema', 'runId', 'deviceInstanceId', 'publishedInf']) {
    assert.match(pure, new RegExp(`TryGetValue\\("${field}"`));
  }
  assert.match(pure, /values\.TryAdd\(property\.Name/);
  assert.match(pure, /\[0-9a-f\].*4\[0-9a-f\].*\[89ab\]/s);
  assert.match(pure, /ROOT\\\\FUKAMINVIRTUALAUDIOCABLE\\\\WVAC_/);
  assert.match(pure, /\^oem\(\?:0\|\[1-9\]\[0-9\]\{0,9\}\)\\\\\.inf\$/);
  assert.match(program, /"probe-attested" when args is \[_, "--selector-stdin"\]/);
  assert.match(program, /if \(selectorFromStdin && requestedCase == "all"\)/);
  assert.doesNotMatch(program, /GetEnvironmentVariable\([^)]*(?:SELECTOR|RUN_ID|DEVICE)/i);
  assert.doesNotMatch(program, /--(?:run-id|device-instance|published-inf)/i);
});

test('root identity uses strict bounded CfgMgr32 readback', () => {
  for (const api of [
    'CM_Locate_DevNodeW', 'CM_Get_Device_ID_Size', 'CM_Get_Device_IDW',
    'CM_Get_DevNode_Status', 'CM_Get_DevNode_PropertyW',
  ]) assert.match(windows, new RegExp(api));
  assert.match(windows, /MaximumPropertyBytes = 64 \* 1024/);
  assert.match(windows, /query != CrBufferSmall/);
  assert.match(windows, /fill != CrSuccess \|\| returnedSize != size/);
  assert.match(windows, /DevPropTypeStringList/);
  assert.match(windows, /EndsWith\("\\0\\0"/);
  assert.match(windows, /DevPropTypeGuid && bytes\.Length == 16/);
  assert.match(windows, /CrNoSuchDeviceNode = 0x0000000d/);
  assert.match(windows,
    /CrNoSuchDeviceNode => AttestationFailureReason\.RootNotFound/);
  assert.match(windows, /_ => AttestationFailureReason\.RootQueryFailure/);
  assert.match(windows, /failure = ClassifyLocateResult\(locateResult\)/);
  assert.doesNotMatch(windows,
    /if \(locateResult != CrSuccess\)[\s\S]{0,160}RootNotFound/);
  assert.match(pure, /DnStarted = 0x00000008/);
  assert.match(pure, /DnHasProblem = 0x00000400/);
  for (const literal of [
    'Root\\\\FukaminVirtualAudioCable', 'MEDIA', 'wvac', 'Fukamin Lab',
  ]) assert.ok(pure.includes(literal));
  assert.match(pure, /OrdinalIgnoreCase\.Equals\(root\.DeviceInstanceId/);
  assert.match(pure, /OrdinalIgnoreCase\.Equals\(root\.DriverInfPath\.Value/);
  assert.match(pure, /Ordinal\.Equals\(root\.ProviderName\.Value/);
});

test('all-state endpoint selection is container-bound and fail-closed', () => {
  assert.match(windows, /foreach \(var flow in new\[\] \{ DataFlow\.Render, DataFlow\.Capture \}\)/);
  assert.match(windows, /EnumerateAudioEndPoints\(flow, DeviceState\.All\)/);
  assert.match(pure, /inventory\.Any\(endpoint => !endpoint\.EndpointContainerId\.Present\)/);
  assert.match(pure, /inventory\.Any\(endpoint => !endpoint\.EndpointContainerId\.TypeExact\)/);
  assert.match(pure, /targets\.Length != EndpointAttestationContract\.Roles\.Count/);
  assert.match(pure, /activeCount != targets\.Length/);
  assert.match(pure, /StringComparer\.OrdinalIgnoreCase\).*EndpointId/s);
  assert.doesNotMatch(windows, /endpoint\.DataFlow|filter\.DataFlow/);
});

test('topology attestation binds connected filter properties and exact roles', () => {
  assert.match(windows, /topology\.ConnectorCount/);
  assert.match(windows, /topology\.GetConnector\(0\)/);
  assert.match(windows, /endpointConnector\.IsConnected/);
  assert.match(windows, /opaqueConnectedDeviceId = endpointConnector\.ConnectedToDeviceId/);
  assert.match(windows, /enumerator\.GetDevice\(opaqueConnectedDeviceId\)/);
  assert.match(windows, /connectedConnector = endpointConnector\.ConnectedTo/);
  assert.match(windows, /connectedConnector\.Part\.GetSubType/);
  for (const key of [
    '8C7ED206-3F8A-4827-B3AB-AE9E1FAEFC6C',
    '026E516E-B814-414B-83CD-856D6FEF4822',
    '78C34FC8-104A-4ACA-9EA4-524D52996E57',
    '6994AD04-93EF-11D0-A3CC-00A0C9223196',
  ]) assert.match(windows + pure, new RegExp(key));
  for (const reference of [
    'TopologyCableAPlayback', 'TopologyCableARecording',
    'TopologyCableBPlayback', 'TopologyCableBRecording',
  ]) assert.match(pure, new RegExp(reference));
  assert.match(pure, /DFF21FE3-F70F-11D0-B917-00A0C9223196/);
  assert.match(pure, /DFF21BE1-F70F-11D0-B917-00A0C9223196/);
  assert.doesNotMatch(windows, /\.InstanceId|DeviceTopology\.DeviceId|ControllerDeviceId|InterfaceKey/);
});

test('attested verify holds exact devices and fails on any bracketed churn', () => {
  assert.match(windows, /RegisterEndpointNotificationCallback\(notifications\)/);
  assert.ok(windows.indexOf('RegisterEndpointNotificationCallback(notifications)') <
    windows.indexOf('EnumerateAudioEndPoints(flow, DeviceState.All)'));
  assert.match(windows, /RootSnapshotsEqual\(firstRoot, secondRoot\)/);
  assert.match(windows, /notifications\.Epoch != startEpoch/);
  assert.match(windows, /EndpointSet\.FromAttested\(devices\)/);
  assert.match(program, /LiveAudioRunner\.RunAsync\(lease\.Endpoints/);
  assert.match(program, /lease\.Revalidate/);
  assert.match(runner, /endpointAttestationGuard.*!endpointAttestationGuard\(\)/s);
  assert.match(runner, /endpoint_attestation_stable = false/);
  assert.match(windows, /UnregisterEndpointNotificationCallback\(_notifications\)/);
  assert.match(windows, /CryptographicOperations\.ZeroMemory\(_key\)/);
  assert.match(windows, /currentEvaluation = evaluation \?\?/);
  assert.match(windows, /new EndpointAttestationOutcome\(currentEvaluation, false/);
  assert.match(endpoints, /internal static EndpointSet FromAttested/);
  assert.match(program,
    /RunAttestedProbe\(digestKeyStartup\)/);
  assert.match(program,
    /RunAttestedVerifyCoreAsync\([\s\S]*digestKeyStartup\)/);
  assert.match(program,
    /TryReadDigestKey\(digestKeyStartup, out var key\)/);
  assert.match(digestKeyChannel, /WVAC_DEFAULT_DIGEST_KEY_PIPE_HANDLE/);
  assert.doesNotMatch(program, /WVAC_DEFAULT_DIGEST_KEY|FromHexString/);
});

test('public evidence is fixed and raw identities stay behind HMAC', () => {
  const publicBlock = pure.match(
    /public static object CreatePublicDetails[\s\S]*?\n\s*};/)?.[0];
  assert.ok(publicBlock);
  for (const field of [
    'schema', 'attested', 'root_contract_matched', 'target_endpoint_count',
    'active_target_endpoint_count', 'container_binding_matched',
    'runtime_topology_contract_matched', 'policy_format_volume_matched',
    'identity_stable', 'evidence_hmac_sha256', 'failure_reason',
  ]) assert.match(publicBlock, new RegExp(field));
  assert.doesNotMatch(publicBlock,
    /RunId|DeviceInstanceId|PublishedInf|EndpointId|FilterId|ContainerId|ReferenceString/);
  assert.match(pure, /WVAC_ENDPOINT_ATTESTATION_ENVELOPE_V1/);
  assert.match(pure, /EndpointAttestationEvidenceStage/);
  assert.match(pure, /identityStable \? 1 : 0/);
  assert.match(pure, /rootSnapshotsEqual \? 1 : 0/);
  assert.match(pure, /notificationEpochUnchanged \? 1 : 0/);
  assert.match(pure, /CreateIdentityHmac/);
  assert.match(pure, /CryptographicOperations\.ZeroMemory\(digest\)/);
  assert.match(pure, /public override string ToString\(\) => nameof\(EndpointAttestationSelector\)/);
  assert.match(pure, /public override string ToString\(\) => nameof\(EndpointAttestationSnapshot\)/);
  assert.doesNotMatch(pure + windows, /Console\.(?:Write|WriteLine)/);
});

test('pure selftest fixes malformed, identity, topology, churn, and privacy cases', () => {
  const required = [
    'selector_malformed_rejected', 'selector_oversize_rejected',
    'selector_derived_mismatch_rejected', 'selector_oem_mismatch_rejected',
    'root_wrong_hardware_id_rejected', 'root_wrong_type_rejected',
    'root_not_started_rejected', 'root_problem_rejected',
    'root_wrong_provider_rejected', 'root_wrong_service_rejected',
    'root_wrong_inf_rejected', 'root_empty_container_rejected',
    'three_endpoints_rejected', 'baseline_four_active_pass', 'five_endpoints_rejected',
    'nonactive_target_rejected', 'same_name_decoy_other_container_ignored',
    'unreadable_endpoint_container_rejected',
    'duplicate_endpoint_rejected', 'duplicate_filter_rejected',
    'duplicate_reference_rejected', 'bad_topology_rejected', 'bad_subtype_rejected',
    'bad_policy_rejected', 'bad_format_rejected', 'churn_identity_digest_changed',
    'identity_failure_envelope_bound', 'hmac_deterministic', 'hmac_privacy',
  ];
  for (const name of required) assert.match(pure, new RegExp(name));
  assert.match(program, /EndpointAttestationSelfTests\.Run\(\)/);
});

test('target-absent attestor smoke owns its fixed selector and can never pass', () => {
  const programStart = program.indexOf('private static int RunTargetAbsentAttestorSmoke()');
  const programEnd = program.indexOf('private static int RunProbe()', programStart);
  assert.ok(programStart >= 0 && programEnd > programStart);
  const programBlock = program.slice(programStart, programEnd);
  assert.match(
    program,
    /"target-absent-attestor-smoke" when args\.Length == 1 =>\s*RunTargetAbsentAttestorSmoke\(\)/,
  );
  assert.match(pure, /TargetAbsentSmokeRunId = "12345678-1234-4abc-8def-1234567890ab"/);
  assert.match(pure, /TargetAbsentSmokePublishedInf = "oem42\.inf"/);
  assert.match(pure, /CreateTargetAbsentSmokeSelector\(\)/);
  assert.match(pure, /DeriveDeviceInstanceId\(TargetAbsentSmokeRunId\)/);
  assert.equal(
    (targetAbsentSmoke.match(/WindowsEndpointAttestationCollector\.TryOpen\(/gu) ?? []).length,
    1,
  );
  assert.doesNotMatch(targetAbsentSmoke, /\.Revalidate\(|LiveAudioRunner|\.Start\(|StartRecording|\.Play\(/u);
  assert.doesNotMatch(targetAbsentSmoke, /Console\.(?:Write|WriteLine)|Environment\.|OpenStandardInput/u);
  assert.doesNotMatch(
    programBlock,
    /TryReadDigestKey|TryReadFromStandardInput|OpenStandardInput|GetEnvironmentVariable/u,
  );
  assert.doesNotMatch(program, /target-absent-attestor-smoke[^\n]*(?:--selector|--run-id|--device|--published)/u);
  assert.match(program, /RandomNumberGenerator\.GetBytes\(32\)/);
  assert.match(program, /CryptographicOperations\.ZeroMemory\(key\)/);
  assert.match(targetAbsentSmoke, /unchanged \? ExitCode\.PrerequisiteFailure/);
  assert.match(targetAbsentSmoke, /"endpoint_attestation_failure"/);
  assert.match(targetAbsentSmoke, /AttestationFailureReason\.RootNotFound/);
  for (const check of [
    'fixed_selector_root_not_found', 'unexpected_presence_fails_closed',
    'ambiguity_fails_closed', 'drift_fails_closed', 'defaults_drift_fails_closed',
    'raw_cli_wire_direct_details', 'locate_no_such_devnode_maps_root_not_found',
    'locate_other_configret_maps_root_query_failure', 'locate_success_maps_none',
    'collector_called_once', 'no_audio_started', 'virtual_evidence_not_machine_smoke',
  ]) assert.match(targetAbsentSmoke, new RegExp(check));
  assert.match(targetAbsentSmoke,
    /ClassifyLocateResult\(0x0000000d\)[\s\S]*RootNotFound/);
  assert.match(targetAbsentSmoke,
    /ClassifyLocateResult\(0x00000033\)[\s\S]*RootQueryFailure/);
  assert.match(program,
    /Console\.WriteLine\(SerializePublicWire\(status, defaultsUnchanged, details\)\)/);
  assert.match(targetAbsentSmoke,
    /Program\.SerializePublicWire\([\s\S]*absent\.PublicDetails\)/);
  assert.match(targetAbsentSmoke,
    /\"details\\\":\{\" \+\s*\"\\\"schema\\\":\\\"WVAC_ENDPOINT_ATTESTATION_V1/);
  assert.doesNotMatch(targetAbsentSmoke,
    /\"details\\\":\{\" \+\s*\"\\\"endpoint_attestation\\\"/);
  assert.match(program, /TargetAbsentAttestorSmokeSelfTests\.Run\(\)/);
});
