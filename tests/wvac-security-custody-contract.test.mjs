import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const root = path.resolve(import.meta.dirname, '..');
const source = (name) => fs.readFileSync(path.join(root, 'tests/live/Wvac.FirstSoundGateS2', name), 'utf8');

test('partial security custody remains separate from collection and execution authority', () => {
  const session = source('WitnessedSecurityCustodySession.cs');
  const catalog = source('WitnessedSecurityCatalog.cs');
  const program = source('Program.cs');
  assert.match(session, /class WitnessedSecurityCustodySession : IDisposable/u);
  assert.doesNotMatch(session, /IFixedProcessRunner|IFixedProcessBindingVerifier|IFixedProcessLocationResolver|ISoftwareSecurityReadbackPort|FirstSoundCandidateToken|NativeSecurityOrigin/u);
  assert.doesNotMatch(program, /WitnessedSecurityCustodySession\.PrepareCurrent/u);
  for (const unresolved of ['transitive_clr_gac_policy_and_native_image_resolution',
    'mi_bcd_native_loader_and_external_os_provider_boundary',
    'actual_child_loaded_helper_and_source_build_association',
    'independent_job_invocation_stop_and_native_origin_issuer']) assert.ok(catalog.includes(unresolved));
  const getterContract = source('SecurityGetterSourceContract.cs');
  assert.match(getterContract, /NativeCollectorConnected => false/u);
  assert.match(getterContract, /DeclaredPathsAreHeldClosure => false/u);
  const wrapper = fs.readFileSync(path.join(root, 'tests/run-first-sound-gate-s2-tests.ps1'), 'utf8');
  assert.match(wrapper, /witnessedSecurityCustodySyntheticMatrix -eq \$true/u);
  assert.match(wrapper, /securityManifestCandidateGraphSyntheticMatrix -eq \$true/u);
  assert.match(wrapper, /securityLoaderInputSyntaxSyntheticMatrix -eq \$true/u);
  assert.match(wrapper, /securityPublisherPolicyInputSyntheticMatrix -eq \$true/u);
  assert.match(wrapper, /securityDependencyClosureComplete -eq \$false/u);
  assert.match(wrapper, /nativeSecurityCollectorConnected -eq \$false/u);
});

test('publisher accounting has no host override or execution authority', () => {
  const policy = source('WitnessedSecurityPublisherPolicyInputs.cs');
  for (const claim of ['PublisherPolicyInputsAcquired', 'HostOverrideInputsAcquired', 'BindingPolicyResolved',
    'ActualLoadedSelectionVerified', 'NativeImageEligibilityVerified']) assert.ok(policy.includes(`${claim} => false`));
  assert.doesNotMatch(policy, /Assembly\.Load|Process\.Start|ConfigurationManager|File\.Read|OpenVerified|HttpClient|COMPLUS_/u);
  assert.match(source('WitnessedSecurityManifestGraph.cs'), /metadata\.AssemblyFiles\.Any\(\)/u);
  assert.match(source('WitnessedSecurityCustodySession.cs'), /publisherPolicyInputsSha256 = owner\._publisher\.Sha256/u);
});

test('held manifest candidates cannot claim CLR loaded selection or build provenance', () => {
  const graph = source('WitnessedSecurityManifestGraph.cs');
  for (const claim of ['BindingPolicyResolved', 'ActualLoadedSelectionVerified', 'NativeImageEligibilityVerified', 'SourceBuildProvenanceVerified']) {
    assert.ok(graph.includes(`${claim} => false`));
  }
  assert.doesNotMatch(graph, /Assembly\.Load|Process\.Start|COMPLUS_|ngen\.exe/u);
  const session = source('WitnessedSecurityCustodySession.cs');
  const publish = session.match(/private HeldSecurityInputs Publish\([\s\S]*?private void RequireBorrow/u)?.[0];
  assert.ok(publish);
  assert.doesNotMatch(publish, /\.Acquire\(|Directory\.Get|DirectoryInfo|OpenVerified|owner\.Hold/u);
});

test('held loader syntax cannot activate configuration or follow external inputs', () => {
  const loader = source('WitnessedSecurityLoaderInputs.cs');
  for (const claim of ['BindingPolicyResolved', 'PublisherPolicyInputsAcquired', 'HostOverrideInputsAcquired',
    'ActualLoadedSelectionVerified', 'NativeImageEligibilityVerified']) assert.ok(loader.includes(`${claim} => false`));
  assert.match(loader, /DtdProcessing = DtdProcessing\.Prohibit, XmlResolver = null/u);
  assert.doesNotMatch(loader, /Assembly\.Load|Process\.Start|ConfigurationManager|File\.Read|DirectoryInfo|OpenVerified|HttpClient|COMPLUS_/u);
  assert.match(source('WitnessedSecurityCustodySession.cs'), /loaderInputsSha256 = owner\._loader\.Sha256/u);
});

test('public security custody test uses synthetic roots and retains strict claim limits', () => {
  const program = source('Program.cs');
  const method = program.match(/private static int RunSecurityCustodySelfTest\(\)([\s\S]*?)private static int RunSelfTest/u)?.[1];
  assert.ok(method);
  assert.match(method, /RunIsolated\(\)/u);
  assert.match(method, /securityDependencyClosureComplete = false/u);
  assert.match(method, /nativeSecurityCollectorConnected = false/u);
  assert.match(method, /scope: "synthetic_temp_only"/u);
  assert.doesNotMatch(method, /PrepareCurrent|Process\.Start|CaptureNative|AudioSnapshot/u);
  const isolated = source('WitnessedSecurityCustodySelfTests.cs').split('private static string Fixture')[0];
  assert.match(isolated, /wvac-s2-synthetic-/u);
  assert.match(isolated, /finally \{ SelfTests\.DeleteSyntheticRoot/u);
});
