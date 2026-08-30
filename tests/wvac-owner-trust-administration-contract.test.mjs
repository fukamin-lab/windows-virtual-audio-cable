import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const administration = await readFile(
  new URL(
    "./live/Wvac.ProofOperator/OwnerTrustAdministrationV1.cs",
    import.meta.url,
  ),
  "utf8",
);
const selftests = await readFile(
  new URL(
    "./live/Wvac.ProofOperator/OwnerTrustAdministrationV1SelfTests.cs",
    import.meta.url,
  ),
  "utf8",
);
const inspection = await readFile(
  new URL(
    "./live/Wvac.ProofOperator/OwnerTrustProductionInspectionV1.cs",
    import.meta.url,
  ),
  "utf8",
);
const program = await readFile(
  new URL("./live/Wvac.ProofOperator/Program.cs", import.meta.url),
  "utf8",
);
const commandLineHost = await readFile(
  new URL("./live/Wvac.ProofOperator/CommandLineHost.cs", import.meta.url),
  "utf8",
);
const selftestRunner = await readFile(
  new URL("./live/Wvac.ProofOperator/SelfTests.cs", import.meta.url),
  "utf8",
);

test("owner trust preparation fixes the TPM-backed non-exportable P-256 boundary", () => {
  assert.match(administration, /Microsoft Platform Crypto Provider/);
  assert.match(administration, /CngAlgorithm\.ECDsaP256/);
  assert.match(administration, /CngExportPolicies\.None/);
  assert.match(administration, /CngKeyUsages\.Signing/);
  assert.match(administration, /\["keyUsage"\]\s*=\s*"signing-only"/);
  assert.match(administration, /\["machineKey"\]\s*=\s*false/);
  assert.match(administration, /CngKeyOpenOptions\.UserKey/);
  assert.match(administration, /IOwnerTrustRetirementAnchorV1/);
  assert.match(administration, /AdvanceRetirementEpoch/);
  assert.match(administration, /RecordPreparedTransition/);
  assert.match(administration, /ProductionOwnerTrustPreparationV1/);
  assert.match(administration, /MutatesSystem:\s*false/);
  assert.match(inspection, /ProductionOwnerTrustReadOnlyInspectorV1/);
  assert.match(inspection, /ProductionOwnerTrustDryRunV1/);
  assert.match(inspection, /OwnerTrustReadOnlyPathProbeV1/);
  assert.match(inspection, /File\.GetAttributes/);
  assert.match(inspection, /FileNotFoundException/);
  assert.doesNotMatch(inspection, /File\.Exists\(|Directory\.Exists\(/);
  assert.match(inspection, /FileAccess\.Read/);
  assert.doesNotMatch(inspection, /FileAccess\.Write|CngKey\.Create|\.Delete\(\)/);
});

test("production surface remains read-only while synthetic providers prove mutation ordering", () => {
  assert.match(administration, /OwnerTrustProvisioningCoordinatorV1/);
  assert.match(administration, /OwnerTrustSigningServiceV1/);
  assert.match(selftests, /InitialProvisioning/);
  assert.match(selftests, /DestroyAndReprovision/);
  assert.match(selftests, /ActiveLease/);
  assert.match(selftests, /ConsumedClaim/);
  assert.match(selftests, /ProductionRun/);
  assert.match(selftests, /Crash/);
  assert.match(selftests, /InjectTrustDocumentDriftOnAcquire/);
  assert.match(selftests, /InjectEpochDriftOnAcquire/);
  assert.match(selftests, /AdmissionRecomputesLiveP256KeyDigest/);
  assert.match(selftests, /LaggingLedgerAndForeignCompletionAreRejected/);
  assert.match(selftests, /RetiredOrCurrentRootIdRejectedBeforeMutation/);
  assert.match(selftests, /RestoredOldTrust/);
  assert.match(selftestRunner, /OwnerTrustAdministrationV1SelfTests\.Run\(\)/);
  assert.doesNotMatch(program, /owner-trust-(?:execute|provision|destroy|sign)/i);
  assert.doesNotMatch(commandLineHost, /owner-trust-(?:execute|provision|destroy|sign)/i);
});
