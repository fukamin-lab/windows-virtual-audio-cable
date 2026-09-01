import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const strategyUrl = new URL(
  "../docs/WVAC_OWNER_TRUST_STRATEGY_V2.md",
  import.meta.url,
);
const relayUrl = new URL("../RELAY_IMPLEMENTATION_PLAN.md", import.meta.url);
const programUrl = new URL(
  "./live/Wvac.ProofOperator/Program.cs",
  import.meta.url,
);
const profilesUrl = new URL(
  "./live/Wvac.ProofOperator/OwnerApprovalSecurityProfilesV2.cs",
  import.meta.url,
);
const protocolUrl = new URL(
  "./live/Wvac.ProofOperator/FutureTpmNvRecoveryProtocolV2.cs",
  import.meta.url,
);
const selftestsUrl = new URL(
  "./live/Wvac.ProofOperator/FutureTpmNvRecoveryProtocolV2SelfTests.cs",
  import.meta.url,
);

test("strategy removes R4 from the WVAC core critical path and compares three routes", async () => {
  const [strategy, relay] = await Promise.all([
    readFile(strategyUrl, "utf8"),
    readFile(relayUrl, "utf8"),
  ]);

  assert.match(strategy, /R4／raw TPM NVはWVAC製品完成のcritical pathではない/u);
  assert.match(strategy, /A\. raw TPM NVをrecoverable V2へ再設計/u);
  assert.match(strategy, /B\. Windows managed cryptoでraw NVを避ける/u);
  assert.match(strategy, /C\. R4をisolated hardeningへ延期/u);
  assert.match(strategy, /推奨はB＋C/u);
  assert.match(strategy, /fullVolumeOrImageRollbackResistance=false/u);
  assert.match(strategy, /ownershipを遡及(?:証明|推定)しない/u);
  assert.match(strategy, /retry、追加inspect、manual cleanup、undefine/u);
  assert.match(relay, /R4 PASSをproduction proof全体の前提にした依存は廃止/u);
  assert.match(relay, /RecordAssetInvariantAbort/u);
  assert.match(relay, /First Sound source-validation/u);
});

test("security profiles are distinct, explicit, and production-disabled", async () => {
  const [profiles, program] = await Promise.all([
    readFile(profilesUrl, "utf8"),
    readFile(programUrl, "utf8"),
  ]);

  assert.match(profiles, /OwnerApprovalSecurityProfileKindV2/u);
  assert.match(profiles, /ManagedLocal/u);
  assert.match(profiles, /RawTpmNvResearch/u);
  assert.match(profiles, /ProtectedLocalStateOnly/u);
  assert.match(profiles, /HardwareMonotonicResearchOnly/u);
  assert.match(profiles, /ClaimsFullVolumeOrImageRollbackResistance:\s*false/gu);
  assert.match(profiles, /ProductionEnabled:\s*false/gu);
  assert.match(program, /RequireProductionUnavailable/u);
  assert.match(program, /UnavailableOwnerTrustAdmissionSourceV1\.Instance/u);
  assert.doesNotMatch(program, /DisposableTpmNvProbeApprovalPacketHostV1\.RunAsync/u);
  assert.doesNotMatch(program, /DisposableTpmNvProbeExecutionHostV1\.RunAsync/u);
});

test("future raw NV model separates outcomes, ownership, reconciliation, and recovery", async () => {
  const [protocol, selftests] = await Promise.all([
    readFile(protocolUrl, "utf8"),
    readFile(selftestsUrl, "utf8"),
  ]);

  for (const contract of [
    "WVAC_TPM_NV_MUTATION_INTENT_V2",
    "WVAC_TPM_NV_MUTATION_OUTCOME_V2",
    "WVAC_TPM_NV_RUN_OWNERSHIP_PROOF_V2",
    "ExplicitRejected",
    "OutcomeUnknown",
    "ExactRunOwned",
    "PresentWithoutRunOwnership",
    "RecoveryApprovalRequired",
    "ApprovedRecoverySurface",
    "TryConsumeCreateNew",
    "CreatedDurably",
    "AlreadyConsumed",
    "LegacyV1ResidualIncident",
  ]) {
    assert.match(protocol, new RegExp(contract));
  }

  for (const fault of [
    "MissingResponseIsOutcomeUnknown",
    "KnownResponseCannotBeDowngradedToOutcomeUnknown",
    "ExplicitTpmRejectionNeverAuthorizesRecovery",
    "PreSubmitRejectionCannotAuthorizeExistingIndex",
    "PresentAfterLostResponseRequiresRunOwnership",
    "MatchingFixedPublicAreaWithoutMarkerIsNotOwnership",
    "ExactOwnershipStillRequiresRecoveryApproval",
    "ExactApprovedRecoverySurfaceIsBoundOnce",
    "RecoveryCapabilityConsumptionOutcomeUnknownFreezes",
    "ResponseReceivedButNotDurableFreezes",
    "InterruptedReconciliationFreezes",
    "LegacyV1ResidualCannotBeAdopted",
  ]) {
    assert.match(selftests, new RegExp(fault));
  }
});
