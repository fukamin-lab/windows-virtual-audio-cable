import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const sourceUrl = new URL(
  "./live/Wvac.ProofOperator/DisposableTpmNvProbeV1.cs",
  import.meta.url,
);
const selftestUrl = new URL(
  "./live/Wvac.ProofOperator/DisposableTpmNvProbeV1SelfTests.cs",
  import.meta.url,
);
const approvalPacketUrl = new URL(
  "./live/Wvac.ProofOperator/DisposableTpmNvProbeApprovalPacketV1.cs",
  import.meta.url,
);
const executionHostUrl = new URL(
  "./live/Wvac.ProofOperator/DisposableTpmNvProbeExecutionHostV1.cs",
  import.meta.url,
);
const programUrl = new URL(
  "./live/Wvac.ProofOperator/Program.cs",
  import.meta.url,
);
const commandHostUrl = new URL(
  "./live/Wvac.ProofOperator/CommandLineHost.cs",
  import.meta.url,
);
const decisionUrl = new URL(
  "../docs/WVAC_TPM_NV_DISPOSABLE_PROBE_DECISION_V1.md",
  import.meta.url,
);

test("disposable probe is fixed, run-owned, and bounded by a durable lifecycle", async () => {
  const source = await readFile(sourceUrl, "utf8");

  assert.match(source, /WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_REQUEST_V1/);
  assert.match(source, /FixedTpmNvPolicyV1\.ProbeIndex/);
  assert.match(source, /Prepared/);
  assert.match(source, /DefineStarted/);
  assert.match(source, /BaselineRecorded/);
  assert.match(source, /AdvanceStarted/);
  assert.match(source, /OldLedgerRejected/);
  assert.match(source, /UndefineStarted/);
  assert.match(source, /AbsenceConfirmed/);
  assert.match(source, /ResidualIncident/);
  assert.match(source, /MaximumIncrementCount\s*=\s*2/);
  assert.match(source, /IFixedTpmNvProbeLedgerV1/);
  assert.match(source, /DisposableTpmNvProbeCapabilityV1/);
  assert.match(source, /TryConsume/);
  assert.match(source, /WindowsTbsFixedTpmNvProbeCommandChannelV1/);
  assert.match(source, /SourceCommit/);
  assert.match(source, /SourceTree/);
  assert.match(source, /MachineBindingSha256/);
  assert.match(source, /ExecutorBindingSha256/);
  assert.match(source, /CapabilityContractSha256/);
  assert.match(source, /ExpectedStateSha256/);
  assert.match(source, /ApprovedPlanSha256/);
});

test("probe coordinator fixes no-retry cleanup and stale-ledger rejection", async () => {
  const selftests = await readFile(selftestUrl, "utf8");

  for (const evidence of [
    "SuccessfulProbeCleansUpAndRejectsOldLedger",
    "ApprovalPacketIsReadOnlyAndBindsStableRuntimeIdentity",
    "BareHandlePacketRequiresCapabilityAbsenceProof",
    "UnstableRuntimeIdentityRejectsPacketWithoutWriting",
    "WrongMachineRejectsBeforeLedgerOrSubmit",
    "WrongExecutorRejectsBeforeLedgerOrSubmit",
    "WrongRuntimeSourceRejectsBeforeLedgerOrSubmit",
    "StaleStateRejectsBeforeLedgerOrSubmit",
    "WrongCapabilityContractRejectsBeforeLedgerOrSubmit",
    "RuntimeIdentityDriftImmediatelyBeforeSubmitDoesNotSubmit",
    "ReusedRunIdRejectsASecondPacket",
    "DefineCrashResumesWithoutSecondDefine",
    "InitializeCrashResumesWithoutThirdIncrement",
    "AdvanceCrashResumesWithoutThirdIncrement",
    "FirstFailureStopsForwardAndCleansUp",
    "UndefineAmbiguityDoesNotRetry",
    "ForeignIndexIsNeverUndefined",
    "WrongAuthorizationDoesNotRetry",
    "StalePlanIsRejectedBeforeMutation",
    "RestoredOldLedgerIsRejected",
    "RestoredLedgerBeforeAdvanceDoesNotIncrementAgain",
    "RestoredLedgerBeforeInitializeDoesNotIncrementAgain",
    "LeaseLossDoesNotSubmit",
    "WrongOperationCapabilityDoesNotSubmit",
    "CompletedLedgerRestoreCannotSubmitAgain",
    "CompletedCleanupRestoreCannotUndefineForeignRedefinition",
    "PartialKnownOperationClaimNeverRetriesAndStillCloses",
  ]) {
    assert.match(selftests, new RegExp(evidence));
  }
});

test("R4 V1 hosts remain source-only and are not dispatched by the product Program", async () => {
  const [program, commandHost, approvalPacket, executionHost] = await Promise.all([
    readFile(programUrl, "utf8"),
    readFile(commandHostUrl, "utf8"),
    readFile(approvalPacketUrl, "utf8"),
    readFile(executionHostUrl, "utf8"),
  ]);

  assert.doesNotMatch(program, /DisposableTpmNvProbeExecutionHostV1\.RunAsync/);
  assert.doesNotMatch(program, /DisposableTpmNvProbeApprovalPacketHostV1\.RunAsync/);
  assert.match(
    executionHost,
    /execute-disposable-tpm-nv-probe-approved/,
  );
  assert.match(executionHost, /--approval-packet-stdin/);
  assert.match(executionHost, /DisposableTpmNvProbeApprovalPacketV1\s*\.ParseForExecution/);
  assert.match(executionHost, /RequireAdministrator/);
  assert.match(executionHost, /DisposableTpmNvProbeCoordinatorV1\.ExecuteWithEvidence/);
  assert.match(executionHost, /result\.History/);
  assert.match(executionHost, /return executionStarted \? 6 : 4/);
  assert.doesNotMatch(program, /cleanup-disposable-tpm-nv-probe/);
  assert.doesNotMatch(commandHost, /cleanup-disposable-tpm-nv-probe/);
  assert.doesNotMatch(executionHost, /cleanup-disposable-tpm-nv-probe/);
  assert.match(approvalPacket, /prepare-disposable-tpm-nv-probe-approval/);
  assert.match(approvalPacket, /packetGenerationMutatedSystem/);
  assert.match(approvalPacket, /packetGenerationTpmMutationSubmitCount/);
  assert.match(approvalPacket, /NV_ReadPublic/);
  assert.match(approvalPacket, /ReadProbeHandleCapability/);
  assert.match(
    approvalPacket,
    /readOnlyTpmCommandSubmitCount"\]\s*=\s*2/,
  );
  assert.match(
    approvalPacket,
    /GetCapability TPM_CAP_HANDLES exact probe index count 1/,
  );
  assert.doesNotMatch(
    approvalPacket,
    /NV_Read only when the exact counter is present/,
  );
  assert.match(approvalPacket, /failureStage/);
  assert.match(
    approvalPacket,
    /WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_FAILURE_V2/,
  );
  assert.match(approvalPacket, /observedState/);
  assert.match(approvalPacket, /fixedTpmStatus/);
  assert.match(approvalPacket, /tbsResult/);
  assert.match(approvalPacket, /tpmResponseCode/);
  assert.match(approvalPacket, /identityMismatchComponent/);
  assert.match(approvalPacket, /readOnlyTpmCommandSubmitCount/);
  assert.match(approvalPacket, /productionAuthority.*Unavailable/s);
  assert.match(approvalPacket, /ParseForExecution/);
});

test("frozen V1 decision archive preserves risk and revokes execution", async () => {
  const decision = await readFile(decisionUrl, "utf8");

  assert.match(decision, /0x018ECDB7/);
  assert.match(decision, /define.*1/i);
  assert.match(decision, /increment.*2/i);
  assert.match(decision, /undefine.*1/i);
  assert.match(decision, /largest counter history/i);
  assert.match(decision, /完全なrollbackではない/);
  assert.match(decision, /production.*0x01B3D20F/is);
  assert.match(decision, /production.*Unavailable/is);
  assert.match(decision, /ALL_LIVE_AUTHORIZATION_REVOKED/);
  assert.match(decision, /standing\s+authorization.*revoked/is);
  assert.match(decision, /R4_FROZEN_RESIDUAL_INCIDENT/);
  assert.match(decision, /Do not retry.*inspect.*clean.*undefine/is);
  assert.match(decision, /not retroactive ownership proof/i);
  assert.doesNotMatch(
    decision,
    /prepare-disposable-tpm-nv-probe-approval|execute-disposable-tpm-nv-probe-approved/,
  );
  assert.doesNotMatch(decision, /```powershell/);
  assert.match(decision, /NOT_PROVEN/);
});
