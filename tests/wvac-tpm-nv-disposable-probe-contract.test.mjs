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
  assert.match(source, /ExpectedStateSha256/);
  assert.match(source, /ApprovedPlanSha256/);
});

test("probe coordinator fixes no-retry cleanup and stale-ledger rejection", async () => {
  const selftests = await readFile(selftestUrl, "utf8");

  for (const evidence of [
    "SuccessfulProbeCleansUpAndRejectsOldLedger",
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

test("R3 does not publish a self-authorizing TPM mutation command", async () => {
  const [program, commandHost] = await Promise.all([
    readFile(programUrl, "utf8"),
    readFile(commandHostUrl, "utf8"),
  ]);

  for (const source of [program, commandHost]) {
    assert.doesNotMatch(source, /owner-trust-(?:nv-)?probe-(?:execute|cleanup)/i);
    assert.doesNotMatch(source, /tpm-(?:nv-)?probe-(?:execute|cleanup)/i);
  }
});

test("Owner decision packet states exact effects and evidence ceiling", async () => {
  const decision = await readFile(decisionUrl, "utf8");

  assert.match(decision, /0x018ECDB7/);
  assert.match(decision, /define.*1/i);
  assert.match(decision, /increment.*2/i);
  assert.match(decision, /undefine.*1/i);
  assert.match(decision, /largest counter history/i);
  assert.match(decision, /完全なrollbackではない/);
  assert.match(decision, /production.*0x01B3D20F/is);
  assert.match(decision, /Unavailable維持/);
  assert.match(decision, /NOT_EXECUTED/);
  assert.match(decision, /NOT_PROVEN/);
});
