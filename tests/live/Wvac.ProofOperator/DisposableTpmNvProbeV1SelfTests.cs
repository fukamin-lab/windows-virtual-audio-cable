using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal static class DisposableTpmNvProbeV1SelfTests
{
    private const string RunId = "11111111-2222-4333-8444-555555555555";
    private const string Commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Tree = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string MachineA =
        "1111111111111111111111111111111111111111111111111111111111111111";
    private const string MachineB =
        "2222222222222222222222222222222222222222222222222222222222222222";
    private const string ExecutorA =
        "3333333333333333333333333333333333333333333333333333333333333333";
    private const string ExecutorB =
        "4444444444444444444444444444444444444444444444444444444444444444";

    internal static void Run()
    {
        ApprovalPacketIsReadOnlyAndBindsStableRuntimeIdentity();
        BareHandlePacketRequiresCapabilityAbsenceProof();
        ApprovalFailureTelemetryProvesPreTpmFailureDidNotSubmit();
        ApprovalFailureTelemetryIdentifiesIdentityDrift();
        ApprovalFailureTelemetryCountsConditionalRead();
        UnstableRuntimeIdentityRejectsPacketWithoutWriting();
        WrongMachineRejectsBeforeLedgerOrSubmit();
        WrongExecutorRejectsBeforeLedgerOrSubmit();
        WrongRuntimeSourceRejectsBeforeLedgerOrSubmit();
        StaleStateRejectsBeforeLedgerOrSubmit();
        WrongCapabilityContractRejectsBeforeLedgerOrSubmit();
        RuntimeIdentityDriftImmediatelyBeforeSubmitDoesNotSubmit();
        ReusedRunIdRejectsASecondPacket();
        SuccessfulProbeCleansUpAndRejectsOldLedger();
        ProductionExecutionEvidenceIsCapturedBeforeLeaseRelease();
        DefineCrashResumesWithoutSecondDefine();
        InitializeCrashResumesWithoutThirdIncrement();
        AdvanceCrashResumesWithoutThirdIncrement();
        FirstFailureStopsForwardAndCleansUp();
        UndefineAmbiguityDoesNotRetry();
        ForeignIndexIsNeverUndefined();
        WrongAuthorizationDoesNotRetry();
        StalePlanIsRejectedBeforeMutation();
        RestoredOldLedgerIsRejected();
        RestoredLedgerBeforeAdvanceDoesNotIncrementAgain();
        RestoredLedgerBeforeInitializeDoesNotIncrementAgain();
        LeaseLossDoesNotSubmit();
        WrongOperationCapabilityDoesNotSubmit();
        ProductionLedgerReloadsLocksAndRecoversPartialTemp();
        CompletedLedgerRestoreCannotSubmitAgain();
        CompletedCleanupRestoreCannotUndefineForeignRedefinition();
        PartialKnownOperationClaimNeverRetriesAndStillCloses();
    }

    private static void ProductionExecutionEvidenceIsCapturedBeforeLeaseRelease()
    {
        string root = Path.Combine(
            Path.GetTempPath(),
            $"wvac-probe-execution-evidence-{Guid.NewGuid():N}");
        var inner = new FakeChannel();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(inner);
        var channel = new DisposableTpmNvProbeExecutionTelemetryChannelV1(inner);
        ProductionFixedTpmNvProbeLedgerV1 ledger =
            ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
        try
        {
            DisposableTpmNvProbeCoordinatorResultV1 result =
                DisposableTpmNvProbeCoordinatorV1.ExecuteWithEvidence(
                    request,
                    StableIdentitySource(),
                    channel,
                    ledger);
            Require(result.Terminal.Stage ==
                DisposableTpmNvProbeStageV1.AbsenceConfirmed);
            Require(result.History.Count == 10);
            DisposableTpmNvProbeExecutionOutcomeV1 outcome =
                DisposableTpmNvProbeExecutionOutcomeV1.Create(
                    request,
                    result.History,
                    channel);
            Require(outcome.Pass);
            Require(outcome.DefineSubmitCount == 1);
            Require(outcome.IncrementSubmitCount == 2);
            Require(outcome.UndefineSubmitCount == 1);
            ExpectFailure(() => ledger.SnapshotRecordsForEvidence());
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static void ApprovalFailureTelemetryProvesPreTpmFailureDidNotSubmit()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger { RejectPresenceCheck = true };
        var diagnostics = new DisposableTpmNvProbeApprovalDiagnosticsV1();

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId,
                diagnostics: diagnostics));

        JsonElement failure =
            DisposableTpmNvProbeApprovalPacketHostV1.Failure(
                OperatorReason.ApprovalRequired,
                diagnostics);
        Require(failure.GetProperty("schema").GetString() ==
            "WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_FAILURE_V2");
        Require(failure.GetProperty("failureStage").GetString() ==
            "ledger-probe");
        Require(failure.GetProperty("observedState").ValueKind ==
            JsonValueKind.Null);
        Require(failure.GetProperty("fixedTpmStatus").ValueKind ==
            JsonValueKind.Null);
        Require(failure.GetProperty("readOnlyTpmCommandSubmitCount").GetInt32() ==
            0);
        Require(!failure.GetProperty("readOnlyTpmCommandsMayHaveBeenSubmitted")
            .GetBoolean());
        Require(channel.TotalReadOnlySubmits == 0);
        Require(channel.TotalMutationSubmits == 0);
        Require(ledger.Records.Count == 0);
    }

    private static void ApprovalFailureTelemetryIdentifiesIdentityDrift()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        var identity = new FakeRuntimeIdentitySource(
            RuntimeIdentity(),
            RuntimeIdentity(machine: MachineB));
        var diagnostics = new DisposableTpmNvProbeApprovalDiagnosticsV1();

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                identity,
                channel,
                ledger,
                static () => RunId,
                diagnostics: diagnostics));

        JsonElement failure =
            DisposableTpmNvProbeApprovalPacketHostV1.Failure(
                OperatorReason.ApprovalRequired,
                diagnostics);
        Require(failure.GetProperty("failureStage").GetString() ==
            "identity-recheck");
        Require(failure.GetProperty("observedState").GetString() == "absent");
        Require(failure.GetProperty("fixedTpmStatus").GetString() == "absent");
        Require(failure.GetProperty("tbsResult").GetString() == "0x00000000");
        Require(failure.GetProperty("tpmResponseCode").GetString() ==
            $"0x{TpmV1.TPM_RC_HANDLE_1:X8}");
        Require(failure.GetProperty("identityMismatchComponent").GetString() ==
            "machine-binding");
        Require(failure.GetProperty("readOnlyTpmCommandSubmitCount").GetInt32() ==
            2);
        Require(failure.GetProperty("readOnlyTpmCommandsMayHaveBeenSubmitted")
            .GetBoolean());
        string serialized = failure.GetRawText();
        Require(!serialized.Contains(MachineA, StringComparison.Ordinal));
        Require(!serialized.Contains(MachineB, StringComparison.Ordinal));
        Require(channel.TotalMutationSubmits == 0);
        Require(ledger.Records.Count == 0);
    }

    private static void ApprovalFailureTelemetryCountsConditionalRead()
    {
        var channel = new FakeChannel();
        channel.SeedWritten(0x1020304050607080UL);
        var ledger = new FakeLedger();
        var diagnostics = new DisposableTpmNvProbeApprovalDiagnosticsV1();

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId,
                diagnostics: diagnostics));

        JsonElement failure =
            DisposableTpmNvProbeApprovalPacketHostV1.Failure(
                OperatorReason.ApprovalRequired,
                diagnostics);
        Require(failure.GetProperty("failureStage").GetString() ==
            "preparation");
        Require(failure.GetProperty("observedState").GetString() ==
            "index-present");
        Require(failure.GetProperty("fixedTpmStatus").GetString() == "success");
        Require(failure.GetProperty("tbsResult").GetString() == "0x00000000");
        Require(failure.GetProperty("tpmResponseCode").GetString() ==
            "0x00000000");
        Require(failure.GetProperty("identityMismatchComponent").ValueKind ==
            JsonValueKind.Null);
        Require(failure.GetProperty("readOnlyTpmCommandSubmitCount").GetInt32() ==
            2);
        Require(channel.ReadPublicCalls == 1);
        Require(channel.ReadHandleCapabilityCalls == 0);
        Require(channel.ReadCounterCalls == 1);
        Require(channel.TotalMutationSubmits == 0);
        Require(ledger.Records.Count == 0);
    }

    private static void ApprovalPacketIsReadOnlyAndBindsStableRuntimeIdentity()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        var identity = StableIdentitySource();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                identity,
                channel,
                ledger,
                static () => RunId);

        Require(identity.ReadCalls == 2);
        Require(ledger.AcquireCount == 0);
        Require(ledger.Records.Count == 0);
        Require(channel.ReadPublicCalls == 1);
        Require(channel.ReadHandleCapabilityCalls == 1);
        Require(channel.ReadCounterCalls == 0);
        Require(channel.TotalMutationSubmits == 0);
        Require(packet.RunId == RunId);
        Require(packet.SourceCommit == Commit);
        Require(packet.SourceTree == Tree);
        Require(packet.MachineBindingSha256 == MachineA);
        Require(packet.ExecutorBindingSha256 == ExecutorA);
        Require(packet.CapabilityContractSha256 ==
            DisposableTpmNvProbeCapabilityContractV1.Sha256);
        Require(packet.RequestSha256 == packet.ExecutionRequest.RequestSha256());
        Require(!packet.PacketGenerationMutatedSystem);
        Require(packet.OwnerDecisionRequired);
        JsonElement packetJson = packet.ToJson();
        Require(packetJson.GetProperty("readOnlyTpmCommandSubmitCount")
            .GetInt32() == 2);
        string[] submitted = packetJson
            .GetProperty("readOnlyTpmCommandsSubmitted")
            .EnumerateArray()
            .Select(static item => item.GetString() ?? string.Empty)
            .ToArray();
        Require(submitted.SequenceEqual([
            "NV_ReadPublic exact probe index",
            "GetCapability TPM_CAP_HANDLES exact probe index count 1",
        ], StringComparer.Ordinal));
    }

    private static void BareHandlePacketRequiresCapabilityAbsenceProof()
    {
        var absentChannel = new FakeChannel
        {
            AbsentPublicResponseCode = TpmV1.TPM_RC_HANDLE,
        };
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                absentChannel,
                new FakeLedger(),
                static () => RunId);
        Require(packet.RunId == RunId);
        Require(absentChannel.ReadPublicCalls == 1);
        Require(absentChannel.ReadHandleCapabilityCalls == 1);
        Require(absentChannel.ReadCounterCalls == 0);
        Require(absentChannel.TotalMutationSubmits == 0);

        var hiddenIndexChannel = new FakeChannel
        {
            AbsentPublicResponseCode = TpmV1.TPM_RC_HANDLE,
            EnumerateHiddenExistingIndex = true,
        };
        var diagnostics = new DisposableTpmNvProbeApprovalDiagnosticsV1();
        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                hiddenIndexChannel,
                new FakeLedger(),
                static () => RunId,
                diagnostics: diagnostics));
        JsonElement failure =
            DisposableTpmNvProbeApprovalPacketHostV1.Failure(
                OperatorReason.ApprovalRequired,
                diagnostics);
        Require(failure.GetProperty("observedState").GetString() ==
            "foreign-index");
        Require(failure.GetProperty("tpmResponseCode").GetString() ==
            $"0x{TpmV1.TPM_RC_HANDLE:X8}");
        Require(hiddenIndexChannel.ReadHandleCapabilityCalls == 1);
        Require(hiddenIndexChannel.TotalMutationSubmits == 0);
    }

    private static void UnstableRuntimeIdentityRejectsPacketWithoutWriting()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        var identity = new FakeRuntimeIdentitySource(
            RuntimeIdentity(),
            RuntimeIdentity(machine: MachineB));

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                identity,
                channel,
                ledger,
                static () => RunId));
        Require(ledger.AcquireCount == 0);
        Require(ledger.Records.Count == 0);
        Require(channel.ReadPublicCalls == 1);
        Require(channel.ReadHandleCapabilityCalls == 1);
        Require(channel.ReadCounterCalls == 0);
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void WrongMachineRejectsBeforeLedgerOrSubmit() =>
        WrongRuntimeIdentityRejectsBeforeLedgerOrSubmit(
            RuntimeIdentity(machine: MachineB));

    private static void WrongExecutorRejectsBeforeLedgerOrSubmit() =>
        WrongRuntimeIdentityRejectsBeforeLedgerOrSubmit(
            RuntimeIdentity(executor: ExecutorB));

    private static void WrongRuntimeSourceRejectsBeforeLedgerOrSubmit() =>
        WrongRuntimeIdentityRejectsBeforeLedgerOrSubmit(
            RuntimeIdentity(sourceCommit: new string('c', 40)));

    private static void StaleStateRejectsBeforeLedgerOrSubmit()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId);
        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeCoordinatorV1.Execute(
                packet.ExecutionRequest with
                {
                    ExpectedStateSha256 = new string('e', 64),
                },
                StableIdentitySource(),
                channel,
                ledger));
        Require(ledger.AcquireCount == 0);
        Require(ledger.Records.Count == 0);
        Require(channel.ReadPublicCalls == 2);
        Require(channel.ReadHandleCapabilityCalls == 2);
        Require(channel.ReadCounterCalls == 0);
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void WrongRuntimeIdentityRejectsBeforeLedgerOrSubmit(
        DisposableTpmNvProbeRuntimeIdentityV1 wrongIdentity)
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId);
        int readOnlySubmits = channel.TotalReadOnlySubmits;

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeCoordinatorV1.Execute(
                packet.ExecutionRequest,
                new FakeRuntimeIdentitySource(wrongIdentity),
                channel,
                ledger));
        Require(ledger.AcquireCount == 0);
        Require(ledger.Records.Count == 0);
        Require(channel.TotalReadOnlySubmits == readOnlySubmits);
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void WrongCapabilityContractRejectsBeforeLedgerOrSubmit()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId);
        int readOnlySubmits = channel.TotalReadOnlySubmits;

        ExpectRequestRejected(() =>
            DisposableTpmNvProbeCoordinatorV1.Execute(
                packet.ExecutionRequest with
                {
                    CapabilityContractSha256 = new string('f', 64),
                },
                StableIdentitySource(),
                channel,
                ledger));
        Require(ledger.AcquireCount == 0);
        Require(ledger.Records.Count == 0);
        Require(channel.TotalReadOnlySubmits == readOnlySubmits);
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void RuntimeIdentityDriftImmediatelyBeforeSubmitDoesNotSubmit()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId);

        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                packet.ExecutionRequest,
                new FakeRuntimeIdentitySource(
                    RuntimeIdentity(),
                    RuntimeIdentity(),
                    RuntimeIdentity(machine: MachineB)),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.TotalMutationSubmits == 0);
        Require(ledger.Records.Any(static record =>
            record.Failure == "define-failed"));
    }

    private static void ReusedRunIdRejectsASecondPacket()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        FakeRuntimeIdentitySource identity = StableIdentitySource();
        DisposableTpmNvProbeApprovalPacketV1 packet =
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                identity,
                channel,
                ledger,
                static () => RunId);
        _ = DisposableTpmNvProbeCoordinatorV1.Execute(
            packet.ExecutionRequest,
            StableIdentitySource(),
            channel,
            ledger);
        int records = ledger.Records.Count;
        int submits = channel.TotalMutationSubmits;

        ExpectApprovalRequired(() =>
            DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                StableIdentitySource(),
                channel,
                ledger,
                static () => RunId));
        Require(ledger.Records.Count == records);
        Require(channel.TotalMutationSubmits == submits);
    }

    private static void SuccessfulProbeCleansUpAndRejectsOldLedger()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                ApprovedRequest(channel),
                StableIdentitySource(),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.DefineSubmits == 1);
        Require(channel.IncrementSubmits == 2);
        Require(channel.UndefineSubmits == 1);
        Require(ledger.RejectCalls == 1);
        Require(ledger.Records.Any(static record =>
            record.Stage == DisposableTpmNvProbeStageV1.OldLedgerRejected));
    }

    private static void DefineCrashResumesWithoutSecondDefine()
    {
        var channel = new FakeChannel { CrashAfterDefine = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        channel.CrashAfterDefine = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.DefineSubmits == 1);
        Require(channel.IncrementSubmits == 0);
        Require(channel.UndefineSubmits == 1);
    }

    private static void InitializeCrashResumesWithoutThirdIncrement()
    {
        var channel = new FakeChannel { CrashAfterInitialize = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        channel.CrashAfterInitialize = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.IncrementSubmits == 1);
        Require(channel.UndefineSubmits == 1);
    }

    private static void AdvanceCrashResumesWithoutThirdIncrement()
    {
        var channel = new FakeChannel { CrashAfterAdvance = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        channel.CrashAfterAdvance = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.IncrementSubmits == 2);
        Require(channel.UndefineSubmits == 1);
    }

    private static void FirstFailureStopsForwardAndCleansUp()
    {
        var channel = new FakeChannel { FailAdvance = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                ApprovedRequest(channel),
                StableIdentitySource(),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.IncrementSubmits == 2);
        Require(channel.UndefineSubmits == 1);
        Require(ledger.RejectCalls == 0);
        Require(ledger.Records.Any(static record =>
            record.Stage == DisposableTpmNvProbeStageV1.ForwardFailed));
    }

    private static void UndefineAmbiguityDoesNotRetry()
    {
        var channel = new FakeChannel { CrashBeforeUndefineEffect = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        channel.CrashBeforeUndefineEffect = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.ResidualIncident);
        Require(channel.UndefineSubmits == 1);
        DisposableTpmNvProbeLedgerRecordV1 repeated =
            DisposableTpmNvProbeCoordinatorV1.Cleanup(
                request, StableIdentitySource(), channel, ledger);
        Require(repeated.Stage == DisposableTpmNvProbeStageV1.ResidualIncident);
        Require(channel.UndefineSubmits == 1);
    }

    private static void ForeignIndexIsNeverUndefined()
    {
        var channel = new FakeChannel { ForeignIndex = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbePreparationV1 preparation =
            DisposableTpmNvProbeCoordinatorV1.Prepare(
                RunId, StableIdentitySource(), channel, ledger);
        Require(!preparation.Ready && preparation.State == "foreign-index");
        ExpectApprovalRequired(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            new(
                RunId,
                Commit,
                Tree,
                MachineA,
                ExecutorA,
                DisposableTpmNvProbeCapabilityContractV1.Sha256,
                preparation.StateSha256,
                preparation.PlanSha256),
            StableIdentitySource(),
            channel,
            ledger));
        Require(channel.UndefineSubmits == 0);
    }

    private static void WrongAuthorizationDoesNotRetry()
    {
        var channel = new FakeChannel { DenyCapability = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                ApprovedRequest(channel),
                StableIdentitySource(),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.DefineSubmits == 0);
        Require(channel.IncrementSubmits == 0);
        Require(channel.UndefineSubmits == 0);
    }

    private static void StalePlanIsRejectedBeforeMutation()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 exact = ApprovedRequest(channel);
        ExpectApprovalRequired(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            exact with { ApprovedPlanSha256 = new string('c', 64) },
            StableIdentitySource(),
            channel,
            ledger));
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void RestoredOldLedgerIsRejected()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger { RejectCandidate = false };
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                ApprovedRequest(channel),
                StableIdentitySource(),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(ledger.Records.Any(static record =>
            record.Failure == "old-ledger-not-rejected"));
        Require(channel.UndefineSubmits == 1);
    }

    private static void RestoredLedgerBeforeAdvanceDoesNotIncrementAgain()
    {
        var channel = new FakeChannel { CrashAfterAdvance = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        Require(ledger.Records[^1].Stage ==
            DisposableTpmNvProbeStageV1.AdvanceStarted);
        ledger.Records.RemoveAt(ledger.Records.Count - 1);
        channel.CrashAfterAdvance = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.IncrementSubmits == 2);
        Require(ledger.Records.Any(static record =>
            record.Failure == "baseline-restored"));
    }

    private static void RestoredLedgerBeforeInitializeDoesNotIncrementAgain()
    {
        var channel = new FakeChannel { CrashAfterInitialize = true };
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        ExpectCrash(() => DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger));
        Require(ledger.Records[^1].Stage ==
            DisposableTpmNvProbeStageV1.InitializeStarted);
        ledger.Records.RemoveAt(ledger.Records.Count - 1);
        channel.CrashAfterInitialize = false;
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.IncrementSubmits == 1);
        Require(ledger.Records.Any(static record =>
            record.Failure == "defined-restored"));
    }

    private static void LeaseLossDoesNotSubmit()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger { LoseLeaseOnCapabilityUse = true };
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                ApprovedRequest(channel),
                StableIdentitySource(),
                channel,
                ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.TotalMutationSubmits == 0);
    }

    private static void WrongOperationCapabilityDoesNotSubmit()
    {
        bool consumed = false;
        var capability = new DisposableTpmNvProbeCapabilityV1(
            DisposableTpmNvProbeOperationV1.Define,
            _ =>
            {
                consumed = true;
                return true;
            });
        TbsFixedCommandResultV1 result =
            new WindowsTbsFixedTpmNvProbeCommandChannelV1()
                .IncrementProbeCounter(capability);
        Require(!result.SubmitAttempted);
        Require(!consumed);
    }

    private static void ProductionLedgerReloadsLocksAndRecoversPartialTemp()
    {
        string root = Path.Combine(
            Path.GetTempPath(),
            $"wvac-probe-ledger-{Guid.NewGuid():N}");
        DisposableTpmNvProbeExecutionRequestV1 request =
            ApprovedRequest(new FakeChannel());
        try
        {
            var first = ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
            using (first.AcquireExclusive(request))
            {
                first.Append(DisposableTpmNvProbeStageV1.Prepared);
                var concurrent =
                    ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
                ExpectFailure(() => concurrent.AcquireExclusive(request));
            }

            string runPath = Path.Combine(root, RunId);
            string tempPath = Path.Combine(
                runPath, $"0001-{Guid.NewGuid():N}.tmp");
            File.WriteAllBytes(tempPath, [0x7B, 0x22]);
            ProtectedAcl.ProtectFile(tempPath);

            var recovered =
                ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
            using (recovered.AcquireExclusive(request))
            {
                Require(recovered.ReadLatest()?.Stage ==
                    DisposableTpmNvProbeStageV1.Prepared);
                Require(!File.Exists(tempPath));
            }

            string foreignPath = Path.Combine(root, "foreign.txt");
            File.WriteAllBytes(foreignPath, [0x00]);
            ProtectedAcl.ProtectFile(foreignPath);
            var blocked =
                ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
            ExpectFailure(() => blocked.AcquireExclusive(request));
            File.Delete(foreignPath);

            string foreignClaim = Path.Combine(
                root, "operation-claims", "foreign.claim.json");
            File.WriteAllBytes(foreignClaim, [0x00]);
            ProtectedAcl.ProtectFile(foreignClaim);
            var guardBlocked =
                ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
            ExpectFailure(() => guardBlocked.AcquireExclusive(request));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static void CompletedLedgerRestoreCannotSubmitAgain()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger);
        int submits = channel.TotalMutationSubmits;
        ledger.RestoreThrough(DisposableTpmNvProbeStageV1.Prepared);
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        Require(channel.TotalMutationSubmits == submits);
    }

    private static void CompletedCleanupRestoreCannotUndefineForeignRedefinition()
    {
        var channel = new FakeChannel();
        var ledger = new FakeLedger();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        DisposableTpmNvProbeCoordinatorV1.Execute(
            request, StableIdentitySource(), channel, ledger);
        int undefines = channel.UndefineSubmits;
        ledger.RestoreThrough(DisposableTpmNvProbeStageV1.OldLedgerRejected);
        channel.RedefineExactForeign();
        DisposableTpmNvProbeLedgerRecordV1 final =
            DisposableTpmNvProbeCoordinatorV1.Execute(
                request, StableIdentitySource(), channel, ledger);
        Require(final.Stage == DisposableTpmNvProbeStageV1.ResidualIncident);
        Require(channel.UndefineSubmits == undefines);
    }

    private static void PartialKnownOperationClaimNeverRetriesAndStillCloses()
    {
        PartialInitializeClaimAllowsCleanup();
        PartialUndefineClaimClosesResidualWithoutRetry();
        UnprotectedClaimTempIsDiscardedBeforeCleanup();
    }

    private static void PartialInitializeClaimAllowsCleanup()
    {
        string root = Path.Combine(
            Path.GetTempPath(), $"wvac-probe-claim-{Guid.NewGuid():N}");
        var channel = new FakeChannel();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        try
        {
            CreateOwnedDefinedProductionLedger(root, request);
            WritePartialClaim(root, "initialize.claim.json");
            channel.RedefineExactForeign();
            DisposableTpmNvProbeLedgerRecordV1 final =
                DisposableTpmNvProbeCoordinatorV1.Execute(
                    request,
                    StableIdentitySource(),
                    channel,
                    ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root));
            Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
            Require(channel.IncrementSubmits == 0);
            Require(channel.UndefineSubmits == 1);
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static void PartialUndefineClaimClosesResidualWithoutRetry()
    {
        string root = Path.Combine(
            Path.GetTempPath(), $"wvac-probe-claim-{Guid.NewGuid():N}");
        var channel = new FakeChannel();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        try
        {
            ProductionFixedTpmNvProbeLedgerV1 ledger =
                CreateOwnedDefinedProductionLedger(root, request);
            using (ledger.AcquireExclusive(request))
            {
                ledger.Append(
                    DisposableTpmNvProbeStageV1.ForwardFailed,
                    failure: "injected-failure");
            }
            WritePartialClaim(root, "undefine.claim.json");
            channel.RedefineExactForeign();
            DisposableTpmNvProbeLedgerRecordV1 final =
                DisposableTpmNvProbeCoordinatorV1.Execute(
                    request,
                    StableIdentitySource(),
                    channel,
                    ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root));
            Require(final.Stage == DisposableTpmNvProbeStageV1.ResidualIncident);
            Require(channel.UndefineSubmits == 0);
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static void UnprotectedClaimTempIsDiscardedBeforeCleanup()
    {
        string root = Path.Combine(
            Path.GetTempPath(), $"wvac-probe-claim-{Guid.NewGuid():N}");
        var channel = new FakeChannel();
        DisposableTpmNvProbeExecutionRequestV1 request = ApprovedRequest(channel);
        try
        {
            CreateOwnedDefinedProductionLedger(root, request);
            string tempPath = Path.Combine(
                root,
                "operation-claims",
                $"initialize-{Guid.NewGuid():N}.claim.tmp");
            File.WriteAllBytes(tempPath, []);
            channel.RedefineExactForeign();
            DisposableTpmNvProbeLedgerRecordV1 final =
                DisposableTpmNvProbeCoordinatorV1.Execute(
                    request,
                    StableIdentitySource(),
                    channel,
                    ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root));
            Require(final.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed);
            Require(channel.IncrementSubmits == 0);
            Require(channel.UndefineSubmits == 1);
            Require(!File.Exists(tempPath));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static ProductionFixedTpmNvProbeLedgerV1
        CreateOwnedDefinedProductionLedger(
            string root,
            DisposableTpmNvProbeExecutionRequestV1 request)
    {
        var ledger = ProductionFixedTpmNvProbeLedgerV1.CreateForSelfTest(root);
        using (ledger.AcquireExclusive(request))
        {
            ledger.Append(DisposableTpmNvProbeStageV1.Prepared);
            Require(ledger.TryClaimOperation(
                DisposableTpmNvProbeOperationV1.Define));
            ledger.Append(DisposableTpmNvProbeStageV1.DefineStarted);
            ledger.Append(DisposableTpmNvProbeStageV1.DefinedUninitialized);
        }
        return ledger;
    }

    private static void WritePartialClaim(string root, string leaf)
    {
        string path = Path.Combine(root, "operation-claims", leaf);
        File.WriteAllBytes(path, [0x7B, 0x22]);
        ProtectedAcl.ProtectFile(path);
    }

    private static DisposableTpmNvProbeExecutionRequestV1 ApprovedRequest(
        FakeChannel channel)
    {
        DisposableTpmNvProbeRuntimeIdentityV1 identity = RuntimeIdentity();
        DisposableTpmNvProbePreparationV1 preparation =
            DisposableTpmNvProbePreparationV1.Prepare(
                RunId,
                identity,
                DisposableTpmNvProbeCapabilityContractV1.Sha256,
                DisposableTpmNvProbeCoordinatorV1.Inspect(channel),
                runOwnedLedgerPresent: false);
        Require(preparation.Ready);
        return new(
            RunId,
            Commit,
            Tree,
            MachineA,
            ExecutorA,
            DisposableTpmNvProbeCapabilityContractV1.Sha256,
            preparation.StateSha256,
            preparation.PlanSha256);
    }

    private static FakeRuntimeIdentitySource StableIdentitySource() =>
        new(RuntimeIdentity(), RuntimeIdentity());

    private static DisposableTpmNvProbeRuntimeIdentityV1 RuntimeIdentity(
        string sourceCommit = Commit,
        string sourceTree = Tree,
        string machine = MachineA,
        string executor = ExecutorA) =>
        new(sourceCommit, sourceTree, machine, executor);

    private static void ExpectCrash(Action action)
    {
        try
        {
            action();
        }
        catch (SimulatedProbeCrashExceptionV1)
        {
            return;
        }
        throw new InvalidOperationException("expected simulated crash");
    }

    private static void ExpectApprovalRequired(Action action)
    {
        try
        {
            action();
        }
        catch (OperatorException exception) when (
            exception.Reason == OperatorReason.ApprovalRequired)
        {
            return;
        }
        throw new InvalidOperationException("expected approval-required");
    }

    private static void ExpectRequestRejected(Action action)
    {
        try
        {
            action();
        }
        catch (OperatorException exception) when (
            exception.Reason is OperatorReason.InvalidRequest or
                OperatorReason.ApprovalRequired)
        {
            return;
        }
        throw new InvalidOperationException("expected request rejection");
    }

    private static void ExpectFailure(Action action)
    {
        try
        {
            action();
        }
        catch
        {
            return;
        }
        throw new InvalidOperationException("expected failure");
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException(
                "disposable TPM NV probe selftest failed");
        }
    }

    private sealed class FakeLedger : IFixedTpmNvProbeLedgerV1
    {
        private bool _held;
        private DisposableTpmNvProbeExecutionRequestV1? _request;
        private ulong? _candidate;
        private readonly HashSet<DisposableTpmNvProbeOperationV1> _claims = [];

        internal List<DisposableTpmNvProbeLedgerRecordV1> Records { get; } = [];
        internal bool RejectCandidate { get; set; } = true;
        internal bool RejectPresenceCheck { get; set; }
        internal bool LoseLeaseOnCapabilityUse { get; set; }
        internal int RejectCalls { get; private set; }
        internal int AcquireCount { get; private set; }

        public bool RunOwnedLedgerPresent(string runId)
        {
            if (RejectPresenceCheck)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            return Records.Count != 0;
        }

        public IFixedTpmNvProbeLedgerLeaseV1 AcquireExclusive(
            DisposableTpmNvProbeExecutionRequestV1 request)
        {
            AcquireCount++;
            if (_held)
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }
            _held = true;
            _request = request;
            return new FakeLease(this);
        }

        public DisposableTpmNvProbeLedgerRecordV1? ReadLatest() =>
            Records.Count == 0 ? null : Records[^1];

        public DisposableTpmNvProbeLedgerRecordV1 Append(
            DisposableTpmNvProbeStageV1 stage,
            ulong? counter = null,
            string? failure = null)
        {
            Require(_held && _request is not null);
            DisposableTpmNvProbeExecutionRequestV1 request = _request!;
            var record = new DisposableTpmNvProbeLedgerRecordV1(
                Records.Count,
                stage,
                request.RunId,
                request.RequestSha256(),
                request.SourceCommit,
                request.SourceTree,
                request.MachineBindingSha256,
                request.ExecutorBindingSha256,
                request.CapabilityContractSha256,
                request.ExpectedStateSha256,
                request.ApprovedPlanSha256,
                new string('0', 64),
                counter?.ToString("x16"),
                failure);
            Records.Add(record);
            return record;
        }

        public IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1>
            SnapshotRecordsForEvidence()
        {
            Require(_held && _request is not null);
            return Records.ToArray();
        }

        public bool RunOwnsProbeForCleanup() => Records.Any(static record =>
            record.Stage == DisposableTpmNvProbeStageV1.DefinedUninitialized);

        public bool TryClaimOperation(
            DisposableTpmNvProbeOperationV1 operation) => _claims.Add(operation);

        internal void RestoreThrough(DisposableTpmNvProbeStageV1 stage)
        {
            int index = Records.FindLastIndex(record => record.Stage == stage);
            Require(index >= 0);
            Records.RemoveRange(index + 1, Records.Count - index - 1);
        }

        public DisposableTpmNvProbeCapabilityV1 MintOneUseCapability(
            DisposableTpmNvProbeOperationV1 operation,
            DisposableTpmNvProbeExecutionRequestV1 request) =>
            new(operation, candidate =>
            {
                return !LoseLeaseOnCapabilityUse &&
                    _held && candidate == operation &&
                    _request is not null &&
                    request.RequestSha256() == _request.RequestSha256();
            });

        public void WriteRollbackCandidate(ulong baselineCounter)
        {
            if (_candidate.HasValue && _candidate != baselineCounter)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            _candidate = baselineCounter;
        }

        public bool RejectRestoredCandidateLedger(ulong currentCounter)
        {
            RejectCalls++;
            return RejectCandidate && _candidate.HasValue &&
                _candidate != ulong.MaxValue &&
                currentCounter == _candidate.Value + 1UL;
        }

        private void Release()
        {
            _held = false;
            _request = null;
        }

        private sealed class FakeLease(FakeLedger owner) :
            IFixedTpmNvProbeLedgerLeaseV1
        {
            private FakeLedger? _owner = owner;
            public void Dispose() =>
                Interlocked.Exchange(ref _owner, null)?.Release();
        }
    }

    private sealed class FakeRuntimeIdentitySource(
        params DisposableTpmNvProbeRuntimeIdentityV1[] values) :
        IDisposableTpmNvProbeRuntimeIdentitySourceV1
    {
        private readonly DisposableTpmNvProbeRuntimeIdentityV1[] _values =
            values.Length == 0
                ? throw new ArgumentException("identity required", nameof(values))
                : values;

        internal int ReadCalls { get; private set; }

        public DisposableTpmNvProbeRuntimeIdentityV1 ReadForRun(string runId)
        {
            Require(runId == RunId);
            int index = Math.Min(ReadCalls, _values.Length - 1);
            ReadCalls++;
            return _values[index];
        }
    }

    private sealed class FakeChannel : IFixedTpmNvProbeCommandChannelV1
    {
        private enum ProbeState { Absent, Uninitialized, Written }
        private ProbeState _state;
        private ulong _counter;

        internal bool ForeignIndex { get; set; }
        internal uint AbsentPublicResponseCode { get; set; } =
            TpmV1.TPM_RC_HANDLE_1;
        internal bool EnumerateHiddenExistingIndex { get; set; }
        internal bool DenyCapability { get; set; }
        internal bool CrashAfterDefine { get; set; }
        internal bool CrashAfterInitialize { get; set; }
        internal bool CrashAfterAdvance { get; set; }
        internal bool CrashBeforeUndefineEffect { get; set; }
        internal bool FailAdvance { get; set; }
        internal int DefineSubmits { get; private set; }
        internal int IncrementSubmits { get; private set; }
        internal int UndefineSubmits { get; private set; }
        internal int ReadPublicCalls { get; private set; }
        internal int ReadHandleCapabilityCalls { get; private set; }
        internal int ReadCounterCalls { get; private set; }
        internal int TotalReadOnlySubmits =>
            ReadPublicCalls + ReadHandleCapabilityCalls + ReadCounterCalls;
        internal int TotalMutationSubmits =>
            DefineSubmits + IncrementSubmits + UndefineSubmits;

        internal void RedefineExactForeign()
        {
            _state = ProbeState.Uninitialized;
            _counter = 0;
        }

        internal void SeedWritten(ulong counter)
        {
            _state = ProbeState.Written;
            _counter = counter;
        }

        public TbsFixedCommandResultV1 ReadProbePublic()
        {
            ReadPublicCalls++;
            if (ForeignIndex)
            {
                return SuccessPublic(
                    FixedTpmNvPolicyV1.ProbeIndex,
                    FixedTpmNvPolicyV1.RequiredAttributes ^ 1U);
            }
            return _state == ProbeState.Absent
                ? TpmError(AbsentPublicResponseCode)
                : SuccessPublic(
                    FixedTpmNvPolicyV1.ProbeIndex,
                    FixedTpmNvPolicyV1.RequiredAttributes |
                    (_state == ProbeState.Written
                        ? FixedTpmNvPolicyV1.TPMA_NV_WRITTEN
                        : 0U));
        }

        public TbsFixedCommandResultV1 ReadProbeHandleCapability()
        {
            ReadHandleCapabilityCalls++;
            return SuccessHandleCapability(EnumerateHiddenExistingIndex
                ? [FixedTpmNvPolicyV1.ProbeIndex]
                : []);
        }

        public TbsFixedCommandResultV1 ReadProbeCounter()
        {
            ReadCounterCalls++;
            return _state == ProbeState.Written
                ? SuccessCounter(_counter)
                : TpmError(TpmV1.TPM_RC_HANDLE_1);
        }

        public TbsFixedCommandResultV1 DefineProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability)
        {
            if (!Authorize(capability, DisposableTpmNvProbeOperationV1.Define))
            {
                return Denied();
            }
            DefineSubmits++;
            _state = ProbeState.Uninitialized;
            if (CrashAfterDefine)
            {
                throw new SimulatedProbeCrashExceptionV1();
            }
            return SuccessMutation();
        }

        public TbsFixedCommandResultV1 IncrementProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability)
        {
            DisposableTpmNvProbeOperationV1 operation = capability.Operation;
            if (!Authorize(capability, operation))
            {
                return Denied();
            }
            IncrementSubmits++;
            if (operation == DisposableTpmNvProbeOperationV1.Advance &&
                FailAdvance)
            {
                return TpmError(TpmV1.TPM_RC_NV_RATE);
            }
            if (_state == ProbeState.Uninitialized)
            {
                _state = ProbeState.Written;
                _counter = 0x1020304050607080UL;
                if (CrashAfterInitialize)
                {
                    throw new SimulatedProbeCrashExceptionV1();
                }
            }
            else
            {
                _counter++;
                if (CrashAfterAdvance)
                {
                    throw new SimulatedProbeCrashExceptionV1();
                }
            }
            return SuccessMutation();
        }

        public TbsFixedCommandResultV1 UndefineProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability)
        {
            if (!Authorize(capability, DisposableTpmNvProbeOperationV1.Undefine))
            {
                return Denied();
            }
            UndefineSubmits++;
            if (CrashBeforeUndefineEffect)
            {
                throw new SimulatedProbeCrashExceptionV1();
            }
            _state = ProbeState.Absent;
            return SuccessMutation();
        }

        private bool Authorize(
            DisposableTpmNvProbeCapabilityV1 capability,
            DisposableTpmNvProbeOperationV1 expected) =>
            !DenyCapability && capability.TryConsume(expected);
    }

    private static TbsFixedCommandResultV1 Denied() =>
        new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);

    private static TbsFixedCommandResultV1 SuccessPublic(
        uint index,
        uint attributes)
    {
        byte[] response = new byte[62];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU16(response, ref offset, 14);
        int publicStart = offset;
        WriteU32(response, ref offset, index);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.TPM_ALG_SHA256);
        WriteU32(response, ref offset, attributes);
        WriteU16(response, ref offset, 0);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.CounterSize);
        WriteU16(response, ref offset, 34);
        WriteU16(response, ref offset, FixedTpmNvPolicyV1.TPM_ALG_SHA256);
        byte[] digest = SHA256.HashData(response.AsSpan(publicStart, 14));
        digest.CopyTo(response.AsSpan(offset));
        CryptographicOperations.ZeroMemory(digest);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessCounter(ulong value)
    {
        byte[] response = new byte[29];
        WriteHeader(response, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU32(response, ref offset, 10);
        WriteU16(response, ref offset, 8);
        BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(offset), value);
        offset += 8;
        WriteEmptyAuthResponse(response, ref offset);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessHandleCapability(
        uint[] handles,
        byte moreData = 0)
    {
        byte[] response = new byte[19 + checked(handles.Length * 4)];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        response[offset++] = moreData;
        WriteU32(response, ref offset, TpmV1.TPM_CAP_HANDLES);
        WriteU32(response, ref offset, checked((uint)handles.Length));
        foreach (uint handle in handles)
        {
            WriteU32(response, ref offset, handle);
        }
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 SuccessMutation()
    {
        byte[] response = new byte[19];
        WriteHeader(response, TpmV1.TPM_ST_SESSIONS, TpmV1.TPM_RC_SUCCESS);
        int offset = 10;
        WriteU32(response, ref offset, 0);
        WriteEmptyAuthResponse(response, ref offset);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static TbsFixedCommandResultV1 TpmError(uint responseCode)
    {
        byte[] response = new byte[10];
        WriteHeader(response, TpmV1.TPM_ST_NO_SESSIONS, responseCode);
        return new(TpmV1.TBS_SUCCESS, response, SubmitAttempted: true);
    }

    private static void WriteHeader(byte[] target, ushort tag, uint responseCode)
    {
        BinaryPrimitives.WriteUInt16BigEndian(target, tag);
        BinaryPrimitives.WriteUInt32BigEndian(
            target.AsSpan(2), checked((uint)target.Length));
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(6), responseCode);
    }

    private static void WriteEmptyAuthResponse(byte[] target, ref int offset)
    {
        WriteU16(target, ref offset, 0);
        target[offset++] = 0;
        WriteU16(target, ref offset, 0);
    }

    private static void WriteU16(byte[] target, ref int offset, ushort value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(target.AsSpan(offset), value);
        offset += 2;
    }

    private static void WriteU32(byte[] target, ref int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(target.AsSpan(offset), value);
        offset += 4;
    }
}
