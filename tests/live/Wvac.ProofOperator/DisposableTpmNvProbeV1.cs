using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum DisposableTpmNvProbeOperationV1
{
    Define,
    Initialize,
    Advance,
    Undefine,
}

internal sealed class DisposableTpmNvProbeCapabilityV1
{
    private readonly Func<DisposableTpmNvProbeOperationV1, bool> _consume;
    private int _consumed;

    internal DisposableTpmNvProbeCapabilityV1(
        DisposableTpmNvProbeOperationV1 operation,
        Func<DisposableTpmNvProbeOperationV1, bool> consume)
    {
        Operation = operation;
        _consume = consume ?? throw new ArgumentNullException(nameof(consume));
    }

    internal DisposableTpmNvProbeOperationV1 Operation { get; }

    internal bool TryConsume(DisposableTpmNvProbeOperationV1 expected) =>
        expected == Operation &&
        Interlocked.CompareExchange(ref _consumed, 1, 0) == 0 &&
        _consume(expected);
}

internal interface IFixedTpmNvProbeCommandChannelV1
{
    TbsFixedCommandResultV1 ReadProbePublic();
    TbsFixedCommandResultV1 ReadProbeHandleCapability();
    TbsFixedCommandResultV1 ReadProbeCounter();
    TbsFixedCommandResultV1 DefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability);
    TbsFixedCommandResultV1 IncrementProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability);
    TbsFixedCommandResultV1 UndefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability);
}

internal enum DisposableTpmNvProbeStageV1
{
    Prepared,
    DefineStarted,
    DefinedUninitialized,
    InitializeStarted,
    BaselineRecorded,
    AdvanceStarted,
    Advanced,
    OldLedgerRejected,
    ForwardFailed,
    UndefineStarted,
    AbsenceConfirmed,
    ResidualIncident,
}

internal sealed record DisposableTpmNvProbeExecutionRequestV1(
    string RunId,
    string SourceCommit,
    string SourceTree,
    string MachineBindingSha256,
    string ExecutorBindingSha256,
    string CapabilityContractSha256,
    string ExpectedStateSha256,
    string ApprovedPlanSha256)
{
    internal const string Schema =
        "WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_REQUEST_V1";

    internal string RequestSha256()
    {
        Validate();
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["runId"] = RunId,
                ["sourceCommit"] = SourceCommit,
                ["sourceTree"] = SourceTree,
                ["machineBindingSha256"] = MachineBindingSha256,
                ["executorBindingSha256"] = ExecutorBindingSha256,
                ["capabilityContractSha256"] = CapabilityContractSha256,
                ["expectedStateSha256"] = ExpectedStateSha256,
                ["approvedPlanSha256"] = ApprovedPlanSha256,
            }));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    internal void Validate()
    {
        if (!ContractPatterns.IsRunId(RunId) ||
            !ContractPatterns.IsGitObject(SourceCommit) ||
            !ContractPatterns.IsGitObject(SourceTree) ||
            !ContractPatterns.IsSha256(MachineBindingSha256) ||
            !ContractPatterns.IsSha256(ExecutorBindingSha256) ||
            !ContractPatterns.IsSha256(CapabilityContractSha256) ||
            !ContractPatterns.IsSha256(ExpectedStateSha256) ||
            !ContractPatterns.IsSha256(ApprovedPlanSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                CapabilityContractSha256,
                DisposableTpmNvProbeCapabilityContractV1.Sha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal sealed record DisposableTpmNvProbePreparationV1(
    bool Ready,
    string StateSha256,
    string PlanSha256,
    string State,
    bool MutatesSystem,
    IReadOnlyList<string> OrderedOperations)
{
    internal const int MaximumDefineCount = 1;
    internal const int MaximumIncrementCount = 2;
    internal const int MaximumUndefineCount = 1;

    private static readonly string[] Plan =
    [
        "inspect-exact-probe-index",
        "create-protected-run-owned-ledger",
        "define-exact-probe-index-once",
        "initialize-opaque-counter-once",
        "record-opaque-baseline-as-hex16",
        "advance-counter-once",
        "read-back-exact-baseline-plus-one",
        "reject-restored-baseline-ledger",
        "undefine-exact-probe-index-once",
        "read-back-exact-absence",
    ];

    internal static string[] CloneOrderedOperations() => [.. Plan];

    internal static DisposableTpmNvProbePreparationV1 Prepare(
        string runId,
        DisposableTpmNvProbeRuntimeIdentityV1 runtimeIdentity,
        string capabilityContractSha256,
        FixedTpmNvResultV1 probe,
        bool runOwnedLedgerPresent)
    {
        ArgumentNullException.ThrowIfNull(runtimeIdentity);
        runtimeIdentity.Validate();
        if (!ContractPatterns.IsRunId(runId) ||
            !ContractPatterns.IsSha256(capabilityContractSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                capabilityContractSha256,
                DisposableTpmNvProbeCapabilityContractV1.Sha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        ArgumentNullException.ThrowIfNull(probe);
        string state = ClassifyState(probe, runOwnedLedgerPresent);
        bool ready = state == "absent";
        string stateSha = Digest(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_OWNER_TRUST_NV_PROBE_STATE_V1",
            ["runId"] = runId,
            ["sourceCommit"] = runtimeIdentity.SourceCommit,
            ["sourceTree"] = runtimeIdentity.SourceTree,
            ["machineBindingSha256"] =
                runtimeIdentity.MachineBindingSha256,
            ["executorBindingSha256"] =
                runtimeIdentity.ExecutorBindingSha256,
            ["capabilityContractSha256"] = capabilityContractSha256,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["state"] = state,
            ["runOwnedLedgerPresent"] = runOwnedLedgerPresent,
        });
        string planSha = Digest(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_OWNER_TRUST_NV_PROBE_PLAN_V1",
            ["runId"] = runId,
            ["sourceCommit"] = runtimeIdentity.SourceCommit,
            ["sourceTree"] = runtimeIdentity.SourceTree,
            ["machineBindingSha256"] =
                runtimeIdentity.MachineBindingSha256,
            ["executorBindingSha256"] =
                runtimeIdentity.ExecutorBindingSha256,
            ["capabilityContractSha256"] = capabilityContractSha256,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["maximumDefineCount"] = MaximumDefineCount,
            ["maximumIncrementCount"] = MaximumIncrementCount,
            ["maximumUndefineCount"] = MaximumUndefineCount,
            ["orderedOperations"] = Plan,
            ["productionIndexUsed"] = false,
            ["productionKeyOrTrustUsed"] = false,
        });
        return new(ready, stateSha, planSha, state, MutatesSystem: false, Plan);
    }

    internal static string ClassifyState(
        FixedTpmNvResultV1 probe,
        bool runOwnedLedgerPresent)
    {
        ArgumentNullException.ThrowIfNull(probe);
        return probe.Status switch
        {
            FixedTpmNvStatusV1.Absent when !runOwnedLedgerPresent => "absent",
            FixedTpmNvStatusV1.Absent => "ledger-present",
            FixedTpmNvStatusV1.Success or FixedTpmNvStatusV1.Uninitialized =>
                "index-present",
            FixedTpmNvStatusV1.IndexConflict => "foreign-index",
            _ => "unknown",
        };
    }

    private static string Digest(Dictionary<string, object?> value)
    {
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(value));
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }
}

internal sealed record DisposableTpmNvProbeLedgerRecordV1(
    int Sequence,
    DisposableTpmNvProbeStageV1 Stage,
    string RunId,
    string RequestSha256,
    string SourceCommit,
    string SourceTree,
    string MachineBindingSha256,
    string ExecutorBindingSha256,
    string CapabilityContractSha256,
    string ExpectedStateSha256,
    string ApprovedPlanSha256,
    string PreviousRecordSha256,
    string? CounterHex16,
    string? Failure)
{
    internal ulong? CounterValue => CounterHex16 is null
        ? null
        : Convert.ToUInt64(CounterHex16, 16);
}

internal interface IFixedTpmNvProbeLedgerLeaseV1 : IDisposable
{
}

internal interface IFixedTpmNvProbeLedgerV1
{
    bool RunOwnedLedgerPresent(string runId);
    IFixedTpmNvProbeLedgerLeaseV1 AcquireExclusive(
        DisposableTpmNvProbeExecutionRequestV1 request);
    DisposableTpmNvProbeLedgerRecordV1? ReadLatest();
    DisposableTpmNvProbeLedgerRecordV1 Append(
        DisposableTpmNvProbeStageV1 stage,
        ulong? counter = null,
        string? failure = null);
    IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1>
        SnapshotRecordsForEvidence();
    bool TryClaimOperation(DisposableTpmNvProbeOperationV1 operation);
    bool RunOwnsProbeForCleanup();
    DisposableTpmNvProbeCapabilityV1 MintOneUseCapability(
        DisposableTpmNvProbeOperationV1 operation,
        DisposableTpmNvProbeExecutionRequestV1 request);
    void WriteRollbackCandidate(ulong baselineCounter);
    bool RejectRestoredCandidateLedger(ulong currentCounter);
}

internal sealed record DisposableTpmNvProbeCoordinatorResultV1(
    DisposableTpmNvProbeLedgerRecordV1 Terminal,
    IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1> History);

internal static class DisposableTpmNvProbeCoordinatorV1
{
    internal static FixedTpmNvResultV1 Inspect(
        IFixedTpmNvProbeCommandChannelV1 channel) =>
        FixedTpmNvTransportV1.ReadCounter(
            FixedTpmNvPolicyV1.ProbeIndex,
            channel.ReadProbePublic,
            channel.ReadProbeHandleCapability,
            channel.ReadProbeCounter);

    internal static DisposableTpmNvProbePreparationV1 Prepare(
        string runId,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger)
    {
        DisposableTpmNvProbeRuntimeIdentityV1 identity =
            DisposableTpmNvProbeApprovalPacketFactoryV1.ReadStableIdentity(
                identitySource,
                runId);
        return DisposableTpmNvProbePreparationV1.Prepare(
            runId,
            identity,
            DisposableTpmNvProbeCapabilityContractV1.Sha256,
            Inspect(channel),
            ledger.RunOwnedLedgerPresent(runId));
    }

    internal static DisposableTpmNvProbeLedgerRecordV1 Execute(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger) => ExecuteCore(
            request,
            identitySource,
            channel,
            ledger,
            captureEvidence: false).Terminal;

    internal static DisposableTpmNvProbeCoordinatorResultV1 ExecuteWithEvidence(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger) => ExecuteCore(
            request,
            identitySource,
            channel,
            ledger,
            captureEvidence: true);

    private static DisposableTpmNvProbeCoordinatorResultV1 ExecuteCore(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        bool captureEvidence)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(identitySource);
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(ledger);
        request.Validate();
        DisposableTpmNvProbeRuntimeIdentityV1 runtimeIdentity =
            RequireBoundRuntimeIdentity(identitySource, request);
        DisposableTpmNvProbePreparationV1? initialPreparation = null;
        if (!ledger.RunOwnedLedgerPresent(request.RunId))
        {
            initialPreparation = DisposableTpmNvProbePreparationV1.Prepare(
                request.RunId,
                runtimeIdentity,
                request.CapabilityContractSha256,
                Inspect(channel),
                runOwnedLedgerPresent: false);
            RequireApprovedPreparation(initialPreparation, request);
        }
        using IFixedTpmNvProbeLedgerLeaseV1 lease = ledger.AcquireExclusive(request);
        DisposableTpmNvProbeLedgerRecordV1? latest = ledger.ReadLatest();
        bool freshInvocation = latest is null;
        if (latest is null)
        {
            if (initialPreparation is null)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            DisposableTpmNvProbePreparationV1 preparation =
                DisposableTpmNvProbePreparationV1.Prepare(
                request.RunId,
                runtimeIdentity,
                request.CapabilityContractSha256,
                Inspect(channel),
                runOwnedLedgerPresent: false);
            RequireApprovedPreparation(preparation, request);
            if (initialPreparation is null ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    initialPreparation.StateSha256, preparation.StateSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    initialPreparation.PlanSha256, preparation.PlanSha256))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            latest = ledger.Append(DisposableTpmNvProbeStageV1.Prepared);
        }
        ValidateExact(latest, request);

        try
        {
            while (latest.Stage is not DisposableTpmNvProbeStageV1.AbsenceConfirmed and
                   not DisposableTpmNvProbeStageV1.ResidualIncident)
            {
                latest = latest.Stage switch
                {
                    DisposableTpmNvProbeStageV1.Prepared =>
                        freshInvocation
                            ? Define(
                                request, identitySource, channel, ledger)
                            : StopResumedForward(ledger, "prepared-restored"),
                    DisposableTpmNvProbeStageV1.DefineStarted =>
                        ReconcileDefine(channel, ledger),
                    DisposableTpmNvProbeStageV1.DefinedUninitialized =>
                        freshInvocation
                            ? Initialize(
                                request, identitySource, channel, ledger)
                            : StopResumedForward(ledger, "defined-restored"),
                    DisposableTpmNvProbeStageV1.InitializeStarted =>
                        ReconcileInitialize(channel, ledger),
                    DisposableTpmNvProbeStageV1.BaselineRecorded =>
                        freshInvocation
                            ? Advance(
                                request,
                                identitySource,
                                channel,
                                ledger,
                                latest)
                            : StopResumedForward(ledger, "baseline-restored"),
                    DisposableTpmNvProbeStageV1.AdvanceStarted =>
                        ReconcileAdvance(channel, ledger, latest),
                    DisposableTpmNvProbeStageV1.Advanced =>
                        freshInvocation
                            ? RejectOldLedger(channel, ledger, latest)
                            : StopResumedForward(ledger, "advanced-restored"),
                    DisposableTpmNvProbeStageV1.OldLedgerRejected or
                    DisposableTpmNvProbeStageV1.ForwardFailed or
                    DisposableTpmNvProbeStageV1.UndefineStarted =>
                        CleanupCore(
                            request,
                            identitySource,
                            channel,
                            ledger,
                            latest),
                    _ => throw new OperatorException(OperatorReason.StateUnavailable),
                };
            }
            return Complete(
                RevalidateTerminal(channel, ledger, latest),
                ledger,
                captureEvidence);
        }
        catch (SimulatedProbeCrashExceptionV1)
        {
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            latest = ledger.ReadLatest() ?? latest;
            if (latest.Stage is not DisposableTpmNvProbeStageV1.ForwardFailed and
                not DisposableTpmNvProbeStageV1.UndefineStarted and
                not DisposableTpmNvProbeStageV1.AbsenceConfirmed and
                not DisposableTpmNvProbeStageV1.ResidualIncident)
            {
                latest = ledger.Append(
                    DisposableTpmNvProbeStageV1.ForwardFailed,
                    failure: "forward-exception");
            }
            return Complete(
                CleanupCore(request, identitySource, channel, ledger, latest),
                ledger,
                captureEvidence);
        }
    }

    private static DisposableTpmNvProbeCoordinatorResultV1 Complete(
        DisposableTpmNvProbeLedgerRecordV1 terminal,
        IFixedTpmNvProbeLedgerV1 ledger,
        bool captureEvidence) => new(
            terminal,
            captureEvidence
                ? ledger.SnapshotRecordsForEvidence()
                : Array.Empty<DisposableTpmNvProbeLedgerRecordV1>());

    internal static DisposableTpmNvProbeLedgerRecordV1 Cleanup(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger)
    {
        request.Validate();
        _ = RequireBoundRuntimeIdentity(identitySource, request);
        using IFixedTpmNvProbeLedgerLeaseV1 lease = ledger.AcquireExclusive(request);
        DisposableTpmNvProbeLedgerRecordV1 latest = ledger.ReadLatest() ??
            throw new OperatorException(OperatorReason.ApprovalRequired);
        ValidateExact(latest, request);
        if (latest.Stage is DisposableTpmNvProbeStageV1.AbsenceConfirmed or
            DisposableTpmNvProbeStageV1.ResidualIncident)
        {
            return RevalidateTerminal(channel, ledger, latest);
        }
        return CleanupCore(
            request, identitySource, channel, ledger, latest);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 Define(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger)
    {
        if (!ledger.TryClaimOperation(DisposableTpmNvProbeOperationV1.Define))
        {
            return FailAndCleanup(
                request,
                identitySource,
                channel,
                ledger,
                "define-already-claimed");
        }
        FixedTpmNvResultV1 before = Inspect(channel);
        if (before.Status != FixedTpmNvStatusV1.Absent)
        {
            return FailAndCleanup(
                request, identitySource, channel, ledger, "probe-not-absent");
        }
        ledger.Append(DisposableTpmNvProbeStageV1.DefineStarted);
        FixedTpmNvResultV1 defined = FixedTpmNvTransportV1.ParseMutation(
            channel.DefineProbeCounter(MintRuntimeBoundCapability(
                DisposableTpmNvProbeOperationV1.Define,
                request,
                identitySource,
                ledger)));
        if (defined.Status != FixedTpmNvStatusV1.Success)
        {
            return FailAndCleanup(
                request, identitySource, channel, ledger, "define-failed");
        }
        return ReconcileDefine(channel, ledger, interrupted: false);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 ReconcileDefine(
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        bool interrupted = true)
    {
        FixedTpmNvResultV1 current = Inspect(channel);
        if (current.Status == FixedTpmNvStatusV1.Uninitialized)
        {
            DisposableTpmNvProbeLedgerRecordV1 defined = ledger.Append(
                DisposableTpmNvProbeStageV1.DefinedUninitialized);
            return interrupted
                ? ledger.Append(
                    DisposableTpmNvProbeStageV1.ForwardFailed,
                    failure: "define-interrupted-no-forward")
                : defined;
        }
        if (current.Status == FixedTpmNvStatusV1.Absent)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.AbsenceConfirmed,
                failure: "define-not-observed-no-retry");
        }
        return ledger.Append(
            DisposableTpmNvProbeStageV1.ForwardFailed,
            failure: "define-outcome-not-reconcilable");
    }

    private static DisposableTpmNvProbeLedgerRecordV1 Initialize(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger)
    {
        if (!ledger.TryClaimOperation(
                DisposableTpmNvProbeOperationV1.Initialize))
        {
            return FailAndCleanup(
                request,
                identitySource,
                channel,
                ledger,
                "initialize-already-claimed");
        }
        FixedTpmNvResultV1 before = Inspect(channel);
        if (before.Status != FixedTpmNvStatusV1.Uninitialized)
        {
            return FailAndCleanup(
                request,
                identitySource,
                channel,
                ledger,
                "initialize-precondition-drift");
        }
        ledger.Append(DisposableTpmNvProbeStageV1.InitializeStarted);
        FixedTpmNvResultV1 result = FixedTpmNvTransportV1.ParseMutation(
            channel.IncrementProbeCounter(MintRuntimeBoundCapability(
                DisposableTpmNvProbeOperationV1.Initialize,
                request,
                identitySource,
                ledger)));
        if (result.Status != FixedTpmNvStatusV1.Success)
        {
            return FailAndCleanup(
                request, identitySource, channel, ledger, "initialize-failed");
        }
        return ReconcileInitialize(channel, ledger, interrupted: false);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 ReconcileInitialize(
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        bool interrupted = true)
    {
        FixedTpmNvResultV1 current = Inspect(channel);
        if (current.Status != FixedTpmNvStatusV1.Success ||
            !current.CounterValue.HasValue)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "initialize-outcome-not-reconcilable");
        }
        DisposableTpmNvProbeLedgerRecordV1 baseline = ledger.Append(
            DisposableTpmNvProbeStageV1.BaselineRecorded,
            current.CounterValue.Value);
        ledger.WriteRollbackCandidate(current.CounterValue.Value);
        return interrupted
            ? ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "initialize-interrupted-no-forward")
            : baseline;
    }

    private static DisposableTpmNvProbeLedgerRecordV1 Advance(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        DisposableTpmNvProbeLedgerRecordV1 baseline)
    {
        if (!ledger.TryClaimOperation(DisposableTpmNvProbeOperationV1.Advance))
        {
            return FailAndCleanup(
                request,
                identitySource,
                channel,
                ledger,
                "advance-already-claimed");
        }
        if (!baseline.CounterValue.HasValue ||
            baseline.CounterValue.Value == ulong.MaxValue)
        {
            return FailAndCleanup(
                request, identitySource, channel, ledger, "baseline-invalid");
        }
        ledger.WriteRollbackCandidate(baseline.CounterValue.Value);
        FixedTpmNvResultV1 before = Inspect(channel);
        if (before.Status != FixedTpmNvStatusV1.Success ||
            before.CounterValue != baseline.CounterValue)
        {
            return FailAndCleanup(
                request,
                identitySource,
                channel,
                ledger,
                "advance-precondition-drift");
        }
        ledger.Append(
            DisposableTpmNvProbeStageV1.AdvanceStarted,
            baseline.CounterValue.Value);
        FixedTpmNvResultV1 result = FixedTpmNvTransportV1.ParseMutation(
            channel.IncrementProbeCounter(MintRuntimeBoundCapability(
                DisposableTpmNvProbeOperationV1.Advance,
                request,
                identitySource,
                ledger)));
        if (result.Status != FixedTpmNvStatusV1.Success)
        {
            return FailAndCleanup(
                request, identitySource, channel, ledger, "advance-failed");
        }
        return ReconcileAdvance(
            channel, ledger, ledger.ReadLatest()!, interrupted: false);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 ReconcileAdvance(
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        DisposableTpmNvProbeLedgerRecordV1 started,
        bool interrupted = true)
    {
        if (!started.CounterValue.HasValue ||
            started.CounterValue.Value == ulong.MaxValue)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "advance-baseline-missing");
        }
        FixedTpmNvResultV1 current = Inspect(channel);
        ulong expected = started.CounterValue.Value + 1UL;
        if (current.Status != FixedTpmNvStatusV1.Success ||
            current.CounterValue != expected)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "advance-outcome-not-reconcilable");
        }
        DisposableTpmNvProbeLedgerRecordV1 advanced = ledger.Append(
            DisposableTpmNvProbeStageV1.Advanced, expected);
        return interrupted
            ? ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "advance-interrupted-no-forward")
            : advanced;
    }

    private static DisposableTpmNvProbeLedgerRecordV1 RejectOldLedger(
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        DisposableTpmNvProbeLedgerRecordV1 advanced)
    {
        FixedTpmNvResultV1 current = Inspect(channel);
        if (current.Status != FixedTpmNvStatusV1.Success ||
            !current.CounterValue.HasValue ||
            current.CounterValue != advanced.CounterValue ||
            !ledger.RejectRestoredCandidateLedger(current.CounterValue.Value))
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: "old-ledger-not-rejected");
        }
        return ledger.Append(
            DisposableTpmNvProbeStageV1.OldLedgerRejected,
            current.CounterValue.Value);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 FailAndCleanup(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        string failure)
    {
        DisposableTpmNvProbeLedgerRecordV1 latest = ledger.ReadLatest()!;
        if (latest.Stage is not DisposableTpmNvProbeStageV1.ForwardFailed and
            not DisposableTpmNvProbeStageV1.UndefineStarted)
        {
            latest = ledger.Append(
                DisposableTpmNvProbeStageV1.ForwardFailed,
                failure: failure);
        }
        return CleanupCore(
            request, identitySource, channel, ledger, latest);
    }

    private static DisposableTpmNvProbeLedgerRecordV1 CleanupCore(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        DisposableTpmNvProbeLedgerRecordV1 latest)
    {
        FixedTpmNvResultV1 current = Inspect(channel);
        if (current.Status == FixedTpmNvStatusV1.Absent)
        {
            return latest.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed
                ? latest
                : ledger.Append(DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        }
        if (current.Status is not FixedTpmNvStatusV1.Success and
            not FixedTpmNvStatusV1.Uninitialized)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ResidualIncident,
                failure: "cleanup-readback-unsafe");
        }
        if (!ledger.RunOwnsProbeForCleanup())
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ResidualIncident,
                failure: "cleanup-ownership-not-proven");
        }
        if (latest.Stage == DisposableTpmNvProbeStageV1.UndefineStarted)
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ResidualIncident,
                failure: "undefine-not-retried");
        }
        if (!ledger.TryClaimOperation(DisposableTpmNvProbeOperationV1.Undefine))
        {
            return ledger.Append(
                DisposableTpmNvProbeStageV1.ResidualIncident,
                failure: "undefine-already-claimed");
        }
        ledger.Append(DisposableTpmNvProbeStageV1.UndefineStarted);
        FixedTpmNvResultV1 undefined = FixedTpmNvTransportV1.ParseMutation(
            channel.UndefineProbeCounter(MintRuntimeBoundCapability(
                DisposableTpmNvProbeOperationV1.Undefine,
                request,
                identitySource,
                ledger)));
        FixedTpmNvResultV1 after = Inspect(channel);
        if (after.Status == FixedTpmNvStatusV1.Absent)
        {
            return ledger.Append(DisposableTpmNvProbeStageV1.AbsenceConfirmed);
        }
        return ledger.Append(
            DisposableTpmNvProbeStageV1.ResidualIncident,
            failure: undefined.Status == FixedTpmNvStatusV1.Success
                ? "absence-not-confirmed"
                : "undefine-outcome-unknown");
    }

    private static DisposableTpmNvProbeRuntimeIdentityV1
        RequireBoundRuntimeIdentity(
            IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
            DisposableTpmNvProbeExecutionRequestV1 request)
    {
        DisposableTpmNvProbeRuntimeIdentityV1 identity =
            DisposableTpmNvProbeApprovalPacketFactoryV1.ReadStableIdentity(
                identitySource,
                request.RunId);
        if (!DisposableTpmNvProbeApprovalPacketFactoryV1.MatchesRequest(
                identity,
                request) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                request.CapabilityContractSha256,
                DisposableTpmNvProbeCapabilityContractV1.Sha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return identity;
    }

    private static DisposableTpmNvProbeCapabilityV1
        MintRuntimeBoundCapability(
            DisposableTpmNvProbeOperationV1 operation,
            DisposableTpmNvProbeExecutionRequestV1 request,
            IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
            IFixedTpmNvProbeLedgerV1 ledger)
    {
        DisposableTpmNvProbeCapabilityV1 ledgerCapability =
            ledger.MintOneUseCapability(operation, request);
        return new DisposableTpmNvProbeCapabilityV1(operation, expected =>
        {
            try
            {
                DisposableTpmNvProbeRuntimeIdentityV1 identity =
                    identitySource.ReadForRun(request.RunId);
                return DisposableTpmNvProbeApprovalPacketFactoryV1
                        .MatchesRequest(identity, request) &&
                    OwnerApprovalTrustRootV1.FixedEquals(
                        request.CapabilityContractSha256,
                        DisposableTpmNvProbeCapabilityContractV1.Sha256) &&
                    ledgerCapability.TryConsume(expected);
            }
            catch (Exception exception) when (
                exception is not OutOfMemoryException)
            {
                return false;
            }
        });
    }

    private static void ValidateExact(
        DisposableTpmNvProbeLedgerRecordV1 record,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                record.RequestSha256, request.RequestSha256()) ||
            !OwnerApprovalTrustRootV1.FixedEquals(record.RunId, request.RunId) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.SourceCommit, request.SourceCommit) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.SourceTree, request.SourceTree) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.MachineBindingSha256,
                request.MachineBindingSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.ExecutorBindingSha256,
                request.ExecutorBindingSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.CapabilityContractSha256,
                request.CapabilityContractSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.ExpectedStateSha256, request.ExpectedStateSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.ApprovedPlanSha256, request.ApprovedPlanSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static DisposableTpmNvProbeLedgerRecordV1 StopResumedForward(
        IFixedTpmNvProbeLedgerV1 ledger,
        string failure) => ledger.Append(
            DisposableTpmNvProbeStageV1.ForwardFailed,
            failure: failure);

    private static DisposableTpmNvProbeLedgerRecordV1 RevalidateTerminal(
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        DisposableTpmNvProbeLedgerRecordV1 latest)
    {
        if (latest.Stage == DisposableTpmNvProbeStageV1.ResidualIncident)
        {
            return latest;
        }
        FixedTpmNvResultV1 current = Inspect(channel);
        return current.Status == FixedTpmNvStatusV1.Absent
            ? latest
            : ledger.Append(
                DisposableTpmNvProbeStageV1.ResidualIncident,
                failure: "terminal-absence-drift");
    }

    private static void RequireApprovedPreparation(
        DisposableTpmNvProbePreparationV1 preparation,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        if (!preparation.Ready || preparation.MutatesSystem ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                preparation.StateSha256, request.ExpectedStateSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                preparation.PlanSha256, request.ApprovedPlanSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }
}

internal sealed class WindowsTbsFixedTpmNvProbeCommandChannelV1 :
    IFixedTpmNvProbeCommandChannelV1
{
    private readonly WindowsTbsFixedTpmNvCommandChannelV1 _readOnly = new();

    public TbsFixedCommandResultV1 ReadProbePublic() =>
        _readOnly.ReadProbePublic();

    public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
        _readOnly.ReadProbeHandleCapability();

    public TbsFixedCommandResultV1 ReadProbeCounter() =>
        _readOnly.ReadProbeCounter();

    public TbsFixedCommandResultV1 DefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) =>
        Submit(
            DisposableTpmNvProbeOperationV1.Define,
            capability,
            FixedTpmNvCodecV1.DefineProbe);

    public TbsFixedCommandResultV1 IncrementProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability)
    {
        ArgumentNullException.ThrowIfNull(capability);
        return capability.Operation is
            DisposableTpmNvProbeOperationV1.Initialize or
            DisposableTpmNvProbeOperationV1.Advance
            ? Submit(
                capability.Operation,
                capability,
                FixedTpmNvCodecV1.IncrementProbe)
            : new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
    }

    public TbsFixedCommandResultV1 UndefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) =>
        Submit(
            DisposableTpmNvProbeOperationV1.Undefine,
            capability,
            FixedTpmNvCodecV1.UndefineProbe);

    private static TbsFixedCommandResultV1 Submit(
        DisposableTpmNvProbeOperationV1 expected,
        DisposableTpmNvProbeCapabilityV1 capability,
        Func<ReadOnlySpan<byte>, byte[]> commandFactory)
    {
        ArgumentNullException.ThrowIfNull(capability);
        return WindowsTbsFixedTpmNvCommandChannelV1.SubmitOwnerMutation(
            commandFactory,
            () => capability.TryConsume(expected));
    }
}

internal sealed class ProductionFixedTpmNvProbeLedgerV1 :
    IFixedTpmNvProbeLedgerV1
{
    private const int MaximumRecordBytes = 16 * 1024;
    private readonly string _root;
    private FileStream? _lock;
    private DisposableTpmNvProbeExecutionRequestV1? _request;
    private readonly List<DisposableTpmNvProbeLedgerRecordV1> _records = [];
    private readonly List<string> _recordDigests = [];

    private ProductionFixedTpmNvProbeLedgerV1(string root)
    {
        _root = Path.GetFullPath(root);
    }

    internal static ProductionFixedTpmNvProbeLedgerV1 CreateProduction()
    {
        string local = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData);
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(local))
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        return new(Path.Combine(local, "WvacTest", "owner-trust-nv-probe-v1"));
    }

    internal static ProductionFixedTpmNvProbeLedgerV1 CreateForSelfTest(
        string root) => new(root);

    public bool RunOwnedLedgerPresent(string runId)
    {
        if (!ContractPatterns.IsRunId(runId))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        OwnerTrustPathKindV1 rootKind =
            OwnerTrustReadOnlyPathProbeV1.Probe(_root);
        if (rootKind == OwnerTrustPathKindV1.Missing)
        {
            return false;
        }
        if (rootKind != OwnerTrustPathKindV1.Directory)
        {
            return true;
        }
        try
        {
            PathGuard.RequireNoReparseComponents(_root);
            foreach (string entry in Directory.EnumerateFileSystemEntries(_root))
            {
                if (string.Equals(
                        Path.GetFileName(entry),
                        "probe.lock",
                        StringComparison.Ordinal))
                {
                    continue;
                }
                return true;
            }
            return false;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    public IFixedTpmNvProbeLedgerLeaseV1 AcquireExclusive(
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        if (_lock is not null)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        request.Validate();
        RequireLocalFixedStorage();
        EnsureProtectedDirectory(_root);
        string lockPath = Path.Combine(_root, "probe.lock");
        try
        {
            _lock = new FileStream(
                lockPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.WriteThrough);
            PathGuard.RequireNoReparse(lockPath);
            ProtectedAcl.ProtectFile(lockPath);
            ProtectedAcl.VerifyFile(lockPath);
            string runPath = Path.Combine(_root, request.RunId);
            string guardPath = Path.Combine(_root, "operation-claims");
            EnsureExactRootEntries(runPath, guardPath, lockPath);
            _request = request;
            VerifyOperationClaimDirectory(guardPath);
            LoadRecords(runPath);
            if (_records.Count > 0)
            {
                RequireExactRecord(_records[^1], request);
            }
            return new Lease(this);
        }
        catch
        {
            Release();
            throw;
        }
    }

    public DisposableTpmNvProbeLedgerRecordV1? ReadLatest()
    {
        RequireLease();
        return _records.Count == 0 ? null : _records[^1];
    }

    public IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1>
        SnapshotRecordsForEvidence()
    {
        RequireLease();
        return _records.ToArray();
    }

    public DisposableTpmNvProbeLedgerRecordV1 Append(
        DisposableTpmNvProbeStageV1 stage,
        ulong? counter = null,
        string? failure = null)
    {
        RequireLease();
        DisposableTpmNvProbeExecutionRequestV1 request = _request!;
        int sequence = _records.Count;
        var record = new DisposableTpmNvProbeLedgerRecordV1(
            sequence,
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
            sequence == 0 ? new string('0', 64) : _recordDigests[^1],
            counter.HasValue ? counter.Value.ToString("x16") : null,
            failure);
        byte[] canonical = Serialize(record);
        string digest = StrictJson.Sha256Hex(canonical);
        string runPath = Path.Combine(_root, request.RunId);
        string leaf = $"{sequence:D4}-{StageName(stage)}.json";
        string finalPath = Path.Combine(runPath, leaf);
        string tempPath = Path.Combine(
            runPath,
            $"{sequence:D4}-{Guid.NewGuid():N}.tmp");
        try
        {
            using (FileStream temp = new(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                ProtectedAcl.ProtectFile(tempPath);
                temp.Write(canonical);
                temp.Flush(flushToDisk: true);
            }
            PathGuard.RequireNoReparse(tempPath);
            ProtectedAcl.VerifyFile(tempPath);
            AtomicFile.MoveNoReplaceWriteThrough(tempPath, finalPath);
            PathGuard.RequireNoReparse(finalPath);
            ProtectedAcl.VerifyFile(finalPath);
            byte[] readback = OwnerApprovalTrustRootFileV1.ReadBounded(
                finalPath, MaximumRecordBytes);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(canonical, readback))
                {
                    throw new OperatorException(OperatorReason.StateUnavailable);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(readback);
            }
            _records.Add(record);
            _recordDigests.Add(digest);
            return record;
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    public bool RunOwnsProbeForCleanup()
    {
        RequireLease();
        return _records.Any(static record =>
            record.Stage == DisposableTpmNvProbeStageV1.DefinedUninitialized);
    }

    public bool TryClaimOperation(DisposableTpmNvProbeOperationV1 operation)
    {
        RequireLease();
        DisposableTpmNvProbeLedgerRecordV1 latest = ReadLatest() ??
            throw new OperatorException(OperatorReason.ApprovalRequired);
        bool stageAllowed = operation switch
        {
            DisposableTpmNvProbeOperationV1.Define =>
                latest.Stage == DisposableTpmNvProbeStageV1.Prepared,
            DisposableTpmNvProbeOperationV1.Initialize =>
                latest.Stage == DisposableTpmNvProbeStageV1.DefinedUninitialized,
            DisposableTpmNvProbeOperationV1.Advance =>
                latest.Stage == DisposableTpmNvProbeStageV1.BaselineRecorded,
            DisposableTpmNvProbeOperationV1.Undefine =>
                latest.Stage is not DisposableTpmNvProbeStageV1.UndefineStarted and
                    not DisposableTpmNvProbeStageV1.AbsenceConfirmed and
                    not DisposableTpmNvProbeStageV1.ResidualIncident &&
                RunOwnsProbeForCleanup(),
            _ => false,
        };
        if (!stageAllowed)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        string operationName = operation.ToString().ToLowerInvariant();
        string path = Path.Combine(
            _root, "operation-claims", $"{operationName}.claim.json");
        byte[] canonical = SerializeOperationClaim(operation);
        try
        {
            if (File.Exists(path))
            {
                PathGuard.RequireNoReparse(path);
                ProtectedAcl.VerifyFile(path);
                OperationClaimReadStateV1 state =
                    ReadOperationClaim(path, operation);
                if (state == OperationClaimReadStateV1.Conflict)
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                return false;
            }
            string tempPath = Path.Combine(
                _root,
                "operation-claims",
                $"{operationName}-{Guid.NewGuid():N}.claim.tmp");
            using (FileStream stream = new(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                ProtectedAcl.ProtectFile(tempPath);
                stream.Write(canonical);
                stream.Flush(flushToDisk: true);
            }
            PathGuard.RequireNoReparse(tempPath);
            ProtectedAcl.VerifyFile(tempPath);
            AtomicFile.MoveNoReplaceWriteThrough(tempPath, path);
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
            if (ReadOperationClaim(path, operation) !=
                OperationClaimReadStateV1.ExactConsumed)
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    public DisposableTpmNvProbeCapabilityV1 MintOneUseCapability(
        DisposableTpmNvProbeOperationV1 operation,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        RequireLease();
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                request.RequestSha256(), _request!.RequestSha256()))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return new DisposableTpmNvProbeCapabilityV1(
            operation,
            candidate => CapabilityStillHeld(candidate, request));
    }

    public void WriteRollbackCandidate(ulong baselineCounter)
    {
        RequireLease();
        string path = Path.Combine(_root, _request!.RunId, "rollback-candidate.json");
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_OWNER_TRUST_NV_PROBE_ROLLBACK_CANDIDATE_V1",
                ["runId"] = _request.RunId,
                ["requestSha256"] = _request.RequestSha256(),
                ["counterHex16"] = baselineCounter.ToString("x16"),
            }));
        try
        {
            if (File.Exists(path))
            {
                if (!RollbackCandidateMatches(path, baselineCounter))
                {
                    throw new OperatorException(OperatorReason.ApprovalRequired);
                }
                return;
            }
            using FileStream stream = new(
                path,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough);
            ProtectedAcl.ProtectFile(path);
            stream.Write(canonical);
            stream.Flush(flushToDisk: true);
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    public bool RejectRestoredCandidateLedger(ulong currentCounter)
    {
        RequireLease();
        string path = Path.Combine(_root, _request!.RunId, "rollback-candidate.json");
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            path, MaximumRecordBytes);
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema", "runId", "requestSha256", "counterHex16");
            _ = StrictJson.RequireLiteral(
                value["schema"],
                "WVAC_OWNER_TRUST_NV_PROBE_ROLLBACK_CANDIDATE_V1");
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.RequireRunId(value["runId"]), _request.RunId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.RequireSha256(value["requestSha256"]),
                    _request.RequestSha256()))
            {
                return false;
            }
            string counter = StrictJson.RequireString(value["counterHex16"], 16);
            return counter.Length == 16 &&
                ulong.TryParse(
                    counter,
                    System.Globalization.NumberStyles.AllowHexSpecifier,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out ulong baseline) &&
                baseline != ulong.MaxValue && currentCounter == baseline + 1UL;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private bool RollbackCandidateMatches(string path, ulong baselineCounter)
    {
        PathGuard.RequireNoReparse(path);
        ProtectedAcl.VerifyFile(path);
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            path, MaximumRecordBytes);
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                document.RootElement,
                "schema", "runId", "requestSha256", "counterHex16");
            _ = StrictJson.RequireLiteral(
                value["schema"],
                "WVAC_OWNER_TRUST_NV_PROBE_ROLLBACK_CANDIDATE_V1");
            string counter = StrictJson.RequireString(value["counterHex16"], 16);
            return OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.RequireRunId(value["runId"]), _request!.RunId) &&
                OwnerApprovalTrustRootV1.FixedEquals(
                    StrictJson.RequireSha256(value["requestSha256"]),
                    _request.RequestSha256()) &&
                counter.Equals(
                    baselineCounter.ToString("x16"),
                    StringComparison.Ordinal);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private bool CapabilityStillHeld(
        DisposableTpmNvProbeOperationV1 operation,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        DisposableTpmNvProbeLedgerRecordV1? latest =
            _records.Count == 0 ? null : _records[^1];
        if (_lock is null || _request is null || latest is null ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                request.RequestSha256(), _request.RequestSha256()))
        {
            return false;
        }
        return operation switch
        {
            DisposableTpmNvProbeOperationV1.Define =>
                latest.Stage == DisposableTpmNvProbeStageV1.DefineStarted,
            DisposableTpmNvProbeOperationV1.Initialize =>
                latest.Stage == DisposableTpmNvProbeStageV1.InitializeStarted,
            DisposableTpmNvProbeOperationV1.Advance =>
                latest.Stage == DisposableTpmNvProbeStageV1.AdvanceStarted,
            DisposableTpmNvProbeOperationV1.Undefine =>
                latest.Stage == DisposableTpmNvProbeStageV1.UndefineStarted,
            _ => false,
        };
    }

    private void LoadRecords(string runPath)
    {
        _records.Clear();
        _recordDigests.Clear();
        string[] files = Directory.GetFiles(runPath, "*.json")
            .Where(static path => !string.Equals(
                Path.GetFileName(path),
                "rollback-candidate.json",
                StringComparison.Ordinal))
            .OrderBy(static path => path, StringComparer.Ordinal)
            .ToArray();
        foreach (string file in files)
        {
            LoadFinalRecord(file);
        }
        RecoverInterruptedAppend(runPath);
    }

    private void LoadFinalRecord(string file)
    {
        PathGuard.RequireNoReparse(file);
        ProtectedAcl.VerifyFile(file);
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            file, MaximumRecordBytes);
        try
        {
            DisposableTpmNvProbeLedgerRecordV1 record = Parse(bytes);
            RequireNextRecord(record, Path.GetFileName(file));
            _records.Add(record);
            _recordDigests.Add(StrictJson.Sha256Hex(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void RecoverInterruptedAppend(string runPath)
    {
        string[] temps = Directory.GetFiles(runPath, "*.tmp");
        if (temps.Length == 0)
        {
            return;
        }
        if (temps.Length != 1 || !IsExpectedTempLeaf(
                Path.GetFileName(temps[0]), _records.Count))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        string tempPath = temps[0];
        PathGuard.RequireNoReparse(tempPath);
        ProtectedAcl.VerifyFile(tempPath);
        byte[] bytes = OwnerApprovalTrustRootFileV1.ReadBounded(
            tempPath, MaximumRecordBytes);
        try
        {
            DisposableTpmNvProbeLedgerRecordV1 record;
            try
            {
                record = Parse(bytes);
                byte[] canonical = Serialize(record);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(
                            canonical, bytes))
                    {
                        throw new OperatorException(
                            OperatorReason.ApprovalRequired);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(canonical);
                }
            }
            catch (OperatorException)
            {
                File.Delete(tempPath);
                return;
            }
            string finalLeaf =
                $"{record.Sequence:D4}-{StageName(record.Stage)}.json";
            RequireNextRecord(record, finalLeaf);
            string finalPath = Path.Combine(runPath, finalLeaf);
            if (OwnerTrustReadOnlyPathProbeV1.Probe(finalPath) !=
                OwnerTrustPathKindV1.Missing)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            AtomicFile.MoveNoReplaceWriteThrough(tempPath, finalPath);
            PathGuard.RequireNoReparse(finalPath);
            ProtectedAcl.VerifyFile(finalPath);
            _records.Add(record);
            _recordDigests.Add(StrictJson.Sha256Hex(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void RequireNextRecord(
        DisposableTpmNvProbeLedgerRecordV1 record,
        string leaf)
    {
        if (record.Sequence != _records.Count ||
            !string.Equals(
                leaf,
                $"{record.Sequence:D4}-{StageName(record.Stage)}.json",
                StringComparison.Ordinal) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                record.PreviousRecordSha256,
                _recordDigests.Count == 0
                    ? new string('0', 64)
                    : _recordDigests[^1]))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        RequireExactRecord(record, _request!);
    }

    private static bool IsExpectedTempLeaf(string leaf, int sequence)
    {
        string prefix = $"{sequence:D4}-";
        if (!leaf.StartsWith(prefix, StringComparison.Ordinal) ||
            !leaf.EndsWith(".tmp", StringComparison.Ordinal) ||
            leaf.Length != prefix.Length + 32 + 4)
        {
            return false;
        }
        return leaf.AsSpan(prefix.Length, 32).IndexOfAnyExcept(
            "0123456789abcdef") < 0;
    }

    private void EnsureExactRootEntries(
        string requestedRunPath,
        string guardPath,
        string lockPath)
    {
        foreach (string path in Directory.EnumerateFileSystemEntries(_root))
        {
            bool allowed = string.Equals(
                    path, requestedRunPath, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(
                    path, guardPath, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(path, lockPath, StringComparison.OrdinalIgnoreCase);
            if (!allowed)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
        EnsureProtectedDirectory(guardPath);
        EnsureProtectedDirectory(requestedRunPath);
    }

    private byte[] SerializeOperationClaim(
        DisposableTpmNvProbeOperationV1 operation) =>
        StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = "WVAC_OWNER_TRUST_NV_PROBE_OPERATION_CLAIM_V1",
                ["runId"] = _request!.RunId,
                ["requestSha256"] = _request.RequestSha256(),
                ["operation"] = operation.ToString().ToLowerInvariant(),
            }));

    private void VerifyOperationClaimDirectory(string guardPath)
    {
        var allowed = Enum.GetValues<DisposableTpmNvProbeOperationV1>()
            .ToDictionary(
                static operation =>
                    $"{operation.ToString().ToLowerInvariant()}.claim.json",
                static operation => operation,
                StringComparer.Ordinal);
        string[] entries = Directory.EnumerateFileSystemEntries(guardPath)
            .OrderBy(static path => path, StringComparer.Ordinal)
            .ToArray();
        string[] temps = entries
            .Where(path => TryParseOperationClaimTempLeaf(
                Path.GetFileName(path), out _))
            .ToArray();
        if (temps.Length > 1)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        if (temps.Length == 1)
        {
            string tempPath = temps[0];
            _ = TryParseOperationClaimTempLeaf(
                Path.GetFileName(tempPath),
                out DisposableTpmNvProbeOperationV1 operation);
            string finalPath = Path.Combine(
                guardPath,
                $"{operation.ToString().ToLowerInvariant()}.claim.json");
            PathGuard.RequireNoReparse(tempPath);
            if (OwnerTrustReadOnlyPathProbeV1.Probe(finalPath) !=
                OwnerTrustPathKindV1.Missing)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            File.Delete(tempPath);
        }
        foreach (string path in entries.Except(temps, StringComparer.Ordinal))
        {
            string leaf = Path.GetFileName(path);
            if (!allowed.TryGetValue(leaf, out DisposableTpmNvProbeOperationV1 operation))
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.VerifyFile(path);
            if (ReadOperationClaim(path, operation) ==
                OperationClaimReadStateV1.Conflict)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
    }

    private static bool TryParseOperationClaimTempLeaf(
        string leaf,
        out DisposableTpmNvProbeOperationV1 operation)
    {
        operation = default;
        const string suffix = ".claim.tmp";
        if (!leaf.EndsWith(suffix, StringComparison.Ordinal))
        {
            return false;
        }
        int separator = leaf.IndexOf('-', StringComparison.Ordinal);
        if (separator <= 0 ||
            leaf.Length != separator + 1 + 32 + suffix.Length ||
            leaf.AsSpan(separator + 1, 32).IndexOfAnyExcept(
                "0123456789abcdef") >= 0 ||
            !Enum.TryParse(
                leaf.AsSpan(0, separator),
                ignoreCase: true,
                out operation) ||
            !string.Equals(
                operation.ToString(),
                leaf[..separator],
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return true;
    }

    private OperationClaimReadStateV1 ReadOperationClaim(
        string path,
        DisposableTpmNvProbeOperationV1 operation)
    {
        byte[] actual = OwnerApprovalTrustRootFileV1.ReadBounded(
            path, MaximumRecordBytes);
        try
        {
            string runId;
            string requestSha;
            try
            {
                using JsonDocument document = StrictJson.Parse(actual);
                Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                    document.RootElement,
                    "schema", "runId", "requestSha256", "operation");
                _ = StrictJson.RequireLiteral(
                    value["schema"],
                    "WVAC_OWNER_TRUST_NV_PROBE_OPERATION_CLAIM_V1");
                _ = StrictJson.RequireLiteral(
                    value["operation"],
                    operation.ToString().ToLowerInvariant());
                runId = StrictJson.RequireRunId(value["runId"]);
                requestSha = StrictJson.RequireSha256(value["requestSha256"]);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return OperationClaimReadStateV1.AmbiguousConsumed;
            }
            if (!OwnerApprovalTrustRootV1.FixedEquals(
                    runId, _request!.RunId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    requestSha, _request.RequestSha256()))
            {
                return OperationClaimReadStateV1.Conflict;
            }
            byte[] expected = SerializeOperationClaim(operation);
            try
            {
                return CryptographicOperations.FixedTimeEquals(expected, actual)
                    ? OperationClaimReadStateV1.ExactConsumed
                    : OperationClaimReadStateV1.Conflict;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expected);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }
    }

    private enum OperationClaimReadStateV1
    {
        ExactConsumed,
        AmbiguousConsumed,
        Conflict,
    }

    private static void EnsureProtectedDirectory(string path)
    {
        OwnerTrustPathKindV1 kind = OwnerTrustReadOnlyPathProbeV1.Probe(path);
        if (kind == OwnerTrustPathKindV1.Missing)
        {
            Directory.CreateDirectory(path);
            PathGuard.RequireNoReparse(path);
            ProtectedAcl.ProtectDirectory(path);
        }
        else if (kind != OwnerTrustPathKindV1.Directory)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        PathGuard.RequireNoReparseComponents(path);
        ProtectedAcl.VerifyDirectory(path);
    }

    private void RequireLocalFixedStorage()
    {
        try
        {
            string? volume = Path.GetPathRoot(_root);
            if (!Path.IsPathFullyQualified(_root) ||
                string.IsNullOrWhiteSpace(volume) || volume.Length != 3)
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
            DriveInfo drive = new(volume);
            if (drive.DriveType != DriveType.Fixed ||
                drive.DriveFormat is not "NTFS" and not "ReFS")
            {
                throw new OperatorException(OperatorReason.ApprovalRequired);
            }
        }
        catch (OperatorException)
        {
            throw;
        }
        catch
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private void RequireLease()
    {
        if (_lock is null || _request is null)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
    }

    private void Release()
    {
        _lock?.Dispose();
        _lock = null;
        _request = null;
        _records.Clear();
        _recordDigests.Clear();
    }

    private static byte[] Serialize(DisposableTpmNvProbeLedgerRecordV1 value) =>
        StrictJson.Canonicalize(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_OWNER_TRUST_NV_PROBE_LEDGER_RECORD_V1",
            ["sequence"] = value.Sequence,
            ["stage"] = StageName(value.Stage),
            ["runId"] = value.RunId,
            ["requestSha256"] = value.RequestSha256,
            ["sourceCommit"] = value.SourceCommit,
            ["sourceTree"] = value.SourceTree,
            ["machineBindingSha256"] = value.MachineBindingSha256,
            ["executorBindingSha256"] = value.ExecutorBindingSha256,
            ["capabilityContractSha256"] =
                value.CapabilityContractSha256,
            ["expectedStateSha256"] = value.ExpectedStateSha256,
            ["approvedPlanSha256"] = value.ApprovedPlanSha256,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["previousRecordSha256"] = value.PreviousRecordSha256,
            ["counterHex16"] = value.CounterHex16,
            ["failure"] = value.Failure,
        }));

    private static DisposableTpmNvProbeLedgerRecordV1 Parse(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            document.RootElement,
            "schema", "sequence", "stage", "runId", "requestSha256",
            "sourceCommit", "sourceTree", "machineBindingSha256",
            "executorBindingSha256", "capabilityContractSha256",
            "expectedStateSha256", "approvedPlanSha256", "probeIndex",
            "previousRecordSha256", "counterHex16", "failure");
        _ = StrictJson.RequireLiteral(
            value["schema"], "WVAC_OWNER_TRUST_NV_PROBE_LEDGER_RECORD_V1");
        _ = StrictJson.RequireLiteral(
            value["probeIndex"], $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}");
        string? counter = value["counterHex16"].ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireString(value["counterHex16"], 16);
        if (counter is not null &&
            (counter.Length != 16 || !counter.All(static c =>
                c is >= '0' and <= '9' or >= 'a' and <= 'f')))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        string? failure = value["failure"].ValueKind == JsonValueKind.Null
            ? null
            : StrictJson.RequireString(value["failure"], 128);
        string stageName = StrictJson.RequireString(value["stage"], 32);
        if (!Enum.TryParse(
                stageName,
                ignoreCase: false,
                out DisposableTpmNvProbeStageV1 stage) ||
            !string.Equals(StageName(stage), stageName, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        return new(
            StrictJson.RequireInteger(value["sequence"], 0, 64),
            stage,
            StrictJson.RequireRunId(value["runId"]),
            StrictJson.RequireSha256(value["requestSha256"]),
            StrictJson.RequireGitObject(value["sourceCommit"]),
            StrictJson.RequireGitObject(value["sourceTree"]),
            StrictJson.RequireSha256(value["machineBindingSha256"]),
            StrictJson.RequireSha256(value["executorBindingSha256"]),
            StrictJson.RequireSha256(value["capabilityContractSha256"]),
            StrictJson.RequireSha256(value["expectedStateSha256"]),
            StrictJson.RequireSha256(value["approvedPlanSha256"]),
            StrictJson.RequireSha256(value["previousRecordSha256"]),
            counter,
            failure);
    }

    private static string StageName(DisposableTpmNvProbeStageV1 stage) =>
        stage.ToString();

    private static void RequireExactRecord(
        DisposableTpmNvProbeLedgerRecordV1 record,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                record.RequestSha256, request.RequestSha256()) ||
            !OwnerApprovalTrustRootV1.FixedEquals(record.RunId, request.RunId))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private sealed class Lease : IFixedTpmNvProbeLedgerLeaseV1
    {
        private ProductionFixedTpmNvProbeLedgerV1? _owner;
        internal Lease(ProductionFixedTpmNvProbeLedgerV1 owner) => _owner = owner;
        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.Release();
    }
}

internal sealed class SimulatedProbeCrashExceptionV1 : Exception
{
}
