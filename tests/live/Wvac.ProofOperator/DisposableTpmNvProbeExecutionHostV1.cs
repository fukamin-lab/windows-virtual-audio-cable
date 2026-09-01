using System.Security.Cryptography;
using System.Text.Json;

namespace Wvac.ProofOperator;

internal interface IDisposableTpmNvProbeExecutionRunnerV1
{
    void RequireReady();

    DisposableTpmNvProbeExecutionOutcomeV1 Execute(
        DisposableTpmNvProbeExecutionRequestV1 request);
}

internal sealed record DisposableTpmNvProbeExecutionOutcomeV1(
    bool Pass,
    bool CleanupAbsenceConfirmed,
    bool ResidualIncident,
    bool LocalEvidenceWritten,
    bool TpmMutationMayHaveOccurred,
    string TerminalStage,
    int TerminalSequence,
    string? FailureCode,
    int ReadOnlyTpmCommandSubmitCount,
    int DefineSubmitCount,
    int IncrementSubmitCount,
    int UndefineSubmitCount)
{
    internal static DisposableTpmNvProbeExecutionOutcomeV1 Create(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1> history,
        DisposableTpmNvProbeExecutionTelemetryChannelV1 telemetry)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(history);
        ArgumentNullException.ThrowIfNull(telemetry);
        if (history.Count == 0)
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }

        DisposableTpmNvProbeLedgerRecordV1 terminal = history[^1];
        bool exactSuccess = IsExactSuccessHistory(request, history) &&
            telemetry.DefineSubmitCount == 1 &&
            telemetry.IncrementSubmitCount == 2 &&
            telemetry.UndefineSubmitCount == 1;
        string? failure = history
            .LastOrDefault(static record => record.Failure is not null)
            ?.Failure;
        bool mutationMayHaveOccurred =
            telemetry.TotalMutationSubmitCount > 0 ||
            history.Any(static record =>
                record.Stage >= DisposableTpmNvProbeStageV1.DefineStarted);
        return new(
            exactSuccess,
            terminal.Stage == DisposableTpmNvProbeStageV1.AbsenceConfirmed,
            terminal.Stage == DisposableTpmNvProbeStageV1.ResidualIncident,
            LocalEvidenceWritten: true,
            mutationMayHaveOccurred,
            terminal.Stage.ToString(),
            terminal.Sequence,
            failure,
            telemetry.ReadOnlySubmitCount,
            telemetry.DefineSubmitCount,
            telemetry.IncrementSubmitCount,
            telemetry.UndefineSubmitCount);
    }

    private static bool IsExactSuccessHistory(
        DisposableTpmNvProbeExecutionRequestV1 request,
        IReadOnlyList<DisposableTpmNvProbeLedgerRecordV1> history)
    {
        DisposableTpmNvProbeStageV1[] expected =
        [
            DisposableTpmNvProbeStageV1.Prepared,
            DisposableTpmNvProbeStageV1.DefineStarted,
            DisposableTpmNvProbeStageV1.DefinedUninitialized,
            DisposableTpmNvProbeStageV1.InitializeStarted,
            DisposableTpmNvProbeStageV1.BaselineRecorded,
            DisposableTpmNvProbeStageV1.AdvanceStarted,
            DisposableTpmNvProbeStageV1.Advanced,
            DisposableTpmNvProbeStageV1.OldLedgerRejected,
            DisposableTpmNvProbeStageV1.UndefineStarted,
            DisposableTpmNvProbeStageV1.AbsenceConfirmed,
        ];
        if (history.Count != expected.Length)
        {
            return false;
        }

        string requestSha = request.RequestSha256();
        for (int index = 0; index < history.Count; index++)
        {
            DisposableTpmNvProbeLedgerRecordV1 record = history[index];
            if (record.Sequence != index || record.Stage != expected[index] ||
                record.Failure is not null ||
                !OwnerApprovalTrustRootV1.FixedEquals(record.RunId, request.RunId) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    record.RequestSha256, requestSha) ||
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
                    record.ExpectedStateSha256,
                    request.ExpectedStateSha256) ||
                !OwnerApprovalTrustRootV1.FixedEquals(
                    record.ApprovedPlanSha256,
                    request.ApprovedPlanSha256))
            {
                return false;
            }
        }

        ulong? baseline = history[4].CounterValue;
        return baseline.HasValue && baseline.Value != ulong.MaxValue &&
            history[5].CounterValue == baseline &&
            history[6].CounterValue == baseline + 1UL &&
            history[7].CounterValue == baseline + 1UL;
    }
}

internal sealed class DisposableTpmNvProbeExecutionTelemetryChannelV1(
    IFixedTpmNvProbeCommandChannelV1 inner) : IFixedTpmNvProbeCommandChannelV1
{
    private readonly IFixedTpmNvProbeCommandChannelV1 _inner =
        inner ?? throw new ArgumentNullException(nameof(inner));

    internal int ReadOnlySubmitCount { get; private set; }
    internal int DefineSubmitCount { get; private set; }
    internal int IncrementSubmitCount { get; private set; }
    internal int UndefineSubmitCount { get; private set; }
    internal int TotalMutationSubmitCount =>
        DefineSubmitCount + IncrementSubmitCount + UndefineSubmitCount;

    public TbsFixedCommandResultV1 ReadProbePublic() =>
        RecordRead(_inner.ReadProbePublic());

    public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
        RecordRead(_inner.ReadProbeHandleCapability());

    public TbsFixedCommandResultV1 ReadProbeCounter() =>
        RecordRead(_inner.ReadProbeCounter());

    public TbsFixedCommandResultV1 DefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) =>
        RecordMutation(
            _inner.DefineProbeCounter(capability),
            DisposableTpmNvProbeOperationV1.Define);

    public TbsFixedCommandResultV1 IncrementProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) =>
        RecordMutation(
            _inner.IncrementProbeCounter(capability),
            capability.Operation);

    public TbsFixedCommandResultV1 UndefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) =>
        RecordMutation(
            _inner.UndefineProbeCounter(capability),
            DisposableTpmNvProbeOperationV1.Undefine);

    private TbsFixedCommandResultV1 RecordRead(TbsFixedCommandResultV1 result)
    {
        if (result.SubmitAttempted)
        {
            ReadOnlySubmitCount = checked(ReadOnlySubmitCount + 1);
        }
        return result;
    }

    private TbsFixedCommandResultV1 RecordMutation(
        TbsFixedCommandResultV1 result,
        DisposableTpmNvProbeOperationV1 operation)
    {
        if (!result.SubmitAttempted)
        {
            return result;
        }
        switch (operation)
        {
            case DisposableTpmNvProbeOperationV1.Define:
                DefineSubmitCount = checked(DefineSubmitCount + 1);
                break;
            case DisposableTpmNvProbeOperationV1.Initialize:
            case DisposableTpmNvProbeOperationV1.Advance:
                IncrementSubmitCount = checked(IncrementSubmitCount + 1);
                break;
            case DisposableTpmNvProbeOperationV1.Undefine:
                UndefineSubmitCount = checked(UndefineSubmitCount + 1);
                break;
            default:
                throw new OperatorException(OperatorReason.InternalFailure);
        }
        return result;
    }
}

internal sealed class ProductionDisposableTpmNvProbeExecutionRunnerV1 :
    IDisposableTpmNvProbeExecutionRunnerV1
{
    public void RequireReady()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new OperatorException(OperatorReason.UnsupportedPlatform);
        }
        RequireAdministrator();
    }

    internal static void RequireAdministrator()
    {
        if (!WindowsTbsFixedTpmNvCommandChannelV1.IsAdministrator())
        {
            throw new OperatorException(OperatorReason.ElevationRequired);
        }
    }

    public DisposableTpmNvProbeExecutionOutcomeV1 Execute(
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var identity =
            WindowsDisposableTpmNvProbeRuntimeIdentitySourceV1.CreateProduction();
        var channel = new DisposableTpmNvProbeExecutionTelemetryChannelV1(
            new WindowsTbsFixedTpmNvProbeCommandChannelV1());
        ProductionFixedTpmNvProbeLedgerV1 ledger =
            ProductionFixedTpmNvProbeLedgerV1.CreateProduction();
        DisposableTpmNvProbeCoordinatorResultV1 result =
            DisposableTpmNvProbeCoordinatorV1.ExecuteWithEvidence(
            request,
            identity,
            channel,
            ledger);
        return DisposableTpmNvProbeExecutionOutcomeV1.Create(
            request,
            result.History,
            channel);
    }
}

internal static class DisposableTpmNvProbeExecutionHostV1
{
    private const int MaximumPacketBytes = 8 * 1024;
    private const string Command =
        "execute-disposable-tpm-nv-probe-approved";
    private const string StdinSwitch = "--approval-packet-stdin";
    private const string ResultSchema =
        "WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_RESULT_V1";
    private const string FailureSchema =
        "WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_FAILURE_V1";

    internal static bool IsCommand(string[] args) =>
        args.SequenceEqual([Command, StdinSwitch], StringComparer.Ordinal);

    internal static Task<int> RunAsync(
        Stream input,
        Stream output,
        CancellationToken cancellationToken) => RunAsync(
            input,
            output,
            new ProductionDisposableTpmNvProbeExecutionRunnerV1(),
            cancellationToken);

    internal static async Task<int> RunAsync(
        Stream input,
        Stream output,
        IDisposableTpmNvProbeExecutionRunnerV1 runner,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(runner);
        DisposableTpmNvProbeExecutionRequestV1? request = null;
        bool executionStarted = false;
        JsonElement result;
        int exitCode;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[] bytes = StrictJson.ReadBounded(input, MaximumPacketBytes);
            try
            {
                request = DisposableTpmNvProbeApprovalPacketV1
                    .ParseForExecution(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }

            runner.RequireReady();
            cancellationToken.ThrowIfCancellationRequested();
            executionStarted = true;
            DisposableTpmNvProbeExecutionOutcomeV1 outcome =
                runner.Execute(request);
            result = SuccessOrTerminalFailure(request, outcome);
            exitCode = outcome.Pass
                ? 0
                : outcome.ResidualIncident ? 5 : 4;
        }
        catch (OperatorException exception)
        {
            result = Failure(request, exception.Reason, executionStarted);
            exitCode = exception.Reason switch
            {
                OperatorReason.InvalidRequest => 2,
                OperatorReason.ElevationRequired => 3,
                _ => executionStarted ? 5 : 4,
            };
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested && !executionStarted)
        {
            result = Failure(request, OperatorReason.InternalFailure, false);
            exitCode = 4;
        }
        catch
        {
            result = Failure(
                request,
                OperatorReason.InternalFailure,
                executionStarted);
            exitCode = executionStarted ? 5 : 4;
        }

        try
        {
            await WriteAsync(output, result, CancellationToken.None)
                .ConfigureAwait(false);
            return exitCode;
        }
        catch
        {
            return executionStarted ? 6 : 4;
        }
    }

    private static JsonElement SuccessOrTerminalFailure(
        DisposableTpmNvProbeExecutionRequestV1 request,
        DisposableTpmNvProbeExecutionOutcomeV1 outcome) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = ResultSchema,
            ["ok"] = outcome.Pass,
            ["status"] = outcome.Pass
                ? "PASS"
                : outcome.ResidualIncident
                    ? "RESIDUAL_INCIDENT"
                    : outcome.CleanupAbsenceConfirmed
                        ? "FAILED_CLEANED"
                        : "OUTCOME_UNKNOWN",
            ["runId"] = request.RunId,
            ["requestSha256"] = request.RequestSha256(),
            ["sourceCommit"] = request.SourceCommit,
            ["sourceTree"] = request.SourceTree,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["terminalStage"] = outcome.TerminalStage,
            ["terminalSequence"] = outcome.TerminalSequence,
            ["forwardPathCompleted"] = outcome.Pass,
            ["cleanupAbsenceConfirmed"] = outcome.CleanupAbsenceConfirmed,
            ["residualIncident"] = outcome.ResidualIncident,
            ["failureCode"] = outcome.FailureCode,
            ["readOnlyTpmCommandSubmitCount"] =
                outcome.ReadOnlyTpmCommandSubmitCount,
            ["tpmMutationSubmitCounts"] = new Dictionary<string, object?>
            {
                ["define"] = outcome.DefineSubmitCount,
                ["increment"] = outcome.IncrementSubmitCount,
                ["undefine"] = outcome.UndefineSubmitCount,
            },
            ["localEvidenceWritten"] = outcome.LocalEvidenceWritten,
            ["tpmMutationMayHaveOccurred"] =
                outcome.TpmMutationMayHaveOccurred,
            ["retryAllowed"] = false,
            ["separateCleanupCommandAvailable"] = false,
            ["productionIndexUsed"] = false,
            ["productionAuthority"] = "Unavailable",
            ["productionReadiness"] = "NOT_PROVEN",
        });

    private static JsonElement Failure(
        DisposableTpmNvProbeExecutionRequestV1? request,
        OperatorReason reason,
        bool executionStarted) => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["schema"] = FailureSchema,
            ["ok"] = false,
            ["status"] = executionStarted ? "OUTCOME_UNKNOWN" : "NOT_EXECUTED",
            ["reason"] = ProofOperatorService.ReasonName(reason),
            ["runId"] = request?.RunId,
            ["requestSha256"] = request?.RequestSha256(),
            ["sourceCommit"] = request?.SourceCommit,
            ["sourceTree"] = request?.SourceTree,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["localEvidenceMayHaveBeenWritten"] = executionStarted,
            ["tpmMutationMayHaveOccurred"] = executionStarted,
            ["requiresIncidentReview"] = executionStarted,
            ["retryAllowed"] = false,
            ["separateCleanupCommandAvailable"] = false,
            ["productionIndexUsed"] = false,
        });

    private static async Task WriteAsync(
        Stream output,
        JsonElement value,
        CancellationToken cancellationToken)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            await output.WriteAsync(canonical, cancellationToken)
                .ConfigureAwait(false);
            await output.WriteAsync(
                    new byte[] { (byte)'\n' },
                    cancellationToken)
                .ConfigureAwait(false);
            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }
}
