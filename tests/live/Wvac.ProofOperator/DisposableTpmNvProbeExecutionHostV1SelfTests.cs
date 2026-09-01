using System.Text.Json;

namespace Wvac.ProofOperator;

internal static class DisposableTpmNvProbeExecutionHostV1SelfTests
{
    private const string RunId = "12345678-1234-4234-9234-123456789abc";
    private const string Commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Tree = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string Machine =
        "1111111111111111111111111111111111111111111111111111111111111111";
    private const string Executor =
        "2222222222222222222222222222222222222222222222222222222222222222";
    private const string State =
        "3333333333333333333333333333333333333333333333333333333333333333";
    private const string Plan =
        "4444444444444444444444444444444444444444444444444444444444444444";

    internal static void Run()
    {
        ExactPacketRunsTheFixedHostOnce();
        TamperedOrExtendedPacketDoesNotReachRunner();
        ElevationFailureIsNotReportedAsApprovalRequired();
        CleanedFailureAndResidualAreNeverPassOrRetryable();
        ExactSuccessClassificationRequiresTheWholeForwardHistory();
        OutputFailureAfterExecutionCannotAppendASecondJson();
    }

    private static void ExactPacketRunsTheFixedHostOnce()
    {
        DisposableTpmNvProbeExecutionRequestV1 request = Request();
        var runner = new FakeRunner(PassOutcome());
        (int exit, JsonElement result) = Invoke(PacketBytes(request), runner);

        Require(exit == 0);
        Require(runner.ReadyCalls == 1);
        Require(runner.ExecuteCalls == 1);
        Require(runner.Request is not null);
        Require(runner.Request!.RequestSha256() == request.RequestSha256());
        Require(result.GetProperty("schema").GetString() ==
            "WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_RESULT_V1");
        Require(result.GetProperty("ok").GetBoolean());
        Require(result.GetProperty("status").GetString() == "PASS");
        Require(result.GetProperty("cleanupAbsenceConfirmed").GetBoolean());
        Require(!result.GetProperty("retryAllowed").GetBoolean());
        Require(!result.GetProperty("separateCleanupCommandAvailable").GetBoolean());
        Require(!result.GetProperty("productionIndexUsed").GetBoolean());
        Require(result.GetProperty("tpmMutationSubmitCounts")
            .GetProperty("define").GetInt32() == 1);
        Require(result.GetProperty("tpmMutationSubmitCounts")
            .GetProperty("increment").GetInt32() == 2);
        Require(result.GetProperty("tpmMutationSubmitCounts")
            .GetProperty("undefine").GetInt32() == 1);
    }

    private static void TamperedOrExtendedPacketDoesNotReachRunner()
    {
        DisposableTpmNvProbeExecutionRequestV1 request = Request();
        byte[] exact = PacketBytes(request);
        byte[] wrongDigest = Rewrite(exact, values =>
            values["requestSha256"] = JsonSerializer.SerializeToElement(
                new string('f', 64)));
        var digestRunner = new FakeRunner(PassOutcome());
        (int digestExit, JsonElement digestResult) = Invoke(
            wrongDigest,
            digestRunner);
        Require(digestExit == 2);
        Require(digestRunner.ReadyCalls == 0);
        Require(digestRunner.ExecuteCalls == 0);
        Require(digestResult.GetProperty("status").GetString() ==
            "NOT_EXECUTED");
        Require(digestResult.GetProperty("reason").GetString() ==
            "invalid_request");
        Require(!digestResult.GetProperty("tpmMutationMayHaveOccurred")
            .GetBoolean());

        byte[] extended = Rewrite(exact, values =>
            values["cleanup"] = JsonSerializer.SerializeToElement(true));
        var extendedRunner = new FakeRunner(PassOutcome());
        (int extendedExit, _) = Invoke(extended, extendedRunner);
        Require(extendedExit == 2);
        Require(extendedRunner.ReadyCalls == 0);
        Require(extendedRunner.ExecuteCalls == 0);

        byte[][] contractTampering =
        [
            Rewrite(exact, values => values["observedState"] =
                JsonSerializer.SerializeToElement("index-present")),
            Rewrite(exact, values => values["readOnlyTpmCommandsSubmitted"] =
                JsonSerializer.SerializeToElement(new[]
                {
                    "NV_ReadPublic exact probe index",
                })),
            Rewrite(exact, values => values["maximumMutationCounts"] =
                JsonSerializer.SerializeToElement(new Dictionary<string, int>
                {
                    ["define"] = 1,
                    ["increment"] = 3,
                    ["undefine"] = 1,
                })),
            Rewrite(exact, values => values["orderedOperations"] =
                JsonSerializer.SerializeToElement(new[]
                {
                    "define-exact-index",
                    "read-back-defined-uninitialized",
                })),
            Rewrite(exact, values => values["firstFailurePolicy"] =
                JsonSerializer.SerializeToElement("retry-forward")),
            Rewrite(exact, values => values["residualPolicy"] =
                JsonSerializer.SerializeToElement("second-probe")),
        ];
        foreach (byte[] tampered in contractTampering)
        {
            var runner = new FakeRunner(PassOutcome());
            (int tamperedExit, JsonElement tamperedResult) = Invoke(
                tampered,
                runner);
            Require(tamperedExit == 2);
            Require(runner.ReadyCalls == 0);
            Require(runner.ExecuteCalls == 0);
            Require(tamperedResult.GetProperty("status").GetString() ==
                "NOT_EXECUTED");
        }
    }

    private static void ElevationFailureIsNotReportedAsApprovalRequired()
    {
        var runner = new FakeRunner(
            PassOutcome(),
            OperatorReason.ElevationRequired);
        (int exit, JsonElement result) = Invoke(PacketBytes(Request()), runner);

        Require(exit == 3);
        Require(runner.ReadyCalls == 1);
        Require(runner.ExecuteCalls == 0);
        Require(result.GetProperty("reason").GetString() ==
            "elevation_required");
        Require(result.GetProperty("status").GetString() == "NOT_EXECUTED");
        Require(!result.GetProperty("localEvidenceMayHaveBeenWritten")
            .GetBoolean());
        Require(!result.GetProperty("tpmMutationMayHaveOccurred")
            .GetBoolean());
    }

    private static void CleanedFailureAndResidualAreNeverPassOrRetryable()
    {
        var cleanedRunner = new FakeRunner(PassOutcome() with
        {
            Pass = false,
            FailureCode = "advance-failed",
        });
        (int cleanedExit, JsonElement cleaned) = Invoke(
            PacketBytes(Request()),
            cleanedRunner);
        Require(cleanedExit == 4);
        Require(cleaned.GetProperty("status").GetString() ==
            "FAILED_CLEANED");
        Require(!cleaned.GetProperty("ok").GetBoolean());
        Require(!cleaned.GetProperty("retryAllowed").GetBoolean());

        var residualRunner = new FakeRunner(PassOutcome() with
        {
            Pass = false,
            CleanupAbsenceConfirmed = false,
            ResidualIncident = true,
            TerminalStage = DisposableTpmNvProbeStageV1.ResidualIncident
                .ToString(),
            FailureCode = "undefine-outcome-unknown",
        });
        (int residualExit, JsonElement residual) = Invoke(
            PacketBytes(Request()),
            residualRunner);
        Require(residualExit == 5);
        Require(residual.GetProperty("status").GetString() ==
            "RESIDUAL_INCIDENT");
        Require(!residual.GetProperty("retryAllowed").GetBoolean());
    }

    private static void ExactSuccessClassificationRequiresTheWholeForwardHistory()
    {
        DisposableTpmNvProbeExecutionRequestV1 request = Request();
        List<DisposableTpmNvProbeLedgerRecordV1> history =
            SuccessfulHistory(request);
        DisposableTpmNvProbeExecutionOutcomeV1 exact =
            DisposableTpmNvProbeExecutionOutcomeV1.Create(
                request,
                history,
                SuccessfulTelemetry());
        Require(exact.Pass);

        history[7] = history[7] with
        {
            Stage = DisposableTpmNvProbeStageV1.ForwardFailed,
            Failure = "old-ledger-not-rejected",
        };
        DisposableTpmNvProbeExecutionOutcomeV1 changed =
            DisposableTpmNvProbeExecutionOutcomeV1.Create(
                request,
                history,
                SuccessfulTelemetry());
        Require(!changed.Pass);
        Require(changed.CleanupAbsenceConfirmed);
    }

    private static void OutputFailureAfterExecutionCannotAppendASecondJson()
    {
        var runner = new FakeRunner(PassOutcome());
        using MemoryStream input = new(PacketBytes(Request()), writable: false);
        using var output = new PrefixThenThrowStream(32);
        int exit = DisposableTpmNvProbeExecutionHostV1.RunAsync(
                input,
                output,
                runner,
                CancellationToken.None)
            .GetAwaiter().GetResult();

        Require(exit == 6);
        Require(runner.ExecuteCalls == 1);
        Require(output.WriteCalls == 1);
        Require(!output.Text.Contains(
            "WVAC_OWNER_TRUST_NV_PROBE_EXECUTION_FAILURE_V1",
            StringComparison.Ordinal));
    }

    private static DisposableTpmNvProbeExecutionRequestV1 Request() => new(
        RunId,
        Commit,
        Tree,
        Machine,
        Executor,
        DisposableTpmNvProbeCapabilityContractV1.Sha256,
        State,
        Plan);

    private static byte[] PacketBytes(
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        var packet = new DisposableTpmNvProbeApprovalPacketV1(
            "2026-09-01T00:00:00.000Z",
            request,
            "absent",
            DisposableTpmNvProbePreparationV1.CloneOrderedOperations(),
            PacketGenerationMutatedSystem: false,
            OwnerDecisionRequired: true);
        return StrictJson.Canonicalize(packet.ToJson());
    }

    private static byte[] Rewrite(
        byte[] source,
        Action<Dictionary<string, object?>> rewrite)
    {
        using JsonDocument document = StrictJson.Parse(source);
        Dictionary<string, object?> values = document.RootElement
            .EnumerateObject()
            .ToDictionary(
                static property => property.Name,
                static property => (object?)property.Value.Clone(),
                StringComparer.Ordinal);
        rewrite(values);
        return StrictJson.Canonicalize(StrictJson.ToElement(values));
    }

    private static (int Exit, JsonElement Result) Invoke(
        byte[] packet,
        FakeRunner runner)
    {
        using MemoryStream input = new(packet, writable: false);
        using MemoryStream output = new();
        int exit = DisposableTpmNvProbeExecutionHostV1.RunAsync(
                input,
                output,
                runner,
                CancellationToken.None)
            .GetAwaiter().GetResult();
        using JsonDocument document = JsonDocument.Parse(output.ToArray());
        return (exit, document.RootElement.Clone());
    }

    private static DisposableTpmNvProbeExecutionOutcomeV1 PassOutcome() => new(
        Pass: true,
        CleanupAbsenceConfirmed: true,
        ResidualIncident: false,
        LocalEvidenceWritten: true,
        TpmMutationMayHaveOccurred: true,
        DisposableTpmNvProbeStageV1.AbsenceConfirmed.ToString(),
        TerminalSequence: 9,
        FailureCode: null,
        ReadOnlyTpmCommandSubmitCount: 16,
        DefineSubmitCount: 1,
        IncrementSubmitCount: 2,
        UndefineSubmitCount: 1);

    private static List<DisposableTpmNvProbeLedgerRecordV1> SuccessfulHistory(
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        DisposableTpmNvProbeStageV1[] stages =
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
        return stages.Select((stage, sequence) =>
        {
            ulong? counter = sequence switch
            {
                4 or 5 => 9UL,
                6 or 7 => 10UL,
                _ => null,
            };
            return new DisposableTpmNvProbeLedgerRecordV1(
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
                new string('0', 64),
                counter?.ToString("x16"),
                Failure: null);
        }).ToList();
    }

    private static DisposableTpmNvProbeExecutionTelemetryChannelV1
        SuccessfulTelemetry()
    {
        var telemetry = new DisposableTpmNvProbeExecutionTelemetryChannelV1(
            new SubmitAttemptedChannel());
        _ = telemetry.ReadProbePublic();
        _ = telemetry.DefineProbeCounter(Capability(
            DisposableTpmNvProbeOperationV1.Define));
        _ = telemetry.IncrementProbeCounter(Capability(
            DisposableTpmNvProbeOperationV1.Initialize));
        _ = telemetry.IncrementProbeCounter(Capability(
            DisposableTpmNvProbeOperationV1.Advance));
        _ = telemetry.UndefineProbeCounter(Capability(
            DisposableTpmNvProbeOperationV1.Undefine));
        return telemetry;
    }

    private static DisposableTpmNvProbeCapabilityV1 Capability(
        DisposableTpmNvProbeOperationV1 operation) => new(
            operation,
            expected => expected == operation);

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new InvalidOperationException(
                "disposable TPM NV execution host selftest failed");
        }
    }

    private sealed class FakeRunner(
        DisposableTpmNvProbeExecutionOutcomeV1 outcome,
        OperatorReason? readyFailure = null) :
        IDisposableTpmNvProbeExecutionRunnerV1
    {
        internal int ReadyCalls { get; private set; }
        internal int ExecuteCalls { get; private set; }
        internal DisposableTpmNvProbeExecutionRequestV1? Request { get; private set; }

        public void RequireReady()
        {
            ReadyCalls++;
            if (readyFailure.HasValue)
            {
                throw new OperatorException(readyFailure.Value);
            }
        }

        public DisposableTpmNvProbeExecutionOutcomeV1 Execute(
            DisposableTpmNvProbeExecutionRequestV1 request)
        {
            ExecuteCalls++;
            Request = request;
            return outcome;
        }
    }

    private sealed class SubmitAttemptedChannel : IFixedTpmNvProbeCommandChannelV1
    {
        private static TbsFixedCommandResultV1 Result() =>
            new(TpmV1.TBS_SUCCESS, [], SubmitAttempted: true);

        public TbsFixedCommandResultV1 ReadProbePublic() => Result();
        public TbsFixedCommandResultV1 ReadProbeHandleCapability() => Result();
        public TbsFixedCommandResultV1 ReadProbeCounter() => Result();
        public TbsFixedCommandResultV1 DefineProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability) => Result();
        public TbsFixedCommandResultV1 IncrementProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability) => Result();
        public TbsFixedCommandResultV1 UndefineProbeCounter(
            DisposableTpmNvProbeCapabilityV1 capability) => Result();
    }

    private sealed class PrefixThenThrowStream(int prefixBytes) : Stream
    {
        private readonly MemoryStream _written = new();
        private int _remaining = prefixBytes;

        internal int WriteCalls { get; private set; }
        internal string Text => System.Text.Encoding.UTF8.GetString(
            _written.ToArray());
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _written.Length;
        public override long Position
        {
            get => _written.Position;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WriteCalls++;
            int count = Math.Min(_remaining, buffer.Length);
            if (count > 0)
            {
                _written.Write(buffer.Span[..count]);
                _remaining -= count;
            }
            return ValueTask.FromException(
                new IOException("simulated output failure"));
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();
        public override void SetLength(long value) =>
            throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }
}
