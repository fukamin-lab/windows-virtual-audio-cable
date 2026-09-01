using System.Reflection;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record DisposableTpmNvProbeRuntimeIdentityV1(
    string SourceCommit,
    string SourceTree,
    string MachineBindingSha256,
    string ExecutorBindingSha256)
{
    internal void Validate()
    {
        if (!ContractPatterns.IsGitObject(SourceCommit) ||
            !ContractPatterns.IsGitObject(SourceTree) ||
            !ContractPatterns.IsSha256(MachineBindingSha256) ||
            !ContractPatterns.IsSha256(ExecutorBindingSha256))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }
}

internal interface IDisposableTpmNvProbeRuntimeIdentitySourceV1
{
    DisposableTpmNvProbeRuntimeIdentityV1 ReadForRun(string runId);
}

internal sealed class DisposableTpmNvProbeApprovalDiagnosticsV1
{
    internal const string SourcePinsStage = "source-pins";
    internal const string RunIdStage = "run-id";
    internal const string InitialIdentityStage = "identity-initial";
    internal const string LedgerProbeStage = "ledger-probe";
    internal const string TpmInspectStage = "tpm-inspect";
    internal const string IdentityRecheckStage = "identity-recheck";
    internal const string PreparationStage = "preparation";
    internal const string CompleteStage = "complete";

    internal string FailureStage { get; private set; } = SourcePinsStage;
    internal string? ObservedState { get; private set; }
    internal string? FixedTpmStatus { get; private set; }
    internal string? TbsResult { get; private set; }
    internal string? TpmResponseCode { get; private set; }
    internal string? IdentityMismatchComponent { get; private set; }
    internal int ReadOnlyTpmCommandSubmitCount { get; private set; }
    internal bool InspectCompleted { get; private set; }

    internal bool ReadOnlyTpmCommandsMayHaveBeenSubmitted =>
        ReadOnlyTpmCommandSubmitCount > 0 ||
        (FailureStage == TpmInspectStage && !InspectCompleted);

    internal void ResetForRun()
    {
        FailureStage = RunIdStage;
        ObservedState = null;
        FixedTpmStatus = null;
        TbsResult = null;
        TpmResponseCode = null;
        IdentityMismatchComponent = null;
        ReadOnlyTpmCommandSubmitCount = 0;
        InspectCompleted = false;
    }

    internal void BeginStage(string stage)
    {
        if (string.IsNullOrWhiteSpace(stage))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        FailureStage = stage;
    }

    internal void RecordReadOnlyCommand(TbsFixedCommandResultV1 result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.SubmitAttempted)
        {
            ReadOnlyTpmCommandSubmitCount =
                checked(ReadOnlyTpmCommandSubmitCount + 1);
        }
    }

    internal void RecordProbe(FixedTpmNvResultV1 probe, string observedState)
    {
        ArgumentNullException.ThrowIfNull(probe);
        if (string.IsNullOrWhiteSpace(observedState))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        FixedTpmStatus = StatusName(probe.Status);
        TbsResult = Hex(probe.TbsResult);
        TpmResponseCode = probe.TpmResponseCode.HasValue
            ? Hex(probe.TpmResponseCode.Value)
            : null;
        ObservedState = observedState;
        InspectCompleted = true;
    }

    internal void RecordIdentityMismatch(string? component) =>
        IdentityMismatchComponent = component;

    private static string Hex(uint value) => $"0x{value:X8}";

    private static string StatusName(FixedTpmNvStatusV1 status) => status switch
    {
        FixedTpmNvStatusV1.Success => "success",
        FixedTpmNvStatusV1.Absent => "absent",
        FixedTpmNvStatusV1.Uninitialized => "uninitialized",
        FixedTpmNvStatusV1.IndexConflict => "index-conflict",
        FixedTpmNvStatusV1.AuthorizationFailed => "authorization-failed",
        FixedTpmNvStatusV1.RetryForbidden => "retry-forbidden",
        FixedTpmNvStatusV1.TpmRejected => "tpm-rejected",
        FixedTpmNvStatusV1.TransportUnavailable => "transport-unavailable",
        FixedTpmNvStatusV1.OutcomeUnknown => "outcome-unknown",
        _ => "unrecognized",
    };
}

internal sealed class DisposableTpmNvProbeReadOnlyTelemetryChannelV1(
    IFixedTpmNvProbeCommandChannelV1 inner,
    DisposableTpmNvProbeApprovalDiagnosticsV1 diagnostics) :
    IFixedTpmNvProbeCommandChannelV1
{
    private readonly IFixedTpmNvProbeCommandChannelV1 _inner =
        inner ?? throw new ArgumentNullException(nameof(inner));
    private readonly DisposableTpmNvProbeApprovalDiagnosticsV1 _diagnostics =
        diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));

    public TbsFixedCommandResultV1 ReadProbePublic() =>
        Record(_inner.ReadProbePublic());

    public TbsFixedCommandResultV1 ReadProbeHandleCapability() =>
        Record(_inner.ReadProbeHandleCapability());

    public TbsFixedCommandResultV1 ReadProbeCounter() =>
        Record(_inner.ReadProbeCounter());

    public TbsFixedCommandResultV1 DefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) => Denied();

    public TbsFixedCommandResultV1 IncrementProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) => Denied();

    public TbsFixedCommandResultV1 UndefineProbeCounter(
        DisposableTpmNvProbeCapabilityV1 capability) => Denied();

    private TbsFixedCommandResultV1 Record(TbsFixedCommandResultV1 result)
    {
        _diagnostics.RecordReadOnlyCommand(result);
        return result;
    }

    private static TbsFixedCommandResultV1 Denied() =>
        new(TpmV1.TBS_E_ACCESS_DENIED, [], SubmitAttempted: false);
}

internal static class DisposableTpmNvProbeCapabilityContractV1
{
    internal const string Schema =
        "WVAC_OWNER_TRUST_NV_PROBE_CAPABILITY_CONTRACT_V1";

    internal static string Sha256 { get; } = CreateDigest();

    private static string CreateDigest()
    {
        byte[] canonical = StrictJson.Canonicalize(StrictJson.ToElement(
            new Dictionary<string, object?>
            {
                ["schema"] = Schema,
                ["probeIndex"] =
                    $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
                ["publicMutationSurface"] = true,
                ["publicMutationCommand"] =
                    "execute-disposable-tpm-nv-probe-approved --approval-packet-stdin",
                ["publicMutationInput"] =
                    DisposableTpmNvProbeApprovalPacketV1.Schema,
                ["administratorRequiredBeforeLedgerWrite"] = true,
                ["capabilityScope"] = "internal-operation-specific",
                ["capabilityUseCount"] = 1,
                ["consumedImmediatelyBeforeSubmit"] = true,
                ["submitAttemptedWhenDenied"] = false,
                ["orderedMutations"] = new[]
                {
                    "define",
                    "initialize-increment",
                    "advance-increment",
                    "undefine",
                },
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
}

internal sealed record DisposableTpmNvProbeApprovalPacketV1(
    string PreparedAtUtc,
    DisposableTpmNvProbeExecutionRequestV1 ExecutionRequest,
    string State,
    IReadOnlyList<string> OrderedOperations,
    bool PacketGenerationMutatedSystem,
    bool OwnerDecisionRequired)
{
    internal const string Schema =
        "WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_V1";

    internal string RunId => ExecutionRequest.RunId;
    internal string SourceCommit => ExecutionRequest.SourceCommit;
    internal string SourceTree => ExecutionRequest.SourceTree;
    internal string MachineBindingSha256 =>
        ExecutionRequest.MachineBindingSha256;
    internal string ExecutorBindingSha256 =>
        ExecutionRequest.ExecutorBindingSha256;
    internal string CapabilityContractSha256 =>
        ExecutionRequest.CapabilityContractSha256;
    internal string RequestSha256 => ExecutionRequest.RequestSha256();

    internal JsonElement ToJson() => StrictJson.ToElement(
        new Dictionary<string, object?>
        {
            ["schema"] = Schema,
            ["preparedAtUtc"] = PreparedAtUtc,
            ["runId"] = RunId,
            ["requestSha256"] = RequestSha256,
            ["sourceCommit"] = SourceCommit,
            ["sourceTree"] = SourceTree,
            ["machineBindingSha256"] = MachineBindingSha256,
            ["machineBindingSemantics"] =
                "runId-salted Windows MachineGuid plus machine name; not TPM hardware identity",
            ["executorBindingSha256"] = ExecutorBindingSha256,
            ["executorBindingSemantics"] =
                "runId-salted current Windows user SID",
            ["capabilityContractSha256"] = CapabilityContractSha256,
            ["expectedStateSha256"] =
                ExecutionRequest.ExpectedStateSha256,
            ["approvedPlanSha256"] =
                ExecutionRequest.ApprovedPlanSha256,
            ["probeIndex"] = $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}",
            ["observedState"] = State,
            ["packetGenerationMutatedSystem"] =
                PacketGenerationMutatedSystem,
            ["packetGenerationTpmMutationSubmitCount"] = 0,
            ["readOnlyTpmCommandSubmitCount"] = 2,
            ["readOnlyTpmCommandsSubmitted"] = new[]
            {
                "NV_ReadPublic exact probe index",
                "GetCapability TPM_CAP_HANDLES exact probe index count 1",
            },
            ["ownerDecisionRequired"] = OwnerDecisionRequired,
            ["executionStatus"] = "NOT_EXECUTED",
            ["productionAuthority"] = "Unavailable",
            ["productionReadiness"] = "NOT_PROVEN",
            ["maximumMutationCounts"] = new Dictionary<string, object?>
            {
                ["define"] =
                    DisposableTpmNvProbePreparationV1.MaximumDefineCount,
                ["increment"] =
                    DisposableTpmNvProbePreparationV1.MaximumIncrementCount,
                ["undefine"] =
                    DisposableTpmNvProbePreparationV1.MaximumUndefineCount,
            },
            ["orderedOperations"] = OrderedOperations,
            ["firstFailurePolicy"] =
                "stop-forward-no-retry-cleanup-only",
            ["residualPolicy"] =
                "stop-residual-incident-no-second-probe",
            ["irreversibleEffect"] =
                "TPM largest-observed NV counter history cannot be rolled back",
            ["rollbackLimit"] =
                "undefine removes the disposable index but does not erase TPM counter history",
        });

    internal static DisposableTpmNvProbeExecutionRequestV1 ParseForExecution(
        byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        using JsonDocument document = StrictJson.Parse(bytes);
        Dictionary<string, JsonElement> value = StrictJson.RequireObject(
            document.RootElement,
            "schema",
            "preparedAtUtc",
            "runId",
            "requestSha256",
            "sourceCommit",
            "sourceTree",
            "machineBindingSha256",
            "machineBindingSemantics",
            "executorBindingSha256",
            "executorBindingSemantics",
            "capabilityContractSha256",
            "expectedStateSha256",
            "approvedPlanSha256",
            "probeIndex",
            "observedState",
            "packetGenerationMutatedSystem",
            "packetGenerationTpmMutationSubmitCount",
            "readOnlyTpmCommandSubmitCount",
            "readOnlyTpmCommandsSubmitted",
            "ownerDecisionRequired",
            "executionStatus",
            "productionAuthority",
            "productionReadiness",
            "maximumMutationCounts",
            "orderedOperations",
            "firstFailurePolicy",
            "residualPolicy",
            "irreversibleEffect",
            "rollbackLimit");

        _ = StrictJson.RequireLiteral(value["schema"], Schema);
        string preparedAt = StrictJson.RequireString(value["preparedAtUtc"], 24);
        if (!DateTimeOffset.TryParseExact(
                preparedAt,
                "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal |
                    DateTimeStyles.AdjustToUniversal,
                out _))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        var request = new DisposableTpmNvProbeExecutionRequestV1(
            StrictJson.RequireRunId(value["runId"]),
            StrictJson.RequireGitObject(value["sourceCommit"]),
            StrictJson.RequireGitObject(value["sourceTree"]),
            StrictJson.RequireSha256(value["machineBindingSha256"]),
            StrictJson.RequireSha256(value["executorBindingSha256"]),
            StrictJson.RequireSha256(value["capabilityContractSha256"]),
            StrictJson.RequireSha256(value["expectedStateSha256"]),
            StrictJson.RequireSha256(value["approvedPlanSha256"]));
        request.Validate();
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                StrictJson.RequireSha256(value["requestSha256"]),
                request.RequestSha256()))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }

        _ = StrictJson.RequireLiteral(
            value["machineBindingSemantics"],
            "runId-salted Windows MachineGuid plus machine name; not TPM hardware identity");
        _ = StrictJson.RequireLiteral(
            value["executorBindingSemantics"],
            "runId-salted current Windows user SID");
        _ = StrictJson.RequireLiteral(
            value["probeIndex"],
            $"0x{FixedTpmNvPolicyV1.ProbeIndex:X8}");
        _ = StrictJson.RequireLiteral(value["observedState"], "absent");
        if (StrictJson.RequireBoolean(value["packetGenerationMutatedSystem"]) ||
            StrictJson.RequireInteger(
                value["packetGenerationTpmMutationSubmitCount"], 0, 0) != 0 ||
            StrictJson.RequireInteger(
                value["readOnlyTpmCommandSubmitCount"], 2, 2) != 2 ||
            !StrictJson.RequireBoolean(value["ownerDecisionRequired"]))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        RequireExactStringArray(
            value["readOnlyTpmCommandsSubmitted"],
            [
                "NV_ReadPublic exact probe index",
                "GetCapability TPM_CAP_HANDLES exact probe index count 1",
            ]);
        _ = StrictJson.RequireLiteral(value["executionStatus"], "NOT_EXECUTED");
        _ = StrictJson.RequireLiteral(value["productionAuthority"], "Unavailable");
        _ = StrictJson.RequireLiteral(value["productionReadiness"], "NOT_PROVEN");

        Dictionary<string, JsonElement> maximum = StrictJson.RequireObject(
            value["maximumMutationCounts"],
            "define",
            "increment",
            "undefine");
        if (StrictJson.RequireInteger(maximum["define"], 1, 1) != 1 ||
            StrictJson.RequireInteger(maximum["increment"], 2, 2) != 2 ||
            StrictJson.RequireInteger(maximum["undefine"], 1, 1) != 1)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        RequireExactStringArray(
            value["orderedOperations"],
            DisposableTpmNvProbePreparationV1.CloneOrderedOperations());
        _ = StrictJson.RequireLiteral(
            value["firstFailurePolicy"],
            "stop-forward-no-retry-cleanup-only");
        _ = StrictJson.RequireLiteral(
            value["residualPolicy"],
            "stop-residual-incident-no-second-probe");
        _ = StrictJson.RequireLiteral(
            value["irreversibleEffect"],
            "TPM largest-observed NV counter history cannot be rolled back");
        _ = StrictJson.RequireLiteral(
            value["rollbackLimit"],
            "undefine removes the disposable index but does not erase TPM counter history");
        return request;
    }

    private static void RequireExactStringArray(
        JsonElement element,
        IReadOnlyList<string> expected)
    {
        if (element.ValueKind != JsonValueKind.Array ||
            element.GetArrayLength() != expected.Count)
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
        int index = 0;
        foreach (JsonElement item in element.EnumerateArray())
        {
            _ = StrictJson.RequireLiteral(item, expected[index]);
            index++;
        }
    }
}

internal static class DisposableTpmNvProbeApprovalPacketFactoryV1
{
    internal static DisposableTpmNvProbeApprovalPacketV1 Prepare(
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        Func<string>? runIdFactory = null,
        Func<DateTimeOffset>? utcNow = null,
        DisposableTpmNvProbeApprovalDiagnosticsV1? diagnostics = null)
    {
        ArgumentNullException.ThrowIfNull(identitySource);
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(ledger);
        diagnostics ??= new DisposableTpmNvProbeApprovalDiagnosticsV1();
        diagnostics.ResetForRun();
        string runId = (runIdFactory ?? NewRunId)();
        RequireFreshRunId(runId);

        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.InitialIdentityStage);
        DisposableTpmNvProbeRuntimeIdentityV1 first =
            identitySource.ReadForRun(runId);
        first.Validate();
        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.LedgerProbeStage);
        bool runOwnedLedgerPresent = ledger.RunOwnedLedgerPresent(runId);
        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.TpmInspectStage);
        var readOnlyChannel = new DisposableTpmNvProbeReadOnlyTelemetryChannelV1(
            channel,
            diagnostics);
        FixedTpmNvResultV1 probe =
            DisposableTpmNvProbeCoordinatorV1.Inspect(readOnlyChannel);
        string observedState = DisposableTpmNvProbePreparationV1.ClassifyState(
            probe,
            runOwnedLedgerPresent);
        diagnostics.RecordProbe(probe, observedState);
        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.IdentityRecheckStage);
        DisposableTpmNvProbeRuntimeIdentityV1 second =
            identitySource.ReadForRun(runId);
        second.Validate();
        string? identityMismatch = IdentityMismatchComponent(first, second);
        diagnostics.RecordIdentityMismatch(identityMismatch);
        if (identityMismatch is not null)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }

        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.PreparationStage);
        DisposableTpmNvProbePreparationV1 preparation =
            DisposableTpmNvProbePreparationV1.Prepare(
                runId,
                first,
                DisposableTpmNvProbeCapabilityContractV1.Sha256,
                probe,
                runOwnedLedgerPresent);
        if (!preparation.Ready || preparation.MutatesSystem)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
        var request = new DisposableTpmNvProbeExecutionRequestV1(
            runId,
            first.SourceCommit,
            first.SourceTree,
            first.MachineBindingSha256,
            first.ExecutorBindingSha256,
            DisposableTpmNvProbeCapabilityContractV1.Sha256,
            preparation.StateSha256,
            preparation.PlanSha256);
        request.Validate();
        DateTimeOffset preparedAt =
            (utcNow ?? ReadUtcNow)().ToUniversalTime();
        diagnostics.BeginStage(
            DisposableTpmNvProbeApprovalDiagnosticsV1.CompleteStage);
        return new(
            preparedAt.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
            request,
            preparation.State,
            preparation.OrderedOperations,
            PacketGenerationMutatedSystem: false,
            OwnerDecisionRequired: true);
    }

    internal static DisposableTpmNvProbeRuntimeIdentityV1 ReadStableIdentity(
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        string runId)
    {
        ArgumentNullException.ThrowIfNull(identitySource);
        DisposableTpmNvProbeRuntimeIdentityV1 first =
            identitySource.ReadForRun(runId);
        DisposableTpmNvProbeRuntimeIdentityV1 second =
            identitySource.ReadForRun(runId);
        first.Validate();
        second.Validate();
        RequireExactIdentity(first, second);
        return first;
    }

    internal static bool MatchesRequest(
        DisposableTpmNvProbeRuntimeIdentityV1 identity,
        DisposableTpmNvProbeExecutionRequestV1 request)
    {
        identity.Validate();
        request.Validate();
        return OwnerApprovalTrustRootV1.FixedEquals(
                identity.SourceCommit, request.SourceCommit) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                identity.SourceTree, request.SourceTree) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                identity.MachineBindingSha256,
                request.MachineBindingSha256) &&
            OwnerApprovalTrustRootV1.FixedEquals(
                identity.ExecutorBindingSha256,
                request.ExecutorBindingSha256);
    }

    private static string NewRunId() => Guid.NewGuid().ToString("D");

    private static DateTimeOffset ReadUtcNow() => DateTimeOffset.UtcNow;

    private static void RequireFreshRunId(string runId)
    {
        if (!ContractPatterns.IsRunId(runId) ||
            !Guid.TryParseExact(runId, "D", out Guid parsed) ||
            parsed.Version != 4 ||
            !string.Equals(parsed.ToString("D"), runId, StringComparison.Ordinal))
        {
            throw new OperatorException(OperatorReason.InvalidRequest);
        }
    }

    private static void RequireExactIdentity(
        DisposableTpmNvProbeRuntimeIdentityV1 first,
        DisposableTpmNvProbeRuntimeIdentityV1 second)
    {
        if (IdentityMismatchComponent(first, second) is not null)
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
    }

    private static string? IdentityMismatchComponent(
        DisposableTpmNvProbeRuntimeIdentityV1 first,
        DisposableTpmNvProbeRuntimeIdentityV1 second)
    {
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                first.SourceCommit, second.SourceCommit))
        {
            return "source-commit";
        }
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                first.SourceTree, second.SourceTree))
        {
            return "source-tree";
        }
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                first.MachineBindingSha256,
                second.MachineBindingSha256))
        {
            return "machine-binding";
        }
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                first.ExecutorBindingSha256,
                second.ExecutorBindingSha256))
        {
            return "executor-binding";
        }
        return null;
    }
}

internal sealed class WindowsDisposableTpmNvProbeRuntimeIdentitySourceV1 :
    IDisposableTpmNvProbeRuntimeIdentitySourceV1
{
    private readonly string _sourceCommit;
    private readonly string _sourceTree;

    private WindowsDisposableTpmNvProbeRuntimeIdentitySourceV1(
        string sourceCommit,
        string sourceTree)
    {
        _sourceCommit = sourceCommit;
        _sourceTree = sourceTree;
    }

    internal static WindowsDisposableTpmNvProbeRuntimeIdentitySourceV1
        CreateProduction()
    {
        (string commit, string tree) =
            DisposableTpmNvProbeAssemblySourcePinsV1.Read();
        return new(commit, tree);
    }

    public DisposableTpmNvProbeRuntimeIdentityV1 ReadForRun(string runId)
    {
        if (!OperatingSystem.IsWindows() ||
            !ContractPatterns.IsRunId(runId) ||
            !ContractPatterns.IsGitObject(_sourceCommit) ||
            !ContractPatterns.IsGitObject(_sourceTree))
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }

        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(
                RegistryHive.LocalMachine,
                RegistryView.Registry64);
            using RegistryKey? key = baseKey.OpenSubKey(
                @"SOFTWARE\Microsoft\Cryptography",
                writable: false);
            string? machineGuid = key?.GetValue("MachineGuid") as string;
            string machineName = Environment.MachineName;
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            string? executorSid = identity.User?.Value;
            if (string.IsNullOrWhiteSpace(machineGuid) ||
                string.IsNullOrWhiteSpace(machineName) ||
                string.IsNullOrWhiteSpace(executorSid))
            {
                throw new OperatorException(OperatorReason.StateUnavailable);
            }

            string machineBinding = DigestBinding(
                "WVAC_OWNER_TRUST_NV_PROBE_MACHINE_BINDING_V1",
                runId,
                new Dictionary<string, object?>
                {
                    ["machineGuid"] = machineGuid,
                    ["machineName"] = machineName,
                });
            string executorBinding = DigestBinding(
                "WVAC_OWNER_TRUST_NV_PROBE_EXECUTOR_BINDING_V1",
                runId,
                new Dictionary<string, object?>
                {
                    ["windowsSid"] = executorSid,
                });
            return new(
                _sourceCommit,
                _sourceTree,
                machineBinding,
                executorBinding);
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

    private static string DigestBinding(
        string schema,
        string runId,
        Dictionary<string, object?> privateIdentity)
    {
        var value = new Dictionary<string, object?>(privateIdentity)
        {
            ["schema"] = schema,
            ["runId"] = runId,
        };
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

internal static class DisposableTpmNvProbeAssemblySourcePinsV1
{
    private const string CommitKey = "WvacSourceCommit";
    private const string TreeKey = "WvacSourceTree";

    internal static (string Commit, string Tree) Read()
    {
        AssemblyMetadataAttribute[] values = Assembly.GetExecutingAssembly()
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .Where(static attribute =>
                attribute.Key is CommitKey or TreeKey)
            .ToArray();
        string[] commits = values
            .Where(static attribute => attribute.Key == CommitKey)
            .Select(static attribute => attribute.Value ?? string.Empty)
            .ToArray();
        string[] trees = values
            .Where(static attribute => attribute.Key == TreeKey)
            .Select(static attribute => attribute.Value ?? string.Empty)
            .ToArray();
        if (commits.Length != 1 || trees.Length != 1 ||
            !ContractPatterns.IsGitObject(commits[0]) ||
            !ContractPatterns.IsGitObject(trees[0]))
        {
            throw new OperatorException(OperatorReason.StateUnavailable);
        }
        string commit = commits[0];
        string tree = trees[0];
        return (commit, tree);
    }
}

internal static class DisposableTpmNvProbeApprovalPacketHostV1
{
    private const string Command =
        "prepare-disposable-tpm-nv-probe-approval";

    internal static bool IsCommand(string[] args) =>
        args.SequenceEqual([Command], StringComparer.Ordinal);

    internal static async Task<int> RunAsync(
        Stream output,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        var diagnostics = new DisposableTpmNvProbeApprovalDiagnosticsV1();
        JsonElement result;
        int exitCode;
        try
        {
            var identity =
                WindowsDisposableTpmNvProbeRuntimeIdentitySourceV1
                    .CreateProduction();
            DisposableTpmNvProbeApprovalPacketV1 packet =
                DisposableTpmNvProbeApprovalPacketFactoryV1.Prepare(
                    identity,
                    new WindowsTbsFixedTpmNvProbeCommandChannelV1(),
                    ProductionFixedTpmNvProbeLedgerV1.CreateProduction(),
                    diagnostics: diagnostics);
            result = packet.ToJson();
            exitCode = 0;
        }
        catch (OperatorException exception)
        {
            result = Failure(exception.Reason, diagnostics);
            exitCode = 3;
        }
        catch
        {
            result = Failure(OperatorReason.InternalFailure, diagnostics);
            exitCode = 4;
        }

        byte[] canonical = StrictJson.Canonicalize(result);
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
        return exitCode;
    }

    internal static JsonElement Failure(
        OperatorReason reason,
        DisposableTpmNvProbeApprovalDiagnosticsV1 diagnostics)
    {
        ArgumentNullException.ThrowIfNull(diagnostics);
        return StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] =
                "WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_FAILURE_V2",
            ["ok"] = false,
            ["reason"] = ProofOperatorService.ReasonName(reason),
            ["failureStage"] = diagnostics.FailureStage,
            ["observedState"] = diagnostics.ObservedState,
            ["fixedTpmStatus"] = diagnostics.FixedTpmStatus,
            ["tbsResult"] = diagnostics.TbsResult,
            ["tpmResponseCode"] = diagnostics.TpmResponseCode,
            ["identityMismatchComponent"] =
                diagnostics.IdentityMismatchComponent,
            ["readOnlyTpmCommandSubmitCount"] =
                diagnostics.ReadOnlyTpmCommandSubmitCount,
            ["packetGenerationMutatedSystem"] = false,
            ["packetGenerationTpmMutationSubmitCount"] = 0,
            ["readOnlyTpmCommandsMayHaveBeenSubmitted"] =
                diagnostics.ReadOnlyTpmCommandsMayHaveBeenSubmitted,
            ["executionStatus"] = "NOT_EXECUTED",
            ["productionAuthority"] = "Unavailable",
            ["productionReadiness"] = "NOT_PROVEN",
        });
    }
}
