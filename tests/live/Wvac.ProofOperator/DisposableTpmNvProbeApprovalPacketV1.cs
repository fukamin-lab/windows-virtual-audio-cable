using System.Reflection;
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
                ["publicMutationSurface"] = false,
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
            ["readOnlyTpmCommandsSubmitted"] = new[]
            {
                "NV_ReadPublic",
                "NV_Read only when the exact counter is present",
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
}

internal static class DisposableTpmNvProbeApprovalPacketFactoryV1
{
    internal static DisposableTpmNvProbeApprovalPacketV1 Prepare(
        IDisposableTpmNvProbeRuntimeIdentitySourceV1 identitySource,
        IFixedTpmNvProbeCommandChannelV1 channel,
        IFixedTpmNvProbeLedgerV1 ledger,
        Func<string>? runIdFactory = null,
        Func<DateTimeOffset>? utcNow = null)
    {
        ArgumentNullException.ThrowIfNull(identitySource);
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(ledger);
        string runId = (runIdFactory ?? NewRunId)();
        RequireFreshRunId(runId);

        DisposableTpmNvProbeRuntimeIdentityV1 first =
            identitySource.ReadForRun(runId);
        first.Validate();
        bool runOwnedLedgerPresent = ledger.RunOwnedLedgerPresent(runId);
        FixedTpmNvResultV1 probe =
            DisposableTpmNvProbeCoordinatorV1.Inspect(channel);
        DisposableTpmNvProbeRuntimeIdentityV1 second =
            identitySource.ReadForRun(runId);
        second.Validate();
        RequireExactIdentity(first, second);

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
        if (!OwnerApprovalTrustRootV1.FixedEquals(
                first.SourceCommit, second.SourceCommit) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                first.SourceTree, second.SourceTree) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                first.MachineBindingSha256,
                second.MachineBindingSha256) ||
            !OwnerApprovalTrustRootV1.FixedEquals(
                first.ExecutorBindingSha256,
                second.ExecutorBindingSha256))
        {
            throw new OperatorException(OperatorReason.ApprovalRequired);
        }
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
                    ProductionFixedTpmNvProbeLedgerV1.CreateProduction());
            result = packet.ToJson();
            exitCode = 0;
        }
        catch (OperatorException exception)
        {
            result = Failure(exception.Reason);
            exitCode = 3;
        }
        catch
        {
            result = Failure(OperatorReason.InternalFailure);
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

    private static JsonElement Failure(OperatorReason reason) =>
        StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] =
                "WVAC_OWNER_TRUST_NV_PROBE_APPROVAL_PACKET_FAILURE_V1",
            ["ok"] = false,
            ["reason"] = ProofOperatorService.ReasonName(reason),
            ["packetGenerationMutatedSystem"] = false,
            ["packetGenerationTpmMutationSubmitCount"] = 0,
            ["readOnlyTpmCommandsMayHaveBeenSubmitted"] = true,
            ["executionStatus"] = "NOT_EXECUTED",
            ["productionAuthority"] = "Unavailable",
            ["productionReadiness"] = "NOT_PROVEN",
        });
}
