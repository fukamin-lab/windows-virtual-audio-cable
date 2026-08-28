using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum BitLockerSuspensionInvocation
{
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal enum BitLockerSuspensionReadbackState
{
    ProtectionOn,
    ProtectionOff,
    Unknown,
}

internal sealed record BitLockerSuspensionObservation(
    BitLockerSuspensionInvocation Invocation,
    int? ActionExitCode,
    string ProcessEvidenceSha256)
{
    public override string ToString() => nameof(BitLockerSuspensionObservation);
}

internal sealed record BitLockerSuspensionReadback(
    BitLockerSuspensionReadbackState State,
    string EvidenceSha256)
{
    internal static BitLockerSuspensionReadback Unknown { get; } = new(
        BitLockerSuspensionReadbackState.Unknown,
        StrictJson.Sha256Hex([]));

    public override string ToString() => nameof(BitLockerSuspensionReadback);
}

internal interface IPreparedBitLockerSuspension : IDisposable
{
    ValueTask<BitLockerSuspensionObservation> ExecuteOnceAsync(
        CancellationToken cancellationToken);
}

internal interface IBitLockerSuspensionPort
{
    ValueTask<IPreparedBitLockerSuspension?> PrepareAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);

    ValueTask<BitLockerSuspensionReadback> ReadBackAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableBitLockerSuspensionPort : IBitLockerSuspensionPort
{
    internal static readonly UnavailableBitLockerSuspensionPort Instance = new();

    private UnavailableBitLockerSuspensionPort()
    {
    }

    public ValueTask<IPreparedBitLockerSuspension?> PrepareAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);

    public ValueTask<BitLockerSuspensionReadback> ReadBackAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal sealed class WindowsBitLockerSuspensionPort : IBitLockerSuspensionPort
{
    private const string PrivateReadbackSchema = "WVAC_PRIVATE_SECURITY_READBACK_V1";
    private const string EvidenceDomain = "WVAC_BITLOCKER_SUSPENSION_PROCESS_V1";
    private readonly ISecurityRestorationProcessSessionFactory _sessionFactory;

    internal WindowsBitLockerSuspensionPort()
        : this(new ProductionSecurityRestorationProcessSessionFactory())
    {
    }

    internal WindowsBitLockerSuspensionPort(
        ISecurityRestorationProcessSessionFactory sessionFactory)
    {
        _sessionFactory = sessionFactory ??
            throw new ArgumentNullException(nameof(sessionFactory));
    }

    internal bool UsesExactProductionDependencies() =>
        _sessionFactory.GetType() ==
            typeof(ProductionSecurityRestorationProcessSessionFactory);

    public async ValueTask<IPreparedBitLockerSuspension?> PrepareAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (!ValidBinding(binding, expectedPinSetSha256))
        {
            return null;
        }

        ISecurityRestorationProcessSession? session = await OpenAsync(
            expectedPinSetSha256,
            cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return null;
        }

        try
        {
            SecuritySamplePair? samples = await CollectSamplesAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            if (samples is null ||
                Classify(
                    binding,
                    expectedPinSetSha256,
                    samples,
                    "pre-security") !=
                    BitLockerSuspensionReadbackState.ProtectionOn)
            {
                session.Dispose();
                return null;
            }
            return new PreparedBitLockerSuspension(session);
        }
        catch
        {
            session.Dispose();
            return null;
        }
    }

    public async ValueTask<BitLockerSuspensionReadback> ReadBackAsync(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (!ValidBinding(binding, expectedPinSetSha256))
        {
            return BitLockerSuspensionReadback.Unknown;
        }

        ISecurityRestorationProcessSession? session = await OpenAsync(
            expectedPinSetSha256,
            cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return BitLockerSuspensionReadback.Unknown;
        }

        using (session)
        {
            SecuritySamplePair? samples = await CollectSamplesAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            if (samples is null)
            {
                return BitLockerSuspensionReadback.Unknown;
            }
            foreach ((string phase, BitLockerSuspensionReadbackState state) in new[]
            {
                ("pre-security", BitLockerSuspensionReadbackState.ProtectionOn),
                ("bitlocker-suspended", BitLockerSuspensionReadbackState.ProtectionOff),
            })
            {
                if (Classify(binding, expectedPinSetSha256, samples, phase) == state)
                {
                    JsonElement payload = BuildPayload(
                        samples,
                        phase,
                        expectedPinSetSha256);
                    return new BitLockerSuspensionReadback(
                        state,
                        EvidenceSha256(payload));
                }
            }
            return BitLockerSuspensionReadback.Unknown;
        }
    }

    private async ValueTask<ISecurityRestorationProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        try
        {
            return await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private static bool ValidBinding(
        ExactBitLockerForwardBinding? binding,
        string expectedPinSetSha256) =>
        binding is not null &&
        ContractPatterns.IsSha256(expectedPinSetSha256) &&
        binding.BaselineProtection == "On" &&
        ContractPatterns.IsSha256(binding.ManifestSha256) &&
        ContractPatterns.IsSha256(binding.TargetScopeSha256) &&
        ContractPatterns.IsSha256(binding.SourceAndPackageBindingSha256) &&
        ContractPatterns.IsSha256(binding.BaselineReadbackSha256) &&
        ContractPatterns.IsSha256(binding.VolumeIdentitySha256);

    private static BitLockerSuspensionReadbackState Classify(
        ExactBitLockerForwardBinding binding,
        string expectedPinSetSha256,
        SecuritySamplePair samples,
        string phase)
    {
        BitLockerSuspensionReadbackState expectedState = phase switch
        {
            "pre-security" => BitLockerSuspensionReadbackState.ProtectionOn,
            "bitlocker-suspended" => BitLockerSuspensionReadbackState.ProtectionOff,
            _ => BitLockerSuspensionReadbackState.Unknown,
        };
        if (expectedState == BitLockerSuspensionReadbackState.Unknown)
        {
            return expectedState;
        }
        try
        {
            SecurityReadbackValidation validation =
                ManifestV2.ValidateSecurityReadback(
                    BuildPayload(samples, phase, expectedPinSetSha256),
                    phase,
                    binding.SecurityBaseline,
                    expectedPinSetSha256);
            if (validation.Passed &&
                validation.BitLockerVolumeIdentitySha256 ==
                    binding.VolumeIdentitySha256)
            {
                return expectedState;
            }
        }
        catch (ReceiptException)
        {
        }
        return BitLockerSuspensionReadbackState.Unknown;
    }

    private static async ValueTask<SecuritySamplePair?> CollectSamplesAsync(
        ISecurityRestorationProcessSession session,
        CancellationToken cancellationToken)
    {
        JsonElement firstPin;
        JsonElement secondPin;
        try
        {
            firstPin = ParseSingleJson(session.CloneFirstPinSample());
            secondPin = ParseSingleJson(session.CloneSecondPinSample());
        }
        catch
        {
            return null;
        }

        PrivateSecuritySample? first = await ReadSampleAsync(
            session,
            cancellationToken).ConfigureAwait(false);
        PrivateSecuritySample? second = await ReadSampleAsync(
            session,
            cancellationToken).ConfigureAwait(false);
        if (first is null || second is null ||
            first.VolumeIdentitySha256 != second.VolumeIdentitySha256)
        {
            return null;
        }

        return new SecuritySamplePair(
            firstPin,
            secondPin,
            first,
            second);
    }

    private static JsonElement BuildPayload(
        SecuritySamplePair samples,
        string phase,
        string expectedPinSetSha256) => ManifestV2.SecurityReadbackPayload(
            phase,
            expectedPinSetSha256,
            samples.First.VolumeIdentitySha256,
            samples.FirstPin,
            samples.SecondPin,
            ManifestV2.CreateBootIdentity(samples.First.BootTimeUtc),
            ManifestV2.CreateBootIdentity(samples.Second.BootTimeUtc),
            samples.First.Readiness,
            samples.Second.Readiness);

    private static async ValueTask<PrivateSecuritySample?> ReadSampleAsync(
        ISecurityRestorationProcessSession session,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await session.RunAsync(
            FixedProcessCatalog.Create(
                FixedProcessOperation.CollectPrivateSecurityReadback),
            cancellationToken).ConfigureAwait(false);
        if (result.Status != ProcessExecutionStatus.Completed ||
            result.ExitCode != 0 || result.ProcessMayBeAlive ||
            result.ExitDrainUncertain || !result.ProcessMayHaveRun ||
            result.Stdout.Length == 0)
        {
            return null;
        }

        try
        {
            JsonElement root = ParseSingleJson(result.Stdout.ToArray());
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                root,
                "code",
                "bootIdentityReadSucceeded",
                "bootTimeUtc",
                "bitLockerVolumeIdentityReadSucceeded",
                "bitLockerVolumeIdentitySha256",
                "readiness",
                "mutatesSystem");
            if (StrictJson.RequireString(value["code"], 64) !=
                    PrivateReadbackSchema ||
                !StrictJson.RequireBoolean(value["bootIdentityReadSucceeded"]) ||
                !StrictJson.RequireBoolean(
                    value["bitLockerVolumeIdentityReadSucceeded"]) ||
                StrictJson.RequireBoolean(value["mutatesSystem"]))
            {
                return null;
            }
            string bootTimeUtc = StrictJson.RequireString(
                value["bootTimeUtc"], 40);
            _ = ManifestV2.CreateBootIdentity(bootTimeUtc);
            return new PrivateSecuritySample(
                bootTimeUtc,
                ManifestInput.RequireSha256(
                    value["bitLockerVolumeIdentitySha256"]),
                value["readiness"].Clone());
        }
        catch (ReceiptException)
        {
            return null;
        }
    }

    private static JsonElement ParseSingleJson(byte[] bytes)
    {
        try
        {
            using JsonDocument document = StrictJson.Parse(bytes);
            return document.RootElement.Clone();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string ProcessEvidenceSha256(ProcessExecutionResult result) =>
        EvidenceSha256(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["status"] = result.Status.ToString(),
            ["exitCode"] = result.ExitCode,
            ["stdoutBytes"] = result.StdoutBytes,
            ["stdoutSha256"] = result.StdoutSha256,
            ["stderrBytes"] = result.StderrBytes,
            ["stderrSha256"] = result.StderrSha256,
            ["processMayBeAlive"] = result.ProcessMayBeAlive,
            ["exitDrainUncertain"] = result.ExitDrainUncertain,
            ["processMayHaveRun"] = result.ProcessMayHaveRun,
        }));

    private static string EvidenceSha256(JsonElement value)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            using IncrementalHash hash = IncrementalHash.CreateHash(
                HashAlgorithmName.SHA256);
            hash.AppendData(Encoding.UTF8.GetBytes(EvidenceDomain));
            hash.AppendData([0]);
            hash.AppendData(canonical);
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private sealed class PreparedBitLockerSuspension(
        ISecurityRestorationProcessSession session) :
        IPreparedBitLockerSuspension
    {
        private ISecurityRestorationProcessSession? _session = session;
        private int _executed;

        public async ValueTask<BitLockerSuspensionObservation> ExecuteOnceAsync(
            CancellationToken cancellationToken)
        {
            ISecurityRestorationProcessSession current = _session ??
                throw new ObjectDisposedException(
                    nameof(PreparedBitLockerSuspension));
            if (Interlocked.Exchange(ref _executed, 1) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            using ProcessExecutionResult result = await current.RunAsync(
                FixedProcessCatalog.Create(
                    FixedProcessOperation.SuspendBitLockerSystemVolume),
                cancellationToken).ConfigureAwait(false);
            string evidence = ProcessEvidenceSha256(result);
            bool stable = result.Status == ProcessExecutionStatus.Completed &&
                result.ExitCode is >= 0 and <= 65_535 &&
                result.ProcessMayHaveRun && !result.ProcessMayBeAlive &&
                !result.ExitDrainUncertain;
            if (!stable)
            {
                return new BitLockerSuspensionObservation(
                    BitLockerSuspensionInvocation.OutcomeUnknown,
                    null,
                    evidence);
            }
            return new BitLockerSuspensionObservation(
                result.ExitCode == 0
                    ? BitLockerSuspensionInvocation.Succeeded
                    : BitLockerSuspensionInvocation.Failed,
                result.ExitCode,
                evidence);
        }

        public void Dispose() =>
            Interlocked.Exchange(ref _session, null)?.Dispose();
    }

    private sealed record PrivateSecuritySample(
        string BootTimeUtc,
        string VolumeIdentitySha256,
        JsonElement Readiness);

    private sealed record SecuritySamplePair(
        JsonElement FirstPin,
        JsonElement SecondPin,
        PrivateSecuritySample First,
        PrivateSecuritySample Second);
}
