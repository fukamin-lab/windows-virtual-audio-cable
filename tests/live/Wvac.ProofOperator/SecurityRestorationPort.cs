using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal enum TestSigningRestorationInvocation
{
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal sealed record TestSigningRestorationObservation(
    TestSigningRestorationInvocation Invocation,
    int? ActionExitCode,
    string ProcessEvidenceSha256)
{
    public override string ToString() => nameof(TestSigningRestorationObservation);
}

internal enum TestSigningEnablementInvocation
{
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal sealed record TestSigningEnablementObservation(
    TestSigningEnablementInvocation Invocation,
    int? ActionExitCode,
    string ProcessEvidenceSha256)
{
    public override string ToString() => nameof(TestSigningEnablementObservation);
}

internal interface IPreparedTestSigningEnablement : IDisposable
{
    ValueTask<TestSigningEnablementObservation> ExecuteOnceAsync(
        CancellationToken cancellationToken);
}

internal enum BitLockerRestorationInvocation
{
    NotNeeded,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal sealed record BitLockerRestorationObservation(
    BitLockerRestorationInvocation Invocation,
    int? ActionExitCode,
    string ProcessEvidenceSha256)
{
    public override string ToString() => nameof(BitLockerRestorationObservation);
}

internal sealed record SecurityRestorationReadback(
    bool Valid,
    JsonElement? Payload,
    string? BitLockerVolumeIdentitySha256 = null)
{
    internal static SecurityRestorationReadback Unknown { get; } =
        new(false, null, null);

    public override string ToString() => nameof(SecurityRestorationReadback);
}

internal interface ISecurityRestorationPort
{
    ValueTask<IPreparedTestSigningEnablement?> PrepareTestSigningEnablementAsync(
        ExactTestSigningForwardBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);

    ValueTask<TestSigningRestorationObservation> RestoreTestSigningOnceAsync(
        ExactTestSigningRollbackBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);

    ValueTask<BitLockerRestorationObservation> RestoreBitLockerOnceAsync(
        ExactBitLockerRollbackBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);

    ValueTask<SecurityRestorationReadback> CollectReadbackAsync(
        string phase,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableSecurityRestorationPort : ISecurityRestorationPort
{
    internal static UnavailableSecurityRestorationPort Instance { get; } = new();

    private UnavailableSecurityRestorationPort()
    {
    }

    public ValueTask<IPreparedTestSigningEnablement?>
        PrepareTestSigningEnablementAsync(
            ExactTestSigningForwardBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);

    public ValueTask<TestSigningRestorationObservation> RestoreTestSigningOnceAsync(
        ExactTestSigningRollbackBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);

    public ValueTask<BitLockerRestorationObservation> RestoreBitLockerOnceAsync(
        ExactBitLockerRollbackBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);

    public ValueTask<SecurityRestorationReadback> CollectReadbackAsync(
        string phase,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal interface ISecurityRestorationProcessSession : IDisposable
{
    byte[] CloneFirstPinSample();

    byte[] CloneSecondPinSample();

    ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken);
}

internal interface ISecurityRestorationProcessSessionFactory
{
    ValueTask<ISecurityRestorationProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class WindowsSecurityRestorationPort : ISecurityRestorationPort
{
    private const string TestSigningForwardId = "enable-testsigning";
    private const string TestSigningInverseId = "restore-testsigning";
    private const string TestSigningSelectorType = "testsigning";
    private const string BitLockerForwardId = "suspend-bitlocker";
    private const string BitLockerInverseId = "resume-bitlocker";
    private const string BitLockerSelectorType = "bitlocker";
    private const string PrivateReadbackSchema = "WVAC_PRIVATE_SECURITY_READBACK_V1";
    private const string ProcessEvidenceDomain = "WVAC_SECURITY_RESTORATION_PROCESS_V1";
    private static readonly string EmptySha256 = StrictJson.Sha256Hex([]);
    private readonly ISecurityRestorationProcessSessionFactory _sessionFactory;

    internal WindowsSecurityRestorationPort()
        : this(new ProductionSecurityRestorationProcessSessionFactory())
    {
    }

    internal WindowsSecurityRestorationPort(
        ISecurityRestorationProcessSessionFactory sessionFactory)
    {
        _sessionFactory = sessionFactory ??
            throw new ArgumentNullException(nameof(sessionFactory));
    }

    internal bool UsesExactProductionDependencies() =>
        _sessionFactory.GetType() ==
            typeof(ProductionSecurityRestorationProcessSessionFactory);

    public async ValueTask<IPreparedTestSigningEnablement?>
        PrepareTestSigningEnablementAsync(
            ExactTestSigningForwardBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (!ContractPatterns.IsSha256(expectedPinSetSha256) ||
            !ContractPatterns.IsSha256(binding.ManifestSha256) ||
            !ContractPatterns.IsSha256(binding.TargetScopeSha256) ||
            !ContractPatterns.IsSha256(binding.SourceAndPackageBindingSha256) ||
            !ContractPatterns.IsSha256(binding.BaselineReadbackSha256) ||
            !ContractPatterns.IsSha256(binding.VolumeIdentitySha256) ||
            !ContractPatterns.IsSha256(binding.BootIdentitySha256) ||
            binding.ElementPresent != binding.ElementValue.HasValue ||
            binding.ElementValue == true)
        {
            return null;
        }

        ISecurityRestorationProcessSession? session;
        try
        {
            session = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            session = null;
        }
        if (session is null)
        {
            return null;
        }

        try
        {
            JsonElement firstPin = ParseSingleJson(session.CloneFirstPinSample());
            JsonElement secondPin = ParseSingleJson(session.CloneSecondPinSample());
            PrivateSecuritySample? first = await ReadSampleAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            PrivateSecuritySample? second = await ReadSampleAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            if (first is null || second is null ||
                first.BitLockerVolumeIdentitySha256 != binding.VolumeIdentitySha256 ||
                second.BitLockerVolumeIdentitySha256 != binding.VolumeIdentitySha256)
            {
                session.Dispose();
                return null;
            }
            JsonElement payload = CreateReadbackPayload(
                "secure-boot-off",
                expectedPinSetSha256,
                firstPin,
                secondPin,
                first,
                second);
            SecurityReadbackValidation validation =
                ManifestV2.ValidateSecurityReadback(
                    payload,
                    "secure-boot-off",
                    binding.SecurityBaseline,
                    expectedPinSetSha256);
            if (!validation.Passed ||
                validation.BitLockerVolumeIdentitySha256 !=
                    binding.VolumeIdentitySha256 ||
                validation.BootIdentitySha256 != binding.BootIdentitySha256)
            {
                session.Dispose();
                return null;
            }
            return new PreparedTestSigningEnablement(session);
        }
        catch
        {
            session.Dispose();
            return null;
        }
    }

    public async ValueTask<TestSigningRestorationObservation>
        RestoreTestSigningOnceAsync(
            ExactTestSigningRollbackBinding binding,
            string expectedPinSetSha256,
            CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(binding);
        TestSigningSelector parsed;
        try
        {
            parsed = ParseTestSigningSelector(binding);
        }
        catch (Exception exception) when (exception is ReceiptException or OperatorException)
        {
            return UnknownObservation();
        }

        ISecurityRestorationProcessSession? session;
        try
        {
            session = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            session = null;
        }
        if (session is null)
        {
            return UnknownObservation();
        }

        using (session)
        using (ProcessExecutionResult result = await session.RunAsync(
            FixedProcessCatalog.CreateRestoreTestSigning(parsed.ElementPresent),
            cancellationToken).ConfigureAwait(false))
        {
            string evidence = ProcessEvidenceSha256(result);
            bool stable = result.Status == ProcessExecutionStatus.Completed &&
                result.ExitCode is >= 0 and <= 65_535 &&
                result.ProcessMayHaveRun &&
                !result.ProcessMayBeAlive &&
                !result.ExitDrainUncertain;
            if (!stable)
            {
                return new TestSigningRestorationObservation(
                    TestSigningRestorationInvocation.OutcomeUnknown,
                    null,
                    evidence);
            }
            int exitCode = result.ExitCode!.Value;
            return new TestSigningRestorationObservation(
                exitCode == 0
                    ? TestSigningRestorationInvocation.Succeeded
                    : TestSigningRestorationInvocation.Failed,
                exitCode,
                evidence);
        }
    }

    public async ValueTask<BitLockerRestorationObservation> RestoreBitLockerOnceAsync(
        ExactBitLockerRollbackBinding binding,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(binding);
        BitLockerSelector parsed;
        try
        {
            parsed = ParseBitLockerSelector(binding);
        }
        catch (Exception exception) when (exception is ReceiptException or OperatorException)
        {
            return UnknownBitLockerObservation();
        }

        ISecurityRestorationProcessSession? session;
        try
        {
            session = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            session = null;
        }
        if (session is null)
        {
            return UnknownBitLockerObservation();
        }

        using (session)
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
                return UnknownBitLockerObservation();
            }

            PrivateSecuritySample? first = await ReadSampleAsync(
                session, cancellationToken).ConfigureAwait(false);
            PrivateSecuritySample? second = await ReadSampleAsync(
                session, cancellationToken).ConfigureAwait(false);
            if (first is null || second is null ||
                first.BitLockerVolumeIdentitySha256 != parsed.VolumeIdentitySha256 ||
                second.BitLockerVolumeIdentitySha256 != parsed.VolumeIdentitySha256)
            {
                return UnknownBitLockerObservation();
            }

            string firstProtection;
            string secondProtection;
            try
            {
                firstProtection = StrictJson.RequireString(
                    first.Readiness.GetProperty("bitLockerProtection"), 8);
                secondProtection = StrictJson.RequireString(
                    second.Readiness.GetProperty("bitLockerProtection"), 8);
            }
            catch (Exception exception) when (exception is ReceiptException or
                InvalidOperationException or KeyNotFoundException)
            {
                return UnknownBitLockerObservation();
            }
            if (firstProtection != secondProtection ||
                firstProtection is not ("On" or "Off"))
            {
                return UnknownBitLockerObservation();
            }

            string phase = firstProtection == "On" ? "bitlocker-on" : "secure-boot-on";
            JsonElement payload = CreateReadbackPayload(
                phase, expectedPinSetSha256, firstPin, secondPin, first, second);
            try
            {
                SecurityReadbackValidation validation = ManifestV2.ValidateSecurityReadback(
                    payload,
                    phase,
                    binding.SecurityBaseline,
                    expectedPinSetSha256);
                if (!validation.Passed)
                {
                    return UnknownBitLockerObservation();
                }
            }
            catch (ReceiptException)
            {
                return UnknownBitLockerObservation();
            }

            string preconditionEvidence = EvidenceSha256(
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["phase"] = phase,
                    ["volumeIdentitySha256"] = parsed.VolumeIdentitySha256,
                    ["payloadSha256"] = CanonicalSha256(payload),
                }));
            if (firstProtection == "On")
            {
                return new BitLockerRestorationObservation(
                    BitLockerRestorationInvocation.NotNeeded,
                    null,
                    preconditionEvidence);
            }

            using ProcessExecutionResult result = await session.RunAsync(
                FixedProcessCatalog.Create(
                    FixedProcessOperation.ResumeBitLockerSystemVolume),
                cancellationToken).ConfigureAwait(false);
            string evidence = EvidenceSha256(StrictJson.ToElement(
                new Dictionary<string, object?>
                {
                    ["preconditionEvidenceSha256"] = preconditionEvidence,
                    ["processEvidenceSha256"] = ProcessEvidenceSha256(result),
                }));
            bool stable = result.Status == ProcessExecutionStatus.Completed &&
                result.ExitCode is >= 0 and <= 65_535 &&
                result.ProcessMayHaveRun &&
                !result.ProcessMayBeAlive &&
                !result.ExitDrainUncertain;
            if (!stable)
            {
                return new BitLockerRestorationObservation(
                    BitLockerRestorationInvocation.OutcomeUnknown,
                    null,
                    evidence);
            }
            int exitCode = result.ExitCode!.Value;
            return new BitLockerRestorationObservation(
                exitCode == 0
                    ? BitLockerRestorationInvocation.Succeeded
                    : BitLockerRestorationInvocation.Failed,
                exitCode,
                evidence);
        }
    }

    public async ValueTask<SecurityRestorationReadback> CollectReadbackAsync(
        string phase,
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (phase is not ("pre-security" or "bitlocker-suspended" or
                "secure-boot-off" or "testsigning-on" or "testsigning-restored" or
                "secure-boot-on" or "bitlocker-on") ||
            !ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return SecurityRestorationReadback.Unknown;
        }

        ISecurityRestorationProcessSession? session;
        try
        {
            session = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            session = null;
        }
        if (session is null)
        {
            return SecurityRestorationReadback.Unknown;
        }

        using (session)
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
                return SecurityRestorationReadback.Unknown;
            }

            PrivateSecuritySample? first = await ReadSampleAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            PrivateSecuritySample? second = await ReadSampleAsync(
                session,
                cancellationToken).ConfigureAwait(false);
            if (first is null || second is null ||
                first.BitLockerVolumeIdentitySha256 !=
                    second.BitLockerVolumeIdentitySha256)
            {
                return SecurityRestorationReadback.Unknown;
            }

            JsonElement payload = CreateReadbackPayload(
                phase, expectedPinSetSha256, firstPin, secondPin, first, second);
            return new SecurityRestorationReadback(
                true,
                payload,
                first.BitLockerVolumeIdentitySha256);
        }
    }

    private static async ValueTask<PrivateSecuritySample?> ReadSampleAsync(
        ISecurityRestorationProcessSession session,
        CancellationToken cancellationToken)
    {
        using ProcessExecutionResult result = await session.RunAsync(
            FixedProcessCatalog.Create(FixedProcessOperation.CollectPrivateSecurityReadback),
            cancellationToken).ConfigureAwait(false);
        if (result.Status != ProcessExecutionStatus.Completed || result.ExitCode != 0 ||
            result.ProcessMayBeAlive || result.ExitDrainUncertain ||
            !result.ProcessMayHaveRun || result.Stdout.Length == 0)
        {
            return null;
        }

        try
        {
            JsonElement root = ParseSingleJson(result.Stdout);
            Dictionary<string, JsonElement> value = StrictJson.RequireObject(
                root,
                "code",
                "bootIdentityReadSucceeded",
                "bootTimeUtc",
                "bitLockerVolumeIdentityReadSucceeded",
                "bitLockerVolumeIdentitySha256",
                "readiness",
                "mutatesSystem");
            if (StrictJson.RequireString(value["code"], 64) != PrivateReadbackSchema ||
                !StrictJson.RequireBoolean(value["bootIdentityReadSucceeded"]) ||
                !StrictJson.RequireBoolean(value["bitLockerVolumeIdentityReadSucceeded"]) ||
                StrictJson.RequireBoolean(value["mutatesSystem"]))
            {
                return null;
            }
            string bootTime = StrictJson.RequireString(value["bootTimeUtc"], 40);
            _ = ManifestV2.CreateBootIdentity(bootTime);
            return new PrivateSecuritySample(
                bootTime,
                ManifestInput.RequireSha256(value["bitLockerVolumeIdentitySha256"]),
                value["readiness"].Clone());
        }
        catch (ReceiptException)
        {
            return null;
        }
    }

    private static TestSigningSelector ParseTestSigningSelector(
        ExactTestSigningRollbackBinding binding)
    {
        ExactRollbackSelector selector = binding.Selector ??
            throw new OperatorException(OperatorReason.ProcessRejected);
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
            selector.CloneJsonElement(),
            "schema",
            "runId",
            "manifestSha256",
            "forwardId",
            "inverseId",
            "targetScopeSha256",
            "sourceAndPackageBindingSha256",
            "selectorType",
            "selectorData");
        if (StrictJson.RequireString(envelope["schema"], 64) !=
                ContractConstants.RollbackSelectorSchema ||
            StrictJson.RequireString(envelope["forwardId"], 64) != TestSigningForwardId ||
            StrictJson.RequireString(envelope["inverseId"], 64) != TestSigningInverseId ||
            StrictJson.RequireString(envelope["selectorType"], 64) !=
                TestSigningSelectorType ||
            StrictJson.RequireString(envelope["runId"], 36) != binding.RunId ||
            ManifestInput.RequireSha256(envelope["manifestSha256"]) !=
                binding.ManifestSha256 ||
            ManifestInput.RequireSha256(envelope["targetScopeSha256"]) !=
                binding.TargetScopeSha256 ||
            ManifestInput.RequireSha256(
                envelope["sourceAndPackageBindingSha256"]) !=
                binding.SourceAndPackageBindingSha256)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }

        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            envelope["selectorData"],
            "baselineReadbackSha256",
            "elementPresent",
            "elementValue");
        if (ManifestInput.RequireSha256(data["baselineReadbackSha256"]) !=
            binding.BaselineReadbackSha256)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        bool present = StrictJson.RequireBoolean(data["elementPresent"]);
        if ((!present && data["elementValue"].ValueKind != JsonValueKind.Null) ||
            (present && data["elementValue"].ValueKind != JsonValueKind.False) ||
            present != binding.ElementPresent ||
            (present
                ? binding.ElementValue != false
                : binding.ElementValue is not null))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return new TestSigningSelector(present);
    }

    private static BitLockerSelector ParseBitLockerSelector(
        ExactBitLockerRollbackBinding binding)
    {
        ExactRollbackSelector selector = binding.Selector ??
            throw new OperatorException(OperatorReason.ProcessRejected);
        Dictionary<string, JsonElement> envelope = StrictJson.RequireObject(
            selector.CloneJsonElement(),
            "schema", "runId", "manifestSha256", "forwardId", "inverseId",
            "targetScopeSha256", "sourceAndPackageBindingSha256", "selectorType",
            "selectorData");
        if (StrictJson.RequireString(envelope["schema"], 64) !=
                ContractConstants.RollbackSelectorSchema ||
            StrictJson.RequireString(envelope["forwardId"], 64) != BitLockerForwardId ||
            StrictJson.RequireString(envelope["inverseId"], 64) != BitLockerInverseId ||
            StrictJson.RequireString(envelope["selectorType"], 64) != BitLockerSelectorType ||
            StrictJson.RequireString(envelope["runId"], 36) != binding.RunId ||
            ManifestInput.RequireSha256(envelope["manifestSha256"]) !=
                binding.ManifestSha256 ||
            ManifestInput.RequireSha256(envelope["targetScopeSha256"]) !=
                binding.TargetScopeSha256 ||
            ManifestInput.RequireSha256(envelope["sourceAndPackageBindingSha256"]) !=
                binding.SourceAndPackageBindingSha256)
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        Dictionary<string, JsonElement> data = StrictJson.RequireObject(
            envelope["selectorData"],
            "volumeIdentitySha256", "baselineReadbackSha256", "baselineProtection");
        string volumeIdentitySha256 = ManifestInput.RequireSha256(
            data["volumeIdentitySha256"]);
        if (volumeIdentitySha256 != binding.VolumeIdentitySha256 ||
            ManifestInput.RequireSha256(data["baselineReadbackSha256"]) !=
                binding.BaselineReadbackSha256 ||
            StrictJson.RequireString(data["baselineProtection"], 8) !=
                binding.BaselineProtection ||
            binding.BaselineProtection != "On")
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
        return new BitLockerSelector(volumeIdentitySha256);
    }

    private static JsonElement CreateReadbackPayload(
        string phase,
        string expectedPinSetSha256,
        JsonElement firstPin,
        JsonElement secondPin,
        PrivateSecuritySample first,
        PrivateSecuritySample second) => ManifestV2.SecurityReadbackPayload(
            phase,
            expectedPinSetSha256,
            first.BitLockerVolumeIdentitySha256,
            firstPin,
            secondPin,
            ManifestV2.CreateBootIdentity(first.BootTimeUtc),
            ManifestV2.CreateBootIdentity(second.BootTimeUtc),
            first.Readiness,
            second.Readiness);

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
            hash.AppendData(System.Text.Encoding.UTF8.GetBytes(ProcessEvidenceDomain));
            hash.AppendData([0]);
            hash.AppendData(canonical);
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string CanonicalSha256(JsonElement value)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static TestSigningRestorationObservation UnknownObservation() => new(
        TestSigningRestorationInvocation.OutcomeUnknown,
        null,
        EmptySha256);

    private static BitLockerRestorationObservation UnknownBitLockerObservation() => new(
        BitLockerRestorationInvocation.OutcomeUnknown,
        null,
        EmptySha256);

    private sealed class PreparedTestSigningEnablement(
        ISecurityRestorationProcessSession session) :
        IPreparedTestSigningEnablement
    {
        private ISecurityRestorationProcessSession? _session = session;
        private int _executed;

        public async ValueTask<TestSigningEnablementObservation> ExecuteOnceAsync(
            CancellationToken cancellationToken)
        {
            ISecurityRestorationProcessSession current = _session ??
                throw new ObjectDisposedException(
                    nameof(PreparedTestSigningEnablement));
            if (Interlocked.Exchange(ref _executed, 1) != 0)
            {
                throw new OperatorException(OperatorReason.ProcessRejected);
            }

            using ProcessExecutionResult result = await current.RunAsync(
                FixedProcessCatalog.Create(FixedProcessOperation.EnableTestSigning),
                cancellationToken).ConfigureAwait(false);
            string evidence = ProcessEvidenceSha256(result);
            bool stable = result.Status == ProcessExecutionStatus.Completed &&
                result.ExitCode is >= 0 and <= 65_535 &&
                result.ProcessMayHaveRun && !result.ProcessMayBeAlive &&
                !result.ExitDrainUncertain;
            if (!stable)
            {
                return new TestSigningEnablementObservation(
                    TestSigningEnablementInvocation.OutcomeUnknown,
                    null,
                    evidence);
            }
            return new TestSigningEnablementObservation(
                result.ExitCode == 0
                    ? TestSigningEnablementInvocation.Succeeded
                    : TestSigningEnablementInvocation.Failed,
                result.ExitCode,
                evidence);
        }

        public void Dispose() =>
            Interlocked.Exchange(ref _session, null)?.Dispose();
    }

    private sealed record TestSigningSelector(bool ElementPresent);

    private sealed record BitLockerSelector(string VolumeIdentitySha256);

    private sealed record PrivateSecuritySample(
        string BootTimeUtc,
        string BitLockerVolumeIdentitySha256,
        JsonElement Readiness);
}

internal sealed class ProductionSecurityRestorationProcessSessionFactory :
    ISecurityRestorationProcessSessionFactory
{
    public async ValueTask<ISecurityRestorationProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return null;
        }
        (PinBoundProcessBindingController controller, FixedProcessRunner runner) =
            ProductionProcessBindings.CreateBootstrap();
        PinBoundProcessSession? session = await PinBoundProcessSessionFactory.CreateAsync(
            expectedPinSetSha256,
            controller,
            runner,
            cancellationToken).ConfigureAwait(false);
        if (session is null)
        {
            return null;
        }
        try
        {
            if (!string.Equals(
                    session.ApprovedPinSetSha256,
                    expectedPinSetSha256,
                    StringComparison.Ordinal))
            {
                session.Dispose();
                return null;
            }
            (byte[] first, byte[] second) = session.TransferPinSamples();
            return new ProductionSecurityRestorationProcessSession(session, first, second);
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }
}

internal sealed class ProductionSecurityRestorationProcessSession :
    ISecurityRestorationProcessSession
{
    private PinBoundProcessSession? _session;
    private byte[]? _firstPin;
    private byte[]? _secondPin;

    internal ProductionSecurityRestorationProcessSession(
        PinBoundProcessSession session,
        byte[] firstPin,
        byte[] secondPin)
    {
        _session = session;
        _firstPin = firstPin;
        _secondPin = secondPin;
    }

    public byte[] CloneFirstPinSample() => (_firstPin ??
        throw new ObjectDisposedException(nameof(ProductionSecurityRestorationProcessSession)))
        .ToArray();

    public byte[] CloneSecondPinSample() => (_secondPin ??
        throw new ObjectDisposedException(nameof(ProductionSecurityRestorationProcessSession)))
        .ToArray();

    public ValueTask<ProcessExecutionResult> RunAsync(
        FixedProcessRequest request,
        CancellationToken cancellationToken) => (_session ??
            throw new ObjectDisposedException(nameof(ProductionSecurityRestorationProcessSession)))
        .RunAsync(request, cancellationToken);

    public void Dispose()
    {
        Interlocked.Exchange(ref _session, null)?.Dispose();
        Zero(ref _firstPin);
        Zero(ref _secondPin);
    }

    private static void Zero(ref byte[]? value)
    {
        byte[]? removed = Interlocked.Exchange(ref value, null);
        if (removed is not null)
        {
            CryptographicOperations.ZeroMemory(removed);
        }
    }
}
