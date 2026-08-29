using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record PreapprovalEvidence(
    string SourceCommit,
    string SourceTree,
    string ObserverSourceCommit,
    string ObserverSourceTree,
    string PinSetSha256,
    string ProofOperationsSha256,
    string PreapprovalEvidenceSha256);

internal sealed record PreapprovalEvidenceCollectionResult(
    bool Succeeded,
    OperatorReason Reason,
    PreapprovalEvidence? Evidence)
{
    internal static PreapprovalEvidenceCollectionResult Success(PreapprovalEvidence evidence) =>
        new(true, OperatorReason.Ok, evidence ?? throw new ArgumentNullException(nameof(evidence)));

    internal static PreapprovalEvidenceCollectionResult Unavailable(OperatorReason reason) =>
        reason == OperatorReason.Ok
            ? throw new OperatorException(OperatorReason.InternalFailure)
            : new(false, reason, null);
}

internal interface IPreapprovalEvidenceCollector
{
    ValueTask<PreapprovalEvidenceCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class UnavailablePreapprovalEvidenceCollector : IPreapprovalEvidenceCollector
{
    internal static readonly UnavailablePreapprovalEvidenceCollector Instance = new();

    private UnavailablePreapprovalEvidenceCollector()
    {
    }

    public ValueTask<PreapprovalEvidenceCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(PreapprovalEvidenceCollectionResult.Unavailable(
            OperatorReason.StateUnavailable));
    }
}

internal sealed class ProductionPreapprovalEvidenceCollector : IPreapprovalEvidenceCollector
{
    private readonly IPreflightPinBoundProcessSessionFactory _sessionFactory;
    private readonly Func<byte[]> _createPrivacyDigestKey;

    internal ProductionPreapprovalEvidenceCollector(
        IPreflightPinBoundProcessSessionFactory sessionFactory)
        : this(sessionFactory, static () => RandomNumberGenerator.GetBytes(32))
    {
    }

    internal ProductionPreapprovalEvidenceCollector(
        IPreflightPinBoundProcessSessionFactory sessionFactory,
        Func<byte[]> createPrivacyDigestKey)
    {
        _sessionFactory = sessionFactory ?? throw new ArgumentNullException(nameof(sessionFactory));
        _createPrivacyDigestKey = createPrivacyDigestKey ??
            throw new ArgumentNullException(nameof(createPrivacyDigestKey));
    }

    public async ValueTask<PreapprovalEvidenceCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        if (!ContractPatterns.IsSha256(expectedPinSetSha256))
        {
            return PreapprovalEvidenceCollectionResult.Unavailable(OperatorReason.PinGateFailed);
        }

        byte[]? privacyDigestKey = null;
        try
        {
            IPreflightPinBoundProcessSession? opened = await _sessionFactory.OpenAsync(
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
            if (opened is null || !string.Equals(
                    opened.ApprovedPinSetSha256,
                    expectedPinSetSha256,
                    StringComparison.Ordinal))
            {
                opened?.Dispose();
                return PreapprovalEvidenceCollectionResult.Unavailable(OperatorReason.PinGateFailed);
            }

            using (opened)
            {
                JsonElement firstPin;
                JsonElement secondPin;
                using (RetainedPreflightPinSamples pins = opened.RetainPinSamples())
                {
                    firstPin = ProductionPreflightEvidenceCollector.ParsePinSample(
                        pins.First,
                        expectedPinSetSha256);
                    secondPin = ProductionPreflightEvidenceCollector.ParsePinSample(
                        pins.Second,
                        expectedPinSetSha256);
                    ProductionPreflightEvidenceCollector.RequireCanonicalEqual(
                        firstPin,
                        secondPin,
                        OperatorReason.PinGateFailed);
                }

                privacyDigestKey = _createPrivacyDigestKey();
                if (privacyDigestKey is null || privacyDigestKey.Length != 32)
                {
                    return PreapprovalEvidenceCollectionResult.Unavailable(
                        OperatorReason.EvidenceGateFailed);
                }

                JsonElement rootStart = await RunAsync(
                    opened, PreflightProcessStep.RootAbsentStart, 3,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateRootAbsentPublic,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                JsonElement readinessFirst = await RunAsync(
                    opened, PreflightProcessStep.ReadinessFirst, 0,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateReadiness,
                    OperatorReason.ReadinessGateFailed, cancellationToken).ConfigureAwait(false);
                JsonElement readinessSecond = await RunAsync(
                    opened, PreflightProcessStep.ReadinessSecond, 0,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateReadiness,
                    OperatorReason.ReadinessGateFailed, cancellationToken).ConfigureAwait(false);
                ProductionPreflightEvidenceCollector.RequireCanonicalEqual(
                    readinessFirst, readinessSecond, OperatorReason.ReadinessGateFailed);
                JsonElement snapshotFirst = await RunAsync(
                    opened, PreflightProcessStep.BaselineSnapshotFirst, 0,
                    privacyDigestKey,
                    ProductionPreflightEvidenceCollector.ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                JsonElement snapshotSecond = await RunAsync(
                    opened, PreflightProcessStep.BaselineSnapshotSecond, 0,
                    privacyDigestKey,
                    ProductionPreflightEvidenceCollector.ValidateSnapshot,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                ProductionPreflightEvidenceCollector.RequireCanonicalEqual(
                    snapshotFirst, snapshotSecond, OperatorReason.EvidenceGateFailed);
                JsonElement probeFirst = await RunAsync(
                    opened, PreflightProcessStep.DiagnosticProbeFirst, 4,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateDiagnosticProbePublic,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                JsonElement probeSecond = await RunAsync(
                    opened, PreflightProcessStep.DiagnosticProbeSecond, 4,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateDiagnosticProbePublic,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                ProductionPreflightEvidenceCollector.RequireCanonicalEqual(
                    probeFirst, probeSecond, OperatorReason.EvidenceGateFailed);
                JsonElement rootEnd = await RunAsync(
                    opened, PreflightProcessStep.RootAbsentEnd, 3,
                    ReadOnlyMemory<byte>.Empty,
                    ProductionPreflightEvidenceCollector.ValidateRootAbsentPublic,
                    OperatorReason.EvidenceGateFailed, cancellationToken).ConfigureAwait(false);
                ProductionPreflightEvidenceCollector.RequireCanonicalEqual(
                    rootStart, rootEnd, OperatorReason.EvidenceGateFailed);

                JsonElement payload = StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["schema"] = "WVAC_PREAPPROVAL_EVIDENCE_V1",
                    ["pinSample"] = firstPin,
                    ["readinessSample"] = readinessFirst,
                    ["audioSnapshot"] = snapshotFirst,
                    ["diagnosticProbe"] = probeFirst,
                    ["rootAbsent"] = rootStart,
                    ["proofOperationsSha256"] = TrialMatrix.CanonicalSha256,
                });
                byte[] canonical = StrictJson.Canonicalize(payload);
                byte[] domain = Encoding.ASCII.GetBytes("WVAC_PREAPPROVAL_EVIDENCE_V1\0");
                try
                {
                    byte[] bound = new byte[domain.Length + canonical.Length];
                    try
                    {
                        domain.CopyTo(bound, 0);
                        canonical.CopyTo(bound, domain.Length);
                        return PreapprovalEvidenceCollectionResult.Success(new PreapprovalEvidence(
                            firstPin.GetProperty("sourceCommit").GetString()!,
                            firstPin.GetProperty("sourceTree").GetString()!,
                            firstPin.GetProperty("observerSourceCommit").GetString()!,
                            firstPin.GetProperty("observerSourceTree").GetString()!,
                            expectedPinSetSha256,
                            TrialMatrix.CanonicalSha256,
                            StrictJson.Sha256Hex(bound)));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(bound);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(domain);
                    CryptographicOperations.ZeroMemory(canonical);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperatorException exception)
        {
            return PreapprovalEvidenceCollectionResult.Unavailable(
                exception.Reason == OperatorReason.InvalidRequest
                    ? OperatorReason.EvidenceGateFailed
                    : exception.Reason);
        }
        catch
        {
            return PreapprovalEvidenceCollectionResult.Unavailable(OperatorReason.InternalFailure);
        }
        finally
        {
            if (privacyDigestKey is not null)
            {
                CryptographicOperations.ZeroMemory(privacyDigestKey);
            }
        }
    }

    private static ValueTask<JsonElement> RunAsync(
        IPreflightPinBoundProcessSession session,
        PreflightProcessStep step,
        int expectedExitCode,
        ReadOnlyMemory<byte> privacyDigestKey,
        Action<JsonElement> validate,
        OperatorReason invalidReason,
        CancellationToken cancellationToken) =>
        ProductionPreflightEvidenceCollector.RunSingleAsync(
            session, step, expectedExitCode, privacyDigestKey, validate, invalidReason,
            cancellationToken);
}
