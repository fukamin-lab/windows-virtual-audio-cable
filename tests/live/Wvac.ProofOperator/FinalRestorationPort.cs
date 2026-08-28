using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record FinalRestorationEvidence(bool Valid, JsonElement? Payload)
{
    internal static FinalRestorationEvidence Unknown { get; } = new(false, null);

    public override string ToString() => nameof(FinalRestorationEvidence);
}

internal interface IFinalRestorationPort
{
    ValueTask<FinalRestorationEvidence> CollectAsync(
        StoredManifest manifest,
        string? expectedBitLockerVolumeIdentitySha256,
        ReadOnlyMemory<byte> privacyDigestKey,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableFinalRestorationPort : IFinalRestorationPort
{
    internal static UnavailableFinalRestorationPort Instance { get; } = new();

    private UnavailableFinalRestorationPort()
    {
    }

    public ValueTask<FinalRestorationEvidence> CollectAsync(
        StoredManifest manifest,
        string? expectedBitLockerVolumeIdentitySha256,
        ReadOnlyMemory<byte> privacyDigestKey,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal sealed class ProductionFinalRestorationProcessSessionFactory :
    IPreflightPinBoundProcessSessionFactory
{
    public async ValueTask<IPreflightPinBoundProcessSession?> OpenAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        (PinBoundProcessBindingController controller, FixedProcessRunner runner) =
            ProductionProcessBindings.CreateBootstrap();
        var factory = new ProductionPreflightPinBoundProcessSessionFactory(
            controller,
            runner);
        return await factory.OpenAsync(
            expectedPinSetSha256,
            cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class WindowsFinalRestorationPort : IFinalRestorationPort
{
    private const string FinalRestorationSchema =
        "WVAC_PROTECTED_FINAL_RESTORATION_V2";
    private readonly ISecurityRestorationPort _securityRestorationPort;
    private readonly IPreflightPinBoundProcessSessionFactory _sessionFactory;

    internal WindowsFinalRestorationPort()
        : this(
            new WindowsSecurityRestorationPort(),
            new ProductionFinalRestorationProcessSessionFactory())
    {
    }

    internal WindowsFinalRestorationPort(
        ISecurityRestorationPort securityRestorationPort,
        IPreflightPinBoundProcessSessionFactory sessionFactory)
    {
        _securityRestorationPort = securityRestorationPort ??
            throw new ArgumentNullException(nameof(securityRestorationPort));
        _sessionFactory = sessionFactory ??
            throw new ArgumentNullException(nameof(sessionFactory));
    }

    internal bool UsesExactProductionDependencies() =>
        _securityRestorationPort.GetType() == typeof(WindowsSecurityRestorationPort) &&
        ((WindowsSecurityRestorationPort)_securityRestorationPort)
            .UsesExactProductionDependencies() &&
        _sessionFactory.GetType() ==
            typeof(ProductionFinalRestorationProcessSessionFactory);

    public async ValueTask<FinalRestorationEvidence> CollectAsync(
        StoredManifest manifest,
        string? expectedBitLockerVolumeIdentitySha256,
        ReadOnlyMemory<byte> privacyDigestKey,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        cancellationToken.ThrowIfCancellationRequested();
        if (privacyDigestKey.Length != 32 ||
            (expectedBitLockerVolumeIdentitySha256 is not null &&
             !ContractPatterns.IsSha256(
                 expectedBitLockerVolumeIdentitySha256)) ||
            !ContractPatterns.IsSha256(manifest.ApprovedPinSetSha256))
        {
            return FinalRestorationEvidence.Unknown;
        }

        try
        {
            SecurityRestorationReadback security =
                await _securityRestorationPort.CollectReadbackAsync(
                    "bitlocker-on",
                    manifest.ApprovedPinSetSha256,
                    cancellationToken).ConfigureAwait(false);
            if (!security.Valid || security.Payload is null ||
                !ContractPatterns.IsSha256(
                    security.BitLockerVolumeIdentitySha256 ?? string.Empty) ||
                (expectedBitLockerVolumeIdentitySha256 is not null &&
                 !string.Equals(
                     security.BitLockerVolumeIdentitySha256,
                     expectedBitLockerVolumeIdentitySha256,
                     StringComparison.Ordinal)))
            {
                return FinalRestorationEvidence.Unknown;
            }

            SecurityReadbackValidation securityValidation =
                ManifestV2.ValidateSecurityReadback(
                    security.Payload.Value,
                    "bitlocker-on",
                    manifest.SecurityBaseline,
                    manifest.ApprovedPinSetSha256);
            if (!securityValidation.Passed ||
                !ManifestV2.FinalResidueMatches(
                    securityValidation,
                    manifest.InitialResidue))
            {
                return FinalRestorationEvidence.Unknown;
            }

            IPreflightPinBoundProcessSession? opened =
                await _sessionFactory.OpenAsync(
                    manifest.ApprovedPinSetSha256,
                    cancellationToken).ConfigureAwait(false);
            if (opened is null)
            {
                return FinalRestorationEvidence.Unknown;
            }

            using (opened)
            using (RetainedPreflightPinSamples pins = opened.RetainPinSamples())
            {
                if (!string.Equals(
                        opened.ApprovedPinSetSha256,
                        manifest.ApprovedPinSetSha256,
                        StringComparison.Ordinal))
                {
                    return FinalRestorationEvidence.Unknown;
                }

                JsonElement firstPin = ParseSingleJson(pins.First);
                JsonElement secondPin = ParseSingleJson(pins.Second);
                JsonElement sourcePinSamples = StrictJson.ToElement(
                    new[] { firstPin, secondPin });
                ManifestV2.ValidateApprovedPinPair(
                    sourcePinSamples,
                    manifest.ApprovedPinSetSha256,
                    Reason.TransitionRejected);

                JsonElement firstSnapshot =
                    await ProductionPreflightEvidenceCollector.RunSingleAsync(
                        opened,
                        PreflightProcessStep.OrdinarySnapshotBefore,
                        expectedExitCode: 0,
                        privacyDigestKey,
                        ProductionPreflightEvidenceCollector.ValidateSnapshot,
                        OperatorReason.EvidenceGateFailed,
                        cancellationToken).ConfigureAwait(false);
                JsonElement ordinarySmoke =
                    await ProductionPreflightEvidenceCollector.RunSingleAsync(
                        opened,
                        PreflightProcessStep.OrdinaryAudioSmoke,
                        expectedExitCode: 0,
                        ReadOnlyMemory<byte>.Empty,
                        ProductionPreflightEvidenceCollector
                            .ValidateOrdinaryAudioSmokePublic,
                        OperatorReason.EvidenceGateFailed,
                        cancellationToken).ConfigureAwait(false);
                JsonElement secondSnapshot =
                    await ProductionPreflightEvidenceCollector.RunSingleAsync(
                        opened,
                        PreflightProcessStep.OrdinarySnapshotAfter,
                        expectedExitCode: 0,
                        privacyDigestKey,
                        ProductionPreflightEvidenceCollector.ValidateSnapshot,
                        OperatorReason.EvidenceGateFailed,
                        cancellationToken).ConfigureAwait(false);
                JsonElement observer =
                    await ProductionPreflightEvidenceCollector.RunObserverAsync(
                        opened,
                        PreflightProcessStep.OrdinaryObserver,
                        cancellationToken).ConfigureAwait(false);

                if (!ManifestV2.AudioSnapshotPairMatchesBaseline(
                        firstSnapshot,
                        secondSnapshot,
                        manifest.AudioBaseline))
                {
                    return FinalRestorationEvidence.Unknown;
                }

                JsonElement ordinaryEvidence = StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = ManifestV2.OrdinaryAudioSmokeEvidenceSchema,
                        ["beforeSnapshot"] = firstSnapshot,
                        ["beforeSnapshotExitCode"] = 0,
                        ["smokePublic"] = ordinarySmoke,
                        ["smokeExitCode"] = 0,
                        ["afterSnapshot"] = secondSnapshot,
                        ["afterSnapshotExitCode"] = 0,
                        ["observer"] = observer,
                    });
                string ordinaryEvidenceSha256 =
                    ManifestV2.ValidateOrdinaryAudioSmokeEvidence(
                        ordinaryEvidence,
                        manifest.AudioBaseline,
                        Reason.TransitionRejected);

                JsonElement payload = StrictJson.ToElement(
                    new Dictionary<string, object?>
                    {
                        ["schema"] = FinalRestorationSchema,
                        ["securityReadback"] = security.Payload.Value,
                        ["bitLockerVolumeIdentitySha256"] =
                            expectedBitLockerVolumeIdentitySha256,
                        ["audioSnapshotFirst"] = firstSnapshot,
                        ["audioSnapshotFirstExitCode"] = 0,
                        ["audioSnapshotSecond"] = secondSnapshot,
                        ["audioSnapshotSecondExitCode"] = 0,
                        ["sourcePinSamples"] = sourcePinSamples,
                        ["ordinaryAudioSmokeEvidenceSha256"] =
                            ordinaryEvidenceSha256,
                        ["ordinaryAudioSmokeEvidence"] = ordinaryEvidence,
                    });
                return new FinalRestorationEvidence(true, payload);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return FinalRestorationEvidence.Unknown;
        }
    }

    private static JsonElement ParseSingleJson(byte[] bytes)
    {
        using JsonDocument document = StrictJson.Parse(bytes);
        return document.RootElement.Clone();
    }
}
