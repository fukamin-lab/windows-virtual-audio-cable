using System.Security.Cryptography;
using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

internal sealed record FailureSafetyState(
    bool ReadSucceeded,
    bool ActiveRun,
    bool MutationMayHaveOccurred,
    bool ProcessMayBeAlive)
{
    internal static FailureSafetyState Unknown { get; } = new(
        ReadSucceeded: false,
        ActiveRun: true,
        MutationMayHaveOccurred: true,
        ProcessMayBeAlive: true);

    internal bool RestorationRequiredConservatively =>
        !ReadSucceeded || ActiveRun || MutationMayHaveOccurred || ProcessMayBeAlive;
}

internal sealed record EphemeralProcessSafetyState(
    bool ReadSucceeded,
    bool MutationMayHaveOccurred,
    bool ProcessMayBeAlive)
{
    internal static EphemeralProcessSafetyState Unknown { get; } = new(
        ReadSucceeded: false,
        MutationMayHaveOccurred: true,
        ProcessMayBeAlive: true);
}

// This reader reports only in-memory process/mutation uncertainty. Durable state
// always comes from an authenticated ReceiptOperatorFacade replay.
internal interface IEphemeralProcessSafetyReader
{
    EphemeralProcessSafetyState Read();
}

internal sealed class UnavailableEphemeralProcessSafetyReader : IEphemeralProcessSafetyReader
{
    public EphemeralProcessSafetyState Read() => EphemeralProcessSafetyState.Unknown;
}

internal sealed class RawPreflightCollectionResult : IDisposable
{
    private JsonElement _validationRequest;
    private byte[]? _privacyDigestKey;

    private RawPreflightCollectionResult(
        JsonElement validationRequest,
        byte[]? privacyDigestKey,
        OperatorReason reason)
    {
        _validationRequest = validationRequest;
        _privacyDigestKey = privacyDigestKey;
        Reason = reason;
    }

    internal bool Succeeded => _privacyDigestKey is not null;

    internal OperatorReason Reason { get; }

    // Ownership of privacyDigestKey transfers to the returned result. Every
    // validation failure and Dispose path clears that exact array.
    internal static RawPreflightCollectionResult Success(
        JsonElement validationRequest,
        byte[] privacyDigestKey)
    {
        ArgumentNullException.ThrowIfNull(privacyDigestKey);
        if (validationRequest.ValueKind != JsonValueKind.Object ||
            privacyDigestKey.Length != 32)
        {
            CryptographicOperations.ZeroMemory(privacyDigestKey);
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }

        try
        {
            return new RawPreflightCollectionResult(
                validationRequest.Clone(),
                privacyDigestKey,
                OperatorReason.Ok);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(privacyDigestKey);
            throw;
        }
    }

    internal static RawPreflightCollectionResult Unavailable(OperatorReason reason)
    {
        if (reason == OperatorReason.Ok)
        {
            throw new OperatorException(OperatorReason.InternalFailure);
        }

        return new RawPreflightCollectionResult(default, null, reason);
    }

    internal JsonElement CloneValidationRequest()
    {
        if (!Succeeded || _validationRequest.ValueKind != JsonValueKind.Object)
        {
            throw new OperatorException(OperatorReason.EvidenceGateFailed);
        }

        return _validationRequest.Clone();
    }

    internal ReadOnlySpan<byte> PrivacyDigestKey
    {
        get
        {
            if (_privacyDigestKey is null || _privacyDigestKey.Length != 32)
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }

            return _privacyDigestKey;
        }
    }

    public void Dispose()
    {
        if (_privacyDigestKey is not null)
        {
            CryptographicOperations.ZeroMemory(_privacyDigestKey);
            _privacyDigestKey = null;
        }
        _validationRequest = default;
    }

    public override string ToString() => nameof(RawPreflightCollectionResult);
}

internal interface IPreflightEvidenceCollector
{
    ValueTask<RawPreflightCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class UnavailablePreflightEvidenceCollector : IPreflightEvidenceCollector
{
    public ValueTask<RawPreflightCollectionResult> CollectAsync(
        string expectedPinSetSha256,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(
            RawPreflightCollectionResult.Unavailable(OperatorReason.MutationNotImplemented));
    }
}

internal sealed record WorkflowStepResult(
    bool Succeeded,
    OperatorReason Reason,
    ProductionProofAdvanceStop Stop = ProductionProofAdvanceStop.StepBoundary);

internal interface IProofWorkflowDriver
{
    ValueTask<WorkflowStepResult> AdvanceAsync(
        ReceiptOperatorFacade receiptAuthority,
        RecoverySnapshot authenticatedSnapshot,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableProofWorkflowDriver : IProofWorkflowDriver
{
    public ValueTask<WorkflowStepResult> AdvanceAsync(
        ReceiptOperatorFacade receiptAuthority,
        RecoverySnapshot authenticatedSnapshot,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        ArgumentNullException.ThrowIfNull(authenticatedSnapshot);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new WorkflowStepResult(
            Succeeded: false,
            OperatorReason.MutationNotImplemented,
            ProductionProofAdvanceStop.ExecutionUnavailable));
    }
}

internal static class ProductionWiringGuard
{
    internal static void RequirePreApprovalComposition(
        IProofWorkflowDriver workflowDriver,
        IEphemeralProcessSafetyReader processSafetyReader)
    {
        ArgumentNullException.ThrowIfNull(workflowDriver);
        ArgumentNullException.ThrowIfNull(processSafetyReader);
        if (workflowDriver is not ProductionProofWorkflowDriver productionDriver ||
            workflowDriver.GetType() != typeof(ProductionProofWorkflowDriver) ||
            !productionDriver.UsesExactExecutor<ProductionReceiptStoreStepExecutor>() ||
            !productionDriver.UsesExactWindowsRootDeviceRollbackPort() ||
            !productionDriver.UsesExactWindowsDriverPackageRollbackPort() ||
            !productionDriver.UsesExactWindowsCertificateCreationPort() ||
            !productionDriver.UsesExactWindowsSignedAssetsCreationPort() ||
            !productionDriver.UsesExactWindowsBitLockerSuspensionPort() ||
            !productionDriver.UsesExactWindowsCertificateRollbackPort() ||
            !productionDriver.UsesExactWindowsSecurityRestorationPort() ||
            !productionDriver.UsesExactWindowsFinalRestorationPort() ||
            !productionDriver.UsesExactProductionInstallWindowSessionFactory() ||
            !productionDriver.UsesExactProductionTrialSessionFactory() ||
            !productionDriver.UsesExactProductionProcessSafetyState(
                processSafetyReader) ||
            processSafetyReader.GetType() != typeof(ProductionEphemeralProcessSafetyState))
        {
            throw new OperatorException(OperatorReason.ProcessRejected);
        }
    }
}

internal sealed record CertificateSnapshot(
    bool ReadSucceeded,
    int StoreEntryCount,
    int UniquePublicCount,
    int PrivateKeyCount);

internal enum CertificateOperation
{
    CreateRunOwned,
    RemoveRunOwned,
}

internal interface ICertificateAdapter
{
    ValueTask<CertificateSnapshot> ReadAsync(CancellationToken cancellationToken);

    ValueTask<AdapterMutationResult> ExecuteAsync(
        CertificateOperation operation,
        CancellationToken cancellationToken);
}

internal sealed record SecuritySnapshot(
    bool ReadSucceeded,
    bool SecureBoot,
    bool TestSigningRuntimeEnabled,
    bool HvciConfigured,
    bool HvciRunning,
    bool KmciEnabled,
    bool KmciStrict,
    bool KmciAudit,
    string BitLockerProtection,
    bool PendingReboot);

internal enum SecurityOperation
{
    EnableTestSigning,
    DisableTestSigning,
    RestoreSecureBoot,
    ResumeBitLocker,
}

internal interface ISecurityAdapter
{
    ValueTask<SecuritySnapshot> ReadAsync(CancellationToken cancellationToken);

    ValueTask<AdapterMutationResult> ExecuteAsync(
        SecurityOperation operation,
        CancellationToken cancellationToken);
}

internal sealed record AdapterMutationResult(
    bool Succeeded,
    bool SystemMutated,
    OperatorReason Reason);

internal sealed class DisabledCertificateAdapter : ICertificateAdapter
{
    public ValueTask<CertificateSnapshot> ReadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new CertificateSnapshot(false, 0, 0, 0));
    }

    public ValueTask<AdapterMutationResult> ExecuteAsync(
        CertificateOperation operation,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new AdapterMutationResult(
            Succeeded: false,
            SystemMutated: false,
            OperatorReason.MutationNotImplemented));
    }
}

internal sealed class DisabledSecurityAdapter : ISecurityAdapter
{
    public ValueTask<SecuritySnapshot> ReadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new SecuritySnapshot(
            ReadSucceeded: false,
            SecureBoot: false,
            TestSigningRuntimeEnabled: false,
            HvciConfigured: false,
            HvciRunning: false,
            KmciEnabled: false,
            KmciStrict: false,
            KmciAudit: false,
            BitLockerProtection: "unknown",
            PendingReboot: false));
    }

    public ValueTask<AdapterMutationResult> ExecuteAsync(
        SecurityOperation operation,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new AdapterMutationResult(
            Succeeded: false,
            SystemMutated: false,
            OperatorReason.MutationNotImplemented));
    }
}
