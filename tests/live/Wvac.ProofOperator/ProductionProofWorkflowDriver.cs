using System.Text.Json;
using Wvac.ProtectedReceipts;

namespace Wvac.ProofOperator;

// This is a non-durable dispatch vocabulary. The authenticated protected
// receipt journal remains the only state machine and the only durable authority.
internal enum ProductionProofWorkflowPhase
{
    CertificateStarted,
    CertificateCompleted,
    SignedAssetsStarted,
    SignedAssetsCompleted,
    SignedAssetsReceipt,
    PreSecurityReadback,
    BitLockerStarted,
    BitLockerCompleted,
    BitLockerSuspendedReadback,
    SecureBootStarted,
    SecureBootCompleted,
    SecureBootOffReadback,
    TestSigningStarted,
    TestSigningCompleted,
    TestSigningOnReadback,
    InstallWindowStart,
    DeviceStarted,
    DeviceCompleted,
    PackageStarted,
    PackageCompleted,
    InstallSelector,
    ProbeOne,
    ProbeTwo,
    InstallWindowComplete,
    Trials,
    Rollback,
}

internal enum ProductionProofWorkflowAction
{
    End,
    FailClosed,

    VerifyRequiredTestSigningRestoration,
    VerifyRequiredSecureBootRestoration,
    VerifyRequiredBitLockerRestoration,

    ReconcilePendingRootDeviceRollback,
    ReconcilePendingDriverPackageRollback,
    ReconcilePendingCertificateRollback,
    ReconcilePendingSignedAssetsRollback,
    ReconcilePendingTestSigningRollback,
    ReconcilePendingSecureBootRollback,
    ReconcilePendingBitLockerRollback,

    RecordFailureAbort,
    RecordAssetInvariantAbort,
    RecordInterruptedInstallWindowAbort,
    RecordInterruptedTrialAbort,

    RollbackRootDevice,
    RollbackDriverPackage,
    RollbackCertificate,
    RollbackSignedAssets,
    RollbackTestSigning,
    RollbackTestSigningAndSecureBoot,
    RollbackSecureBoot,
    RollbackBitLocker,

    RecordFinalRestoration,
    RecordReceiptIndex,
    Seal,

    CreateTestCertificate,
    ReconcileStartedTestCertificate,
    CreateSignedAssets,
    ReconcileStartedSignedAssets,
    RecordSignedAssets,
    ReadPreSecurityBaseline,
    SuspendBitLocker,
    ReconcileStartedBitLockerSuspension,
    ReadBitLockerSuspended,
    RequestSecureBootDisable,
    ReconcileStartedSecureBootDisable,
    ReadSecureBootDisabled,
    EnableTestSigning,
    ReconcileStartedTestSigningEnable,
    ReadTestSigningEnabled,
    RunInstallWindow,
    RunOneTrial,
}

internal enum ProductionProofAdvanceStop
{
    StepBoundary,
    RebootRequired,
    PhysicalActionRequired,
    SecurityReadbackRequired,
    TrialBoundary,
    FirstFailure,
    AppendFailureNoRetry,
    ExecutionUnavailable,
}

internal sealed record ProductionProofDispatchDecision(
    ProductionProofWorkflowAction Action,
    ProductionProofWorkflowPhase? Phase)
{
    internal static ProductionProofDispatchDecision End { get; } = new(
        ProductionProofWorkflowAction.End,
        Phase: null);

    internal static ProductionProofDispatchDecision FailClosed { get; } = new(
        ProductionProofWorkflowAction.FailClosed,
        Phase: null);
}

internal sealed record ProductionProofExecutionOutcome
{
    private ProductionProofExecutionOutcome(
        bool succeeded,
        OperatorReason reason,
        ProductionProofAdvanceStop stop)
    {
        Succeeded = succeeded;
        Reason = reason;
        Stop = stop;
    }

    internal bool Succeeded { get; }

    internal OperatorReason Reason { get; }

    internal ProductionProofAdvanceStop Stop { get; }

    internal bool BlocksAutomaticRetry => Stop is
        ProductionProofAdvanceStop.FirstFailure or
        ProductionProofAdvanceStop.AppendFailureNoRetry or
        ProductionProofAdvanceStop.ExecutionUnavailable;

    internal static ProductionProofExecutionOutcome StepCompleted() =>
        Successful(ProductionProofAdvanceStop.StepBoundary);

    internal static ProductionProofExecutionOutcome RebootRequired() =>
        Successful(ProductionProofAdvanceStop.RebootRequired);

    internal static ProductionProofExecutionOutcome PhysicalActionRequired() =>
        Successful(ProductionProofAdvanceStop.PhysicalActionRequired);

    internal static ProductionProofExecutionOutcome SecurityReadbackRequired() =>
        Successful(ProductionProofAdvanceStop.SecurityReadbackRequired);

    internal static ProductionProofExecutionOutcome TrialCompleted() =>
        Successful(ProductionProofAdvanceStop.TrialBoundary);

    internal static ProductionProofExecutionOutcome FirstFailure(OperatorReason reason) =>
        Failed(reason, ProductionProofAdvanceStop.FirstFailure);

    internal static ProductionProofExecutionOutcome AppendFailure(OperatorReason reason) =>
        Failed(reason, ProductionProofAdvanceStop.AppendFailureNoRetry);

    internal static ProductionProofExecutionOutcome Unavailable() => new(
        succeeded: false,
        OperatorReason.MutationNotImplemented,
        ProductionProofAdvanceStop.ExecutionUnavailable);

    private static ProductionProofExecutionOutcome Successful(
        ProductionProofAdvanceStop stop) => new(
            succeeded: true,
            OperatorReason.Ok,
            stop);

    private static ProductionProofExecutionOutcome Failed(
        OperatorReason reason,
        ProductionProofAdvanceStop stop)
    {
        if (reason == OperatorReason.Ok)
        {
            throw new ArgumentOutOfRangeException(nameof(reason));
        }

        return new ProductionProofExecutionOutcome(
            succeeded: false,
            reason,
            stop);
    }
}

// A production implementation owns construction of every fixed receipt payload
// from fresh machine evidence. Callers cannot supply a phase, selector, payload,
// trial, result or next-state claim through this seam.
internal interface IProductionProofStepExecutor
{
    ValueTask<ProductionProofExecutionOutcome> ExecuteAsync(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableProductionProofStepExecutor : IProductionProofStepExecutor
{
    public ValueTask<ProductionProofExecutionOutcome> ExecuteAsync(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        cancellationToken.ThrowIfCancellationRequested();
        _ = action;
        return ValueTask.FromResult(ProductionProofExecutionOutcome.Unavailable());
    }
}

internal enum RootDeviceRollbackInvocation
{
    NotNeeded,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal enum RootDeviceReadbackState
{
    Absent,
    Exact,
    SelectorMismatch,
    Unknown,
}

internal sealed record RootDeviceRollbackObservation(
    RootDeviceRollbackInvocation Invocation,
    int? Win32ErrorCode,
    bool RebootRequired,
    RootDeviceReadbackState ReadbackState,
    string ReadbackSha256)
{
    public override string ToString() => nameof(RootDeviceRollbackObservation);
}

internal interface IRootDeviceRollbackPort
{
    RootDeviceRollbackObservation RemoveOnceAndReadBack(
        ExactRollbackSelector selector);
}

internal enum DriverPackageRollbackInvocation
{
    NotNeeded,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal enum DriverPackageReadbackState
{
    Absent,
    Exact,
    Residue,
    SelectorMismatch,
    Unknown,
}

internal sealed record DriverPackageRollbackObservation(
    DriverPackageRollbackInvocation Invocation,
    int? ActionExitCode,
    bool RebootRequired,
    DriverPackageReadbackState ReadbackState,
    string ReadbackSha256)
{
    public override string ToString() => nameof(DriverPackageRollbackObservation);
}

internal interface IDriverPackageRollbackPort
{
    ValueTask<DriverPackageRollbackObservation> DeleteOnceAndReadBackAsync(
        ExactRollbackSelector selector,
        string expectedPinSetSha256,
        CancellationToken cancellationToken);
}

internal sealed class UnavailableDriverPackageRollbackPort : IDriverPackageRollbackPort
{
    internal static UnavailableDriverPackageRollbackPort Instance { get; } = new();

    private UnavailableDriverPackageRollbackPort()
    {
    }

    public ValueTask<DriverPackageRollbackObservation> DeleteOnceAndReadBackAsync(
        ExactRollbackSelector selector,
        string expectedPinSetSha256,
        CancellationToken cancellationToken) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal enum CertificateRollbackInvocation
{
    NotNeeded,
    Succeeded,
    Failed,
    OutcomeUnknown,
}

internal enum CertificateReadbackState
{
    Absent,
    Residue,
    SelectorMismatch,
    Unknown,
}

internal sealed record CertificateRollbackObservation(
    CertificateRollbackInvocation Invocation,
    int? ActionExitCode,
    CertificateReadbackState ReadbackState,
    string ReadbackSha256)
{
    public override string ToString() => nameof(CertificateRollbackObservation);
}

internal interface ICertificateRollbackPort
{
    CertificateRollbackObservation RemoveOnceAndReadBack(
        ExactRollbackSelector selector);
}

internal sealed class UnavailableCertificateRollbackPort : ICertificateRollbackPort
{
    internal static UnavailableCertificateRollbackPort Instance { get; } = new();

    private UnavailableCertificateRollbackPort()
    {
    }

    public CertificateRollbackObservation RemoveOnceAndReadBack(
        ExactRollbackSelector selector) =>
        throw new OperatorException(OperatorReason.MutationNotImplemented);
}

internal sealed class ProductionReceiptStoreStepExecutor : IProductionProofStepExecutor
{
    private const string JournalAbortEvidenceDomain = "WVAC_PRODUCTION_JOURNAL_ABORT_V1";
    private const string AssetInvariantFailureEvidenceDomain =
        "WVAC_PRODUCTION_ASSET_INVARIANT_FAILURE_V1";
    private const string OrdinaryRollbackAmbiguityEvidenceDomain =
        "WVAC_PRODUCTION_ORDINARY_ROLLBACK_AMBIGUITY_V1";
    private const string RootDeviceRollbackEvidenceDomain =
        "WVAC_PRODUCTION_ROOT_DEVICE_ROLLBACK_V1";
    private const string DriverPackageRollbackEvidenceDomain =
        "WVAC_PRODUCTION_DRIVER_PACKAGE_ROLLBACK_V1";
    private const string CertificateRollbackEvidenceDomain =
        "WVAC_PRODUCTION_CERTIFICATE_ROLLBACK_V1";
    private const string SignedAssetsRollbackEvidenceDomain =
        "WVAC_PRODUCTION_SIGNED_ASSETS_ROLLBACK_V1";
    private const string RootDeviceForwardId = "create-root-device";
    private const string RootDeviceInverseId = "remove-root-device";
    private const string DriverPackageForwardId = "install-driver-package";
    private const string DriverPackageInverseId = "delete-driver-package";
    private const string CertificateForwardId = "create-test-certificate";
    private const string CertificateInverseId = "remove-test-certificate";
    private const string SignedAssetsForwardId = "create-signed-assets";
    private const string SignedAssetsInverseId = "remove-signed-assets";
    private const string TestSigningForwardId = "enable-testsigning";
    private const string TestSigningInverseId = "restore-testsigning";
    private const string SecureBootForwardId = "disable-secure-boot";
    private const string SecureBootInverseId = "enable-secure-boot";
    private const string BitLockerForwardId = "suspend-bitlocker";
    private const string BitLockerInverseId = "resume-bitlocker";
    private const string SecurityRestorationEvidenceDomain =
        "WVAC_PRODUCTION_SECURITY_RESTORATION_V1";
    private readonly IRootDeviceRollbackPort _rootDeviceRollbackPort;
    private readonly IDriverPackageRollbackPort _driverPackageRollbackPort;
    private readonly ICertificateCreationPort _certificateCreationPort;
    private readonly ISignedAssetsCreationPort _signedAssetsCreationPort;
    private readonly IBitLockerSuspensionPort _bitLockerSuspensionPort;
    private readonly ICertificateRollbackPort _certificateRollbackPort;
    private readonly ISecurityRestorationPort _securityRestorationPort;
    private readonly IFinalRestorationPort _finalRestorationPort;
    private readonly IInstallWindowSessionFactory _installWindowSessionFactory;
    private readonly ITrialSessionFactory _trialSessionFactory;
    private readonly ProductionEphemeralProcessSafetyState _processSafetyState;

    internal ProductionReceiptStoreStepExecutor()
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            new WindowsSecurityRestorationPort(),
            new WindowsFinalRestorationPort(),
            new WindowsCertificateCreationPort(),
            new WindowsSignedAssetsCreationPort(),
            new WindowsBitLockerSuspensionPort())
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort)
        : this(
            rootDeviceRollbackPort,
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort)
        : this(
            rootDeviceRollbackPort,
            driverPackageRollbackPort,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort,
        ICertificateRollbackPort certificateRollbackPort)
        : this(
            rootDeviceRollbackPort,
            driverPackageRollbackPort,
            certificateRollbackPort,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ICertificateCreationPort certificateCreationPort)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            new WindowsSecurityRestorationPort(),
            new WindowsFinalRestorationPort(),
            certificateCreationPort)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ICertificateCreationPort certificateCreationPort,
        ISignedAssetsCreationPort signedAssetsCreationPort)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            new WindowsSecurityRestorationPort(),
            new WindowsFinalRestorationPort(),
            certificateCreationPort,
            signedAssetsCreationPort)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IBitLockerSuspensionPort bitLockerSuspensionPort)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            new WindowsSecurityRestorationPort(),
            new WindowsFinalRestorationPort(),
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            bitLockerSuspensionPort)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ProductionEphemeralProcessSafetyState processSafetyState)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            new WindowsSecurityRestorationPort(),
            new WindowsFinalRestorationPort(),
            new WindowsCertificateCreationPort(),
            new WindowsSignedAssetsCreationPort(),
            new WindowsBitLockerSuspensionPort(),
            installWindowSessionFactory: null,
            processSafetyState: processSafetyState)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IInstallWindowSessionFactory installWindowSessionFactory)
        : this(
            new WindowsRootDeviceRollbackPort(),
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            UnavailableBitLockerSuspensionPort.Instance,
            installWindowSessionFactory)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IInstallWindowSessionFactory installWindowSessionFactory,
        ProductionEphemeralProcessSafetyState processSafetyState)
        : this(
            new WindowsRootDeviceRollbackPort(),
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            UnavailableBitLockerSuspensionPort.Instance,
            installWindowSessionFactory,
            processSafetyState)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ITrialSessionFactory trialSessionFactory)
        : this(
            new WindowsRootDeviceRollbackPort(),
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            UnavailableBitLockerSuspensionPort.Instance,
            installWindowSessionFactory: null,
            processSafetyState: null,
            trialSessionFactory: trialSessionFactory)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ITrialSessionFactory trialSessionFactory,
        ProductionEphemeralProcessSafetyState processSafetyState)
        : this(
            new WindowsRootDeviceRollbackPort(),
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            UnavailableBitLockerSuspensionPort.Instance,
            installWindowSessionFactory: null,
            processSafetyState: processSafetyState,
            trialSessionFactory: trialSessionFactory)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IInstallWindowSessionFactory installWindowSessionFactory,
        ProductionEphemeralProcessSafetyState processSafetyState)
        : this(
            rootDeviceRollbackPort,
            UnavailableDriverPackageRollbackPort.Instance,
            UnavailableCertificateRollbackPort.Instance,
            UnavailableSecurityRestorationPort.Instance,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance,
            UnavailableSignedAssetsCreationPort.Instance,
            UnavailableBitLockerSuspensionPort.Instance,
            installWindowSessionFactory,
            processSafetyState)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ISecurityRestorationPort securityRestorationPort)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            securityRestorationPort,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        ISecurityRestorationPort securityRestorationPort,
        IFinalRestorationPort finalRestorationPort)
        : this(
            new WindowsRootDeviceRollbackPort(),
            new WindowsDriverPackageRollbackPort(),
            new WindowsCertificateRollbackPort(),
            securityRestorationPort,
            finalRestorationPort,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort,
        ICertificateRollbackPort certificateRollbackPort,
        ISecurityRestorationPort securityRestorationPort)
        : this(
            rootDeviceRollbackPort,
            driverPackageRollbackPort,
            certificateRollbackPort,
            securityRestorationPort,
            UnavailableFinalRestorationPort.Instance,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort,
        ICertificateRollbackPort certificateRollbackPort,
        ISecurityRestorationPort securityRestorationPort,
        IFinalRestorationPort finalRestorationPort)
        : this(
            rootDeviceRollbackPort,
            driverPackageRollbackPort,
            certificateRollbackPort,
            securityRestorationPort,
            finalRestorationPort,
            UnavailableCertificateCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort,
        ICertificateRollbackPort certificateRollbackPort,
        ISecurityRestorationPort securityRestorationPort,
        IFinalRestorationPort finalRestorationPort,
        ICertificateCreationPort certificateCreationPort)
        : this(
            rootDeviceRollbackPort,
            driverPackageRollbackPort,
            certificateRollbackPort,
            securityRestorationPort,
            finalRestorationPort,
            certificateCreationPort,
            UnavailableSignedAssetsCreationPort.Instance)
    {
    }

    internal ProductionReceiptStoreStepExecutor(
        IRootDeviceRollbackPort rootDeviceRollbackPort,
        IDriverPackageRollbackPort driverPackageRollbackPort,
        ICertificateRollbackPort certificateRollbackPort,
        ISecurityRestorationPort securityRestorationPort,
        IFinalRestorationPort finalRestorationPort,
        ICertificateCreationPort certificateCreationPort,
        ISignedAssetsCreationPort signedAssetsCreationPort,
        IBitLockerSuspensionPort? bitLockerSuspensionPort = null,
        IInstallWindowSessionFactory? installWindowSessionFactory = null,
        ProductionEphemeralProcessSafetyState? processSafetyState = null,
        ITrialSessionFactory? trialSessionFactory = null)
    {
        _rootDeviceRollbackPort = rootDeviceRollbackPort ??
            throw new ArgumentNullException(nameof(rootDeviceRollbackPort));
        _driverPackageRollbackPort = driverPackageRollbackPort ??
            throw new ArgumentNullException(nameof(driverPackageRollbackPort));
        _certificateRollbackPort = certificateRollbackPort ??
            throw new ArgumentNullException(nameof(certificateRollbackPort));
        _certificateCreationPort = certificateCreationPort ??
            throw new ArgumentNullException(nameof(certificateCreationPort));
        _signedAssetsCreationPort = signedAssetsCreationPort ??
            throw new ArgumentNullException(nameof(signedAssetsCreationPort));
        _bitLockerSuspensionPort = bitLockerSuspensionPort ??
            UnavailableBitLockerSuspensionPort.Instance;
        _securityRestorationPort = securityRestorationPort ??
            throw new ArgumentNullException(nameof(securityRestorationPort));
        _finalRestorationPort = finalRestorationPort ??
            throw new ArgumentNullException(nameof(finalRestorationPort));
        _installWindowSessionFactory = installWindowSessionFactory ??
            new ProductionInstallWindowSessionFactory();
        _trialSessionFactory = trialSessionFactory ??
            new ProductionTrialSessionFactory();
        _processSafetyState = processSafetyState ??
            new ProductionEphemeralProcessSafetyState();
    }

    internal bool UsesExactWindowsRootDeviceRollbackPort() =>
        _rootDeviceRollbackPort.GetType() == typeof(WindowsRootDeviceRollbackPort) &&
        ((WindowsRootDeviceRollbackPort)_rootDeviceRollbackPort)
            .UsesExactWindowsNativeApi();

    internal bool UsesExactWindowsDriverPackageRollbackPort() =>
        _driverPackageRollbackPort.GetType() == typeof(WindowsDriverPackageRollbackPort) &&
        ((WindowsDriverPackageRollbackPort)_driverPackageRollbackPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactWindowsCertificateRollbackPort() =>
        _certificateRollbackPort.GetType() == typeof(WindowsCertificateRollbackPort) &&
        ((WindowsCertificateRollbackPort)_certificateRollbackPort)
            .UsesExactWindowsNativeApi();

    internal bool UsesExactWindowsCertificateCreationPort() =>
        _certificateCreationPort.GetType() == typeof(WindowsCertificateCreationPort) &&
        ((WindowsCertificateCreationPort)_certificateCreationPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactWindowsSignedAssetsCreationPort() =>
        _signedAssetsCreationPort.GetType() == typeof(WindowsSignedAssetsCreationPort) &&
        ((WindowsSignedAssetsCreationPort)_signedAssetsCreationPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactWindowsBitLockerSuspensionPort() =>
        _bitLockerSuspensionPort.GetType() ==
            typeof(WindowsBitLockerSuspensionPort) &&
        ((WindowsBitLockerSuspensionPort)_bitLockerSuspensionPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactWindowsSecurityRestorationPort() =>
        _securityRestorationPort.GetType() == typeof(WindowsSecurityRestorationPort) &&
        ((WindowsSecurityRestorationPort)_securityRestorationPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactWindowsFinalRestorationPort() =>
        _finalRestorationPort.GetType() == typeof(WindowsFinalRestorationPort) &&
        ((WindowsFinalRestorationPort)_finalRestorationPort)
            .UsesExactProductionDependencies();

    internal bool UsesExactProductionInstallWindowSessionFactory() =>
        _installWindowSessionFactory.GetType() ==
            typeof(ProductionInstallWindowSessionFactory);

    internal bool UsesExactProductionTrialSessionFactory() =>
        _trialSessionFactory.GetType() == typeof(ProductionTrialSessionFactory);

    internal bool UsesExactProductionProcessSafetyState(
        IEphemeralProcessSafetyReader processSafetyReader) =>
        processSafetyReader.GetType() ==
            typeof(ProductionEphemeralProcessSafetyState) &&
        ReferenceEquals(_processSafetyState, processSafetyReader);

    public async ValueTask<ProductionProofExecutionOutcome> ExecuteAsync(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        cancellationToken.ThrowIfCancellationRequested();
        EphemeralProcessSafetyState processSafety = _processSafetyState.Read();
        if (!processSafety.ReadSucceeded || processSafety.ProcessMayBeAlive)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        return action switch
        {
            ProductionProofWorkflowAction.CreateTestCertificate =>
                ExecuteCreateTestCertificate(receiptAuthority),
            ProductionProofWorkflowAction.ReconcileStartedTestCertificate =>
                ExecuteReconcileStartedTestCertificate(receiptAuthority),
            ProductionProofWorkflowAction.CreateSignedAssets =>
                await ExecuteCreateSignedAssetsAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets =>
                ExecuteReconcileStartedSignedAssets(receiptAuthority),
            ProductionProofWorkflowAction.RecordSignedAssets =>
                ExecuteRecordSignedAssets(receiptAuthority),
            ProductionProofWorkflowAction.ReadPreSecurityBaseline =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "pre-security",
                    ProductionProofAdvanceStop.AppendFailureNoRetry,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.SuspendBitLocker =>
                await ExecuteSuspendBitLockerAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension =>
                await ExecuteReconcileStartedBitLockerSuspensionAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReadBitLockerSuspended =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "bitlocker-suspended",
                    ProductionProofAdvanceStop.AppendFailureNoRetry,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RequestSecureBootDisable =>
                ExecuteSecureBootDisableRequest(receiptAuthority),
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable =>
                await ExecuteReconcileStartedSecureBootDisableAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReadSecureBootDisabled =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "secure-boot-off",
                    ProductionProofAdvanceStop.AppendFailureNoRetry,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.EnableTestSigning =>
                await ExecuteEnableTestSigningAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable =>
                await ExecuteReconcileStartedTestSigningEnableAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReadTestSigningEnabled =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "testsigning-on",
                    ProductionProofAdvanceStop.AppendFailureNoRetry,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RunInstallWindow =>
                await ExecuteInstallWindowAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RunOneTrial =>
                await ExecuteOneTrialAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RecordAssetInvariantAbort =>
                await ExecuteAssetInvariantAbortAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RecordFailureAbort or
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort or
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort =>
                ExecuteJournalAbort(receiptAuthority, action),
            ProductionProofWorkflowAction.RollbackRootDevice =>
                ExecuteRootDeviceRollback(receiptAuthority),
            ProductionProofWorkflowAction.RollbackDriverPackage =>
                await ExecuteDriverPackageRollbackAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RollbackCertificate =>
                ExecuteCertificateRollback(receiptAuthority),
            ProductionProofWorkflowAction.RollbackSignedAssets =>
                ExecuteSignedAssetsRollback(receiptAuthority),
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot =>
                await ExecuteGroupedSecurityRestorationAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RollbackTestSigning =>
                await ExecuteTestSigningRestorationAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RollbackSecureBoot =>
                ExecuteSecureBootRestorationRequest(receiptAuthority),
            ProductionProofWorkflowAction.RollbackBitLocker =>
                await ExecuteBitLockerRestorationAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback or
            ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback or
            ProductionProofWorkflowAction.ReconcilePendingCertificateRollback =>
                ReconcilePendingOrdinaryRollback(receiptAuthority, action),
            ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback =>
                ReconcilePendingSignedAssetsRollback(receiptAuthority),
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback =>
                ReconcilePendingSecurityAmbiguity(
                    receiptAuthority,
                    TestSigningForwardId,
                    TestSigningInverseId,
                    action),
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "testsigning-restored",
                    ProductionProofAdvanceStop.RebootRequired,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "secure-boot-on",
                    ProductionProofAdvanceStop.PhysicalActionRequired,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "secure-boot-on",
                    ProductionProofAdvanceStop.PhysicalActionRequired,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration or
            ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback =>
                await VerifySecurityReadbackAsync(
                    receiptAuthority,
                    action,
                    "bitlocker-on",
                    ProductionProofAdvanceStop.SecurityReadbackRequired,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RecordFinalRestoration =>
                await ExecuteFinalRestorationAsync(
                    receiptAuthority,
                    cancellationToken).ConfigureAwait(false),
            ProductionProofWorkflowAction.RecordReceiptIndex =>
                ExecuteReceiptIndex(receiptAuthority),
            ProductionProofWorkflowAction.Seal =>
                ExecuteSeal(receiptAuthority),
            _ => ProductionProofExecutionOutcome.Unavailable(),
        };
    }

    private async ValueTask<ProductionProofExecutionOutcome> ExecuteInstallWindowAsync(
        ReceiptOperatorFacade receiptAuthority,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot initial;
        try
        {
            initial = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(initial).Action !=
                    ProductionProofWorkflowAction.RunInstallWindow ||
                initial.Phase != nameof(ProductionProofWorkflowPhase.InstallWindowStart))
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        using ProductionEphemeralProcessSafetyState.ProcessActivity processActivity =
            _processSafetyState.BeginProcessActivity();
        IInstallWindowSession? opened;
        try
        {
            opened = await _installWindowSessionFactory.OpenAsync(
                receiptAuthority,
                initial.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }
        catch
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }
        if (opened is null)
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }

        await using IInstallWindowSession session = opened;
        bool processActivityClosed = false;
        async ValueTask<bool> DrainAndCloseProcessActivityAsync()
        {
            if (processActivityClosed)
            {
                return !_processSafetyState.Read().ProcessMayBeAlive;
            }
            bool drained = await session.AbortAndDrainAsync().ConfigureAwait(false);
            if (drained)
            {
                processActivity.ConfirmNotCreatedOrDescendantsZero();
            }
            else
            {
                processActivity.Dispose();
                _processSafetyState.MarkProcessUncertain();
            }
            processActivityClosed = true;
            return drained;
        }
        bool installWindowStarted = false;
        bool rootStarted = false;
        bool rootSelectorRecorded = false;
        bool packageStarted = false;
        bool packageSelectorRecorded = false;
        string expectedDeviceInstanceId = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\WVAC_" +
            Guid.ParseExact(initial.RunId, "D").ToString("N").ToUpperInvariant();
        try
        {
            RecoverySnapshot fresh = receiptAuthority.Verify();
            if (fresh.RunId != initial.RunId ||
                ProductionProofWorkflowDispatch.Select(fresh).Action !=
                    ProductionProofWorkflowAction.RunInstallWindow)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            InstallWindowStartEvidenceV2 start = await session.StartAsync(
                cancellationToken).ConfigureAwait(false);
            _ = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.InstallWindowStart),
                nameof(ProductionProofWorkflowPhase.DeviceStarted),
                () => receiptAuthority.RecordInstallWindowStart(start));
            installWindowStarted = true;

            string rootStartedEvidence = EvidenceSha256(
                "WVAC_PRODUCTION_INSTALL_WINDOW_JOURNAL_V1",
                initial.RunId,
                RootDeviceForwardId,
                "attempt-before-mutation");
            _ = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.DeviceStarted),
                nameof(ProductionProofWorkflowPhase.DeviceCompleted),
                () => receiptAuthority.RecordRootDeviceMutationStarted(
                    rootStartedEvidence));
            rootStarted = true;

            RootDeviceInstallObservation root = await session
                .CreateRootDeviceOnceAsync(cancellationToken).ConfigureAwait(false);
            bool rootPass = root.State == InstallMutationReadbackState.Exact &&
                string.Equals(
                    root.DeviceInstanceId,
                    expectedDeviceInstanceId,
                    StringComparison.Ordinal);
            _ = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.DeviceCompleted),
                rootPass
                    ? nameof(ProductionProofWorkflowPhase.PackageStarted)
                    : nameof(ProductionProofWorkflowPhase.Rollback),
                () => receiptAuthority.RecordRootDeviceMutationComplete(
                    expectedDeviceInstanceId,
                    root.EvidenceSha256,
                    rootPass));
            rootSelectorRecorded = true;
            if (!rootPass)
            {
                _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
                return ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            }

            if (!await session.PreflightPackageCustodyOnceAsync(
                    cancellationToken).ConfigureAwait(false))
            {
                throw new OperatorException(OperatorReason.EvidenceGateFailed);
            }

            string packageStartedEvidence = EvidenceSha256(
                "WVAC_PRODUCTION_INSTALL_WINDOW_JOURNAL_V1",
                initial.RunId,
                DriverPackageForwardId,
                "attempt-before-mutation");
            _ = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.PackageStarted),
                nameof(ProductionProofWorkflowPhase.PackageCompleted),
                () => receiptAuthority.RecordDriverPackageMutationStarted(
                    packageStartedEvidence));
            packageStarted = true;

            DriverPackageInstallObservation package = await session
                .InstallDriverPackageOnceAsync(cancellationToken).ConfigureAwait(false);
            bool packagePass;
            bool packageDisposed = false;
            try
            {
                if (package.Readback is null)
                {
                    _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
                    package.Dispose();
                    packageDisposed = true;
                    CloseInstallWindowForMissingSelector(
                        receiptAuthority,
                        initial.RunId,
                        DriverPackageForwardId,
                        DriverPackageInverseId);
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
                packagePass = package.State == InstallMutationReadbackState.Exact;
                try
                {
                    _ = receiptAuthority.RecordInstalledDriverPackage(
                        package.PackageLease,
                        package.Readback,
                        package.EvidenceSha256,
                        packagePass);
                }
                catch (ReceiptException)
                {
                    package.Dispose();
                    packageDisposed = true;
                    RecoverySnapshot replay = receiptAuthority.Verify();
                    string expectedPhase = packagePass
                        ? nameof(ProductionProofWorkflowPhase.ProbeOne)
                        : nameof(ProductionProofWorkflowPhase.Rollback);
                    if (replay.RunId != initial.RunId || replay.Phase != expectedPhase)
                    {
                        throw;
                    }
                }
                packageSelectorRecorded = true;
            }
            finally
            {
                if (!packageDisposed)
                {
                    package.Dispose();
                }
            }
            if (!packagePass)
            {
                _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
                return ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            }

            PostInstallProbeEvidenceV2 probeOne = await session
                .RunPostInstallProbeOnceAsync(cancellationToken).ConfigureAwait(false);
            RecoverySnapshot afterProbeOne = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.ProbeOne),
                nameof(ProductionProofWorkflowPhase.ProbeTwo),
                () => receiptAuthority.RecordPostInstallProbe(probeOne));
            if (afterProbeOne.FailureRecorded)
            {
                _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
                return ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            }

            PostInstallProbeEvidenceV2 probeTwo = await session
                .RunPostInstallProbeOnceAsync(cancellationToken).ConfigureAwait(false);
            RecoverySnapshot afterProbeTwo = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.ProbeTwo),
                nameof(ProductionProofWorkflowPhase.InstallWindowComplete),
                () => receiptAuthority.RecordPostInstallProbe(probeTwo));
            if (afterProbeTwo.FailureRecorded)
            {
                _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
                return ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            }

            (JsonElement diagnosticFirst, int diagnosticFirstExit) =
                await session.RunDiagnosticProbeOnceAsync(cancellationToken)
                    .ConfigureAwait(false);
            (JsonElement diagnosticSecond, int diagnosticSecondExit) =
                await session.RunDiagnosticProbeOnceAsync(cancellationToken)
                    .ConfigureAwait(false);
            (JsonElement ready, JsonElement final, int observerExit) =
                await session.CompleteObserverAsync(cancellationToken)
                    .ConfigureAwait(false);
            JsonElement analyzer = await session.RunAnalyzerSelftestOnceAsync(
                cancellationToken).ConfigureAwait(false);
            var complete = new InstallWindowCompleteEvidenceV2(
                ready,
                final,
                observerExit,
                probeOne.SnapshotResult,
                probeOne.SnapshotExitCode,
                probeTwo.SnapshotResult,
                probeTwo.SnapshotExitCode,
                diagnosticFirst,
                diagnosticFirstExit,
                diagnosticSecond,
                diagnosticSecondExit,
                analyzer);
            _ = AppendInstallRecord(
                receiptAuthority,
                initial.RunId,
                nameof(ProductionProofWorkflowPhase.InstallWindowComplete),
                nameof(ProductionProofWorkflowPhase.Trials),
                () => receiptAuthority.RecordInstallWindowComplete(complete));
            processActivity.ConfirmNotCreatedOrDescendantsZero();
            processActivityClosed = true;
            return ProductionProofExecutionOutcome.StepCompleted();
        }
        catch
        {
            bool drained = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
            try
            {
                RecoverySnapshot current = receiptAuthority.Verify();
                if (current.RunId == initial.RunId &&
                    !current.FailureRecorded && !current.Aborted)
                {
                    if (rootStarted && !rootSelectorRecorded && !packageStarted)
                    {
                        _ = receiptAuthority.RecordRootDeviceMutationComplete(
                            expectedDeviceInstanceId,
                            EvidenceSha256(
                                "WVAC_PRODUCTION_INSTALL_WINDOW_JOURNAL_V1",
                                initial.RunId,
                                RootDeviceForwardId,
                                drained ? "attempt-outcome-unknown" :
                                    "cleanup-uncertain"),
                            pass: false);
                    }
                    else if (packageStarted && !packageSelectorRecorded)
                    {
                        CloseInstallWindowForMissingSelector(
                            receiptAuthority,
                            initial.RunId,
                            DriverPackageForwardId,
                            DriverPackageInverseId);
                    }
                    else if (installWindowStarted)
                    {
                        _ = ExecuteJournalAbort(
                            receiptAuthority,
                            ProductionProofWorkflowAction
                                .RecordInterruptedInstallWindowAbort);
                    }
                }
            }
            catch
            {
            }
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome> ExecuteOneTrialAsync(
        ReceiptOperatorFacade receiptAuthority,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot initial;
        try
        {
            initial = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(initial).Action !=
                    ProductionProofWorkflowAction.RunOneTrial ||
                initial.Phase != nameof(ProductionProofWorkflowPhase.Trials) ||
                initial.TrialStep != 0 || initial.TrialIndex < 0 ||
                initial.TrialIndex >= TrialMatrix.All.Count)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        using ProductionEphemeralProcessSafetyState.ProcessActivity processActivity =
            _processSafetyState.BeginProcessActivity();
        ITrialSession? opened;
        try
        {
            opened = await _trialSessionFactory.OpenAsync(
                receiptAuthority,
                initial.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            opened = null;
        }
        if (opened is null)
        {
            ProductionProofExecutionOutcome abort = ExecuteJournalAbort(
                receiptAuthority,
                ProductionProofWorkflowAction.RecordInterruptedTrialAbort);
            return abort.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry
                ? abort
                : ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
        }

        await using ITrialSession session = opened;
        bool processActivityClosed = false;
        async ValueTask<bool> DrainAndCloseProcessActivityAsync()
        {
            if (processActivityClosed)
            {
                return !_processSafetyState.Read().ProcessMayBeAlive;
            }
            bool drained = await session.AbortAndDrainAsync().ConfigureAwait(false);
            if (drained)
            {
                processActivity.ConfirmNotCreatedOrDescendantsZero();
            }
            else
            {
                processActivity.Dispose();
                _processSafetyState.MarkProcessUncertain();
            }
            processActivityClosed = true;
            return drained;
        }

        async ValueTask<ProductionProofExecutionOutcome> CloseFailedTrialAsync(
            ProductionProofWorkflowAction abortAction)
        {
            _ = await DrainAndCloseProcessActivityAsync().ConfigureAwait(false);
            ProductionProofExecutionOutcome abort = ExecuteJournalAbort(
                receiptAuthority,
                abortAction);
            return abort.Stop == ProductionProofAdvanceStop.AppendFailureNoRetry
                ? abort
                : ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
        }

        try
        {
            RecoverySnapshot fresh = receiptAuthority.Verify();
            if (fresh.RunId != initial.RunId ||
                ProductionProofWorkflowDispatch.Select(fresh).Action !=
                    ProductionProofWorkflowAction.RunOneTrial ||
                fresh.TrialIndex != initial.TrialIndex || fresh.TrialStep != 0)
            {
                return await CloseFailedTrialAsync(
                    ProductionProofWorkflowAction.RecordInterruptedTrialAbort)
                    .ConfigureAwait(false);
            }

            TrialObserverReadyEvidenceV2 ready = await session.StartObserverAsync(
                cancellationToken).ConfigureAwait(false);
            RecoverySnapshot afterReady = AppendTrialRecord(
                receiptAuthority,
                initial,
                expectedBeforeStep: 0,
                append: () => receiptAuthority.RecordTrialObserverReady(ready),
                after => after.TrialIndex == initial.TrialIndex &&
                    after.TrialStep == 1 && !after.FailureRecorded);
            if (afterReady.FailureRecorded)
            {
                return await CloseFailedTrialAsync(
                    ProductionProofWorkflowAction.RecordFailureAbort)
                    .ConfigureAwait(false);
            }

            TrialVerifyEvidenceV2 verify = await session.RunVerifyOnceAsync(
                cancellationToken).ConfigureAwait(false);
            RecoverySnapshot afterVerify = AppendTrialRecord(
                receiptAuthority,
                initial,
                expectedBeforeStep: 1,
                append: () => receiptAuthority.RecordTrialVerifyComplete(verify),
                after => after.TrialIndex == initial.TrialIndex &&
                    ((after.TrialStep == 2 && !after.FailureRecorded) ||
                     (after.TrialStep == 1 && after.FailureRecorded)));
            if (afterVerify.FailureRecorded)
            {
                return await CloseFailedTrialAsync(
                    ProductionProofWorkflowAction.RecordFailureAbort)
                    .ConfigureAwait(false);
            }

            TrialObserverCompleteEvidenceV2 observer =
                await session.CompleteObserverAsync(cancellationToken)
                    .ConfigureAwait(false);
            RecoverySnapshot afterObserver = AppendTrialRecord(
                receiptAuthority,
                initial,
                expectedBeforeStep: 2,
                append: () => receiptAuthority.RecordTrialObserverComplete(observer),
                after =>
                    (after.TrialIndex == initial.TrialIndex + 1 &&
                     after.TrialStep == 0 && !after.FailureRecorded) ||
                    (after.TrialIndex == initial.TrialIndex &&
                     after.TrialStep == 2 && after.FailureRecorded));
            if (afterObserver.FailureRecorded)
            {
                return await CloseFailedTrialAsync(
                    ProductionProofWorkflowAction.RecordFailureAbort)
                    .ConfigureAwait(false);
            }

            processActivity.ConfirmNotCreatedOrDescendantsZero();
            processActivityClosed = true;
            return ProductionProofExecutionOutcome.TrialCompleted();
        }
        catch
        {
            return await CloseFailedTrialAsync(
                ProductionProofWorkflowAction.RecordInterruptedTrialAbort)
                .ConfigureAwait(false);
        }
    }

    private static RecoverySnapshot AppendTrialRecord(
        ReceiptOperatorFacade receiptAuthority,
        RecoverySnapshot initial,
        int expectedBeforeStep,
        Func<RecoverySnapshot> append,
        Func<RecoverySnapshot, bool> exactPostcondition)
    {
        RecoverySnapshot before = receiptAuthority.Verify();
        if (before.RunId != initial.RunId ||
            before.Phase != nameof(ProductionProofWorkflowPhase.Trials) ||
            before.TrialIndex != initial.TrialIndex ||
            before.TrialStep != expectedBeforeStep || before.Aborted)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        try
        {
            return append();
        }
        catch (ReceiptException)
        {
            RecoverySnapshot fresh = receiptAuthority.Verify();
            if (fresh.RunId == initial.RunId && exactPostcondition(fresh))
            {
                return fresh;
            }
            throw;
        }
    }

    private static RecoverySnapshot AppendInstallRecord(
        ReceiptOperatorFacade receiptAuthority,
        string runId,
        string expectedBeforePhase,
        string expectedAfterPhase,
        Func<RecoverySnapshot> append)
    {
        RecoverySnapshot before = receiptAuthority.Verify();
        if (before.RunId != runId || before.Phase != expectedBeforePhase)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        try
        {
            return append();
        }
        catch (ReceiptException)
        {
            RecoverySnapshot fresh = receiptAuthority.Verify();
            if (fresh.RunId == runId && fresh.Phase == expectedAfterPhase)
            {
                return fresh;
            }
            throw;
        }
    }

    private static void CloseInstallWindowForMissingSelector(
        ReceiptOperatorFacade receiptAuthority,
        string runId,
        string forwardId,
        string inverseId)
    {
        RecoverySnapshot current = receiptAuthority.Verify();
        if (current.RunId != runId)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
        if (!current.Aborted && !current.FailureRecorded)
        {
            _ = ExecuteJournalAbort(
                receiptAuthority,
                ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort);
            current = receiptAuthority.Verify();
        }
        RecoveryMutationSnapshot mutation = current.Mutations.Single(
            candidate => candidate.ForwardId == forwardId &&
                candidate.InverseId == inverseId);
        if (current.Phase != nameof(ProductionProofWorkflowPhase.Rollback) ||
            !mutation.Active || mutation.SelectorPresent ||
            mutation.RollbackAttempted || mutation.RollbackAttemptPending)
        {
            throw new ReceiptException(Reason.TransitionRejected);
        }
    }

    private static ProductionProofExecutionOutcome ExecuteSecureBootDisableRequest(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RequestSecureBootDisable)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        string startedEvidenceSha256 = BindingDigests.Utf8(
            $"WVAC_SECURE_BOOT_DISABLE_REQUESTED_V1\0{before.RunId}\0" +
            $"{before.ApprovedPinSetSha256}\0{before.BaselineSha256}");
        ProductionProofExecutionOutcome intended =
            ProductionProofExecutionOutcome.PhysicalActionRequired();
        try
        {
            _ = receiptAuthority.RecordSecureBootDisableMutationStarted(
                startedEvidenceSha256);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.RequestSecureBootDisable,
                before,
                intended);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteReconcileStartedSecureBootDisableAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        SecurityRestorationReadback readback;
        try
        {
            readback = await _securityRestorationPort.CollectReadbackAsync(
                "secure-boot-off",
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (!readback.Valid || readback.Payload is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        System.Text.Json.JsonElement payload = readback.Payload.Value;
        string evidenceSha256 = CanonicalSha256(payload);
        SecureBootDisableReconciliationStatus status;
        try
        {
            status = receiptAuthority.ClassifySecureBootDisableReconciliation(
                payload,
                evidenceSha256);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (status == SecureBootDisableReconciliationStatus.PhysicalActionPending)
        {
            return ProductionProofExecutionOutcome.PhysicalActionRequired();
        }
        if (status != SecureBootDisableReconciliationStatus.Ready)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        ProductionProofExecutionOutcome intended =
            ProductionProofExecutionOutcome.StepCompleted();
        try
        {
            _ = receiptAuthority.RecordSecureBootDisableMutationComplete(
                evidenceSha256);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable,
                before,
                intended);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteEnableTestSigningAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactTestSigningForwardBinding binding;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.EnableTestSigning)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            binding = receiptAuthority.ReadExactTestSigningForwardBinding();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        IPreparedTestSigningEnablement? prepared;
        try
        {
            prepared = await _securityRestorationPort
                .PrepareTestSigningEnablementAsync(
                    binding,
                    before.ApprovedPinSetSha256,
                    cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            prepared = null;
        }
        if (prepared is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.EvidenceGateFailed);
        }

        using (prepared)
        {
            string startedEvidenceSha256 = BindingDigests.Utf8(
                $"WVAC_TESTSIGNING_ENABLEMENT_STARTED_V1\0{before.RunId}\0" +
                $"{binding.VolumeIdentitySha256}\0{binding.BootIdentitySha256}");
            try
            {
                _ = receiptAuthority.RecordTestSigningMutationStarted(
                    startedEvidenceSha256);
            }
            catch (ReceiptException)
            {
                return RecoverAppendFailure(
                    receiptAuthority,
                    ProductionProofWorkflowAction.EnableTestSigning,
                    before,
                    ProductionProofExecutionOutcome.AppendFailure(
                        OperatorReason.StateUnavailable));
            }

            TestSigningEnablementObservation observation;
            try
            {
                observation = await prepared.ExecuteOnceAsync(
                    cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            if (!Enum.IsDefined(observation.Invocation) ||
                !ContractPatterns.IsSha256(observation.ProcessEvidenceSha256) ||
                (observation.Invocation ==
                    TestSigningEnablementInvocation.OutcomeUnknown
                    ? observation.ActionExitCode is not null
                    : observation.ActionExitCode is < 0 or > 65_535))
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            if (observation.Invocation ==
                TestSigningEnablementInvocation.OutcomeUnknown)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            if (observation.Invocation == TestSigningEnablementInvocation.Succeeded &&
                observation.ActionExitCode == 0)
            {
                return ProductionProofExecutionOutcome.RebootRequired();
            }

            ProductionProofExecutionOutcome intended =
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            try
            {
                _ = receiptAuthority.RecordTestSigningMutationComplete(
                    observation.ProcessEvidenceSha256,
                    pass: false);
                return intended;
            }
            catch (ReceiptException)
            {
                return RecoverAppendFailure(
                    receiptAuthority,
                    ProductionProofWorkflowAction.EnableTestSigning,
                    before,
                    intended);
            }
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteReconcileStartedTestSigningEnableAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            _ = receiptAuthority.ReadExactTestSigningForwardBinding();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        SecurityRestorationReadback readback;
        try
        {
            readback = await _securityRestorationPort.CollectReadbackAsync(
                "testsigning-on",
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (!readback.Valid || readback.Payload is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        System.Text.Json.JsonElement payload = readback.Payload.Value;
        string evidenceSha256 = CanonicalSha256(payload);
        TestSigningEnablementReconciliationStatus status;
        try
        {
            status = receiptAuthority
                .ClassifyTestSigningEnablementReconciliation(
                    payload,
                    evidenceSha256);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (status == TestSigningEnablementReconciliationStatus.RebootPending)
        {
            return ProductionProofExecutionOutcome.RebootRequired();
        }
        if (status == TestSigningEnablementReconciliationStatus.Invalid)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        bool succeeded = status ==
            TestSigningEnablementReconciliationStatus.Ready;
        ProductionProofExecutionOutcome intended = succeeded
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        try
        {
            _ = receiptAuthority.RecordTestSigningMutationComplete(
                evidenceSha256,
                succeeded);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable,
                before,
                intended);
        }
    }

    private static ProductionProofExecutionOutcome ExecuteRecordSignedAssets(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RecordSignedAssets)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        ProductionProofExecutionOutcome intended =
            ProductionProofExecutionOutcome.StepCompleted();
        try
        {
            _ = receiptAuthority.RecordSignedAssets();
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.RecordSignedAssets,
                before,
                intended);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteSuspendBitLockerAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactBitLockerForwardBinding binding;
        string expectedPinSetSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.SuspendBitLocker)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            binding = receiptAuthority.ReadExactBitLockerForwardBinding();
            expectedPinSetSha256 = receiptAuthority.ReadManifest()
                .ApprovedPinSetSha256;
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        IPreparedBitLockerSuspension? prepared;
        try
        {
            prepared = await _bitLockerSuspensionPort.PrepareAsync(
                binding,
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            prepared = null;
        }
        if (prepared is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.EvidenceGateFailed);
        }

        using (prepared)
        {
            string startedEvidenceSha256 = BindingDigests.Utf8(
                $"WVAC_BITLOCKER_SUSPENSION_STARTED_V1\0{before.RunId}\0" +
                binding.VolumeIdentitySha256);
            try
            {
                _ = receiptAuthority.RecordBitLockerMutationStarted(
                    startedEvidenceSha256);
            }
            catch (ReceiptException)
            {
                return RecoverAppendFailure(
                    receiptAuthority,
                    ProductionProofWorkflowAction.SuspendBitLocker,
                    before,
                    ProductionProofExecutionOutcome.AppendFailure(
                        OperatorReason.StateUnavailable));
            }

            BitLockerSuspensionObservation observation;
            try
            {
                observation = await prepared.ExecuteOnceAsync(
                    cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            if (observation.Invocation ==
                BitLockerSuspensionInvocation.OutcomeUnknown)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            return AppendBitLockerSuspensionObservation(
                receiptAuthority,
                ProductionProofWorkflowAction.SuspendBitLocker,
                before,
                observation.Invocation == BitLockerSuspensionInvocation.Succeeded,
                observation.ProcessEvidenceSha256);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteReconcileStartedBitLockerSuspensionAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactBitLockerForwardBinding binding;
        string expectedPinSetSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            binding = receiptAuthority.ReadExactBitLockerForwardBinding();
            expectedPinSetSha256 = receiptAuthority.ReadManifest()
                .ApprovedPinSetSha256;
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        BitLockerSuspensionReadback readback;
        try
        {
            readback = await _bitLockerSuspensionPort.ReadBackAsync(
                binding,
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (readback.State == BitLockerSuspensionReadbackState.Unknown)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendBitLockerSuspensionObservation(
            receiptAuthority,
            ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension,
            before,
            readback.State == BitLockerSuspensionReadbackState.ProtectionOff,
            readback.EvidenceSha256);
    }

    private static ProductionProofExecutionOutcome
        AppendBitLockerSuspensionObservation(
            ReceiptOperatorFacade receiptAuthority,
            ProductionProofWorkflowAction action,
            RecoverySnapshot before,
            bool succeeded,
            string evidenceSha256)
    {
        ProductionProofExecutionOutcome intended = succeeded
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        try
        {
            _ = receiptAuthority.RecordBitLockerMutationComplete(
                evidenceSha256,
                succeeded);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                action,
                before,
                intended);
        }
    }

    private ProductionProofExecutionOutcome ExecuteCreateTestCertificate(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        StoredManifest manifest;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.CreateTestCertificate)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            manifest = receiptAuthority.ReadManifest();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        string startedEvidenceSha256 = BindingDigests.Utf8(
            $"WVAC_CERTIFICATE_MUTATION_STARTED_V1\0{manifest.RunId}");
        try
        {
            _ = receiptAuthority.RecordCertificateMutationStarted(
                startedEvidenceSha256);
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.CreateTestCertificate,
                before,
                ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable));
        }

        CertificateCreationObservation observation;
        try
        {
            observation = _certificateCreationPort.CreateOnceAndReadBack(manifest);
        }
        catch (OperatorException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendCertificateObservation(
            receiptAuthority,
            ProductionProofWorkflowAction.CreateTestCertificate,
            before,
            observation);
    }

    private ProductionProofExecutionOutcome ExecuteReconcileStartedTestCertificate(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        StoredManifest manifest;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.ReconcileStartedTestCertificate)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            manifest = receiptAuthority.ReadManifest();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        CertificateCreationObservation observation;
        try
        {
            observation = _certificateCreationPort.ReadBack(manifest);
        }
        catch (OperatorException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendCertificateObservation(
            receiptAuthority,
            ProductionProofWorkflowAction.ReconcileStartedTestCertificate,
            before,
            observation);
    }

    private static ProductionProofExecutionOutcome AppendCertificateObservation(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        CertificateCreationObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        if (observation.State == CertificateCreationReadbackState.Unknown)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        ProductionProofExecutionOutcome intended = observation.Complete
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        try
        {
            _ = observation.Complete
                ? receiptAuthority.RecordCertificateMutationComplete(
                    observation.Realization,
                    observation.EvidenceSha256)
                : receiptAuthority.RecordPartialCertificateMutationFailure(
                    observation.Realization,
                    observation.EvidenceSha256);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                action,
                before,
                intended);
        }
    }

    private async ValueTask<ProductionProofExecutionOutcome> ExecuteCreateSignedAssetsAsync(
        ReceiptOperatorFacade receiptAuthority,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        StoredManifest manifest;
        ExactRollbackSelector certificateSelector;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.CreateSignedAssets)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            manifest = receiptAuthority.ReadManifest();
            certificateSelector = receiptAuthority.ReadExactRollbackSelector(
                CertificateForwardId);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        string startedEvidenceSha256 = BindingDigests.Utf8(
            $"WVAC_SIGNED_ASSETS_MUTATION_STARTED_V1\0{manifest.RunId}");
        try
        {
            _ = receiptAuthority.RecordSignedAssetsMutationStarted(
                startedEvidenceSha256);
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.CreateSignedAssets,
                before,
                ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable));
        }

        SignedAssetsCreationObservation observation;
        try
        {
            observation = await _signedAssetsCreationPort.CreateOnceAndVerifyAsync(
                receiptAuthority,
                manifest,
                certificateSelector,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        using (observation)
        {
            if (observation.State == SignedAssetsCreationState.Unknown)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            ProductionProofExecutionOutcome intended = observation.State ==
                    SignedAssetsCreationState.Complete
                ? ProductionProofExecutionOutcome.StepCompleted()
                : ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            try
            {
                if (observation.State == SignedAssetsCreationState.Complete)
                {
                    using ProtectedPackageWorkspaceLease workspace =
                        observation.TakeWorkspace();
                    using ProtectedSignedPackageLease committed =
                        receiptAuthority.CommitSignedPackage(
                            workspace,
                            observation.EvidenceSha256);
                }
                else
                {
                    _ = receiptAuthority.RecordPartialSignedAssetsMutationFailure(
                        observation.EvidenceSha256);
                }
                return intended;
            }
            catch (ReceiptException)
            {
                return RecoverAppendFailure(
                    receiptAuthority,
                    ProductionProofWorkflowAction.CreateSignedAssets,
                    before,
                    intended);
            }
        }
    }

    private static ProductionProofExecutionOutcome ExecuteReconcileStartedSignedAssets(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.ReconcileStartedSignedAssets)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        ProductionProofExecutionOutcome intended =
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        try
        {
            string evidenceSha256 = BindingDigests.Utf8(
                $"WVAC_SIGNED_ASSETS_FRESH_RECONCILE_V1\0{before.RunId}");
            _ = receiptAuthority.RecordPartialSignedAssetsMutationFailure(
                evidenceSha256);
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.ReconcileStartedSignedAssets,
                before,
                intended);
        }
    }

    private static ProductionProofExecutionOutcome RecoverAppendFailure(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        ProductionProofExecutionOutcome committedOutcome)
    {
        try
        {
            RecoverySnapshot after = receiptAuthority.Verify();
            return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after,
                committedOutcome)
                    ? committedOutcome
                    : ProductionProofExecutionOutcome.AppendFailure(
                        OperatorReason.StateUnavailable);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
    }

    private static ProductionProofExecutionOutcome ExecuteReceiptIndex(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RecordReceiptIndex)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.RecordReceiptIndex();
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot after = receiptAuthority.Verify();
                ProductionProofExecutionOutcome completed =
                    ProductionProofExecutionOutcome.StepCompleted();
                return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    ProductionProofWorkflowAction.RecordReceiptIndex,
                    before,
                    after,
                    completed)
                        ? completed
                        : ProductionProofExecutionOutcome.AppendFailure(
                            OperatorReason.StateUnavailable);
            }
            catch (ReceiptException)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }

        return ProductionProofExecutionOutcome.StepCompleted();
    }

    private static ProductionProofExecutionOutcome ExecuteSeal(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.Seal)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Seal();
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot after = receiptAuthority.Verify();
                ProductionProofExecutionOutcome completed =
                    ProductionProofExecutionOutcome.StepCompleted();
                return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    ProductionProofWorkflowAction.Seal,
                    before,
                    after,
                    completed)
                        ? completed
                        : ProductionProofExecutionOutcome.AppendFailure(
                            OperatorReason.StateUnavailable);
            }
            catch (ReceiptException)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }

        return ProductionProofExecutionOutcome.StepCompleted();
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteFinalRestorationAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        StoredManifest manifest;
        string? expectedBitLockerVolumeIdentitySha256;
        byte[] privacyDigestKey;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RecordFinalRestoration)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            manifest = receiptAuthority.ReadManifest();
            if (!string.Equals(
                    manifest.ApprovedPinSetSha256,
                    before.ApprovedPinSetSha256,
                    StringComparison.Ordinal))
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            expectedBitLockerVolumeIdentitySha256 = receiptAuthority
                .ReadHistoricalBitLockerVolumeIdentitySha256();
            privacyDigestKey = receiptAuthority.ReadDigestKey();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        FinalRestorationEvidence evidence;
        try
        {
            evidence = await _finalRestorationPort.CollectAsync(
                manifest,
                expectedBitLockerVolumeIdentitySha256,
                privacyDigestKey,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(
                privacyDigestKey);
        }

        if (!evidence.Valid || evidence.Payload is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "final-restoration",
                evidence.Payload.Value);
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot after = receiptAuthority.Verify();
                ProductionProofExecutionOutcome completed =
                    ProductionProofExecutionOutcome.StepCompleted();
                return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    ProductionProofWorkflowAction.RecordFinalRestoration,
                    before,
                    after,
                    completed)
                        ? completed
                        : ProductionProofExecutionOutcome.AppendFailure(
                            OperatorReason.StateUnavailable);
            }
            catch (ReceiptException)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        return ProductionProofExecutionOutcome.StepCompleted();
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteBitLockerRestorationAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactBitLockerRollbackBinding binding;
        string selectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackBitLocker)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            binding = receiptAuthority.ReadExactBitLockerRollbackBinding();
            selectorSha256 = CanonicalSha256(binding.Selector.CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (!AppendSecurityAttempt(
                receiptAuthority,
                BitLockerForwardId,
                BitLockerInverseId,
                selectorSha256))
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }

        BitLockerRestorationObservation observation;
        try
        {
            observation = await _securityRestorationPort.RestoreBitLockerOnceAsync(
                binding,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            observation = new BitLockerRestorationObservation(
                BitLockerRestorationInvocation.OutcomeUnknown,
                null,
                EvidenceSha256(
                    SecurityRestorationEvidenceDomain,
                    "bitlocker-port-outcome-unknown"));
        }

        if (!Enum.IsDefined(observation.Invocation) ||
            observation.Invocation == BitLockerRestorationInvocation.OutcomeUnknown ||
            observation.ActionExitCode is < 0 or > 65_535 ||
            !ContractPatterns.IsSha256(observation.ProcessEvidenceSha256) ||
            (observation.Invocation == BitLockerRestorationInvocation.NotNeeded &&
             observation.ActionExitCode is not null) ||
            (observation.Invocation == BitLockerRestorationInvocation.Succeeded &&
             observation.ActionExitCode != 0) ||
            (observation.Invocation == BitLockerRestorationInvocation.Failed &&
             observation.ActionExitCode is not (> 0 and not 3010)))
        {
            return ClosePendingSecurityAmbiguity(
                receiptAuthority,
                BitLockerForwardId,
                BitLockerInverseId);
        }

        bool succeeded =
            (observation.Invocation == BitLockerRestorationInvocation.NotNeeded &&
             observation.ActionExitCode is null) ||
            (observation.Invocation == BitLockerRestorationInvocation.Succeeded &&
             observation.ActionExitCode == 0);
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = BitLockerForwardId,
                    ["inverseId"] = BitLockerInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = observation.ActionExitCode,
                    ["rebootRequired"] = false,
                    ["readbackSha256"] = observation.ProcessEvidenceSha256,
                    ["outcome"] = succeeded ? "reconciled" : "failed",
                }));
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot committed = receiptAuthority.Verify();
                if (succeeded && committed.RequiredSecurityReadbacks.SequenceEqual(
                        ["bitlocker-on"],
                        StringComparer.Ordinal))
                {
                    return ProductionProofExecutionOutcome.StepCompleted();
                }
                if (!succeeded && committed.FailureRecorded)
                {
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
            }
            catch (ReceiptException)
            {
            }
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }
        return succeeded
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private static ProductionProofExecutionOutcome ExecuteJournalAbort(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action)
    {
        try
        {
            _ = receiptAuthority.Append("abort", CreateAbortPayload(action));
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        // These fixed aborts deliberately report a terminal first-failure stop.
        // The fresh protected replay, not this return value, authorizes rollback.
        return ProductionProofExecutionOutcome.FirstFailure(
            OperatorReason.EvidenceGateFailed);
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteAssetInvariantAbortAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RecordAssetInvariantAbort)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        string? incomplete = ProductionProofWorkflowDispatch
            .IncompleteMutationForPhase(before.Phase);
        if (incomplete is null)
        {
            return AppendAssetInvariantFailure(
                receiptAuthority,
                before,
                () => receiptAuthority.Append(
                    "abort",
                    CreateAbortPayload(
                        ProductionProofWorkflowAction.RecordAssetInvariantAbort)));
        }

        return incomplete switch
        {
            CertificateForwardId => ExecuteCertificateAssetInvariantFailure(
                receiptAuthority,
                before),
            SignedAssetsForwardId => ExecuteSignedAssetsAssetInvariantFailure(
                receiptAuthority,
                before),
            BitLockerForwardId =>
                await ExecuteBitLockerAssetInvariantFailureAsync(
                    receiptAuthority,
                    before,
                    cancellationToken).ConfigureAwait(false),
            SecureBootForwardId or TestSigningForwardId =>
                await ExecuteSecurityAssetInvariantFailureAsync(
                    receiptAuthority,
                    before,
                    incomplete,
                    cancellationToken).ConfigureAwait(false),
            _ => ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable),
        };
    }

    private ProductionProofExecutionOutcome
        ExecuteCertificateAssetInvariantFailure(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot before)
    {
        CertificateCreationObservation observation;
        try
        {
            observation = _certificateCreationPort.ReadBack(
                receiptAuthority.ReadManifest());
        }
        catch (OperatorException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (!Enum.IsDefined(observation.State) ||
            observation.State == CertificateCreationReadbackState.Unknown ||
            !ContractPatterns.IsSha256(observation.EvidenceSha256))
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendAssetInvariantFailure(
            receiptAuthority,
            before,
            () => receiptAuthority.RecordPartialCertificateMutationFailure(
                observation.Realization,
                observation.EvidenceSha256));
    }

    private static ProductionProofExecutionOutcome
        ExecuteSignedAssetsAssetInvariantFailure(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot before)
    {
        string evidenceSha256 = BindingDigests.Utf8(
            $"{AssetInvariantFailureEvidenceDomain}\0{before.RunId}\0" +
            SignedAssetsForwardId);
        return AppendAssetInvariantFailure(
            receiptAuthority,
            before,
            () => receiptAuthority.RecordPartialSignedAssetsMutationFailure(
                evidenceSha256));
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteBitLockerAssetInvariantFailureAsync(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot before,
            CancellationToken cancellationToken)
    {
        ExactBitLockerForwardBinding binding;
        string expectedPinSetSha256;
        try
        {
            binding = receiptAuthority.ReadExactBitLockerForwardBinding();
            expectedPinSetSha256 = receiptAuthority.ReadManifest()
                .ApprovedPinSetSha256;
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        BitLockerSuspensionReadback readback;
        try
        {
            readback = await _bitLockerSuspensionPort.ReadBackAsync(
                binding,
                expectedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (!Enum.IsDefined(readback.State) ||
            readback.State == BitLockerSuspensionReadbackState.Unknown ||
            !ContractPatterns.IsSha256(readback.EvidenceSha256))
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendAssetInvariantFailure(
            receiptAuthority,
            before,
            () => receiptAuthority.RecordBitLockerMutationComplete(
                readback.EvidenceSha256,
                pass: false));
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteSecurityAssetInvariantFailureAsync(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot before,
            string incomplete,
            CancellationToken cancellationToken)
    {
        string phase = incomplete switch
        {
            SecureBootForwardId => "secure-boot-off",
            TestSigningForwardId => "testsigning-on",
            _ => throw new ArgumentOutOfRangeException(nameof(incomplete)),
        };
        SecurityRestorationReadback readback;
        try
        {
            readback = await _securityRestorationPort.CollectReadbackAsync(
                phase,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (!readback.Valid || readback.Payload is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        System.Text.Json.JsonElement payload = readback.Payload.Value;
        string evidenceSha256 = CanonicalSha256(payload);
        try
        {
            bool valid = incomplete switch
            {
                SecureBootForwardId => receiptAuthority
                    .ClassifySecureBootDisableReconciliation(
                        payload,
                        evidenceSha256) !=
                    SecureBootDisableReconciliationStatus.Invalid,
                TestSigningForwardId => receiptAuthority
                    .ClassifyTestSigningEnablementReconciliation(
                        payload,
                        evidenceSha256) !=
                    TestSigningEnablementReconciliationStatus.Invalid,
                _ => false,
            };
            if (!valid)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        return AppendAssetInvariantFailure(
            receiptAuthority,
            before,
            () =>
            {
                if (string.Equals(
                        incomplete,
                        SecureBootForwardId,
                        StringComparison.Ordinal))
                {
                    _ = receiptAuthority.RecordSecureBootDisableMutationFailure(
                        evidenceSha256);
                }
                else
                {
                    _ = receiptAuthority.RecordTestSigningMutationComplete(
                        evidenceSha256,
                        pass: false);
                }
            });
    }

    private static ProductionProofExecutionOutcome AppendAssetInvariantFailure(
        ReceiptOperatorFacade receiptAuthority,
        RecoverySnapshot before,
        Action append)
    {
        ProductionProofExecutionOutcome intended =
            ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        try
        {
            append();
            return intended;
        }
        catch (ReceiptException)
        {
            return RecoverAppendFailure(
                receiptAuthority,
                ProductionProofWorkflowAction.RecordAssetInvariantAbort,
                before,
                intended);
        }
    }

    private ProductionProofExecutionOutcome ExecuteRootDeviceRollback(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        ExactRollbackSelector selector;
        string selectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackRootDevice)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            selector = receiptAuthority.ReadExactRollbackSelector(RootDeviceForwardId);
            selectorSha256 = CanonicalSha256(selector.CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "rollback-attempt",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = RootDeviceForwardId,
                    ["inverseId"] = RootDeviceInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["evidenceSha256"] = EvidenceSha256(
                        RootDeviceRollbackEvidenceDomain,
                        "rollback-attempt",
                        selectorSha256),
                }));
        }
        catch (ReceiptException)
        {
            // Even a commit-before-throw attempt is never followed by an OS
            // mutation in this process. A fresh process closes the ambiguity.
            return RootDeviceRollbackAttemptPending(receiptAuthority, selectorSha256)
                ? ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)
                : ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
        }

        RootDeviceRollbackObservation observation;
        try
        {
            observation = _rootDeviceRollbackPort.RemoveOnceAndReadBack(selector);
        }
        catch
        {
            // The durable attempt prohibits a second removal. Preserve a
            // privacy-safe unknown outcome and let the journal remain fail-closed.
            observation = new RootDeviceRollbackObservation(
                RootDeviceRollbackInvocation.OutcomeUnknown,
                Win32ErrorCode: null,
                RebootRequired: false,
                RootDeviceReadbackState.Unknown,
                EvidenceSha256(
                    RootDeviceRollbackEvidenceDomain,
                    "port-outcome-unknown"));
        }

        if (!ContractPatterns.IsSha256(observation.ReadbackSha256) ||
            observation.Win32ErrorCode is < 0 or > 65_535)
        {
            // The attempt is already durable and may not be retried. Do not
            // append an invented or malformed native outcome.
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }

        bool reconciled = !observation.RebootRequired &&
            observation.ReadbackState == RootDeviceReadbackState.Absent &&
            (observation.Invocation is
                RootDeviceRollbackInvocation.NotNeeded or
                RootDeviceRollbackInvocation.Succeeded) &&
            observation.Win32ErrorCode is null or 0;
        string outcome = reconciled ? "reconciled" : "unresolved";
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = RootDeviceForwardId,
                    ["inverseId"] = RootDeviceInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = observation.Win32ErrorCode,
                    ["rebootRequired"] = observation.RebootRequired,
                    ["readbackSha256"] = observation.ReadbackSha256,
                    ["outcome"] = outcome,
                }));
        }
        catch (ReceiptException)
        {
            RootDeviceRollbackCommitState committed = ReadRootDeviceRollbackCommitState(
                receiptAuthority,
                selectorSha256);
            return committed switch
            {
                RootDeviceRollbackCommitState.Reconciled =>
                    ProductionProofExecutionOutcome.StepCompleted(),
                RootDeviceRollbackCommitState.Unresolved =>
                    ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed),
                _ => ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.StateUnavailable),
            };
        }

        return reconciled
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteDriverPackageRollbackAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactRollbackSelector selector;
        string selectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackDriverPackage)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            RecoveryMutationSnapshot mutation = before.Mutations.Single(
                candidate => candidate.ForwardId == DriverPackageForwardId &&
                    candidate.InverseId == DriverPackageInverseId);
            if (mutation.Active && !mutation.SelectorPresent &&
                !mutation.RollbackAttempted && !mutation.RollbackAttemptPending)
            {
                return RecordDriverPackageSelectorUnavailable(
                    receiptAuthority,
                    before);
            }

            selector = receiptAuthority.ReadExactRollbackSelector(DriverPackageForwardId);
            selectorSha256 = CanonicalSha256(selector.CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "rollback-attempt",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = DriverPackageForwardId,
                    ["inverseId"] = DriverPackageInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["evidenceSha256"] = EvidenceSha256(
                        DriverPackageRollbackEvidenceDomain,
                        "rollback-attempt",
                        selectorSha256),
                }));
        }
        catch (ReceiptException)
        {
            // A commit-before-throw attempt is never followed by pnputil in this
            // process. The fresh replay records only ambiguity and cannot retry.
            return DriverPackageRollbackAttemptPending(receiptAuthority, selectorSha256)
                ? ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)
                : ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
        }

        DriverPackageRollbackObservation observation;
        try
        {
            observation = await _driverPackageRollbackPort.DeleteOnceAndReadBackAsync(
                selector,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // Once the attempt is durable, cancellation, binding failure, process
            // ambiguity and readback failure all close as unknown without retry.
            observation = new DriverPackageRollbackObservation(
                DriverPackageRollbackInvocation.OutcomeUnknown,
                ActionExitCode: null,
                RebootRequired: false,
                DriverPackageReadbackState.Unknown,
                EvidenceSha256(
                    DriverPackageRollbackEvidenceDomain,
                    "port-outcome-unknown"));
        }

        if (!Enum.IsDefined(observation.Invocation) ||
            !Enum.IsDefined(observation.ReadbackState) ||
            !ContractPatterns.IsSha256(observation.ReadbackSha256) ||
            observation.ActionExitCode is < 0 or > 65_535)
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }

        bool reconciled = !observation.RebootRequired &&
            observation.ReadbackState == DriverPackageReadbackState.Absent &&
            ((observation.Invocation == DriverPackageRollbackInvocation.NotNeeded &&
              observation.ActionExitCode is null) ||
             (observation.Invocation == DriverPackageRollbackInvocation.Succeeded &&
              observation.ActionExitCode == 0));
        string outcome = reconciled ? "reconciled" : "unresolved";
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = DriverPackageForwardId,
                    ["inverseId"] = DriverPackageInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = observation.ActionExitCode,
                    ["rebootRequired"] = observation.RebootRequired,
                    ["readbackSha256"] = observation.ReadbackSha256,
                    ["outcome"] = outcome,
                }));
        }
        catch (ReceiptException)
        {
            DriverPackageRollbackCommitState committed =
                ReadDriverPackageRollbackCommitState(
                    receiptAuthority,
                    selectorSha256);
            return committed switch
            {
                DriverPackageRollbackCommitState.Reconciled =>
                    ProductionProofExecutionOutcome.StepCompleted(),
                DriverPackageRollbackCommitState.Unresolved =>
                    ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed),
                _ => ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.StateUnavailable),
            };
        }

        return reconciled
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private static ProductionProofExecutionOutcome
        RecordDriverPackageSelectorUnavailable(
            ReceiptOperatorFacade receiptAuthority,
            RecoverySnapshot before)
    {
        string evidenceSha256 = EvidenceSha256(
            DriverPackageRollbackEvidenceDomain,
            before.RunId,
            DriverPackageForwardId,
            "selector-not-recoverable");
        try
        {
            _ = receiptAuthority.Append(
                "rollback-unavailable",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = DriverPackageForwardId,
                    ["inverseId"] = DriverPackageInverseId,
                    ["reasonCode"] = "selector-not-recoverable",
                    ["evidenceSha256"] = evidenceSha256,
                }));
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot fresh = receiptAuthority.Verify();
                RecoveryMutationSnapshot mutation = fresh.Mutations.Single(
                    candidate => candidate.ForwardId == DriverPackageForwardId &&
                        candidate.InverseId == DriverPackageInverseId);
                if (fresh.RunId == before.RunId && fresh.FailureRecorded &&
                    mutation.Active && !mutation.SelectorPresent &&
                    mutation.RollbackAttempted && !mutation.RollbackAttemptPending)
                {
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
            }
            catch (ReceiptException)
            {
            }
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        return ProductionProofExecutionOutcome.FirstFailure(
            OperatorReason.EvidenceGateFailed);
    }

    private ProductionProofExecutionOutcome ExecuteCertificateRollback(
        ReceiptOperatorFacade receiptAuthority)
    {
        RecoverySnapshot before;
        ExactRollbackSelector selector;
        string selectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackCertificate)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            selector = receiptAuthority.ReadExactRollbackSelector(CertificateForwardId);
            selectorSha256 = CanonicalSha256(selector.CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "rollback-attempt",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = CertificateForwardId,
                    ["inverseId"] = CertificateInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["evidenceSha256"] = EvidenceSha256(
                        CertificateRollbackEvidenceDomain,
                        "rollback-attempt",
                        selectorSha256),
                }));
        }
        catch (ReceiptException)
        {
            // A durable attempt is a permanent no-retry boundary. A fresh
            // process records only the ambiguous outcome and never removes
            // another store copy or key.
            return CertificateRollbackAttemptPending(receiptAuthority, selectorSha256)
                ? ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)
                : ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
        }

        CertificateRollbackObservation observation;
        try
        {
            observation = _certificateRollbackPort.RemoveOnceAndReadBack(selector);
        }
        catch
        {
            observation = new CertificateRollbackObservation(
                CertificateRollbackInvocation.OutcomeUnknown,
                ActionExitCode: null,
                CertificateReadbackState.Unknown,
                EvidenceSha256(
                    CertificateRollbackEvidenceDomain,
                    "port-outcome-unknown"));
        }

        if (!Enum.IsDefined(observation.Invocation) ||
            !Enum.IsDefined(observation.ReadbackState) ||
            !ContractPatterns.IsSha256(observation.ReadbackSha256) ||
            observation.ActionExitCode is < 0 or > 65_535)
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }

        bool reconciled = observation.ReadbackState == CertificateReadbackState.Absent &&
            ((observation.Invocation == CertificateRollbackInvocation.NotNeeded &&
              observation.ActionExitCode is null) ||
             (observation.Invocation == CertificateRollbackInvocation.Succeeded &&
              observation.ActionExitCode == 0));
        string outcome = reconciled ? "reconciled" : "unresolved";
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = CertificateForwardId,
                    ["inverseId"] = CertificateInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = observation.ActionExitCode,
                    ["rebootRequired"] = false,
                    ["readbackSha256"] = observation.ReadbackSha256,
                    ["outcome"] = outcome,
                }));
        }
        catch (ReceiptException)
        {
            CertificateRollbackCommitState committed =
                ReadCertificateRollbackCommitState(
                    receiptAuthority,
                    selectorSha256);
            return committed switch
            {
                CertificateRollbackCommitState.Reconciled =>
                    ProductionProofExecutionOutcome.StepCompleted(),
                CertificateRollbackCommitState.Unresolved =>
                    ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed),
                _ => ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.StateUnavailable),
            };
        }

        return reconciled
            ? ProductionProofExecutionOutcome.StepCompleted()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteTestSigningRestorationAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactTestSigningRollbackBinding binding;
        string selectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackTestSigning)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            binding = receiptAuthority.ReadExactTestSigningRollbackBinding();
            selectorSha256 = CanonicalSha256(binding.Selector.CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (!AppendSecurityAttempt(
                receiptAuthority,
                TestSigningForwardId,
                TestSigningInverseId,
                selectorSha256))
        {
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }

        TestSigningRestorationObservation observation;
        try
        {
            observation = await _securityRestorationPort.RestoreTestSigningOnceAsync(
                binding,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            observation = new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.OutcomeUnknown,
                null,
                EvidenceSha256(
                    SecurityRestorationEvidenceDomain,
                    "testsigning-port-outcome-unknown"));
        }
        if (!Enum.IsDefined(observation.Invocation) ||
            observation.Invocation == TestSigningRestorationInvocation.OutcomeUnknown ||
            observation.ActionExitCode is < 0 or > 65_535 ||
            !ContractPatterns.IsSha256(observation.ProcessEvidenceSha256))
        {
            return ClosePendingSecurityAmbiguity(
                receiptAuthority,
                TestSigningForwardId,
                TestSigningInverseId);
        }

        bool succeeded = observation.Invocation ==
            TestSigningRestorationInvocation.Succeeded &&
            observation.ActionExitCode == 0;
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = TestSigningForwardId,
                    ["inverseId"] = TestSigningInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = observation.ActionExitCode,
                    ["rebootRequired"] = succeeded,
                    ["readbackSha256"] = observation.ProcessEvidenceSha256,
                    ["outcome"] = succeeded ? "reboot-pending" : "failed",
                }));
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot committed = receiptAuthority.Verify();
                if (succeeded && committed.RequiredSecurityReadbacks.SequenceEqual(
                        ["testsigning-restored"],
                        StringComparer.Ordinal))
                {
                    return ProductionProofExecutionOutcome.RebootRequired();
                }
                if (!succeeded && committed.FailureRecorded)
                {
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
            }
            catch (ReceiptException)
            {
            }
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }
        return succeeded
            ? ProductionProofExecutionOutcome.RebootRequired()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private static ProductionProofExecutionOutcome ExecuteSecureBootRestorationRequest(
        ReceiptOperatorFacade receiptAuthority)
    {
        string selectorSha256;
        try
        {
            RecoverySnapshot before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackSecureBoot)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            selectorSha256 = CanonicalSha256(
                receiptAuthority.ReadExactRollbackSelector(SecureBootForwardId)
                    .CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        return AppendSecurityAttempt(
            receiptAuthority,
            SecureBootForwardId,
            SecureBootInverseId,
            selectorSha256)
                ? ProductionProofExecutionOutcome.PhysicalActionRequired()
                : ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
    }

    private async ValueTask<ProductionProofExecutionOutcome>
        ExecuteGroupedSecurityRestorationAsync(
            ReceiptOperatorFacade receiptAuthority,
            CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        ExactTestSigningRollbackBinding testSigningBinding;
        string testSigningSelectorSha256;
        string secureBootSelectorSha256;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action !=
                ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
            testSigningBinding = receiptAuthority
                .ReadExactTestSigningRollbackBinding();
            testSigningSelectorSha256 = CanonicalSha256(
                testSigningBinding.Selector.CloneJsonElement());
            secureBootSelectorSha256 = CanonicalSha256(
                receiptAuthority.ReadExactRollbackSelector(SecureBootForwardId)
                    .CloneJsonElement());
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (!AppendSecurityAttempt(
                receiptAuthority,
                TestSigningForwardId,
                TestSigningInverseId,
                testSigningSelectorSha256) ||
            !AppendSecurityAttempt(
                receiptAuthority,
                SecureBootForwardId,
                SecureBootInverseId,
                secureBootSelectorSha256))
        {
            // Commit-before-throw is a permanent no-retry boundary. The port is
            // never entered unless both attempts were durably appended here.
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
        }

        TestSigningRestorationObservation observation;
        try
        {
            observation = await _securityRestorationPort.RestoreTestSigningOnceAsync(
                testSigningBinding,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            observation = new TestSigningRestorationObservation(
                TestSigningRestorationInvocation.OutcomeUnknown,
                null,
                EvidenceSha256(
                    SecurityRestorationEvidenceDomain,
                    "testsigning-port-outcome-unknown"));
        }

        if (!Enum.IsDefined(observation.Invocation) ||
            observation.ActionExitCode is < 0 or > 65_535 ||
            !ContractPatterns.IsSha256(observation.ProcessEvidenceSha256))
        {
            return ClosePendingSecurityAmbiguity(
                receiptAuthority,
                TestSigningForwardId,
                TestSigningInverseId);
        }
        if (observation.Invocation == TestSigningRestorationInvocation.OutcomeUnknown)
        {
            return ClosePendingSecurityAmbiguity(
                receiptAuthority,
                TestSigningForwardId,
                TestSigningInverseId);
        }

        bool succeeded = observation.Invocation ==
            TestSigningRestorationInvocation.Succeeded &&
            observation.ActionExitCode == 0;
        string outcome = succeeded ? "reboot-pending" : "failed";
        try
        {
            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = TestSigningForwardId,
                    ["inverseId"] = TestSigningInverseId,
                    ["selectorSha256"] = testSigningSelectorSha256,
                    ["actionExitCode"] = observation.ActionExitCode,
                    ["rebootRequired"] = succeeded,
                    ["readbackSha256"] = observation.ProcessEvidenceSha256,
                    ["outcome"] = outcome,
                }));
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot committed = receiptAuthority.Verify();
                if (succeeded &&
                    committed.RequiredSecurityReadbacks.SequenceEqual(
                        ["testsigning-restored"],
                        StringComparer.Ordinal) &&
                    committed.PendingRollbackAttempts.SequenceEqual(
                        [SecureBootInverseId],
                        StringComparer.Ordinal))
                {
                    return ProductionProofExecutionOutcome.PhysicalActionRequired();
                }
                if (!succeeded && committed.FailureRecorded &&
                    committed.PendingRollbackAttempts.SequenceEqual(
                        [SecureBootInverseId],
                        StringComparer.Ordinal))
                {
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
            }
            catch (ReceiptException)
            {
            }
            return ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.StateUnavailable);
        }

        return succeeded
            ? ProductionProofExecutionOutcome.PhysicalActionRequired()
            : ProductionProofExecutionOutcome.FirstFailure(
                OperatorReason.EvidenceGateFailed);
    }

    private static bool AppendSecurityAttempt(
        ReceiptOperatorFacade receiptAuthority,
        string forwardId,
        string inverseId,
        string selectorSha256)
    {
        try
        {
            _ = receiptAuthority.Append(
                "rollback-attempt",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = forwardId,
                    ["inverseId"] = inverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["evidenceSha256"] = EvidenceSha256(
                        SecurityRestorationEvidenceDomain,
                        "rollback-attempt",
                        forwardId,
                        inverseId,
                        selectorSha256),
                }));
            return true;
        }
        catch (ReceiptException)
        {
            // A commit-before-throw attempt is a permanent process boundary.
            // Even when a fresh replay can see the attempt, this process may
            // neither append the next grouped attempt nor enter the OS port.
            return false;
        }
    }

    private static ProductionProofExecutionOutcome ReconcilePendingSecurityAmbiguity(
        ReceiptOperatorFacade receiptAuthority,
        string forwardId,
        string inverseId,
        ProductionProofWorkflowAction expectedAction)
    {
        try
        {
            if (ProductionProofWorkflowDispatch.Select(receiptAuthority.Verify()).Action !=
                expectedAction)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        return ClosePendingSecurityAmbiguity(receiptAuthority, forwardId, inverseId);
    }

    private static ProductionProofExecutionOutcome ClosePendingSecurityAmbiguity(
        ReceiptOperatorFacade receiptAuthority,
        string forwardId,
        string inverseId)
    {
        try
        {
            _ = receiptAuthority.Append(
                "rollback-unavailable",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = forwardId,
                    ["inverseId"] = inverseId,
                    ["reasonCode"] = "attempt-outcome-ambiguous",
                    ["evidenceSha256"] = EvidenceSha256(
                        SecurityRestorationEvidenceDomain,
                        "attempt-outcome-ambiguous",
                        forwardId,
                        inverseId),
                }));
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot fresh = receiptAuthority.Verify();
                if (fresh.FailureRecorded &&
                    !fresh.PendingRollbackAttempts.Contains(
                        inverseId,
                        StringComparer.Ordinal))
                {
                    return ProductionProofExecutionOutcome.FirstFailure(
                        OperatorReason.EvidenceGateFailed);
                }
            }
            catch (ReceiptException)
            {
            }
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        return ProductionProofExecutionOutcome.FirstFailure(
            OperatorReason.EvidenceGateFailed);
    }

    private async ValueTask<ProductionProofExecutionOutcome> VerifySecurityReadbackAsync(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action,
        string phase,
        ProductionProofAdvanceStop waitingStop,
        CancellationToken cancellationToken)
    {
        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
            if (ProductionProofWorkflowDispatch.Select(before).Action != action)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        SecurityRestorationReadback readback;
        try
        {
            readback = await _securityRestorationPort.CollectReadbackAsync(
                phase,
                before.ApprovedPinSetSha256,
                cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        if (!readback.Valid || readback.Payload is null)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        System.Text.Json.JsonElement payload = readback.Payload.Value;
        if (action == ProductionProofWorkflowAction.ReadPreSecurityBaseline &&
            (readback.BitLockerVolumeIdentitySha256 is null ||
             !ContractPatterns.IsSha256(readback.BitLockerVolumeIdentitySha256) ||
             payload.ValueKind != System.Text.Json.JsonValueKind.Object ||
             !payload.TryGetProperty(
                 "bitLockerVolumeIdentitySha256",
                 out System.Text.Json.JsonElement recordedVolumeIdentity) ||
             recordedVolumeIdentity.ValueKind != System.Text.Json.JsonValueKind.String ||
             recordedVolumeIdentity.GetString() !=
                 readback.BitLockerVolumeIdentitySha256))
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }
        bool ready;
        try
        {
            ready = action switch
            {
                ProductionProofWorkflowAction.ReadPreSecurityBaseline =>
                    receiptAuthority.CanAppendPreSecurityReadbackAsPass(payload),
                ProductionProofWorkflowAction.ReadBitLockerSuspended =>
                    receiptAuthority.CanAppendBitLockerSuspendedReadbackAsPass(payload),
                ProductionProofWorkflowAction.ReadSecureBootDisabled =>
                    receiptAuthority.CanAppendSecureBootOffReadbackAsPass(payload),
                ProductionProofWorkflowAction.ReadTestSigningEnabled =>
                    receiptAuthority.CanAppendTestSigningOnReadbackAsPass(payload),
                _ => receiptAuthority.CanAppendSecurityReadbackAsPass(payload),
            };
        }
        catch (ReceiptException)
        {
            ready = false;
        }
        if (!ready)
        {
            if (action == ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback)
            {
                return ClosePendingSecurityAmbiguity(
                    receiptAuthority,
                    BitLockerForwardId,
                    BitLockerInverseId);
            }
            return waitingStop switch
            {
                ProductionProofAdvanceStop.RebootRequired =>
                    ProductionProofExecutionOutcome.RebootRequired(),
                ProductionProofAdvanceStop.PhysicalActionRequired =>
                    ProductionProofExecutionOutcome.PhysicalActionRequired(),
                ProductionProofAdvanceStop.SecurityReadbackRequired =>
                    ProductionProofExecutionOutcome.SecurityReadbackRequired(),
                ProductionProofAdvanceStop.AppendFailureNoRetry =>
                    ProductionProofExecutionOutcome.AppendFailure(
                        OperatorReason.EvidenceGateFailed),
                _ => ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable),
            };
        }

        try
        {
            _ = receiptAuthority.Append("security-readback", payload);
        }
        catch (ReceiptException)
        {
            try
            {
                RecoverySnapshot after = receiptAuthority.Verify();
                ProductionProofExecutionOutcome completed =
                    ProductionProofExecutionOutcome.StepCompleted();
                return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                    action,
                    before,
                    after,
                    completed)
                        ? completed
                        : ProductionProofExecutionOutcome.AppendFailure(
                            OperatorReason.StateUnavailable);
            }
            catch (ReceiptException)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }
        }
        return ProductionProofExecutionOutcome.StepCompleted();
    }

    private static ProductionProofExecutionOutcome ExecuteSignedAssetsRollback(
        ReceiptOperatorFacade receiptAuthority)
    {
        System.Text.Json.JsonElement selector;
        string selectorSha256;
        try
        {
            selector = receiptAuthority.ReadExactRollbackSelector(SignedAssetsForwardId)
                .CloneJsonElement();
            selectorSha256 = CanonicalSha256(selector);
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "rollback-attempt",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = SignedAssetsForwardId,
                    ["inverseId"] = SignedAssetsInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["evidenceSha256"] = EvidenceSha256(
                        SignedAssetsRollbackEvidenceDomain,
                        "rollback-attempt",
                        selectorSha256),
                }));
        }
        catch (ReceiptException)
        {
            // A commit-before-throw recovery may have made the attempt durable.
            // Never cross that ambiguity boundary by deleting in this process.
            return HasPendingSignedAssetsRollback(receiptAuthority)
                ? ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)
                : ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
        }

        try
        {
            // This facade operation is confined to the authenticated run-owned
            // signed-package subtree and validates the exact active selector.
            receiptAuthority.DeleteSignedPackage();
            RecoverySnapshot readback = receiptAuthority.Verify();
            RecoveryMutationSnapshot[] matchingMutations = readback.Mutations
                .Where(mutation => string.Equals(
                    mutation.ForwardId,
                    SignedAssetsForwardId,
                    StringComparison.Ordinal))
                .ToArray();
            if (!string.Equals(
                    readback.Phase,
                    nameof(ProductionProofWorkflowPhase.Rollback),
                    StringComparison.Ordinal) ||
                !readback.Aborted ||
                readback.ForwardAllowed ||
                !readback.RestorationRequired ||
                !string.Equals(
                    readback.SignedPackageAssetState,
                    "absent",
                    StringComparison.Ordinal) ||
                readback.RequiredSecurityReadbacks.Count != 0 ||
                readback.PendingRollbackAttempts.Count != 1 ||
                !string.Equals(
                    readback.PendingRollbackAttempts[0],
                    SignedAssetsInverseId,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    readback.PendingRollbackInverse,
                    SignedAssetsInverseId,
                    StringComparison.Ordinal) ||
                matchingMutations.Length != 1 ||
                !matchingMutations[0].Active ||
                !matchingMutations[0].SelectorPresent ||
                !string.Equals(
                    matchingMutations[0].SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) ||
                !matchingMutations[0].RollbackAttempted ||
                !matchingMutations[0].RollbackAttemptPending)
            {
                return ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            }

            _ = receiptAuthority.Append(
                "rollback-result",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = SignedAssetsForwardId,
                    ["inverseId"] = SignedAssetsInverseId,
                    ["selectorSha256"] = selectorSha256,
                    ["actionExitCode"] = 0,
                    ["rebootRequired"] = false,
                    ["readbackSha256"] = SignedAssetsReadbackSha256(
                        readback,
                        matchingMutations[0]),
                    ["outcome"] = "reconciled",
                }));
        }
        catch (ReceiptException)
        {
            // The attempt is already durable. A fresh replay will either see
            // the completed result or select ambiguity reconciliation; this
            // invocation must not repeat the delete.
            return SignedAssetsRollbackCompleted(receiptAuthority)
                ? ProductionProofExecutionOutcome.StepCompleted()
                : ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.StateUnavailable);
        }

        return ProductionProofExecutionOutcome.StepCompleted();
    }

    private static ProductionProofExecutionOutcome ReconcilePendingSignedAssetsRollback(
        ReceiptOperatorFacade receiptAuthority)
    {
        try
        {
            _ = receiptAuthority.Append(
                "rollback-unavailable",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = SignedAssetsForwardId,
                    ["inverseId"] = SignedAssetsInverseId,
                    ["reasonCode"] = "attempt-outcome-ambiguous",
                    ["evidenceSha256"] = EvidenceSha256(
                        SignedAssetsRollbackEvidenceDomain,
                        "rollback-attempt-outcome-ambiguous"),
                }));
        }
        catch (ReceiptException)
        {
            // Accept commit-before-throw only through a fresh authenticated
            // replay of the exact failure transition.
            return SignedAssetsRollbackAmbiguityRecorded(receiptAuthority)
                ? ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed)
                : ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
        }

        return ProductionProofExecutionOutcome.FirstFailure(
            OperatorReason.EvidenceGateFailed);
    }

    private static ProductionProofExecutionOutcome ReconcilePendingOrdinaryRollback(
        ReceiptOperatorFacade receiptAuthority,
        ProductionProofWorkflowAction action)
    {
        (string forwardId, string inverseId) = action switch
        {
            ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback =>
                ("create-root-device", "remove-root-device"),
            ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback =>
                ("install-driver-package", "delete-driver-package"),
            ProductionProofWorkflowAction.ReconcilePendingCertificateRollback =>
                ("create-test-certificate", "remove-test-certificate"),
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };

        RecoverySnapshot before;
        try
        {
            before = receiptAuthority.Verify();
        }
        catch (ReceiptException)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        if (ProductionProofWorkflowDispatch.Select(before).Action != action)
        {
            return ProductionProofExecutionOutcome.AppendFailure(
                OperatorReason.StateUnavailable);
        }

        try
        {
            _ = receiptAuthority.Append(
                "rollback-unavailable",
                StrictJson.ToElement(new Dictionary<string, object?>
                {
                    ["forwardId"] = forwardId,
                    ["inverseId"] = inverseId,
                    ["reasonCode"] = "attempt-outcome-ambiguous",
                    ["evidenceSha256"] = EvidenceSha256(
                        OrdinaryRollbackAmbiguityEvidenceDomain,
                        forwardId,
                        inverseId,
                        "rollback-attempt-outcome-ambiguous"),
                }));
        }
        catch (ReceiptException)
        {
            RecoverySnapshot after;
            try
            {
                after = receiptAuthority.Verify();
            }
            catch (ReceiptException)
            {
                return ProductionProofExecutionOutcome.AppendFailure(
                    OperatorReason.StateUnavailable);
            }

            ProductionProofExecutionOutcome committed =
                ProductionProofExecutionOutcome.FirstFailure(
                    OperatorReason.EvidenceGateFailed);
            return ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                action,
                before,
                after,
                committed)
                    ? committed
                    : ProductionProofExecutionOutcome.AppendFailure(
                        OperatorReason.StateUnavailable);
        }

        // The inverse was already attempted by an earlier process. This record
        // closes only that ambiguous outcome and never repeats the OS mutation.
        return ProductionProofExecutionOutcome.FirstFailure(
            OperatorReason.EvidenceGateFailed);
    }

    private static bool HasPendingSignedAssetsRollback(
        ReceiptOperatorFacade receiptAuthority)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            return snapshot.PendingRollbackAttempts.Count != 0 &&
                string.Equals(
                    snapshot.PendingRollbackAttempts[0],
                    SignedAssetsInverseId,
                    StringComparison.Ordinal);
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    private static bool SignedAssetsRollbackCompleted(
        ReceiptOperatorFacade receiptAuthority)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            return string.Equals(
                    snapshot.SignedPackageAssetState,
                    "absent",
                    StringComparison.Ordinal) &&
                snapshot.PendingRollbackAttempts.Count == 0 &&
                !snapshot.ActiveMutationIds.Contains(
                    SignedAssetsForwardId,
                    StringComparer.Ordinal);
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    private static bool SignedAssetsRollbackAmbiguityRecorded(
        ReceiptOperatorFacade receiptAuthority)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            return snapshot.FailureRecorded &&
                snapshot.PendingRollbackAttempts.Count == 0 &&
                snapshot.ActiveMutationIds.Contains(
                    SignedAssetsForwardId,
                    StringComparer.Ordinal);
        }
        catch (ReceiptException)
        {
            return false;
        }
    }

    private static bool RootDeviceRollbackAttemptPending(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    RootDeviceForwardId,
                    StringComparison.Ordinal));
            return mutation.Active &&
                mutation.RollbackAttempted &&
                mutation.RollbackAttemptPending &&
                string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) &&
                snapshot.PendingRollbackAttempts.Count != 0 &&
                string.Equals(
                    snapshot.PendingRollbackAttempts[0],
                    RootDeviceInverseId,
                    StringComparison.Ordinal) &&
                ProductionProofWorkflowDispatch.Select(snapshot).Action ==
                    ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback;
        }
        catch (ReceiptException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static RootDeviceRollbackCommitState ReadRootDeviceRollbackCommitState(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    RootDeviceForwardId,
                    StringComparison.Ordinal));
            if (!mutation.RollbackAttempted ||
                mutation.RollbackAttemptPending ||
                !string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) ||
                snapshot.PendingRollbackAttempts.Count != 0)
            {
                return RootDeviceRollbackCommitState.NotCommitted;
            }

            return mutation.Active
                ? RootDeviceRollbackCommitState.Unresolved
                : RootDeviceRollbackCommitState.Reconciled;
        }
        catch (ReceiptException)
        {
            return RootDeviceRollbackCommitState.NotCommitted;
        }
        catch (InvalidOperationException)
        {
            return RootDeviceRollbackCommitState.NotCommitted;
        }
    }

    private enum RootDeviceRollbackCommitState
    {
        NotCommitted,
        Reconciled,
        Unresolved,
    }

    private static bool DriverPackageRollbackAttemptPending(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    DriverPackageForwardId,
                    StringComparison.Ordinal));
            return mutation.Active &&
                mutation.RollbackAttempted &&
                mutation.RollbackAttemptPending &&
                string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) &&
                snapshot.PendingRollbackAttempts.Count != 0 &&
                string.Equals(
                    snapshot.PendingRollbackAttempts[0],
                    DriverPackageInverseId,
                    StringComparison.Ordinal) &&
                ProductionProofWorkflowDispatch.Select(snapshot).Action ==
                    ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback;
        }
        catch (ReceiptException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static DriverPackageRollbackCommitState ReadDriverPackageRollbackCommitState(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    DriverPackageForwardId,
                    StringComparison.Ordinal));
            if (!mutation.RollbackAttempted ||
                mutation.RollbackAttemptPending ||
                !string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) ||
                snapshot.PendingRollbackAttempts.Count != 0)
            {
                return DriverPackageRollbackCommitState.NotCommitted;
            }

            return mutation.Active
                ? DriverPackageRollbackCommitState.Unresolved
                : DriverPackageRollbackCommitState.Reconciled;
        }
        catch (ReceiptException)
        {
            return DriverPackageRollbackCommitState.NotCommitted;
        }
        catch (InvalidOperationException)
        {
            return DriverPackageRollbackCommitState.NotCommitted;
        }
    }

    private enum DriverPackageRollbackCommitState
    {
        NotCommitted,
        Reconciled,
        Unresolved,
    }

    private static bool CertificateRollbackAttemptPending(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    CertificateForwardId,
                    StringComparison.Ordinal));
            return mutation.Active &&
                mutation.RollbackAttempted &&
                mutation.RollbackAttemptPending &&
                string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) &&
                snapshot.PendingRollbackAttempts.Count != 0 &&
                string.Equals(
                    snapshot.PendingRollbackAttempts[0],
                    CertificateInverseId,
                    StringComparison.Ordinal) &&
                ProductionProofWorkflowDispatch.Select(snapshot).Action ==
                    ProductionProofWorkflowAction.ReconcilePendingCertificateRollback;
        }
        catch (ReceiptException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private static CertificateRollbackCommitState ReadCertificateRollbackCommitState(
        ReceiptOperatorFacade receiptAuthority,
        string selectorSha256)
    {
        try
        {
            RecoverySnapshot snapshot = receiptAuthority.Verify();
            RecoveryMutationSnapshot mutation = snapshot.Mutations.Single(item =>
                string.Equals(
                    item.ForwardId,
                    CertificateForwardId,
                    StringComparison.Ordinal));
            if (!mutation.RollbackAttempted ||
                mutation.RollbackAttemptPending ||
                !string.Equals(
                    mutation.SelectorSha256,
                    selectorSha256,
                    StringComparison.Ordinal) ||
                snapshot.PendingRollbackAttempts.Count != 0)
            {
                return CertificateRollbackCommitState.NotCommitted;
            }

            return mutation.Active
                ? CertificateRollbackCommitState.Unresolved
                : CertificateRollbackCommitState.Reconciled;
        }
        catch (ReceiptException)
        {
            return CertificateRollbackCommitState.NotCommitted;
        }
        catch (InvalidOperationException)
        {
            return CertificateRollbackCommitState.NotCommitted;
        }
    }

    private enum CertificateRollbackCommitState
    {
        NotCommitted,
        Reconciled,
        Unresolved,
    }

    private static System.Text.Json.JsonElement CreateAbortPayload(
        ProductionProofWorkflowAction action)
    {
        string evidenceLabel = action switch
        {
            ProductionProofWorkflowAction.RecordFailureAbort =>
                "record-failure-abort",
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort =>
                "record-interrupted-install-window-abort",
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort =>
                "record-interrupted-trial-abort",
            ProductionProofWorkflowAction.RecordAssetInvariantAbort =>
                "record-asset-invariant-abort",
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };
        byte[] evidenceBytes = System.Text.Encoding.UTF8.GetBytes(
            $"{JournalAbortEvidenceDomain}\n{evidenceLabel}");
        try
        {
            return StrictJson.ToElement(new Dictionary<string, object?>
            {
                // The executor knows only that the fresh journal dispatcher
                // closed forward work; it does not infer a human stop or an
                // external root cause from an interrupted process boundary.
                ["reasonCode"] = "guard-failure",
                ["evidenceSha256"] = StrictJson.Sha256Hex(evidenceBytes),
            });
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(evidenceBytes);
        }
    }

    private static string CanonicalSha256(System.Text.Json.JsonElement value)
    {
        byte[] canonical = StrictJson.Canonicalize(value);
        try
        {
            return StrictJson.Sha256Hex(canonical);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static string SignedAssetsReadbackSha256(
        RecoverySnapshot readback,
        RecoveryMutationSnapshot mutation) =>
        CanonicalSha256(StrictJson.ToElement(new Dictionary<string, object?>
        {
            ["schema"] = "WVAC_PRODUCTION_SIGNED_ASSETS_ROLLBACK_READBACK_V1",
            ["signedPackageAssetState"] = readback.SignedPackageAssetState,
            ["forwardId"] = mutation.ForwardId,
            ["inverseId"] = mutation.InverseId,
            ["selectorSha256"] = mutation.SelectorSha256,
            ["rollbackAttemptPending"] = mutation.RollbackAttemptPending,
        }));

    private static string EvidenceSha256(params string[] parts)
    {
        byte[] evidenceBytes = System.Text.Encoding.UTF8.GetBytes(
            string.Join('\n', parts));
        try
        {
            return StrictJson.Sha256Hex(evidenceBytes);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(evidenceBytes);
        }
    }
}

internal static class ProductionProofWorkflowDispatch
{
    private const string CreateTestCertificate = "create-test-certificate";
    private const string CreateSignedAssets = "create-signed-assets";
    private const string SuspendBitLocker = "suspend-bitlocker";
    private const string DisableSecureBoot = "disable-secure-boot";
    private const string EnableTestSigning = "enable-testsigning";
    private const string CreateRootDevice = "create-root-device";
    private const string InstallDriverPackage = "install-driver-package";

    private static readonly string[] FixedRollbackOrder =
    [
        "remove-root-device",
        "delete-driver-package",
        "remove-test-certificate",
        "remove-signed-assets",
        "restore-testsigning",
        "enable-secure-boot",
        "resume-bitlocker",
    ];

    private static readonly string[] FixedForwardIds =
    [
        CreateTestCertificate,
        CreateSignedAssets,
        SuspendBitLocker,
        DisableSecureBoot,
        EnableTestSigning,
        CreateRootDevice,
        InstallDriverPackage,
    ];

    private static readonly (string Forward, string Inverse)[] FixedMutationPairs =
    [
        (CreateTestCertificate, "remove-test-certificate"),
        (CreateSignedAssets, "remove-signed-assets"),
        (SuspendBitLocker, "resume-bitlocker"),
        (DisableSecureBoot, "enable-secure-boot"),
        (EnableTestSigning, "restore-testsigning"),
        (CreateRootDevice, "remove-root-device"),
        (InstallDriverPackage, "delete-driver-package"),
    ];

    internal static ProductionProofDispatchDecision Select(RecoverySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        // Sealed runs are terminal even if a caller retained an older view. No
        // executor is invoked after the fresh replay reports this boundary.
        if (snapshot.Sealed)
        {
            return ProductionProofDispatchDecision.End;
        }

        if (!HasRequiredShape(snapshot))
        {
            return ProductionProofDispatchDecision.FailClosed;
        }

        string? requiredReadback = snapshot.RequiredSecurityReadbacks.FirstOrDefault();
        if (requiredReadback is not null)
        {
            ProductionProofWorkflowAction action = requiredReadback switch
            {
                "testsigning-restored" =>
                    ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration,
                "secure-boot-on" =>
                    ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration,
                "bitlocker-on" =>
                    ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration,
                _ => ProductionProofWorkflowAction.FailClosed,
            };
            return Decision(action, snapshot.Phase);
        }

        string? pendingAttempt = snapshot.PendingRollbackAttempts.FirstOrDefault();
        if (pendingAttempt is not null)
        {
            ProductionProofWorkflowAction action = pendingAttempt switch
            {
                // An already-started inverse is never executed again. Ordinary
                // inverse outcomes become attempt-outcome-ambiguous; security
                // inverses are reconciled from a fresh security read-back.
                "remove-root-device" =>
                    ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback,
                "delete-driver-package" =>
                    ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback,
                "remove-test-certificate" =>
                    ProductionProofWorkflowAction.ReconcilePendingCertificateRollback,
                "remove-signed-assets" =>
                    ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback,
                "restore-testsigning" =>
                    ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback,
                "enable-secure-boot" =>
                    ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback,
                "resume-bitlocker" =>
                    ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback,
                _ => ProductionProofWorkflowAction.FailClosed,
            };
            return Decision(action, snapshot.Phase);
        }

        // The first durable failure is terminal for forward work. Abort is
        // appended at most once; later Advances can only select rollback work.
        if (snapshot.FailureRecorded && !snapshot.Aborted)
        {
            return Decision(
                ProductionProofWorkflowAction.RecordFailureAbort,
                snapshot.Phase);
        }

        bool rollback = snapshot.Aborted || snapshot.FailureRecorded ||
            string.Equals(
                snapshot.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal);
        if (rollback)
        {
            string? inverse = snapshot.PendingRollbackOrder.FirstOrDefault();
            if (inverse is not null)
            {
                ProductionProofWorkflowAction action = inverse switch
                {
                    "remove-root-device" => ProductionProofWorkflowAction.RollbackRootDevice,
                    "delete-driver-package" => ProductionProofWorkflowAction.RollbackDriverPackage,
                    "remove-test-certificate" => ProductionProofWorkflowAction.RollbackCertificate,
                    "remove-signed-assets" => ProductionProofWorkflowAction.RollbackSignedAssets,
                    "restore-testsigning" => SelectTestSigningRollback(snapshot),
                    "enable-secure-boot" => ProductionProofWorkflowAction.RollbackSecureBoot,
                    "resume-bitlocker" => ProductionProofWorkflowAction.RollbackBitLocker,
                    _ => ProductionProofWorkflowAction.FailClosed,
                };
                return Decision(action, snapshot.Phase);
            }

            // An active mutation with no remaining exact inverse is unresolved,
            // not restored. It must never be converted into final PASS evidence.
            if (snapshot.ActiveMutationIds.Count != 0)
            {
                return ProductionProofDispatchDecision.FailClosed;
            }

            return SelectFinalization(snapshot);
        }

        if (snapshot.FinalRestorationRecorded || snapshot.ReceiptIndexRecorded ||
            !snapshot.ForwardAllowed)
        {
            return ProductionProofDispatchDecision.FailClosed;
        }

        // The install observer is process-contained and deliberately cannot
        // survive a top-level Advance boundary. Once its protected start is
        // durable, a later top-level replay is an interrupted install window;
        // it may only record the first abort and enter exact rollback.
        if (snapshot.InstallWindowStarted && !snapshot.InstallWindowCompleted)
        {
            return Decision(
                ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort,
                snapshot.Phase);
        }

        if (!Enum.TryParse(
                snapshot.Phase,
                ignoreCase: false,
                out ProductionProofWorkflowPhase phase) ||
            !Enum.IsDefined(phase))
        {
            return ProductionProofDispatchDecision.FailClosed;
        }

        ProductionProofDispatchDecision forward = SelectForward(snapshot, phase);
        if (forward.Action == ProductionProofWorkflowAction.FailClosed)
        {
            return forward;
        }

        // Asset presence is live state, not journal state. It is checked only
        // after security restoration and rollback precedence and immediately
        // before a valid forward action can be returned. A breach therefore
        // records one durable failure/abort and can never authorize another
        // mutation or trial.
        return HasForwardAssetInvariants(snapshot, phase)
            ? forward
            : Decision(ProductionProofWorkflowAction.RecordAssetInvariantAbort, phase);
    }

    private static bool HasForwardAssetInvariants(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase)
    {
        if (!snapshot.DigestKeyAssetPresent ||
            !string.Equals(snapshot.DigestKeyAssetState, "present", StringComparison.Ordinal))
        {
            return false;
        }

        bool packageValid = phase switch
        {
            ProductionProofWorkflowPhase.CertificateStarted or
            ProductionProofWorkflowPhase.CertificateCompleted or
            ProductionProofWorkflowPhase.SignedAssetsStarted =>
                string.Equals(
                    snapshot.SignedPackageAssetState,
                    "absent",
                    StringComparison.Ordinal),
            ProductionProofWorkflowPhase.SignedAssetsCompleted =>
                snapshot.SignedPackageAssetState is "absent" or "staging",
            _ => string.Equals(
                snapshot.SignedPackageAssetState,
                "present",
                StringComparison.Ordinal),
        };
        if (!packageValid)
        {
            return false;
        }

        return phase == ProductionProofWorkflowPhase.Trials
            ? snapshot.EndpointSelectorAssetPresent &&
              snapshot.EndpointSelectorAssetSha256 is not null &&
              snapshot.JournalEndpointSelectorSha256 is not null
            : !snapshot.EndpointSelectorAssetPresent &&
              snapshot.EndpointSelectorAssetSha256 is null &&
              snapshot.JournalEndpointSelectorSha256 is null;
    }

    internal static bool IsOutcomeAllowed(
        ProductionProofWorkflowAction action,
        ProductionProofExecutionOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        if (!outcome.Succeeded)
        {
            if (outcome.Reason == OperatorReason.Ok)
            {
                return false;
            }

            return outcome.Stop switch
            {
                ProductionProofAdvanceStop.ExecutionUnavailable =>
                    outcome.Reason == OperatorReason.MutationNotImplemented,
                ProductionProofAdvanceStop.FirstFailure or
                ProductionProofAdvanceStop.AppendFailureNoRetry =>
                    action is not (
                        ProductionProofWorkflowAction.End or
                        ProductionProofWorkflowAction.FailClosed),
                _ => false,
            };
        }

        if (outcome.Reason != OperatorReason.Ok)
        {
            return false;
        }

        return action switch
        {
            ProductionProofWorkflowAction.End or
            ProductionProofWorkflowAction.FailClosed or
            ProductionProofWorkflowAction.RecordFailureAbort or
            ProductionProofWorkflowAction.RecordAssetInvariantAbort or
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort or
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort => false,

            ProductionProofWorkflowAction.RequestSecureBootDisable or
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot or
            ProductionProofWorkflowAction.RollbackSecureBoot =>
                outcome.Stop == ProductionProofAdvanceStop.PhysicalActionRequired,

            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable or
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback or
            ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration =>
                outcome.Stop is ProductionProofAdvanceStop.PhysicalActionRequired or
                    ProductionProofAdvanceStop.StepBoundary,

            ProductionProofWorkflowAction.EnableTestSigning or
            ProductionProofWorkflowAction.RollbackTestSigning =>
                outcome.Stop == ProductionProofAdvanceStop.RebootRequired,

            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable or
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback or
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration =>
                outcome.Stop is ProductionProofAdvanceStop.RebootRequired or
                    ProductionProofAdvanceStop.StepBoundary,

            ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback or
            ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration =>
                outcome.Stop is ProductionProofAdvanceStop.SecurityReadbackRequired or
                    ProductionProofAdvanceStop.StepBoundary,

            ProductionProofWorkflowAction.RunOneTrial =>
                outcome.Stop == ProductionProofAdvanceStop.TrialBoundary,

            _ => outcome.Stop == ProductionProofAdvanceStop.StepBoundary,
        };
    }

    internal static bool IsPostconditionAllowed(
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        RecoverySnapshot after,
        ProductionProofExecutionOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        ArgumentNullException.ThrowIfNull(outcome);

        if (!IsOutcomeAllowed(action, outcome))
        {
            return false;
        }
        if (!HasRequiredShape(before) || !HasRequiredShape(after))
        {
            return false;
        }

        // A fresh process may arrive before the Owner has completed a previously
        // requested reboot or physical firmware action. Re-emit that fixed stop
        // without appending, executing, or advancing anything. Once the external
        // action is observable, the same dispatch action records the exact normal
        // transition below.
        if (outcome.Succeeded && ExternalStopWithoutJournalProgress(action, outcome))
        {
            return SameDispatchState(before, after);
        }

        if (!outcome.Succeeded)
        {
            return outcome.Stop switch
            {
                ProductionProofAdvanceStop.ExecutionUnavailable =>
                    SameDispatchState(before, after),
                ProductionProofAdvanceStop.AppendFailureNoRetry =>
                    SameDispatchState(before, after) ||
                    (IsJournalOnlyAbortAction(action) &&
                     FailurePostcondition(action, before, after)) ||
                    (action == ProductionProofWorkflowAction.CreateTestCertificate &&
                     ForwardMutationStarted(
                         before,
                         after,
                         ProductionProofWorkflowPhase.CertificateStarted,
                         ProductionProofWorkflowPhase.CertificateCompleted,
                         CreateTestCertificate)) ||
                    (action == ProductionProofWorkflowAction.CreateSignedAssets &&
                     (ForwardMutationStarted(
                          before,
                          after,
                          ProductionProofWorkflowPhase.SignedAssetsStarted,
                          ProductionProofWorkflowPhase.SignedAssetsCompleted,
                          "create-signed-assets") ||
                      ForwardMutationStarted(
                          before,
                          after,
                          ProductionProofWorkflowPhase.SignedAssetsStarted,
                          ProductionProofWorkflowPhase.SignedAssetsCompleted,
                          "create-signed-assets",
                          "staging") ||
                      ForwardMutationStarted(
                          before,
                          after,
                          ProductionProofWorkflowPhase.SignedAssetsStarted,
                          ProductionProofWorkflowPhase.SignedAssetsCompleted,
                          "create-signed-assets",
                          "present"))) ||
                    (action == ProductionProofWorkflowAction.SuspendBitLocker &&
                     ForwardMutationStarted(
                         before,
                         after,
                         ProductionProofWorkflowPhase.BitLockerStarted,
                         ProductionProofWorkflowPhase.BitLockerCompleted,
                         SuspendBitLocker)) ||
                    (action == ProductionProofWorkflowAction.EnableTestSigning &&
                     ForwardMutationStarted(
                         before,
                         after,
                         ProductionProofWorkflowPhase.TestSigningStarted,
                         ProductionProofWorkflowPhase.TestSigningCompleted,
                         EnableTestSigning)),
                ProductionProofAdvanceStop.FirstFailure =>
                    FailurePostcondition(action, before, after),
                _ => false,
            };
        }

        return action switch
        {
            ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration =>
                RequiredSecurityReadbackTransition(
                    before,
                    after,
                    "testsigning-restored",
                    EnableTestSigning),
            ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration =>
                RequiredSecurityReadbackTransition(
                    before,
                    after,
                    "secure-boot-on",
                    DisableSecureBoot),
            ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration =>
                RequiredSecurityReadbackTransition(
                    before,
                    after,
                    "bitlocker-on",
                    SuspendBitLocker),

            ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback or
            ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback or
            ProductionProofWorkflowAction.ReconcilePendingCertificateRollback or
            ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback => false,
            ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback =>
                PendingSecurityAttemptTransition(
                    before,
                    after,
                    "restore-testsigning",
                    EnableTestSigning),
            ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback =>
                PendingSecurityAttemptTransition(
                    before,
                    after,
                    "enable-secure-boot",
                    DisableSecureBoot),
            ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback =>
                PendingSecurityAttemptTransition(
                    before,
                    after,
                    "resume-bitlocker",
                    SuspendBitLocker),

            ProductionProofWorkflowAction.RollbackRootDevice => RollbackTransition(
                before, after, "remove-root-device", CreateRootDevice, requiredReadback: null),
            ProductionProofWorkflowAction.RollbackDriverPackage => RollbackTransition(
                before, after, "delete-driver-package", InstallDriverPackage, requiredReadback: null),
            ProductionProofWorkflowAction.RollbackCertificate => RollbackTransition(
                before, after, "remove-test-certificate", CreateTestCertificate, requiredReadback: null),
            ProductionProofWorkflowAction.RollbackSignedAssets => RollbackTransition(
                before, after, "remove-signed-assets", CreateSignedAssets, requiredReadback: null),
            ProductionProofWorkflowAction.RollbackTestSigning => RollbackTransition(
                before,
                after,
                "restore-testsigning",
                EnableTestSigning,
                "testsigning-restored"),
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot =>
                GroupedTestSigningSecureBootRollbackTransition(before, after),
            ProductionProofWorkflowAction.RollbackSecureBoot =>
                SecurityRollbackAttemptStartedTransition(
                    before,
                    after,
                    "enable-secure-boot",
                    DisableSecureBoot),
            ProductionProofWorkflowAction.RollbackBitLocker => RollbackTransition(
                before,
                after,
                "resume-bitlocker",
                SuspendBitLocker,
                "bitlocker-on"),

            ProductionProofWorkflowAction.RecordFinalRestoration => ExactTransition(
                before,
                after,
                before with
                {
                    FinalRestorationRecorded = true,
                    RestorationRequired = false,
                    EndpointSelectorAssetPresent = false,
                    EndpointSelectorAssetSha256 = null,
                    SignedPackageAssetState = "absent",
                }),
            ProductionProofWorkflowAction.RecordReceiptIndex => ExactTransition(
                before,
                after,
                before with { ReceiptIndexRecorded = true }),
            ProductionProofWorkflowAction.Seal => ExactTransition(
                before,
                after,
                before with
                {
                    Sealed = true,
                    SealPassed = !before.Aborted &&
                        !before.FailureRecorded &&
                        before.InstallWindowStarted &&
                        before.InstallWindowCompleted &&
                        before.TrialIndex == TrialMatrix.All.Count &&
                        before.ReceiptIndexRecorded,
                    ForwardAllowed = false,
                    RestorationRequired = false,
                }),

            ProductionProofWorkflowAction.CreateTestCertificate =>
                ForwardMutationRoundTrip(
                before,
                after,
                ProductionProofWorkflowPhase.CertificateStarted,
                ProductionProofWorkflowPhase.SignedAssetsStarted,
                CreateTestCertificate),
            ProductionProofWorkflowAction.ReconcileStartedTestCertificate =>
                ForwardMutationCompleted(
                before,
                after,
                ProductionProofWorkflowPhase.CertificateCompleted,
                ProductionProofWorkflowPhase.SignedAssetsStarted,
                CreateTestCertificate),
            ProductionProofWorkflowAction.CreateSignedAssets =>
                ForwardMutationRoundTrip(
                before,
                after,
                ProductionProofWorkflowPhase.SignedAssetsStarted,
                ProductionProofWorkflowPhase.SignedAssetsReceipt,
                CreateSignedAssets,
                signedPackageStateAfter: "present"),
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets =>
                ForwardMutationCompleted(
                before,
                after,
                ProductionProofWorkflowPhase.SignedAssetsCompleted,
                ProductionProofWorkflowPhase.SignedAssetsReceipt,
                CreateSignedAssets,
                signedPackageStateAfter: "present"),
            ProductionProofWorkflowAction.RecordSignedAssets => ForwardPhase(
                before,
                after,
                ProductionProofWorkflowPhase.SignedAssetsReceipt,
                ProductionProofWorkflowPhase.PreSecurityReadback),
            ProductionProofWorkflowAction.ReadPreSecurityBaseline => ForwardPhase(
                before,
                after,
                ProductionProofWorkflowPhase.PreSecurityReadback,
                ProductionProofWorkflowPhase.BitLockerStarted),
            ProductionProofWorkflowAction.SuspendBitLocker =>
                ForwardMutationRoundTrip(
                before,
                after,
                ProductionProofWorkflowPhase.BitLockerStarted,
                ProductionProofWorkflowPhase.BitLockerSuspendedReadback,
                SuspendBitLocker),
            ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension =>
                ForwardMutationCompleted(
                before,
                after,
                ProductionProofWorkflowPhase.BitLockerCompleted,
                ProductionProofWorkflowPhase.BitLockerSuspendedReadback,
                SuspendBitLocker),
            ProductionProofWorkflowAction.ReadBitLockerSuspended => ForwardPhase(
                before,
                after,
                ProductionProofWorkflowPhase.BitLockerSuspendedReadback,
                ProductionProofWorkflowPhase.SecureBootStarted),
            ProductionProofWorkflowAction.RequestSecureBootDisable => ForwardMutationStarted(
                before,
                after,
                ProductionProofWorkflowPhase.SecureBootStarted,
                ProductionProofWorkflowPhase.SecureBootCompleted,
                DisableSecureBoot),
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable =>
                ForwardMutationCompleted(
                before,
                after,
                ProductionProofWorkflowPhase.SecureBootCompleted,
                ProductionProofWorkflowPhase.SecureBootOffReadback,
                DisableSecureBoot),
            ProductionProofWorkflowAction.ReadSecureBootDisabled => ForwardPhase(
                before,
                after,
                ProductionProofWorkflowPhase.SecureBootOffReadback,
                ProductionProofWorkflowPhase.TestSigningStarted),
            ProductionProofWorkflowAction.EnableTestSigning => ForwardMutationStarted(
                before,
                after,
                ProductionProofWorkflowPhase.TestSigningStarted,
                ProductionProofWorkflowPhase.TestSigningCompleted,
                EnableTestSigning),
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable =>
                ForwardMutationCompleted(
                before,
                after,
                ProductionProofWorkflowPhase.TestSigningCompleted,
                ProductionProofWorkflowPhase.TestSigningOnReadback,
                EnableTestSigning),
            ProductionProofWorkflowAction.ReadTestSigningEnabled => ForwardPhase(
                before,
                after,
                ProductionProofWorkflowPhase.TestSigningOnReadback,
                ProductionProofWorkflowPhase.InstallWindowStart),
            ProductionProofWorkflowAction.RunInstallWindow =>
                InstallWindowTransition(before, after),
            ProductionProofWorkflowAction.RunOneTrial => TrialTransition(before, after),

            ProductionProofWorkflowAction.End or
            ProductionProofWorkflowAction.FailClosed or
            ProductionProofWorkflowAction.RecordFailureAbort or
            ProductionProofWorkflowAction.RecordAssetInvariantAbort or
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort or
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort => false,
            _ => false,
        };
    }

    private static bool IsJournalOnlyAbortAction(
        ProductionProofWorkflowAction action) => action is
        ProductionProofWorkflowAction.RecordFailureAbort or
        ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort or
        ProductionProofWorkflowAction.RecordInterruptedTrialAbort;

    private static bool FailurePostcondition(
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        if (action is
            ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback or
            ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback or
            ProductionProofWorkflowAction.ReconcilePendingCertificateRollback or
            ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback)
        {
            return OrdinaryRollbackAmbiguityPostcondition(action, before, after);
        }

        if (action == ProductionProofWorkflowAction.RecordAssetInvariantAbort)
        {
            return AssetInvariantFailurePostcondition(before, after);
        }

        bool exactAbort = action is ProductionProofWorkflowAction.RecordFailureAbort or
            ProductionProofWorkflowAction.RecordInterruptedInstallWindowAbort or
            ProductionProofWorkflowAction.RecordInterruptedTrialAbort;
        if (exactAbort)
        {
            RecoverySnapshot expected = before with
            {
                Phase = nameof(ProductionProofWorkflowPhase.Rollback),
                ForwardAllowed = false,
                RestorationRequired = true,
                Aborted = true,
            };
            return !before.Aborted &&
                Select(before).Action == action &&
                ExactTransition(before, after, expected);
        }

        // A hard evidence or mutation failure may have made a bounded partial
        // selector durable, but it may not advance a completed trial or emit any
        // final evidence. The next replay can only append the single abort or
        // select rollback; the failed top-level action is never retried.
        return !SameDispatchState(before, after) &&
               FailureImmutableFieldsAllowed(action, before, after) &&
               (after.FailureRecorded || after.Aborted ||
                string.Equals(
                    after.Phase,
                    nameof(ProductionProofWorkflowPhase.Rollback),
                    StringComparison.Ordinal)) &&
               after.TrialIndex == before.TrialIndex &&
               !after.FinalRestorationRecorded &&
               !after.ReceiptIndexRecorded &&
               !after.Sealed;
    }

    private static bool OrdinaryRollbackAmbiguityPostcondition(
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        (string forward, string inverse) = action switch
        {
            ProductionProofWorkflowAction.ReconcilePendingRootDeviceRollback =>
                (CreateRootDevice, "remove-root-device"),
            ProductionProofWorkflowAction.ReconcilePendingDriverPackageRollback =>
                (InstallDriverPackage, "delete-driver-package"),
            ProductionProofWorkflowAction.ReconcilePendingCertificateRollback =>
                (CreateTestCertificate, "remove-test-certificate"),
            ProductionProofWorkflowAction.ReconcilePendingSignedAssetsRollback =>
                (CreateSignedAssets, "remove-signed-assets"),
            _ => throw new InvalidOperationException(),
        };

        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal) ||
            before.RequiredSecurityReadbacks.Count != 0 ||
            before.PendingRollbackAttempts.Count == 0 ||
            !string.Equals(
                before.PendingRollbackAttempts[0],
                inverse,
                StringComparison.Ordinal) ||
            !string.Equals(
                before.PendingRollbackInverse,
                inverse,
                StringComparison.Ordinal) ||
            !TryGetMutation(before.Mutations, forward, out RecoveryMutationSnapshot prior) ||
            !prior.Active ||
            !prior.SelectorPresent ||
            !IsSha256(prior.SelectorSha256) ||
            !prior.RollbackAttempted ||
            !prior.RollbackAttemptPending)
        {
            return false;
        }

        IReadOnlyList<string> remainingAttempts = Array.AsReadOnly(
            before.PendingRollbackAttempts.Skip(1).ToArray());
        IReadOnlyList<RecoveryMutationSnapshot> expectedMutations = UpdateMutation(
            before.Mutations,
            forward,
            mutation => mutation with { RollbackAttemptPending = false });
        RecoverySnapshot expected = before with
        {
            FailureRecorded = true,
            PendingRollbackInverse = remainingAttempts.FirstOrDefault(),
            PendingRollbackAttempts = remainingAttempts,
            Mutations = expectedMutations,
        };
        return ExactTransition(before, after, expected);
    }

    private static bool AssetInvariantFailurePostcondition(
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        string? incomplete = IncompleteMutationForPhase(before.Phase);
        if (incomplete is null)
        {
            RecoverySnapshot expectedAbort = before with
            {
                Phase = nameof(ProductionProofWorkflowPhase.Rollback),
                ForwardAllowed = false,
                RestorationRequired = true,
                Aborted = true,
            };
            return !before.Aborted &&
                !before.FailureRecorded &&
                ExactTransition(before, after, expectedAbort);
        }

        if (!TryGetMutation(
                before.Mutations,
                incomplete,
                out RecoveryMutationSnapshot prior) ||
            !TryGetMutation(
                after.Mutations,
                incomplete,
                out RecoveryMutationSnapshot completed) ||
            !prior.Active ||
            prior.SelectorPresent ||
            prior.SelectorSha256 is not null ||
            !completed.Active ||
            !completed.SelectorPresent ||
            !IsSha256(completed.SelectorSha256) ||
            completed.RollbackAttempted != prior.RollbackAttempted ||
            completed.RollbackAttemptPending != prior.RollbackAttemptPending)
        {
            return false;
        }

        IReadOnlyList<RecoveryMutationSnapshot> expectedMutations = UpdateMutation(
            before.Mutations,
            incomplete,
            _ => completed);
        RecoverySnapshot expectedFailure = before with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Rollback),
            ForwardAllowed = false,
            RestorationRequired = true,
            FailureRecorded = true,
            Mutations = expectedMutations,
        };
        return !before.Aborted &&
            !before.FailureRecorded &&
            !after.Aborted &&
            ExactTransition(before, after, expectedFailure);
    }

    private static bool FailureImmutableFieldsAllowed(
        ProductionProofWorkflowAction action,
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        if (before.DigestKeyAssetPresent != after.DigestKeyAssetPresent ||
            !string.Equals(
                before.DigestKeyAssetState,
                after.DigestKeyAssetState,
                StringComparison.Ordinal))
        {
            return false;
        }

        bool installAction = action == ProductionProofWorkflowAction.RunInstallWindow;
        if (!installAction &&
            (before.EndpointSelectorAssetPresent != after.EndpointSelectorAssetPresent ||
             !string.Equals(
                 before.EndpointSelectorAssetSha256,
                 after.EndpointSelectorAssetSha256,
                 StringComparison.Ordinal) ||
             !string.Equals(
                 before.JournalEndpointSelectorSha256,
                 after.JournalEndpointSelectorSha256,
                 StringComparison.Ordinal)))
        {
            return false;
        }

        bool signedAssetAction = action is
            ProductionProofWorkflowAction.CreateSignedAssets or
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets or
            ProductionProofWorkflowAction.RollbackSignedAssets;
        if (!signedAssetAction &&
            !string.Equals(
                before.SignedPackageAssetState,
                after.SignedPackageAssetState,
                StringComparison.Ordinal))
        {
            return false;
        }

        HashSet<string> allowedMutationIds = FailureMutableForwardIds(action);
        for (int index = 0; index < before.Mutations.Count; index++)
        {
            RecoveryMutationSnapshot prior = before.Mutations[index];
            RecoveryMutationSnapshot current = after.Mutations[index];
            if (!allowedMutationIds.Contains(prior.ForwardId) && prior != current)
            {
                return false;
            }
        }
        return true;
    }

    private static HashSet<string> FailureMutableForwardIds(
        ProductionProofWorkflowAction action)
    {
        string[] ids = action switch
        {
            ProductionProofWorkflowAction.CreateTestCertificate or
            ProductionProofWorkflowAction.ReconcileStartedTestCertificate or
            ProductionProofWorkflowAction.RollbackCertificate => [CreateTestCertificate],
            ProductionProofWorkflowAction.CreateSignedAssets or
            ProductionProofWorkflowAction.ReconcileStartedSignedAssets or
            ProductionProofWorkflowAction.RollbackSignedAssets => [CreateSignedAssets],
            ProductionProofWorkflowAction.SuspendBitLocker or
            ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension or
            ProductionProofWorkflowAction.RollbackBitLocker => [SuspendBitLocker],
            ProductionProofWorkflowAction.RequestSecureBootDisable or
            ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable or
            ProductionProofWorkflowAction.RollbackSecureBoot => [DisableSecureBoot],
            ProductionProofWorkflowAction.EnableTestSigning or
            ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable or
            ProductionProofWorkflowAction.RollbackTestSigning => [EnableTestSigning],
            ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot =>
                [EnableTestSigning, DisableSecureBoot],
            ProductionProofWorkflowAction.RunInstallWindow =>
                [CreateRootDevice, InstallDriverPackage],
            ProductionProofWorkflowAction.RollbackRootDevice => [CreateRootDevice],
            ProductionProofWorkflowAction.RollbackDriverPackage => [InstallDriverPackage],
            _ => [],
        };
        return ids.ToHashSet(StringComparer.Ordinal);
    }

    internal static string? IncompleteMutationForPhase(string phase) => phase switch
    {
        nameof(ProductionProofWorkflowPhase.CertificateCompleted) =>
            CreateTestCertificate,
        nameof(ProductionProofWorkflowPhase.SignedAssetsCompleted) =>
            CreateSignedAssets,
        nameof(ProductionProofWorkflowPhase.BitLockerCompleted) =>
            SuspendBitLocker,
        nameof(ProductionProofWorkflowPhase.SecureBootCompleted) =>
            DisableSecureBoot,
        nameof(ProductionProofWorkflowPhase.TestSigningCompleted) =>
            EnableTestSigning,
        _ => null,
    };

    private static bool ForwardMutationStarted(
        RecoverySnapshot before,
        RecoverySnapshot after,
        ProductionProofWorkflowPhase beforePhase,
        ProductionProofWorkflowPhase afterPhase,
        string forwardId,
        string? signedPackageStateAfter = null)
    {
        if (!string.Equals(before.Phase, beforePhase.ToString(), StringComparison.Ordinal) ||
            before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal))
        {
            return false;
        }

        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        if (prior.Active || prior.SelectorPresent || prior.SelectorSha256 is not null ||
            prior.RollbackAttempted || prior.RollbackAttemptPending)
        {
            return false;
        }

        IReadOnlyList<string> active = CanonicalActive(
            before.ActiveMutationIds.Append(forwardId));
        IReadOnlyList<RecoveryMutationSnapshot> mutations = UpdateMutation(
            before.Mutations,
            forwardId,
            mutation => mutation with { Active = true });
        RecoverySnapshot expected = before with
        {
            Phase = afterPhase.ToString(),
            ForwardAllowed = true,
            RestorationRequired = true,
            ActiveMutationIds = active,
            SignedPackageAssetState = signedPackageStateAfter ??
                before.SignedPackageAssetState,
            Mutations = mutations,
            PendingRollbackOrder = CanonicalPendingRollback(active, mutations),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool ForwardMutationRoundTrip(
        RecoverySnapshot before,
        RecoverySnapshot after,
        ProductionProofWorkflowPhase beforePhase,
        ProductionProofWorkflowPhase afterPhase,
        string forwardId,
        string? signedPackageStateAfter = null)
    {
        if (!string.Equals(before.Phase, beforePhase.ToString(), StringComparison.Ordinal) ||
            before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal) ||
            !MutationCompletedFromPristine(before, after, forwardId))
        {
            return false;
        }

        IReadOnlyList<string> active = CanonicalActive(
            before.ActiveMutationIds.Append(forwardId));
        IReadOnlyList<RecoveryMutationSnapshot> mutations = UpdateMutation(
            before.Mutations,
            forwardId,
            _ => GetMutation(after.Mutations, forwardId));
        RecoverySnapshot expected = before with
        {
            Phase = afterPhase.ToString(),
            ForwardAllowed = true,
            RestorationRequired = true,
            ActiveMutationIds = active,
            SignedPackageAssetState = signedPackageStateAfter ??
                before.SignedPackageAssetState,
            Mutations = mutations,
            PendingRollbackOrder = CanonicalPendingRollback(active, mutations),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool ForwardMutationCompleted(
        RecoverySnapshot before,
        RecoverySnapshot after,
        ProductionProofWorkflowPhase beforePhase,
        ProductionProofWorkflowPhase afterPhase,
        string forwardId,
        string? signedPackageStateAfter = null)
    {
        if (!string.Equals(before.Phase, beforePhase.ToString(), StringComparison.Ordinal) ||
            !TryGetMutation(before.Mutations, forwardId, out RecoveryMutationSnapshot prior) ||
            !TryGetMutation(after.Mutations, forwardId, out RecoveryMutationSnapshot completed) ||
            !prior.Active || prior.SelectorPresent || prior.SelectorSha256 is not null ||
            !completed.Active || !completed.SelectorPresent ||
            !IsSha256(completed.SelectorSha256) ||
            completed.RollbackAttempted != prior.RollbackAttempted ||
            completed.RollbackAttemptPending != prior.RollbackAttemptPending)
        {
            return false;
        }

        IReadOnlyList<RecoveryMutationSnapshot> expectedMutations = UpdateMutation(
            before.Mutations,
            forwardId,
            _ => completed);
        RecoverySnapshot expected = before with
        {
            Phase = afterPhase.ToString(),
            ForwardAllowed = true,
            RestorationRequired = true,
            SignedPackageAssetState = signedPackageStateAfter ??
                before.SignedPackageAssetState,
            Mutations = expectedMutations,
        };
        return ExactTransition(before, after, expected);
    }

    private static bool ForwardPhase(
        RecoverySnapshot before,
        RecoverySnapshot after,
        ProductionProofWorkflowPhase beforePhase,
        ProductionProofWorkflowPhase afterPhase)
    {
        if (!string.Equals(before.Phase, beforePhase.ToString(), StringComparison.Ordinal))
        {
            return false;
        }

        RecoverySnapshot expected = before with
        {
            Phase = afterPhase.ToString(),
            ForwardAllowed = true,
            RestorationRequired = before.ActiveMutationIds.Count != 0,
        };
        return ExactTransition(before, after, expected);
    }

    private static bool InstallWindowTransition(
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.InstallWindowStart),
                StringComparison.Ordinal) ||
            before.InstallWindowStarted ||
            before.InstallWindowCompleted ||
            before.TrialIndex != 0 ||
            before.TrialStep != 0 ||
            before.ActiveMutationIds.Contains(CreateRootDevice, StringComparer.Ordinal) ||
            before.ActiveMutationIds.Contains(InstallDriverPackage, StringComparer.Ordinal) ||
            before.EndpointSelectorAssetPresent ||
            before.EndpointSelectorAssetSha256 is not null ||
            before.JournalEndpointSelectorSha256 is not null)
        {
            return false;
        }

        IReadOnlyList<string> active = CanonicalActive(
            before.ActiveMutationIds.Append(CreateRootDevice).Append(InstallDriverPackage));
        if (!MutationCompletedFromPristine(before, after, CreateRootDevice) ||
            !MutationCompletedFromPristine(before, after, InstallDriverPackage))
        {
            return false;
        }

        IReadOnlyList<RecoveryMutationSnapshot> mutations = UpdateMutation(
            UpdateMutation(
                before.Mutations,
                CreateRootDevice,
                _ => GetMutation(after.Mutations, CreateRootDevice)),
            InstallDriverPackage,
            _ => GetMutation(after.Mutations, InstallDriverPackage));
        RecoverySnapshot expected = before with
        {
            Phase = nameof(ProductionProofWorkflowPhase.Trials),
            ForwardAllowed = true,
            RestorationRequired = true,
            InstallWindowStarted = true,
            InstallWindowCompleted = true,
            EndpointSelectorAssetPresent = true,
            EndpointSelectorAssetSha256 = after.EndpointSelectorAssetSha256,
            JournalEndpointSelectorSha256 = after.JournalEndpointSelectorSha256,
            ActiveMutationIds = active,
            Mutations = mutations,
            PendingRollbackOrder = CanonicalPendingRollback(active, mutations),
        };
        return after.EndpointSelectorAssetPresent &&
               IsSha256(after.EndpointSelectorAssetSha256) &&
               IsSha256(after.JournalEndpointSelectorSha256) &&
               ExactTransition(before, after, expected);
    }

    private static bool TrialTransition(
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.Trials),
                StringComparison.Ordinal) ||
            !before.InstallWindowStarted ||
            !before.InstallWindowCompleted ||
            before.TrialStep != 0 ||
            before.TrialIndex < 0 ||
            before.TrialIndex >= TrialMatrix.All.Count)
        {
            return false;
        }

        int trialIndex = before.TrialIndex + 1;
        bool complete = trialIndex == TrialMatrix.All.Count;
        RecoverySnapshot expected = before with
        {
            Phase = complete
                ? nameof(ProductionProofWorkflowPhase.Rollback)
                : nameof(ProductionProofWorkflowPhase.Trials),
            ForwardAllowed = !complete,
            RestorationRequired = complete || before.ActiveMutationIds.Count != 0,
            TrialIndex = trialIndex,
            TrialStep = 0,
        };
        return ExactTransition(before, after, expected);
    }

    private static bool RequiredSecurityReadbackTransition(
        RecoverySnapshot before,
        RecoverySnapshot after,
        string expectedReadback,
        string forwardId)
    {
        if (before.RequiredSecurityReadbacks.Count == 0 ||
            !string.Equals(
                before.RequiredSecurityReadbacks[0],
                expectedReadback,
                StringComparison.Ordinal) ||
            !before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal))
        {
            return false;
        }

        IReadOnlyList<string> required = Array.AsReadOnly(
            before.RequiredSecurityReadbacks.Skip(1).ToArray());
        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        if (!prior.Active || !prior.SelectorPresent || !IsSha256(prior.SelectorSha256) ||
            !prior.RollbackAttempted || prior.RollbackAttemptPending)
        {
            return false;
        }
        IReadOnlyList<string> active = CanonicalActive(
            before.ActiveMutationIds.Where(value =>
                !string.Equals(value, forwardId, StringComparison.Ordinal)));
        RecoverySnapshot expected = before with
        {
            RequiredSecurityReadback = required.FirstOrDefault(),
            RequiredSecurityReadbacks = required,
            ActiveMutationIds = active,
            RestorationRequired = true,
            Mutations = UpdateMutation(
                before.Mutations,
                forwardId,
                mutation => mutation with { Active = false }),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool PendingSecurityAttemptTransition(
        RecoverySnapshot before,
        RecoverySnapshot after,
        string expectedInverse,
        string forwardId)
    {
        if (before.PendingRollbackAttempts.Count == 0 ||
            !string.Equals(
                before.PendingRollbackAttempts[0],
                expectedInverse,
                StringComparison.Ordinal) ||
            !before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal))
        {
            return false;
        }

        IReadOnlyList<string> attempts = Array.AsReadOnly(
            before.PendingRollbackAttempts.Skip(1).ToArray());
        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        if (!prior.Active || !prior.SelectorPresent || !IsSha256(prior.SelectorSha256) ||
            !prior.RollbackAttempted || !prior.RollbackAttemptPending)
        {
            return false;
        }
        IReadOnlyList<string> active = CanonicalActive(
            before.ActiveMutationIds.Where(value =>
                !string.Equals(value, forwardId, StringComparison.Ordinal)));
        RecoverySnapshot expected = before with
        {
            PendingRollbackInverse = attempts.FirstOrDefault(),
            PendingRollbackAttempts = attempts,
            ActiveMutationIds = active,
            RestorationRequired = true,
            Mutations = UpdateMutation(
                before.Mutations,
                forwardId,
                mutation => mutation with
                {
                    Active = false,
                    RollbackAttemptPending = false,
                }),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool RollbackTransition(
        RecoverySnapshot before,
        RecoverySnapshot after,
        string inverseId,
        string forwardId,
        string? requiredReadback)
    {
        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal) ||
            before.PendingRollbackOrder.Count == 0 ||
            !string.Equals(before.PendingRollbackOrder[0], inverseId, StringComparison.Ordinal) ||
            before.PendingRollbackAttempts.Count != 0 ||
            before.RequiredSecurityReadbacks.Count != 0 ||
            !before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal))
        {
            return false;
        }

        IReadOnlyList<string> pendingOrder = Array.AsReadOnly(
            before.PendingRollbackOrder.Skip(1).ToArray());
        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        if (!prior.Active || !prior.SelectorPresent || !IsSha256(prior.SelectorSha256) ||
            prior.RollbackAttempted || prior.RollbackAttemptPending)
        {
            return false;
        }
        IReadOnlyList<string> required = requiredReadback is null
            ? Array.AsReadOnly(Array.Empty<string>())
            : Array.AsReadOnly(new[] { requiredReadback });
        IReadOnlyList<string> active = requiredReadback is null
            ? CanonicalActive(before.ActiveMutationIds.Where(value =>
                !string.Equals(value, forwardId, StringComparison.Ordinal)))
            : CanonicalActive(before.ActiveMutationIds);
        RecoverySnapshot expected = before with
        {
            RequiredSecurityReadback = required.FirstOrDefault(),
            RequiredSecurityReadbacks = required,
            ActiveMutationIds = active,
            PendingRollbackOrder = pendingOrder,
            RestorationRequired = true,
            SignedPackageAssetState = string.Equals(
                forwardId,
                CreateSignedAssets,
                StringComparison.Ordinal)
                    ? "absent"
                    : before.SignedPackageAssetState,
            Mutations = UpdateMutation(
                before.Mutations,
                forwardId,
                mutation => mutation with
                {
                    Active = requiredReadback is not null,
                    RollbackAttempted = true,
                    RollbackAttemptPending = false,
                }),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool SecurityRollbackAttemptStartedTransition(
        RecoverySnapshot before,
        RecoverySnapshot after,
        string inverseId,
        string forwardId)
    {
        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal) ||
            before.PendingRollbackOrder.Count == 0 ||
            !string.Equals(
                before.PendingRollbackOrder[0],
                inverseId,
                StringComparison.Ordinal) ||
            before.PendingRollbackAttempts.Count != 0 ||
            before.RequiredSecurityReadbacks.Count != 0 ||
            !before.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal))
        {
            return false;
        }

        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        if (!prior.Active || !prior.SelectorPresent || !IsSha256(prior.SelectorSha256) ||
            prior.RollbackAttempted || prior.RollbackAttemptPending)
        {
            return false;
        }
        RecoverySnapshot expected = before with
        {
            PendingRollbackInverse = inverseId,
            PendingRollbackAttempts = Array.AsReadOnly(new[] { inverseId }),
            PendingRollbackOrder = Array.AsReadOnly(
                before.PendingRollbackOrder.Skip(1).ToArray()),
            Mutations = UpdateMutation(
                before.Mutations,
                forwardId,
                mutation => mutation with
                {
                    RollbackAttempted = true,
                    RollbackAttemptPending = true,
                }),
        };
        return ExactTransition(before, after, expected);
    }

    private static bool GroupedTestSigningSecureBootRollbackTransition(
        RecoverySnapshot before,
        RecoverySnapshot after)
    {
        string[] expectedAttempts = ["restore-testsigning", "enable-secure-boot"];
        if (!string.Equals(
                before.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal) ||
            before.RequiredSecurityReadbacks.Count != 0 ||
            before.PendingRollbackAttempts.Count != 0 ||
            before.PendingRollbackOrder.Count < expectedAttempts.Length ||
            !before.PendingRollbackOrder.Take(expectedAttempts.Length).SequenceEqual(
                expectedAttempts,
                StringComparer.Ordinal) ||
            !before.ActiveMutationIds.Contains(EnableTestSigning, StringComparer.Ordinal) ||
            !before.ActiveMutationIds.Contains(DisableSecureBoot, StringComparer.Ordinal))
        {
            return false;
        }

        RecoveryMutationSnapshot testSigning = GetMutation(
            before.Mutations,
            EnableTestSigning);
        RecoveryMutationSnapshot secureBoot = GetMutation(
            before.Mutations,
            DisableSecureBoot);
        if (new[] { testSigning, secureBoot }.Any(mutation =>
                !mutation.Active ||
                !mutation.SelectorPresent ||
                !IsSha256(mutation.SelectorSha256) ||
                mutation.RollbackAttempted ||
                mutation.RollbackAttemptPending))
        {
            return false;
        }

        IReadOnlyList<RecoveryMutationSnapshot> mutations = UpdateMutation(
            UpdateMutation(
                before.Mutations,
                EnableTestSigning,
                mutation => mutation with
                {
                    RollbackAttempted = true,
                    RollbackAttemptPending = false,
                }),
            DisableSecureBoot,
            mutation => mutation with
            {
                RollbackAttempted = true,
                RollbackAttemptPending = true,
            });
        RecoverySnapshot expected = before with
        {
            RequiredSecurityReadback = "testsigning-restored",
            RequiredSecurityReadbacks = Array.AsReadOnly(
                new[] { "testsigning-restored" }),
            PendingRollbackInverse = expectedAttempts[1],
            PendingRollbackAttempts = Array.AsReadOnly(
                new[] { expectedAttempts[1] }),
            PendingRollbackOrder = Array.AsReadOnly(
                before.PendingRollbackOrder.Skip(expectedAttempts.Length).ToArray()),
            Mutations = mutations,
        };
        return ExactTransition(before, after, expected);
    }

    private static IReadOnlyList<string> CanonicalActive(IEnumerable<string> values)
    {
        HashSet<string> active = values.ToHashSet(StringComparer.Ordinal);
        return Array.AsReadOnly(FixedForwardIds.Where(active.Contains).ToArray());
    }

    private static IReadOnlyList<string> CanonicalPendingRollback(
        IReadOnlyList<string> active,
        IReadOnlyList<RecoveryMutationSnapshot> mutations) => Array.AsReadOnly(
        FixedRollbackOrder.Where(inverse =>
        {
            string forward = FixedMutationPairs.Single(pair =>
                string.Equals(pair.Inverse, inverse, StringComparison.Ordinal)).Forward;
            return active.Contains(forward, StringComparer.Ordinal) &&
                   !GetMutation(mutations, forward).RollbackAttempted;
        }).ToArray());

    private static bool MutationCompletedFromPristine(
        RecoverySnapshot before,
        RecoverySnapshot after,
        string forwardId)
    {
        RecoveryMutationSnapshot prior = GetMutation(before.Mutations, forwardId);
        RecoveryMutationSnapshot completed = GetMutation(after.Mutations, forwardId);
        return !prior.Active &&
               !prior.SelectorPresent &&
               prior.SelectorSha256 is null &&
               !prior.RollbackAttempted &&
               !prior.RollbackAttemptPending &&
               completed.Active &&
               completed.SelectorPresent &&
               IsSha256(completed.SelectorSha256) &&
               !completed.RollbackAttempted &&
               !completed.RollbackAttemptPending;
    }

    private static RecoveryMutationSnapshot GetMutation(
        IReadOnlyList<RecoveryMutationSnapshot> mutations,
        string forwardId) =>
        mutations.Single(mutation => string.Equals(
            mutation.ForwardId,
            forwardId,
            StringComparison.Ordinal));

    private static bool TryGetMutation(
        IReadOnlyList<RecoveryMutationSnapshot> mutations,
        string forwardId,
        out RecoveryMutationSnapshot mutation)
    {
        mutation = mutations.SingleOrDefault(value => string.Equals(
            value.ForwardId,
            forwardId,
            StringComparison.Ordinal))!;
        return mutation is not null;
    }

    private static IReadOnlyList<RecoveryMutationSnapshot> UpdateMutation(
        IReadOnlyList<RecoveryMutationSnapshot> mutations,
        string forwardId,
        Func<RecoveryMutationSnapshot, RecoveryMutationSnapshot> update)
    {
        ArgumentNullException.ThrowIfNull(update);
        var found = false;
        RecoveryMutationSnapshot[] result = mutations.Select(mutation =>
        {
            if (!string.Equals(mutation.ForwardId, forwardId, StringComparison.Ordinal))
            {
                return mutation;
            }

            if (found)
            {
                throw new InvalidOperationException();
            }
            found = true;
            return update(mutation);
        }).ToArray();
        if (!found)
        {
            throw new InvalidOperationException();
        }
        return Array.AsReadOnly(result);
    }

    private static bool MutationsEqual(
        IReadOnlyList<RecoveryMutationSnapshot> left,
        IReadOnlyList<RecoveryMutationSnapshot> right) =>
        left.Count == right.Count &&
        left.Zip(right).All(static pair => pair.First == pair.Second);

    private static bool HasExactMutationShape(RecoverySnapshot snapshot)
    {
        if (snapshot.Mutations.Count != FixedMutationPairs.Length)
        {
            return false;
        }

        for (int index = 0; index < FixedMutationPairs.Length; index++)
        {
            (string forward, string inverse) = FixedMutationPairs[index];
            RecoveryMutationSnapshot mutation = snapshot.Mutations[index];
            if (!string.Equals(mutation.ForwardId, forward, StringComparison.Ordinal) ||
                !string.Equals(mutation.InverseId, inverse, StringComparison.Ordinal) ||
                mutation.Active != snapshot.ActiveMutationIds.Contains(
                    forward,
                    StringComparer.Ordinal) ||
                mutation.SelectorPresent != (mutation.SelectorSha256 is not null) ||
                (mutation.SelectorSha256 is not null &&
                 !IsSha256(mutation.SelectorSha256)) ||
                mutation.RollbackAttemptPending !=
                    snapshot.PendingRollbackAttempts.Contains(inverse, StringComparer.Ordinal) ||
                (mutation.RollbackAttemptPending && !mutation.RollbackAttempted) ||
                (mutation.RollbackAttempted &&
                 snapshot.PendingRollbackOrder.Contains(inverse, StringComparer.Ordinal)))
            {
                return false;
            }
        }

        return snapshot.ActiveMutationIds.SequenceEqual(
                   snapshot.Mutations.Where(static mutation => mutation.Active)
                       .Select(static mutation => mutation.ForwardId),
                   StringComparer.Ordinal) &&
               snapshot.PendingRollbackOrder.SequenceEqual(
                   CanonicalPendingRollback(
                       snapshot.ActiveMutationIds,
                       snapshot.Mutations),
                   StringComparer.Ordinal);
    }

    private static bool IsSha256(string? value) =>
        value is { Length: 64 } && value.All(static character =>
            character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool ExactTransition(
        RecoverySnapshot before,
        RecoverySnapshot after,
        RecoverySnapshot expected) =>
        !SameDispatchState(before, after) && SameDispatchState(expected, after);

    private static bool SameDispatchState(
        RecoverySnapshot left,
        RecoverySnapshot right) =>
        string.Equals(left.Phase, right.Phase, StringComparison.Ordinal) &&
        left.ForwardAllowed == right.ForwardAllowed &&
        left.RestorationRequired == right.RestorationRequired &&
        left.Aborted == right.Aborted &&
        left.FailureRecorded == right.FailureRecorded &&
        left.FinalRestorationRecorded == right.FinalRestorationRecorded &&
        left.ReceiptIndexRecorded == right.ReceiptIndexRecorded &&
        left.Sealed == right.Sealed &&
        left.SealPassed == right.SealPassed &&
        left.TrialIndex == right.TrialIndex &&
        left.TrialStep == right.TrialStep &&
        left.DigestKeyAssetPresent == right.DigestKeyAssetPresent &&
        string.Equals(
            left.DigestKeyAssetState,
            right.DigestKeyAssetState,
            StringComparison.Ordinal) &&
        left.EndpointSelectorAssetPresent == right.EndpointSelectorAssetPresent &&
        string.Equals(
            left.EndpointSelectorAssetSha256,
            right.EndpointSelectorAssetSha256,
            StringComparison.Ordinal) &&
        string.Equals(
            left.JournalEndpointSelectorSha256,
            right.JournalEndpointSelectorSha256,
            StringComparison.Ordinal) &&
        string.Equals(
            left.SignedPackageAssetState,
            right.SignedPackageAssetState,
            StringComparison.Ordinal) &&
        string.Equals(
            left.RequiredSecurityReadback,
            right.RequiredSecurityReadback,
            StringComparison.Ordinal) &&
        string.Equals(
            left.PendingRollbackInverse,
            right.PendingRollbackInverse,
            StringComparison.Ordinal) &&
        left.RequiredSecurityReadbacks.SequenceEqual(
            right.RequiredSecurityReadbacks,
            StringComparer.Ordinal) &&
        left.PendingRollbackAttempts.SequenceEqual(
            right.PendingRollbackAttempts,
            StringComparer.Ordinal) &&
        left.InstallWindowStarted == right.InstallWindowStarted &&
        left.InstallWindowCompleted == right.InstallWindowCompleted &&
        left.ActiveMutationIds.SequenceEqual(
            right.ActiveMutationIds,
            StringComparer.Ordinal) &&
        left.FixedRollbackOrder.SequenceEqual(
            right.FixedRollbackOrder,
            StringComparer.Ordinal) &&
        left.PendingRollbackOrder.SequenceEqual(
            right.PendingRollbackOrder,
            StringComparer.Ordinal) &&
        MutationsEqual(left.Mutations, right.Mutations);

    private static bool ExternalStopWithoutJournalProgress(
        ProductionProofWorkflowAction action,
        ProductionProofExecutionOutcome outcome) =>
        (outcome.Stop == ProductionProofAdvanceStop.PhysicalActionRequired &&
         action is ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable or
             ProductionProofWorkflowAction.VerifyRequiredSecureBootRestoration or
             ProductionProofWorkflowAction.ReconcilePendingSecureBootRollback) ||
        (outcome.Stop == ProductionProofAdvanceStop.RebootRequired &&
         action is ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable or
             ProductionProofWorkflowAction.VerifyRequiredTestSigningRestoration or
             ProductionProofWorkflowAction.ReconcilePendingTestSigningRollback) ||
        (outcome.Stop == ProductionProofAdvanceStop.SecurityReadbackRequired &&
         action is ProductionProofWorkflowAction.VerifyRequiredBitLockerRestoration or
             ProductionProofWorkflowAction.ReconcilePendingBitLockerRollback);

    private static ProductionProofDispatchDecision SelectFinalization(
        RecoverySnapshot snapshot)
    {
        if (!snapshot.FinalRestorationRecorded)
        {
            if (!snapshot.Aborted && !snapshot.FailureRecorded &&
                (snapshot.TrialIndex != TrialMatrix.All.Count ||
                 snapshot.TrialStep != 0 ||
                 !snapshot.InstallWindowCompleted))
            {
                return ProductionProofDispatchDecision.FailClosed;
            }

            return Decision(
                ProductionProofWorkflowAction.RecordFinalRestoration,
                snapshot.Phase);
        }

        if (snapshot.Aborted || snapshot.FailureRecorded)
        {
            return snapshot.ReceiptIndexRecorded
                ? ProductionProofDispatchDecision.FailClosed
                : Decision(ProductionProofWorkflowAction.Seal, snapshot.Phase);
        }

        if (snapshot.TrialIndex != TrialMatrix.All.Count ||
            snapshot.TrialStep != 0 ||
            !snapshot.InstallWindowCompleted)
        {
            return ProductionProofDispatchDecision.FailClosed;
        }

        return !snapshot.ReceiptIndexRecorded
            ? Decision(ProductionProofWorkflowAction.RecordReceiptIndex, snapshot.Phase)
            : Decision(ProductionProofWorkflowAction.Seal, snapshot.Phase);
    }

    private static ProductionProofDispatchDecision SelectForward(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase) => phase switch
        {
            ProductionProofWorkflowPhase.CertificateStarted => StartMutation(
                snapshot,
                phase,
                CreateTestCertificate,
                ProductionProofWorkflowAction.CreateTestCertificate),
            ProductionProofWorkflowPhase.CertificateCompleted => ReconcileMutation(
                snapshot,
                phase,
                CreateTestCertificate,
                ProductionProofWorkflowAction.ReconcileStartedTestCertificate),
            ProductionProofWorkflowPhase.SignedAssetsStarted => StartMutation(
                snapshot,
                phase,
                CreateSignedAssets,
                ProductionProofWorkflowAction.CreateSignedAssets),
            ProductionProofWorkflowPhase.SignedAssetsCompleted => ReconcileMutation(
                snapshot,
                phase,
                CreateSignedAssets,
                ProductionProofWorkflowAction.ReconcileStartedSignedAssets),
            ProductionProofWorkflowPhase.SignedAssetsReceipt =>
                Decision(ProductionProofWorkflowAction.RecordSignedAssets, phase),
            ProductionProofWorkflowPhase.PreSecurityReadback =>
                Decision(ProductionProofWorkflowAction.ReadPreSecurityBaseline, phase),
            ProductionProofWorkflowPhase.BitLockerStarted => StartMutation(
                snapshot,
                phase,
                SuspendBitLocker,
                ProductionProofWorkflowAction.SuspendBitLocker),
            ProductionProofWorkflowPhase.BitLockerCompleted => ReconcileMutation(
                snapshot,
                phase,
                SuspendBitLocker,
                ProductionProofWorkflowAction.ReconcileStartedBitLockerSuspension),
            ProductionProofWorkflowPhase.BitLockerSuspendedReadback =>
                Decision(ProductionProofWorkflowAction.ReadBitLockerSuspended, phase),
            ProductionProofWorkflowPhase.SecureBootStarted => StartMutation(
                snapshot,
                phase,
                DisableSecureBoot,
                ProductionProofWorkflowAction.RequestSecureBootDisable),
            ProductionProofWorkflowPhase.SecureBootCompleted => ReconcileMutation(
                snapshot,
                phase,
                DisableSecureBoot,
                ProductionProofWorkflowAction.ReconcileStartedSecureBootDisable),
            ProductionProofWorkflowPhase.SecureBootOffReadback =>
                Decision(ProductionProofWorkflowAction.ReadSecureBootDisabled, phase),
            ProductionProofWorkflowPhase.TestSigningStarted => StartMutation(
                snapshot,
                phase,
                EnableTestSigning,
                ProductionProofWorkflowAction.EnableTestSigning),
            ProductionProofWorkflowPhase.TestSigningCompleted => ReconcileMutation(
                snapshot,
                phase,
                EnableTestSigning,
                ProductionProofWorkflowAction.ReconcileStartedTestSigningEnable),
            ProductionProofWorkflowPhase.TestSigningOnReadback =>
                Decision(ProductionProofWorkflowAction.ReadTestSigningEnabled, phase),
            ProductionProofWorkflowPhase.InstallWindowStart => SelectInstallWindow(
                snapshot,
                phase),
            ProductionProofWorkflowPhase.DeviceStarted or
            ProductionProofWorkflowPhase.DeviceCompleted or
            ProductionProofWorkflowPhase.PackageStarted or
            ProductionProofWorkflowPhase.PackageCompleted or
            ProductionProofWorkflowPhase.InstallSelector or
            ProductionProofWorkflowPhase.ProbeOne or
            ProductionProofWorkflowPhase.ProbeTwo or
            ProductionProofWorkflowPhase.InstallWindowComplete =>
                ProductionProofDispatchDecision.FailClosed,
            ProductionProofWorkflowPhase.Trials => SelectTrial(snapshot, phase),
            ProductionProofWorkflowPhase.Rollback =>
                ProductionProofDispatchDecision.FailClosed,
            _ => ProductionProofDispatchDecision.FailClosed,
        };

    private static ProductionProofDispatchDecision SelectTrial(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase)
    {
        if (!snapshot.InstallWindowStarted || !snapshot.InstallWindowCompleted ||
            snapshot.TrialIndex >= TrialMatrix.All.Count)
        {
            return ProductionProofDispatchDecision.FailClosed;
        }

        // TrialStep 1/2 means the observer or verifier was interrupted. Restarting
        // would create a corrected retry, so the only permitted action is abort.
        return snapshot.TrialStep == 0
            ? Decision(ProductionProofWorkflowAction.RunOneTrial, phase)
            : Decision(ProductionProofWorkflowAction.RecordInterruptedTrialAbort, phase);
    }

    private static ProductionProofDispatchDecision SelectInstallWindow(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase) =>
        !snapshot.InstallWindowStarted &&
        !snapshot.InstallWindowCompleted &&
        snapshot.TrialIndex == 0 &&
        snapshot.TrialStep == 0 &&
        !snapshot.ActiveMutationIds.Contains(CreateRootDevice, StringComparer.Ordinal) &&
        !snapshot.ActiveMutationIds.Contains(InstallDriverPackage, StringComparer.Ordinal)
            ? Decision(ProductionProofWorkflowAction.RunInstallWindow, phase)
            : ProductionProofDispatchDecision.FailClosed;

    private static ProductionProofWorkflowAction SelectTestSigningRollback(
        RecoverySnapshot snapshot)
    {
        if (!snapshot.ActiveMutationIds.Contains(EnableTestSigning, StringComparer.Ordinal))
        {
            return ProductionProofWorkflowAction.FailClosed;
        }

        if (!snapshot.ActiveMutationIds.Contains(DisableSecureBoot, StringComparer.Ordinal))
        {
            return ProductionProofWorkflowAction.RollbackTestSigning;
        }

        return snapshot.PendingRollbackOrder.Count >= 2 &&
               string.Equals(
                   snapshot.PendingRollbackOrder[0],
                   "restore-testsigning",
                   StringComparison.Ordinal) &&
               string.Equals(
                   snapshot.PendingRollbackOrder[1],
                   "enable-secure-boot",
                   StringComparison.Ordinal)
            ? ProductionProofWorkflowAction.RollbackTestSigningAndSecureBoot
            : ProductionProofWorkflowAction.FailClosed;
    }

    private static ProductionProofDispatchDecision StartMutation(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase,
        string forwardId,
        ProductionProofWorkflowAction action) =>
        snapshot.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal)
            ? ProductionProofDispatchDecision.FailClosed
            : Decision(action, phase);

    private static ProductionProofDispatchDecision ReconcileMutation(
        RecoverySnapshot snapshot,
        ProductionProofWorkflowPhase phase,
        string forwardId,
        ProductionProofWorkflowAction action) =>
        snapshot.ActiveMutationIds.Contains(forwardId, StringComparer.Ordinal)
            ? Decision(action, phase)
            : ProductionProofDispatchDecision.FailClosed;

    private static ProductionProofDispatchDecision Decision(
        ProductionProofWorkflowAction action,
        string phase) =>
        action == ProductionProofWorkflowAction.FailClosed ||
        !Enum.TryParse(
            phase,
            ignoreCase: false,
            out ProductionProofWorkflowPhase parsed) ||
        !Enum.IsDefined(parsed)
            ? ProductionProofDispatchDecision.FailClosed
            : new ProductionProofDispatchDecision(action, parsed);

    private static ProductionProofDispatchDecision Decision(
        ProductionProofWorkflowAction action,
        ProductionProofWorkflowPhase phase) => new(action, phase);

    private static bool HasRequiredShape(RecoverySnapshot snapshot)
    {
        bool expectedForwardAllowed = !snapshot.Sealed &&
            !snapshot.Aborted &&
            !snapshot.FailureRecorded &&
            !string.Equals(
                snapshot.Phase,
                nameof(ProductionProofWorkflowPhase.Rollback),
                StringComparison.Ordinal);
        bool expectedRestorationRequired = !snapshot.Sealed &&
            !snapshot.FinalRestorationRecorded &&
            (snapshot.ActiveMutationIds.Count != 0 ||
             snapshot.Aborted ||
             snapshot.FailureRecorded ||
             string.Equals(
                 snapshot.Phase,
                 nameof(ProductionProofWorkflowPhase.Rollback),
                 StringComparison.Ordinal));
        if (snapshot.RequiredSecurityReadbacks is null ||
            snapshot.PendingRollbackAttempts is null ||
            snapshot.ActiveMutationIds is null ||
            snapshot.FixedRollbackOrder is null ||
            snapshot.PendingRollbackOrder is null ||
            snapshot.Mutations is null ||
            snapshot.TrialIndex < 0 ||
            snapshot.TrialIndex > TrialMatrix.All.Count ||
            snapshot.TrialStep < 0 ||
            snapshot.TrialStep > 2 ||
            snapshot.ForwardAllowed != expectedForwardAllowed ||
            snapshot.RestorationRequired != expectedRestorationRequired ||
            (snapshot.TrialIndex == TrialMatrix.All.Count && snapshot.TrialStep != 0) ||
            (snapshot.InstallWindowCompleted && !snapshot.InstallWindowStarted) ||
            !snapshot.FixedRollbackOrder.SequenceEqual(
                FixedRollbackOrder,
                StringComparer.Ordinal) ||
            snapshot.ActiveMutationIds.Any(static value =>
                !FixedForwardIds.Contains(value, StringComparer.Ordinal)) ||
            !IsOrderedSubset(snapshot.PendingRollbackOrder, FixedRollbackOrder) ||
            !IsOrderedSubset(snapshot.PendingRollbackAttempts, FixedRollbackOrder) ||
            snapshot.RequiredSecurityReadbacks.Distinct(StringComparer.Ordinal).Count() !=
                snapshot.RequiredSecurityReadbacks.Count ||
            snapshot.PendingRollbackAttempts.Distinct(StringComparer.Ordinal).Count() !=
                snapshot.PendingRollbackAttempts.Count ||
            !HasExactMutationShape(snapshot) ||
            snapshot.DigestKeyAssetState is not ("absent" or "staging" or "present") ||
            snapshot.DigestKeyAssetPresent !=
                (snapshot.DigestKeyAssetState == "present") ||
            snapshot.EndpointSelectorAssetPresent !=
                (snapshot.EndpointSelectorAssetSha256 is not null) ||
            (snapshot.EndpointSelectorAssetSha256 is not null &&
             !IsSha256(snapshot.EndpointSelectorAssetSha256)) ||
            (snapshot.JournalEndpointSelectorSha256 is not null &&
             !IsSha256(snapshot.JournalEndpointSelectorSha256)) ||
            snapshot.SignedPackageAssetState is not (
                "absent" or "staging" or "present" or "delete-pending") ||
            (snapshot.FinalRestorationRecorded &&
             (snapshot.EndpointSelectorAssetPresent ||
              snapshot.EndpointSelectorAssetSha256 is not null ||
              snapshot.SignedPackageAssetState != "absent" ||
              snapshot.ActiveMutationIds.Count != 0 ||
              snapshot.RequiredSecurityReadbacks.Count != 0 ||
              snapshot.PendingRollbackAttempts.Count != 0)))
        {
            return false;
        }

        string? required = snapshot.RequiredSecurityReadbacks.FirstOrDefault();
        string? pending = snapshot.PendingRollbackAttempts.FirstOrDefault();
        return string.Equals(
                   snapshot.RequiredSecurityReadback,
                   required,
                   StringComparison.Ordinal) &&
               string.Equals(
                   snapshot.PendingRollbackInverse,
                   pending,
                   StringComparison.Ordinal) &&
               snapshot.ActiveMutationIds.Distinct(StringComparer.Ordinal).Count() ==
                   snapshot.ActiveMutationIds.Count &&
               snapshot.PendingRollbackOrder.Distinct(StringComparer.Ordinal).Count() ==
                   snapshot.PendingRollbackOrder.Count;
    }

    private static bool IsOrderedSubset(
        IReadOnlyList<string> values,
        IReadOnlyList<string> fixedOrder)
    {
        var next = 0;
        foreach (string value in values)
        {
            while (next < fixedOrder.Count &&
                   !string.Equals(fixedOrder[next], value, StringComparison.Ordinal))
            {
                next++;
            }
            if (next == fixedOrder.Count)
            {
                return false;
            }
            next++;
        }
        return true;
    }
}

internal sealed class ProductionProofWorkflowDriver : IProofWorkflowDriver
{
    private readonly IProductionProofStepExecutor _executor;

    internal ProductionProofWorkflowDriver(IProductionProofStepExecutor executor)
    {
        _executor = executor ?? throw new ArgumentNullException(nameof(executor));
    }

    internal bool UsesExactExecutor<TExecutor>()
        where TExecutor : IProductionProofStepExecutor =>
        _executor.GetType() == typeof(TExecutor);

    internal bool UsesExactWindowsRootDeviceRollbackPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsRootDeviceRollbackPort();

    internal bool UsesExactWindowsDriverPackageRollbackPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsDriverPackageRollbackPort();

    internal bool UsesExactWindowsCertificateRollbackPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsCertificateRollbackPort();

    internal bool UsesExactWindowsCertificateCreationPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsCertificateCreationPort();

    internal bool UsesExactWindowsSignedAssetsCreationPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsSignedAssetsCreationPort();

    internal bool UsesExactWindowsBitLockerSuspensionPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsBitLockerSuspensionPort();

    internal bool UsesExactWindowsSecurityRestorationPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsSecurityRestorationPort();

    internal bool UsesExactWindowsFinalRestorationPort() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactWindowsFinalRestorationPort();

    internal bool UsesExactProductionInstallWindowSessionFactory() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactProductionInstallWindowSessionFactory();

    internal bool UsesExactProductionTrialSessionFactory() =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactProductionTrialSessionFactory();

    internal bool UsesExactProductionProcessSafetyState(
        IEphemeralProcessSafetyReader processSafetyReader) =>
        _executor is ProductionReceiptStoreStepExecutor receiptExecutor &&
        receiptExecutor.UsesExactProductionProcessSafetyState(processSafetyReader);

    public async ValueTask<WorkflowStepResult> AdvanceAsync(
        ReceiptOperatorFacade receiptAuthority,
        RecoverySnapshot authenticatedSnapshot,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receiptAuthority);
        ArgumentNullException.ThrowIfNull(authenticatedSnapshot);
        cancellationToken.ThrowIfCancellationRequested();

        RecoverySnapshot before;
        try
        {
            // The service snapshot is only a binding check. This fresh protected
            // replay is the sole authority used to select the action.
            before = receiptAuthority.Verify();
        }
        catch (ReceiptException)
        {
            return Failed(OperatorReason.StateUnavailable);
        }

        if (!SameAuthorityBinding(authenticatedSnapshot, before))
        {
            return Failed(OperatorReason.BindingMismatch);
        }

        ProductionProofDispatchDecision decision =
            ProductionProofWorkflowDispatch.Select(before);
        if (decision.Action == ProductionProofWorkflowAction.End)
        {
            return new WorkflowStepResult(
                Succeeded: true,
                OperatorReason.Ok,
                ProductionProofAdvanceStop.StepBoundary);
        }
        if (decision.Action == ProductionProofWorkflowAction.FailClosed)
        {
            return Failed(OperatorReason.StateUnavailable);
        }

        ProductionProofExecutionOutcome outcome;
        try
        {
            // Exactly one fixed top-level action is invoked. RunInstallWindow is
            // the one bounded macro: its executor must keep the same observer and
            // child Job alive while it replays every internal receipt transition
            // through InstallWindowComplete in this invocation.
            outcome = await _executor.ExecuteAsync(
                receiptAuthority,
                decision.Action,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // A production executor must translate an append failure into the
            // explicit AppendFailureNoRetry outcome. An unexpected exception is
            // fail-closed and is never converted into another executor call.
            return Failed(OperatorReason.InternalFailure);
        }

        if (!ProductionProofWorkflowDispatch.IsOutcomeAllowed(decision.Action, outcome))
        {
            return Failed(OperatorReason.InternalFailure);
        }

        RecoverySnapshot after;
        try
        {
            // The executor outcome cannot authorize the next phase. Only this new
            // authenticated replay can do so on a later Advance invocation.
            after = receiptAuthority.Verify();
        }
        catch (ReceiptException)
        {
            return Failed(OperatorReason.StateUnavailable);
        }

        if (!SameAuthorityBinding(before, after))
        {
            return Failed(OperatorReason.BindingMismatch);
        }

        if (!ProductionProofWorkflowDispatch.IsPostconditionAllowed(
                decision.Action,
                before,
                after,
                outcome))
        {
            return Failed(OperatorReason.InternalFailure);
        }

        return new WorkflowStepResult(outcome.Succeeded, outcome.Reason, outcome.Stop);
    }

    private static WorkflowStepResult Failed(OperatorReason reason) => new(
        Succeeded: false,
        reason);

    private static bool SameAuthorityBinding(
        RecoverySnapshot left,
        RecoverySnapshot right) =>
        string.Equals(left.RunId, right.RunId, StringComparison.Ordinal) &&
        string.Equals(
            left.ApprovedPinSetSha256,
            right.ApprovedPinSetSha256,
            StringComparison.Ordinal) &&
        string.Equals(left.ProofPlanSha256, right.ProofPlanSha256, StringComparison.Ordinal) &&
        string.Equals(
            left.PreflightEvidenceSha256,
            right.PreflightEvidenceSha256,
            StringComparison.Ordinal) &&
        string.Equals(left.BaselineSha256, right.BaselineSha256, StringComparison.Ordinal) &&
        string.Equals(
            left.InitialResidueSha256,
            right.InitialResidueSha256,
            StringComparison.Ordinal);

}
