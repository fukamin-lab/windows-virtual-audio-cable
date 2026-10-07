namespace Wvac.FirstSoundGateS2;

// M4 keeps the composition disabled while giving the later adapter only the fixed card vocabulary.
internal enum L0ForwardOperation
{
    SecurityPrepare,
    RebootAfterSecurityPrepare,
    CertificateCreate,
    DriverInstall,
    WvacAudioAdjust,
    FirstSoundTest,
}

internal enum L0RecoveryOperation
{
    WvacAudioRestore,
    DriverUninstall,
    CertificateCleanup,
    SecurityRestore,
    RebootAfterSecurityRestore,
    FinalRestoration,
}

// This is S2 readiness, not Owner approval or authority to execute a real operation.
internal sealed record L0ApprovalReadiness(bool technicalPreflightReady,
    bool ownerRecoveryAccessConfirmed)
{
    internal bool IsReady => technicalPreflightReady && ownerRecoveryAccessConfirmed;
}

// The later First Sound adapter is injected here; M4 provides no LiveAudio or OS implementation.
internal interface IFirstSoundConnection
{
    L0ApprovalReadiness GetApprovalReadiness();
    L0PortExecution ExecuteForward(L0ForwardOperation operation, IL0ExecutionContext? context = null);
    L0PortExecution ExecuteRecovery(L0RecoveryOperation operation);
    L0PortReconciliation ReconcileForward(L0ForwardOperation operation);
    L0PortReconciliation ReconcileRecovery(L0RecoveryOperation operation);
    string CollectFinalRestorationSample();
}
internal interface IWitnessedRecoveryConnection
{
    L0PortExecution ExecuteWitnessedRecovery(L0RecoveryOperation operation, IL0ExecutionContext context);
}

internal sealed class L0FixedForwardPort
{
    private readonly IFirstSoundConnection _connection;

    internal L0FixedForwardPort(IFirstSoundConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    internal L0PortExecution Execute(string operation, IL0ExecutionContext? context = null) =>
        _connection.ExecuteForward(Parse(operation), context);

    internal L0PortReconciliation Reconcile(string operation) =>
        _connection.ReconcileForward(Parse(operation));

    internal static bool IsOperation(string operation) => operation is
        "security_prepare" or "reboot_after_security_prepare" or "certificate_create" or
        "driver_install" or "wvac_audio_adjust" or "first_sound_test";

    private static L0ForwardOperation Parse(string operation) => operation switch
    {
        "security_prepare" => L0ForwardOperation.SecurityPrepare,
        "reboot_after_security_prepare" => L0ForwardOperation.RebootAfterSecurityPrepare,
        "certificate_create" => L0ForwardOperation.CertificateCreate,
        "driver_install" => L0ForwardOperation.DriverInstall,
        "wvac_audio_adjust" => L0ForwardOperation.WvacAudioAdjust,
        "first_sound_test" => L0ForwardOperation.FirstSoundTest,
        _ => throw new GateS2Exception("l0_not_forward_operation"),
    };
}

internal sealed class L0FixedRecoveryPort
{
    private readonly IFirstSoundConnection _connection;

    internal L0FixedRecoveryPort(IFirstSoundConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    internal L0PortExecution Execute(string operation, IL0ExecutionContext? context = null) =>
        context is not null && _connection is IWitnessedRecoveryConnection witnessed
            ? witnessed.ExecuteWitnessedRecovery(Parse(operation), context)
            : _connection.ExecuteRecovery(Parse(operation));

    internal L0PortReconciliation Reconcile(string operation) =>
        _connection.ReconcileRecovery(Parse(operation));

    internal string CollectRestorationSample(string operation)
    {
        if (Parse(operation) != L0RecoveryOperation.FinalRestoration)
        {
            throw new GateS2Exception("l0_not_restoration_operation");
        }

        return _connection.CollectFinalRestorationSample();
    }

    internal static bool IsOperation(string operation) => operation is
        "wvac_audio_restore" or "driver_uninstall" or "certificate_cleanup" or
        "security_restore" or "reboot_after_security_restore" or "final_restoration";

    private static L0RecoveryOperation Parse(string operation) => operation switch
    {
        "wvac_audio_restore" => L0RecoveryOperation.WvacAudioRestore,
        "driver_uninstall" => L0RecoveryOperation.DriverUninstall,
        "certificate_cleanup" => L0RecoveryOperation.CertificateCleanup,
        "security_restore" => L0RecoveryOperation.SecurityRestore,
        "reboot_after_security_restore" => L0RecoveryOperation.RebootAfterSecurityRestore,
        "final_restoration" => L0RecoveryOperation.FinalRestoration,
        _ => throw new GateS2Exception("l0_not_recovery_operation"),
    };
}

internal sealed class L0FixedCoordinatorPort : IL0CoordinatorPort
{
    private readonly L0FixedForwardPort _forward;
    private readonly L0FixedRecoveryPort _recovery;

    internal L0FixedCoordinatorPort(L0FixedForwardPort forward, L0FixedRecoveryPort recovery)
    {
        _forward = forward ?? throw new ArgumentNullException(nameof(forward));
        _recovery = recovery ?? throw new ArgumentNullException(nameof(recovery));
    }

    public L0PortExecution Execute(string operation, IL0ExecutionContext context) => L0FixedForwardPort.IsOperation(operation)
        ? _forward.Execute(operation, context)
        : _recovery.Execute(operation, context);

    public L0PortReconciliation Reconcile(string operation) => L0FixedForwardPort.IsOperation(operation)
        ? _forward.Reconcile(operation)
        : _recovery.Reconcile(operation);

    public string CollectRestorationSample(string operation) =>
        _recovery.CollectRestorationSample(operation);
}

internal sealed class L0ProductionComposition
{
    internal static readonly bool EnabledByDefault = false;

    private L0ProductionComposition() { }

    internal bool IsEnabled => false;
    internal string DisabledReason => "l0_production_composition_disabled";

    internal static L0ProductionComposition CreateDefaultDisabled(RecoveryCardStore store,
        IFirstSoundConnection connection)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(connection);
        return new L0ProductionComposition();
    }

    internal bool TryCreateCoordinator(out L0Coordinator? coordinator)
    {
        // No source-selftest or caller-controlled activation path exists. A later production
        // preparer must replace this fail-closed body only after it authenticates and consumes the
        // exact Owner approval, durably binds one post-approval Run ID, and reads back the card.
        coordinator = null;
        return false;
    }
}
