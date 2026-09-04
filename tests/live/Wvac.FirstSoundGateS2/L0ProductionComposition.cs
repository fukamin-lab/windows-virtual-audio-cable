namespace Wvac.FirstSoundGateS2;

// M3 deliberately defines only the fixed forward seam. M4 owns recovery, restoration, and enablement.
internal enum L0ForwardOperation
{
    SecurityPrepare,
    RebootAfterSecurityPrepare,
    CertificateCreate,
    DriverInstall,
    WvacAudioAdjust,
    FirstSoundTest,
}

// The later First Sound adapter is injected here; M3 provides no LiveAudio or OS implementation.
internal interface IFirstSoundConnection
{
    L0PortExecution ExecuteForward(L0ForwardOperation operation);
}

internal sealed class L0FixedForwardPort
{
    private readonly IFirstSoundConnection _connection;

    internal L0FixedForwardPort(IFirstSoundConnection connection)
    {
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    internal L0PortExecution Execute(string operation) =>
        _connection.ExecuteForward(Parse(operation));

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

internal sealed class L0ForwardCoordinatorPort : IL0CoordinatorPort
{
    private readonly L0FixedForwardPort _forward;

    internal L0ForwardCoordinatorPort(L0FixedForwardPort forward)
    {
        _forward = forward ?? throw new ArgumentNullException(nameof(forward));
    }

    public L0PortExecution Execute(string operation) => _forward.Execute(operation);

    public L0PortReconciliation Reconcile(string operation) =>
        throw new GateS2Exception("l0_recovery_port_unavailable");

    public string CollectRestorationSample(string operation) =>
        throw new GateS2Exception("l0_restoration_port_unavailable");
}

internal sealed class L0ProductionComposition
{
    internal static readonly bool EnabledByDefault = false;

    private readonly bool _enabled;
    private readonly RecoveryCardStore _store;
    private readonly IFirstSoundConnection _connection;

    private L0ProductionComposition(bool enabled, RecoveryCardStore store,
        IFirstSoundConnection connection)
    {
        _enabled = enabled;
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
    }

    internal bool IsEnabled => _enabled;
    internal string DisabledReason => "l0_production_composition_disabled";

    internal static L0ProductionComposition CreateDefaultDisabled(RecoveryCardStore store,
        IFirstSoundConnection connection) => new(EnabledByDefault, store, connection);

    internal bool TryCreateCoordinator(out L0Coordinator? coordinator)
    {
        if (!_enabled)
        {
            coordinator = null;
            return false;
        }

        coordinator = new L0Coordinator(_store,
            new L0ForwardCoordinatorPort(new L0FixedForwardPort(_connection)));
        return true;
    }
}
