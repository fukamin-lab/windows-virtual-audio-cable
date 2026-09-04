namespace Wvac.FirstSoundGateS2;

internal static class L0ProductionCompositionSelfTests
{
    internal static bool Run(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        FakeFirstSoundConnection connection = new(runId);
        L0ProductionComposition composition =
            L0ProductionComposition.CreateDefaultDisabled(store, connection);

        int firstSoundConnectionCalls = connection.Calls;
        if (L0ProductionComposition.EnabledByDefault || composition.IsEnabled ||
            composition.DisabledReason != "l0_production_composition_disabled" ||
            composition.TryCreateCoordinator(out L0Coordinator? coordinator) ||
            coordinator is not null || firstSoundConnectionCalls != 0 || connection.Calls != 0)
        {
            throw new GateS2Exception("l0_production_composition_disabled");
        }

        L0FixedForwardPort forward = new(connection);
        (string Name, L0ForwardOperation Operation)[] expected =
        [
            ("security_prepare", L0ForwardOperation.SecurityPrepare),
            ("reboot_after_security_prepare", L0ForwardOperation.RebootAfterSecurityPrepare),
            ("certificate_create", L0ForwardOperation.CertificateCreate),
            ("driver_install", L0ForwardOperation.DriverInstall),
            ("wvac_audio_adjust", L0ForwardOperation.WvacAudioAdjust),
            ("first_sound_test", L0ForwardOperation.FirstSoundTest),
        ];
        foreach ((string name, L0ForwardOperation operation) in expected)
        {
            L0PortExecution receipt = forward.Execute(name);
            if (receipt.ObligationCreated)
            {
                throw new GateS2Exception("l0_fixed_forward_port_mismatch");
            }
        }
        if (!connection.Operations.SequenceEqual(expected.Select(item => item.Operation)))
        {
            throw new GateS2Exception("l0_fixed_forward_port_mismatch");
        }

        try
        {
            _ = forward.Execute("wvac_audio_restore");
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "l0_not_forward_operation")
        {
            return connection.Calls == expected.Length;
        }
    }

    private sealed class FakeFirstSoundConnection(string runId) : IFirstSoundConnection
    {
        private readonly string _runId = runId;

        internal int Calls { get; private set; }
        internal List<L0ForwardOperation> Operations { get; } = [];

        public L0PortExecution ExecuteForward(L0ForwardOperation operation)
        {
            Calls++;
            Operations.Add(operation);
            return new L0PortExecution(false,
                SelfTests.PrivateEvidence("first_sound_test", _runId));
        }
    }
}
