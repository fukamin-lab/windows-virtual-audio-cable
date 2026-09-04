namespace Wvac.FirstSoundGateS2;

internal static class L0ProductionCompositionSelfTests
{
    internal static bool Run(RecoveryCardStore store)
    {
        string runId = Guid.NewGuid().ToString("D");
        FakeFirstSoundConnection connection = new(runId, technicalPreflightReady: true,
            ownerRecoveryAccessConfirmed: true);
        L0ProductionComposition composition =
            L0ProductionComposition.CreateDefaultDisabled(store, connection);

        if (L0ProductionComposition.EnabledByDefault || composition.IsEnabled ||
            composition.DisabledReason != "l0_production_composition_disabled" ||
            composition.TryCreateCoordinator(out L0Coordinator? coordinator) ||
            coordinator is not null || connection.Calls != 0 ||
            connection.ApprovalReadinessCalls != 0)
        {
            throw new GateS2Exception("l0_production_composition_disabled");
        }

        L0FixedForwardPort forward = new(connection);
        (string Name, L0ForwardOperation Operation)[] expectedForward =
        [
            ("security_prepare", L0ForwardOperation.SecurityPrepare),
            ("reboot_after_security_prepare", L0ForwardOperation.RebootAfterSecurityPrepare),
            ("certificate_create", L0ForwardOperation.CertificateCreate),
            ("driver_install", L0ForwardOperation.DriverInstall),
            ("wvac_audio_adjust", L0ForwardOperation.WvacAudioAdjust),
            ("first_sound_test", L0ForwardOperation.FirstSoundTest),
        ];
        foreach ((string name, L0ForwardOperation operation) in expectedForward)
        {
            L0PortExecution receipt = forward.Execute(name);
            if (receipt.ObligationCreated)
            {
                throw new GateS2Exception("l0_fixed_forward_port_mismatch");
            }
        }
        if (!connection.ForwardOperations.SequenceEqual(expectedForward.Select(item => item.Operation)))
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
            // Keep evaluating M4's recovery and approval seams below.
        }

        L0FixedRecoveryPort recovery = new(connection);
        L0FixedCoordinatorPort coordinatorPort = new(forward, recovery);
        (string Name, L0RecoveryOperation Operation)[] expectedRecovery =
        [
            ("wvac_audio_restore", L0RecoveryOperation.WvacAudioRestore),
            ("driver_uninstall", L0RecoveryOperation.DriverUninstall),
            ("certificate_cleanup", L0RecoveryOperation.CertificateCleanup),
            ("security_restore", L0RecoveryOperation.SecurityRestore),
            ("reboot_after_security_restore", L0RecoveryOperation.RebootAfterSecurityRestore),
            ("final_restoration", L0RecoveryOperation.FinalRestoration),
        ];
        foreach ((string name, L0RecoveryOperation operation) in expectedRecovery)
        {
            L0PortExecution receipt = coordinatorPort.Execute(name);
            if (receipt.ObligationCreated)
            {
                throw new GateS2Exception("l0_recovery_port_mismatch");
            }
        }
        if (!connection.RecoveryOperations.SequenceEqual(expectedRecovery.Select(item => item.Operation)))
        {
            throw new GateS2Exception("l0_recovery_port_mismatch");
        }

        _ = coordinatorPort.Reconcile("security_prepare");
        _ = coordinatorPort.Reconcile("driver_uninstall");
        if (!connection.ReconciledOperations.SequenceEqual([
                "forward:SecurityPrepare", "recovery:DriverUninstall",
            ]) || coordinatorPort.CollectRestorationSample("final_restoration") !=
            FakeFirstSoundConnection.StableRestoration)
        {
            throw new GateS2Exception("l0_recovery_port_mismatch");
        }

        try
        {
            _ = recovery.Execute("security_prepare");
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "l0_not_recovery_operation")
        {
            // Expected fixed recovery boundary.
        }

        try
        {
            _ = recovery.CollectRestorationSample("driver_uninstall");
            return false;
        }
        catch (GateS2Exception exception) when (exception.Reason == "l0_not_restoration_operation")
        {
            // Expected final-restoration-only sample boundary.
        }

        foreach ((bool technicalPreflightReady, bool ownerRecoveryAccessConfirmed) in
                 new[] { (false, true), (true, false) })
        {
            FakeFirstSoundConnection notReadyConnection = new(runId, technicalPreflightReady,
                ownerRecoveryAccessConfirmed);
            L0ProductionComposition notReady = L0ProductionComposition.CreateForSourceSelfTest(
                store, notReadyConnection);
            if (notReady.TryCreateCoordinator(out coordinator) || coordinator is not null ||
                notReadyConnection.ApprovalReadinessCalls != 1 || notReadyConnection.Calls != 1)
            {
                throw new GateS2Exception("l0_approval_readiness_required");
            }
        }

        L0ProductionComposition ready = L0ProductionComposition.CreateForSourceSelfTest(store,
            connection);
        return ready.TryCreateCoordinator(out coordinator) && coordinator is not null &&
               connection.ApprovalReadinessCalls == 1 &&
               connection.Calls == expectedForward.Length + expectedRecovery.Length + 4;
    }

    private sealed class FakeFirstSoundConnection(string runId, bool technicalPreflightReady,
        bool ownerRecoveryAccessConfirmed)
        : IFirstSoundConnection
    {
        private readonly string _runId = runId;
        private readonly bool _technicalPreflightReady = technicalPreflightReady;
        private readonly bool _ownerRecoveryAccessConfirmed = ownerRecoveryAccessConfirmed;

        internal const string StableRestoration =
            "abababababababababababababababababababababababababababababababab";

        internal int Calls { get; private set; }
        internal int ApprovalReadinessCalls { get; private set; }
        internal List<L0ForwardOperation> ForwardOperations { get; } = [];
        internal List<L0RecoveryOperation> RecoveryOperations { get; } = [];
        internal List<string> ReconciledOperations { get; } = [];

        public L0ApprovalReadiness GetApprovalReadiness()
        {
            Calls++;
            ApprovalReadinessCalls++;
            return new L0ApprovalReadiness(_technicalPreflightReady,
                _ownerRecoveryAccessConfirmed);
        }

        public L0PortExecution ExecuteForward(L0ForwardOperation operation)
        {
            Calls++;
            ForwardOperations.Add(operation);
            return new L0PortExecution(false,
                SelfTests.PrivateEvidence("first_sound_test", _runId));
        }

        public L0PortExecution ExecuteRecovery(L0RecoveryOperation operation)
        {
            Calls++;
            RecoveryOperations.Add(operation);
            return new L0PortExecution(false,
                SelfTests.PrivateEvidence("final_restoration", _runId));
        }

        public L0PortReconciliation ReconcileForward(L0ForwardOperation operation)
        {
            Calls++;
            ReconciledOperations.Add($"forward:{operation}");
            return new L0PortReconciliation(RecoveryCard.Completed, false,
                SelfTests.PrivateEvidence("security_prepare", _runId));
        }

        public L0PortReconciliation ReconcileRecovery(L0RecoveryOperation operation)
        {
            Calls++;
            ReconciledOperations.Add($"recovery:{operation}");
            return new L0PortReconciliation(RecoveryCard.Completed, false,
                SelfTests.PrivateEvidence("final_restoration", _runId));
        }

        public string CollectFinalRestorationSample()
        {
            Calls++;
            return StableRestoration;
        }
    }
}
