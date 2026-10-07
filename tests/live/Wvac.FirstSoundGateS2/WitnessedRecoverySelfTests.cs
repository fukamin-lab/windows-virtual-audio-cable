using System.Text;
using System.Text.Json.Nodes;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedRecoverySelfTests
{
    internal const string Pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    internal static bool Run(RecoveryCardStore store, string root)
    {
        Materialization(store, root);
        StrictAndVariantBoundaries(store);
        for (int failAt = 1; failAt <= 8; failAt++) PartialAdjustment(store, root, failAt);
        FullRecovery(store);
        UnknownChild(store, missingStop: false);
        UnknownChild(store, missingStop: true);
        RestoreFailureDoesNotRetry(store);
        ReplayedTargetSampleCannotCloseRecovery(store);
        SecurityReplayAndBootTransitionRejected(store);
        return true;
    }
    internal static WitnessedPreparationPair Pair()
    {
        var now = DateTimeOffset.UtcNow;
        var security = new WitnessedSecurityBaseline("synthetic-original-boot", "synthetic-volume",
            "on", "FullyEncrypted", "Unlocked", 100, true, false, false, false, true, true, true, true, false);
        var audio = new WitnessedAudioBaseline(
            (from flow in new[] { "playback", "recording" }
             from role in new[] { "console", "multimedia", "communications" }
             select new WitnessedDefaultRole(flow, role, "ordinary-" + flow)).ToArray(),
            [new("ordinary-playback", 0.7, false), new("ordinary-recording", 0.8, true)]);
        return new(new(Guid.NewGuid().ToString("D"), now.AddSeconds(-30), security, audio),
            new(Guid.NewGuid().ToString("D"), now.AddSeconds(-15), security, audio),
            new("synthetic-volume", now.AddSeconds(-35), new('d', 64), "owner_confirmed_access"));
    }
    private static WitnessedRecoveryPayload Payload(string run, string processPin = Pin)
    {
        WitnessedToolingSource tooling = new(SelfTests.SourceCommit, SelfTests.SourceTree);
        string candidate = WitnessedRecoveryMaterializer.CandidateBinding(tooling);
        string evidence = new('d', 64);
        return new(WitnessedRecoveryPayload.PayloadCode, 1, run, tooling.Commit, tooling.Tree,
            WitnessedArtifactCandidateProfile.DriverSourceCommit, WitnessedArtifactCandidateProfile.DriverSourceTree,
            WitnessedArtifactCandidateProfile.ManifestSha256, candidate, processPin,
            new(evidence, WitnessedRecoveryMaterializer.ScopeBinding(run, tooling.Commit, tooling.Tree, candidate, processPin, evidence)),
            Pair(), new PrivatePlannedSelectorsV1
            {
                DeviceInstanceId = SelfTests.ExpectedDeviceInstanceId(run), HardwareId = "Root\\FukaminVirtualAudioCable",
                ServiceName = "wvac", CertificateSubject = $"CN=WVAC Test {run}",
                CertificateFriendlyName = $"WVAC Test {run}", CertificateKeyContainerName = "WVAC_Test_Key_" + run.Replace("-", ""),
            });
    }
    private static void Materialization(RecoveryCardStore store, string root)
    {
        // Earlier candidate tests created only these synthetic names; hashes are fake held identities.
        var reader = new CandidateReader();
        var tooling = new WitnessedToolingSource(SelfTests.SourceCommit, SelfTests.SourceTree);
        using var candidate = WitnessedArtifactCandidate.OpenForSoftwareVerification(
            Path.Combine(root, "candidate-profile"), store, tooling, tooling, reader);
        var result = WitnessedRecoveryMaterializer.MaterializeRecoveryOnly(store, candidate, Pair(), new('d', 64), Pin);
        var card = store.Load(result.RunId);
        Require(!result.LiveAdmission && card.IsWitnessed && card.Payload.Revision == 0, "materialization_recovery_only");
        ExpectFailure(() => card.ConsumePrivateRecoveryState(state => state.Payload.RunId));
        var pair = Pair();
        ExpectFailure(() => WitnessedRecoveryMaterializer.MaterializeRecoveryOnly(store, candidate,
            pair with { Second = pair.Second with { SampleId = pair.First.SampleId } }, new('d', 64), Pin));
        ExpectFailure(() => WitnessedRecoveryMaterializer.MaterializeRecoveryOnly(store, candidate,
            pair with { RecoveryAccess = pair.RecoveryAccess with { VolumeIdentity = "another-volume" } }, new('d', 64), Pin));
        int before = Directory.GetDirectories(root).Length;
        reader.Broken = true;
        ExpectFailure(() => WitnessedRecoveryMaterializer.MaterializeRecoveryOnly(store, candidate, Pair(), new('d', 64), Pin));
        Require(Directory.GetDirectories(root).Length == before, "lost_custody_before_card_creation");
        reader.Broken = false;
        ExpectFailure(candidate.RequireCurrent);
    }
    private static void StrictAndVariantBoundaries(RecoveryCardStore store)
    {
        string run = Guid.NewGuid().ToString("D");
        var payload = Payload(run);
        var card = RecoveryCard.CreateWitnessed(payload);
        store.Create(card);
        var other = RecoveryCard.CreateWitnessed(Payload(Guid.NewGuid().ToString("D")));
        var outer = WitnessedRecoveryCodec.Decode<RecoveryCardPayload>(WitnessedRecoveryCodec.Encode(card.Payload));
        outer.ProtectedBaseline = other.Payload.ProtectedBaseline;
        ExpectFailure(() => new RecoveryCard(outer));
        outer = WitnessedRecoveryCodec.Decode<RecoveryCardPayload>(WitnessedRecoveryCodec.Encode(card.Payload));
        outer.Code = RecoveryCard.CardCode;
        ExpectFailure(() => new RecoveryCard(outer));
        var legacy = RecoveryCard.Create(SelfTests.Request(Guid.NewGuid().ToString("D")));
        ExpectFailure(() => legacy.ConsumeWitnessedRecoveryState(state => state.Payload.RunId));
        foreach (string field in new[] { "bcdNoIntegrityChecks", "runtimeTestSigning", "bitLockerEncryptionPercentage" })
        {
            var json = JsonNode.Parse(WitnessedRecoveryCodec.Encode(payload))!;
            json["preparation"]!["first"]!["security"]!.AsObject().Remove(field);
            ExpectFailure(() => WitnessedRecoveryCodec.Decode<WitnessedRecoveryPayload>(Encoding.UTF8.GetBytes(json.ToJsonString())));
        }
        string wire = Encoding.UTF8.GetString(WitnessedRecoveryCodec.Encode(payload));
        ExpectFailure(() => WitnessedRecoveryCodec.Decode<WitnessedRecoveryPayload>(
            Encoding.UTF8.GetBytes(wire.Replace("\"version\":1", "\"version\":1,\"version\":1", StringComparison.Ordinal))));
        card.Begin("security_prepare"); store.Save(card);
        ExpectFailure(() => card.Complete("security_prepare", true, SelfTests.PrivateEvidence("security_prepare", run)));
        ExpectFailure(() => card.AddRestorationSample(SelfTests.StableRestoration));
        var stale = store.Load(run);
        card.Complete("security_prepare", true, WitnessedRecoveryCodec.Request(Evidence(card, "security_prepare") with
            { Security = ObserveSecurity(PreparedSecurity(payload, afterReboot: false)) }));
        store.Save(card);
        ExpectFailure(() => store.Save(stale));
    }
    private static (string Run, FakeNative Native, AudioPort Port) Prepare(RecoveryCardStore store, string processPin = Pin)
    {
        string run = Guid.NewGuid().ToString("D");
        var payload = Payload(run, processPin);
        store.Create(RecoveryCard.CreateWitnessed(payload));
        var targets = WitnessedTargetControl.Roles.Select((role, i) => new WitnessedTargetControl(
            role, "synthetic-" + role, new((char)('1' + i), 64), 0.6 + i * 0.1, i % 2 == 0)).ToArray();
        for (int i = 0; i < 4; i++)
        {
            var card = store.Load(run); string op = RecoveryCard.Operations[i].Name;
            card.Begin(op); store.Save(card);
            var evidence = Evidence(card, op);
            if (i < 2) evidence = evidence with { Security = ObserveSecurity(PreparedSecurity(payload, afterReboot: i == 1)) };
            if (i == 2) evidence = evidence with { Certificate = new(new('A', 40), new('b', 64), new('c', 64),
                payload.PlannedSelectors.CertificateKeyContainerName) };
            if (i == 3) evidence = evidence with { Driver = new(payload.PlannedSelectors.DeviceInstanceId, "oem42.inf",
                WitnessedArtifactCandidateProfile.Files.Single(file => file.Path.EndsWith("Release/Package/VirtualAudioCable.inf")).Sha256,
                new('e', 64), new('f', 64), new('a', 64), targets) };
            card.Complete(op, i != 1, WitnessedRecoveryCodec.Request(evidence)); store.Save(card);
        }
        var native = new FakeNative(store, run, targets, payload.Preparation.First.Audio);
        return (run, native, new AudioPort(store, run, native));
    }
    internal static WitnessedFirstSoundBinding PrepareProcessCard(RecoveryCardStore store, string processPin,
        bool begin = true)
    {
        var (run, _, port) = Prepare(store, processPin);
        _ = new L0Coordinator(store, port).Advance(run);
        var card = store.Load(run);
        if (begin) { card.Begin("first_sound_test"); store.Save(card); }
        return new(run, card.Payload.SourceCommit, card.Payload.SourceTree, card.Payload.ArtifactManifestSha256,
            card.Payload.ApprovalDigest, processPin, SelfTests.ExpectedDeviceInstanceId(run), "oem42.inf");
    }
    private static WitnessedSecurityBaseline PreparedSecurity(WitnessedRecoveryPayload payload, bool afterReboot) =>
        payload.Preparation.First.Security with { SecureBoot = false, BitLockerProtection = "off",
            BcdTestSigning = true, RuntimeTestSigning = afterReboot,
            BootIdentity = afterReboot ? "synthetic-prepared-boot" : payload.Preparation.First.Security.BootIdentity };
    private static WitnessedSecurityObservation ObserveSecurity(WitnessedSecurityBaseline state) =>
        new(Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow, state);
    internal static WitnessedStepEvidence Evidence(RecoveryCard card, string operation) => new(
        WitnessedStepEvidence.EvidenceCode, 1, card.Payload.RunId, card.Payload.SourceCommit,
        card.Payload.SourceTree, card.Payload.ArtifactManifestSha256, card.Payload.ApprovalDigest,
        operation, new('f', 64), null, null, null, null, null, null, null, null, null, false);
    private static void PartialAdjustment(RecoveryCardStore store, string root, int failAt)
    {
        var (run, native, port) = Prepare(store);
        native.FailAt = failAt;
        ExpectFailure(() => new L0Coordinator(store, port).Advance(run));
        var card = store.Load(run);
        Require(card.Payload.Steps[4].State == RecoveryCard.Started &&
            card.ConsumeWitnessedRecoveryState(state => state.Progress.Baselines.Length == 4 &&
                state.Progress.Attempts.Length == failAt && state.Progress.Attempts[^1].State == "started") &&
            native.AllAttemptsDurable, "partial_adjustment_is_durable");
        if (failAt == 3) Require(SelfTests.RunFreshProcess(root, run, "selftest-witnessed-private",
            "fresh_witnessed_private_recovered"), "fresh_process_target_recovery");
        ExpectFailure(() => card.BeginWitnessedTarget(WitnessedTargetControl.Roles[(failAt - 1) / 2],
            failAt % 2 == 1 ? "volume" : "mute", "adjust"));
        _ = new L0Coordinator(store, port).Advance(run); // Reconcile only, no setter/relaunch.
        Require(native.SetterCalls == failAt, "uncertain_adjustment_not_relaunched");
        native.FailAt = 0;
        CompleteRecovery(store, run, port);
        Require(store.Load(run).CleanupAllowed && native.Controls.SequenceEqual(native.Baseline),
            "all_four_controls_restored_after_partial");
    }
    private static void FullRecovery(RecoveryCardStore store)
    {
        var (run, native, port) = Prepare(store);
        _ = new L0Coordinator(store, port).Advance(run);
        var card = store.Load(run);
        var before = card.ConsumeWitnessedRecoveryState(state => state.Progress);
        Require(before.Attempts.Length == 8 && before.Attempts.All(a => a.State == "completed") &&
            native.AllAttemptsDurable, "eight_exact_adjustment_attempts");
        using var session = new SoftwareSession(WitnessedFirstSoundConnectionSelfTests.Wire(true), false);
        using var connection = Connect(store, run, port, session);
        var result = new L0Coordinator(store, new L0FixedCoordinatorPort(new(connection), new(connection))).Advance(run);
        Require(result.FirstSoundVerdict == "PASS" && !result.RealOperationsPerformed && session.Calls == 1,
            "witnessed_format_fixed_child_result");
        CompleteRecovery(store, run, port);
        card = store.Load(run);
        Require(card.CleanupAllowed && native.Controls.SequenceEqual(native.Baseline), "full_four_target_restoration");
        store.Cleanup(card);
        ExpectFailure(() => store.Load(run));
    }
    private static void UnknownChild(RecoveryCardStore store, bool missingStop)
    {
        var (run, native, port) = Prepare(store);
        _ = new L0Coordinator(store, port).Advance(run);
        using var session = new SoftwareSession("{}", missingStop);
        using var connection = Connect(store, run, port, session);
        var coordinator = new L0Coordinator(store, new L0FixedCoordinatorPort(new(connection), new(connection)));
        ExpectFailure(() => coordinator.Advance(run));
        var card = store.Load(run);
        Require((card.ReadFirstSoundStop() is null) == missingStop, "same_child_stop_separate_from_result");
        _ = coordinator.Advance(run);
        Require(session.Calls == 1 && store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown,
            "unknown_audio_no_relaunch");
        if (missingStop)
        {
            for (int i = 0; i < 5; i++) _ = new L0Coordinator(store, port).Advance(run);
            Require(L0ActionPlanner.Decide(store.Load(run)).Kind == L0ActionKind.Blocked &&
                store.Load(run).UnresolvedObligations().Contains("first_sound_test"), "missing_stop_blocks_cleanup");
        }
        else
        {
            CompleteRecovery(store, run, port);
            Require(store.Load(run).ReadFirstSoundVerdict() is null && store.Load(run).CleanupAllowed,
                "stop_closes_only_stop_duty");
        }
    }
    private static WitnessedFirstSoundConnection Connect(RecoveryCardStore store, string run,
        AudioPort platform, SoftwareSession session)
    {
        var card = store.Load(run);
        return WitnessedFirstSoundConnection.CreateForSoftwareVerification(store,
            new(run, card.Payload.SourceCommit, card.Payload.SourceTree, card.Payload.ArtifactManifestSha256,
                card.Payload.ApprovalDigest, Pin, SelfTests.ExpectedDeviceInstanceId(run), "oem42.inf"),
            platform, session, Enumerable.Range(1, 32).Select(x => (byte)x).ToArray());
    }
    private static void RestoreFailureDoesNotRetry(RecoveryCardStore store)
    {
        var (run, native, port) = Prepare(store);
        native.FailAt = 2;
        ExpectFailure(() => new L0Coordinator(store, port).Advance(run));
        _ = new L0Coordinator(store, port).Advance(run);
        native.FailAt = native.SetterCalls + 1;
        ExpectFailure(() => new L0Coordinator(store, port).Advance(run));
        int calls = native.SetterCalls;
        _ = new L0Coordinator(store, port).Advance(run);
        Require(native.SetterCalls == calls && store.Load(run).UnresolvedObligations().Contains("wvac_audio_restore"),
            "uncertain_restore_no_retry");
        ExpectFailure(() => store.Load(run).Begin("final_restoration"));
    }
    private static void CompleteRecovery(RecoveryCardStore store, string run, AudioPort port)
    {
        var coordinator = new L0Coordinator(store, port);
        for (int i = 0; i < 6; i++) _ = coordinator.Advance(run);
        var card = store.Load(run);
        Require(!card.CleanupAllowed, "zero_sample_cleanup_rejected");
        ExpectFailure(() => card.AddRestorationSample(SelfTests.StableRestoration));
        var first = port.Sample(1);
        var stale = first with { CapturedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-3) };
        ExpectFailure(() => card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(stale)));
        card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(first)); store.Save(card);
        card = store.Load(run);
        Require(!card.CleanupAllowed, "one_sample_cleanup_rejected");
        ExpectFailure(() => card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(first)));
        var second = port.Sample(2);
        ExpectFailure(() => card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(second with
            { SampleId = first.SampleId })));
        ExpectFailure(() => card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(second with
            { Security = second.Security with { BootIdentity = "changed-between-samples" } })));
        ExpectFailure(() => card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(second with
            { OrdinaryUseObserved = false })));
        card.AddWitnessedRestorationSample(WitnessedRecoveryCodec.Request(second)); store.Save(card);
    }
    private static void ReplayedTargetSampleCannotCloseRecovery(RecoveryCardStore store)
    {
        var (run, native, port) = Prepare(store);
        var beforeAdjustment = native.ReadFour(store.Load(run).ConsumeWitnessedRecoveryState(s => s.Evidence["driver_install"].Driver!));
        _ = new L0Coordinator(store, port).Advance(run);
        native.Replay = beforeAdjustment;
        int setters = native.SetterCalls;
        ExpectFailure(() => new L0Coordinator(store, port).Advance(run));
        Require(native.SetterCalls == setters && !store.Load(run).CleanupAllowed &&
            store.Load(run).UnresolvedObligations().Contains("wvac_audio_adjust"), "replayed_target_cannot_close_restoration");
    }
    private static void SecurityReplayAndBootTransitionRejected(RecoveryCardStore store)
    {
        var (run, native, port) = Prepare(store);
        _ = new L0Coordinator(store, port).Advance(run);
        native.FailAt = native.SetterCalls + 1;
        // Close forward via an unknown audio result without launching a child.
        var card = store.Load(run); card.Begin("first_sound_test"); store.Save(card);
        card.Reconcile("first_sound_test", RecoveryCard.OutcomeUnknown, true,
            WitnessedRecoveryCodec.Request(Evidence(card, "first_sound_test"))); store.Save(card);
        native.FailAt = 0;
        for (int i = 0; i < 3; i++) _ = new L0Coordinator(store, port).Advance(run);
        card = store.Load(run); card.Begin("security_restore"); store.Save(card);
        var payload = card.ConsumeWitnessedRecoveryState(s => s.Payload);
        var before = ObserveSecurity(payload.Preparation.First.Security with
            { BootIdentity = "synthetic-prepared-boot", RuntimeTestSigning = true });
        ExpectFailure(() => store.Load(run).Complete("security_restore", false,
            WitnessedRecoveryCodec.Request(Evidence(card, "security_restore") with
                { Security = before with { CapturedAtUtc = payload.Preparation.First.CapturedAtUtc } })));
        card.Complete("security_restore", false,
            WitnessedRecoveryCodec.Request(Evidence(card, "security_restore") with { Security = before })); store.Save(card);
        card = store.Load(run); card.Begin("reboot_after_security_restore"); store.Save(card);
        ExpectFailure(() => store.Load(run).Complete("reboot_after_security_restore", false,
            WitnessedRecoveryCodec.Request(Evidence(card, "reboot_after_security_restore") with
                { Security = ObserveSecurity(payload.Preparation.First.Security with { BootIdentity = before.State.BootIdentity }) })));
        Require(store.Load(run).Payload.Steps[10].State == RecoveryCard.Started,
            "same_boot_and_old_security_samples_rejected");
    }
    private sealed class FakeNative(RecoveryCardStore store, string run,
        WitnessedTargetControl[] baseline, WitnessedAudioBaseline ordinary) : IWitnessedTargetAudioNative
    {
        internal WitnessedTargetControl[] Baseline { get; } = baseline.ToArray();
        internal WitnessedTargetControl[] Controls { get; } = baseline.ToArray();
        internal int FailAt, SetterCalls;
        internal bool AllAttemptsDurable = true;
        internal WitnessedTargetObservation? Replay;
        public WitnessedAudioBaseline ReadOrdinaryAudio() => ordinary;
        public WitnessedTargetObservation ReadFour(WitnessedDriverOwnership ownership) =>
            Replay ?? new(Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow, Controls.ToArray());
        public void SetVolume(WitnessedTargetControl selector, double volume) => Set(selector, volume, null);
        public void SetMute(WitnessedTargetControl selector, bool muted) => Set(selector, null, muted);
        private void Set(WitnessedTargetControl selector, double? volume, bool? muted)
        {
            var current = store.Load(run);
            AllAttemptsDurable &= current.ConsumeWitnessedRecoveryState(state =>
                state.Progress.Baselines.Length == 4 && state.Progress.Attempts.Any(a => a.Role == selector.Role &&
                    a.Component == (volume is null ? "mute" : "volume") && a.State == "started"));
            int index = Array.FindIndex(Controls, x => x.Role == selector.Role);
            Controls[index] = Controls[index] with { Volume = volume ?? Controls[index].Volume,
                Muted = muted ?? Controls[index].Muted };
            if (++SetterCalls == FailAt) throw new GateS2Exception("synthetic_after_setter_failure");
        }
    }
    private sealed class AudioPort(RecoveryCardStore store, string run, FakeNative native) :
        IL0CoordinatorPort, IFirstSoundConnection, IWitnessedRecoveryConnection
    {
        private readonly WitnessedTargetAudioAdapter _audio = WitnessedTargetAudioAdapter.CreateForSoftwareVerification(store, native);
        private int _sampleIndex;
        public L0PortExecution Execute(string operation, IL0ExecutionContext context)
        {
            var card = context.ReadStartedCard(operation); var state = card.ConsumeWitnessedRecoveryState(x => x);
            var proof = Evidence(card, operation);
            if (operation == "wvac_audio_adjust")
                proof = proof with { Targets = _audio.Adjust((IWitnessedTargetExecutionContext)context) };
            else if (operation == "wvac_audio_restore")
                proof = proof with { Targets = _audio.Restore((IWitnessedTargetExecutionContext)context) };
            else if (operation == "driver_uninstall")
            {
                var acquired = state.Evidence["driver_install"].Driver!;
                proof = proof with { DriverAbsence = new(Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow,
                    acquired.DeviceInstanceId, acquired.PublishedInf, acquired.InstalledInfSha256, true, true, true, false) };
                ExpectFailure(() => card.Complete(operation, false, WitnessedRecoveryCodec.Request(proof with
                    { DriverAbsence = proof.DriverAbsence with { PublishedInf = "oem43.inf" } })));
            }
            else if (operation == "certificate_cleanup")
            {
                var acquired = state.Evidence["certificate_create"].Certificate!;
                proof = proof with { CertificateAbsence = new(Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow,
                    acquired.Thumbprint, acquired.DerSha256, acquired.PublicKeySha256, acquired.KeyName, true, true) };
            }
            else if (operation is "security_restore" or "reboot_after_security_restore")
                proof = proof with { Security = ObserveSecurity(state.Payload.Preparation.First.Security with
                    { BootIdentity = operation == "security_restore" ? "synthetic-prepared-boot" : "restored-boot",
                        RuntimeTestSigning = operation == "security_restore" }) };
            else if (operation == "final_restoration") proof = proof with { Final = Sample(0) };
            else throw new GateS2Exception("synthetic_fixed_operation_unavailable");
            return new(operation == "wvac_audio_adjust", WitnessedRecoveryCodec.Request(proof));
        }
        public L0PortReconciliation Reconcile(string operation) => new(RecoveryCard.OutcomeUnknown, true,
            WitnessedRecoveryCodec.Request(Evidence(store.Load(run), operation)));
        public string CollectRestorationSample(string operation) => WitnessedRecoveryCodec.Request(Sample(++_sampleIndex));
        internal WitnessedFinalSample Sample(int index)
        {
            var card = store.Load(run); var payload = card.ConsumeWitnessedRecoveryState(x => x.Payload);
            return new(WitnessedFinalSample.SampleCode, run, payload.ToolingCommit, payload.ToolingTree,
                payload.ManifestSha256, payload.Scope.ScopeSha256, Guid.NewGuid().ToString("D"), index,
                DateTimeOffset.UtcNow, payload.Preparation.First.Security with { BootIdentity = "restored-boot" },
                payload.Preparation.First.Audio, true, true, true, true, true, true, true, Guid.NewGuid().ToString("D"));
        }
        public L0ApprovalReadiness GetApprovalReadiness() => new(false, false);
        public L0PortExecution ExecuteForward(L0ForwardOperation operation, IL0ExecutionContext? context = null) =>
            throw new GateS2Exception("synthetic_forward_unavailable");
        public L0PortExecution ExecuteRecovery(L0RecoveryOperation operation) =>
            throw new GateS2Exception("witnessed_context_required");
        public L0PortExecution ExecuteWitnessedRecovery(L0RecoveryOperation operation, IL0ExecutionContext context) =>
            Execute(operation switch { L0RecoveryOperation.WvacAudioRestore => "wvac_audio_restore",
                L0RecoveryOperation.DriverUninstall => "driver_uninstall", L0RecoveryOperation.CertificateCleanup => "certificate_cleanup",
                L0RecoveryOperation.SecurityRestore => "security_restore", L0RecoveryOperation.RebootAfterSecurityRestore => "reboot_after_security_restore",
                L0RecoveryOperation.FinalRestoration => "final_restoration", _ => throw new GateS2Exception("invalid_operation") }, context);
        public L0PortReconciliation ReconcileForward(L0ForwardOperation operation) => Reconcile("first_sound_test");
        public L0PortReconciliation ReconcileRecovery(L0RecoveryOperation operation) =>
            throw new GateS2Exception("synthetic_recovery_reconcile_unavailable");
        public string CollectFinalRestorationSample() => WitnessedRecoveryCodec.Request(Sample(++_sampleIndex));
    }
    private sealed class SoftwareSession(string wire, bool uncertainDrain) : IFirstSoundSoftwareSession, IDisposable
    {
        internal int Calls;
        public string PinSetSha256 => Pin;
        public ValueTask<ProcessExecutionResult> RunAsync(FixedProcessRequest request, CancellationToken token)
        {
            Calls++; Require(FixedProcessCatalog.Validate(request), "fixed_child_request");
            byte[] bytes = Encoding.UTF8.GetBytes(wire);
            return ValueTask.FromResult(new ProcessExecutionResult(ProcessExecutionStatus.Completed, 0, bytes,
                bytes.Length, StrictJson.Sha256Hex(bytes), 0, StrictJson.Sha256Hex([]), false, uncertainDrain, true));
        }
        public void Dispose() { }
    }
    private sealed class CandidateReader : IFixedFileIdentityReader
    {
        internal bool Broken;
        public IFixedFileIdentityLease OpenVerified(FixedBindingPath path)
        {
            bool file = path.Kind == FixedBindingPathKind.File;
            var entry = file ? WitnessedArtifactCandidateProfile.Files.Single(x =>
                path.LogicalId == "witnessed-candidate/file/" + x.Path) : null;
            return new Lease(this, new(path.LogicalId, path.Kind, 1, 1, entry?.Bytes ?? 1, 1,
                file ? 0u : (uint)FileAttributes.Directory,
                entry?.Sha256 ?? path.ExpectedMembershipSha256 ?? new('a', 64)));
        }
        private sealed class Lease(CandidateReader owner, FixedFileIdentity identity) : IFixedFileIdentityLease
        {
            private bool _disposed;
            public FixedFileIdentity Identity => identity;
            public Task BreakRequested => Task.Delay(Timeout.Infinite);
            public CancellationToken BreakCancellationToken => CancellationToken.None;
            public bool IsBreakRequested => owner.Broken;
            public bool ConfirmCurrent() => !_disposed && !owner.Broken;
            public void Dispose() => _disposed = true;
        }
    }
    private static void ExpectFailure(Action action, [System.Runtime.CompilerServices.CallerLineNumber] int line = 0)
    {
        try { action(); }
        catch (Exception e) when (e is GateS2Exception or OperatorException) { return; }
        throw new GateS2Exception("witnessed_recovery_expected_rejection_line_" + line);
    }
    private static void Require(bool value, string reason)
    { if (!value) throw new GateS2Exception("witnessed_recovery_" + reason); }
}
