using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedFirstSoundConnectionSelfTests
{
    private const string Pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    internal static bool Run(RecoveryCardStore store, string root)
    {
        LegacyCardWithoutStopField(store, root);
        VerifiedResult(store, passed: true);
        VerifiedResult(store, passed: false);
        foreach (string mode in new[] { "malformed", "exception", "cancel", "timeout", "cancel_drained", "drain", "alive", "invalid_pass", "ambiguous" })
            UncertainResult(store, mode);
        BindingFailures(store);
        SavingFailures(store, root);
        ExpiredAndStaleContext(store);
        EvidenceCannotChangeVerdict(store);
        StopProofCannotBeRebound(store);
        StopProofPrecedesResultSave(store, root);
        StopProofFreshProcess(store, root);
        return true;
    }

    private static (string Run, WitnessedFirstSoundBinding Binding) Prepare(RecoveryCardStore store)
    {
        string run = Guid.NewGuid().ToString("D");
        CardInitRequest request = SelfTests.Request(run);
        store.Create(RecoveryCard.Create(request));
        for (int i = 0; i < 5; i++)
        {
            RecoveryCard card = store.Load(run);
            string operation = RecoveryCard.Operations[i].Name;
            card.Begin(operation);
            card.Complete(operation, SelfTests.CreatesObligation(operation), SelfTests.PrivateEvidence(operation, run));
            store.Save(card);
        }
        return (run, new(run, request.SourceCommit, request.SourceTree, request.ArtifactManifestSha256,
            request.ApprovalDigest, Pin, SelfTests.ExpectedDeviceInstanceId(run), SelfTests.SyntheticPublishedInf));
    }

    private static WitnessedFirstSoundConnection Connect(RecoveryCardStore store,
        WitnessedFirstSoundBinding binding, SoftwareSession session, CancellationToken cancellation = default)
    {
        byte[] key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();
        try
        {
            return WitnessedFirstSoundConnection.CreateForSoftwareVerification(store, binding,
                new SoftwarePlatform(binding.RunId), session, key, cancellation);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
    }

    private static CapturePort Port(WitnessedFirstSoundConnection connection) => new(
        new L0FixedCoordinatorPort(new(connection), new(connection)));

    private static void VerifiedResult(RecoveryCardStore store, bool passed)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        SoftwareSession session = new(() => Completed(passed));
        using WitnessedFirstSoundConnection connection = Connect(store, binding, session);
        CapturePort port = Port(connection);
        session.BeforeReturn = () => Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.Started,
            "launch_before_durable_started");
        L0CoordinatorResult result = new L0Coordinator(store, port).Advance(run);
        RecoveryCard card = store.Load(run);
        Require(result.FirstSoundVerdict == (passed ? "PASS" : "FAIL") &&
            !result.RealOperationsPerformed && !result.SystemMutated && session.Calls == 1 &&
            card.Payload.Steps[5].State == (passed ? RecoveryCard.Completed : RecoveryCard.Failed), "verified_result");
        if (!passed) Require(card.Payload.ForwardClosed && result.Reason == "first_sound_verified_failure", "failure_closure");
        Require(card.ConsumePrivateRecoveryState(state => state.Evidence["first_sound_test"].FirstSound?.Verdict) ==
            (passed ? "PASS" : "FAIL"), "protected_verdict");
        Require(session.ObservedNonzeroSecret && session.Request!.Secret.All(value => value == 0) &&
            session.Request.Stdin.All(value => value == 0), "request_zeroization");
        string publicJson = JsonSerializer.Serialize(result.PublicDetails);
        Require(!publicJson.Contains(run) && !publicJson.Contains(binding.DeviceInstanceId) &&
            !publicJson.Contains(binding.PublishedInf), "public_identity_leak");
        ExpectFailure(() => connection.ExecuteForward(L0ForwardOperation.FirstSoundTest, port.Context));
        using WitnessedFirstSoundConnection rebuilt = Connect(store, binding, new(() => Completed(true)));
        ExpectFailure(() => rebuilt.ExecuteForward(L0ForwardOperation.FirstSoundTest, port.Context));
        for (int i = 6; i < 12; i++) _ = new L0Coordinator(store, port).Advance(run);
        _ = new L0Coordinator(store, port).Advance(run);
        _ = new L0Coordinator(store, port).Advance(run);
        Require(store.Load(run).CleanupAllowed && session.Calls == 1, "verified_recovery");
        _ = new L0Coordinator(store, port).Advance(run);
        ExpectFailure(() => store.Load(run));
    }

    private static void UncertainResult(RecoveryCardStore store, string mode)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        using CancellationTokenSource cancellation = new();
        if (mode == "cancel") cancellation.Cancel();
        SoftwareSession session = new(() => mode switch
        {
            "malformed" => CompletedBytes("{}", 0),
            "exception" => throw new InvalidOperationException("synthetic_process_failure"),
            "cancel" => throw new OperationCanceledException(cancellation.Token),
            "timeout" => ProcessResult(ProcessExecutionStatus.TimedOut, null, [], false, false),
            "cancel_drained" => ProcessResult(ProcessExecutionStatus.Cancelled, null, [], false, false),
            "alive" => ProcessResult(ProcessExecutionStatus.Completed, 0, [], true, false),
            "ambiguous" => ProcessResult(ProcessExecutionStatus.StartFailed, null, [], false, false),
            "drain" => ProcessResult(ProcessExecutionStatus.Completed, 0, Encoding.UTF8.GetBytes(Wire(true)), false, true),
            "invalid_pass" => CompletedBytes(Wire(true).Replace("14400000", "1", StringComparison.Ordinal), 0),
            _ => throw new InvalidOperationException(),
        });
        using (WitnessedFirstSoundConnection connection = Connect(store, binding, session, cancellation.Token))
            ExpectFailure(() => new L0Coordinator(store, Port(connection)).Advance(run));
        bool stopped = mode is "malformed" or "timeout" or "cancel_drained" or "invalid_pass";
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.Started && session.Calls == 1, "uncertain_started");
        Require((store.Load(run).ReadFirstSoundStop() is not null) == stopped, "uncertain_stop_proof");
        SoftwareSession restartedSession = new(() => Completed(true));
        using WitnessedFirstSoundConnection restarted = Connect(store, binding, restartedSession);
        CapturePort port = Port(restarted);
        L0CoordinatorResult reconciliation = new L0Coordinator(store, port).Advance(run);
        Require(reconciliation.Action == L0ActionKind.ReconcileStarted && restartedSession.Calls == 0 &&
            store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown, "restart_no_child");
        for (int i = 6; i < 11; i++) _ = new L0Coordinator(store, port).Advance(run);
        L0CoordinatorResult blocked = new L0Coordinator(store, port).Advance(run);
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown &&
            restartedSession.Calls == 0, "unknown_not_audio_pass");
        if (!stopped)
        {
            Require(blocked.Action == L0ActionKind.Blocked && blocked.Reason == "unresolved_obligations" &&
                !store.Load(run).CleanupAllowed, "uncertain_restoration_blocked");
            return;
        }
        Require(blocked.Action == L0ActionKind.BeginRecovery && blocked.Operation == "final_restoration",
            "stopped_unknown_recovery");
        _ = new L0Coordinator(store, port).Advance(run);
        _ = new L0Coordinator(store, port).Advance(run);
        Require(store.Load(run).CleanupAllowed && restartedSession.Calls == 0, "stopped_unknown_cleanup");
        _ = new L0Coordinator(store, port).Advance(run);
        ExpectFailure(() => store.Load(run));
    }

    private static void BindingFailures(RecoveryCardStore store)
    {
        for (int i = 0; i < 8; i++)
        {
            (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
            WitnessedFirstSoundBinding wrong = i switch
            {
                0 => binding with { RunId = Guid.NewGuid().ToString("D") },
                1 => binding with { SourceCommit = new string('a', 40) },
                2 => binding with { SourceTree = new string('b', 40) },
                3 => binding with { ArtifactManifestSha256 = new string('a', 64) },
                4 => binding with { ApprovalDigest = new string('a', 64) },
                5 => binding with { ProcessPinSetSha256 = new string('b', 64) },
                6 => binding with { DeviceInstanceId = "ROOT\\FUKAMINVIRTUALAUDIOCABLE\\OTHER" },
                _ => binding with { PublishedInf = "oem99.inf" },
            };
            SoftwareSession session = new(() => Completed(true));
            using WitnessedFirstSoundConnection connection = Connect(store, wrong, session);
            ExpectFailure(() => connection.ExecuteForward(L0ForwardOperation.FirstSoundTest));
            ExpectFailure(() => new L0Coordinator(store, Port(connection)).Advance(run));
            Require(session.Calls == 0, "binding_child_started");
        }
    }

    private static void SavingFailures(RecoveryCardStore store, string root)
    {
        foreach (bool afterResult in new[] { false, true })
        {
            (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
            string path = Path.Combine(root, run, "recovery-card.json");
            FileAttributes attributes = File.GetAttributes(path);
            SoftwareSession session = new(() => Completed(true));
            using WitnessedFirstSoundConnection connection = Connect(store, binding, session);
            if (afterResult) session.BeforeReturn = () => File.SetAttributes(path, attributes | FileAttributes.ReadOnly);
            else File.SetAttributes(path, attributes | FileAttributes.ReadOnly);
            try { ExpectFailure(() => new L0Coordinator(store, Port(connection)).Advance(run)); }
            finally { File.SetAttributes(path, attributes); }
            Require(session.Calls == (afterResult ? 1 : 0), "save_failure_launch_count");
            if (afterResult)
            {
                SoftwareSession nextSession = new(() => Completed(true));
                using WitnessedFirstSoundConnection next = Connect(store, binding, nextSession);
                _ = new L0Coordinator(store, Port(next)).Advance(run);
                Require(nextSession.Calls == 0 && store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown,
                    "result_save_failure_retry");
            }
        }
    }

    private static void ExpiredAndStaleContext(RecoveryCardStore store)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        SoftwareSession session = new(() => Completed(true));
        using WitnessedFirstSoundConnection connection = Connect(store, binding, session);
        CapturePort port = Port(connection);
        port.BeforeExecute = () => { RecoveryCard card = store.Load(run); store.Save(card); };
        ExpectFailure(() => new L0Coordinator(store, port).Advance(run));
        Require(session.Calls == 0, "stale_revision_launched");
        ExpectFailure(() => port.Context!.ReadStartedCard("first_sound_test"));
    }

    private static void EvidenceCannotChangeVerdict(RecoveryCardStore store)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        using WitnessedFirstSoundConnection connection = Connect(store, binding, new(() => Completed(false)));
        _ = new L0Coordinator(store, Port(connection)).Advance(run);
        RecoveryCard card = store.Load(run);
        card.Payload.Steps[5].State = RecoveryCard.Completed;
        ExpectFailure(() => store.Save(card));
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.Failed, "fail_relabel_persisted");
        PrivateStepEvidenceV1 evidence = store.Load(run).ConsumePrivateRecoveryState(state => state.Evidence["first_sound_test"]);
        evidence.FirstSound!.Verdict = "PASS";
        ExpectFailure(() => evidence.FirstSound.Validate(evidence.ReadbackSha256));
        evidence.FirstSound.Verdict = "FAIL";
        evidence.FirstSound.PublicResultJson += " ";
        ExpectFailure(() => evidence.FirstSound.Validate(evidence.ReadbackSha256));
        ExpectFailure(() => Connect(RecoveryCardStore.Production(), binding, new(() => Completed(true))));
    }

    private static void LegacyCardWithoutStopField(RecoveryCardStore store, string root)
    {
        (string run, _) = Prepare(store);
        string path = Path.Combine(root, run, "recovery-card.json");
        JsonObject envelope = JsonNode.Parse(File.ReadAllText(path))!.AsObject();
        JsonObject payload = envelope["payload"]!.AsObject();
        // Exact historical V1 wire shape: the newly added field is absent, not explicit null.
        payload.Remove("protectedFirstSoundStop");
        byte[] oldPayload = Encoding.UTF8.GetBytes(payload.ToJsonString());
        try { envelope["payloadSha256"] = RecoveryCard.Sha256Hex(oldPayload); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(oldPayload); }
        File.WriteAllText(path, envelope.ToJsonString());
        RecoveryCard legacy = store.Load(run);
        Require(legacy.Payload.ProtectedFirstSoundStop is null &&
            legacy.Payload.Steps[5].State == RecoveryCard.NotStarted, "legacy_stop_wire_load");
        store.Save(legacy);
        JsonObject saved = JsonNode.Parse(File.ReadAllText(path))!["payload"]!.AsObject();
        Require(!saved.ContainsKey("protectedFirstSoundStop") &&
            store.Load(run).ReadFirstSoundStop() is null, "legacy_stop_wire_save");
        Require(SelfTests.RunFreshProcess(root, run, "selftest-private-consume",
            "fresh_private_selectors_recovered"), "legacy_stop_wire_fresh_process");
    }

    private static void StopProofCannotBeRebound(RecoveryCardStore store)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        using (WitnessedFirstSoundConnection connection = Connect(store, binding,
            new(() => CompletedBytes("{}", 0))))
            ExpectFailure(() => new L0Coordinator(store, Port(connection)).Advance(run));
        RecoveryCard original = store.Load(run);
        Require(original.ReadFirstSoundStop() is not null, "malformed_stop_proof_missing");
        (string otherRun, _) = Prepare(store);
        RecoveryCard other = store.Load(otherRun);
        other.Begin("first_sound_test");
        other.Payload.ProtectedFirstSoundStop = original.Payload.ProtectedFirstSoundStop;
        ExpectFailure(() => store.Save(other));
        Require(store.Load(otherRun).Payload.Steps[5].State == RecoveryCard.NotStarted, "foreign_stop_persisted");
        using WitnessedFirstSoundConnection wrongPin = Connect(store,
            binding with { ProcessPinSetSha256 = new string('b', 64) }, new(() => Completed(true)));
        ExpectFailure(() => new L0Coordinator(store, Port(wrongPin)).Advance(run));
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.Started, "wrong_pin_reconciled");

        PrivateFirstSoundStopV1 proof = original.ReadFirstSoundStop()!;
        string digest = proof.Digest();
        proof.Status = "Rejected";
        ExpectFailure(() => proof.Validate(proof.Digest()));
        proof.Status = "Completed";
        proof.StdoutBytes = -1;
        ExpectFailure(() => proof.Validate(proof.Digest()));
        proof.StdoutBytes = 2;
        proof.StderrBytes = 1;
        ExpectFailure(() => proof.Validate(digest));
        // Recomputed hashes still cannot relabel an ordinary step/result as stop proof.
        PrivateStepEvidenceV1 evidence = original.ConsumePrivateRecoveryState(state => state.Evidence["driver_install"]);
        evidence.FirstSoundStop = proof;
        ExpectFailure(() => evidence.Validate("driver_install", true, false,
            original.ConsumePrivateRecoveryState(state => state.Payload)));

        original.Payload.ProtectedFirstSoundStop = null;
        store.Save(original);
        using WitnessedFirstSoundConnection missing = Connect(store, binding, new(() => Completed(true)));
        _ = new L0Coordinator(store, Port(missing)).Advance(run);
        Require(store.Load(run).UnresolvedObligations().Contains("first_sound_test"), "missing_stop_closed");

        (string goodRun, WitnessedFirstSoundBinding goodBinding) = Prepare(store);
        CapturePort? captured = null;
        using WitnessedFirstSoundConnection good = Connect(store, goodBinding, new(() => Completed(true)));
        captured = Port(good);
        _ = new L0Coordinator(store, captured).Advance(goodRun);
        ExpectFailure(() => captured.Context!.RecordFirstSoundStop(SelfTests.PrivateEvidence("first_sound_test", goodRun)));
    }

    private static void StopProofFreshProcess(RecoveryCardStore store, string root)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        SoftwareSession initialSession = new(() => CompletedBytes("{}", 0));
        using (WitnessedFirstSoundConnection initial = Connect(store, binding, initialSession))
            ExpectFailure(() => new L0Coordinator(store, Port(initial)).Advance(run));
        Require(store.Load(run).ReadFirstSoundStop() is not null, "fresh_process_stop_not_saved");
        // Existing guarded synthetic child loads, decrypts and validates the full card in another
        // OS process. It does not launch LiveAudio or mutate the card.
        Require(SelfTests.RunFreshProcess(root, run, "selftest-private-consume",
            "fresh_private_selectors_recovered"), "fresh_process_stop_decode");
        SoftwareSession restartedSession = new(() => Completed(true));
        using WitnessedFirstSoundConnection restarted = Connect(store, binding, restartedSession);
        _ = new L0Coordinator(store, Port(restarted)).Advance(run);
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown &&
            store.Load(run).ReadFirstSoundStop() is not null &&
            !store.Load(run).UnresolvedObligations().Contains("first_sound_test") &&
            initialSession.Calls == 1 && restartedSession.Calls == 0, "fresh_process_stop_no_relaunch");
    }

    private static void StopProofPrecedesResultSave(RecoveryCardStore store, string root)
    {
        (string run, WitnessedFirstSoundBinding binding) = Prepare(store);
        string path = Path.Combine(root, run, "recovery-card.json");
        FileAttributes attributes = File.GetAttributes(path);
        SoftwareSession session = new(() => Completed(true));
        using WitnessedFirstSoundConnection connection = Connect(store, binding, session);
        CapturePort port = Port(connection);
        port.AfterExecute = () =>
        {
            Require(store.Load(run).ReadFirstSoundStop() is not null, "stop_not_durable_before_result");
            File.SetAttributes(path, attributes | FileAttributes.ReadOnly);
        };
        try { ExpectFailure(() => new L0Coordinator(store, port).Advance(run)); }
        finally { File.SetAttributes(path, attributes); }
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.Started &&
            store.Load(run).ReadFirstSoundStop() is not null, "result_save_lost_stop");
        SoftwareSession restartedSession = new(() => Completed(true));
        using WitnessedFirstSoundConnection restarted = Connect(store, binding, restartedSession);
        _ = new L0Coordinator(store, Port(restarted)).Advance(run);
        Require(store.Load(run).Payload.Steps[5].State == RecoveryCard.OutcomeUnknown &&
            !store.Load(run).UnresolvedObligations().Contains("first_sound_test") &&
            session.Calls == 1 && restartedSession.Calls == 0, "result_save_stop_reconciliation");
    }

    private sealed class CapturePort(IL0CoordinatorPort inner) : IL0CoordinatorPort
    {
        internal IL0ExecutionContext? Context { get; private set; }
        internal Action? BeforeExecute { get; set; }
        internal Action? AfterExecute { get; set; }
        public L0PortExecution Execute(string operation, IL0ExecutionContext context)
        {
            Context = context;
            BeforeExecute?.Invoke();
            L0PortExecution result = inner.Execute(operation, context);
            AfterExecute?.Invoke();
            return result;
        }
        public L0PortReconciliation Reconcile(string operation) => inner.Reconcile(operation);
        public string CollectRestorationSample(string operation) => inner.CollectRestorationSample(operation);
    }

    private sealed class SoftwarePlatform(string run) : IFirstSoundConnection
    {
        public L0ApprovalReadiness GetApprovalReadiness() => new(false, false);
        public L0PortExecution ExecuteForward(L0ForwardOperation operation, IL0ExecutionContext? context = null) =>
            throw new GateS2Exception("synthetic_platform_forward_unavailable");
        public L0PortExecution ExecuteRecovery(L0RecoveryOperation operation) =>
            new(false, SelfTests.PrivateEvidence(RecoveryName(operation), run));
        public L0PortReconciliation ReconcileForward(L0ForwardOperation operation) =>
            throw new GateS2Exception("synthetic_platform_reconciliation_unavailable");
        public L0PortReconciliation ReconcileRecovery(L0RecoveryOperation operation) =>
            new(RecoveryCard.Completed, false, SelfTests.PrivateEvidence(RecoveryName(operation), run));
        public string CollectFinalRestorationSample() => SelfTests.StableRestoration;
        private static string RecoveryName(L0RecoveryOperation operation) => operation switch
        {
            L0RecoveryOperation.WvacAudioRestore => "wvac_audio_restore",
            L0RecoveryOperation.DriverUninstall => "driver_uninstall",
            L0RecoveryOperation.CertificateCleanup => "certificate_cleanup",
            L0RecoveryOperation.SecurityRestore => "security_restore",
            L0RecoveryOperation.RebootAfterSecurityRestore => "reboot_after_security_restore",
            L0RecoveryOperation.FinalRestoration => "final_restoration",
            _ => throw new GateS2Exception("invalid_recovery_operation"),
        };
    }

    private sealed class SoftwareSession(Func<ProcessExecutionResult> response) : IFirstSoundSoftwareSession
    {
        public string PinSetSha256 => Pin;
        internal int Calls { get; private set; }
        internal Action? BeforeReturn { get; set; }
        internal FixedProcessRequest? Request { get; private set; }
        internal bool ObservedNonzeroSecret { get; private set; }
        public ValueTask<ProcessExecutionResult> RunAsync(FixedProcessRequest request, CancellationToken cancellationToken)
        {
            Calls++;
            Request = request;
            ObservedNonzeroSecret = request.Secret.Any(value => value != 0);
            Require(request.Operation == FixedProcessOperation.LiveAudioFirstSound &&
                request.Arguments.SequenceEqual(new[] { "first-sound", "--selector-stdin" }) &&
                FixedProcessCatalog.Validate(request), "nonfixed_child_request");
            ProcessExecutionResult result = response();
            BeforeReturn?.Invoke();
            return ValueTask.FromResult(result);
        }
    }

    private static ProcessExecutionResult Completed(bool passed) => CompletedBytes(Wire(passed), passed ? 0 : 8);
    private static ProcessExecutionResult CompletedBytes(string text, int code) =>
        ProcessResult(ProcessExecutionStatus.Completed, code, Encoding.UTF8.GetBytes(text), false, false);
    private static ProcessExecutionResult ProcessResult(ProcessExecutionStatus status, int? code, byte[] bytes,
        bool alive, bool drain) => new(status, code, bytes, bytes.Length, StrictJson.Sha256Hex(bytes),
            0, StrictJson.Sha256Hex([]), alive, drain, true);

    internal static string Wire(bool passed)
    {
        string[] names = ["role_bind", "open_shared_cable_a", "open_shared_cable_b", "short_cable_a",
            "short_cable_b", "short_simultaneous", "five_minute_simultaneous", "stop_residual"];
        var steps = names.Take(passed ? 8 : 5).Select((name, i) =>
        {
            bool stepPassed = passed || i != 4;
            int seconds = i is >= 3 and <= 5 ? 10 : i == 6 ? 300 : 0;
            return new
            {
                step = name, system_monotonic_elapsed_seconds = seconds == 0 ? 1 : seconds,
                unbiased_elapsed_seconds = seconds == 0 ? 1 : seconds,
                frames = stepPassed ? (i == 7 ? 14_400_000L : seconds * 48_000L) : 1,
                verdict = stepPassed ? "PASS" : "FAIL",
                reason = !stepPassed ? "integrity_failure" : i == 0 ? "roles_bound" :
                    i < 3 ? "shared_open_only_pass" : i == 7 ? "stop_residual_clean" : "audio_case_pass",
            };
        });
        return JsonSerializer.Serialize(new
        {
            status = passed ? "first_sound_pass" : "first_sound_failure", defaults_unchanged = true,
            details = new { schema = "WVAC_FIRST_SOUND_V1", fixed_sequence = true,
                public_wire_excludes_raw_identity = true, steps, verdict = passed ? "PASS" : "FAIL",
                reason = passed ? "first_sound_sequence_pass" : "integrity_failure" },
        });
    }

    private static void ExpectFailure(Action action)
    {
        try { action(); }
        catch (Exception exception) when (exception is not OutOfMemoryException) { return; }
        throw new GateS2Exception("witnessed_expected_failure");
    }
    private static void Require(bool condition, string reason)
    {
        if (!condition) throw new GateS2Exception("witnessed_" + reason);
    }
}
