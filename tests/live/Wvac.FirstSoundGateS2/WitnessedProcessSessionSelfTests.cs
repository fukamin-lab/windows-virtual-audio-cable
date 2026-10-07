using System.Security.Cryptography;
using System.Text;
using NAudio.CoreAudioApi;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedProcessSessionSelfTests
{
    internal static bool Run(RecoveryCardStore store, string root)
    {
        NamespaceCompletionSelfTests.Run();
        string fixture = Path.Combine(root, "candidate-profile");
        string output = Path.Combine(fixture, "tests/live/Wvac.LiveAudio/bin/Release/net10.0-windows10.0.26100.0/win-x64");
        Directory.CreateDirectory(output);
        File.WriteAllBytes(Path.Combine(output, "Wvac.LiveAudio.exe"), []);
        File.WriteAllBytes(Path.Combine(output, "Wvac.LiveAudio.dll"), []);
        string moduleOutput = WitnessedModuleAssociation.Output(fixture);
        Directory.CreateDirectory(moduleOutput);
        foreach (var descriptor in WitnessedModuleAssociation.SoftwareDescriptors(fixture))
            File.WriteAllBytes(descriptor.Path, []);
        string foreign = Path.Combine(output, "foreign.dll");
        var raceCandidate = new Reader(); var raceProcess = new Reader();
        var raceNames = new Namespaces(foreign);
        ExpectFailure(() => WitnessedProcessSession.PrepareForSoftwareVerification(fixture, store,
            new(SelfTests.SourceCommit, SelfTests.SourceTree), raceCandidate,
            new WitnessedCandidateIdentityReader(raceProcess, raceNames), new Runner()));
        Require(raceNames.Acquisitions == 1 && raceNames.Disposals == 1 &&
            raceCandidate.Leases.Concat(raceProcess.Leases).All(x => x.Disposed), "namespace_insertion_after_catalog_rejected");
        File.Delete(foreign);
        string empty = Path.Combine(root, "empty-runtime-namespace"); Directory.CreateDirectory(empty);
        string emptyDigest = WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(empty);
        File.WriteAllBytes(Path.Combine(empty, "hostfxr.dll"), []);
        Require(WindowsFixedFileIdentityReader.ReadWitnessedNamespaceSha256(empty) != emptyDigest,
            "empty_namespace_insertion_changes_domain");
        using (var dormant = Prepare(new(), new(), new()))
        {
            var run = Guid.NewGuid().ToString("D");
            using var port = Port(dormant, new(run, SelfTests.SourceCommit, SelfTests.SourceTree,
                WitnessedArtifactCandidateProfile.ManifestSha256, new('d', 64), dormant.PinSetSha256,
                SelfTests.ExpectedDeviceInstanceId(run), "oem42.inf"));
            ExpectFailure(() => port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
            ExpectFailure(() => dormant.Resolve(FixedProcessOperation.CollectPins, FixedExecutable.WindowsPowerShell));
        }
        foreach (string fault in new[] { "hash", "missing", "reparse", "namespace" })
        {
            var candidate = new Reader(); var process = new Reader(fault);
            ExpectFailure(() => Prepare(candidate, process, new()));
            Require(candidate.Leases.Concat(process.Leases).All(x => x.Disposed), "process_failed_prepare_cleanup");
        }
        foreach (string mode in new[] { "pass", "malformed", "alive", "drain", "throw" })
        {
            var candidate = new Reader(); var process = new Reader(); var runner = new Runner(mode);
            var session = Prepare(candidate, process, runner); runner.Session = session;
            var binding = WitnessedRecoverySelfTests.PrepareProcessCard(store, session.PinSetSha256);
            session.ArmForSoftwareVerification(store, binding);
            using var port = Port(session, binding);
            if (mode == "pass") Require(port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult().Passed, "current_fixed_child_pass");
            else ExpectFailure(() => port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
            Require(runner.Calls == 1 && runner.Before && runner.Request!.Secret.All(x => x == 0) &&
                runner.Request.Stdin.All(x => x == 0), "current_fixed_request_zeroized");
            using var retry = Port(session, binding);
            ExpectFailure(() => retry.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
            Require(runner.Calls == 1, "current_process_no_retry");
            session.Dispose();
            bool quarantine = mode is "alive" or "drain" or "throw";
            Require(candidate.Leases.Concat(process.Leases).All(x => x.Disposed == !quarantine),
                "current_process_quarantine_without_break_" + mode);
        }
        foreach (string mode in new[] { "candidate", "process", "dispose", "uncertain_dispose" })
        {
            var candidate = new Reader(); var process = new Reader(); var runner = new Runner("blocked");
            var session = Prepare(candidate, process, runner); runner.Session = session;
            var binding = WitnessedRecoverySelfTests.PrepareProcessCard(store, session.PinSetSha256);
            session.ArmForSoftwareVerification(store, binding);
            using var port = Port(session, binding);
            var task = port.RunOnceAsync(default).AsTask();
            Require(runner.Before && !task.IsCompleted, "current_process_in_flight");
            if (mode == "candidate") candidate.Break();
            else if (mode == "process") process.Break();
            else session.Dispose();
            Require(runner.Lease!.BreakRequested.IsCompleted && runner.Lease.BreakCancellationToken.IsCancellationRequested,
                "current_break_reaches_runner_" + mode);
            Require(candidate.Leases.Concat(process.Leases).All(x => !x.Disposed), "in_flight_custody_held");
            runner.Uncertain = mode == "uncertain_dispose";
            runner.Gate.SetResult();
            ExpectFailure(() => task.GetAwaiter().GetResult());
            session.Dispose();
            Require(candidate.Leases.Concat(process.Leases).All(x => x.Disposed == !runner.Uncertain),
                "in_flight_terminal_disposal_" + mode);
        }
        foreach (string mode in new[] { "not_started", "forward_closed", "binding", "selector", "candidate_break", "location", "legacy" })
        {
            var candidate = new Reader(); var process = new Reader(); var runner = new Runner(mode);
            using var session = Prepare(candidate, process, runner); runner.Session = session;
            var binding = WitnessedRecoverySelfTests.PrepareProcessCard(store, session.PinSetSha256, mode != "not_started");
            if (mode == "binding")
            {
                ExpectFailure(() => session.ArmForSoftwareVerification(store, binding with { ProcessPinSetSha256 = new('f', 64) }));
                continue;
            }
            if (mode == "legacy")
            {
                var legacy = Guid.NewGuid().ToString("D"); var request = SelfTests.Request(legacy);
                store.Create(RecoveryCard.Create(request));
                ExpectFailure(() => session.ArmForSoftwareVerification(store, new(legacy, request.SourceCommit,
                    request.SourceTree, request.ArtifactManifestSha256, request.ApprovalDigest, session.PinSetSha256,
                    SelfTests.ExpectedDeviceInstanceId(legacy), "oem42.inf")));
                continue;
            }
            session.ArmForSoftwareVerification(store, binding);
            if (mode == "forward_closed")
            {
                var closed = store.Load(binding.RunId); closed.Payload.ForwardClosed = true; store.Save(closed);
            }
            if (mode == "candidate_break") candidate.Break();
            if (mode == "selector") binding = binding with { PublishedInf = "oem43.inf" };
            using var port = Port(session, binding);
            ExpectFailure(() => port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
            Require(runner.Launched == 0, "admission_failure_before_launch_" + mode);
        }
        AudioPrimitive();
        foreach (string fault in new[] { "hash", "late" })
        {
            Reader candidate = new(), process = new(fault);
            WitnessedNamespaceDiagnostics diagnostics = new();
            ExpectFailure(() => WitnessedProcessSession.PrepareForSoftwareVerification(fixture, store,
                new(SelfTests.SourceCommit, SelfTests.SourceTree), candidate, process, new Runner(), diagnostics));
            Require(diagnostics.Observations.Count == 1 &&
                diagnostics.Observations[0].ObservedAt == (fault == "late" ? NamespaceObservationStage.ProcessConfirm :
                    NamespaceObservationStage.ProcessOpen) && !process.ReadAfterDispose &&
                candidate.Leases.Concat(process.Leases).All(x => x.Disposed), "process_completion_before_dispose_" + fault);
        }
        NamespaceDiagnosticPrivacy();
        Reader captureCandidate = new(), captureProcess = new();
        using (var captureSession = Prepare(captureCandidate, captureProcess, new()))
        {
            _ = captureSession.PublicDetails; // Custody valid before collection.
            captureProcess.BreakWhenCapture = true;
            WitnessedNamespaceDiagnostics diagnostics = new();
            ExpectFailure(() => captureSession.CurrentReadback(diagnostics));
            Require(diagnostics.Observations.Count > 0, "completion_during_readback_cannot_pass");
        }
        return true;

        WitnessedProcessSession Prepare(Reader candidate, Reader process, Runner runner) =>
            WitnessedProcessSession.PrepareForSoftwareVerification(fixture, store,
                new(SelfTests.SourceCommit, SelfTests.SourceTree), candidate, process, runner);
    }
    private static void NamespaceDiagnosticPrivacy()
    {
        WitnessedNamespaceDiagnostics empty = new();
        Require(System.Text.Json.JsonSerializer.Serialize(empty.PublicDetails).Contains("\"completionStatus\":\"not_observed\""),
            "no_completion_is_not_observed");
        WitnessedNamespaceDiagnostics failures = new();
        var firstFailure = NamespaceCompletionObservation.Unavailable with { };
        var secondFailure = NamespaceCompletionObservation.Unavailable with { };
        failures.Capture("witnessed/dotnet/host/fxr/membership", firstFailure);
        failures.Capture("witnessed/dotnet/shared/Microsoft.NETCore.App/membership", secondFailure);
        failures.Capture("witnessed/dotnet/host/fxr/membership", firstFailure);
        Require(failures.Observations.Count == 2, "distinct_capture_failures_retained");
        WitnessedNamespaceDiagnostics diagnostics = new();
        var observation = NamespaceCompletionObservation.FromResult(false, 996, 24, 24, null);
        diagnostics.Capture("witnessed/dotnet/host/fxr/6.0.35/membership", observation);
        diagnostics.Mark(NamespaceObservationStage.Readback);
        diagnostics.Capture("witnessed/dotnet/host/fxr/6.0.35/membership", observation);
        Require(diagnostics.Observations.Count == 1 && diagnostics.Observations[0].RuntimeVersion == "6.0.35" &&
            diagnostics.Observations[0].ObservedAt == NamespaceObservationStage.CandidateOpen, "diagnostic_first_copy_retained");
        foreach (string suffix in new[] { "6.0.35/private-user/membership", "private-user/membership", "6.0.35-secret/membership",
            "6.0.35/membership/private-user", "123456789012345678901234567890123456/membership" })
            Require(WitnessedNamespaceDiagnostics.Classify("witnessed/dotnet/host/fxr/" + suffix) == ("other", null),
                "diagnostic_private_suffix_rejected");
        var unknown = NamespaceCompletionObservation.FromResult(false, 5, 0, 24, null);
        diagnostics.Capture("C:/private-user/raw-endpoint", unknown);
        string json = System.Text.Json.JsonSerializer.Serialize(diagnostics.PublicDetails);
        Require(!json.Contains("private-user") && !json.Contains("raw-endpoint") &&
            WitnessedNamespaceDiagnostics.PublicReason("witnessed_process_custody_invalid:C:/private-user") ==
                "witnessed_process_custody_invalid", "diagnostic_no_private_name_or_reason");
        for (int i = 0; i < 70; i++) diagnostics.Capture("unknown", unknown with { Win32Error = i });
        Require(diagnostics.Observations.Count == 64 && System.Text.Json.JsonSerializer.Serialize(diagnostics.PublicDetails)
            .Contains("\"truncated\":true"), "diagnostic_bounded_copies");
    }
    private static FirstSoundProcessPort Port(WitnessedProcessSession session, WitnessedFirstSoundBinding binding) =>
        new(session, binding.RunId, binding.DeviceInstanceId, binding.PublishedInf,
            Enumerable.Range(1, 32).Select(x => (byte)x).ToArray());
    private static void AudioPrimitive()
    {
        var defaults = (from flow in new[] { DataFlow.Render, DataFlow.Capture }
            from role in new[] { Role.Console, Role.Multimedia, Role.Communications }
            select new DefaultRoleObservation(flow, role, true, flow.ToString())).ToArray();
        ControlObservation[] controls = [new(DataFlow.Render, "Render", true, 7000, false, 0.700031),
            new(DataFlow.Capture, "Capture", true, 8000, true, 0.8)];
        Require(AudioSnapshot.WitnessedBaseline(defaults, controls).OrdinaryControls[0].Volume == 0.700031,
            "ordinary_private_primitive");
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults[..5], controls));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0], controls[0], controls[1]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0] with { Readable = false }, controls[1]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0] with { VolumeBasisPoints = 10001 }, controls[1]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0] with { ExactVolume = null }, controls[1]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline(defaults, [controls[0] with { ExactVolume = double.NaN }, controls[1]]));
        ExpectFailure(() => AudioSnapshot.WitnessedBaseline([.. defaults[..5], defaults[0]], controls));
    }
    internal sealed class Reader(string mode = "ok") : IFixedFileIdentityReader
    {
        internal List<Lease> Leases = [];
        internal bool Late => mode == "late";
        internal bool ReadAfterDispose;
        internal bool ExtraModuleByte;
        internal Action? OnContentRead;
        internal Action? OnConfirm;
        internal bool BreakWhenCapture;
        private readonly CancellationTokenSource _break = new();
        internal void Break() => _break.Cancel();
        public IFixedFileIdentityLease OpenVerified(FixedBindingPath path)
        {
            if (mode == "missing") throw new GateS2Exception("software_missing_process_file");
            bool file = path.Kind == FixedBindingPathKind.File;
            var candidate = file && path.LogicalId.StartsWith("witnessed-candidate/file/", StringComparison.Ordinal)
                ? WitnessedArtifactCandidateProfile.Files.Single(x => path.LogicalId == "witnessed-candidate/file/" + x.Path) : null;
            byte[]? content = file && path.LogicalId.StartsWith("witnessed/modules/", StringComparison.Ordinal)
                ? WitnessedModuleAssociationSelfTests.BytesForRole(path.LogicalId.Split('/')[^1], mode) : null;
            if (content is not null && mode == "module_pe") content = [1, 2, 3];
            if (content is not null && ExtraModuleByte) content = [.. content, 17];
            var identity = new FixedFileIdentity(path.LogicalId, path.Kind, 1, (ulong)Leases.Count + 1,
                candidate?.Bytes ?? content?.Length ?? 10, 1, (file ? 0u : (uint)FileAttributes.Directory) |
                (mode == "reparse" ? (uint)FileAttributes.ReparsePoint : 0),
                candidate?.Sha256 ?? (content is not null ? RecoveryCard.Sha256Hex(content) : mode == "namespace" ? new('f', 64) : path.ExpectedMembershipSha256 ?? new('a', 64)));
            var lease = new Lease(this, identity, mode == "hash", content, mode); Leases.Add(lease); return lease;
        }
        internal sealed class Lease(Reader owner, FixedFileIdentity identity, bool invalid, byte[]? content, string mode) : IFixedFileContentLease
        {
            internal bool Disposed;
            private int _confirmations;
            private readonly NamespaceCompletionObservation _completion =
                NamespaceCompletionObservation.FromResult(false, 995, 0, 24, null);
            public NamespaceCompletionObservation? NamespaceCompletion
            {
                get {
                    if (Disposed) { owner.ReadAfterDispose = true; throw new InvalidOperationException(); }
                    if (owner.BreakWhenCapture) owner.Break();
                    return invalid || (owner.Late && _confirmations > 1) || owner.BreakWhenCapture ? _completion : null;
                }
            }
            public byte[] ReadVerifiedFileBytes(int maximumBytes)
            {
                if (Disposed || content is null || content.Length > maximumBytes || mode == "module_unavailable")
                    throw new GateS2Exception("software_module_content_unavailable");
                owner.OnContentRead?.Invoke();
                return mode == "module_hash" ? [.. content, 1] : content.ToArray();
            }
            public FixedFileIdentity Identity => identity;
            public Task BreakRequested => Task.Delay(Timeout.Infinite, owner._break.Token);
            public CancellationToken BreakCancellationToken => owner._break.Token;
            public bool IsBreakRequested => owner._break.IsCancellationRequested;
            public bool ConfirmCurrent()
            {
                owner.OnConfirm?.Invoke();
                return !Disposed && !invalid && !IsBreakRequested && (!owner.Late || ++_confirmations <= 1);
            }
            public void Dispose() => Disposed = true;
        }
    }
    private sealed class Namespaces(string insertion) : IDirectoryNamespaceLeaseFactory
    {
        internal int Acquisitions, Disposals;
        public IDirectoryNamespaceLease Acquire(string path)
        {
            Acquisitions++; File.WriteAllBytes(insertion, []); return new Namespace(this);
        }
        private sealed class Namespace(Namespaces owner) : IDirectoryNamespaceLease
        {
            private static readonly Task Never = Task.Delay(Timeout.Infinite);
            public Task BreakRequested => Never;
            public CancellationToken BreakCancellationToken => CancellationToken.None;
            public bool IsBreakRequested => false;
            public void Dispose() => owner.Disposals++;
        }
    }
    internal sealed class Runner(string mode = "pass") : IFixedProcessRunner
    {
        internal WitnessedProcessSession? Session;
        internal FixedProcessRequest? Request;
        internal IFixedProcessBindingLease? Lease;
        internal readonly TaskCompletionSource Gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Calls, Launched;
        internal bool Before, Uncertain;
        internal Action? BeforeConfirmation, AfterConfirmation, BeforeReturn;
        public async ValueTask<ProcessExecutionResult> RunAsync(FixedProcessRequest request, CancellationToken cancellationToken)
        {
            Calls++; Request = request;
            var location = Session!.Resolve(request.Operation, request.Executable);
            if (mode == "location") location = location with { WorkingDirectory = Path.GetTempPath() };
            if (mode == "no_acquire") return Result(ProcessExecutionStatus.Completed, []);
            using var lease = Session.TryAcquire(request, location); Lease = lease;
            if (lease is null) return Result(ProcessExecutionStatus.Rejected, []);
            BeforeConfirmation?.Invoke();
            if (mode == "after_without_before") lease.ConfirmAfterExecution();
            Before = mode == "no_before" || lease.ConfirmBeforeExecution();
            if (!Before) return Result(ProcessExecutionStatus.Rejected, []);
            if (mode == "double_before") lease!.ConfirmBeforeExecution();
            Launched++;
            if (mode == "throw") throw new GateS2Exception("software_runner_unknown");
            if (mode == "blocked") await Gate.Task;
            AfterConfirmation?.Invoke();
            if (mode == "disposed_lease") lease!.Dispose();
            bool after = mode == "no_after" || lease!.ConfirmAfterExecution();
            if (mode == "double_after") lease!.ConfirmAfterExecution();
            if (lease.BreakRequested.IsCompleted) lease.ReportBreakContainment(!Uncertain);
            byte[] wire = Encoding.UTF8.GetBytes(mode == "malformed" ? "{}" : WitnessedFirstSoundConnectionSelfTests.Wire(mode != "failure"));
            var status = Enum.TryParse<ProcessExecutionStatus>(mode, out var terminal) ? terminal :
                after ? ProcessExecutionStatus.Completed : ProcessExecutionStatus.Cancelled;
            BeforeReturn?.Invoke();
            return new(status, mode == "null_exit" || status != ProcessExecutionStatus.Completed ? null : mode == "failure" ? 8 : 0,
                wire, wire.Length, RecoveryCard.Sha256Hex(wire), mode == "stderr" ? 1 : 0, RecoveryCard.Sha256Hex([]),
                mode == "alive" || Uncertain, mode == "drain" || Uncertain, mode != "not_run");
        }
        private static ProcessExecutionResult Result(ProcessExecutionStatus status, byte[] wire) =>
            new(status, null, wire, wire.Length, RecoveryCard.Sha256Hex(wire), 0, RecoveryCard.Sha256Hex([]), false, false, false);
    }
    private static void ExpectFailure(Action action)
    {
        try { action(); } catch (Exception e) when (e is GateS2Exception or OperatorException) { return; }
        throw new GateS2Exception("current_process_expected_rejection");
    }
    private static void Require(bool condition, string reason) { if (!condition) throw new GateS2Exception(reason); }
}
