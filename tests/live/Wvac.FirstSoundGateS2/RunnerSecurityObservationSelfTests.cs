using System.Diagnostics;
using System.Text;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

// All child/Job/clock/file-identity implementations below are synthetic; no process/native getter is launched.
internal static class RunnerSecurityObservationSelfTests
{
    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = new(2026, 10, 9, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private static byte[] Data(bool changed = false) => Encoding.UTF8.GetBytes("""
        {"code":"WVAC_SECURITY_READBACK_DATA_V1","version":1,"mutatesSystem":false,
        "bootIdentityReadSucceeded":true,"bootTimeUtc":"2026-01-01T00:00:00.0000000Z",
        "volumeIdentityReadSucceeded":true,"volumeIdentitySha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "secureBootReadSucceeded":true,"secureBoot":true,"hvciReadSucceeded":true,"hvciConfigured":true,"hvciRunning":true,
        "codeIntegrityReadSucceeded":true,"kmciEnabled":true,"kmciStrict":true,"kmciAudit":false,"runtimeTestSigning":false,
        "bitLockerReadSucceeded":true,"bitLockerProtection":"on","bitLockerVolumeStatus":"FullyEncrypted",
        "bitLockerLockStatus":"Unlocked","bitLockerEncryptionPercentage":100,"bcdReadSucceeded":true,
        "testSigning":{"present":false,"value":null},"noIntegrityChecks":{"present":true,"value":false}}
        """.Replace("\"secureBoot\":true", changed ? "\"secureBoot\":false" : "\"secureBoot\":true"));

    internal static bool Run(RecoveryCardStore store, string root)
    {
        RunnerIssuerMatrix();
        string candidateRoot = Path.Combine(root, "runner-security-candidate");
        Directory.CreateDirectory(candidateRoot);
        foreach (var file in WitnessedArtifactCandidateProfile.Files)
        {
            string path = Path.Combine(candidateRoot, file.Path);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            if (file.Bytes is not null) File.WriteAllBytes(path, []);
        }
        var tooling = new WitnessedToolingSource(SelfTests.SourceCommit, SelfTests.SourceTree);
        using var candidate = WitnessedArtifactCandidate.OpenForSoftwareVerification(candidateRoot, store, tooling, tooling,
            WitnessedArtifactCandidateSelfTests.CreateSoftwareReader());
        int fixture = 0;
        (WitnessedSecurityCustodySession Owner, WitnessedSecurityCustodySelfTests.Reader Reader) Custody()
        {
            var reader = new WitnessedSecurityCustodySelfTests.Reader();
            var owner = WitnessedSecurityCustodySession.ForSoftwareVerification(
                WitnessedSecurityCustodySelfTests.Fixture(root, "runner-" + ++fixture), store, reader);
            return (owner, reader);
        }
        foreach (string fault in new[] { "pass", "before_commit", "after_commit", "after_readback" })
        {
            var (owner, reader) = Custody();
            using (owner)
            {
                var clock = new Clock(); var processes = new Processes(clock);
                using var collector = SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                    processes, new Jobs(), new ProcessClock(), clock);
                var pair = collector.CaptureAsync().AsTask().GetAwaiter().GetResult();
                Require(processes.Calls == 2 && pair.First.InvocationId != pair.Second.InvocationId &&
                    pair.First.CustodySha256 == pair.Second.CustodySha256 && !pair.NativeOrigin && !pair.LiveAdmission,
                    "same_runner_pair");
                Require(reader.Leases.All(x => !x.Disposed), "borrow_held_until_record");
                Reject(() => owner.BorrowForRead());
                Reject(() => SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                    new Processes(clock), new Jobs(), new ProcessClock(), clock));
                var records = SecurityObservationRecordStore.ForSoftwareVerification(store,
                    point => { if (point == fault) throw new GateS2Exception("injected_record_fault"); });
                var forgedPair = SoftwareSecurityObservationPair.CreateForSoftwareVerification(store, pair.First, pair.Second);
                Reject(() => records.Publish(collector, forgedPair));
                if (fault == "pass")
                {
                    var saved = collector.Record(pair, records);
                    Require(saved.Matches(pair) && records.ReadHistorical(pair.First.InvocationId!).Matches(pair), "record_readback");
                    Require(saved.ToString() == nameof(RecordedSecurityObservations), "private_record_not_formatted");
                    Require(!File.ReadAllText(records.PathForSoftwareVerification(pair.First.InvocationId!)).Contains("FullyEncrypted"),
                        "record_is_dpapi_encrypted");
                    var restarted = SecurityObservationRecordStore.ForSoftwareVerification(store);
                    Require(restarted.ReadHistorical(pair.First.InvocationId!).Matches(pair), "restart_historical_only");
                    string path = records.PathForSoftwareVerification(pair.First.InvocationId!);
                    byte[] retained = File.ReadAllBytes(path);
                    Reject(() => collector.Record(pair, records));
                    Require(File.ReadAllBytes(path).AsSpan().SequenceEqual(retained), "no_record_replace");
                    Reject(() => records.ReadHistorical("../foreign"));
                    string extra = Path.Combine(Path.GetDirectoryName(path)!, "foreign.bin");
                    File.WriteAllBytes(extra, []);
                    Reject(() => records.ReadHistorical(pair.First.InvocationId!));
                    File.Delete(extra);
                    File.WriteAllBytes(path, [.. retained, 1]);
                    Reject(() => records.ReadHistorical(pair.First.InvocationId!));
                    File.WriteAllBytes(path, retained); // Corrupt synthetic fixture only; publisher never replaces records.
                    Require(records.ReadHistorical(pair.First.InvocationId!).Matches(pair), "strict_envelope_readback");
                }
                else
                {
                    Reject(() => collector.Record(pair, records));
                    string path = records.PathForSoftwareVerification(pair.First.InvocationId!);
                    Require(Directory.Exists(Path.GetDirectoryName(path)), "failed_attempt_retained");
                    if (fault == "before_commit")
                        Require(!File.Exists(path) && Directory.GetFiles(Path.GetDirectoryName(path)!).Length == 1, "partial_retained");
                    else Require(records.ReadHistorical(pair.First.InvocationId!).Matches(pair), "committed_failure_retained");
                    Reject(() => collector.Record(pair, records));
                }
                Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
            }
            Require(reader.Leases.All(x => x.Disposed), "known_stop_releases_after_record");
        }
        foreach (string mode in new[] { "malformed", "changed", "nonzero", "stderr", "alive", "drain", "timeout", "stale", "backwards" })
            foreach (int failCall in new[] { 1, 2 })
            {
                var (owner, reader) = Custody();
                using (owner)
                {
                    var clock = new Clock(); var processes = new Processes(clock, mode, failCall);
                    using var collector = SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                        processes, new Jobs(() => processes.CurrentMode), new ProcessClock(() => processes.CurrentMode), clock);
                    Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
                    Require(processes.Calls == (mode == "changed" ? 2 : failCall), "failure_blocks_sample2_" + mode);
                    Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
                    if (mode is "alive" or "drain" or "timeout" or "nonzero" or "stderr" or "backwards")
                    {
                        Require(collector.Quarantined && reader.Leases.All(x => !x.Disposed), "unknown_association_retains_borrow_" + mode);
                        owner.Dispose();
                        Require(reader.Leases.All(x => !x.Disposed), "dispose_does_not_clear_quarantine_" + mode);
                    }
                    processes.Last?.ReleaseStreams();
                }
            }
        {
            var (owner, reader) = Custody();
            using (owner)
            {
                var clock = new Clock(); var processes = new Processes(clock);
                using var collector = SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                    processes, new Jobs(), new ProcessClock(), clock);
                processes.OnCreated = collector.Dispose;
                Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
                Require(processes.Calls == 1 && processes.Last?.Resumed == false && processes.Last.Terminations > 0,
                    "dispose_before_resume_stops_suspended_child");
            }
        }
        foreach (bool disposeCustody in new[] { false, true })
        {
            var (owner, reader) = Custody();
            using (owner)
            {
                var clock = new Clock(); var processes = new Processes(clock) { Pause = true };
                using var collector = SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                    processes, new Jobs(), new ProcessClock(), clock);
                var capture = collector.CaptureAsync().AsTask();
                Require(processes.Last?.Resumed == true && !capture.IsCompleted, "inflight_fake_child");
                if (disposeCustody) owner.Dispose(); else collector.Dispose();
                Reject(() => capture.WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult());
                Require(capture.IsCompleted && processes.Last!.Terminations > 0, "dispose_automatically_stops_child");
                Require(processes.Calls == 1, "dispose_blocks_second_child");
                if (disposeCustody) Require(collector.Quarantined && reader.Leases.All(x => !x.Disposed), "revoked_quarantine");
            }
        }
        {
            var (owner, reader) = Custody();
            using (owner)
            {
                var clock = new Clock(); var processes = new Processes(clock) { Pause = true, DelayStop = true };
                using var collector = SoftwareSecurityObservationCollector.ForRunnerSoftwareVerification(store, owner, candidate,
                    processes, new Jobs(), new ProcessClock(), clock);
                var capture = collector.CaptureAsync().AsTask();
                Require(processes.Last?.Resumed == true && !capture.IsCompleted, "delayed_stop_child");
                collector.Dispose();
                Require(processes.Last!.Terminations > 0 && reader.Leases.All(x => !x.Disposed), "stop_pending_holds_borrow");
                processes.Last.Finish(); // Explicitly release the synthetic delayed exit after termination was requested.
                Reject(() => capture.WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult());
                Require(capture.IsCompleted && processes.Calls == 1, "delayed_stop_never_starts_sample2");
            }
        }
        return true;
    }

    private static void RunnerIssuerMatrix()
    {
        foreach (string mode in new[] { "pass", "forged", "foreign_custody", "mutated", "revoked", "pending", "before", "after", "wrong_request" })
        {
            var clock = new Clock(); var processes = new Processes(clock); var binding = new BindingVerifier(mode);
            var runner = new FixedProcessRunner(new Locations(), binding, processes, new Jobs(), new ProcessClock());
            object custody = new();
            using var ticket = runner.CreateSecurityObservationInvocation(custody, new string('a', 64), clock);
            if (mode == "revoked") ticket.Dispose();
            if (mode == "pending")
            {
                using var fabricated = Result(Data());
                Require(ticket.Consume(custody, fabricated) is null, "pending_cannot_consume");
            }
            using var result = (mode == "wrong_request" ? runner.RunAsync(FixedProcessCatalog.Create(FixedProcessOperation.CollectReadiness), CancellationToken.None) :
                runner.RunSecurityObservationAsync(ticket, CancellationToken.None)).AsTask().GetAwaiter().GetResult();
            if (mode == "forged")
            {
                using var fabricated = Result(result.Stdout.ToArray());
                Require(ticket.Consume(custody, fabricated) is null, "identical_foreign_result_rejected");
            }
            if (mode == "mutated") result.Stdout[0] ^= 1;
            using var observation = ticket.Consume(mode == "foreign_custody" ? new object() : custody, result);
            Require((observation is not null) == (mode == "pass"), "issuer_" + mode);
            if (observation is not null)
            {
                result.Dispose();
                Require(SecurityReadbackDecoder.Decode(observation.Bytes).SecureBoot, "decode_private_snapshot");
                Require(observation.StartedAtUtc < observation.CapturedAtUtc, "runner_owns_times");
            }
            Require(ticket.Consume(custody, result) is null, "consume_once_" + mode);
            using var second = runner.RunSecurityObservationAsync(ticket, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            Require(second.Status == ProcessExecutionStatus.Rejected && processes.Calls <= 1, "no_relaunch_" + mode);
        }
        var foreignClock = new Clock(); var foreignProcesses = new Processes(foreignClock);
        var first = new FixedProcessRunner(new Locations(), new BindingVerifier(), foreignProcesses, new Jobs(), new ProcessClock());
        var other = new FixedProcessRunner(new Locations(), new BindingVerifier(), foreignProcesses, new Jobs(), new ProcessClock());
        using var foreignTicket = first.CreateSecurityObservationInvocation(new object(), new string('b', 64), foreignClock);
        using var rejected = other.RunSecurityObservationAsync(foreignTicket, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        Require(rejected.Status == ProcessExecutionStatus.Rejected && foreignProcesses.Calls == 0, "foreign_runner_never_creates");
    }
    private static ProcessExecutionResult Result(byte[] bytes) => new(ProcessExecutionStatus.Completed, 0, bytes, bytes.Length,
        RecoveryCard.Sha256Hex(bytes), 0, RecoveryCard.Sha256Hex([]), false, false, true);
    private sealed class Locations : IFixedProcessLocationResolver
    {
        public FixedProcessLocation Resolve(FixedProcessOperation operation, FixedExecutable executable) =>
            new(@"C:\wvac-software\powershell.exe", @"C:\wvac-software", new Dictionary<string, string>());
    }
    private sealed class BindingVerifier(string mode = "pass") : IFixedProcessBindingVerifier
    {
        public IFixedProcessBindingLease? TryAcquire(FixedProcessRequest request, FixedProcessLocation location) => new Binding(mode);
        private sealed class Binding(string mode) : IFixedProcessBindingLease
        {
            public Task BreakRequested => Never;
            public CancellationToken BreakCancellationToken => CancellationToken.None;
            public bool ConfirmBeforeExecution() => mode != "before";
            public bool ConfirmAfterExecution() => mode != "after";
            public void ReportBreakContainment(bool processTreeStopped) { }
            public void Dispose() { }
        }
    }
    private static readonly Task Never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously).Task;
    private sealed class ProcessClock(Func<string>? mode = null) : IProcessRunnerClock
    {
        public Task DelayAsync(ProcessDelayKind kind, TimeSpan delay, CancellationToken cancellationToken) =>
            kind == ProcessDelayKind.OperationTimeout && mode?.Invoke() != "timeout" ? Never : Task.CompletedTask;
    }
    private sealed class Processes(Clock clock, string mode = "pass", int failCall = 1) : IFixedChildProcessFactory
    {
        internal int Calls;
        internal string CurrentMode = "pass";
        internal Child? Last;
        internal bool Pause, DelayStop;
        internal Action? OnCreated;
        public bool SupportsAuditedSecretChannel => false;
        public FixedChildCreateResult TryCreateSuspended(ProcessStartInfo startInfo, bool createSecretChannel)
        {
            CurrentMode = ++Calls == failCall ? mode : "pass";
            Last = new(clock, CurrentMode, Pause, DelayStop);
            OnCreated?.Invoke();
            return FixedChildCreateResult.Created(Last);
        }
    }
    private sealed class Jobs(Func<string>? mode = null) : IKillOnCloseJobFactory
    {
        public IKillOnCloseJob? TryCreate() => new Job(mode);
        private sealed class Job(Func<string>? mode) : IKillOnCloseJob
        {
            private IFixedChildProcess? _child;
            public bool TryAssign(IFixedChildProcess process) { _child = process; return true; }
            public bool TryTerminate() { _child?.TryTerminateDirect(); return true; }
            public bool TryReadAccounting(out JobAccountingSnapshot snapshot)
            { snapshot = new(mode?.Invoke() == "alive" ? 1u : 0u); return true; }
            public bool TryClose() => true;
            public void Dispose() { }
        }
    }
    private sealed class Child : IFixedChildProcess
    {
        private readonly Clock _clock;
        private readonly string _mode;
        private readonly bool _pause;
        private readonly bool _delayStop;
        private readonly TaskCompletionSource _exit = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly DelayedStream? _delayed;
        internal bool Resumed;
        internal int Terminations;
        internal Child(Clock clock, string mode, bool pause, bool delayStop = false)
        {
            _clock = clock; _mode = mode; _pause = pause; _delayStop = delayStop;
            StandardOutput = mode == "drain" ? _delayed = new DelayedStream() :
                new MemoryStream(mode == "malformed" ? Encoding.UTF8.GetBytes("{}") : Data(mode == "changed"), false);
            StandardError = new MemoryStream(mode == "stderr" ? new byte[] { 1 } : [], false);
        }
        public Stream StandardOutput { get; }
        public Stream StandardError { get; }
        public bool HasSecretChannel => false;
        public bool TryUseProcessHandle(Func<IntPtr, bool> action) => action(new IntPtr(1));
        public ValueTask WriteStandardInputAsync(ReadOnlyMemory<byte> value, CancellationToken cancellationToken) => ValueTask.CompletedTask;
        public ValueTask CompleteStandardInputAsync(CancellationToken cancellationToken) => ValueTask.CompletedTask;
        public ValueTask WriteSecretAsync(ReadOnlyMemory<byte> value, CancellationToken cancellationToken) => ValueTask.CompletedTask;
        public ValueTask CompleteSecretAsync(CancellationToken cancellationToken) => ValueTask.CompletedTask;
        public void AbortStandardInput() { }
        public void AbortSecret() { }
        public bool TryResume()
        {
            Resumed = true;
            _clock.Now = _clock.Now.AddSeconds(_mode == "backwards" ? -1 : _mode == "stale" ? 301 : 1);
            if (!_pause && _mode != "timeout") Finish();
            return true;
        }
        internal void Finish() => _exit.TrySetResult();
        internal void ReleaseStreams() => _delayed?.Finish();
        public Task WaitForExitAsync(CancellationToken cancellationToken) => _exit.Task;
        public bool TryGetExitCode(out int exitCode) { exitCode = _mode == "nonzero" ? 1 : 0; return true; }
        public bool TryTerminateDirect() { Terminations++; if (!_delayStop) Finish(); return true; }
        public void Dispose() { StandardOutput.Dispose(); StandardError.Dispose(); }
    }
    private sealed class DelayedStream : MemoryStream
    {
        private readonly TaskCompletionSource<int> _end = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => new(_end.Task);
        internal void Finish() => _end.TrySetResult(0);
    }
    private static void Require(bool value, string label) { if (!value) throw new GateS2Exception("runner_security_selftest_" + label); }
    private static void Reject(Action action)
    {
        try { action(); } catch (Exception error) when (error is not OutOfMemoryException) { return; }
        throw new GateS2Exception("runner_security_selftest_expected_rejection");
    }
}
