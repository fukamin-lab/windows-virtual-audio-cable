using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Wvac.ProofOperator;

namespace Wvac.FirstSoundGateS2;

internal static class SecurityReadbackSelfTests
{
    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private static JsonObject Document() => new()
    {
        ["code"] = SecurityReadbackDecoder.Code, ["version"] = 1, ["mutatesSystem"] = false,
        ["bootIdentityReadSucceeded"] = true,
        ["bootTimeUtc"] = "2026-01-01T00:00:00.0000000Z",
        ["volumeIdentityReadSucceeded"] = true, ["volumeIdentitySha256"] = new string('a', 64),
        ["secureBootReadSucceeded"] = true, ["secureBoot"] = true,
        ["hvciReadSucceeded"] = true, ["hvciConfigured"] = true, ["hvciRunning"] = true,
        ["codeIntegrityReadSucceeded"] = true, ["kmciEnabled"] = true, ["kmciStrict"] = true,
        ["kmciAudit"] = false, ["runtimeTestSigning"] = false,
        ["bitLockerReadSucceeded"] = true, ["bitLockerProtection"] = "on",
        ["bitLockerVolumeStatus"] = "FullyEncrypted", ["bitLockerLockStatus"] = "Unlocked",
        ["bitLockerEncryptionPercentage"] = 100, ["bcdReadSucceeded"] = true,
        ["testSigning"] = new JsonObject { ["present"] = false, ["value"] = null },
        ["noIntegrityChecks"] = new JsonObject { ["present"] = true, ["value"] = false },
    };
    private static byte[] Bytes(JsonObject value) => Encoding.UTF8.GetBytes(value.ToJsonString());
    internal static bool RunIsolated()
    {
        string root = Path.Combine(Path.GetTempPath(), $"wvac-s2-synthetic-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(root); ProtectedAcl.ProtectDirectory(root);
            var store = new RecoveryCardStore(root);
            return Run(store) && RunnerSecurityObservationSelfTests.Run(store, root);
        }
        finally { SelfTests.DeleteSyntheticRoot(root); }
    }
    internal static bool Run(RecoveryCardStore store)
    {
        SourceGetterRequestBoundary();
        DecoderMatrix();
        using (var port = new Port(new Clock()))
        using (var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock))
        {
            var pair = collector.CaptureAsync().AsTask().GetAwaiter().GetResult();
            Require(port.Calls == 2 && port.Released && pair.First.SampleId != pair.Second.SampleId &&
                pair.First.CapturedAtUtc < pair.Second.CapturedAtUtc && !pair.NativeOrigin &&
                !pair.RecoveryAccessProven && !pair.LiveAdmission, "software_only_pair");
            Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
            Require(port.Calls == 2 && port.Previous?.ConfirmAfter() == false, "consumed_and_closed_invocation");
        }
        foreach (string mode in new[] { "no_before", "no_after", "double_before", "double_after",
            "after_without_before", "previous_invocation", "not_run", "alive", "drain", "throw", "null",
            "nonzero", "stderr", "hash", "length", "malformed", "boot", "volume", "bcd_presence",
            "security", "same_time", "backwards", "future_boot", "stale_first" })
            foreach (int call in new[] { 1, 2 }) Failure(store, mode, call);
        foreach (var status in Enum.GetValues<ProcessExecutionStatus>().Where(x => x != ProcessExecutionStatus.Completed))
            Failure(store, status.ToString(), 1);
        foreach (int check in new[] { 1, 2, 3, 4, 5, 6, 7, 11, 12 })
            foreach (bool dispose in new[] { false, true }) RevalidationFailure(store, check, dispose);
        RevalidationFailure(store, 6, false, stale: true);
        RevalidationFailure(store, 12, false, stale: true);
        ConcurrentDispose(store);
        ConcurrentAttempt(store);
        CancellationMatrix(store);
        Reject(() => SoftwareSecurityObservationCollector.ForSoftwareVerification(
            new RecoveryCardStore(Path.Combine(Path.GetTempPath(), "wvac-not-synthetic")), new Port(new Clock()), new Clock()));
        return true;
    }
    private static void SourceGetterRequestBoundary()
    {
        var request = SecurityGetterSourceContract.Request();
        Require(FixedProcessCatalog.Validate(request) &&
            request.Executable == FixedExecutable.WindowsPowerShell &&
            request.Arguments.SequenceEqual(new[] { "-NoLogo", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-File", @".\tools\Get-WvacSecurityReadbackData.ps1" }) &&
            request.Stdin.Length == 0 && request.Secret.Length == 0 &&
            request.MaximumStdoutBytes == SecurityReadbackDecoder.MaximumBytes &&
            request.MaximumStderrBytes == 512 && request.Timeout == TimeSpan.FromMinutes(2), "source_getter_fixed_request");
        var changed = new FixedProcessRequest(request.Operation, request.Executable,
            request.Arguments.Append("caller-selector"), [], request.MaximumStdinBytes,
            request.MaximumStdoutBytes, request.MaximumStderrBytes, request.Timeout);
        Require(!FixedProcessCatalog.Validate(changed), "source_getter_rejects_selector");
        Require(!ProductionFixedProcessBindingCatalog.IsProductionSessionOperation(request.Operation) &&
            !SecurityGetterSourceContract.NativeCollectorConnected &&
            !SecurityGetterSourceContract.DeclaredPathsAreHeldClosure &&
            SecurityGetterSourceContract.RemainingClosureObligations.Count != 0, "source_getter_not_native_capability");
    }
    private static void DecoderMatrix()
    {
        var good = Document(); var data = SecurityReadbackDecoder.Decode(Bytes(good));
        Require(data.TestSigning == SecurityBcdElement.Absent && data.NoIntegrityChecks == SecurityBcdElement.ExplicitOff,
            "bcd_presence_preserved");
        foreach (string name in good.Select(x => x.Key).ToArray())
        {
            var missing = Document(); missing.Remove(name); Reject(() => SecurityReadbackDecoder.Decode(Bytes(missing)));
            var wrong = Document(); wrong[name] = null; Reject(() => SecurityReadbackDecoder.Decode(Bytes(wrong)));
        }
        foreach (string name in good.Select(x => x.Key).Where(x => x.EndsWith("ReadSucceeded", StringComparison.Ordinal)))
        { var failed = Document(); failed[name] = false; Reject(() => SecurityReadbackDecoder.Decode(Bytes(failed))); }
        foreach (var mutate in new Action<JsonObject>[] {
            x => x["nativeOrigin"] = true, x => x["code"] = "WVAC_PRIVATE_SECURITY_READBACK_V1",
            x => x["version"] = 2, x => x["mutatesSystem"] = true,
            x => x["bootTimeUtc"] = "2026-01-01T00:00:00+00:00",
            x => x["volumeIdentitySha256"] = "not-an-identity",
            x => x["bitLockerEncryptionPercentage"] = 101, x => x["bitLockerEncryptionPercentage"] = "100",
            x => x["bitLockerProtection"] = "unknown", x => x["bitLockerLockStatus"] = "unknown",
            x => x["bitLockerVolumeStatus"] = "unknown",
            x => x["testSigning"] = new JsonObject { ["present"] = false, ["value"] = false },
            x => x["testSigning"] = new JsonObject { ["present"] = true, ["value"] = null },
            x => x["testSigning"]!["extra"] = true })
        { var malformed = Document(); mutate(malformed); Reject(() => SecurityReadbackDecoder.Decode(Bytes(malformed))); }
        string json = good.ToJsonString();
        foreach (byte[] malformed in new[] { Array.Empty<byte>(), new byte[SecurityReadbackDecoder.MaximumBytes + 1],
            Encoding.UTF8.GetBytes(json + json), Encoding.UTF8.GetBytes(json.Insert(1, "\"version\":1,")),
            Encoding.UTF8.GetBytes(json.Replace("\"present\":false", "\"present\":false,\"present\":false")),
            new byte[] { 0xff, 0xfe }, Encoding.UTF8.GetBytes("{\"code\":\"\u0000\"}") })
            Reject(() => SecurityReadbackDecoder.Decode(malformed));
        var unsafeState = Document(); unsafeState["secureBoot"] = false; unsafeState["kmciEnabled"] = false;
        unsafeState["bitLockerProtection"] = "off"; unsafeState["bitLockerVolumeStatus"] = "FullyDecrypted";
        unsafeState["bitLockerLockStatus"] = "Locked"; unsafeState["bitLockerEncryptionPercentage"] = 0;
        Require(!SecurityReadbackDecoder.Decode(Bytes(unsafeState)).SecureBoot, "unsafe_data_is_not_baseline");
        Require(data.ToString() == nameof(SecurityReadbackData), "private_data_not_formatted");
    }
    private sealed class Port(Clock clock, string mode = "pass", int failCall = 1) : ISoftwareSecurityReadbackPort
    {
        internal Clock Clock = clock;
        internal int Calls, Checks;
        internal bool Held = true, Released;
        internal Action<int>? OnCheck;
        internal SoftwareSecurityObservationCollector.Invocation? Previous;
        internal TaskCompletionSource<bool>? Entered, Continue;
        internal int PauseCall = 1;
        internal byte[]? LastStdout;
        public bool Revalidate() { int count = ++Checks; OnCheck?.Invoke(count); return Held && !Released; }
        public async ValueTask<ProcessExecutionResult> CaptureAsync(SoftwareSecurityObservationCollector.Invocation invocation,
            CancellationToken cancellationToken)
        {
            int call = ++Calls; string current = call == failCall ? mode : "pass";
            if (current == "previous_invocation") { Previous?.ConfirmBefore(); Previous?.ConfirmAfter(); }
            else if (current == "after_without_before") invocation.ConfirmAfter();
            else
            {
                if (current != "no_before") invocation.ConfirmBefore();
                if (current == "double_before") invocation.ConfirmBefore();
                if (Entered is not null && call == PauseCall)
                { Entered.TrySetResult(true); await Continue!.Task.ConfigureAwait(false); }
                if (current != "no_after") invocation.ConfirmAfter();
                if (current == "double_after") invocation.ConfirmAfter();
            }
            Previous = invocation;
            if (current == "throw") throw new InvalidOperationException("synthetic");
            if (current == "null") return null!;
            var document = Document();
            // Identity/state drift matters only when the two individually valid observations differ.
            if (current == "boot") document["bootTimeUtc"] = "2026-01-02T00:00:00.0000000Z";
            if (current == "volume") document["volumeIdentitySha256"] = new string('b', 64);
            if (current == "bcd_presence") document["testSigning"] = new JsonObject { ["present"] = true, ["value"] = false };
            if (current == "security") document["secureBoot"] = false;
            if (current == "future_boot") document["bootTimeUtc"] = Clock.Now.AddDays(1).ToString(
                "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
            byte[] bytes = current == "malformed" ? Encoding.UTF8.GetBytes("{}") : Bytes(document);
            LastStdout = bytes;
            if (current != "same_time") Clock.Now = Clock.Now.AddSeconds(current == "backwards" ? -1 : 1);
            if (current == "stale_first") Clock.Now = Clock.Now.AddMinutes(6);
            var status = Enum.TryParse<ProcessExecutionStatus>(current, out var parsed) ? parsed : ProcessExecutionStatus.Completed;
            return new(status, current == "nonzero" ? 1 : 0, bytes, current == "length" ? bytes.Length + 1 : bytes.Length,
                current == "hash" ? new string('c', 64) : RecoveryCard.Sha256Hex(bytes), current == "stderr" ? 1 : 0,
                RecoveryCard.Sha256Hex([]), current == "alive", current == "drain", current != "not_run");
        }
        public void Dispose() => Released = true;
    }
    private static void Failure(RecoveryCardStore store, string mode, int call)
    {
        // With the first sample changed, the second must still run for valid-but-different data.
        using var port = new Port(new Clock(), mode, call);
        using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
        Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
        int calls = port.Calls;
        Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
        Require(port.Calls == calls && calls <= 2, "no_retry_" + mode);
        if (call == 1 && mode is not ("boot" or "volume" or "bcd_presence" or "security"))
            Require(calls == 1, "first_failure_no_second_" + mode);
        bool unknown = mode is "alive" or "drain" or "throw" or "null" or "Rejected" or "StartFailed" or
            "ContainmentUnavailable" or "ExitDrainUncertain";
        Require(collector.Quarantined == unknown && port.Released != unknown, "stop_resources_" + mode);
    }
    private static void RevalidationFailure(RecoveryCardStore store, int check, bool dispose, bool stale = false)
    {
        using var port = new Port(new Clock());
        using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
        port.OnCheck = count => {
            if (count != check) return;
            if (stale) port.Clock.Now = port.Clock.Now.AddMinutes(6);
            else if (dispose) collector.Dispose(); else port.Held = false;
        };
        Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
        Require(port.Calls <= 2 && port.Released, "revocation_or_stale_publication");
    }
    private static void ConcurrentDispose(RecoveryCardStore store)
    {
        using var port = new Port(new Clock()) { Entered = new(TaskCreationOptions.RunContinuationsAsynchronously),
            Continue = new(TaskCreationOptions.RunContinuationsAsynchronously) };
        using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
        Task<SoftwareSecurityObservationPair> capture = collector.CaptureAsync().AsTask();
        Require(port.Entered.Task.Wait(TimeSpan.FromSeconds(5)), "capture_entered");
        Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
        collector.Dispose(); Require(!port.Released, "dispose_defers_active_capture");
        port.Continue.TrySetResult(true); Reject(() => capture.GetAwaiter().GetResult());
        Require(port.Released && port.Calls == 1, "dispose_discards_sample_no_second_call");
    }
    private static void ConcurrentAttempt(RecoveryCardStore store)
    {
        using var port = new Port(new Clock()) { Entered = new(TaskCreationOptions.RunContinuationsAsynchronously),
            Continue = new(TaskCreationOptions.RunContinuationsAsynchronously) };
        using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
        Task<SoftwareSecurityObservationPair> capture = collector.CaptureAsync().AsTask();
        Require(port.Entered.Task.Wait(TimeSpan.FromSeconds(5)), "concurrent_capture_entered");
        Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
        port.Continue.TrySetResult(true);
        var pair = capture.GetAwaiter().GetResult();
        Require(port.Released && port.Calls == 2 && !pair.NativeOrigin, "one_concurrent_winner");
    }
    private static void CancellationMatrix(RecoveryCardStore store)
    {
        foreach (string mode in new[] { "pass", "alive", "drain", "throw" })
        {
            using var cancellation = new CancellationTokenSource();
            using var port = new Port(new Clock(), mode, 2) {
                Entered = new(TaskCreationOptions.RunContinuationsAsynchronously),
                Continue = new(TaskCreationOptions.RunContinuationsAsynchronously), PauseCall = 2 };
            using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
            var capture = collector.CaptureAsync(cancellation.Token).AsTask();
            Require(port.Entered.Task.Wait(TimeSpan.FromSeconds(5)), "second_capture_entered");
            cancellation.Cancel(); port.Continue.TrySetResult(true);
            Reject(() => capture.GetAwaiter().GetResult());
            Reject(() => collector.CaptureAsync().AsTask().GetAwaiter().GetResult());
            bool unknown = mode != "pass";
            Require(port.Calls == 2 && collector.Quarantined == unknown && port.Released != unknown &&
                port.LastStdout?.All(x => x == 0) == true, "cancel_after_result_classification_" + mode);
        }
        foreach (bool atPublication in new[] { false, true })
        {
            using var cancellation = new CancellationTokenSource();
            using var port = new Port(new Clock());
            using var collector = SoftwareSecurityObservationCollector.ForSoftwareVerification(store, port, port.Clock);
            if (atPublication) port.OnCheck = count => { if (count == 12) cancellation.Cancel(); };
            else cancellation.Cancel();
            Reject(() => collector.CaptureAsync(cancellation.Token).AsTask().GetAwaiter().GetResult());
            Require(port.Calls == (atPublication ? 2 : 0) && port.Released && !collector.Quarantined,
                "cancel_before_call_or_publication");
        }
    }
    private static void Reject(Action action)
    {
        try { action(); } catch (Exception ex) when (ex is GateS2Exception or InvalidOperationException or OperationCanceledException) { return; }
        throw new GateS2Exception("security_selftest_expected_rejection");
    }
    private static void Require(bool value, string reason)
    { if (!value) throw new GateS2Exception("security_selftest_" + reason); }
}
