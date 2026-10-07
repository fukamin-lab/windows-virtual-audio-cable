using System.Text.Json;
using Wvac.ProofOperator;
using FakeLease = Wvac.FirstSoundGateS2.WitnessedOwnershipBridgeSelfTests.FakeLease;
using FakeAudio = Wvac.FirstSoundGateS2.WitnessedOwnershipBridgeSelfTests.FakeAudio;

namespace Wvac.FirstSoundGateS2;

// Synthetic state/race verification only. No native file, endpoint, process or recovery action.
internal static class WitnessedPostChildCustodySelfTests
{
    internal static bool Run(RecoveryCardStore store, string root)
    {
        StopPredicateMatrix();
        FirstSoundProcessPortSelfTests.Run();
        foreach (string mode in new[] { "pass", "failure", "malformed", "null_exit", "stderr",
            "TimedOut", "Cancelled", "OutputLimitExceeded", "SecretChannelUnavailable" })
            StoppedReadOnly(store, root, mode);
        StopSaveFailure(store, root);
        foreach (string mode in new[] { "no_acquire", "no_before", "no_after", "after_without_before",
            "double_before", "double_after", "disposed_lease", "not_run", "Rejected", "StartFailed",
            "ContainmentUnavailable", "ExitDrainUncertain", "alive", "drain", "throw",
            "before_failure", "after_failure", "final_break", "final_cross_break", "dormant" })
            ClosedCustody(store, root, mode);
        BorrowPrecedesChild(store, root);
        ChildPrecedesBorrow(store, root);
        CrossCustodyPublication(store, root);
        foreach (bool dispose in new[] { false, true }) PostChildBorrowInvalidated(store, root, dispose);
        return true;
    }

    private static void StopPredicateMatrix()
    {
        foreach (var status in Enum.GetValues<ProcessExecutionStatus>())
        foreach (bool ran in new[] { false, true })
        foreach (bool alive in new[] { false, true })
        foreach (bool uncertain in new[] { false, true })
        {
            using var result = new ProcessExecutionResult(status, null, [], 0, RecoveryCard.Sha256Hex([]),
                0, RecoveryCard.Sha256Hex([]), alive, uncertain, ran);
            bool terminal = status is ProcessExecutionStatus.Completed or ProcessExecutionStatus.TimedOut or
                ProcessExecutionStatus.Cancelled or ProcessExecutionStatus.OutputLimitExceeded or
                ProcessExecutionStatus.SecretChannelUnavailable;
            Require(FirstSoundProcessStopObservation.IsStopped(result) == (terminal && ran && !alive && !uncertain),
                "same_invocation_stop_matrix");
        }
    }

    private sealed class Context : IDisposable
    {
        internal readonly WitnessedProcessSessionSelfTests.Reader Candidate = new(), Files = new();
        internal readonly WitnessedProcessSessionSelfTests.Runner Runner;
        internal readonly WitnessedProcessSession Session;
        internal readonly WitnessedFirstSoundBinding Binding;
        internal readonly WitnessedOwnershipPreparation Preparation;
        internal readonly FakeLease Lease = new();
        internal readonly FakeAudio Audio = new();
        internal readonly WitnessedS2OwnershipReader Reader;
        internal readonly RecoveryCardStore Store;
        internal Context(RecoveryCardStore store, string root, string mode = "pass", bool arm = true)
        {
            Store = store; Runner = new(mode);
            Session = WitnessedProcessSession.PrepareForSoftwareVerification(Path.Combine(root, "candidate-profile"),
                store, new(SelfTests.SourceCommit, SelfTests.SourceTree), Candidate, Files, Runner);
            Runner.Session = Session;
            Binding = WitnessedRecoverySelfTests.PrepareProcessCard(store, Session.PinSetSha256);
            Preparation = Prepare();
            Reader = Open(Lease);
            if (arm) Session.ArmForSoftwareVerification(store, Binding);
        }
        internal WitnessedOwnershipPreparation Prepare()
        {
            var frame = WitnessedOwnershipBridgeSelfTests.Frame(); var time = DateTimeOffset.UtcNow.AddSeconds(-1);
            return WitnessedOwnershipPreparation.ForSoftwareVerification(Store, frame, time, frame,
                time.AddMilliseconds(100), Session);
        }
        internal WitnessedS2OwnershipReader Open(FakeLease lease) =>
            WitnessedS2OwnershipReader.ForSoftwareVerification(Store, Binding.RunId, Binding.PublishedInf,
                Preparation, new byte[32], lease, Audio, Session);
        internal FirstSoundProcessPort Port() => new(Session, Binding.RunId, Binding.DeviceInstanceId,
            Binding.PublishedInf, new byte[32]);
        internal bool ResourcesHeld => Candidate.Leases.Concat(Files.Leases).All(x => !x.Disposed);
        public void Dispose() { Reader.Dispose(); Audio.Dispose(); Session.Dispose(); }
    }

    private static void StoppedReadOnly(RecoveryCardStore store, string root, string mode)
    {
        using var context = new Context(store, root, mode);
        Require(context.Reader.TryRead(out var before), "prepared_reader");
        int stopCalls = 0;
        using var port = context.Port();
        if (mode is "pass" or "failure")
        {
            var evidence = port.RunOnceAsync(default, _ => stopCalls++).AsTask().GetAwaiter().GetResult();
            Require(evidence.Passed == (mode == "pass"), "audio_result_independent");
        }
        else Denied(() => port.RunOnceAsync(default, _ => stopCalls++).AsTask().GetAwaiter().GetResult());
        Require(stopCalls == 1 && context.Runner.Calls == 1 && context.ResourcesHeld &&
            context.Reader.TryRead(out var after) && before.SampleId != after.SampleId, "stopped_existing_reader");
        using var details = JsonDocument.Parse(JsonSerializer.Serialize(context.Session.PublicDetails));
        Require(details.RootElement.GetProperty("childMayHaveRun").GetBoolean() &&
            details.RootElement.GetProperty("executionConsumed").GetBoolean() &&
            details.RootElement.GetProperty("custodyPhase").GetString() == "post_child_read_only" &&
            !details.RootElement.GetProperty("liveAdmission").GetBoolean(), "stop_diagnostics_are_observation");
        using var retry = context.Port();
        Denied(() => retry.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
        Denied(() => context.Session.ArmForSoftwareVerification(store, context.Binding));
        Denied(() => context.Prepare());
        var freshLease = new FakeLease();
        Denied(() => context.Open(freshLease));
        Require(freshLease.Disposes == 1 && freshLease.Reads == 0 && context.Runner.Calls == 1 &&
            context.Reader.TryRead(out _) && store.Load(context.Binding.RunId).ReadFirstSoundStop() is null,
            "no_new_acquisition_or_fabricated_durable_stop");
        context.Files.Break();
        Require(!context.Reader.TryRead(out var rejected) && rejected is null, "post_stop_break_closes");
    }

    private static void StopSaveFailure(RecoveryCardStore store, string root)
    {
        using var context = new Context(store, root, "malformed");
        int calls = 0;
        using var port = context.Port();
        Denied(() => port.RunOnceAsync(default, _ => {
            calls++; throw new GateS2Exception("synthetic_stop_save_failure");
        }).AsTask().GetAwaiter().GetResult());
        Require(calls == 1 && context.Reader.TryRead(out _) &&
            store.Load(context.Binding.RunId).ReadFirstSoundStop() is null &&
            store.Load(context.Binding.RunId).Payload.Steps[5].State == RecoveryCard.Started,
            "read_does_not_repair_failed_stop_save");
    }

    private static void ClosedCustody(RecoveryCardStore store, string root, string mode)
    {
        string runnerMode = mode is "before_failure" or "after_failure" or "final_break" or "final_cross_break" or "dormant" ? "pass" : mode;
        using var context = new Context(store, root, runnerMode, arm: mode != "dormant");
        if (mode == "before_failure") context.Runner.BeforeConfirmation = context.Files.Break;
        if (mode == "after_failure") context.Runner.AfterConfirmation = context.Files.Break;
        if (mode == "final_break") context.Runner.BeforeReturn = () => context.Files.OnConfirm = context.Files.Break;
        if (mode == "final_cross_break") context.Runner.BeforeReturn = () => context.Files.OnConfirm = context.Candidate.Break;
        int stops = 0;
        using var port = context.Port();
        Denied(() => port.RunOnceAsync(default, _ => stops++).AsTask().GetAwaiter().GetResult());
        Require(stops == 0 && !context.Reader.TryRead(out var sample) && sample is null, "incomplete_custody_closed_" + mode);
        int queries = context.Lease.Reads + context.Audio.Reads;
        Require(!context.Reader.TryRead(out sample) && sample is null &&
            queries == context.Lease.Reads + context.Audio.Reads, "closed_reader_no_revival");
        Denied(() => context.Prepare());
        Denied(() => context.Session.ArmForSoftwareVerification(store, context.Binding));
        using var retry = context.Port();
        Denied(() => retry.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
        Require(context.Runner.Calls == (mode == "dormant" ? 0 : 1), "closed_no_second_child");
        context.Session.Dispose();
        bool quarantine = mode is "Rejected" or "StartFailed" or "ContainmentUnavailable" or
            "ExitDrainUncertain" or "alive" or "drain" or "throw";
        Require(context.Candidate.Leases.Concat(context.Files.Leases).All(x => x.Disposed == !quarantine),
            "closed_or_quarantined_" + mode);
    }

    private static void BorrowPrecedesChild(RecoveryCardStore store, string root)
    {
        using var context = new Context(store, root);
        using var borrow = context.Session.BorrowForHeldOwnershipRead(native: false);
        using var port = context.Port();
        Denied(() => port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult());
        Require(context.Runner.Calls == 0 && context.ResourcesHeld, "borrow_prevents_child_start");
        Denied(() => borrow.Publish(() => true));
        context.Session.Dispose();
        Require(context.ResourcesHeld, "rejected_launch_borrow_retains_resources");
        borrow.Dispose();
        Require(context.Candidate.Leases.Concat(context.Files.Leases).All(x => x.Disposed), "borrow_release_after_dispose");
    }

    private static void ChildPrecedesBorrow(RecoveryCardStore store, string root)
    {
        using var context = new Context(store, root, "blocked");
        using var port = context.Port();
        var running = port.RunOnceAsync(default).AsTask();
        try
        {
            Require(context.Runner.Before && !running.IsCompleted, "child_in_flight");
            using var details = JsonDocument.Parse(JsonSerializer.Serialize(context.Session.PublicDetails));
            Require(details.RootElement.GetProperty("childMayHaveRun").GetBoolean() &&
                details.RootElement.GetProperty("executionConsumed").GetBoolean() &&
                details.RootElement.GetProperty("custodyPhase").GetString() == "in_flight",
                "in_flight_diagnostics_conservative");
            Denied(() => context.Prepare());
            var lease = new FakeLease(); Denied(() => context.Open(lease));
            Require(lease.Disposes == 1 && lease.Reads == 0 && !context.Reader.TryRead(out _) &&
                context.Lease.Reads == 0 && context.Audio.Reads == 0 && context.ResourcesHeld, "child_prevents_read_acquisition");
        }
        finally { context.Runner.Gate.TrySetResult(); }
        Require(running.GetAwaiter().GetResult().Passed && !context.Reader.TryRead(out _) &&
            context.ResourcesHeld, "failed_mid_child_reader_stays_revoked");
    }

    private static void CrossCustodyPublication(RecoveryCardStore store, string root)
    {
        using var context = new Context(store, root);
        using var port = context.Port();
        Require(port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult().Passed, "cross_custody_ready");
        using var borrow = context.Session.BorrowForHeldOwnershipRead(native: false);
        Denied(() => borrow.Publish(() => {
            // On the publication recheck, process files invalidate candidate leases already scanned.
            context.Files.OnConfirm = context.Candidate.Break;
            return true;
        }));
        Require(!context.Reader.TryRead(out _) && context.ResourcesHeld, "cross_custody_sample_discarded");
        context.Session.Dispose();
        Require(context.ResourcesHeld, "cross_custody_borrow_retained");
        borrow.Dispose();
        Require(context.Candidate.Leases.Concat(context.Files.Leases).All(x => x.Disposed), "cross_custody_terminal_release");
    }

    private static void PostChildBorrowInvalidated(RecoveryCardStore store, string root, bool dispose)
    {
        using var context = new Context(store, root);
        using var port = context.Port();
        Require(port.RunOnceAsync(default).AsTask().GetAwaiter().GetResult().Passed, "post_child_ready");
        context.Audio.BlockFirst = true;
        var reading = Task.Run(() => { bool ok = context.Reader.TryRead(out var sample); return (ok, sample); });
        try
        {
            Require(context.Audio.Entered.Wait(TimeSpan.FromSeconds(5)), "post_child_borrow_entered");
            if (dispose) context.Session.Dispose(); else context.Files.Break();
            Require(context.ResourcesHeld, "post_child_invalidated_borrow_retains_resources");
        }
        finally { context.Audio.Release.Set(); }
        Require(reading.Wait(TimeSpan.FromSeconds(5)) && !reading.Result.ok && reading.Result.sample is null &&
            !context.Reader.TryRead(out _), "post_child_invalidated_capture_not_published");
        context.Session.Dispose();
        Require(context.Candidate.Leases.Concat(context.Files.Leases).All(x => x.Disposed), "post_child_borrow_terminal_release");
    }

    private static void Denied(Action action)
    {
        try { action(); } catch (Exception e) when (e is GateS2Exception or OperatorException) { return; }
        throw new GateS2Exception("post_child_expected_rejection");
    }
    private static void Require(bool condition, string reason)
    { if (!condition) throw new GateS2Exception("post_child_" + reason); }
}
