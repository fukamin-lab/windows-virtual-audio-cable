using NAudio.CoreAudioApi;

namespace Wvac.FirstSoundGateS2;

internal static class WitnessedOwnershipBridgeSelfTests
{
    private const string RunId = "12345678-1234-4abc-8def-1234567890ab";
    private static readonly byte[] Key = new byte[32];
    internal static bool Run(RecoveryCardStore store, string root)
    {
        return NativeOriginAndFreeze(store) && FrameFailures() && PreparationFailures(store) &&
            StableReads(store) && TargetAndOrdinaryFailures(store) && QueryFailures(store) &&
            InputFailures(store) && SerializedDisposal(store) && BoundProcessLifetime(store, root);
    }

    private static DefaultRoleObservation[] Defaults() =>
        (from flow in new[] { DataFlow.Render, DataFlow.Capture }
         from role in new[] { Role.Console, Role.Multimedia, Role.Communications }
         select new DefaultRoleObservation(flow, role, true,
             flow == DataFlow.Render ? "ordinary-render" : "ordinary-capture")).ToArray();
    private static InventoryObservation[] Inventory() => [
        new(DataFlow.Render, DeviceState.Active, "ordinary-render", null),
        new(DataFlow.Capture, DeviceState.Active, "ordinary-capture", null),
        new(DataFlow.Render, DeviceState.Disabled, "ordinary-disabled", null) ];
    private static ControlObservation[] OrdinaryControls() => [
        new(DataFlow.Render, "ordinary-render", true, 5000, false, 0.5),
        new(DataFlow.Capture, "ordinary-capture", true, 7500, true, 0.75) ];
    internal static WitnessedOwnershipAudioFrame Frame() =>
        WitnessedOwnershipAudioFrame.From(Defaults(), Inventory(), OrdinaryControls());
    private static OwnershipControlRead[] Targets(double volume = 0, bool muted = true) =>
        OwnershipControlRead.Roles.Select((role, index) => new OwnershipControlRead(role,
            "target-" + role, new string((char)('a' + index), 64), volume, muted)).ToArray();
    private static WitnessedOwnershipAudioFrame FullFrame(OwnershipControlRead[]? values = null,
        InventoryObservation[]? ordinaryInventory = null, ControlObservation[]? ordinaryControls = null,
        DefaultRoleObservation[]? defaults = null)
    {
        values ??= Targets();
        var inventory = (ordinaryInventory ?? Inventory()).Concat(values.Select(x => new InventoryObservation(
            x.Role.EndsWith("playback", StringComparison.Ordinal) ? DataFlow.Render : DataFlow.Capture,
            DeviceState.Active, x.EndpointId, null))).ToArray();
        var controls = (ordinaryControls ?? OrdinaryControls()).Concat(values.Select(x => new ControlObservation(
            x.Role.EndsWith("playback", StringComparison.Ordinal) ? DataFlow.Render : DataFlow.Capture,
            x.EndpointId, true, (int)Math.Round(x.Volume * 10000), x.Muted, x.Volume))).ToArray();
        return WitnessedOwnershipAudioFrame.From(defaults ?? Defaults(), inventory, controls);
    }
    private static WitnessedOwnershipPreparation Prepare(RecoveryCardStore store,
        WitnessedOwnershipAudioFrame? frame = null)
    {
        frame ??= Frame(); var time = DateTimeOffset.UtcNow.AddSeconds(-1);
        return WitnessedOwnershipPreparation.ForSoftwareVerification(store, frame, time,
            frame, time.AddMilliseconds(100));
    }

    internal sealed class FakeLease : IObservedOwnershipLease
    {
        internal OwnershipControlRead[] Values = Targets();
        internal int Reads, Disposes, ThrowAt, RejectAt;
        internal Action<int>? OnRead;
        internal OwnershipControlRead[]? ChangedAtSecond;
        public bool TryRead(out IReadOnlyList<OwnershipControlRead> controls)
        {
            Reads++; controls = default!; OnRead?.Invoke(Reads);
            if (ThrowAt == Reads) throw new InvalidOperationException("software_target_query_failure");
            if (RejectAt == Reads) return false;
            controls = Reads == 2 && ChangedAtSecond is not null ? ChangedAtSecond : Values;
            return true;
        }
        public void Dispose() => Disposes++;
    }
    internal sealed class FakeAudio : IOwnershipAudioSnapshotReader, IDisposable
    {
        internal WitnessedOwnershipAudioFrame Value = FullFrame();
        internal WitnessedOwnershipAudioFrame? ChangedAtSecond;
        internal int Reads, ThrowAt;
        internal bool BlockFirst;
        internal readonly ManualResetEventSlim Entered = new();
        internal readonly ManualResetEventSlim Release = new();
        public WitnessedOwnershipAudioFrame Capture()
        {
            Reads++;
            if (ThrowAt == Reads) throw new InvalidOperationException("software_ordinary_query_failure");
            if (BlockFirst && Reads == 1)
            { Entered.Set(); if (!Release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException(); }
            return Reads == 2 && ChangedAtSecond is not null ? ChangedAtSecond : Value;
        }
        public void Dispose() { Release.Set(); Entered.Dispose(); Release.Dispose(); }
    }
    private static WitnessedS2OwnershipReader Reader(RecoveryCardStore store, FakeLease lease, FakeAudio audio,
        WitnessedOwnershipPreparation? preparation = null) => WitnessedS2OwnershipReader.ForSoftwareVerification(
        store, RunId, "oem42.inf", preparation ?? Prepare(store), Key, lease, audio);
    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (GateS2Exception) { return true; }
    }

    private static bool NativeOriginAndFreeze(RecoveryCardStore store)
    {
        var defaults = Defaults(); var inventory = Inventory(); var controls = OrdinaryControls();
        var frame = WitnessedOwnershipAudioFrame.From(defaults, inventory, controls);
        defaults[0] = defaults[0] with { EndpointId = "changed" };
        inventory[0] = inventory[0] with { State = DeviceState.Disabled };
        controls[0] = controls[0] with { ExactVolume = 0.01 };
        var preparation = Prepare(store, frame);
        return frame.SameState(Frame()) && !preparation.NativeCaptured &&
            !WitnessedS2OwnershipReader.TryOpenNative(RunId, "oem42.inf", preparation, null!, Key, out var native) &&
            native is null && preparation.EndpointIds.Contains("ORDINARY-DISABLED");
    }

    private static bool BoundProcessLifetime(RecoveryCardStore store, string root)
    {
        string fixture = Path.Combine(root, "candidate-profile");
        WitnessedProcessSession Process(WitnessedProcessSessionSelfTests.Reader files) =>
            WitnessedProcessSession.PrepareForSoftwareVerification(fixture, store,
                new(SelfTests.SourceCommit, SelfTests.SourceTree), new WitnessedProcessSessionSelfTests.Reader(),
                files, new WitnessedProcessSessionSelfTests.Runner());
        WitnessedOwnershipPreparation Preparation(WitnessedProcessSession process)
        {
            var frame = Frame(); var time = DateTimeOffset.UtcNow.AddSeconds(-1);
            return WitnessedOwnershipPreparation.ForSoftwareVerification(store, frame, time, frame,
                time.AddMilliseconds(100), process);
        }
        WitnessedS2OwnershipReader Open(WitnessedOwnershipPreparation prep, WitnessedProcessSession process,
            FakeLease lease, FakeAudio audio) => WitnessedS2OwnershipReader.ForSoftwareVerification(store,
                RunId, "oem42.inf", prep, Key, lease, audio, process);
        using var a = Process(new()); using var b = Process(new());
        var prepA = Preparation(a); var rejectedLease = new FakeLease(); using var rejectedAudio = new FakeAudio();
        if (!Rejected(() => Open(prepA, b, rejectedLease, rejectedAudio)) || rejectedLease.Disposes != 1 ||
            rejectedLease.Reads != 0 || !Rejected(() => WitnessedOwnershipPreparation.CaptureNative(a))) return false;
        using (var stableAudio = new FakeAudio())
        using (var stable = Open(prepA, a, new(), stableAudio))
            if (!stable.TryRead(out _)) return false;
        var brokenFiles = new WitnessedProcessSessionSelfTests.Reader(); using var broken = Process(brokenFiles);
        var brokenLease = new FakeLease { OnRead = count => { if (count == 3) brokenFiles.Break(); } };
        using (var brokenAudio = new FakeAudio())
        using (var reader = Open(Preparation(broken), broken, brokenLease, brokenAudio))
        {
            if (reader.TryRead(out var result) || result is not null) return false;
            int reads = brokenLease.Reads;
            if (reader.TryRead(out result) || result is not null || brokenLease.Reads != reads) return false;
        }
        var heldFiles = new WitnessedProcessSessionSelfTests.Reader(); using var held = Process(heldFiles);
        using var blockedAudio = new FakeAudio { BlockFirst = true };
        var heldLease = new FakeLease(); using var blockedReader = Open(Preparation(held), held, heldLease, blockedAudio);
        var task = Task.Run(() => { bool ok = blockedReader.TryRead(out var result); return (ok, result); });
        if (!blockedAudio.Entered.Wait(TimeSpan.FromSeconds(5))) { blockedAudio.Release.Set(); return false; }
        held.Dispose();
        bool retained = heldFiles.Leases.All(x => !x.Disposed);
        blockedAudio.Release.Set();
        if (!task.Wait(TimeSpan.FromSeconds(5))) return false;
        if (!retained || task.Result.ok || task.Result.result is not null || heldFiles.Leases.Any(x => !x.Disposed)) return false;
        int captures = heldLease.Reads;
        return !blockedReader.TryRead(out _) && heldLease.Reads == captures &&
            Rejected(() => Preparation(held));
    }

    private static bool FrameFailures()
    {
        var inventory = Inventory(); var controls = OrdinaryControls();
        return Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory,
                controls.Take(1).ToArray())) &&
            Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory,
                controls.Append(controls[0] with { EndpointId = "ORDINARY-RENDER" }).ToArray())) &&
            Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory,
                controls.Select((x, i) => i == 0 ? x with { Flow = DataFlow.Capture } : x).ToArray())) &&
            Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory,
                controls.Select((x, i) => i == 0 ? x with { Readable = false } : x).ToArray())) &&
            Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory,
                controls.Select((x, i) => i == 0 ? x with { ExactVolume = double.NaN } : x).ToArray())) &&
            Rejected(() => WitnessedOwnershipAudioFrame.From(Defaults(), inventory.Append(inventory[0]
                with { EndpointId = "ORDINARY-RENDER" }).ToArray(), controls));
    }

    private static bool PreparationFailures(RecoveryCardStore store)
    {
        var time = DateTimeOffset.UtcNow.AddSeconds(-1); var frame = Frame();
        var changed = WitnessedOwnershipAudioFrame.From(Defaults(), Inventory().Select((x, i) =>
            i == 2 ? x with { State = DeviceState.Unplugged } : x).ToArray(), OrdinaryControls());
        return Rejected(() => WitnessedOwnershipPreparation.ForSoftwareVerification(store, frame, time,
                changed, time.AddMilliseconds(100))) &&
            Rejected(() => WitnessedOwnershipPreparation.ForSoftwareVerification(store, frame, time,
                frame, time)) &&
            Rejected(() => WitnessedOwnershipPreparation.ForSoftwareVerification(store, frame,
                time.AddMinutes(-3), frame, time.AddMinutes(-3).AddMilliseconds(1)));
    }

    private static bool StableReads(RecoveryCardStore store)
    {
        var lease = new FakeLease(); using var audio = new FakeAudio();
        using var reader = Reader(store, lease, audio);
        if (!reader.TryRead(out var first) || first.Controls.Count != 4) return false;
        lease.Values = Targets(0.25, false); audio.Value = FullFrame(lease.Values);
        if (!reader.TryRead(out var second) || first.SampleId == second.SampleId ||
            second.CapturedAtUtc < first.CapturedAtUtc || second.Controls.Any(x => x.Volume != 0.25 || x.Muted)) return false;
        lease.Values = lease.Values.Select(x => x with { EndpointId = x.EndpointId.ToUpperInvariant() }).ToArray();
        return reader.TryRead(out _) && !first.ToString().Contains("TARGET", StringComparison.Ordinal);
    }

    private static bool DeniesPermanently(RecoveryCardStore store, FakeLease lease, FakeAudio audio,
        WitnessedOwnershipPreparation? preparation = null)
    {
        using var reader = Reader(store, lease, audio, preparation);
        if (reader.TryRead(out var sample) || sample is not null) return false;
        lease.Values = Targets(); lease.ChangedAtSecond = null; lease.ThrowAt = lease.RejectAt = 0;
        audio.Value = FullFrame(); audio.ChangedAtSecond = null; audio.ThrowAt = 0;
        int reads = lease.Reads + audio.Reads;
        return !reader.TryRead(out sample) && sample is null && reads == lease.Reads + audio.Reads;
    }

    private static bool TargetAndOrdinaryFailures(RecoveryCardStore store)
    {
        var persistentLease = new FakeLease(); using var persistentAudio = new FakeAudio();
        using (var persistentReader = Reader(store, persistentLease, persistentAudio))
        {
            if (!persistentReader.TryRead(out _)) return false;
            persistentLease.Values = Targets().Select((x, i) => i == 0 ?
                x with { IdentityHmacSha256 = new string('e', 64) } : x).ToArray();
            if (persistentReader.TryRead(out var sample) || sample is not null ||
                persistentReader.FailureReason != "witnessed_ownership_identity_changed") return false;
            persistentLease.Values = Targets();
            int reads = persistentLease.Reads + persistentAudio.Reads;
            if (persistentReader.TryRead(out sample) || sample is not null ||
                reads != persistentLease.Reads + persistentAudio.Reads) return false;
        }
        foreach (var change in new[] {
            Targets().Select((x, i) => i == 0 ? x with { IdentityHmacSha256 = new string('e', 64) } : x).ToArray(),
            Targets(0.25), Targets(0, false),
            Targets().Select((x, i) => i == 0 ? x with { EndpointId = "foreign-target" } : x).ToArray() })
        {
            using var audio = new FakeAudio();
            if (!DeniesPermanently(store, new FakeLease { ChangedAtSecond = change }, audio)) return false;
        }
        foreach (var inventory in new[] {
            Inventory().Take(2).ToArray(),
            Inventory().Append(new InventoryObservation(DataFlow.Capture, DeviceState.Unplugged, "ordinary-extra", null)).ToArray(),
            Inventory().Select((x, i) => i == 2 ? x with { State = DeviceState.NotPresent } : x).ToArray(),
            Inventory().Select((x, i) => i == 2 ? x with { Flow = DataFlow.Capture } : x).ToArray() })
        {
            using var audio = new FakeAudio { Value = FullFrame(ordinaryInventory: inventory) };
            if (!DeniesPermanently(store, new FakeLease(), audio)) return false;
        }
        using var changedControl = new FakeAudio { Value = FullFrame(ordinaryControls: OrdinaryControls()
            .Select((x, i) => i == 0 ? x with { ExactVolume = 0.1 } : x).ToArray()) };
        if (!DeniesPermanently(store, new FakeLease(), changedControl)) return false;
        using var secondChanged = new FakeAudio { ChangedAtSecond = FullFrame(ordinaryControls:
            OrdinaryControls().Select((x, i) => i == 0 ? x with { ExactVolume = 0.1 } : x).ToArray()) };
        if (!DeniesPermanently(store, new FakeLease(), secondChanged)) return false;
        var overlapFrame = FullFrame();
        using var overlapAudio = new FakeAudio();
        if (!DeniesPermanently(store, new FakeLease(), overlapAudio, Prepare(store, overlapFrame))) return false;
        using var defaultChanged = new FakeAudio { Value = FullFrame(defaults: Defaults().Select((x, i) =>
            i == 0 ? x with { EndpointId = "target-a_playback" } : x).ToArray()) };
        return DeniesPermanently(store, new FakeLease(), defaultChanged);
    }

    private static bool QueryFailures(RecoveryCardStore store)
    {
        for (int target = 1; target <= 3; target++)
        {
            using var audio = new FakeAudio();
            if (!DeniesPermanently(store, new FakeLease { ThrowAt = target }, audio)) return false;
            using var notification = new FakeAudio();
            if (!DeniesPermanently(store, new FakeLease { RejectAt = target }, notification)) return false;
        }
        for (int ordinary = 1; ordinary <= 2; ordinary++)
        {
            using var audio = new FakeAudio { ThrowAt = ordinary };
            if (!DeniesPermanently(store, new FakeLease(), audio)) return false;
        }
        return true;
    }

    private static bool InputFailures(RecoveryCardStore store)
    {
        foreach (var (run, inf, key) in new[] { ("invalid", "oem42.inf", Key),
                     (RunId, "arbitrary.inf", Key), (RunId, "oem42.inf", new byte[31]) })
        {
            var lease = new FakeLease(); using var audio = new FakeAudio();
            if (!Rejected(() => WitnessedS2OwnershipReader.ForSoftwareVerification(store, run, inf,
                    Prepare(store), key, lease, audio)) || lease.Reads != 0 || audio.Reads != 0 || lease.Disposes != 1) return false;
        }
        return true;
    }

    private static bool SerializedDisposal(RecoveryCardStore store)
    {
        var lease = new FakeLease(); using var audio = new FakeAudio { BlockFirst = true };
        using var reader = Reader(store, lease, audio);
        var reading = Task.Run(() => reader.TryRead(out var sample) && sample.Controls.Count == 4);
        try
        {
            if (!audio.Entered.Wait(TimeSpan.FromSeconds(3))) return false;
            using var attempting = new ManualResetEventSlim();
            var disposal = Task.Run(() => { attempting.Set(); reader.Dispose(); });
            if (!attempting.Wait(TimeSpan.FromSeconds(3))) return false;
            bool serialized = !disposal.Wait(TimeSpan.FromMilliseconds(30));
            audio.Release.Set();
            return reading.Wait(TimeSpan.FromSeconds(3)) && disposal.Wait(TimeSpan.FromSeconds(3)) &&
                serialized && reading.Result && lease.Disposes == 1 && !reader.TryRead(out var sample) && sample is null;
        }
        finally { audio.Release.Set(); reading.Wait(TimeSpan.FromSeconds(3)); }
    }
}
