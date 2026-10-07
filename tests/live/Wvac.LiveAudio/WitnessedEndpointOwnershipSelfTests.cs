using System.Reflection;
using NAudio.CoreAudioApi;

namespace Wvac.LiveAudio;

internal static class WitnessedEndpointOwnershipSelfTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(x => (byte)x).ToArray();
    private static readonly EndpointAttestationSelector Selector =
        EndpointAttestationSelectorCodec.CreateTargetAbsentSmokeSelector();
    private static readonly Guid Container = new("c25d4bd2-06a6-4a9a-b7be-48e7b2851d8a");

    internal static EndpointAttestationSelfTestResult Run()
    {
        var checks = new Dictionary<string, bool> {
            ["muted_zero_quarter_one_baselines"] = ReadableBaselines(),
            ["volume_mute_not_ownership_identity"] = VolumeIdentity(),
            ["nonfinite_out_of_range_missing_duplicate_controls"] = InvalidControls(),
            ["root_filter_role_format_policy_fail_closed"] = IdentityFailures(),
            ["ordinary_default_membership_exclusion"] = ExclusionFailures(),
            ["notification_root_change_revokes_permanently"] = PermanentRevocation(),
            ["partial_query_failure_returns_no_sample"] = PartialFailure(),
            ["selector_replay_key_and_baseline_validation"] = InvalidInput(),
            ["public_facade_invalid_input_rejected_before_native_acquisition"] = PublicFacadeInvalidInput(),
            ["owned_key_zeroized_source_disposed"] = Disposal(),
            ["legacy_volume_gate_and_identity_domain_preserved"] = LegacyBoundary(),
        };
        return new(checks.Values.All(x => x), new {
            checks, synthetic_sources_only = true, native_operations_executed = false });
    }

    private static OwnershipOrdinaryBaseline Baseline() => new(
        (from flow in new[] { DataFlow.Render, DataFlow.Capture }
         from role in new[] { Role.Console, Role.Multimedia, Role.Communications }
         select new OwnershipDefaultRole(flow, role, flow == DataFlow.Render ?
             "ordinary-render" : "ordinary-capture")).ToArray(),
        ["ordinary-render", "ordinary-capture", "ordinary-disabled"]);

    private static OwnershipCapture Good(double volume = 0, bool muted = true)
    {
        var root = EndpointAttestationSelfTests.GoodRoot(Selector, Container);
        var targets = EndpointAttestationSelfTests.GoodEndpoints(Selector, Container)
            .Select(x => x with { VolumeReady = false }).ToArray();
        var otherContainer = StrictProperty<Guid>.Exact(new Guid("5800e890-a993-4b2e-9191-e990739d1d4c"));
        var ordinary = Baseline().EndpointIds.Select((id, i) => targets[0] with {
            EndpointId = id, EndpointContainerId = otherContainer,
            State = i == 2 ? DeviceState.Disabled : DeviceState.Active });
        return new(root, root, 0, 0, targets.Concat(ordinary).ToArray(), Baseline().Defaults,
            targets.Select(x => new OwnershipControl(x.EndpointId, volume, muted)).ToArray());
    }

    private sealed class FakeSource(OwnershipCapture capture) : IWitnessedOwnershipSource
    {
        internal OwnershipCapture Current = capture;
        internal bool Throw;
        internal bool ChangeEpochAfterCapture;
        internal int Reads;
        internal int Disposes;
        internal long CurrentEpoch;
        public long Epoch => CurrentEpoch;
        public OwnershipCapture Capture()
        {
            Reads++;
            if (Throw) throw new InvalidOperationException("software_query_failure");
            if (ChangeEpochAfterCapture) CurrentEpoch++;
            return Current;
        }
        public void Dispose() => Disposes++;
    }

    private static bool Open(FakeSource source, out WitnessedEndpointOwnershipLease lease,
        OwnershipOrdinaryBaseline? baseline = null, EndpointAttestationSelector? selector = null,
        byte[]? key = null) => WitnessedEndpointOwnershipLease.TryOpenForSoftwareTest(
        selector ?? Selector, baseline ?? Baseline(), source, key ?? Key, out lease, out _);

    private static bool ReadableBaselines()
    {
        foreach (double volume in new[] { 0.0, 0.25, 1.0 })
            foreach (bool muted in new[] { false, true })
            {
                var source = new FakeSource(Good(volume, muted));
                if (!Open(source, out var lease)) return false;
                using (lease)
                    if (!lease.TryRead(out var observation) || observation.Targets.Count != 4 ||
                        observation.Targets.Any(x => x.Volume != volume || x.Muted != muted) ||
                        observation.Targets.Select(x => x.Role).Distinct().Count() != 4) return false;
                if (source.Disposes != 1) return false;
            }
        return true;
    }

    private static bool VolumeIdentity()
    {
        var source = new FakeSource(Good());
        if (!Open(source, out var lease)) return false;
        using (lease)
        {
            if (!lease.TryRead(out var before)) return false;
            source.Current = Good(0.25, false);
            if (!lease.TryRead(out var after)) return false;
            if (!before.Targets.Select(x => x.IdentityHmacSha256).SequenceEqual(
                    after.Targets.Select(x => x.IdentityHmacSha256)) ||
                after.Targets.Any(x => x.Volume != 0.25 || x.Muted)) return false;
            source.Current = source.Current with { Inventory = source.Current.Inventory.Select(x =>
                x with { FriendlyName = "localized private label", VolumeReady = true }).ToArray() };
            return lease.TryRead(out var labelChange) && labelChange.Targets.Select(x => x.IdentityHmacSha256)
                .SequenceEqual(after.Targets.Select(x => x.IdentityHmacSha256));
        }
    }

    private static bool Reject(OwnershipCapture capture, OwnershipOrdinaryBaseline? baseline = null)
    {
        var source = new FakeSource(capture);
        bool opened = Open(source, out var lease, baseline);
        if (opened) lease.Dispose();
        return !opened && lease is null && source.Disposes == 1;
    }

    private static bool InvalidControls()
    {
        var good = Good();
        foreach (double volume in new[] { double.NaN, double.PositiveInfinity,
                     double.NegativeInfinity, -0.01, 1.01 })
            if (!Reject(good with { Controls = good.Controls.Select((x, i) =>
                    i == 2 ? x with { Volume = volume } : x).ToArray() })) return false;
        return Reject(good with { Controls = good.Controls.Take(3).ToArray() }) &&
            Reject(good with { Controls = [good.Controls[0], good.Controls[0],
                good.Controls[2], good.Controls[3]] }) &&
            Reject(good with { Controls = good.Controls.Select((x, i) =>
                i == 0 ? x with { EndpointId = "ordinary-render" } : x).ToArray() });
    }

    private static OwnershipCapture ChangeTarget(OwnershipCapture good,
        Func<EndpointAttestationSnapshot, EndpointAttestationSnapshot> mutation) => good with {
            Inventory = good.Inventory.Select((x, i) => i == 0 ? mutation(x) : x).ToArray() };

    private static bool IdentityFailures()
    {
        var good = Good();
        return Reject(good with { AfterRoot = good.AfterRoot with { ProblemNumber = 1 } }) &&
            Reject(good with { BeforeRoot = good.BeforeRoot with { ServiceName =
                StrictProperty<string>.Exact("other") }, AfterRoot = good.AfterRoot with {
                ServiceName = StrictProperty<string>.Exact("other") } }) &&
            Reject(ChangeTarget(good, x => x with { FilterInstanceId =
                StrictProperty<string>.Exact("ROOT\\FOREIGN") })) &&
            Reject(ChangeTarget(good, x => x with { FilterContainerId = StrictProperty<Guid>.Exact(Guid.NewGuid()) })) &&
            Reject(ChangeTarget(good, x => x with { ReferenceString = good.Inventory[1].ReferenceString })) &&
            Reject(ChangeTarget(good, x => x with { Flow = DataFlow.Capture })) &&
            Reject(ChangeTarget(good, x => x with { ConnectorConnected = false })) &&
            Reject(ChangeTarget(good, x => x with { FormatSupported = false })) &&
            Reject(ChangeTarget(good, x => x with { NeverDefaultPolicy = StrictProperty<uint>.Exact(0) })) &&
            Reject(ChangeTarget(good, x => x with { FilterInstanceId = StrictProperty<string>.WrongType() })) &&
            Reject(good with { Inventory = good.Inventory.Skip(1).ToArray() });
    }

    private static bool ExclusionFailures()
    {
        var good = Good(); var baseline = Baseline();
        return Reject(good, baseline with { EndpointIds = baseline.EndpointIds.Append("endpoint-0").ToArray() }) &&
            Reject(good with { Defaults = good.Defaults.Select((x, i) =>
                i == 0 ? x with { EndpointId = "endpoint-0" } : x).ToArray() }) &&
            Reject(good with { Defaults = good.Defaults.Select((x, i) =>
                i == 0 ? x with { EndpointId = "ordinary-capture" } : x).ToArray() }) &&
            Reject(good with { Defaults = good.Defaults.Take(5).ToArray() }) &&
            Reject(good with { Defaults = good.Defaults.Select((x, i) =>
                i == 0 ? good.Defaults[1] : x).ToArray() }) &&
            Reject(good with { Inventory = good.Inventory.Take(6).ToArray() }) &&
            Reject(good with { Inventory = good.Inventory.Append(good.Inventory[4]).ToArray() });
    }

    private static bool PermanentRevocation()
    {
        foreach (int mode in Enumerable.Range(0, 4))
        {
            var source = new FakeSource(Good());
            if (!Open(source, out var lease)) return false;
            using (lease)
            {
                if (mode == 0) source.CurrentEpoch++;
                if (mode == 1) source.Current = source.Current with { EpochAfter = 1 };
                if (mode == 2) source.ChangeEpochAfterCapture = true;
                if (mode == 3) source.Current = ChangeTarget(source.Current, x => x with { FilterId = "changed-filter" });
                if (lease.TryRead(out var denied) || denied is not null) return false;
                source.Current = Good(); source.CurrentEpoch = 0; source.ChangeEpochAfterCapture = false;
                int reads = source.Reads;
                if (lease.TryRead(out denied) || denied is not null || source.Reads != reads) return false;
            }
        }
        return Reject(Good() with { EpochBefore = 1 }) &&
            !Open(new FakeSource(Good()) { ChangeEpochAfterCapture = true }, out _);
    }

    private static bool PartialFailure()
    {
        var source = new FakeSource(Good());
        if (!Open(source, out var lease)) return false;
        using (lease)
        {
            source.Throw = true;
            if (lease.TryRead(out var sample) || sample is not null) return false;
            source.Throw = false;
            return !lease.TryRead(out sample) && sample is null;
        }
    }

    private static bool InvalidInput()
    {
        var baseline = Baseline();
        var bad = new[] { baseline with { Defaults = baseline.Defaults.Take(5).ToArray() },
            baseline with { EndpointIds = ["ordinary-render", "ORDINARY-RENDER"] },
            baseline with { EndpointIds = ["ordinary-render"] } };
        foreach (var item in bad)
        {
            var source = new FakeSource(Good());
            if (Open(source, out _, item) || source.Reads != 0 || source.Disposes != 1) return false;
        }
        var malformed = new FakeSource(Good());
        if (Open(malformed, out _, selector: Selector with { PublishedInf = "arbitrary.inf" }) ||
            malformed.Reads != 0 || malformed.Disposes != 1) return false;
        var shortKey = new FakeSource(Good());
        if (Open(shortKey, out _, key: new byte[31]) || shortKey.Reads != 0) return false;
        string otherRun = "b2345678-1234-4abc-8def-1234567890ab";
        var replay = new FakeSource(Good());
        return !Open(replay, out _, selector: Selector with { RunId = otherRun,
            DeviceInstanceId = EndpointAttestationSelectorCodec.DeriveDeviceInstanceId(otherRun) });
    }

    private static bool PublicFacadeInvalidInput()
    {
        var baseline = Baseline();
        var defaults = baseline.Defaults.Select(x => new WitnessedOwnershipDefault(
            x.Flow == DataFlow.Render ? "playback" : "recording", x.Role switch {
                Role.Console => "console", Role.Multimedia => "multimedia", _ => "communications" },
            x.EndpointId)).ToArray();
        foreach (var (run, inf, roles, ids, key) in new[] {
            (Selector.RunId, Selector.PublishedInf, defaults.Take(5).ToArray(), baseline.EndpointIds, Key),
            (Selector.RunId, Selector.PublishedInf, defaults, baseline.EndpointIds, new byte[31]),
            (Selector.RunId, Selector.PublishedInf, defaults,
                (IReadOnlyList<string>)new[] { "ordinary-render", "ORDINARY-RENDER" }, Key),
            (Selector.RunId, Selector.PublishedInf, defaults.Select((x, i) => i == 0 ?
                x with { Flow = "invalid" } : x).ToArray(), baseline.EndpointIds, Key),
            ("invalid", "arbitrary.inf", defaults, baseline.EndpointIds, Key) })
        {
            if (WitnessedOwnershipReader.TryOpenNative(run, inf, roles, ids, key,
                    out var reader, out _) || reader is not null) return false;
        }
        return true;
    }

    private static bool Disposal()
    {
        var source = new FakeSource(Good());
        byte[] callerKey = (byte[])Key.Clone();
        if (!Open(source, out var lease, key: callerKey)) return false;
        byte[] ownedKey = (byte[])typeof(WitnessedEndpointOwnershipLease)
            .GetField("_key", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(lease)!;
        callerKey.AsSpan().Clear();
        bool independent = lease.TryRead(out _);
        lease.Dispose(); lease.Dispose();
        return independent && ownedKey.All(x => x == 0) && source.Disposes == 1 &&
            !lease.TryRead(out var sample) && sample is null;
    }

    private static bool LegacyBoundary()
    {
        var good = Good();
        var legacyDenied = EndpointAttestationValidator.Validate(Selector, good.AfterRoot, good.Inventory);
        var ready = good.Inventory.Select(x => x with { VolumeReady = true }).ToArray();
        var legacyReady = EndpointAttestationValidator.Validate(Selector, good.AfterRoot, ready);
        string deniedDigest = EndpointAttestationEvidence.CreateIdentityHmac(Selector,
            good.AfterRoot, legacyDenied, Key);
        string readyDigest = EndpointAttestationEvidence.CreateIdentityHmac(Selector,
            good.AfterRoot, legacyReady, Key);
        var source = new FakeSource(good);
        if (!Open(source, out var lease)) return false;
        using (lease)
            return !legacyDenied.Passed && legacyReady.Passed && deniedDigest != readyDigest &&
                lease.TryRead(out var observation) && observation.Targets.All(x =>
                    !StringComparer.OrdinalIgnoreCase.Equals(x.IdentityHmacSha256, readyDigest));
    }
}
