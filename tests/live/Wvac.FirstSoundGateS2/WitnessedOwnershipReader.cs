using System.Text.RegularExpressions;
using Wvac.LiveAudio;

namespace Wvac.FirstSoundGateS2;

// Distinct observations. No conversion to journal target/driver/signature evidence exists.
internal sealed record OwnershipControlRead(string Role, string EndpointId, string IdentityHmacSha256,
    double Volume, bool Muted)
{
    internal static readonly string[] Roles = ["a_playback", "a_recording", "b_playback", "b_recording"];
    internal static void RequireFour(IReadOnlyList<OwnershipControlRead> values)
    {
        if (values.Count != 4 || values.Any(x => !Roles.Contains(x.Role, StringComparer.Ordinal) ||
                string.IsNullOrWhiteSpace(x.EndpointId) || x.EndpointId.Length > 512 || x.EndpointId.Contains('\0')) ||
            !values.Select(x => x.Role).ToHashSet(StringComparer.Ordinal).SetEquals(Roles) ||
            values.Select(x => x.EndpointId).Distinct(StringComparer.OrdinalIgnoreCase).Count() != 4 ||
            values.Select(x => x.IdentityHmacSha256).Distinct(StringComparer.Ordinal).Count() != 4)
            throw new GateS2Exception("witnessed_ownership_targets_invalid");
        foreach (var value in values)
        { RecoveryCard.RequireSha(value.IdentityHmacSha256); WitnessedRecoveryCodec.RequireVolume(value.Volume); }
    }
    internal bool SameBinding(OwnershipControlRead other) => Role == other.Role &&
        StringComparer.OrdinalIgnoreCase.Equals(EndpointId, other.EndpointId) && IdentityHmacSha256 == other.IdentityHmacSha256;
    public override string ToString() => nameof(OwnershipControlRead);
}

internal sealed class WitnessedOwnershipReadback
{
    internal string SampleId { get; }
    internal DateTimeOffset CapturedAtUtc { get; }
    internal IReadOnlyList<OwnershipControlRead> Controls { get; }
    internal WitnessedOwnershipReadback(IReadOnlyList<OwnershipControlRead> controls)
    {
        SampleId = Guid.NewGuid().ToString("D"); CapturedAtUtc = DateTimeOffset.UtcNow;
        Controls = Array.AsReadOnly(controls.ToArray());
    }
    public override string ToString() => nameof(WitnessedOwnershipReadback);
}

internal interface IObservedOwnershipLease : IDisposable
{
    bool TryRead(out IReadOnlyList<OwnershipControlRead> controls);
}
internal interface IOwnershipAudioSnapshotReader
{
    WitnessedOwnershipAudioFrame Capture();
}

internal sealed class WitnessedS2OwnershipReader : IDisposable
{
    private readonly object _gate = new();
    private readonly WitnessedOwnershipPreparation _preparation;
    private readonly IObservedOwnershipLease _lease;
    private readonly IOwnershipAudioSnapshotReader _audio;
    private readonly WitnessedProcessSession? _process;
    private IReadOnlyList<OwnershipControlRead>? _initialBindings;
    private bool _revoked, _disposed;
    internal string FailureReason { get; private set; } = "none";
    private WitnessedS2OwnershipReader(WitnessedOwnershipPreparation preparation,
        IObservedOwnershipLease lease, IOwnershipAudioSnapshotReader audio)
    { _preparation = preparation; _lease = lease; _audio = audio; _process = preparation.ProcessSession; }

    internal static bool TryOpenNative(string runId, string acquiredPublishedInf,
        WitnessedOwnershipPreparation preparation, WitnessedProcessSession process, ReadOnlySpan<byte> key,
        out WitnessedS2OwnershipReader reader)
    {
        reader = default!; WitnessedOwnershipReader? native = null;
        WitnessedProcessSession.OwnershipBorrow? custody = null;
        try
        {
            RequireInput(runId, acquiredPublishedInf, key);
            WitnessedRecoveryCodec.RequireFresh(preparation.CapturedAtUtc);
            if (!preparation.NativeCaptured || !ReferenceEquals(preparation.ProcessSession, process)) return false;
            custody = process.BorrowForOwnership(native: true);
            if (!WitnessedOwnershipReader.TryOpenNative(runId, acquiredPublishedInf, preparation.Defaults,
                    preparation.EndpointIds, key, out native, out _)) return false;
            reader = custody.Publish(() => new WitnessedS2OwnershipReader(preparation,
                new NativeLease(native!), new NativeAudioReader()));
            native = null; return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
        finally { try { native?.Dispose(); } finally { custody?.Dispose(); } }
    }

    internal static WitnessedS2OwnershipReader ForSoftwareVerification(RecoveryCardStore store,
        string runId, string acquiredPublishedInf, WitnessedOwnershipPreparation preparation,
        ReadOnlySpan<byte> key, IObservedOwnershipLease lease, IOwnershipAudioSnapshotReader audio,
        WitnessedProcessSession? process = null)
    {
        bool transferred = false;
        WitnessedProcessSession.OwnershipBorrow? custody = null;
        try
        {
            if (!store.IsSyntheticTestStore || preparation.NativeCaptured ||
                !ReferenceEquals(preparation.ProcessSession, process))
                throw new GateS2Exception("unsafe_synthetic_root");
            RequireInput(runId, acquiredPublishedInf, key);
            WitnessedRecoveryCodec.RequireFresh(preparation.CapturedAtUtc);
            custody = process?.BorrowForOwnership(native: false);
            var reader = custody is null ? new WitnessedS2OwnershipReader(preparation, lease, audio)
                : custody.Publish(() => new WitnessedS2OwnershipReader(preparation, lease, audio));
            transferred = true; return reader;
        }
        finally { try { if (!transferred) lease.Dispose(); } finally { custody?.Dispose(); } }
    }

    private static void RequireInput(string runId, string publishedInf, ReadOnlySpan<byte> key)
    {
        RecoveryCard.RequireRunId(runId);
        if (key.Length != 32 || !Regex.IsMatch(runId,
                "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", RegexOptions.CultureInvariant) ||
            !Regex.IsMatch(publishedInf, "^oem(?:0|[1-9][0-9]{0,9})\\.inf$", RegexOptions.CultureInvariant))
            throw new GateS2Exception("witnessed_ownership_input_invalid");
    }

    internal bool TryRead(out WitnessedOwnershipReadback readback)
    {
        lock (_gate)
        {
            readback = default!;
            if (_disposed || _revoked) return false;
            try
            {
                using var custody = _process?.BorrowForHeldOwnershipRead(native: _preparation.NativeCaptured);
                var first = ReadTargets(); custody?.RequireCurrent();
                var ordinaryFirst = _audio.Capture(); custody?.RequireCurrent();
                var middle = ReadTargets(); custody?.RequireCurrent();
                var ordinarySecond = _audio.Capture(); custody?.RequireCurrent();
                var last = ReadTargets(); custody?.RequireCurrent();
                if (!SameControls(first, middle) || !SameControls(middle, last))
                    return Revoke("witnessed_ownership_target_changed_during_capture");
                if (!_preparation.MatchesOrdinary(ordinaryFirst, first) ||
                    !_preparation.MatchesOrdinary(ordinarySecond, last))
                    return Revoke("witnessed_ownership_ordinary_changed");
                if (_initialBindings is not null && !SameBindings(_initialBindings, last))
                    return Revoke("witnessed_ownership_identity_changed");
                _initialBindings ??= Array.AsReadOnly(last.ToArray());
                readback = custody is null ? new(last) : custody.Publish(() => new WitnessedOwnershipReadback(last));
                return true;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { return Revoke("witnessed_ownership_read_failure"); }
        }
    }

    private IReadOnlyList<OwnershipControlRead> ReadTargets()
    {
        if (!_lease.TryRead(out var values)) throw new GateS2Exception("witnessed_ownership_lost");
        OwnershipControlRead.RequireFour(values);
        return Array.AsReadOnly(values.Select(x => x with { EndpointId = x.EndpointId.ToUpperInvariant() })
            .OrderBy(x => x.Role, StringComparer.Ordinal).ToArray());
    }
    private static bool SameBindings(IReadOnlyList<OwnershipControlRead> left, IReadOnlyList<OwnershipControlRead> right) =>
        left.Zip(right).All(pair => pair.First.SameBinding(pair.Second));
    private static bool SameControls(IReadOnlyList<OwnershipControlRead> left, IReadOnlyList<OwnershipControlRead> right) =>
        SameBindings(left, right) && left.Zip(right).All(pair => pair.First.Volume == pair.Second.Volume &&
            pair.First.Muted == pair.Second.Muted);
    private bool Revoke(string reason) { _revoked = true; FailureReason = reason; return false; }
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true; _revoked = true; FailureReason = "witnessed_ownership_disposed";
            _lease.Dispose();
        }
    }
    private sealed class NativeAudioReader : IOwnershipAudioSnapshotReader
    { public WitnessedOwnershipAudioFrame Capture() => AudioSnapshot.Take().OwnershipFrame(); }
    private sealed class NativeLease(WitnessedOwnershipReader native) : IObservedOwnershipLease
    {
        public bool TryRead(out IReadOnlyList<OwnershipControlRead> controls)
        {
            controls = default!;
            if (!native.TryRead(out var values)) return false;
            controls = Array.AsReadOnly(values.Select(x => new OwnershipControlRead(x.Role, x.EndpointId,
                x.IdentityHmacSha256, x.Volume, x.Muted)).ToArray()); return true;
        }
        public void Dispose() => native.Dispose();
    }
}
