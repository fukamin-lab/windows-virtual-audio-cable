using NAudio.CoreAudioApi;
using Wvac.LiveAudio;

namespace Wvac.FirstSoundGateS2;

// Snapshot equality, not continuous monitoring or execution/signature authority.
internal sealed class WitnessedOwnershipAudioFrame
{
    private readonly InventoryObservation[] _inventory;
    private readonly WitnessedAudioBaseline _audio;
    private WitnessedOwnershipAudioFrame(InventoryObservation[] inventory, WitnessedAudioBaseline audio)
    { _inventory = inventory; _audio = audio; }
    internal IReadOnlyList<string> EndpointIds => Array.AsReadOnly(_inventory.Select(x => x.EndpointId).ToArray());
    internal IReadOnlyList<WitnessedOwnershipDefault> Defaults => Array.AsReadOnly(_audio.DefaultRoles
        .Select(x => new WitnessedOwnershipDefault(x.Flow, x.Role, x.EndpointId)).ToArray());

    internal static WitnessedOwnershipAudioFrame From(IReadOnlyList<DefaultRoleObservation> defaults,
        IReadOnlyList<InventoryObservation> inventory, IReadOnlyList<ControlObservation> controls)
    {
        // Normalize Windows identities before duplicate checks and exact private equality.
        var inv = inventory.Select(x => x with { EndpointId = x.EndpointId.ToUpperInvariant(),
            StableName = null }).ToArray();
        var def = defaults.Select(x => x with { EndpointId = x.EndpointId?.ToUpperInvariant() }).ToArray();
        var ctr = controls.Select(x => x with { EndpointId = x.EndpointId.ToUpperInvariant() }).ToArray();
        var audio = AudioSnapshot.WitnessedBaseline(def, ctr);
        ValidateInventory(inv, audio);
        if (ctr.Any(x => inv.Single(i => i.EndpointId == x.EndpointId).Flow != x.Flow))
            throw new GateS2Exception("witnessed_ownership_inventory_invalid");
        return new(inv, audio);
    }

    private static void ValidateInventory(InventoryObservation[] inventory, WitnessedAudioBaseline audio)
    {
        audio.Validate();
        if (inventory.Length is < 1 or > 4096 || inventory.Any(x =>
                x.Flow is not (DataFlow.Render or DataFlow.Capture) ||
                x.State is not (DeviceState.Active or DeviceState.Disabled or DeviceState.NotPresent or DeviceState.Unplugged) ||
                string.IsNullOrWhiteSpace(x.EndpointId) || x.EndpointId.Length > 512 || x.EndpointId.Contains('\0')) ||
            inventory.Select(x => x.EndpointId).Distinct(StringComparer.OrdinalIgnoreCase).Count() != inventory.Length ||
            !inventory.Where(x => x.State == DeviceState.Active).Select(x => x.EndpointId)
                .ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(audio.OrdinaryControls.Select(x => x.EndpointId)) ||
            audio.DefaultRoles.Any(x => !inventory.Any(i => i.EndpointId == x.EndpointId &&
                i.State == DeviceState.Active && i.Flow == (x.Flow == "playback" ? DataFlow.Render : DataFlow.Capture))))
            throw new GateS2Exception("witnessed_ownership_inventory_invalid");
    }

    internal WitnessedOwnershipAudioFrame WithoutOwnedTargets(IReadOnlyList<OwnershipControlRead> targets)
    {
        OwnershipControlRead.RequireFour(targets);
        var ids = targets.Select(x => x.EndpointId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!ids.IsSubsetOf(_inventory.Select(x => x.EndpointId)) || targets.Any(x => !_inventory.Any(i =>
                StringComparer.OrdinalIgnoreCase.Equals(i.EndpointId, x.EndpointId) && i.State == DeviceState.Active &&
                i.Flow == (x.Role.EndsWith("playback", StringComparison.Ordinal) ? DataFlow.Render : DataFlow.Capture))))
            throw new GateS2Exception("witnessed_ownership_inventory_invalid");
        var inventory = _inventory.Where(x => !ids.Contains(x.EndpointId)).ToArray();
        var audio = new WitnessedAudioBaseline(_audio.DefaultRoles.ToArray(),
            _audio.OrdinaryControls.Where(x => !ids.Contains(x.EndpointId)).ToArray());
        ValidateInventory(inventory, audio);
        return new(inventory, audio);
    }

    internal bool Excludes(IReadOnlyList<OwnershipControlRead> targets) =>
        targets.All(x => !_inventory.Any(i => StringComparer.OrdinalIgnoreCase.Equals(i.EndpointId, x.EndpointId)));
    internal bool SameState(WitnessedOwnershipAudioFrame other) => _audio.SameState(other._audio) &&
        _inventory.OrderBy(x => x.EndpointId, StringComparer.Ordinal).SequenceEqual(
            other._inventory.OrderBy(x => x.EndpointId, StringComparer.Ordinal));
    public override string ToString() => nameof(WitnessedOwnershipAudioFrame);
}

internal sealed class WitnessedOwnershipPreparation
{
    private readonly WitnessedOwnershipAudioFrame _frame;
    internal bool NativeCaptured { get; }
    internal WitnessedProcessSession? ProcessSession { get; }
    internal DateTimeOffset CapturedAtUtc { get; }
    internal IReadOnlyList<string> EndpointIds => _frame.EndpointIds;
    internal IReadOnlyList<WitnessedOwnershipDefault> Defaults => _frame.Defaults;
    private WitnessedOwnershipPreparation(WitnessedOwnershipAudioFrame frame, DateTimeOffset capturedAt, bool native, WitnessedProcessSession? process)
    { _frame = frame; CapturedAtUtc = capturedAt; NativeCaptured = native; ProcessSession = process; }

    // Caller cannot provide snapshots, timestamps, callbacks or a native-origin boolean.
    internal static WitnessedOwnershipPreparation CaptureNative(WitnessedProcessSession process)
    {
        using var custody = process.BorrowForOwnership(native: true);
        var first = AudioSnapshot.Take().OwnershipFrame();
        custody.RequireCurrent();
        var firstTime = DateTimeOffset.UtcNow;
        var second = AudioSnapshot.Take().OwnershipFrame();
        var secondTime = DateTimeOffset.UtcNow;
        return custody.Publish(() => CreatePair(first, firstTime, second, secondTime, native: true, process));
    }

    internal static WitnessedOwnershipPreparation ForSoftwareVerification(RecoveryCardStore store,
        WitnessedOwnershipAudioFrame first, DateTimeOffset firstTime,
        WitnessedOwnershipAudioFrame second, DateTimeOffset secondTime, WitnessedProcessSession? process = null)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        using var custody = process?.BorrowForOwnership(native: false);
        return custody is null ? CreatePair(first, firstTime, second, secondTime, native: false, null)
            : custody.Publish(() => CreatePair(first, firstTime, second, secondTime, native: false, process));
    }

    private static WitnessedOwnershipPreparation CreatePair(WitnessedOwnershipAudioFrame first,
        DateTimeOffset firstTime, WitnessedOwnershipAudioFrame second, DateTimeOffset secondTime, bool native, WitnessedProcessSession? process)
    {
        if (firstTime == default || firstTime.Offset != TimeSpan.Zero || secondTime.Offset != TimeSpan.Zero ||
            secondTime <= firstTime || !first.SameState(second))
            throw new GateS2Exception("witnessed_ownership_preparation_unstable");
        WitnessedRecoveryCodec.RequireFresh(firstTime); WitnessedRecoveryCodec.RequireFresh(secondTime);
        return new(second, secondTime, native, process);
    }

    internal bool MatchesOrdinary(WitnessedOwnershipAudioFrame current,
        IReadOnlyList<OwnershipControlRead> actualOwnedTargets) => _frame.Excludes(actualOwnedTargets) &&
        _frame.SameState(current.WithoutOwnedTargets(actualOwnedTargets));
    public override string ToString() => nameof(WitnessedOwnershipPreparation);
}
