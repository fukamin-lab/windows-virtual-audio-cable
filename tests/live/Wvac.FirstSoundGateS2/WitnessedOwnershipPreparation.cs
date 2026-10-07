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
    internal RecordedOrdinaryFrame Snapshot() => new(
        _inventory.Select(x => new RecordedOrdinaryEndpoint(x.EndpointId,
            x.Flow == DataFlow.Render ? "playback" : "recording", x.State.ToString()))
            .OrderBy(x => x.EndpointId, StringComparer.Ordinal).ToArray(),
        RecordedOrdinaryFrame.FreezeAudio(_audio));
    public override string ToString() => nameof(WitnessedOwnershipAudioFrame);
}

internal sealed class WitnessedOwnershipPreparation
{
    private readonly WitnessedOwnershipAudioFrame _frame;
    private readonly WitnessedOwnershipAudioFrame _firstFrame;
    private readonly string _firstSampleId = Guid.NewGuid().ToString("D"), _secondSampleId = Guid.NewGuid().ToString("D");
    private readonly DateTimeOffset _firstCapturedAtUtc;
    private int _recordAttempted;
    private readonly TimeProvider _clock;
    private RecordedPreparationBinding? _recordBinding;
    internal bool NativeCaptured { get; }
    internal WitnessedProcessSession? ProcessSession { get; }
    internal DateTimeOffset CapturedAtUtc { get; }
    internal IReadOnlyList<string> EndpointIds => _frame.EndpointIds;
    internal IReadOnlyList<WitnessedOwnershipDefault> Defaults => _frame.Defaults;
    private WitnessedOwnershipPreparation(WitnessedOwnershipAudioFrame first, DateTimeOffset firstTime,
        WitnessedOwnershipAudioFrame second, DateTimeOffset secondTime, bool native, WitnessedProcessSession? process, TimeProvider clock)
    { _clock = clock; _firstFrame = first; _firstCapturedAtUtc = firstTime; _frame = second;
        CapturedAtUtc = secondTime; NativeCaptured = native; ProcessSession = process; }
    internal void RequireRecordBinding(RecordedPreparationBinding binding)
    {
        if (_recordBinding is null || _recordBinding != binding)
            throw new GateS2Exception("recorded_preparation_card_binding_invalid");
    }
    private WitnessedOwnershipPreparation BindRecordingCard(RecoveryCardStore cards, string runId)
    {
        if (cards.IsSyntheticTestStore == NativeCaptured || ProcessSession is null)
            throw new GateS2Exception("recorded_preparation_origin_invalid");
        using var custody = ProcessSession.BorrowForOwnership(NativeCaptured);
        using var lease = cards.AcquireLease(runId);
        var card = cards.Load(runId);
        if (!card.IsWitnessed || card.Payload.Revision != 0 || card.Payload.ForwardClosed ||
            card.Payload.Steps.Any(x => x.State != RecoveryCard.NotStarted))
            throw new GateS2Exception("recorded_preparation_initial_card_required");
        var actual = ProcessSession.PreparationBinding;
        var binding = card.ConsumeWitnessedRecoveryState(state => {
            if (state.Payload.ToolingCommit != actual.Tooling.Commit || state.Payload.ToolingTree != actual.Tooling.Tree ||
                state.Payload.CandidateBindingSha256 != actual.Candidate || state.Payload.ProcessBindingSha256 != actual.Process ||
                !state.Payload.Preparation.First.Audio.SameState(_firstFrame.Snapshot().Audio) ||
                !state.Payload.Preparation.Second.Audio.SameState(_frame.Snapshot().Audio))
                throw new GateS2Exception("recorded_preparation_card_binding_invalid");
            return RecordedPreparationBinding.From(state.Payload);
        });
        return custody.Publish(() => { _recordBinding = binding; return this; });
    }
    internal void BeginRecordAttempt()
    {
        if (Interlocked.Exchange(ref _recordAttempted, 1) != 0)
            throw new GateS2Exception("witnessed_preparation_record_consumed");
    }
    internal void RequireRecordFresh()
    {
        var now = _clock.GetUtcNow();
        WitnessedRecoveryCodec.RequireFresh(_firstCapturedAtUtc, now);
        WitnessedRecoveryCodec.RequireFresh(CapturedAtUtc, now);
    }
    internal RecordedOrdinarySamples RecordSamples() => new(_firstSampleId, _firstCapturedAtUtc,
        _secondSampleId, CapturedAtUtc, _firstFrame.Snapshot(), _frame.Snapshot());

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

    internal static WitnessedOwnershipPreparation CaptureNativeForRecording(RecoveryCardStore cards,
        string runId, WitnessedProcessSession process)
    {
        if (cards.IsSyntheticTestStore) throw new GateS2Exception("recorded_preparation_origin_invalid");
        return CaptureNative(process).BindRecordingCard(cards, runId);
    }

    internal static WitnessedOwnershipPreparation ForSoftwareVerification(RecoveryCardStore store,
        WitnessedOwnershipAudioFrame first, DateTimeOffset firstTime,
        WitnessedOwnershipAudioFrame second, DateTimeOffset secondTime, WitnessedProcessSession? process = null, TimeProvider? clock = null, string? recordRunId = null)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        using var custody = process?.BorrowForOwnership(native: false);
        var preparation = custody is null ? CreatePair(first, firstTime, second, secondTime, native: false, null, clock)
            : custody.Publish(() => CreatePair(first, firstTime, second, secondTime, native: false, process, clock));
        return recordRunId is null ? preparation : preparation.BindRecordingCard(store, recordRunId);
    }

    private static WitnessedOwnershipPreparation CreatePair(WitnessedOwnershipAudioFrame first,
        DateTimeOffset firstTime, WitnessedOwnershipAudioFrame second, DateTimeOffset secondTime, bool native, WitnessedProcessSession? process, TimeProvider? clock = null)
    {
        if (firstTime == default || firstTime.Offset != TimeSpan.Zero || secondTime.Offset != TimeSpan.Zero ||
            secondTime <= firstTime || !first.SameState(second))
            throw new GateS2Exception("witnessed_ownership_preparation_unstable");
        clock ??= TimeProvider.System;
        var now = clock.GetUtcNow();
        WitnessedRecoveryCodec.RequireFresh(firstTime, now); WitnessedRecoveryCodec.RequireFresh(secondTime, now);
        return new(first, firstTime, second, secondTime, native, process, clock);
    }

    internal bool MatchesOrdinary(WitnessedOwnershipAudioFrame current,
        IReadOnlyList<OwnershipControlRead> actualOwnedTargets) => _frame.Excludes(actualOwnedTargets) &&
        _frame.SameState(current.WithoutOwnedTargets(actualOwnedTargets));
    public override string ToString() => nameof(WitnessedOwnershipPreparation);
}
