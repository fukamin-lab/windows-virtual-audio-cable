namespace Wvac.FirstSoundGateS2;

// Narrow primitive vocabulary. A production ownership reader/admission factory is not provided
// by this software slice. The only current construction path is the synthetic store factory.
internal interface IWitnessedTargetAudioNative
{
    WitnessedTargetObservation ReadFour(WitnessedDriverOwnership ownership);
    WitnessedAudioBaseline ReadOrdinaryAudio();
    void SetVolume(WitnessedTargetControl selector, double volume);
    void SetMute(WitnessedTargetControl selector, bool muted);
}

internal sealed class WitnessedTargetAudioAdapter
{
    private readonly RecoveryCardStore _store;
    private readonly IWitnessedTargetAudioNative _native;
    private WitnessedTargetAudioAdapter(RecoveryCardStore store, IWitnessedTargetAudioNative native)
    { _store = store; _native = native; }
    internal static WitnessedTargetAudioAdapter CreateForSoftwareVerification(
        RecoveryCardStore store, IWitnessedTargetAudioNative native)
    {
        if (!store.IsSyntheticTestStore) throw new GateS2Exception("unsafe_synthetic_root");
        ArgumentNullException.ThrowIfNull(native);
        return new(store, native);
    }
    internal WitnessedTargetObservation Adjust(IWitnessedTargetExecutionContext context)
    {
        var (state, current) = ReadBound(context, "wvac_audio_adjust");
        context.RecordTargets(current);
        foreach (string role in WitnessedTargetControl.Roles)
        {
            var selector = current.Controls.Single(x => x.Role == role);
            string volumeAttempt = context.BeginTarget(role, "volume", "adjust");
            RequireDurableAttempt(context, volumeAttempt, "wvac_audio_adjust");
            _native.SetVolume(selector, 0.25);
            (_, current) = ReadBound(context, "wvac_audio_adjust");
            context.CompleteTarget(volumeAttempt, current);
            string muteAttempt = context.BeginTarget(role, "mute", "adjust");
            RequireDurableAttempt(context, muteAttempt, "wvac_audio_adjust");
            _native.SetMute(selector, false);
            (_, current) = ReadBound(context, "wvac_audio_adjust");
            context.CompleteTarget(muteAttempt, current);
        }
        return ReadBound(context, "wvac_audio_adjust").Observation;
    }
    internal WitnessedTargetObservation Restore(IWitnessedTargetExecutionContext context)
    {
        var (state, current) = ReadBound(context, "wvac_audio_restore");
        if (state.Progress.Baselines.Length != 4) throw new GateS2Exception("witnessed_target_baseline_missing");
        foreach (string role in WitnessedTargetControl.Roles)
        {
            var baseline = state.Progress.Baselines.Single(x => x.Role == role);
            var observed = current.Controls.Single(x => x.Role == role);
            if (observed.Volume != baseline.Volume)
            {
                string attempt = context.BeginTarget(role, "volume", "restore");
                RequireDurableAttempt(context, attempt, "wvac_audio_restore");
                _native.SetVolume(baseline, baseline.Volume);
                (_, current) = ReadBound(context, "wvac_audio_restore");
                context.CompleteTarget(attempt, current);
            }
            observed = current.Controls.Single(x => x.Role == role);
            if (observed.Muted != baseline.Muted)
            {
                string attempt = context.BeginTarget(role, "mute", "restore");
                RequireDurableAttempt(context, attempt, "wvac_audio_restore");
                _native.SetMute(baseline, baseline.Muted);
                (_, current) = ReadBound(context, "wvac_audio_restore");
                context.CompleteTarget(attempt, current);
            }
        }
        return ReadBound(context, "wvac_audio_restore").Observation;
    }
    private (WitnessedRecoveryState State, WitnessedTargetObservation Observation) ReadBound(
        IWitnessedTargetExecutionContext context, string operation)
    {
        RecoveryCard card = context.ReadStartedCard(operation);
        if (!card.IsWitnessed || L0ExecutionBinding.From(_store.Load(context.Binding.RunId)) != context.Binding)
            throw new GateS2Exception("witnessed_context_binding_invalid");
        var state = card.ConsumeWitnessedRecoveryState(x => x);
        var ownership = state.Evidence.GetValueOrDefault("driver_install")?.Driver
            ?? throw new GateS2Exception("witnessed_owned_selector_missing");
        var observation = _native.ReadFour(ownership);
        RecoveryCard.RequireRunId(observation.SampleId);
        WitnessedRecoveryCodec.RequireFresh(observation.CapturedAtUtc);
        RecoveryCard.RequireCurrentTargetSample(state, observation, operation);
        WitnessedTargetControl.RequireFour(observation.Controls, state.Payload.Preparation.First.Audio);
        if (observation.Controls.Any(x => !ownership.Targets.Any(y => x.SameBinding(y))) ||
            !state.Payload.Preparation.First.Audio.SameState(_native.ReadOrdinaryAudio()))
            throw new GateS2Exception("witnessed_target_binding_invalid");
        return (state, observation);
    }
    private void RequireDurableAttempt(IWitnessedTargetExecutionContext context, string id, string operation)
    {
        RecoveryCard card = context.ReadStartedCard(operation);
        bool saved = _store.Load(context.Binding.RunId).ConsumeWitnessedRecoveryState(state =>
            state.Progress.Attempts.Any(a => a.AttemptId == id && a.State == "started"));
        if (!saved || L0ExecutionBinding.From(card) != context.Binding)
            throw new GateS2Exception("witnessed_attempt_not_durable");
    }
}
